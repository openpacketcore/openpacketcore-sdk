//! Caller-keyed durable retention for protected V2 fenced transitions.
//!
//! The protected V2 consumer facade binds one caller-stable
//! [`FencedTransitionRequestId`] to the complete sealed
//! [`FencedTransitionV2Request`] before any transport can observe it. A
//! restarted caller that retains only its stable ID can therefore recover the
//! exact physical request and read its receipt, even though the request's
//! 56-byte V2 identity commits to a sealed body the caller never kept.
//!
//! Unlike the #701 journal, rows are removable. The live row count is an
//! authenticated admission fence rather than a lifetime cap: callers remove a
//! row only after its transition is resolved or proved unable to bind.

use std::{collections::BTreeSet, fmt, path::Path, sync::Arc, sync::Mutex};

use rand::{rngs::SysRng, TryRng};
use rusqlite::{
    limits::Limit, params, types::ValueRef, Connection, OpenFlags, OptionalExtension,
    TransactionBehavior,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::{
    canonical_schema_sql, fixed_blob, install_journal_progress_handler, journal_application_id,
    journal_user_version, prepare_secure_journal_path_with_bounds, verify_sqlite_main_file_binding,
    with_journal_progress_budget_limit, JournalOpenMode, JournalSqliteProgressBudget,
    ZeroizingHmacSha256, JOURNAL_SQLITE_CACHE_KIB,
};
#[cfg(unix)]
use super::{SecureJournalFileBounds, SecureJournalPathGuard};
use crate::{
    scope_scheduler::ScopeWorkClass, FencedTransitionRequestId, FencedTransitionV2HistoryEpoch,
    FencedTransitionV2Request, StoreError, FENCED_TRANSITION_MAX_PREPARED_BYTES,
    FENCED_TRANSITION_REQUEST_ID_BYTES,
};

/// SDK composition guard retaining priority across consecutive local steps.
///
/// Keep this only across local journal awaits. Drop it before provider or
/// transport I/O, sleeps and idle waits. Cancellation releases its registration;
/// admitted blocking operations retain their own permits through completion.
#[doc(hidden)]
#[must_use]
pub struct FencedTransitionV2RecoveryPriorityGuard {
    _registration: operation_gate::RecoveryOperationRegistration,
}

impl fmt::Debug for FencedTransitionV2RecoveryPriorityGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FencedTransitionV2RecoveryPriorityGuard(<redacted>)")
    }
}

/// Width of the independent integrity key protecting one recovery journal.
pub const FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES: usize = 32;

/// Maximum number of live rows one protected V2 recovery journal retains.
///
/// This is an authenticated admission fence, not an absorbing lifetime cap.
/// A full journal rejects a new caller ID with
/// `StoreError::FencedTransitionHistoryFull` before provider or transport
/// work, and admits new IDs again once resolved rows are removed.
pub const FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES: usize = 4_096;

/// Maximum rows one bounded recovery-journal page or retired-floor removal
/// visits, and therefore the largest batch one reclamation call examines.
pub const FENCED_TRANSITION_V2_RECOVERY_RECLAIM_BATCH_MAX: usize = 256;
const RECOVERY_JOURNAL_MAX_PAGE_ENTRIES: usize = FENCED_TRANSITION_V2_RECOVERY_RECLAIM_BATCH_MAX;

const RECOVERY_APPLICATION_ID: i64 = 0x4f50_4652;
const RECOVERY_SCHEMA_VERSION: i64 = 1;
const OWNED_RECOVERY_SCHEMA_VERSION: i64 = 2;

#[cfg(unix)]
#[path = "recovery/creation.rs"]
mod creation;
#[path = "recovery/operation_gate.rs"]
mod operation_gate;
#[path = "recovery/ownership.rs"]
mod ownership;
use operation_gate::RecoveryOperationGate;
use ownership::RecoveryOwnership;
pub use ownership::{
    FencedTransitionV2RecoveryCall, FencedTransitionV2RecoveryNotice,
    FencedTransitionV2VoidEligibility,
};

#[cfg(all(test, unix))]
#[path = "recovery/void_ownership_tests.rs"]
mod void_ownership_tests;
const RECOVERY_SCHEMA_OBJECT_COUNT: i64 = 4;
const RECOVERY_METADATA_TABLE: &str = "protected_fenced_transition_v2_recovery_metadata";
const RECOVERY_TABLE: &str = "protected_fenced_transition_v2_recovery_journal";
const RECOVERY_PRIMARY_INDEX: &str =
    "sqlite_autoindex_protected_fenced_transition_v2_recovery_journal_1";
const RECOVERY_MEMBERSHIP_INDEX: &str = "protected_fenced_transition_v2_recovery_membership_idx";
const RECOVERY_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);
const RECOVERY_CATALOG_SCAN_LIMIT: usize = RECOVERY_SCHEMA_OBJECT_COUNT as usize + 1;
const RECOVERY_METADATA_SCAN_LIMIT: usize = 2;
const RECOVERY_MEMBERSHIP_SCAN_LIMIT: usize = FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES + 1;
// The canonical row body is the bounded consensus binary encoding of one
// sealed V2 request. Its fixed ceiling matches the #701 prepared-token bound.
const RECOVERY_REQUEST_MAX_BYTES: usize = FENCED_TRANSITION_MAX_PREPARED_BYTES;
// SQLite's length limit covers a complete record as well as its largest BLOB:
// a 16-byte request ID, an INTEGER epoch, the 32-byte tag, and generous
// record-header varint space.
const RECOVERY_ROW_OVERHEAD_BYTES: usize = FENCED_TRANSITION_REQUEST_ID_BYTES
    + std::mem::size_of::<i64>()
    + FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES
    + 64;
const RECOVERY_PAGE_SIZE_BYTES: u64 = 4_096;
const RECOVERY_MAIN_FIXED_OVERHEAD_BYTES: u64 = 16 * 1024 * 1024;
const RECOVERY_PER_ENTRY_FILE_OVERHEAD_BYTES: u64 =
    RECOVERY_ROW_OVERHEAD_BYTES as u64 + 2 * RECOVERY_PAGE_SIZE_BYTES;
const RECOVERY_MAIN_MAX_BYTES: u64 = (RECOVERY_REQUEST_MAX_BYTES as u64
    + RECOVERY_PER_ENTRY_FILE_OVERHEAD_BYTES)
    * FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES as u64
    + RECOVERY_MAIN_FIXED_OVERHEAD_BYTES;
const RECOVERY_MAX_PAGE_COUNT: i64 =
    RECOVERY_MAIN_MAX_BYTES.div_ceil(RECOVERY_PAGE_SIZE_BYTES) as i64;
// A long-lived read snapshot may defer checkpoints while every bounded row is
// appended; the WAL ceiling therefore covers the full main-file bound plus
// repeated B-tree and metadata frames, as for the #701 journal.
const RECOVERY_WAL_MAX_BYTES: u64 = RECOVERY_MAIN_MAX_BYTES + 512 * 1024 * 1024;
const RECOVERY_SHM_MAX_BYTES: u64 = 128 * 1024 * 1024;
const RECOVERY_WAL_AUTOCHECKPOINT_PAGES: i64 = 1_000;
// Schema initialization runs under a tight fixed budget, as for the #701
// journal. Every later top-level operation authenticates the complete bounded
// membership at most four times (before, during, and after one mutation, plus
// one retired-floor candidate scan) and performs at most one bounded page of
// point mutations. The budget bounds corrupt-catalog work; it is deliberately
// generous for valid state at the admission fence.
const RECOVERY_INITIALIZE_MAX_PROGRESS_CALLBACKS: usize = 8;
const RECOVERY_OPERATION_MAX_PROGRESS_CALLBACKS: usize = 4
    * (FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES + 1)
    + RECOVERY_JOURNAL_MAX_PAGE_ENTRIES * 64;
const RECOVERY_UNBOUND_SCOPE: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] = [0; 32];
const RECOVERY_KEY_CHECK_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/key-check/v1\0";
const RECOVERY_PATH_KEY_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/path-key/v1\0";
const RECOVERY_ENTRY_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/entry/v1\0";
const RECOVERY_MEMBERSHIP_ROOT_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/membership-root/v1\0";
const RECOVERY_MEMBERSHIP_TAG_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/membership-tag/v1\0";
const RECOVERY_SCOPE_TAG_DOMAIN: &[u8] =
    b"openpacketcore/session-store/protected-v2-recovery-journal/schema-1/scope-tag/v1\0";

/// Stable secret used only to authenticate one protected V2 recovery journal.
///
/// The key must be independent of record-protection, remote-provider, TLS,
/// and every other journal key. Restore the same value with the same journal
/// path after a process restart; it is never stored in the database.
pub struct FencedTransitionV2RecoveryJournalKey(
    Zeroizing<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>,
    i64,
);

impl FencedTransitionV2RecoveryJournalKey {
    /// Import the stable recovery-journal integrity key from secret
    /// configuration.
    pub fn from_bytes(bytes: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes), RECOVERY_SCHEMA_VERSION)
    }

    fn as_bytes(&self) -> &[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] {
        &self.0
    }

    #[cfg(unix)]
    fn bind_to_checked_path(self, path: &Path) -> Result<Self, StoreError> {
        use std::os::unix::ffi::OsStrExt;

        let path = path.as_os_str().as_bytes();
        let path_length = u32::try_from(path.len()).map_err(|_| recovery_unavailable())?;
        let mut mac = ZeroizingHmacSha256::new(self.as_bytes());
        mac.update(RECOVERY_PATH_KEY_DOMAIN);
        mac.update(&RECOVERY_APPLICATION_ID.to_be_bytes());
        mac.update(&self.1.to_be_bytes());
        mac.update(&path_length.to_be_bytes());
        mac.update(path);
        Ok(Self(mac.finalize(), self.1))
    }
}

impl Clone for FencedTransitionV2RecoveryJournalKey {
    fn clone(&self) -> Self {
        Self(self.0.clone(), self.1)
    }
}

impl fmt::Debug for FencedTransitionV2RecoveryJournalKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("FencedTransitionV2RecoveryJournalKey(<redacted>)")
    }
}

struct RecoveryJournalInner {
    conn: Mutex<Connection>,
    key: FencedTransitionV2RecoveryJournalKey,
    progress_budget: Arc<JournalSqliteProgressBudget>,
    #[cfg(test)]
    before_worker_lock: Option<Arc<dyn Fn() + Send + Sync>>,
    // Retire every main-file descriptor before releasing the admission lease:
    // a successor may acquire SQLite locks as soon as path_guard is dropped.
    // Operations retain the whole Arc<RecoveryJournalInner>; no ownership
    // descriptor can survive this ordered destruction independently.
    ownership: Option<RecoveryOwnership>,
    #[cfg(unix)]
    path_guard: SecureJournalPathGuard,
}

/// SDK-owned durable binding of caller-stable IDs to sealed V2 requests.
///
/// The database contains complete sealed physical requests, never caller
/// plaintext. Every row is authenticated with a stable key independent of
/// payload key or provider rotation, and an authenticated membership count and
/// root cover the complete bounded row set. The journal binds on first use to
/// one protection-wrapper scope; a different scope fails closed and can never
/// turn a retained row into an absence decision.
///
/// Rows are removed only through the protected V2 facade's resolution rules.
/// The journal itself never ages out or garbage-collects a row.
#[derive(Clone)]
pub struct FencedTransitionV2RecoveryJournal {
    inner: Arc<RecoveryJournalInner>,
    capacity: usize,
    operation_gate: Arc<RecoveryOperationGate>,
    operation_class: ScopeWorkClass,
    #[cfg(any(test, feature = "test-control"))]
    preparation_pause: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    // Caller IDs whose preparation is between its cross-journal absence
    // check and its create-only insert, in this process.
    admissions: Arc<Mutex<BTreeSet<[u8; FENCED_TRANSITION_REQUEST_ID_BYTES]>>>,
    // The scope this process proved bound. Later scope checks still
    // authenticate the journal read-only; this only keeps the
    // bind-on-first-use write and parent sync off later operations.
    bound_scope: Arc<std::sync::OnceLock<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>>,
}

/// Exclusive in-process admission of one caller-stable ID for preparation.
///
/// A V1 preparation checks this journal and inserts into the #701 journal,
/// and a V2 preparation checks the #701 journal and inserts into this one.
/// Neither insert can see the other's in-flight check, so both hold this
/// admission from the check through their own insert. Dropping it releases
/// the ID.
pub(crate) struct RecoveryJournalAdmission {
    admissions: Arc<Mutex<BTreeSet<[u8; FENCED_TRANSITION_REQUEST_ID_BYTES]>>>,
    request_id: [u8; FENCED_TRANSITION_REQUEST_ID_BYTES],
}

impl Drop for RecoveryJournalAdmission {
    fn drop(&mut self) {
        self.admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.request_id);
    }
}

impl fmt::Debug for FencedTransitionV2RecoveryJournal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FencedTransitionV2RecoveryJournal")
            .field("path", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// One authenticated retained binding witness returned by a bounded page.
#[derive(Clone, Copy)]
pub(crate) struct RecoveryJournalEntry {
    pub(crate) request_id: FencedTransitionRequestId,
    pub(crate) history_epoch: FencedTransitionV2HistoryEpoch,
}

#[derive(Clone, Copy)]
struct RecoveryMembership {
    incarnation: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    count: i64,
    root: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
}

struct RecoveryMetadata {
    membership: RecoveryMembership,
    scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
}

/// Fixed-width membership witness of one row.
#[derive(Clone, Copy, PartialEq, Eq)]
struct RecoveryMember {
    request_id: [u8; FENCED_TRANSITION_REQUEST_ID_BYTES],
    epoch: i64,
    tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    rowid: i64,
}

impl FencedTransitionV2RecoveryJournal {
    /// Restrict admission capacity for bounded full-journal integration proofs.
    /// The authenticated storage format and its production ceiling stay fixed.
    #[cfg(any(test, feature = "test-control"))]
    #[doc(hidden)]
    pub fn with_capacity_for_test(mut self, capacity: usize) -> Result<Self, StoreError> {
        if !(1..=FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES).contains(&capacity) {
            return Err(StoreError::InvalidKey(
                "invalid recovery journal test capacity".into(),
            ));
        }
        self.capacity = capacity;
        Ok(self)
    }

    /// Provision one missing dedicated protected V2 recovery journal.
    ///
    /// This has the same local-filesystem, private-path, locking, fsync, and
    /// restart requirements as the V1 prepared journal, but uses a separate
    /// file, application ID, schema, and key namespace. Call it exactly once
    /// for a missing path; every restart must use [`Self::open_existing`].
    pub fn create_new(
        path: impl AsRef<Path>,
        key: FencedTransitionV2RecoveryJournalKey,
    ) -> Result<Self, StoreError> {
        Self::open_with_mode(path.as_ref(), key, JournalOpenMode::CreateNew)
    }

    /// Open an already provisioned protected V2 recovery journal.
    ///
    /// This never creates or initializes a missing, pristine, truncated,
    /// foreign, or partial database.
    pub fn open_existing(
        path: impl AsRef<Path>,
        key: FencedTransitionV2RecoveryJournalKey,
    ) -> Result<Self, StoreError> {
        Self::open_with_mode(path.as_ref(), key, JournalOpenMode::OpenExisting)
    }

    /// Create a journal whose process ownership permits automatic void reclamation.
    ///
    /// This distinct format holds an exclusive OS lock through every active
    /// operation and caller handle. The original reader rejects this format
    /// before exposing rows. Other formats are refused; journals are not
    /// converted. Crossing a stored-format boundary requires a fresh install.
    pub fn create_new_owned(
        path: impl AsRef<Path>,
        mut key: FencedTransitionV2RecoveryJournalKey,
    ) -> Result<Self, StoreError> {
        key.1 = OWNED_RECOVERY_SCHEMA_VERSION;
        Self::open_with_mode(path.as_ref(), key, JournalOpenMode::CreateNew)
    }

    /// Reopen an exclusively owned journal after its prior owner has exited.
    ///
    /// The OS releases ownership on process exit or crash. A still-live owner
    /// is refused before any row can be treated as inherited.
    pub fn open_existing_owned(
        path: impl AsRef<Path>,
        mut key: FencedTransitionV2RecoveryJournalKey,
    ) -> Result<Self, StoreError> {
        key.1 = OWNED_RECOVERY_SCHEMA_VERSION;
        Self::open_with_mode(path.as_ref(), key, JournalOpenMode::OpenExisting)
    }

    fn open_with_mode(
        path: &Path,
        key: FencedTransitionV2RecoveryJournalKey,
        mode: JournalOpenMode,
    ) -> Result<Self, StoreError> {
        let owned = key.1 == OWNED_RECOVERY_SCHEMA_VERSION;
        #[cfg(unix)]
        let (mut path, creation) = {
            let bounds = SecureJournalFileBounds {
                main: RECOVERY_MAIN_MAX_BYTES,
                wal: RECOVERY_WAL_MAX_BYTES,
                shm: RECOVERY_SHM_MAX_BYTES,
            };
            if owned && mode == JournalOpenMode::CreateNew {
                let (path, creation) = creation::prepare(path, bounds)?;
                (path, Some(creation))
            } else {
                (
                    prepare_secure_journal_path_with_bounds(path, mode, bounds).map_err(
                        |error| {
                            if owned {
                                recovery_path_error(error)
                            } else {
                                recovery_unavailable()
                            }
                        },
                    )?,
                    None,
                )
            }
        };
        #[cfg(not(unix))]
        let path = prepare_secure_journal_path_with_bounds(path, mode)
            .map_err(|_| recovery_unavailable())?;
        #[cfg(test)]
        if owned && mode == JournalOpenMode::CreateNew {
            creation_crash_point("created");
        }
        #[cfg(unix)]
        let key = key
            .bind_to_checked_path(&path.binding_path)
            .map_err(|_| recovery_unavailable())?;
        #[cfg(unix)]
        let owner_lock = owned
            .then(|| ownership::lock(&path.path_guard))
            .transpose()?;
        #[cfg(test)]
        if owned && mode == JournalOpenMode::CreateNew {
            creation_crash_point("locked");
        }
        #[cfg(unix)]
        if owned && mode == JournalOpenMode::OpenExisting {
            creation::cleanup_after_open(&path)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE;
        let mut conn = Connection::open_with_flags(&path.sqlite_path, flags)
            .map_err(|_| recovery_unavailable())?;
        configure_recovery_sqlite_limits(&conn)?;
        let mut progress_budget = install_journal_progress_handler(&mut conn);
        #[cfg(test)]
        if owned && mode == JournalOpenMode::CreateNew {
            creation_crash_point("opened");
        }
        #[cfg(unix)]
        path.path_guard
            .verify_connection(&conn)
            .map_err(|_| recovery_unavailable())?;
        initialize_recovery_connection(&mut conn, &key, mode, &progress_budget)?;
        #[cfg(test)]
        if owned && mode == JournalOpenMode::CreateNew {
            creation_crash_point("initialized");
        }
        #[cfg(unix)]
        if let Some(creation) = &creation {
            let checkpoint: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|_| recovery_unavailable())?;
            if checkpoint != (0, 0, 0) {
                return Err(recovery_unavailable());
            }
            #[cfg(test)]
            creation_crash_point("checkpointed");
            conn.close().map_err(|_| recovery_unavailable())?;
            #[cfg(test)]
            creation_crash_point("closed");
            creation.publish(&mut path)?;
            conn = Connection::open_with_flags(&path.sqlite_path, flags)
                .map_err(|_| recovery_unavailable())?;
            configure_recovery_sqlite_limits(&conn)?;
            progress_budget = install_journal_progress_handler(&mut conn);
            initialize_recovery_connection(
                &mut conn,
                &key,
                JournalOpenMode::OpenExisting,
                &progress_budget,
            )?;
        }
        #[cfg(unix)]
        {
            path.path_guard
                .verify_connection(&conn)
                .map_err(|_| recovery_unavailable())?;
            path.path_guard
                .sync_parent_directory()
                .map_err(|_| recovery_unavailable())?;
        }
        let ownership = if owned {
            #[cfg(unix)]
            {
                let inherited = with_journal_progress_budget_limit(
                    &mut conn,
                    &progress_budget,
                    RECOVERY_OPERATION_MAX_PROGRESS_CALLBACKS,
                    |conn| scan_recovery_members(conn),
                )?
                .into_iter()
                .map(|member| member.request_id)
                .collect();
                Some(RecoveryOwnership::new(
                    owner_lock.ok_or_else(recovery_unavailable)?,
                    inherited,
                ))
            }
            #[cfg(not(unix))]
            return Err(recovery_unavailable());
        } else {
            None
        };
        Ok(Self {
            inner: Arc::new(RecoveryJournalInner {
                conn: Mutex::new(conn),
                key,
                progress_budget,
                #[cfg(test)]
                before_worker_lock: None,
                #[cfg(unix)]
                path_guard: path.path_guard,
                ownership,
            }),
            capacity: FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES,
            operation_gate: Arc::new(RecoveryOperationGate::new()),
            operation_class: ScopeWorkClass::Normal,
            #[cfg(any(test, feature = "test-control"))]
            preparation_pause: None,
            admissions: Arc::new(Mutex::new(BTreeSet::new())),
            bound_scope: Arc::new(std::sync::OnceLock::new()),
        })
    }

    /// Return a view using `class` for its recovery-journal operations.
    ///
    /// Views share the same connection, admission state and operation gate.
    /// Changing one view never changes another caller's class. Newly opened
    /// journals use [`ScopeWorkClass::Normal`].
    ///
    /// Operations follow [`ScopeWorkClass::priority_rank`], with FIFO order
    /// within each class. Higher-ranked work precedes queued lower-ranked
    /// work; already admitted blocking operations finish first. Consumer
    /// calls retain registration across consecutive local journal steps, so
    /// lower classes cannot interleave within a local sequence. They release
    /// registration before remote I/O, sealing, backoff and idle waits.
    ///
    /// One active higher-ranked local sequence defers lower work until it ends;
    /// sustained local sequences can starve a lower class. This raw journal
    /// view supplies no caller deadline; callers must bound their own awaits.
    /// The consumer facade applies its caller or default operation budget.
    /// No SQLite progress bound is extended.
    ///
    /// Cancelling a waiting future removes its place. Once admitted, blocking
    /// work retains the operation permit through completion, even if its
    /// caller stops waiting. This is the same lifetime as ordinary operations.
    pub fn with_operation_class(&self, class: ScopeWorkClass) -> Self {
        Self {
            operation_class: class,
            ..self.clone()
        }
    }

    /// SDK composition only: retain a class across consecutive local steps.
    /// This registers priority without holding an operation permit. Drop the
    /// guard before provider or transport I/O, sleeps and idle waits.
    #[doc(hidden)]
    pub fn retain_call_priority(&self) -> FencedTransitionV2RecoveryPriorityGuard {
        FencedTransitionV2RecoveryPriorityGuard {
            _registration: self.operation_gate.register(self.operation_class),
        }
    }

    /// Local scheduling class carried by this journal view.
    pub const fn operation_class(&self) -> ScopeWorkClass {
        self.operation_class
    }

    /// Hold one operation admission until the returned guard is dropped.
    ///
    /// Non-production control for deterministic contention tests. This shares
    /// the real gate and class with journal operations, without touching SQLite.
    #[cfg(any(test, feature = "test-control"))]
    #[doc(hidden)]
    pub async fn hold_operation_for_test(&self) -> Result<impl Send + 'static, StoreError> {
        self.operation_gate.acquire(self.operation_class).await
    }

    /// Pause a preparation between caller registration and the absent-row check.
    /// Non-production control for testing consecutive local journal steps.
    #[cfg(any(test, feature = "test-control"))]
    #[doc(hidden)]
    pub fn with_preparation_pause_for_test(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            preparation_pause: Some((entered, release)),
            ..self.clone()
        }
    }

    #[cfg(any(test, feature = "test-control"))]
    pub(crate) async fn pause_preparation_for_test(&self) {
        if let Some((entered, release)) = &self.preparation_pause {
            entered.notify_one();
            release.notified().await;
        }
    }

    /// Admission count for one class, shared by every view.
    ///
    /// Non-production observation for contention tests; contains no request,
    /// journal or caller identifiers. Holding an admission through the
    /// test control also increments its class's count.
    #[cfg(any(test, feature = "test-control"))]
    #[doc(hidden)]
    pub fn operation_admissions_for_test(&self, class: ScopeWorkClass) -> usize {
        self.operation_gate.admissions(class)
    }

    /// Admit one caller-stable ID to preparation in this process.
    ///
    /// A second concurrent preparation of the same ID, through either
    /// protected composition, is a conflict before provider or journal work.
    pub(crate) fn admit(
        &self,
        request_id: FencedTransitionRequestId,
    ) -> Result<RecoveryJournalAdmission, StoreError> {
        let request_id = *request_id.as_bytes();
        let mut admissions = self
            .admissions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !admissions.insert(request_id) {
            return Err(StoreError::FencedTransitionRequestConflict);
        }
        Ok(RecoveryJournalAdmission {
            admissions: Arc::clone(&self.admissions),
            request_id,
        })
    }

    /// Authenticate the journal and bind it to `scope` on first use.
    ///
    /// The compare-and-set includes the unbound sentinel and runs in the same
    /// immediate transaction as the metadata verification, so concurrent
    /// first users converge on one scope.
    pub(crate) async fn ensure_scope(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    ) -> Result<(), StoreError> {
        if scope == RECOVERY_UNBOUND_SCOPE {
            return Err(recovery_unavailable());
        }
        // Binding is irreversible. Once this process proved it, a same-scope
        // caller only re-authenticates the journal read-only, without the
        // write transaction and parent sync; a different scope can never be
        // bound.
        if let Some(bound) = self.bound_scope.get() {
            if *bound != scope {
                return Err(recovery_unavailable());
            }
            return self
                .with_connection(false, move |conn, key| {
                    let transaction = recovery_read_transaction(conn)?;
                    verify_recovery_metadata(&transaction, key, Some(&scope))?;
                    verify_sqlite_main_file_binding(&transaction)
                        .map_err(|_| recovery_unavailable())?;
                    transaction.commit().map_err(|_| recovery_unavailable())
                })
                .await;
        }
        self.with_connection(true, move |conn, key| {
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| recovery_unavailable())?;
            let metadata = verify_recovery_metadata(&transaction, key, None)?;
            if metadata.scope == RECOVERY_UNBOUND_SCOPE {
                let changed = transaction
                    .execute(
                        &format!(
                            "UPDATE {RECOVERY_METADATA_TABLE} \
                             SET scope_commitment = ?1, scope_tag = ?2 \
                             WHERE singleton = 1 AND scope_commitment = ?3 AND scope_tag = ?4"
                        ),
                        params![
                            scope.as_slice(),
                            recovery_scope_tag(key, &scope).as_slice(),
                            RECOVERY_UNBOUND_SCOPE.as_slice(),
                            recovery_scope_tag(key, &RECOVERY_UNBOUND_SCOPE).as_slice(),
                        ],
                    )
                    .map_err(|_| recovery_unavailable())?;
                if changed != 1 {
                    return Err(recovery_unavailable());
                }
            }
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())
        })
        .await?;
        // A concurrent first user can only have proved this same scope.
        let _ = self.bound_scope.set(scope);
        Ok(())
    }

    /// Authenticate the complete bounded journal for `scope` and return its
    /// live row count.
    pub(crate) async fn live_entries(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    ) -> Result<usize, StoreError> {
        self.with_connection(false, move |conn, key| {
            let transaction = recovery_read_transaction(conn)?;
            let metadata = verify_recovery_metadata(&transaction, key, Some(&scope))?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            usize::try_from(metadata.membership.count).map_err(|_| recovery_unavailable())
        })
        .await
    }

    /// Reject a retained ID or a full journal before provider work.
    pub(crate) async fn ensure_absent(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        request_id: FencedTransitionRequestId,
    ) -> Result<(), StoreError> {
        let capacity = self.capacity;
        self.with_connection(false, move |conn, key| {
            let transaction = recovery_read_transaction(conn)?;
            let metadata = verify_recovery_metadata(&transaction, key, Some(&scope))?;
            if read_recovery_entry(&transaction, key, request_id)?.is_some() {
                return Err(StoreError::FencedTransitionRequestConflict);
            }
            if recovery_journal_full(metadata.membership.count, capacity)? {
                return Err(StoreError::FencedTransitionHistoryFull);
            }
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())
        })
        .await
    }

    /// Durably bind `request_id` to the exact sealed request, create-only.
    ///
    /// A retained ID is a conflict and a full journal is
    /// `FencedTransitionHistoryFull`; neither changes the journal. The new row
    /// and the updated membership commitment are verified in the same
    /// transaction before commit, and the parent directory is synced before
    /// returning.
    pub(crate) async fn insert(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        request_id: FencedTransitionRequestId,
        request: &FencedTransitionV2Request,
    ) -> Result<(), StoreError> {
        let canonical = canonical_recovery_request(request)?;
        let epoch = recovery_epoch(request.request_id().epoch())?;
        let owner = Arc::clone(&self.inner);
        let physical_id = request.request_id();
        let capacity = self.capacity;
        self.with_connection(true, move |conn, key| {
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| recovery_unavailable())?;
            let metadata = verify_recovery_metadata(&transaction, key, Some(&scope))?;
            if read_recovery_entry(&transaction, key, request_id)?.is_some() {
                return Err(StoreError::FencedTransitionRequestConflict);
            }
            if recovery_journal_full(metadata.membership.count, capacity)? {
                return Err(StoreError::FencedTransitionHistoryFull);
            }
            let tag = recovery_entry_tag(key, request_id, epoch, &canonical)?;
            let inserted = transaction
                .execute(
                    &format!(
                        "INSERT INTO {RECOVERY_TABLE} \
                         (request_id, history_epoch, integrity_tag, prepared_request) \
                         VALUES (?1, ?2, ?3, ?4)"
                    ),
                    params![
                        request_id.as_bytes().as_slice(),
                        epoch,
                        tag.as_slice(),
                        canonical.as_slice(),
                    ],
                )
                .map_err(|_| recovery_unavailable())?;
            if inserted != 1 {
                return Err(recovery_unavailable());
            }
            let Some(stored) = read_recovery_entry(&transaction, key, request_id)? else {
                return Err(recovery_unavailable());
            };
            if canonical_recovery_request(&stored)?.as_slice() != canonical.as_slice() {
                return Err(recovery_unavailable());
            }
            let expected_count = metadata
                .membership
                .count
                .checked_add(1)
                .ok_or_else(recovery_unavailable)?;
            publish_recovery_membership(&transaction, key, metadata.membership, expected_count)?;
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            if let Some(ownership) = owner.ownership.as_ref() {
                ownership.inserted(request_id, physical_id);
            }
            Ok(())
        })
        .await
    }

    /// Return the exact sealed request retained for `request_id`, if any.
    pub(crate) async fn lookup(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        request_id: FencedTransitionRequestId,
    ) -> Result<Option<FencedTransitionV2Request>, StoreError> {
        self.lookup_with_notice(scope, request_id)
            .await
            .map(|row| row.map(|(request, _)| request))
    }

    /// Pin the receipt notice under the same operation permit as the read.
    /// A concurrent sweep may remove the row immediately after this returns.
    pub(crate) async fn lookup_with_notice(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        request_id: FencedTransitionRequestId,
    ) -> Result<
        Option<(
            FencedTransitionV2Request,
            Option<FencedTransitionV2RecoveryNotice>,
        )>,
        StoreError,
    > {
        let journal = self.clone();
        self.with_connection(false, move |conn, key| {
            let transaction = recovery_read_transaction(conn)?;
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            let request = read_recovery_entry(&transaction, key, request_id)?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            Ok(request.map(|request| {
                let notice = journal.notice_for_exact(request_id, request.request_id());
                (request, notice)
            }))
        })
        .await
    }

    /// Remove the row for `request_id` only when it still holds exactly
    /// `expected`. Returns whether this call removed it.
    ///
    /// The compare-and-delete includes the canonical sealed bytes and the
    /// authenticated tag, so a stale caller can never remove a replacement
    /// binding made after an earlier removal.
    pub(crate) async fn remove_if_exact(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        request_id: FencedTransitionRequestId,
        expected: &FencedTransitionV2Request,
    ) -> Result<bool, StoreError> {
        let canonical = canonical_recovery_request(expected)?;
        let epoch = recovery_epoch(expected.request_id().epoch())?;
        let owner = Arc::clone(&self.inner);
        self.with_connection(true, move |conn, key| {
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| recovery_unavailable())?;
            let metadata = verify_recovery_metadata(&transaction, key, Some(&scope))?;
            let Some(stored) = read_recovery_entry(&transaction, key, request_id)? else {
                verify_sqlite_main_file_binding(&transaction)
                    .map_err(|_| recovery_unavailable())?;
                transaction.commit().map_err(|_| recovery_unavailable())?;
                return Ok(false);
            };
            if canonical_recovery_request(&stored)?.as_slice() != canonical.as_slice() {
                verify_sqlite_main_file_binding(&transaction)
                    .map_err(|_| recovery_unavailable())?;
                transaction.commit().map_err(|_| recovery_unavailable())?;
                return Ok(false);
            }
            let tag = recovery_entry_tag(key, request_id, epoch, &canonical)?;
            let deleted = transaction
                .execute(
                    &format!(
                        "DELETE FROM {RECOVERY_TABLE} \
                         WHERE request_id = ?1 AND history_epoch = ?2 \
                           AND integrity_tag = ?3 AND prepared_request = ?4"
                    ),
                    params![
                        request_id.as_bytes().as_slice(),
                        epoch,
                        tag.as_slice(),
                        canonical.as_slice(),
                    ],
                )
                .map_err(|_| recovery_unavailable())?;
            if deleted != 1 {
                return Err(recovery_unavailable());
            }
            let expected_count = metadata
                .membership
                .count
                .checked_sub(1)
                .ok_or_else(recovery_unavailable)?;
            publish_recovery_membership(&transaction, key, metadata.membership, expected_count)?;
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            if let Some(ownership) = owner.ownership.as_ref() {
                ownership.removed(request_id);
            }
            Ok(true)
        })
        .await
    }

    /// Remove at most `limit` rows whose history epoch is at or below the
    /// linearized retired floor `retired_through`.
    ///
    /// Such a request can never execute again: V2 classifies every request at
    /// or below the floor as retired. Callers supply only a floor returned by
    /// a linearized history-state read.
    pub(crate) async fn remove_retired_through(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        retired_through: FencedTransitionV2HistoryEpoch,
        limit: usize,
    ) -> Result<usize, StoreError> {
        if limit == 0 || limit > RECOVERY_JOURNAL_MAX_PAGE_ENTRIES {
            return Err(recovery_unavailable());
        }
        let floor = recovery_epoch(retired_through)?;
        let owner = Arc::clone(&self.inner);
        self.with_connection(true, move |conn, key| {
            let transaction = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|_| recovery_unavailable())?;
            let metadata = verify_recovery_metadata(&transaction, key, Some(&scope))?;
            let members = scan_recovery_members(&transaction)?;
            let retired = members
                .iter()
                .filter(|member| member.epoch <= floor)
                .take(limit)
                .copied()
                .collect::<Vec<_>>();
            if retired.is_empty() {
                verify_sqlite_main_file_binding(&transaction)
                    .map_err(|_| recovery_unavailable())?;
                transaction.commit().map_err(|_| recovery_unavailable())?;
                return Ok(0);
            }
            for member in &retired {
                let deleted = transaction
                    .execute(
                        &format!(
                            "DELETE FROM {RECOVERY_TABLE} \
                             WHERE rowid = ?1 AND request_id = ?2 AND history_epoch = ?3 \
                               AND integrity_tag = ?4"
                        ),
                        params![
                            member.rowid,
                            member.request_id.as_slice(),
                            member.epoch,
                            member.tag.as_slice(),
                        ],
                    )
                    .map_err(|_| recovery_unavailable())?;
                if deleted != 1 {
                    return Err(recovery_unavailable());
                }
            }
            let removed = i64::try_from(retired.len()).map_err(|_| recovery_unavailable())?;
            let expected_count = metadata
                .membership
                .count
                .checked_sub(removed)
                .ok_or_else(recovery_unavailable)?;
            publish_recovery_membership(&transaction, key, metadata.membership, expected_count)?;
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            if let Some(ownership) = owner.ownership.as_ref() {
                for member in &retired {
                    ownership.removed(FencedTransitionRequestId::from_bytes(member.request_id));
                }
            }
            Ok(retired.len())
        })
        .await
    }

    /// Return at most `limit` authenticated retained caller IDs and their
    /// history epochs in ascending caller-ID order, strictly after `after`
    /// when supplied. No request body is read, so a page stays fixed-width.
    pub(crate) async fn page_after(
        &self,
        scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        after: Option<FencedTransitionRequestId>,
        limit: usize,
    ) -> Result<Vec<RecoveryJournalEntry>, StoreError> {
        if limit == 0 || limit > RECOVERY_JOURNAL_MAX_PAGE_ENTRIES {
            return Err(recovery_unavailable());
        }
        self.with_connection(false, move |conn, key| {
            let transaction = recovery_read_transaction(conn)?;
            verify_recovery_metadata(&transaction, key, Some(&scope))?;
            let members = scan_recovery_members(&transaction)?;
            let mut page = Vec::with_capacity(limit.min(members.len()));
            for member in members
                .iter()
                .filter(|member| after.is_none_or(|after| member.request_id > *after.as_bytes()))
                .take(limit)
            {
                page.push(RecoveryJournalEntry {
                    request_id: FencedTransitionRequestId::from_bytes(member.request_id),
                    history_epoch: FencedTransitionV2HistoryEpoch::new(
                        u64::try_from(member.epoch).map_err(|_| recovery_unavailable())?,
                    )
                    .map_err(|_| recovery_unavailable())?,
                });
            }
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())?;
            Ok(page)
        })
        .await
    }

    async fn with_connection<T, F>(
        &self,
        sync_parent_on_success: bool,
        operation: F,
    ) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &FencedTransitionV2RecoveryJournalKey) -> Result<T, StoreError>
            + Send
            + 'static,
    {
        let permit = self.operation_gate.acquire(self.operation_class).await?;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(test)]
            if let Some(before_lock) = &inner.before_worker_lock {
                before_lock();
            }
            let mut conn = inner.conn.lock().map_err(|_| recovery_unavailable())?;
            #[cfg(unix)]
            inner
                .path_guard
                .verify_connection(&conn)
                .map_err(|_| recovery_unavailable())?;
            let result = with_journal_progress_budget_limit(
                &mut conn,
                &inner.progress_budget,
                RECOVERY_OPERATION_MAX_PROGRESS_CALLBACKS,
                |conn| operation(conn, &inner.key),
            );
            #[cfg(unix)]
            if result.is_ok() && sync_parent_on_success {
                inner
                    .path_guard
                    .sync_parent_directory()
                    .map_err(|_| recovery_unavailable())?;
            }
            #[cfg(unix)]
            inner
                .path_guard
                .verify_connection(&conn)
                .map_err(|_| recovery_unavailable())?;
            #[cfg(not(unix))]
            let _ = sync_parent_on_success;
            result
        })
        .await
        .map_err(|_| recovery_unavailable())?
    }
}

#[cfg(test)]
fn creation_crash_point(point: &str) {
    if std::env::var("OPC_RECOVERY_CREATION_CRASH_POINT").as_deref() == Ok(point) {
        // A separate controlled test process exits without Rust destructors.
        std::process::exit(73);
    }
}

#[cfg(unix)]
fn recovery_owner_locked() -> StoreError {
    StoreError::BackendUnavailable(
        "protected fenced-transition V2 recovery journal locked by a live owner".into(),
    )
}

#[cfg(unix)]
fn recovery_path_error(error: StoreError) -> StoreError {
    match error {
        StoreError::BackendUnavailable(reason) if reason == super::JOURNAL_OWNER_LOCKED => {
            recovery_owner_locked()
        }
        _ => recovery_unavailable(),
    }
}

fn recovery_unavailable() -> StoreError {
    StoreError::FencedTransitionRecoveryJournalUnavailable
}

fn recovery_journal_full(count: i64, capacity: usize) -> Result<bool, StoreError> {
    Ok(count >= i64::try_from(capacity).map_err(|_| recovery_unavailable())?)
}

fn recovery_epoch(epoch: FencedTransitionV2HistoryEpoch) -> Result<i64, StoreError> {
    i64::try_from(epoch.get()).map_err(|_| recovery_unavailable())
}

/// Encode one validated sealed request with the bounded consensus binary
/// codec. Decoding re-encodes and compares, so only canonical rows survive.
pub(crate) fn canonical_recovery_request(
    request: &FencedTransitionV2Request,
) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    request.validate().map_err(|_| recovery_unavailable())?;
    let encoded =
        Zeroizing::new(opc_consensus::encode_bounded(request).map_err(|_| recovery_unavailable())?);
    if encoded.is_empty() || encoded.len() > RECOVERY_REQUEST_MAX_BYTES {
        return Err(recovery_unavailable());
    }
    Ok(encoded)
}

fn decode_recovery_request(canonical: &[u8]) -> Result<FencedTransitionV2Request, StoreError> {
    if canonical.is_empty() || canonical.len() > RECOVERY_REQUEST_MAX_BYTES {
        return Err(recovery_unavailable());
    }
    let request: FencedTransitionV2Request =
        opc_consensus::decode_bounded(canonical).map_err(|_| recovery_unavailable())?;
    if canonical_recovery_request(&request)?.as_slice() != canonical {
        return Err(recovery_unavailable());
    }
    Ok(request)
}

fn recovery_key_check(
    key: &FencedTransitionV2RecoveryJournalKey,
) -> Zeroizing<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]> {
    let mut mac = ZeroizingHmacSha256::new(key.as_bytes());
    mac.update(RECOVERY_KEY_CHECK_DOMAIN);
    mac.update(&RECOVERY_APPLICATION_ID.to_be_bytes());
    mac.update(&key.1.to_be_bytes());
    mac.finalize()
}

fn recovery_scope_tag(
    key: &FencedTransitionV2RecoveryJournalKey,
    scope: &[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
) -> Zeroizing<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]> {
    let mut mac = ZeroizingHmacSha256::new(key.as_bytes());
    mac.update(RECOVERY_SCOPE_TAG_DOMAIN);
    mac.update(&RECOVERY_APPLICATION_ID.to_be_bytes());
    mac.update(&key.1.to_be_bytes());
    mac.update(scope);
    mac.finalize()
}

fn recovery_entry_tag(
    key: &FencedTransitionV2RecoveryJournalKey,
    request_id: FencedTransitionRequestId,
    epoch: i64,
    canonical: &[u8],
) -> Result<Zeroizing<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>, StoreError> {
    let length = u64::try_from(canonical.len()).map_err(|_| recovery_unavailable())?;
    let epoch = u64::try_from(epoch).map_err(|_| recovery_unavailable())?;
    let mut mac = ZeroizingHmacSha256::new(key.as_bytes());
    mac.update(RECOVERY_ENTRY_DOMAIN);
    mac.update(&RECOVERY_APPLICATION_ID.to_be_bytes());
    mac.update(&key.1.to_be_bytes());
    mac.update(request_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&length.to_be_bytes());
    mac.update(canonical);
    Ok(mac.finalize())
}

fn recovery_membership_tag(
    key: &FencedTransitionV2RecoveryJournalKey,
    incarnation: &[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    count: i64,
    root: &[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
) -> Result<Zeroizing<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>, StoreError> {
    if !valid_recovery_count(count) {
        return Err(recovery_unavailable());
    }
    let encoded_count = u64::try_from(count)
        .map_err(|_| recovery_unavailable())?
        .to_be_bytes();
    let mut mac = ZeroizingHmacSha256::new(key.as_bytes());
    mac.update(RECOVERY_MEMBERSHIP_TAG_DOMAIN);
    mac.update(&RECOVERY_APPLICATION_ID.to_be_bytes());
    mac.update(&key.1.to_be_bytes());
    mac.update(incarnation);
    mac.update(&encoded_count);
    mac.update(root);
    Ok(mac.finalize())
}

fn valid_recovery_count(count: i64) -> bool {
    count >= 0
        && usize::try_from(count)
            .is_ok_and(|count| count <= FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES)
}

/// Commit the complete ordered member set (ID, epoch, tag) to one root.
fn recovery_membership_root(
    incarnation: &[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    members: &[RecoveryMember],
) -> Result<[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES], StoreError> {
    let count = i64::try_from(members.len()).map_err(|_| recovery_unavailable())?;
    if !valid_recovery_count(count) {
        return Err(recovery_unavailable());
    }
    let mut hasher = Sha256::new();
    hasher.update(RECOVERY_MEMBERSHIP_ROOT_DOMAIN);
    hasher.update(incarnation);
    hasher.update(
        u64::try_from(count)
            .map_err(|_| recovery_unavailable())?
            .to_be_bytes(),
    );
    for member in members {
        hasher.update(member.request_id);
        hasher.update(
            u64::try_from(member.epoch)
                .map_err(|_| recovery_unavailable())?
                .to_be_bytes(),
        );
        hasher.update(member.tag);
    }
    Ok(hasher.finalize().into())
}

fn recovery_read_transaction(
    conn: &mut Connection,
) -> Result<rusqlite::Transaction<'_>, StoreError> {
    conn.transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|_| recovery_unavailable())
}

fn recovery_sqlite_limits() -> Result<[(Limit, i32); 9], StoreError> {
    let length = RECOVERY_REQUEST_MAX_BYTES
        .checked_add(RECOVERY_ROW_OVERHEAD_BYTES)
        .and_then(|length| i32::try_from(length).ok())
        .ok_or_else(recovery_unavailable)?;
    Ok([
        (Limit::SQLITE_LIMIT_LENGTH, length),
        (Limit::SQLITE_LIMIT_SQL_LENGTH, 16_384),
        (Limit::SQLITE_LIMIT_COLUMN, 16),
        (Limit::SQLITE_LIMIT_EXPR_DEPTH, 32),
        (Limit::SQLITE_LIMIT_VDBE_OP, 10_000),
        (Limit::SQLITE_LIMIT_COMPOUND_SELECT, 4),
        (Limit::SQLITE_LIMIT_FUNCTION_ARG, 16),
        (Limit::SQLITE_LIMIT_ATTACHED, 0),
        (Limit::SQLITE_LIMIT_WORKER_THREADS, 0),
    ])
}

fn configure_recovery_sqlite_limits(conn: &Connection) -> Result<(), StoreError> {
    for (limit, requested) in recovery_sqlite_limits()? {
        conn.set_limit(limit, requested)
            .map_err(|_| recovery_unavailable())?;
    }
    verify_recovery_sqlite_limits(conn)
}

fn verify_recovery_sqlite_limits(conn: &Connection) -> Result<(), StoreError> {
    for (limit, requested) in recovery_sqlite_limits()? {
        if conn.limit(limit).map_err(|_| recovery_unavailable())? != requested {
            return Err(recovery_unavailable());
        }
    }
    Ok(())
}

fn verify_recovery_profile(conn: &Connection) -> Result<(), StoreError> {
    verify_recovery_sqlite_limits(conn)?;
    let integer = |pragma: &str| -> Result<i64, StoreError> {
        conn.query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .map_err(|_| recovery_unavailable())
    };
    let text = |pragma: &str| -> Result<String, StoreError> {
        conn.query_row(&format!("PRAGMA {pragma}"), [], |row| row.get(0))
            .map_err(|_| recovery_unavailable())
    };
    if integer("page_size")?
        != i64::try_from(RECOVERY_PAGE_SIZE_BYTES).map_err(|_| recovery_unavailable())?
        || integer("max_page_count")? != RECOVERY_MAX_PAGE_COUNT
        || integer("cache_size")? != -JOURNAL_SQLITE_CACHE_KIB
        || integer("cache_spill")? != 0
        || integer("mmap_size")? != 0
        || integer("wal_autocheckpoint")? != RECOVERY_WAL_AUTOCHECKPOINT_PAGES
        || integer("journal_size_limit")?
            != i64::try_from(RECOVERY_WAL_MAX_BYTES).map_err(|_| recovery_unavailable())?
        || !text("journal_mode")?.eq_ignore_ascii_case("wal")
        || integer("synchronous")? != 3
        || integer("fullfsync")? != 1
        || integer("checkpoint_fullfsync")? != 1
        || integer("foreign_keys")? != 1
        || !text("locking_mode")?.eq_ignore_ascii_case("normal")
        || integer("temp_store")? != 2
        || integer("secure_delete")? != 1
    {
        return Err(recovery_unavailable());
    }
    Ok(())
}

fn recovery_metadata_table_sql(schema_version: i64) -> String {
    format!(
        r#"CREATE TABLE {RECOVERY_METADATA_TABLE} (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            schema_version INTEGER NOT NULL CHECK (schema_version = {schema_version}),
            journal_incarnation BLOB NOT NULL CHECK (
                typeof(journal_incarnation) = 'blob' AND length(journal_incarnation) = 32
            ),
            membership_count INTEGER NOT NULL CHECK (
                membership_count >= 0
                AND membership_count <= {FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES}
            ),
            membership_root BLOB NOT NULL CHECK (
                typeof(membership_root) = 'blob' AND length(membership_root) = 32
            ),
            membership_tag BLOB NOT NULL CHECK (
                typeof(membership_tag) = 'blob' AND length(membership_tag) = 32
            ),
            scope_commitment BLOB NOT NULL CHECK (
                typeof(scope_commitment) = 'blob' AND length(scope_commitment) = 32
            ),
            scope_tag BLOB NOT NULL CHECK (
                typeof(scope_tag) = 'blob' AND length(scope_tag) = 32
            ),
            key_check BLOB NOT NULL CHECK (
                typeof(key_check) = 'blob' AND length(key_check) = 32
            )
        ) STRICT"#
    )
}

fn recovery_table_sql() -> String {
    format!(
        r#"CREATE TABLE {RECOVERY_TABLE} (
            request_id BLOB PRIMARY KEY CHECK (
                typeof(request_id) = 'blob' AND length(request_id) = {FENCED_TRANSITION_REQUEST_ID_BYTES}
            ),
            history_epoch INTEGER NOT NULL CHECK (history_epoch > 0),
            integrity_tag BLOB NOT NULL CHECK (
                typeof(integrity_tag) = 'blob' AND length(integrity_tag) = 32
            ),
            prepared_request BLOB NOT NULL CHECK (
                typeof(prepared_request) = 'blob'
                AND length(prepared_request) > 0
                AND length(prepared_request) <= {RECOVERY_REQUEST_MAX_BYTES}
            )
        ) STRICT"#
    )
}

fn recovery_membership_index_sql() -> String {
    format!(
        "CREATE INDEX {RECOVERY_MEMBERSHIP_INDEX} \
         ON {RECOVERY_TABLE} (request_id, history_epoch, integrity_tag)"
    )
}

fn initialize_recovery_connection(
    conn: &mut Connection,
    key: &FencedTransitionV2RecoveryJournalKey,
    mode: JournalOpenMode,
    budget: &JournalSqliteProgressBudget,
) -> Result<(), StoreError> {
    with_journal_progress_budget_limit(
        conn,
        budget,
        RECOVERY_INITIALIZE_MAX_PROGRESS_CALLBACKS,
        |conn| initialize_recovery_schema_and_profile(conn, key, mode),
    )?;
    with_journal_progress_budget_limit(
        conn,
        budget,
        RECOVERY_OPERATION_MAX_PROGRESS_CALLBACKS,
        |conn| {
            let transaction = recovery_read_transaction(conn)?;
            verify_recovery_metadata(&transaction, key, None)?;
            verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
            transaction.commit().map_err(|_| recovery_unavailable())
        },
    )
}

fn initialize_recovery_schema_and_profile(
    conn: &mut Connection,
    key: &FencedTransitionV2RecoveryJournalKey,
    mode: JournalOpenMode,
) -> Result<(), StoreError> {
    let schema_version = key.1;
    conn.busy_timeout(RECOVERY_BUSY_TIMEOUT)
        .map_err(|_| recovery_unavailable())?;
    let application_id = journal_application_id(conn).map_err(|_| recovery_unavailable())?;
    let user_version = journal_user_version(conn).map_err(|_| recovery_unavailable())?;
    let object_count = recovery_schema_catalog_count(conn)?;
    let empty = application_id == 0 && user_version == 0 && object_count == 0;
    if !(empty
        || (application_id == RECOVERY_APPLICATION_ID
            && user_version == schema_version
            && object_count == RECOVERY_SCHEMA_OBJECT_COUNT))
    {
        return Err(recovery_unavailable());
    }
    if mode == JournalOpenMode::OpenExisting && empty {
        return Err(recovery_unavailable());
    }
    if application_id == RECOVERY_APPLICATION_ID {
        verify_recovery_schema(conn, key.1)?;
    }
    conn.execute_batch(&format!(
        "PRAGMA page_size = {RECOVERY_PAGE_SIZE_BYTES}; \
         PRAGMA max_page_count = {RECOVERY_MAX_PAGE_COUNT}; \
         PRAGMA cache_size = -{JOURNAL_SQLITE_CACHE_KIB}; \
         PRAGMA cache_spill = OFF; PRAGMA mmap_size = 0; \
         PRAGMA journal_mode = WAL; \
         PRAGMA wal_autocheckpoint = {RECOVERY_WAL_AUTOCHECKPOINT_PAGES}; \
         PRAGMA journal_size_limit = {RECOVERY_WAL_MAX_BYTES}; \
         PRAGMA synchronous = EXTRA; PRAGMA fullfsync = ON; \
         PRAGMA checkpoint_fullfsync = ON; PRAGMA foreign_keys = ON; \
         PRAGMA locking_mode = NORMAL; PRAGMA temp_store = MEMORY; \
         PRAGMA secure_delete = ON;"
    ))
    .map_err(|_| recovery_unavailable())?;
    verify_recovery_profile(conn)?;
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| recovery_unavailable())?;
    let application_id =
        journal_application_id(&transaction).map_err(|_| recovery_unavailable())?;
    let user_version = journal_user_version(&transaction).map_err(|_| recovery_unavailable())?;
    if application_id == 0 && user_version == 0 {
        if recovery_schema_catalog_count(&transaction)? != 0 {
            return Err(recovery_unavailable());
        }
        transaction
            .execute_batch(&format!(
                "{metadata}; {table}; {index}; \
                 PRAGMA application_id = {RECOVERY_APPLICATION_ID}; \
                 PRAGMA user_version = {schema_version};",
                metadata = recovery_metadata_table_sql(schema_version),
                table = recovery_table_sql(),
                index = recovery_membership_index_sql(),
            ))
            .map_err(|_| recovery_unavailable())?;
        let mut incarnation = [0_u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES];
        SysRng
            .try_fill_bytes(&mut incarnation)
            .map_err(|_| recovery_unavailable())?;
        let root = recovery_membership_root(&incarnation, &[])?;
        let tag = recovery_membership_tag(key, &incarnation, 0, &root)?;
        transaction
            .execute(
                &format!(
                    "INSERT INTO {RECOVERY_METADATA_TABLE} \
                     (singleton, schema_version, journal_incarnation, membership_count, \
                      membership_root, membership_tag, scope_commitment, scope_tag, key_check) \
                     VALUES (1, ?1, ?2, 0, ?3, ?4, ?5, ?6, ?7)"
                ),
                params![
                    schema_version,
                    incarnation.as_slice(),
                    root.as_slice(),
                    tag.as_slice(),
                    RECOVERY_UNBOUND_SCOPE.as_slice(),
                    recovery_scope_tag(key, &RECOVERY_UNBOUND_SCOPE).as_slice(),
                    recovery_key_check(key).as_slice(),
                ],
            )
            .map_err(|_| recovery_unavailable())?;
        // A freshly created journal has no rows, so its complete proof fits
        // the tight initialization budget. An existing journal is proved by
        // the caller under the full operation budget.
        verify_recovery_metadata(&transaction, key, None)?;
    } else if application_id != RECOVERY_APPLICATION_ID || user_version != schema_version {
        return Err(recovery_unavailable());
    }
    verify_sqlite_main_file_binding(&transaction).map_err(|_| recovery_unavailable())?;
    transaction.commit().map_err(|_| recovery_unavailable())
}

fn recovery_schema_catalog_count(conn: &Connection) -> Result<i64, StoreError> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT 1 FROM sqlite_schema LIMIT {RECOVERY_CATALOG_SCAN_LIMIT}"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut rows = statement.query([]).map_err(|_| recovery_unavailable())?;
    let mut count = 0_i64;
    while rows.next().map_err(|_| recovery_unavailable())?.is_some() {
        count = count.checked_add(1).ok_or_else(recovery_unavailable)?;
    }
    Ok(count)
}

/// Accept only the exact SDK catalog: both tables, the generated primary-key
/// index, and the covering membership index.
fn verify_recovery_schema(conn: &Connection, schema_version: i64) -> Result<(), StoreError> {
    if recovery_schema_catalog_count(conn)? != RECOVERY_SCHEMA_OBJECT_COUNT {
        return Err(recovery_unavailable());
    }
    let expected = [
        (
            "table",
            RECOVERY_METADATA_TABLE,
            RECOVERY_METADATA_TABLE,
            recovery_metadata_table_sql(schema_version),
        ),
        (
            "table",
            RECOVERY_TABLE,
            RECOVERY_TABLE,
            recovery_table_sql(),
        ),
        (
            "index",
            RECOVERY_PRIMARY_INDEX,
            RECOVERY_TABLE,
            String::new(),
        ),
        (
            "index",
            RECOVERY_MEMBERSHIP_INDEX,
            RECOVERY_TABLE,
            recovery_membership_index_sql(),
        ),
    ];
    for (expected_type, name, expected_table_name, expected_sql) in expected {
        let actual: Option<(String, String, Option<String>)> = conn
            .query_row(
                "SELECT type, tbl_name, sql FROM sqlite_schema WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| recovery_unavailable())?;
        let Some((object_type, table_name, actual_sql)) = actual else {
            return Err(recovery_unavailable());
        };
        let sql_matches = if expected_sql.is_empty() {
            actual_sql.is_none()
        } else {
            actual_sql.as_ref().is_some_and(|actual_sql| {
                canonical_schema_sql(actual_sql) == canonical_schema_sql(&expected_sql)
            })
        };
        if object_type != expected_type || table_name != expected_table_name || !sql_matches {
            return Err(recovery_unavailable());
        }
    }
    Ok(())
}

/// Authenticate the metadata row, the complete bounded member set, and the
/// optional expected scope in the caller's transaction.
fn verify_recovery_metadata(
    conn: &Connection,
    key: &FencedTransitionV2RecoveryJournalKey,
    expected_scope: Option<&[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>,
) -> Result<RecoveryMetadata, StoreError> {
    verify_recovery_metadata_with_members(conn, key, expected_scope).map(|(metadata, _)| metadata)
}

/// Return the same authenticated members when the caller also needs them.
/// The returned set belongs to the caller's current transaction only.
fn verify_recovery_metadata_with_members(
    conn: &Connection,
    key: &FencedTransitionV2RecoveryJournalKey,
    expected_scope: Option<&[u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES]>,
) -> Result<(RecoveryMetadata, Vec<RecoveryMember>), StoreError> {
    verify_recovery_profile(conn)?;
    if journal_application_id(conn).map_err(|_| recovery_unavailable())? != RECOVERY_APPLICATION_ID
        || journal_user_version(conn).map_err(|_| recovery_unavailable())? != key.1
    {
        return Err(recovery_unavailable());
    }
    verify_recovery_schema(conn, key.1)?;
    let mut statement = conn
        .prepare(&format!(
            "SELECT singleton, schema_version, key_check, journal_incarnation, \
                    membership_count, membership_root, membership_tag, \
                    scope_commitment, scope_tag \
             FROM {RECOVERY_METADATA_TABLE} LIMIT {RECOVERY_METADATA_SCAN_LIMIT}"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut rows = statement.query([]).map_err(|_| recovery_unavailable())?;
    let row = rows
        .next()
        .map_err(|_| recovery_unavailable())?
        .ok_or_else(recovery_unavailable)?;
    let ValueRef::Integer(singleton) = row.get_ref(0).map_err(|_| recovery_unavailable())? else {
        return Err(recovery_unavailable());
    };
    let ValueRef::Integer(schema_version) = row.get_ref(1).map_err(|_| recovery_unavailable())?
    else {
        return Err(recovery_unavailable());
    };
    let key_check: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(2).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    let incarnation: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(3).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    let ValueRef::Integer(count) = row.get_ref(4).map_err(|_| recovery_unavailable())? else {
        return Err(recovery_unavailable());
    };
    let root: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(5).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    let tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(6).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    let scope: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(7).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    let scope_tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
        fixed_blob(row.get_ref(8).map_err(|_| recovery_unavailable())?)
            .map_err(|_| recovery_unavailable())?;
    if rows.next().map_err(|_| recovery_unavailable())?.is_some()
        || singleton != 1
        || schema_version != key.1
        || !valid_recovery_count(count)
        || !bool::from(key_check.ct_eq(recovery_key_check(key).as_slice()))
        || !bool::from(scope_tag.ct_eq(recovery_scope_tag(key, &scope).as_slice()))
        || !bool::from(
            tag.ct_eq(recovery_membership_tag(key, &incarnation, count, &root)?.as_slice()),
        )
    {
        return Err(recovery_unavailable());
    }
    let members = scan_recovery_members(conn)?;
    if i64::try_from(members.len()).map_err(|_| recovery_unavailable())? != count
        || recovery_membership_root(&incarnation, &members)? != root
    {
        return Err(recovery_unavailable());
    }
    if expected_scope.is_some_and(|expected| !bool::from(expected.ct_eq(&scope))) {
        return Err(recovery_unavailable());
    }
    Ok((
        RecoveryMetadata {
            membership: RecoveryMembership {
                incarnation,
                count,
                root,
                tag,
            },
            scope,
        },
        members,
    ))
}

/// Scan the bounded authoritative member set in caller-ID order.
///
/// The covering membership index is the presence authority. Every index entry
/// is cross-checked against its table row by rowid, and independent bounded
/// table and primary-key scans must agree, so divergent storage fails closed
/// instead of becoming an absence decision. The scan never reads a retained
/// request body.
fn scan_recovery_members(conn: &Connection) -> Result<Vec<RecoveryMember>, StoreError> {
    let mut table_statement = conn
        .prepare(&format!(
            "SELECT request_id, history_epoch, integrity_tag \
             FROM {RECOVERY_TABLE} NOT INDEXED WHERE rowid = ?1"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut statement = conn
        .prepare(&format!(
            "SELECT request_id, history_epoch, integrity_tag, rowid \
             FROM {RECOVERY_TABLE} INDEXED BY {RECOVERY_MEMBERSHIP_INDEX} \
             ORDER BY request_id ASC LIMIT {RECOVERY_MEMBERSHIP_SCAN_LIMIT}"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut rows = statement.query([]).map_err(|_| recovery_unavailable())?;
    let mut members = Vec::new();
    let mut previous: Option<[u8; FENCED_TRANSITION_REQUEST_ID_BYTES]> = None;
    while let Some(row) = rows.next().map_err(|_| recovery_unavailable())? {
        if members.len() >= FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES {
            return Err(recovery_unavailable());
        }
        let request_id: [u8; FENCED_TRANSITION_REQUEST_ID_BYTES] =
            fixed_blob(row.get_ref(0).map_err(|_| recovery_unavailable())?)
                .map_err(|_| recovery_unavailable())?;
        let ValueRef::Integer(epoch) = row.get_ref(1).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        let tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
            fixed_blob(row.get_ref(2).map_err(|_| recovery_unavailable())?)
                .map_err(|_| recovery_unavailable())?;
        let ValueRef::Integer(rowid) = row.get_ref(3).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        if rowid <= 0 || epoch <= 0 || previous.is_some_and(|previous| previous >= request_id) {
            return Err(recovery_unavailable());
        }
        let table_entry: Option<(
            [u8; FENCED_TRANSITION_REQUEST_ID_BYTES],
            i64,
            [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        )> = table_statement
            .query_row(params![rowid], |table_row| {
                let ValueRef::Integer(epoch) = table_row.get_ref(1)? else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                Ok((
                    fixed_blob(table_row.get_ref(0)?)?,
                    epoch,
                    fixed_blob(table_row.get_ref(2)?)?,
                ))
            })
            .optional()
            .map_err(|_| recovery_unavailable())?;
        if table_entry != Some((request_id, epoch, tag)) {
            return Err(recovery_unavailable());
        }
        previous = Some(request_id);
        members.push(RecoveryMember {
            request_id,
            epoch,
            tag,
            rowid,
        });
    }
    drop(rows);
    if scan_recovery_table_count(conn)? != members.len()
        || !recovery_primary_index_matches(conn, &members)?
    {
        return Err(recovery_unavailable());
    }
    Ok(members)
}

fn scan_recovery_table_count(conn: &Connection) -> Result<usize, StoreError> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT rowid FROM {RECOVERY_TABLE} NOT INDEXED LIMIT {RECOVERY_MEMBERSHIP_SCAN_LIMIT}"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut rows = statement.query([]).map_err(|_| recovery_unavailable())?;
    let mut count = 0_usize;
    while let Some(row) = rows.next().map_err(|_| recovery_unavailable())? {
        let ValueRef::Integer(rowid) = row.get_ref(0).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        if rowid <= 0 || count >= FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES {
            return Err(recovery_unavailable());
        }
        count = count.checked_add(1).ok_or_else(recovery_unavailable)?;
    }
    Ok(count)
}

fn recovery_primary_index_matches(
    conn: &Connection,
    members: &[RecoveryMember],
) -> Result<bool, StoreError> {
    let mut statement = conn
        .prepare(&format!(
            "SELECT request_id, rowid FROM {RECOVERY_TABLE} \
             INDEXED BY {RECOVERY_PRIMARY_INDEX} \
             ORDER BY request_id ASC LIMIT {RECOVERY_MEMBERSHIP_SCAN_LIMIT}"
        ))
        .map_err(|_| recovery_unavailable())?;
    let mut rows = statement.query([]).map_err(|_| recovery_unavailable())?;
    let mut index = 0_usize;
    while let Some(row) = rows.next().map_err(|_| recovery_unavailable())? {
        let request_id: [u8; FENCED_TRANSITION_REQUEST_ID_BYTES] =
            fixed_blob(row.get_ref(0).map_err(|_| recovery_unavailable())?)
                .map_err(|_| recovery_unavailable())?;
        let ValueRef::Integer(rowid) = row.get_ref(1).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        let Some(member) = members.get(index) else {
            return Ok(false);
        };
        if member.request_id != request_id || member.rowid != rowid {
            return Ok(false);
        }
        index = index.checked_add(1).ok_or_else(recovery_unavailable)?;
    }
    Ok(index == members.len())
}

/// Recompute and publish the membership commitment after one mutation.
///
/// The update is a compare-and-set against the previously authenticated
/// commitment, and the recomputed member count must equal `expected_count`.
fn publish_recovery_membership(
    transaction: &rusqlite::Transaction<'_>,
    key: &FencedTransitionV2RecoveryJournalKey,
    previous: RecoveryMembership,
    expected_count: i64,
) -> Result<(), StoreError> {
    let members = scan_recovery_members(transaction)?;
    if i64::try_from(members.len()).map_err(|_| recovery_unavailable())? != expected_count {
        return Err(recovery_unavailable());
    }
    let root = recovery_membership_root(&previous.incarnation, &members)?;
    let tag = recovery_membership_tag(key, &previous.incarnation, expected_count, &root)?;
    let changed = transaction
        .execute(
            &format!(
                "UPDATE {RECOVERY_METADATA_TABLE} \
                 SET membership_count = ?1, membership_root = ?2, membership_tag = ?3 \
                 WHERE singleton = 1 AND membership_count = ?4 AND membership_root = ?5 \
                   AND membership_tag = ?6"
            ),
            params![
                expected_count,
                root.as_slice(),
                tag.as_slice(),
                previous.count,
                previous.root.as_slice(),
                previous.tag.as_slice(),
            ],
        )
        .map_err(|_| recovery_unavailable())?;
    if changed != 1 {
        return Err(recovery_unavailable());
    }
    Ok(())
}

/// Read and authenticate the exact row for `request_id`.
///
/// Callers invoke this only after `verify_recovery_metadata` authenticated the
/// complete covering index in the same transaction; that index is the
/// presence authority and the table is dereferenced by its rowid.
fn read_recovery_entry(
    conn: &Connection,
    key: &FencedTransitionV2RecoveryJournalKey,
    request_id: FencedTransitionRequestId,
) -> Result<Option<FencedTransitionV2Request>, StoreError> {
    let (rowid, indexed_epoch, indexed_tag) = {
        let mut statement = conn
            .prepare(&format!(
                "SELECT rowid, history_epoch, integrity_tag FROM {RECOVERY_TABLE} \
                 INDEXED BY {RECOVERY_MEMBERSHIP_INDEX} WHERE request_id = ?1 LIMIT 2"
            ))
            .map_err(|_| recovery_unavailable())?;
        let mut rows = statement
            .query(params![request_id.as_bytes().as_slice()])
            .map_err(|_| recovery_unavailable())?;
        let Some(row) = rows.next().map_err(|_| recovery_unavailable())? else {
            return Ok(None);
        };
        let ValueRef::Integer(rowid) = row.get_ref(0).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        let ValueRef::Integer(epoch) = row.get_ref(1).map_err(|_| recovery_unavailable())? else {
            return Err(recovery_unavailable());
        };
        let tag: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES] =
            fixed_blob(row.get_ref(2).map_err(|_| recovery_unavailable())?)
                .map_err(|_| recovery_unavailable())?;
        if rowid <= 0 || epoch <= 0 || rows.next().map_err(|_| recovery_unavailable())?.is_some() {
            return Err(recovery_unavailable());
        }
        (rowid, epoch, tag)
    };
    let row: Option<(
        i64,
        [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
        Zeroizing<Vec<u8>>,
    )> = conn
        .query_row(
            &format!(
                "SELECT history_epoch, integrity_tag, prepared_request FROM {RECOVERY_TABLE} \
                 NOT INDEXED WHERE rowid = ?1 AND request_id = ?2"
            ),
            params![rowid, request_id.as_bytes().as_slice()],
            |row| {
                let ValueRef::Integer(epoch) = row.get_ref(0)? else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                let ValueRef::Blob(canonical) = row.get_ref(2)? else {
                    return Err(rusqlite::Error::InvalidQuery);
                };
                if canonical.is_empty() || canonical.len() > RECOVERY_REQUEST_MAX_BYTES {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                Ok((
                    epoch,
                    fixed_blob(row.get_ref(1)?)?,
                    Zeroizing::new(canonical.to_vec()),
                ))
            },
        )
        .optional()
        .map_err(|_| recovery_unavailable())?;
    let Some((epoch, tag, canonical)) = row else {
        return Err(recovery_unavailable());
    };
    if epoch != indexed_epoch
        || !bool::from(tag.ct_eq(&indexed_tag))
        || !bool::from(
            recovery_entry_tag(key, request_id, epoch, &canonical)?
                .as_slice()
                .ct_eq(&tag),
        )
    {
        return Err(recovery_unavailable());
    }
    let request = decode_recovery_request(&canonical)?;
    if recovery_epoch(request.request_id().epoch())? != epoch {
        return Err(recovery_unavailable());
    }
    Ok(Some(request))
}

#[cfg(test)]
mod tests {
    use std::{path::PathBuf, time::Duration};

    use bytes::Bytes;
    use opc_types::{NetworkFunctionKind, TenantId, Timestamp};

    use super::*;
    use crate::{
        FenceToken, FencedTransitionLease, FencedTransitionMutation, FencedTransitionV2CallerNonce,
        Generation, LeaseGuard, OwnerId, PreparedFencedTransitionJournal,
        PreparedFencedTransitionJournalKey, SessionKey, SessionKeyType, StableId,
    };

    struct RecoveryFixture {
        _directory: tempfile::TempDir,
        path: PathBuf,
        key: [u8; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
    }

    impl RecoveryFixture {
        fn new(fill: u8) -> Self {
            let directory = tempfile::tempdir().expect("recovery journal directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                    .expect("private recovery journal directory");
            }
            let path = directory.path().join("recovery.sqlite3");
            Self {
                _directory: directory,
                path,
                key: [fill; FENCED_TRANSITION_V2_RECOVERY_JOURNAL_KEY_BYTES],
            }
        }

        fn journal_key(&self) -> FencedTransitionV2RecoveryJournalKey {
            FencedTransitionV2RecoveryJournalKey::from_bytes(self.key)
        }

        fn create(&self) -> FencedTransitionV2RecoveryJournal {
            FencedTransitionV2RecoveryJournal::create_new(&self.path, self.journal_key())
                .expect("provision recovery journal")
        }

        fn reopen(&self) -> Result<FencedTransitionV2RecoveryJournal, StoreError> {
            FencedTransitionV2RecoveryJournal::open_existing(&self.path, self.journal_key())
        }

        fn bound_key(&self) -> FencedTransitionV2RecoveryJournalKey {
            self.journal_key()
                .bind_to_checked_path(&self.path)
                .expect("bind recovery fixture key")
        }

        fn raw(&self) -> Connection {
            Connection::open(&self.path).expect("open raw recovery journal")
        }
    }

    const SCOPE: [u8; 32] = [0x5c; 32];

    fn request_id(ordinal: u64) -> FencedTransitionRequestId {
        let mut bytes = [0x11_u8; FENCED_TRANSITION_REQUEST_ID_BYTES];
        bytes[8..].copy_from_slice(&ordinal.to_be_bytes());
        FencedTransitionRequestId::from_bytes(bytes)
    }

    fn sealed(epoch: u64, nonce: u8) -> FencedTransitionV2Request {
        let key = SessionKey {
            tenant: TenantId::from_static("recovery-journal-test"),
            nf_kind: NetworkFunctionKind::smf(),
            key_type: SessionKeyType::PduSession,
            stable_id: StableId::new(Bytes::from_static(b"recovery-journal-test-id"))
                .expect("stable ID"),
        };
        let owner = OwnerId::new("recovery-journal-test-owner").expect("owner");
        let acquired_at = Timestamp::from_offset_datetime(
            time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(10),
        );
        let expires_at = Timestamp::from_offset_datetime(
            time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(70),
        );
        let guard = LeaseGuard::new(key, owner, FenceToken::new(9), acquired_at, expires_at, 1);
        FencedTransitionV2Request::new(
            FencedTransitionV2HistoryEpoch::new(epoch).expect("history epoch"),
            FencedTransitionV2CallerNonce::from_bytes([nonce; 16]),
            FencedTransitionLease::renew(guard, Duration::from_secs(30)).expect("renewal"),
            FencedTransitionMutation::delete(Generation::new(1)),
        )
        .expect("sealed-shape V2 request")
    }

    fn assert_unavailable<T>(result: Result<T, StoreError>) {
        assert!(matches!(
            result,
            Err(StoreError::FencedTransitionRecoveryJournalUnavailable)
        ));
    }

    fn admissions(journal: &FencedTransitionV2RecoveryJournal) -> [usize; 2] {
        [ScopeWorkClass::Normal, ScopeWorkClass::Emergency]
            .map(|class| journal.operation_admissions_for_test(class))
    }

    async fn marked_operation(
        journal: FencedTransitionV2RecoveryJournal,
        marker: u8,
        order: Arc<Mutex<Vec<u8>>>,
    ) -> Result<(), StoreError> {
        journal
            .with_connection(false, move |conn, _| {
                assert_eq!(
                    conn.query_row("SELECT 1", [], |row| row.get::<_, u8>(0))
                        .expect("real connection operation"),
                    1,
                );
                order.lock().expect("operation order").push(marker);
                Ok(())
            })
            .await
    }

    #[tokio::test]
    async fn recovery_journal_urgent_view_precedes_queued_ordinary_connection_work() {
        let fixture = RecoveryFixture::new(0x21);
        let journal = fixture.create();
        assert_eq!(journal.operation_class, ScopeWorkClass::Normal);
        let urgent = journal.with_operation_class(ScopeWorkClass::Emergency);
        let running = journal.hold_operation_for_test().await.expect("hold gate");
        let before = admissions(&journal);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut first = Box::pin(marked_operation(journal.clone(), 1, Arc::clone(&order)));
        let mut second = Box::pin(marked_operation(journal.clone(), 2, Arc::clone(&order)));
        let mut urgent = Box::pin(marked_operation(urgent, 3, Arc::clone(&order)));
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut second).is_pending());
        assert!(futures_util::poll!(&mut urgent).is_pending());
        drop(running);
        assert!(futures_util::poll!(&mut first).is_pending());
        urgent.await.expect("urgent connection operation");
        assert_eq!(admissions(&journal), [before[0], before[1] + 1]);
        first.await.expect("first ordinary connection operation");
        second.await.expect("second ordinary connection operation");
        assert_eq!(*order.lock().expect("order"), [3, 1, 2]);
        assert_eq!(admissions(&journal), [before[0] + 2, before[1] + 1]);
    }

    #[tokio::test]
    async fn recovery_journal_views_use_every_rank_for_real_connection_operations() {
        let fixture = RecoveryFixture::new(0x21);
        let journal = fixture.create();
        let held = journal.hold_operation_for_test().await.expect("hold gate");
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut classes = ScopeWorkClass::ALL;
        classes.sort_by_key(|class| class.priority_rank());
        let mut waiting = Vec::new();
        for class in classes.into_iter().rev() {
            let mut operation = Box::pin(marked_operation(
                journal.with_operation_class(class),
                class.into(),
                Arc::clone(&order),
            ));
            assert!(futures_util::poll!(&mut operation).is_pending());
            waiting.push(operation);
        }
        drop(held);
        while let Some(next) = waiting.pop() {
            for operation in &mut waiting {
                assert!(futures_util::poll!(operation.as_mut()).is_pending());
            }
            next.await.expect("next real connection operation by rank");
        }
        assert_eq!(*order.lock().expect("order"), classes.map(u8::from));
        for class in classes {
            assert_eq!(
                journal.operation_admissions_for_test(class),
                1 + usize::from(class == ScopeWorkClass::Normal),
            );
        }
    }

    #[tokio::test]
    async fn recovery_journal_cancelled_waiters_never_start_connection_work() {
        for class in ScopeWorkClass::ALL {
            let fixture = RecoveryFixture::new(0x21);
            let journal = fixture.create();
            let running = journal.hold_operation_for_test().await.expect("hold gate");
            let before = admissions(&journal);
            let order = Arc::new(Mutex::new(Vec::new()));
            let mut cancelled = Box::pin(marked_operation(
                journal.with_operation_class(class),
                1,
                Arc::clone(&order),
            ));
            let mut survivor = Box::pin(marked_operation(journal.clone(), 2, Arc::clone(&order)));
            assert!(futures_util::poll!(&mut cancelled).is_pending());
            assert!(futures_util::poll!(&mut survivor).is_pending());
            drop(cancelled);
            drop(running);
            survivor.await.expect("surviving connection operation");
            assert_eq!(*order.lock().expect("order"), [2]);
            assert_eq!(admissions(&journal), [before[0] + 1, before[1]]);
        }
    }

    #[tokio::test]
    async fn recovery_journal_cancelled_running_caller_retains_the_permit() {
        let fixture = RecoveryFixture::new(0x21);
        let journal = fixture.create();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let order = Arc::new(Mutex::new(Vec::new()));
        let running_order = Arc::clone(&order);
        let mut running = Box::pin(journal.with_connection(false, move |_, _| {
            entered_tx.send(()).expect("report blocking admission");
            release_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("release blocking operation");
            running_order.lock().expect("order").push(1);
            Ok(())
        }));
        assert!(futures_util::poll!(&mut running).is_pending());
        entered_rx.await.expect("blocking operation entered");
        drop(running);
        let mut urgent = Box::pin(marked_operation(
            journal.with_operation_class(ScopeWorkClass::Emergency),
            2,
            Arc::clone(&order),
        ));
        assert!(futures_util::poll!(&mut urgent).is_pending());
        assert_eq!(admissions(&journal), [1, 0]);
        release_tx.send(()).expect("finish blocking operation");
        urgent
            .await
            .expect("urgent work follows completed blocking work");
        assert_eq!(*order.lock().expect("order"), [1, 2]);
        assert_eq!(admissions(&journal), [1, 1]);
    }

    #[tokio::test]
    async fn recovery_journal_round_trips_exact_rows_across_reopen_and_removal() {
        let fixture = RecoveryFixture::new(0x21);
        let journal = fixture.create();
        journal.ensure_scope(SCOPE).await.expect("bind scope");
        let first = sealed(3, 0x31);
        journal
            .insert(SCOPE, request_id(1), &first)
            .await
            .expect("durable create-only insert");
        assert_eq!(
            journal.insert(SCOPE, request_id(1), &sealed(3, 0x32)).await,
            Err(StoreError::FencedTransitionRequestConflict),
            "a retained caller ID is never rebound"
        );
        assert_eq!(
            journal.ensure_absent(SCOPE, request_id(1)).await,
            Err(StoreError::FencedTransitionRequestConflict)
        );
        drop(journal);

        let journal = fixture.reopen().expect("reopen existing journal");
        journal.ensure_scope(SCOPE).await.expect("same scope");
        let stored = journal
            .lookup(SCOPE, request_id(1))
            .await
            .expect("lookup")
            .expect("row survives reopen");
        assert!(stored.matches(&first), "the exact sealed request survives");
        assert_eq!(journal.live_entries(SCOPE).await.expect("count"), 1);
        assert_eq!(
            journal
                .remove_if_exact(SCOPE, request_id(1), &sealed(3, 0x32))
                .await,
            Ok(false),
            "a different body can never remove the retained row"
        );
        assert_eq!(
            journal.remove_if_exact(SCOPE, request_id(1), &first).await,
            Ok(true)
        );
        assert_eq!(
            journal.remove_if_exact(SCOPE, request_id(1), &first).await,
            Ok(false),
            "removal is exactly once"
        );
        assert!(journal
            .lookup(SCOPE, request_id(1))
            .await
            .expect("lookup")
            .is_none());
        assert_eq!(journal.live_entries(SCOPE).await.expect("count"), 0);
        journal
            .insert(SCOPE, request_id(1), &sealed(4, 0x33))
            .await
            .expect("a removed caller ID may name a new transition");
        drop(journal);
        let journal = fixture.reopen().expect("reopen after reuse");
        assert!(journal
            .lookup(SCOPE, request_id(1))
            .await
            .expect("lookup")
            .is_some_and(|stored| stored.matches(&sealed(4, 0x33))));
    }

    #[tokio::test]
    async fn recovery_journal_binds_one_scope_and_fails_closed_for_another() {
        let fixture = RecoveryFixture::new(0x22);
        let journal = fixture.create();
        assert_unavailable(journal.lookup(SCOPE, request_id(1)).await);
        assert_unavailable(journal.ensure_scope(RECOVERY_UNBOUND_SCOPE).await);
        journal.ensure_scope(SCOPE).await.expect("bind first scope");
        journal
            .insert(SCOPE, request_id(1), &sealed(1, 0x41))
            .await
            .expect("insert");
        let other = [0x5d; 32];
        assert_unavailable(journal.ensure_scope(other).await);
        assert_unavailable(journal.lookup(other, request_id(1)).await);
        assert_unavailable(journal.ensure_absent(other, request_id(2)).await);
        assert_unavailable(journal.insert(other, request_id(2), &sealed(1, 0x42)).await);
        drop(journal);
        let journal = fixture.reopen().expect("reopen");
        assert_unavailable(journal.ensure_scope(other).await);
        journal
            .ensure_scope(SCOPE)
            .await
            .expect("original scope persists");
        assert!(journal
            .lookup(SCOPE, request_id(1))
            .await
            .expect("lookup")
            .is_some());
    }

    #[tokio::test]
    async fn recovery_journal_provisioning_and_foreign_state_fail_closed() {
        let fixture = RecoveryFixture::new(0x23);
        assert_unavailable(fixture.reopen());
        assert!(!fixture.path.exists(), "open_existing never creates a leaf");
        drop(fixture.create());
        assert_unavailable(FencedTransitionV2RecoveryJournal::create_new(
            &fixture.path,
            fixture.journal_key(),
        ));
        assert_unavailable(FencedTransitionV2RecoveryJournal::open_existing(
            &fixture.path,
            FencedTransitionV2RecoveryJournalKey::from_bytes([0x24; 32]),
        ));
        let v1_path = fixture.path.with_file_name("prepared-v1.sqlite3");
        drop(
            PreparedFencedTransitionJournal::create_new(
                &v1_path,
                PreparedFencedTransitionJournalKey::from_bytes(fixture.key),
            )
            .expect("provision a V1 journal"),
        );
        assert_unavailable(FencedTransitionV2RecoveryJournal::open_existing(
            &v1_path,
            fixture.journal_key(),
        ));
        assert!(
            PreparedFencedTransitionJournal::open_existing(
                &fixture.path,
                PreparedFencedTransitionJournalKey::from_bytes(fixture.key),
            )
            .is_err(),
            "a recovery journal is never readable as a V1 journal"
        );
    }

    #[tokio::test]
    async fn recovery_journal_detects_offline_row_deletion_addition_and_substitution() {
        let fixture = RecoveryFixture::new(0x25);
        let journal = fixture.create();
        journal.ensure_scope(SCOPE).await.expect("bind scope");
        journal
            .insert(SCOPE, request_id(1), &sealed(1, 0x51))
            .await
            .expect("insert first");
        journal
            .insert(SCOPE, request_id(2), &sealed(1, 0x52))
            .await
            .expect("insert second");
        drop(journal);

        // Substituting one authenticated row under another caller ID keeps
        // every tag well formed, but breaks the row and membership proofs.
        {
            let raw = fixture.raw();
            raw.execute(
                &format!(
                    "UPDATE {RECOVERY_TABLE} SET prepared_request = \
                     (SELECT prepared_request FROM {RECOVERY_TABLE} WHERE request_id = ?1), \
                     integrity_tag = (SELECT integrity_tag FROM {RECOVERY_TABLE} WHERE request_id = ?1) \
                     WHERE request_id = ?2"
                ),
                params![request_id(1).as_bytes(), request_id(2).as_bytes()],
            )
            .expect("substitute an authenticated row");
        }
        assert_unavailable(fixture.reopen());

        let fixture = RecoveryFixture::new(0x26);
        let journal = fixture.create();
        journal.ensure_scope(SCOPE).await.expect("bind scope");
        journal
            .insert(SCOPE, request_id(1), &sealed(1, 0x53))
            .await
            .expect("insert");
        drop(journal);
        fixture
            .raw()
            .execute(&format!("DELETE FROM {RECOVERY_TABLE}"), [])
            .expect("delete the row offline");
        assert_unavailable(fixture.reopen());

        let fixture = RecoveryFixture::new(0x27);
        drop(fixture.create());
        let row = sealed(1, 0x54);
        let canonical = canonical_recovery_request(&row).expect("canonical row");
        let tag = recovery_entry_tag(&fixture.bound_key(), request_id(9), 1, &canonical)
            .expect("row tag");
        fixture
            .raw()
            .execute(
                &format!(
                    "INSERT INTO {RECOVERY_TABLE} \
                     (request_id, history_epoch, integrity_tag, prepared_request) \
                     VALUES (?1, 1, ?2, ?3)"
                ),
                params![
                    request_id(9).as_bytes(),
                    tag.as_slice(),
                    canonical.as_slice()
                ],
            )
            .expect("add a validly tagged row outside the membership proof");
        assert_unavailable(fixture.reopen());
    }

    #[tokio::test]
    async fn recovery_journal_admission_fence_is_exact_and_not_absorbing() {
        let fixture = RecoveryFixture::new(0x28);
        drop(fixture.create());
        let key = fixture.bound_key();
        let row = sealed(2, 0x61);
        let canonical = canonical_recovery_request(&row).expect("canonical row");
        {
            let mut raw = fixture.raw();
            let transaction = raw.transaction().expect("capacity transaction");
            let incarnation: [u8; 32] = transaction
                .query_row(
                    &format!("SELECT journal_incarnation FROM {RECOVERY_METADATA_TABLE}"),
                    [],
                    |row| fixed_blob(row.get_ref(0)?),
                )
                .expect("read incarnation");
            let mut members = Vec::with_capacity(FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES);
            for ordinal in 1..=FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES as u64 {
                let id = request_id(ordinal);
                let tag = recovery_entry_tag(&key, id, 2, &canonical).expect("row tag");
                transaction
                    .execute(
                        &format!(
                            "INSERT INTO {RECOVERY_TABLE} \
                             (request_id, history_epoch, integrity_tag, prepared_request) \
                             VALUES (?1, 2, ?2, ?3)"
                        ),
                        params![id.as_bytes(), tag.as_slice(), canonical.as_slice()],
                    )
                    .expect("capacity row");
                members.push(RecoveryMember {
                    request_id: *id.as_bytes(),
                    epoch: 2,
                    tag: *tag,
                    rowid: 1,
                });
            }
            let count = i64::try_from(members.len()).expect("capacity count");
            let root = recovery_membership_root(&incarnation, &members).expect("capacity root");
            let tag = recovery_membership_tag(&key, &incarnation, count, &root).expect("tag");
            transaction
                .execute(
                    &format!(
                        "UPDATE {RECOVERY_METADATA_TABLE} SET membership_count = ?1, \
                         membership_root = ?2, membership_tag = ?3, scope_commitment = ?4, \
                         scope_tag = ?5"
                    ),
                    params![
                        count,
                        root.as_slice(),
                        tag.as_slice(),
                        SCOPE.as_slice(),
                        recovery_scope_tag(&key, &SCOPE).as_slice(),
                    ],
                )
                .expect("publish capacity membership");
            transaction.commit().expect("commit capacity fixture");
        }

        let journal = fixture.reopen().expect("reopen a journal at its fence");
        assert_eq!(
            journal.live_entries(SCOPE).await.expect("count"),
            FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES
        );
        let overflow = request_id(u64::MAX);
        assert_eq!(
            journal.ensure_absent(SCOPE, overflow).await,
            Err(StoreError::FencedTransitionHistoryFull)
        );
        assert_eq!(
            journal.insert(SCOPE, overflow, &sealed(2, 0x62)).await,
            Err(StoreError::FencedTransitionHistoryFull),
            "one over the admission fence is rejected without a row"
        );
        assert_eq!(
            journal.insert(SCOPE, request_id(1), &sealed(2, 0x62)).await,
            Err(StoreError::FencedTransitionRequestConflict),
            "a retained row keeps conflict precedence at the fence"
        );
        assert!(
            journal
                .inner
                .progress_budget
                .observed_callbacks()
                .saturating_mul(2)
                < RECOVERY_OPERATION_MAX_PROGRESS_CALLBACKS,
            "a complete proof at the fence stays well inside the operation budget"
        );
        assert_eq!(
            journal.remove_if_exact(SCOPE, request_id(7), &row).await,
            Ok(true),
            "a resolved row is removable at the fence"
        );
        journal
            .insert(SCOPE, overflow, &sealed(2, 0x62))
            .await
            .expect("removing one resolved row readmits exactly one new ID");
        assert_eq!(
            journal
                .insert(SCOPE, request_id(u64::MAX - 1), &sealed(2, 0x63))
                .await,
            Err(StoreError::FencedTransitionHistoryFull)
        );
        assert_eq!(
            journal
                .remove_retired_through(
                    SCOPE,
                    FencedTransitionV2HistoryEpoch::new(2).expect("floor"),
                    RECOVERY_JOURNAL_MAX_PAGE_ENTRIES,
                )
                .await,
            Ok(RECOVERY_JOURNAL_MAX_PAGE_ENTRIES),
            "retired-floor removal is bounded per call"
        );
        assert_eq!(
            journal.live_entries(SCOPE).await.expect("count"),
            FENCED_TRANSITION_V2_RECOVERY_JOURNAL_MAX_ENTRIES - RECOVERY_JOURNAL_MAX_PAGE_ENTRIES
        );
    }

    #[tokio::test]
    async fn recovery_journal_retired_floor_and_pages_are_bounded_and_ordered() {
        let fixture = RecoveryFixture::new(0x29);
        let journal = fixture.create();
        journal.ensure_scope(SCOPE).await.expect("bind scope");
        for (ordinal, epoch) in [(5_u64, 3_u64), (1, 1), (4, 2), (2, 2), (3, 1)] {
            journal
                .insert(SCOPE, request_id(ordinal), &sealed(epoch, ordinal as u8))
                .await
                .expect("insert");
        }
        let page = journal
            .page_after(SCOPE, None, 2)
            .await
            .expect("first page");
        assert_eq!(
            page.iter()
                .map(|entry| entry.request_id)
                .collect::<Vec<_>>(),
            vec![request_id(1), request_id(2)]
        );
        let page = journal
            .page_after(SCOPE, Some(request_id(2)), 256)
            .await
            .expect("next page");
        assert_eq!(
            page.iter()
                .map(|entry| (entry.request_id, entry.history_epoch.get()))
                .collect::<Vec<_>>(),
            vec![(request_id(3), 1), (request_id(4), 2), (request_id(5), 3)]
        );
        assert_unavailable(journal.page_after(SCOPE, None, 0).await);
        assert_unavailable(
            journal
                .page_after(SCOPE, None, RECOVERY_JOURNAL_MAX_PAGE_ENTRIES + 1)
                .await,
        );
        assert_eq!(
            journal
                .remove_retired_through(
                    SCOPE,
                    FencedTransitionV2HistoryEpoch::new(2).expect("floor"),
                    RECOVERY_JOURNAL_MAX_PAGE_ENTRIES,
                )
                .await,
            Ok(4),
            "only rows at or below the retired floor are removed"
        );
        let remaining = journal.page_after(SCOPE, None, 256).await.expect("page");
        assert_eq!(
            remaining
                .iter()
                .map(|entry| entry.request_id)
                .collect::<Vec<_>>(),
            vec![request_id(5)]
        );
        assert_eq!(
            journal
                .remove_retired_through(
                    SCOPE,
                    FencedTransitionV2HistoryEpoch::new(2).expect("floor"),
                    RECOVERY_JOURNAL_MAX_PAGE_ENTRIES,
                )
                .await,
            Ok(0)
        );
    }
}
