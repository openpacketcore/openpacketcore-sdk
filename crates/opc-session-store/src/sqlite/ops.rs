use opc_key::Zeroizing;
use opc_types::Timestamp;
use rand::{rngs::SysRng, TryRng};
use rusqlite::{named_params, params, types::ValueRef, Connection, OptionalExtension, Row};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::{
    backend::{CompareAndSet, CompareAndSetResult},
    capability::BackendCapabilities,
    error::StoreError,
    lease::LeaseGuard,
    model::{
        FenceToken, Generation, OwnerId, SessionKey, SessionKeyType, StateClass, StateType,
        OWNER_ID_MAX_BYTES, SESSION_KEY_TYPE_MAX_BYTES, STATE_TYPE_MAX_BYTES,
    },
    record::{EncryptedSessionPayload, SessionPayloadEncoding, StoredSessionRecord},
    restore::{
        restore_record_retained_bytes_from_lengths, RestoreScanCursor, RestoreScanPage,
        RestoreScanRequest, RestoreScanScope, RESTORE_SCAN_MAX_EXAMINED_METADATA_BYTES,
        RESTORE_SCAN_MAX_EXAMINED_ROWS_PER_PAGE, RESTORE_SCAN_MAX_PAGE_RETAINED_BYTES,
        RESTORE_SCAN_MAX_SQLITE_VM_STEPS, RESTORE_SCAN_MAX_SQLITE_WORK_MILLIS,
    },
    ttl::{checked_session_deadline, validate_stored_record_expiry_at},
};

use super::{RestoreScanValidationProfile, SqliteWorkDeadline};

const RESTORE_SCAN_SQLITE_PROGRESS_INTERVAL: i32 = 1_000;
const RESTORE_SCAN_TENANT_MAX_BYTES: usize = 128;
const RESTORE_SCAN_NF_KIND_MAX_BYTES: usize = 64;
type RestoreScanState = ([u8; 16], u64, Zeroizing<[u8; 32]>);

const RESTORE_SCAN_FIRST_PAGE_SQL: &str = r#"
    SELECT tenant, nf_kind, key_type, stable_id, generation, owner, fence,
           state_class, state_type, expires_at, length(payload), encoding
    FROM session_records
    WHERE expires_at IS NULL OR expires_at > :snapshot_time
    ORDER BY tenant ASC, nf_kind ASC, key_type ASC, stable_id ASC
    LIMIT :query_limit
"#;

const RESTORE_SCAN_SEEK_PAGE_SQL: &str = r#"
    SELECT tenant, nf_kind, key_type, stable_id, generation, owner, fence,
           state_class, state_type, expires_at, length(payload), encoding
    FROM session_records
    WHERE (tenant, nf_kind, key_type, stable_id)
              > (:seek_tenant, :seek_nf_kind, :seek_key_type, :seek_stable_id)
      AND (expires_at IS NULL OR expires_at > :snapshot_time)
    ORDER BY tenant ASC, nf_kind ASC, key_type ASC, stable_id ASC
    LIMIT :query_limit
"#;

const RESTORE_SCAN_PAYLOAD_SQL: &str = r#"
    SELECT payload
    FROM session_records
    WHERE tenant = ?1 AND nf_kind = ?2 AND key_type = ?3 AND stable_id = ?4
"#;

pub(super) struct RestoreScanProgressGuard<'a> {
    connection: &'a mut Connection,
    operation_interrupted: Arc<AtomicBool>,
}

impl std::ops::Deref for RestoreScanProgressGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        self.connection
    }
}

impl RestoreScanProgressGuard<'_> {
    pub(super) fn classify_result<T>(
        &self,
        result: Result<T, StoreError>,
        profile: RestoreScanValidationProfile,
    ) -> Result<T, StoreError> {
        match result {
            Err(StoreError::RestoreScanWorkBudgetExceeded)
                if self.operation_interrupted.load(Ordering::Acquire) =>
            {
                Err(profile.operation_deadline_error())
            }
            result => result,
        }
    }
}

// Registration/removal can fail only for a borrowed raw SQLite handle. The
// restore worker opens an owning connection and retains it through this guard.
impl Drop for RestoreScanProgressGuard<'_> {
    fn drop(&mut self) {
        self.connection
            .progress_handler(0, None::<fn() -> bool>)
            .expect("restore scan owns its SQLite connection");
    }
}

fn restore_scan_sqlite_error(error: rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.code == rusqlite::ErrorCode::OperationInterrupted =>
        {
            StoreError::RestoreScanWorkBudgetExceeded
        }
        _ => StoreError::BackendUnavailable("session restore scan failed".into()),
    }
}

fn restore_scan_callback_limit_reached(previous_callbacks: usize, max_callbacks: usize) -> bool {
    previous_callbacks.saturating_add(1) >= max_callbacks
}

pub(super) fn install_restore_scan_progress_budget(
    conn: &mut Connection,
    cancellation: Arc<AtomicBool>,
    operation_deadline: SqliteWorkDeadline,
) -> RestoreScanProgressGuard<'_> {
    let callbacks = Arc::new(AtomicUsize::new(0));
    let callback_count = Arc::clone(&callbacks);
    let operation_interrupted = Arc::new(AtomicBool::new(false));
    let callback_interrupted = Arc::clone(&operation_interrupted);
    let started = std::time::Instant::now();
    // The configured interval is a small positive compile-time constant.
    let progress_interval = RESTORE_SCAN_SQLITE_PROGRESS_INTERVAL as usize;
    let max_callbacks = (RESTORE_SCAN_MAX_SQLITE_VM_STEPS / progress_interval).max(1);
    // This is an independent wall-clock resource cap on one SQLite query,
    // not the caller's async budget. Preserve it even with paused Tokio time.
    let sqlite_deadline =
        started.checked_add(Duration::from_millis(RESTORE_SCAN_MAX_SQLITE_WORK_MILLIS));
    conn.progress_handler(
        RESTORE_SCAN_SQLITE_PROGRESS_INTERVAL,
        Some(move || {
            // Keep the reason observed by SQLite. A caller deadline expiring
            // later must never relabel exhausted query work as retryable.
            if restore_scan_callback_limit_reached(
                callback_count.fetch_add(1, Ordering::Relaxed),
                max_callbacks,
            ) || sqlite_deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline)
            {
                return true;
            }
            if cancellation.load(Ordering::Acquire) || operation_deadline.is_elapsed() {
                callback_interrupted.store(true, Ordering::Release);
                return true;
            }
            false
        }),
    )
    .expect("restore scan owns its SQLite connection");
    RestoreScanProgressGuard {
        connection: conn,
        operation_interrupted,
    }
}

pub(crate) fn persisted_owner_id(value: String) -> Result<OwnerId, StoreError> {
    OwnerId::new(value)
        .map_err(|_| StoreError::Serialization("persisted session owner is invalid".to_string()))
}

pub(crate) fn persisted_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::Serialization("persisted session integer is negative".to_string()))
}

pub(crate) fn persisted_session_key(
    tenant_str: String,
    nf_kind_str: String,
    key_type_str: String,
    stable_id: Vec<u8>,
) -> Result<SessionKey, StoreError> {
    let tenant = opc_types::TenantId::new(tenant_str)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let nf_kind = opc_types::NetworkFunctionKind::new(nf_kind_str)
        .map_err(|err| StoreError::Serialization(err.to_string()))?;
    let key_type = SessionKeyType::from_str(&key_type_str).map_err(StoreError::Serialization)?;
    let stable_id = crate::StableId::try_from(stable_id).map_err(|_| {
        StoreError::Serialization("persisted stable session identifier is invalid".into())
    })?;
    Ok(SessionKey {
        tenant,
        nf_kind,
        key_type,
        stable_id,
    })
}

pub(crate) fn sqlite_u64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Serialization("session integer exceeds SQLite range".to_string()))
}

pub(crate) fn timestamp_unix_millis(value: Timestamp) -> Result<i64, StoreError> {
    let millis = value.as_offset_datetime().unix_timestamp_nanos() / 1_000_000;
    i64::try_from(millis).map_err(|_| {
        StoreError::Serialization("session timestamp exceeds SQLite range".to_string())
    })
}

pub(crate) fn format_rfc3339_normalized(ts: Timestamp) -> String {
    let odt = ts.as_offset_datetime();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        odt.year(),
        odt.month() as u8,
        odt.day(),
        odt.hour(),
        odt.minute(),
        odt.second(),
        odt.nanosecond()
    )
}

/// Parse the exact normalized timestamp representation used for persisted
/// lease authority. `None` is reserved for migrated pre-acquisition rows.
pub(crate) fn persisted_normalized_timestamp(value: Option<String>) -> Option<Timestamp> {
    let value = value?;
    let timestamp = Timestamp::from_str(value.as_str()).ok()?;
    (format_rfc3339_normalized(timestamp) == value).then_some(timestamp)
}

pub(crate) fn initialize_restore_scan_metadata_sync(conn: &Connection) -> Result<(), StoreError> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    let has_cursor_key = {
        let mut stmt = tx
            .prepare("PRAGMA table_info(restore_scan_state)")
            .map_err(|_| {
                StoreError::BackendUnavailable("session restore metadata failed".into())
            })?;
        let columns = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| {
                StoreError::BackendUnavailable("session restore metadata failed".into())
            })?;
        let mut found = false;
        for column in columns {
            if column.map_err(|_| {
                StoreError::BackendUnavailable("session restore metadata failed".into())
            })? == "cursor_key"
            {
                found = true;
            }
        }
        found
    };
    if !has_cursor_key {
        tx.execute(
            "ALTER TABLE restore_scan_state ADD COLUMN cursor_key BLOB CHECK (cursor_key IS NULL OR length(cursor_key) = 32)",
            [],
        )
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    }

    let mut cursor_key = Zeroizing::new([0_u8; 32]);
    SysRng
        .try_fill_bytes(cursor_key.as_mut())
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    let restore_epoch = *uuid::Uuid::new_v4().as_bytes();
    tx.execute(
        "INSERT OR IGNORE INTO restore_scan_state (singleton, epoch, revision, cursor_key) VALUES (1, ?1, 0, ?2)",
        params![restore_epoch.as_slice(), cursor_key.as_slice()],
    )
    .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    tx.execute(
        "UPDATE restore_scan_state SET cursor_key = ?1 WHERE singleton = 1 AND cursor_key IS NULL",
        [cursor_key.as_slice()],
    )
    .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    read_restore_scan_state_sync(&tx)?;
    tx.commit()
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))
}

pub(crate) fn read_restore_scan_state_sync(
    conn: &Connection,
) -> Result<RestoreScanState, StoreError> {
    let (epoch, revision, cursor_key) = conn
        .prepare_cached(
            "SELECT epoch, revision, cursor_key FROM restore_scan_state WHERE singleton = 1",
        )
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?
        .query_row([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    let epoch = epoch.try_into().map_err(|_| {
        StoreError::Serialization("session restore metadata is invalid".to_string())
    })?;
    let revision = persisted_u64(revision)?;
    let cursor_key = Zeroizing::new(cursor_key);
    let cursor_key: Zeroizing<[u8; 32]> =
        Zeroizing::new(cursor_key.as_slice().try_into().map_err(|_| {
            StoreError::Serialization("session restore metadata is invalid".to_string())
        })?);
    if epoch == [0; 16] || *cursor_key == [0; 32] {
        return Err(StoreError::Serialization(
            "session restore metadata is invalid".to_string(),
        ));
    }
    Ok((epoch, revision, cursor_key))
}

pub(crate) fn advance_restore_scan_revision_sync(conn: &Connection) -> Result<(), StoreError> {
    let (_, revision, _) = read_restore_scan_state_sync(conn)?;
    let next = revision.checked_add(1).ok_or_else(|| {
        StoreError::BackendUnavailable("session restore metadata exhausted".into())
    })?;
    let changed = conn
        .prepare_cached(
            "UPDATE restore_scan_state SET revision = ?1 WHERE singleton = 1 AND revision = ?2",
        )
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?
        .execute(params![sqlite_u64(next)?, sqlite_u64(revision)?])
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    if changed != 1 {
        return Err(StoreError::BackendUnavailable(
            "session restore metadata failed".into(),
        ));
    }
    Ok(())
}

pub(crate) fn rotate_restore_scan_epoch_sync(conn: &Connection) -> Result<(), StoreError> {
    let epoch = *uuid::Uuid::new_v4().as_bytes();
    let changed = conn
        .execute(
            "UPDATE restore_scan_state SET epoch = ?1, revision = revision + 1 WHERE singleton = 1 AND revision < ?2",
            params![epoch.as_slice(), i64::MAX],
        )
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
    if changed != 1 {
        return Err(StoreError::BackendUnavailable(
            "session restore metadata exhausted".into(),
        ));
    }
    Ok(())
}

pub(crate) fn rotate_restore_scan_incarnation_sync(conn: &Connection) -> Result<(), StoreError> {
    RestoreScanIncarnation::new()?.rotate_sync(conn)
}

/// One destination-local choice shared by the two images of a WAL install.
/// The key is serialized only in a database image, never in a proof or log.
#[derive(Clone)]
pub(crate) struct RestoreScanIncarnation {
    epoch: [u8; 16],
    cursor_key: Zeroizing<[u8; 32]>,
}

impl RestoreScanIncarnation {
    pub(crate) fn new() -> Result<Self, StoreError> {
        let epoch = *uuid::Uuid::new_v4().as_bytes();
        let mut cursor_key = Zeroizing::new([0_u8; 32]);
        SysRng.try_fill_bytes(cursor_key.as_mut()).map_err(|_| {
            StoreError::BackendUnavailable("session restore metadata failed".into())
        })?;
        Ok(Self { epoch, cursor_key })
    }

    /// Only the WAL's hash-verified proposed image may supply a replay choice.
    #[cfg(target_os = "linux")]
    pub(crate) fn from_installed_sync(conn: &Connection) -> Result<Self, StoreError> {
        let (epoch, _, cursor_key) = read_restore_scan_state_sync(conn)?;
        Ok(Self { epoch, cursor_key })
    }

    /// The native base image stores this fixed local choice outside its
    /// comparison context. Reading it grants no snapshot install authority.
    #[cfg(target_os = "linux")]
    pub(crate) fn native_image(&self) -> Zeroizing<[u8; 48]> {
        let mut image = Zeroizing::new([0; 48]);
        image[..16].copy_from_slice(&self.epoch);
        image[16..].copy_from_slice(self.cursor_key.as_slice());
        image
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_native_image(image: &[u8]) -> Result<Self, StoreError> {
        if image.len() != 48 || image[..16] == [0; 16] || image[16..] == [0; 32] {
            return Err(StoreError::Serialization(
                "session restore metadata is invalid".into(),
            ));
        }
        let mut epoch = [0; 16];
        epoch.copy_from_slice(&image[..16]);
        let mut cursor_key = Zeroizing::new([0; 32]);
        cursor_key.copy_from_slice(&image[16..]);
        Ok(Self { epoch, cursor_key })
    }

    pub(crate) fn rotate_sync(&self, conn: &Connection) -> Result<(), StoreError> {
        let changed = conn
        .execute(
            "UPDATE restore_scan_state SET epoch = ?1, cursor_key = ?2, revision = revision + 1 WHERE singleton = 1 AND revision < ?3",
            params![self.epoch.as_slice(), self.cursor_key.as_slice(), i64::MAX],
        )
        .map_err(|_| StoreError::BackendUnavailable("session restore metadata failed".into()))?;
        if changed != 1 {
            return Err(StoreError::BackendUnavailable(
                "session restore metadata exhausted".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn prune_sync(conn: &Connection, now: Timestamp) -> Result<(), StoreError> {
    let now_str = format_rfc3339_normalized(now);
    // 1. Delete expired session records
    let removed_records = conn
        .execute(
            "DELETE FROM session_records WHERE expires_at IS NOT NULL AND expires_at <= ?1",
            params![now_str],
        )
        .map_err(restore_scan_sqlite_error)?;
    if removed_records > 0 {
        advance_restore_scan_revision_sync(conn)?;
    }

    // 2. Delete expired or released leases
    conn.execute(
        "DELETE FROM leases WHERE active = 0 OR guard_expires_at <= ?1",
        params![now_str],
    )
    .map_err(restore_scan_sqlite_error)?;

    Ok(())
}

pub(crate) fn validate_fenced_mutation_sync(
    conn: &Connection,
    lease: &LeaseGuard,
    now: Timestamp,
) -> Result<(), StoreError> {
    if lease.expires_at() <= now {
        return Err(StoreError::LeaseExpired);
    }

    let mut stmt = conn
        .prepare(
            r#"
            SELECT active, credential_id, owner, fence, acquired_at, guard_expires_at
            FROM leases
            WHERE tenant = ?1 AND nf_kind = ?2 AND key_type = ?3 AND stable_id = ?4
            "#,
        )
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    let row = stmt
        .query_row(
            params![
                lease.key().tenant.as_str(),
                lease.key().nf_kind.as_str(),
                lease.key().key_type.to_string(),
                lease.key().stable_id.as_ref(),
            ],
            |row| {
                Ok((
                    row.get::<_, i32>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    let Some((active, credential_id, owner_str, fence, acquired_at_str, guard_expires_at_str)) =
        row
    else {
        return Err(StoreError::StaleFence);
    };

    if active == 0 {
        return Err(StoreError::StaleFence);
    }

    if persisted_u64(credential_id)? != lease.credential_id() {
        return Err(StoreError::StaleFence);
    }

    if persisted_owner_id(owner_str)? != *lease.owner() {
        return Err(StoreError::StaleFence);
    }

    if persisted_u64(fence)? != lease.fence().get() {
        return Err(StoreError::StaleFence);
    }

    let guard_expires_at =
        persisted_normalized_timestamp(Some(guard_expires_at_str)).ok_or(StoreError::StaleFence)?;
    let acquired_at = persisted_normalized_timestamp(acquired_at_str)
        .filter(|acquired_at| *acquired_at <= guard_expires_at)
        .ok_or(StoreError::StaleFence)?;

    if guard_expires_at != lease.expires_at() || acquired_at != lease.acquired_at() {
        return Err(StoreError::StaleFence);
    }

    if lease.expires_at() <= now {
        return Err(StoreError::LeaseExpired);
    }

    if guard_expires_at <= now {
        return Err(StoreError::LeaseExpired);
    }

    Ok(())
}

pub(crate) fn current_fence_sync(conn: &Connection, key: &SessionKey) -> Result<u64, StoreError> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT fence
            FROM key_fences
            WHERE tenant = ?1 AND nf_kind = ?2 AND key_type = ?3 AND stable_id = ?4
            "#,
        )
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    let row = stmt
        .query_row(
            params![
                key.tenant.as_str(),
                key.nf_kind.as_str(),
                key.key_type.to_string(),
                key.stable_id.as_ref(),
            ],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    if let Some(fence) = row {
        return persisted_u64(fence);
    }
    #[cfg(target_os = "linux")]
    {
        let retention = super::consensus::native_retention::read(conn)
            .map_err(|error| StoreError::BackendUnavailable(error.to_string()))?
            .unwrap_or_default();
        Ok(retention.absent_fence(key))
    }
    #[cfg(not(target_os = "linux"))]
    Ok(0)
}

pub(crate) fn get_sync(
    conn: &Connection,
    key: &SessionKey,
    now: Timestamp,
) -> Result<Option<StoredSessionRecord>, StoreError> {
    Ok(get_raw_sync(conn, key)?.filter(|record| !record.is_expired_at(now)))
}

/// Read and hydrate the exact stored session row without applying logical TTL.
///
/// This is an internal persistence primitive for callers that must compare a
/// durable raw pre-state. It deliberately does not prune or otherwise mutate
/// the database, and an expired row is returned as present.
pub(crate) fn get_raw_sync(
    conn: &Connection,
    key: &SessionKey,
) -> Result<Option<StoredSessionRecord>, StoreError> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT generation, owner, fence, state_class, state_type, expires_at, payload, encoding
            FROM session_records
            WHERE tenant = ?1 AND nf_kind = ?2 AND key_type = ?3 AND stable_id = ?4
            "#,
        )
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    let row = stmt
        .query_row(
            params![
                key.tenant.as_str(),
                key.nf_kind.as_str(),
                key.key_type.to_string(),
                key.stable_id.as_ref(),
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    let Some((
        generation,
        owner_str,
        fence,
        state_class_str,
        state_type_str,
        expires_at_str,
        payload_bytes,
        encoding,
    )) = row
    else {
        return Ok(None);
    };

    let owner = persisted_owner_id(owner_str)?;
    let state_class = match state_class_str.as_str() {
        "authoritative-session" => StateClass::AuthoritativeSession,
        "dataplane-lookup" => StateClass::DataplaneLookup,
        "replicated-dr" => StateClass::ReplicatedDr,
        "telemetry-derived" => StateClass::TelemetryDerived,
        "ephemeral-procedure" => StateClass::EphemeralProcedure,
        _ => {
            return Err(StoreError::Serialization(format!(
                "unknown state class: {state_class_str}"
            )));
        }
    };
    let state_type = StateType::new(state_type_str).map_err(StoreError::Serialization)?;
    let expires_at = match &expires_at_str {
        Some(s) => Some(
            opc_types::Timestamp::from_str(s.as_str())
                .map_err(|e| StoreError::Serialization(e.to_string()))?,
        ),
        None => None,
    };
    let payload = match encoding {
        0 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::Plaintext,
        )?,
        1 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::LegacyPlaintext,
        )?,
        2 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::EnvelopeV1,
        )?,
        3 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::Unclassified,
        )?,
        _ => {
            return Err(StoreError::Serialization(format!(
                "unknown payload encoding: {encoding}"
            )));
        }
    };

    let record = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(persisted_u64(generation)?),
        owner,
        fence: FenceToken::new(persisted_u64(fence)?),
        state_class,
        state_type,
        expires_at,
        payload,
    };

    Ok(Some(record))
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RestoreScanRowBudget {
    examined_metadata_bytes: usize,
    retained_record_bytes: usize,
    payload_bytes: usize,
}

pub(crate) struct RestoreScanCandidate {
    pub(crate) key: SessionKey,
    generation: Generation,
    owner: OwnerId,
    fence: FenceToken,
    state_class: StateClass,
    state_type: StateType,
    expires_at: Option<Timestamp>,
    payload_bytes: usize,
    encoding: i64,
}

impl RestoreScanCandidate {
    fn from_row(row: &Row<'_>, budget: RestoreScanRowBudget) -> Result<Self, StoreError> {
        let tenant = restore_scan_text(row, 0)?;
        let nf_kind = restore_scan_text(row, 1)?;
        let key_type = restore_scan_text(row, 2)?;
        let stable_id = restore_scan_blob(row, 3)?;
        let owner = restore_scan_text(row, 5)?;
        let state_class = restore_scan_text(row, 7)?;
        let state_type = restore_scan_text(row, 8)?;
        let expires_at = match row.get_ref(9).map_err(|_| restore_scan_failed())? {
            ValueRef::Null => None,
            ValueRef::Text(value) => Some(
                Timestamp::from_str(std::str::from_utf8(value).map_err(|_| {
                    StoreError::Serialization("persisted session timestamp is invalid".into())
                })?)
                .map_err(|_| {
                    StoreError::Serialization("persisted session timestamp is invalid".into())
                })?,
            ),
            _ => {
                return Err(StoreError::Serialization(
                    "persisted session timestamp is invalid".into(),
                ));
            }
        };
        Ok(Self {
            key: SessionKey {
                tenant: opc_types::TenantId::new(tenant.to_owned()).map_err(|_| {
                    StoreError::Serialization("persisted session key is invalid".into())
                })?,
                nf_kind: opc_types::NetworkFunctionKind::new(nf_kind.to_owned()).map_err(|_| {
                    StoreError::Serialization("persisted session key is invalid".into())
                })?,
                key_type: SessionKeyType::from_str(key_type).map_err(StoreError::Serialization)?,
                stable_id: crate::StableId::try_from(stable_id).map_err(|_| {
                    StoreError::Serialization(
                        "persisted stable session identifier is invalid".into(),
                    )
                })?,
            },
            generation: Generation::new(persisted_u64(restore_scan_integer(row, 4)?)?),
            owner: persisted_owner_id(owner.to_owned())?,
            fence: FenceToken::new(persisted_u64(restore_scan_integer(row, 6)?)?),
            state_class: state_class_from_str(state_class)?,
            state_type: StateType::new(state_type.to_owned()).map_err(StoreError::Serialization)?,
            expires_at,
            payload_bytes: budget.payload_bytes,
            encoding: restore_scan_integer(row, 11)?,
        })
    }

    fn matches_scope(&self, scope: &RestoreScanScope) -> bool {
        scope
            .tenant
            .as_ref()
            .is_none_or(|value| value == &self.key.tenant)
            && scope
                .nf_kind
                .as_ref()
                .is_none_or(|value| value == &self.key.nf_kind)
            && scope
                .key_type
                .as_ref()
                .is_none_or(|value| value == &self.key.key_type)
            && scope
                .state_class
                .is_none_or(|value| value == self.state_class)
            && scope
                .state_type
                .as_ref()
                .is_none_or(|value| value == &self.state_type)
            && scope
                .owner
                .as_ref()
                .is_none_or(|value| value == &self.owner)
    }

    fn load_record(self, conn: &Connection) -> Result<StoredSessionRecord, StoreError> {
        let payload = conn
            .query_row(
                RESTORE_SCAN_PAYLOAD_SQL,
                params![
                    self.key.tenant.as_str(),
                    self.key.nf_kind.as_str(),
                    self.key.key_type.as_str(),
                    self.key.stable_id.as_ref(),
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(restore_scan_sqlite_error)?;
        if payload.len() != self.payload_bytes {
            return Err(StoreError::BackendUnavailable(
                "session restore scan failed".into(),
            ));
        }
        Ok(StoredSessionRecord {
            key: self.key,
            generation: self.generation,
            owner: self.owner,
            fence: self.fence,
            state_class: self.state_class,
            state_type: self.state_type,
            expires_at: self.expires_at,
            payload: payload_from_row(payload, self.encoding)?,
        })
    }
}

fn restore_scan_failed() -> StoreError {
    StoreError::BackendUnavailable("session restore scan failed".into())
}

fn restore_scan_text<'row>(row: &'row Row<'_>, index: usize) -> Result<&'row str, StoreError> {
    match row.get_ref(index).map_err(|_| restore_scan_failed())? {
        ValueRef::Text(value) => std::str::from_utf8(value)
            .map_err(|_| StoreError::Serialization("persisted session text is invalid".into())),
        _ => Err(StoreError::Serialization(
            "persisted session text is invalid".into(),
        )),
    }
}

fn restore_scan_blob<'row>(row: &'row Row<'_>, index: usize) -> Result<&'row [u8], StoreError> {
    match row.get_ref(index).map_err(|_| restore_scan_failed())? {
        ValueRef::Blob(value) => Ok(value),
        _ => Err(StoreError::Serialization(
            "persisted session blob is invalid".into(),
        )),
    }
}

fn restore_scan_integer(row: &Row<'_>, index: usize) -> Result<i64, StoreError> {
    match row.get_ref(index).map_err(|_| restore_scan_failed())? {
        ValueRef::Integer(value) => Ok(value),
        _ => Err(StoreError::Serialization(
            "persisted session integer is invalid".into(),
        )),
    }
}

fn restore_scan_row_budget(row: &Row<'_>) -> Result<RestoreScanRowBudget, StoreError> {
    let tenant = restore_scan_text(row, 0)?;
    let nf_kind = restore_scan_text(row, 1)?;
    let key_type = restore_scan_text(row, 2)?;
    let stable_id = restore_scan_blob(row, 3)?;
    let owner = restore_scan_text(row, 5)?;
    let state_class = restore_scan_text(row, 7)?;
    let state_type = restore_scan_text(row, 8)?;
    let expires_at_bytes = match row.get_ref(9).map_err(|_| restore_scan_failed())? {
        ValueRef::Null => 0,
        ValueRef::Text(value) => value.len(),
        _ => {
            return Err(StoreError::Serialization(
                "persisted session timestamp is invalid".into(),
            ));
        }
    };
    let payload_bytes = usize::try_from(restore_scan_integer(row, 10)?).map_err(|_| {
        StoreError::Serialization("session restore payload length is invalid".into())
    })?;
    if key_type.len() > SESSION_KEY_TYPE_MAX_BYTES {
        return Err(StoreError::Serialization(
            "custom session key type must be at most 128 bytes".into(),
        ));
    }
    if !(crate::STABLE_ID_MIN_BYTES..=crate::STABLE_ID_MAX_BYTES).contains(&stable_id.len()) {
        return Err(StoreError::Serialization(
            "persisted stable session identifier is invalid".into(),
        ));
    }
    if tenant.len() > RESTORE_SCAN_TENANT_MAX_BYTES
        || nf_kind.len() > RESTORE_SCAN_NF_KIND_MAX_BYTES
        || owner.len() > OWNER_ID_MAX_BYTES
        || state_type.len() > STATE_TYPE_MAX_BYTES
    {
        return Err(StoreError::RestoreScanWorkBudgetExceeded);
    }
    // Validate fixed-width and enum fields before any row-owned allocation.
    let _ = persisted_u64(restore_scan_integer(row, 4)?)?;
    let _ = persisted_u64(restore_scan_integer(row, 6)?)?;
    let _ = state_class_from_str(state_class)?;
    let _ = restore_scan_integer(row, 11)?;

    restore_scan_budget_from_lengths(
        [
            tenant.len(),
            nf_kind.len(),
            key_type.len(),
            stable_id.len(),
            owner.len(),
            state_class.len(),
            state_type.len(),
        ],
        expires_at_bytes,
        payload_bytes,
    )
}

fn restore_scan_budget_from_lengths(
    lengths: [usize; 7],
    expires_at_bytes: usize,
    payload_bytes: usize,
) -> Result<RestoreScanRowBudget, StoreError> {
    let examined_metadata_bytes = [
        std::mem::size_of::<RestoreScanCandidate>(),
        lengths[0],
        lengths[1],
        lengths[2],
        lengths[3],
        lengths[4],
        lengths[5],
        lengths[6],
        expires_at_bytes,
    ]
    .into_iter()
    .try_fold(0_usize, |total, bytes| total.checked_add(bytes))
    .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
    if examined_metadata_bytes > RESTORE_SCAN_MAX_EXAMINED_METADATA_BYTES {
        return Err(StoreError::RestoreScanWorkBudgetExceeded);
    }
    let retained_record_bytes = restore_record_retained_bytes_from_lengths(
        lengths[0],
        lengths[1],
        lengths[2],
        lengths[3],
        lengths[4],
        lengths[6],
        payload_bytes,
    )?;
    Ok(RestoreScanRowBudget {
        examined_metadata_bytes,
        retained_record_bytes,
        payload_bytes,
    })
}

#[cfg(target_os = "linux")]
impl RestoreScanRow for &StoredSessionRecord {
    fn budget(&self) -> Result<RestoreScanRowBudget, StoreError> {
        if self.key.tenant.as_str().len() > RESTORE_SCAN_TENANT_MAX_BYTES
            || self.key.nf_kind.as_str().len() > RESTORE_SCAN_NF_KIND_MAX_BYTES
            || self.owner.as_str().len() > OWNER_ID_MAX_BYTES
            || self.state_type.as_str().len() > STATE_TYPE_MAX_BYTES
        {
            return Err(StoreError::RestoreScanWorkBudgetExceeded);
        }
        restore_scan_budget_from_lengths(
            [
                self.key.tenant.as_str().len(),
                self.key.nf_kind.as_str().len(),
                self.key.key_type.as_str().len(),
                self.key.stable_id.as_bytes().len(),
                self.owner.as_str().len(),
                self.state_class.to_string().len(),
                self.state_type.as_str().len(),
            ],
            self.expires_at
                .map_or(0, |time| format_rfc3339_normalized(time).len()),
            self.payload.len(),
        )
    }

    fn candidate(&self, budget: RestoreScanRowBudget) -> Result<RestoreScanCandidate, StoreError> {
        Ok(RestoreScanCandidate {
            key: self.key.clone(),
            generation: self.generation,
            owner: self.owner.clone(),
            fence: self.fence,
            state_class: self.state_class,
            state_type: self.state_type.clone(),
            expires_at: self.expires_at,
            payload_bytes: budget.payload_bytes,
            encoding: match self.payload.encoding() {
                SessionPayloadEncoding::Plaintext => 0,
                SessionPayloadEncoding::LegacyPlaintext => 1,
                SessionPayloadEncoding::EnvelopeV1 => 2,
                SessionPayloadEncoding::Unclassified => 3,
            },
        })
    }
}

/// A streaming row lends its metadata until the selector accepts its budget.
/// The payload is only copied after the complete page selection succeeds.
pub(crate) trait RestoreScanRow {
    fn budget(&self) -> Result<RestoreScanRowBudget, StoreError>;
    fn candidate(&self, budget: RestoreScanRowBudget) -> Result<RestoreScanCandidate, StoreError>;
}

pub(crate) trait RestoreScanSource {
    type Row<'a>: RestoreScanRow
    where
        Self: 'a;
    fn next_row(&mut self) -> Result<Option<Self::Row<'_>>, StoreError>;
}

impl RestoreScanRow for &Row<'_> {
    fn budget(&self) -> Result<RestoreScanRowBudget, StoreError> {
        restore_scan_row_budget(self)
    }
    fn candidate(&self, budget: RestoreScanRowBudget) -> Result<RestoreScanCandidate, StoreError> {
        RestoreScanCandidate::from_row(self, budget)
    }
}

impl<'stmt> RestoreScanSource for rusqlite::Rows<'stmt> {
    type Row<'a>
        = &'a Row<'stmt>
    where
        Self: 'a;
    fn next_row(&mut self) -> Result<Option<Self::Row<'_>>, StoreError> {
        self.next().map_err(restore_scan_sqlite_error)
    }
}

pub(crate) struct RestoreScanSelection {
    pub(crate) candidates: Vec<RestoreScanCandidate>,
    pub(crate) examined_count: usize,
    pub(crate) excluded_count: usize,
    pub(crate) last_examined_key: Option<SessionKey>,
    pub(crate) has_more: bool,
}

pub(crate) struct RestoreScanPosition {
    pub(crate) seek_key: Option<SessionKey>,
    examined_position: u64,
    pub(crate) snapshot_time: Timestamp,
}

impl RestoreScanIncarnation {
    pub(crate) fn scan_position(
        &self,
        request: &RestoreScanRequest,
        revision: u64,
        now: Timestamp,
    ) -> Result<RestoreScanPosition, StoreError> {
        let (seek_key, examined_position, snapshot_time) = match request.cursor.as_ref() {
            Some(cursor) => {
                let (epoch, cursor_revision, snapshot_time, key, examined) =
                    cursor.authenticated_parts(&request.scope, &self.cursor_key)?;
                if epoch != self.epoch || cursor_revision != revision {
                    return Err(StoreError::RestoreScanCursorStale);
                }
                (Some(key), examined, snapshot_time)
            }
            None => (None, 0, now),
        };
        Ok(RestoreScanPosition {
            seek_key,
            examined_position,
            snapshot_time,
        })
    }
}

impl RestoreScanSelection {
    pub(crate) fn finish(
        self,
        mut records: Vec<StoredSessionRecord>,
        scope: &RestoreScanScope,
        incarnation: &RestoreScanIncarnation,
        snapshot_revision: u64,
        position: RestoreScanPosition,
    ) -> Result<RestoreScanPage, StoreError> {
        let examined_count_u64 = u64::try_from(self.examined_count)
            .map_err(|_| StoreError::RestoreScanWorkBudgetExceeded)?;
        let next_position = position
            .examined_position
            .checked_add(examined_count_u64)
            .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
        let next_cursor = if self.has_more {
            let last_examined_key = self.last_examined_key.ok_or_else(|| {
                StoreError::BackendUnavailable("session restore scan made no progress".into())
            })?;
            Some(RestoreScanCursor::durable(
                &incarnation.cursor_key,
                incarnation.epoch,
                snapshot_revision,
                position.snapshot_time,
                scope,
                &last_examined_key,
                next_position,
            )?)
        } else {
            None
        };
        records.sort_by(crate::restore::compare_restore_records);
        Ok(RestoreScanPage::new_durable(
            records,
            self.excluded_count,
            next_cursor,
        ))
    }
}

pub(crate) fn select_restore_scan_candidates(
    request: &RestoreScanRequest,
    profile: RestoreScanValidationProfile,
    rows: &mut impl RestoreScanSource,
) -> Result<RestoreScanSelection, StoreError> {
    let mut candidates = Vec::with_capacity(request.limit.min(64));
    let mut payload_bytes = 0_usize;
    let mut retained_page_bytes = std::mem::size_of::<RestoreScanPage>();
    let mut examined_metadata_bytes = 0_usize;
    let mut has_more = false;
    let mut excluded_count = 0_usize;
    let mut examined_count = 0_usize;
    let mut last_examined_key = None;
    loop {
        if examined_count == RESTORE_SCAN_MAX_EXAMINED_ROWS_PER_PAGE {
            has_more = rows.next_row()?.is_some();
            break;
        }
        let Some(row) = rows.next_row()? else {
            break;
        };
        let row_budget = row.budget()?;
        let next_examined_metadata_bytes = examined_metadata_bytes
            .checked_add(row_budget.examined_metadata_bytes)
            .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
        if next_examined_metadata_bytes > RESTORE_SCAN_MAX_EXAMINED_METADATA_BYTES {
            if examined_count == 0 {
                return Err(StoreError::RestoreScanWorkBudgetExceeded);
            }
            has_more = true;
            break;
        }
        let candidate = row.candidate(row_budget)?;
        let candidate_key = candidate.key.clone();
        drop(row);
        let previous_candidates = candidates.len();
        let previous_examined_count = examined_count;
        let previous_excluded_count = excluded_count;
        let previous_last_examined_key = last_examined_key.clone();

        if candidate.matches_scope(&request.scope) {
            let max_payload_bytes = profile.max_payload_bytes();
            if row_budget.payload_bytes > max_payload_bytes {
                if profile == RestoreScanValidationProfile::Consensus {
                    return Err(StoreError::PayloadTooLarge {
                        actual: row_budget.payload_bytes,
                        max: max_payload_bytes,
                    });
                }
                if examined_count == 0 && candidates.is_empty() {
                    return Err(StoreError::RestoreScanResponseTooLarge {
                        max_bytes: max_payload_bytes,
                    });
                }
                has_more = true;
                break;
            }
            let next_payload_bytes = payload_bytes
                .checked_add(row_budget.payload_bytes)
                .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
            if next_payload_bytes > max_payload_bytes {
                has_more = true;
                break;
            }
            let next_retained_page_bytes = retained_page_bytes
                .checked_add(row_budget.retained_record_bytes)
                .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
            if next_retained_page_bytes > RESTORE_SCAN_MAX_PAGE_RETAINED_BYTES {
                if examined_count == 0 && candidates.is_empty() {
                    return Err(StoreError::RestoreScanResponseTooLarge {
                        max_bytes: RESTORE_SCAN_MAX_PAGE_RETAINED_BYTES,
                    });
                }
                has_more = true;
                break;
            }
            payload_bytes = next_payload_bytes;
            retained_page_bytes = next_retained_page_bytes;
            candidates.push(candidate);
        } else {
            excluded_count += 1;
        }
        examined_metadata_bytes = next_examined_metadata_bytes;
        examined_count += 1;
        last_examined_key = Some(candidate_key);

        let cursor_bytes = RestoreScanCursor::durable_retained_token_bytes_for_key(
            last_examined_key.as_ref().ok_or_else(restore_scan_failed)?,
        )?;
        if retained_page_bytes
            .checked_add(cursor_bytes)
            .is_none_or(|bytes| bytes > RESTORE_SCAN_MAX_PAGE_RETAINED_BYTES)
        {
            let more_rows = rows.next_row()?.is_some();
            if more_rows {
                candidates.truncate(previous_candidates);
                examined_count = previous_examined_count;
                excluded_count = previous_excluded_count;
                last_examined_key = previous_last_examined_key;
                if last_examined_key.is_none() {
                    return Err(StoreError::RestoreScanResponseTooLarge {
                        max_bytes: RESTORE_SCAN_MAX_PAGE_RETAINED_BYTES,
                    });
                }
                has_more = true;
            }
            break;
        }

        if candidates.len() == request.limit
            || examined_count == RESTORE_SCAN_MAX_EXAMINED_ROWS_PER_PAGE
        {
            has_more = rows.next_row()?.is_some();
            break;
        }
    }

    Ok(RestoreScanSelection {
        candidates,
        examined_count,
        excluded_count,
        last_examined_key,
        has_more,
    })
}

#[cfg(test)]
pub(crate) fn scan_restore_records_sync(
    conn: &mut Connection,
    request: RestoreScanRequest,
    now: Timestamp,
    cancellation: Arc<AtomicBool>,
    operation_deadline: SqliteWorkDeadline,
    profile: RestoreScanValidationProfile,
) -> Result<RestoreScanPage, StoreError> {
    request.validate()?;
    let progress_guard = install_restore_scan_progress_budget(
        conn,
        Arc::clone(&cancellation),
        operation_deadline.clone(),
    );
    let result = scan_restore_records_with_progress_sync(
        &progress_guard,
        request,
        now,
        cancellation,
        operation_deadline,
        profile,
    );
    progress_guard.classify_result(result, profile)
}

pub(super) fn scan_restore_records_with_progress_sync(
    conn: &Connection,
    request: RestoreScanRequest,
    now: Timestamp,
    cancellation: Arc<AtomicBool>,
    operation_deadline: SqliteWorkDeadline,
    profile: RestoreScanValidationProfile,
) -> Result<RestoreScanPage, StoreError> {
    if cancellation.load(Ordering::Acquire) || operation_deadline.is_elapsed() {
        return Err(profile.operation_deadline_error());
    }
    if profile.is_standalone() {
        prune_sync(conn, now)?;
    }
    let (epoch, snapshot_revision, cursor_key) = read_restore_scan_state_sync(conn)?;
    let incarnation = RestoreScanIncarnation { epoch, cursor_key };
    let position = incarnation.scan_position(&request, snapshot_revision, now)?;
    let seek_key = position.seek_key.as_ref();
    let query_limit = RESTORE_SCAN_MAX_EXAMINED_ROWS_PER_PAGE
        .checked_add(1)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or(StoreError::RestoreScanWorkBudgetExceeded)?;
    let snapshot_time_text = format_rfc3339_normalized(position.snapshot_time);
    let mut stmt = conn
        .prepare(if seek_key.is_some() {
            RESTORE_SCAN_SEEK_PAGE_SQL
        } else {
            RESTORE_SCAN_FIRST_PAGE_SQL
        })
        .map_err(restore_scan_sqlite_error)?;
    let mut rows = match seek_key.as_ref() {
        Some(seek_key) => stmt.query(named_params! {
            ":snapshot_time": snapshot_time_text,
            ":seek_tenant": seek_key.tenant.as_str(),
            ":seek_nf_kind": seek_key.nf_kind.as_str(),
            ":seek_key_type": seek_key.key_type.as_str(),
            ":seek_stable_id": seek_key.stable_id.as_ref(),
            ":query_limit": query_limit,
        }),
        None => stmt.query(named_params! {
            ":snapshot_time": snapshot_time_text,
            ":query_limit": query_limit,
        }),
    }
    .map_err(restore_scan_sqlite_error)?;

    let mut selection = select_restore_scan_candidates(&request, profile, &mut rows)?;

    drop(rows);
    drop(stmt);

    let mut records = Vec::with_capacity(selection.candidates.len());
    for candidate in std::mem::take(&mut selection.candidates) {
        if cancellation.load(Ordering::Acquire) || operation_deadline.is_elapsed() {
            return Err(profile.operation_deadline_error());
        }
        let record = candidate.load_record(conn)?;
        profile.validate_record(&record)?;
        records.push(record);
    }

    if cancellation.load(Ordering::Acquire) || operation_deadline.is_elapsed() {
        return Err(profile.operation_deadline_error());
    }

    selection.finish(
        records,
        &request.scope,
        &incarnation,
        snapshot_revision,
        position,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stored_record_from_row(
    tenant_str: String,
    nf_kind_str: String,
    key_type_str: String,
    stable_id: Vec<u8>,
    generation: i64,
    owner_str: String,
    fence: i64,
    state_class_str: String,
    state_type_str: String,
    expires_at_str: Option<String>,
    payload_bytes: Vec<u8>,
    encoding: i64,
) -> Result<StoredSessionRecord, StoreError> {
    let key = persisted_session_key(tenant_str, nf_kind_str, key_type_str, stable_id)?;
    let owner = persisted_owner_id(owner_str)?;
    let state_class = state_class_from_str(&state_class_str)?;
    let state_type = StateType::new(state_type_str).map_err(StoreError::Serialization)?;
    let expires_at = match &expires_at_str {
        Some(s) => Some(
            opc_types::Timestamp::from_str(s.as_str())
                .map_err(|e| StoreError::Serialization(e.to_string()))?,
        ),
        None => None,
    };
    let payload = payload_from_row(payload_bytes, encoding)?;

    Ok(StoredSessionRecord {
        key,
        generation: Generation::new(persisted_u64(generation)?),
        owner,
        fence: FenceToken::new(persisted_u64(fence)?),
        state_class,
        state_type,
        expires_at,
        payload,
    })
}

fn state_class_from_str(value: &str) -> Result<StateClass, StoreError> {
    match value {
        "authoritative-session" => Ok(StateClass::AuthoritativeSession),
        "dataplane-lookup" => Ok(StateClass::DataplaneLookup),
        "replicated-dr" => Ok(StateClass::ReplicatedDr),
        "telemetry-derived" => Ok(StateClass::TelemetryDerived),
        "ephemeral-procedure" => Ok(StateClass::EphemeralProcedure),
        _ => Err(StoreError::Serialization(format!(
            "unknown state class: {value}"
        ))),
    }
}

fn payload_from_row(
    payload_bytes: Vec<u8>,
    encoding: i64,
) -> Result<EncryptedSessionPayload, StoreError> {
    match encoding {
        0 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::Plaintext,
        ),
        1 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::LegacyPlaintext,
        ),
        2 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::EnvelopeV1,
        ),
        3 => EncryptedSessionPayload::try_from_vec_with_encoding(
            payload_bytes,
            SessionPayloadEncoding::Unclassified,
        ),
        _ => Err(StoreError::Serialization(format!(
            "unknown payload encoding: {encoding}"
        ))),
    }
}

pub(crate) fn insert_or_replace_record_sync(
    conn: &Connection,
    record: &StoredSessionRecord,
) -> Result<(), StoreError> {
    write_record_sync(conn, record)?;
    advance_restore_scan_revision_sync(conn)
}

/// Scope metadata has its own revisions and is excluded from consumer scans.
/// It must not continually invalidate an unrelated consumer restore cursor.
pub(crate) fn insert_or_replace_scope_record_sync(
    conn: &Connection,
    record: &StoredSessionRecord,
) -> Result<(), StoreError> {
    if !crate::scope_storage::is_scope_record_key(&record.key) {
        return Err(StoreError::InvalidKey(
            "scope record namespace differs".into(),
        ));
    }
    super::validate_consensus_record(record)?;
    write_record_sync(conn, record)
}

fn write_record_sync(conn: &Connection, record: &StoredSessionRecord) -> Result<(), StoreError> {
    let expires_at_str = record.expires_at.map(format_rfc3339_normalized);
    let encoding_val = match record.payload.encoding() {
        SessionPayloadEncoding::Plaintext => 0,
        SessionPayloadEncoding::LegacyPlaintext => 1,
        SessionPayloadEncoding::EnvelopeV1 => 2,
        SessionPayloadEncoding::Unclassified => 3,
    };

    conn.execute(
        r#"
        INSERT INTO session_records (
            tenant, nf_kind, key_type, stable_id, generation, owner, fence, state_class, state_type, expires_at, payload, encoding
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
        ON CONFLICT(tenant, nf_kind, key_type, stable_id) DO UPDATE SET
            generation = excluded.generation,
            owner = excluded.owner,
            fence = excluded.fence,
            state_class = excluded.state_class,
            state_type = excluded.state_type,
            expires_at = excluded.expires_at,
            payload = excluded.payload,
            encoding = excluded.encoding
        "#,
        params![
            record.key.tenant.as_str(),
            record.key.nf_kind.as_str(),
            record.key.key_type.to_string(),
            record.key.stable_id.as_ref(),
            sqlite_u64(record.generation.get())?,
            record.owner.as_str(),
            sqlite_u64(record.fence.get())?,
            record.state_class.to_string(),
            record.state_type.as_str(),
            expires_at_str,
            record.payload.as_bytes(),
            encoding_val,
        ],
    )
    .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    Ok(())
}

/// Insert one authoritative row only when its exact key remains absent.
///
/// Protected-roster terminal creation uses this after an in-transaction
/// absence comparison. Unlike the ordinary upsert helper, a violated absence
/// predicate remains a no-effect conflict and can never overwrite a row.
pub(crate) fn insert_record_if_absent_sync(
    conn: &Connection,
    record: &StoredSessionRecord,
) -> Result<(), StoreError> {
    let expires_at_str = record.expires_at.map(format_rfc3339_normalized);
    let encoding_val = match record.payload.encoding() {
        SessionPayloadEncoding::Plaintext => 0,
        SessionPayloadEncoding::LegacyPlaintext => 1,
        SessionPayloadEncoding::EnvelopeV1 => 2,
        SessionPayloadEncoding::Unclassified => 3,
    };

    let inserted = conn
        .execute(
            r#"
            INSERT INTO session_records (
                tenant, nf_kind, key_type, stable_id, generation, owner, fence, state_class, state_type, expires_at, payload, encoding
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                record.key.tenant.as_str(),
                record.key.nf_kind.as_str(),
                record.key.key_type.to_string(),
                record.key.stable_id.as_ref(),
                sqlite_u64(record.generation.get())?,
                record.owner.as_str(),
                sqlite_u64(record.fence.get())?,
                record.state_class.to_string(),
                record.state_type.as_str(),
                expires_at_str,
                record.payload.as_bytes(),
                encoding_val,
            ],
        )
        .map_err(|_| StoreError::BackendUnavailable("session create conflict".into()))?;
    if inserted != 1 {
        return Err(StoreError::BackendUnavailable(
            "session create conflict".into(),
        ));
    }
    advance_restore_scan_revision_sync(conn)?;
    Ok(())
}

pub(crate) fn insert_or_replace_fence_sync(
    conn: &Connection,
    key: &SessionKey,
    fence: u64,
) -> Result<(), StoreError> {
    conn.execute(
        r#"
        INSERT OR REPLACE INTO key_fences (
            tenant, nf_kind, key_type, stable_id, fence
        ) VALUES (?1, ?2, ?3, ?4, ?5)
        "#,
        params![
            key.tenant.as_str(),
            key.nf_kind.as_str(),
            key.key_type.to_string(),
            key.stable_id.as_ref(),
            sqlite_u64(fence)?,
        ],
    )
    .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;

    Ok(())
}

pub(crate) fn compare_and_set_sync(
    conn: &Connection,
    op: &CompareAndSet,
    caps: &BackendCapabilities,
    now: Timestamp,
) -> Result<CompareAndSetResult, StoreError> {
    validate_stored_record_expiry_at(&op.new_record, now)?;
    prune_sync(conn, now)?;

    if !caps.atomic_compare_and_set {
        return Err(StoreError::CapabilityNotSupported(
            "atomic_compare_and_set".into(),
        ));
    }
    if !caps.monotonic_fencing_token {
        return Err(StoreError::CapabilityNotSupported(
            "monotonic_fencing_token".into(),
        ));
    }
    if op.lease.key() != &op.key {
        return Err(StoreError::InvalidKey(
            "compare-and-set key does not match lease key".into(),
        ));
    }
    if op.new_record.key != op.key {
        return Err(StoreError::InvalidKey(
            "compare-and-set key does not match record key".into(),
        ));
    }
    if op.new_record.owner != *op.lease.owner() || op.new_record.fence != op.lease.fence() {
        return Err(StoreError::StaleFence);
    }
    if op.new_record.payload.len() > caps.max_value_bytes {
        return Err(StoreError::PayloadTooLarge {
            actual: op.new_record.payload.len(),
            max: caps.max_value_bytes,
        });
    }

    validate_fenced_mutation_sync(conn, &op.lease, now)?;
    let current_fence = current_fence_sync(conn, &op.key)?;

    if op.lease.fence().get() < current_fence {
        return Err(StoreError::StaleFence);
    }

    let existing = get_sync(conn, &op.key, now)?;

    match (op.expected_generation, existing) {
        (None, None) => {
            insert_or_replace_record_sync(conn, &op.new_record)?;
            insert_or_replace_fence_sync(conn, &op.key, op.lease.fence().get())?;
            Ok(CompareAndSetResult::Success)
        }
        (Some(expected), Some(current)) => {
            if current.generation != expected {
                return Ok(CompareAndSetResult::Conflict {
                    current: Some(current),
                });
            }
            if (current.state_class.requires_monotonic_generation()
                || op.new_record.state_class.requires_monotonic_generation())
                && op.new_record.generation <= current.generation
            {
                return Ok(CompareAndSetResult::Conflict {
                    current: Some(current),
                });
            }
            insert_or_replace_record_sync(conn, &op.new_record)?;
            insert_or_replace_fence_sync(conn, &op.key, op.lease.fence().get())?;
            Ok(CompareAndSetResult::Success)
        }
        (None, Some(current)) => Ok(CompareAndSetResult::Conflict {
            current: Some(current),
        }),
        (Some(_), None) => Ok(CompareAndSetResult::Conflict { current: None }),
    }
}

pub(crate) fn delete_fenced_sync(
    conn: &Connection,
    lease: &LeaseGuard,
    caps: &BackendCapabilities,
    now: Timestamp,
) -> Result<(), StoreError> {
    prune_sync(conn, now)?;

    if !caps.monotonic_fencing_token {
        return Err(StoreError::CapabilityNotSupported(
            "monotonic_fencing_token".into(),
        ));
    }

    validate_fenced_mutation_sync(conn, lease, now)?;
    let current_fence = current_fence_sync(conn, lease.key())?;

    if lease.fence().get() < current_fence {
        return Err(StoreError::StaleFence);
    }

    let removed = conn
        .execute(
            r#"
        DELETE FROM session_records
        WHERE tenant = ?1 AND nf_kind = ?2 AND key_type = ?3 AND stable_id = ?4
        "#,
            params![
                lease.key().tenant.as_str(),
                lease.key().nf_kind.as_str(),
                lease.key().key_type.to_string(),
                lease.key().stable_id.as_ref(),
            ],
        )
        .map_err(|e| StoreError::BackendUnavailable(e.to_string()))?;
    if removed > 0 {
        advance_restore_scan_revision_sync(conn)?;
    }

    insert_or_replace_fence_sync(conn, lease.key(), lease.fence().get())?;

    Ok(())
}

pub(crate) fn refresh_ttl_sync(
    conn: &Connection,
    lease: &LeaseGuard,
    ttl: Duration,
    caps: &BackendCapabilities,
    now: Timestamp,
) -> Result<(), StoreError> {
    let expires_at = checked_session_deadline(now, ttl)?;
    prune_sync(conn, now)?;

    if !caps.per_key_ttl {
        return Err(StoreError::CapabilityNotSupported("per_key_ttl".into()));
    }
    if !caps.monotonic_fencing_token {
        return Err(StoreError::CapabilityNotSupported(
            "monotonic_fencing_token".into(),
        ));
    }

    validate_fenced_mutation_sync(conn, lease, now)?;
    let current_fence = current_fence_sync(conn, lease.key())?;

    if lease.fence().get() < current_fence {
        return Err(StoreError::StaleFence);
    }

    let record = get_sync(conn, lease.key(), now)?;
    let Some(mut record) = record else {
        return Err(StoreError::NotFound);
    };

    record.expires_at = Some(expires_at);

    insert_or_replace_record_sync(conn, &record)?;
    insert_or_replace_fence_sync(conn, lease.key(), lease.fence().get())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use opc_types::{NetworkFunctionKind, TenantId};

    #[test]
    fn raw_get_returns_logically_expired_row_without_deleting_it() {
        let conn = Connection::open_in_memory().expect("in-memory SQLite");
        conn.execute_batch(
            r#"
            CREATE TABLE session_records (
                tenant TEXT NOT NULL,
                nf_kind TEXT NOT NULL,
                key_type TEXT NOT NULL,
                stable_id BLOB NOT NULL,
                generation INTEGER NOT NULL,
                owner TEXT NOT NULL,
                fence INTEGER NOT NULL,
                state_class TEXT NOT NULL,
                state_type TEXT NOT NULL,
                expires_at TEXT,
                payload BLOB NOT NULL,
                encoding INTEGER NOT NULL,
                PRIMARY KEY (tenant, nf_kind, key_type, stable_id)
            );
            "#,
        )
        .expect("session table");
        let key = SessionKey {
            tenant: TenantId::from_static("raw-get-tenant"),
            nf_kind: NetworkFunctionKind::smf(),
            key_type: SessionKeyType::PduSession,
            stable_id: Bytes::from_static(b"raw-get-key")
                .try_into()
                .expect("stable ID"),
        };
        let expires_at =
            Timestamp::from_str("2026-08-25T00:00:00.000000000Z").expect("expiry timestamp");
        conn.execute(
            "INSERT INTO session_records \
             (tenant, nf_kind, key_type, stable_id, generation, owner, fence, state_class, state_type, expires_at, payload, encoding) \
             VALUES (?1, ?2, ?3, ?4, 7, 'raw-get-owner', 9, 'authoritative-session', 'raw-get-state', ?5, X'0102', 0)",
            params![
                key.tenant.as_str(),
                key.nf_kind.as_str(),
                key.key_type.to_string(),
                key.stable_id.as_ref(),
                format_rfc3339_normalized(expires_at),
            ],
        )
        .expect("expired row");

        let raw = get_raw_sync(&conn, &key)
            .expect("raw read")
            .expect("raw row remains present");
        assert_eq!(raw.key, key);
        assert_eq!(raw.generation, Generation::new(7));
        assert_eq!(raw.fence, FenceToken::new(9));
        assert_eq!(raw.expires_at, Some(expires_at));

        let logical_time =
            Timestamp::from_str("2026-08-25T00:00:00.000000001Z").expect("logical timestamp");
        assert_eq!(
            get_sync(&conn, &key, logical_time).expect("logical read"),
            None
        );
        assert_eq!(
            conn.query_row("SELECT COUNT(*) FROM session_records", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("raw row count"),
            1,
            "neither raw nor logical get physically prunes the expired row"
        );
    }

    #[test]
    fn restore_continuation_uses_primary_key_range_search() {
        let conn = Connection::open_in_memory().expect("in-memory SQLite");
        conn.execute_batch(
            r#"
            CREATE TABLE session_records (
                tenant TEXT NOT NULL,
                nf_kind TEXT NOT NULL,
                key_type TEXT NOT NULL,
                stable_id BLOB NOT NULL,
                generation INTEGER NOT NULL,
                owner TEXT NOT NULL,
                fence INTEGER NOT NULL,
                state_class TEXT NOT NULL,
                state_type TEXT NOT NULL,
                expires_at TEXT,
                payload BLOB NOT NULL,
                encoding INTEGER NOT NULL,
                PRIMARY KEY (tenant, nf_kind, key_type, stable_id)
            );
            "#,
        )
        .expect("restore table");
        let explain_sql = format!("EXPLAIN QUERY PLAN {RESTORE_SCAN_SEEK_PAGE_SQL}");
        let mut stmt = conn.prepare(&explain_sql).expect("prepare query plan");
        let details = stmt
            .query_map(
                named_params! {
                    ":snapshot_time": "2026-07-12T00:00:00.000000000Z",
                    ":seek_tenant": "tenant-a",
                    ":seek_nf_kind": "upf",
                    ":seek_key_type": "pdu-session",
                    ":seek_stable_id": b"seek".as_slice(),
                    ":query_limit": 4097_i64,
                },
                |row| row.get::<_, String>(3),
            )
            .expect("explain continuation")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect query plan");
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("SEARCH session_records")
                    && detail.contains("tenant")
                    && detail.contains(">")),
            "continuation must be an indexed tuple range search: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("SCAN session_records")),
            "continuation cannot restart a full index scan: {details:?}"
        );
    }

    #[test]
    fn restore_scan_progress_budget_interrupts_and_is_removed_afterward() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            crate::sqlite::SqliteWorkDeadline::RealTime(
                std::time::Instant::now() + Duration::from_secs(5),
            ),
        );
        let error = guard
            .query_row(
                r#"
                WITH RECURSIVE numbers(value) AS (
                    SELECT 1
                    UNION ALL
                    SELECT value + 1 FROM numbers WHERE value < 100000000
                )
                SELECT sum(value) FROM numbers
                "#,
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect_err("fixed restore work budget must interrupt unbounded SQLite work");
        assert_eq!(
            restore_scan_sqlite_error(error),
            StoreError::RestoreScanWorkBudgetExceeded
        );

        drop(guard);
        assert_eq!(
            conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0))
                .expect("progress handler is removed after the bounded scan"),
            1
        );
    }

    #[tokio::test]
    async fn consensus_restore_real_row_budget_remains_terminal_when_caller_cancels() {
        let backend = crate::sqlite::SqliteSessionBackend::in_memory().unwrap();
        let mut conn = backend.conn.lock().await;
        conn.execute(
            "INSERT INTO session_records VALUES (?1, 'upf', 'pdu-session', ?2, \
             1, 'owner', 1, 'critical', 'state', NULL, X'00', 0)",
            rusqlite::params!["t".repeat(RESTORE_SCAN_TENANT_MAX_BYTES + 1), [0x22_u8; 16]],
        )
        .unwrap();
        let cancellation = Arc::new(AtomicBool::new(false));
        let hook_cancellation = Arc::clone(&cancellation);
        // Cancellation arrives after the initial deadline check while SQLite
        // prepares the real page query. This small query does not exhaust the
        // VM budget; its oversized persisted field independently fails the
        // metadata bound before any candidate is loaded.
        conn.authorizer(Some(move |context: rusqlite::hooks::AuthContext<'_>| {
            if matches!(
                context.action,
                rusqlite::hooks::AuthAction::Read {
                    table_name: "session_records",
                    ..
                }
            ) {
                hook_cancellation.store(true, Ordering::Release);
            }
            rusqlite::hooks::Authorization::Allow
        }))
        .unwrap();
        let result = scan_restore_records_sync(
            &mut conn,
            RestoreScanRequest::all(1),
            Timestamp::from_str("2026-08-25T00:00:00Z").unwrap(),
            Arc::clone(&cancellation),
            SqliteWorkDeadline::tokio(tokio::time::Instant::now() + Duration::from_secs(5)),
            RestoreScanValidationProfile::Consensus,
        );
        conn.authorizer(
            None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>,
        )
        .unwrap();
        assert!(cancellation.load(Ordering::Acquire));
        assert_eq!(result, Err(StoreError::RestoreScanWorkBudgetExceeded));
    }

    #[tokio::test(start_paused = true)]
    async fn consensus_restore_metadata_exhaustion_remains_terminal_after_caller_expiry() {
        for cancel in [false, true] {
            let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
            let cancellation = Arc::new(AtomicBool::new(false));
            let budget = Duration::from_millis(20);
            let guard = install_restore_scan_progress_budget(
                &mut conn,
                Arc::clone(&cancellation),
                SqliteWorkDeadline::tokio(tokio::time::Instant::now() + budget),
            );
            // Metadata accounting can exhaust its own bound without a SQLite
            // progress interrupt. A later clock or cancellation is not its cause.
            let result = restore_scan_budget_from_lengths(
                [RESTORE_SCAN_MAX_EXAMINED_METADATA_BYTES; 7],
                0,
                0,
            )
            .map(|_| ());
            assert_eq!(result, Err(StoreError::RestoreScanWorkBudgetExceeded));
            if cancel {
                cancellation.store(true, Ordering::Release);
            } else {
                tokio::time::advance(budget).await;
            }
            assert_eq!(
                guard.classify_result(result, RestoreScanValidationProfile::Consensus),
                Err(StoreError::RestoreScanWorkBudgetExceeded),
                "later cancellation={cancel} cannot relabel metadata exhaustion"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn consensus_restore_deadline_during_sqlite_progress_is_retryable() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        let budget = Duration::from_millis(20);
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            SqliteWorkDeadline::tokio(tokio::time::Instant::now() + budget),
        );
        tokio::time::advance(budget).await;
        let result = guard
            .query_row(
                "WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL \
                 SELECT n + 1 FROM numbers WHERE n < 100000000) SELECT SUM(n) FROM numbers",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(restore_scan_sqlite_error);
        assert!(matches!(
            guard.classify_result(result, RestoreScanValidationProfile::Consensus),
            Err(StoreError::BackendUnavailable(_))
        ));
        drop(guard);
        assert_eq!(
            conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0)),
            Ok(1)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn consensus_restore_deadline_after_fixed_work_exhaustion_keeps_terminal_error() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        let budget = Duration::from_secs(5);
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            SqliteWorkDeadline::tokio(tokio::time::Instant::now() + budget),
        );
        let result = guard
            .query_row(
                "WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL \
                 SELECT n + 1 FROM numbers WHERE n < 100000000) SELECT SUM(n) FROM numbers",
                [],
                |row| row.get::<_, i64>(0),
            )
            .map_err(restore_scan_sqlite_error);
        tokio::time::advance(budget).await;
        assert_eq!(
            guard.classify_result(result, RestoreScanValidationProfile::Consensus),
            Err(StoreError::RestoreScanWorkBudgetExceeded),
            "delayed delivery must preserve a real query-work failure"
        );
        drop(guard);
        assert_eq!(
            conn.query_row("SELECT 1", [], |row| row.get::<_, i64>(0)),
            Ok(1)
        );
    }

    #[test]
    fn restore_scan_progress_budget_interrupts_on_the_exact_callback_limit() {
        assert!(!restore_scan_callback_limit_reached(1_998, 2_000));
        assert!(restore_scan_callback_limit_reached(1_999, 2_000));
        assert!(restore_scan_callback_limit_reached(usize::MAX, 2_000));
    }

    #[test]
    fn restore_scan_progress_budget_observes_external_cancellation() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        let cancellation = Arc::new(AtomicBool::new(true));
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            cancellation,
            crate::sqlite::SqliteWorkDeadline::RealTime(
                std::time::Instant::now() + Duration::from_secs(5),
            ),
        );
        let error = guard
            .query_row(
                r#"
                WITH RECURSIVE numbers(value) AS (
                    SELECT 1
                    UNION ALL
                    SELECT value + 1 FROM numbers WHERE value < 100000000
                )
                SELECT sum(value) FROM numbers
                "#,
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect_err("cancelled restore work is interrupted");
        assert_eq!(
            restore_scan_sqlite_error(error),
            StoreError::RestoreScanWorkBudgetExceeded
        );
        drop(guard);
    }

    #[test]
    fn restore_scan_progress_budget_observes_the_outer_absolute_deadline() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            SqliteWorkDeadline::RealTime(std::time::Instant::now()),
        );
        let error = guard
            .query_row(
                r#"
                WITH RECURSIVE numbers(value) AS (
                    SELECT 1
                    UNION ALL
                    SELECT value + 1 FROM numbers WHERE value < 100000000
                )
                SELECT sum(value) FROM numbers
                "#,
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect_err("expired outer deadline interrupts SQLite work");
        assert_eq!(
            restore_scan_sqlite_error(error),
            StoreError::RestoreScanWorkBudgetExceeded
        );
        drop(guard);
    }

    #[tokio::test]
    async fn sqlite_clock_restore_progress_follows_the_outer_tokio_deadline() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        tokio::time::pause();
        let frozen = tokio::time::Instant::now();
        let budget = Duration::from_millis(20);
        std::thread::sleep(Duration::from_millis(40));
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            SqliteWorkDeadline::tokio(frozen + budget),
        );
        let sql = "WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL \
                   SELECT n + 1 FROM numbers WHERE n < 10000) SELECT SUM(n) FROM numbers";
        assert_eq!(
            guard
                .query_row(sql, [], |row| row.get::<_, i64>(0))
                .expect("real setup time cannot expire the frozen caller"),
            50_005_000
        );
        assert_eq!(tokio::time::Instant::now(), frozen);
        tokio::time::advance(budget).await;
        let error = guard
            .query_row(sql, [], |row| row.get::<_, i64>(0))
            .expect_err("the progress hook must observe the advanced caller deadline");
        assert_eq!(
            restore_scan_sqlite_error(error),
            StoreError::RestoreScanWorkBudgetExceeded
        );
        drop(guard);
    }

    #[tokio::test]
    async fn sqlite_clock_restore_query_keeps_its_independent_wall_time_cap() {
        let mut conn = Connection::open_in_memory().expect("in-memory SQLite");
        tokio::time::pause();
        let frozen = tokio::time::Instant::now();
        let deadline = SqliteWorkDeadline::tokio(frozen + Duration::from_secs(5));
        let guard = install_restore_scan_progress_budget(
            &mut conn,
            Arc::new(AtomicBool::new(false)),
            deadline.clone(),
        );
        std::thread::sleep(Duration::from_millis(
            RESTORE_SCAN_MAX_SQLITE_WORK_MILLIS + 20,
        ));
        assert_eq!(tokio::time::Instant::now(), frozen);
        assert!(
            !deadline.is_elapsed(),
            "the caller's budget is still frozen"
        );
        let error = guard
            .query_row(
                "WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL \
             SELECT n + 1 FROM numbers WHERE n < 10000) SELECT SUM(n) FROM numbers",
                [],
                |row| row.get::<_, i64>(0),
            )
            .expect_err("the independent wall-clock cap still bounds SQLite work");
        assert_eq!(
            restore_scan_sqlite_error(error),
            StoreError::RestoreScanWorkBudgetExceeded
        );
        drop(guard);
    }
}
