//! Storage API for session state (RFC 004 §7): the `SessionBackend` trait,
//! fenced compare-and-set and batch operations, the ordered replication-log
//! entry format consumed by the quorum layer, and `EncryptingSessionBackend`,
//! a wrapper that seals payloads before they leave process memory.
//!
//! Every mutation is authorized by a `LeaseGuard`; backends enforce the
//! fencing rule that a write carrying a token lower than the key's recorded
//! fence is rejected, so a stale owner can never overwrite a newer one.

use std::{fmt, future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use futures_util::future::join_all;
use opc_key::{KeyProvider, RemoteSealProvider};
use opc_types::{NetworkFunctionKind, TenantId, Timestamp};
use sha2::{Digest, Sha256};

use crate::{
    capability::BackendCapabilities,
    consensus::types::validate_fenced_transition_v2_batch,
    error::{LeaseError, StoreError},
    fenced_transition::{
        AtomicFencedTransitionCapability, FencedTransitionExecuteError, FencedTransitionMutation,
        FencedTransitionObservation, FencedTransitionOutcome, FencedTransitionRequest,
        FencedTransitionRequestId, FencedTransitionStatus, FencedTransitionV2Capability,
        FencedTransitionV2Effect, FencedTransitionV2HistoryState, FencedTransitionV2Request,
        FencedTransitionV2Status, PreparedFencedTransition, PreparedFencedTransitionLookup,
        PreparedFencedTransitionProtection,
    },
    fenced_transition_journal::{
        FencedTransitionV2JournalScope, FencedTransitionV2PreparedJournal,
        FencedTransitionV2RecoveryJournal, PreparedFencedTransitionJournal,
    },
    lease::{LeaseGuard, SessionLeaseManager},
    model::{FenceToken, Generation, OwnerId, SessionKey},
    record::{EncryptedSessionPayload, SessionPayloadEncoding, StoredSessionRecord},
    restore::{RestoreScanCursorProfile, RestoreScanPage, RestoreScanRequest},
    topology::{ReplicaId, ReplicaTlsIdentity},
    ttl::{
        checked_session_deadline, validate_session_ttl, validate_stored_record_expiry_at,
        validate_stored_record_expiry_profile,
    },
};
use crate::{
    SessionConsumerOperation, SessionConsumerRequest, SessionConsumerRequestId,
    SessionConsumerScope, SessionConsumerStoreError,
};

mod protected_v2_recovery;

pub use protected_v2_recovery::ProtectedFencedTransitionV2Backend;
use protected_v2_recovery::{reject_v1_id_retained_by_recovery_journal, ProtectedV2RecoveryParts};

/// Per-watcher buffer size for replication watch streams.
///
/// Slow consumers are disconnected once this many entries are queued so watch
/// fan-out cannot grow memory without bound. Consumers should resume from the
/// last processed sequence.
pub const WATCH_CHANNEL_CAPACITY: usize = 64;

/// Maximum number of already-applied entries retained by one newly-created
/// replication watch.
///
/// The backlog and live channel are independently capped at this value. A
/// request farther behind than this bounded handoff window fails closed rather
/// than silently skipping history with
/// [`StoreError::ReplicationWatchCatchUpRequired`]; callers must obtain a
/// coherent snapshot or full catch-up that proves a resume position before
/// reconnecting.
pub const MAX_REPLICATION_WATCH_BACKLOG_ENTRIES: usize = WATCH_CHANNEL_CAPACITY;

/// Maximum depth of a replication operation tree, counting its root as one.
///
/// This fixed fleet-wide admission limit keeps post-decode validation,
/// cryptographic-provider work, and the built-in replay adapters bounded. It
/// is deliberately not configurable per replica because different limits
/// could make replicas disagree about the same ordered log entry. Versioned
/// `opc-session-net` protocol v5 pins and enforces this limit during
/// pre-allocation wire decoding.
pub const MAX_REPLICATION_OPERATION_DEPTH: usize = 16;

/// Maximum number of operation nodes in one replication entry.
///
/// Every leaf and every batch container, including [`ReplicationOp::Batch`],
/// counts as one node.
/// The limit is fixed across the SDK so all replicas make the same admission
/// decision and a nested entry cannot trigger unbounded provider calls.
pub const MAX_REPLICATION_OPERATIONS_PER_ENTRY: usize = 256;

/// Maximum number of entries returned by one replication-log range request.
///
/// The limit is model-wide: direct adapters, wrappers, quorum-backed reads,
/// and authenticated transport all enforce the same allocation and work
/// boundary.
pub const MAX_REPLICATION_LOG_PAGE_ENTRIES: usize = 65_536;

/// Minimum UTF-8 width of a durable replication transaction identity.
pub const REPLICATION_TX_ID_MIN_BYTES: usize = 1;

/// Maximum UTF-8 width of a durable replication transaction identity.
///
/// The limit is model-wide rather than transport-specific: direct callers,
/// persisted rows, snapshots, rebuilds, watches, and authenticated peers all
/// admit the same bounded representation.
pub const REPLICATION_TX_ID_MAX_BYTES: usize = 128;

/// Width of the canonical lowercase hexadecimal representation minted from a
/// 16-byte committed consensus request identity.
pub const REPLICATION_TX_ID_CANONICAL_BYTES: usize = 32;

/// Error returned when a replication transaction identity violates its
/// model-wide width contract.
///
/// The error never contains the rejected value or its observed width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid replication transaction ID")]
pub struct ReplicationTxIdError;

/// Typed, bounded identity of one durable replication transaction.
///
/// New consensus-coordinator writes use [`Self::from_request_bytes`], which
/// emits exactly 32 lowercase hexadecimal bytes from the committed 16-byte
/// request identity. Existing 1-through-128-byte UTF-8 values remain valid and
/// are preserved byte-for-byte for mixed-version replay and rollback. Legacy
/// values are opaque: this type never trims, folds case, parses numbers, or
/// otherwise normalizes them, because doing so could collapse two previously
/// distinct fork/idempotency identities.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReplicationTxId(String);

impl ReplicationTxId {
    /// Validate and retain one legacy-compatible opaque identity.
    ///
    /// New production coordinators should use [`Self::from_request_bytes`].
    pub fn new(value: &str) -> Result<Self, ReplicationTxIdError> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }

    /// Mint the canonical identity for a committed 16-byte request identity.
    pub fn from_request_bytes(request_id: [u8; 16]) -> Self {
        Self(crate::hex::encode_lower(&request_id))
    }

    /// Borrow the exact persisted and wire representation.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Return the encoded UTF-8 width.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return whether the encoded identity is empty.
    ///
    /// This is always false for a constructed value and is provided alongside
    /// [`Self::len`] for conventional collection-like inspection.
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Return whether this value has the canonical coordinator representation.
    pub fn is_canonical(&self) -> bool {
        self.0.len() == REPLICATION_TX_ID_CANONICAL_BYTES
            && self
                .0
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    fn validate(value: &str) -> Result<(), ReplicationTxIdError> {
        if (REPLICATION_TX_ID_MIN_BYTES..=REPLICATION_TX_ID_MAX_BYTES).contains(&value.len()) {
            Ok(())
        } else {
            Err(ReplicationTxIdError)
        }
    }
}

impl TryFrom<String> for ReplicationTxId {
    type Error = ReplicationTxIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(value.as_str())?;
        Ok(Self(value))
    }
}

#[allow(clippy::try_from_instead_of_from_str)]
impl TryFrom<&str> for ReplicationTxId {
    type Error = ReplicationTxIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl std::str::FromStr for ReplicationTxId {
    type Err = ReplicationTxIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl From<[u8; 16]> for ReplicationTxId {
    fn from(value: [u8; 16]) -> Self {
        Self::from_request_bytes(value)
    }
}

impl AsRef<str> for ReplicationTxId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for ReplicationTxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplicationTxId([redacted])")
    }
}

impl serde::Serialize for ReplicationTxId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

struct ReplicationTxIdVisitor;

impl serde::de::Visitor<'_> for ReplicationTxIdVisitor {
    type Value = ReplicationTxId;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a bounded replication transaction identity")
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        ReplicationTxId::new(value).map_err(|_| E::custom("invalid replication transaction ID"))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        ReplicationTxId::try_from(value)
            .map_err(|_| E::custom("invalid replication transaction ID"))
    }
}

impl<'de> serde::Deserialize<'de> for ReplicationTxId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_string(ReplicationTxIdVisitor)
    }
}

/// Atomic compare-and-set operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CompareAndSet {
    /// Key being mutated. Must equal both the lease's key and the new
    /// record's key, otherwise the backend rejects the op with
    /// `StoreError::InvalidKey` before touching state.
    pub key: SessionKey,
    /// Lease credential authorizing this fenced mutation.
    pub lease: LeaseGuard,
    /// `None` means the key must not exist yet.
    pub expected_generation: Option<Generation>,
    /// Replacement record written if the expectation holds. Its `owner` and
    /// `fence` must match the lease, and for state classes that require
    /// monotonic generations its `generation` must be strictly greater than
    /// the current record's, or the CAS reports a conflict.
    pub new_record: StoredSessionRecord,
}

/// Outcome of a compare-and-set operation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CompareAndSetResult {
    /// The generation expectation held and the new record was written
    /// (durably, for backends that persist).
    Success,
    /// The expectation failed — the current generation differed from
    /// `expected_generation`, or the existence expectation was wrong — and
    /// nothing was written. Callers should re-read (or use `current`) to
    /// re-derive the mutation before retrying.
    Conflict {
        /// The current record, if any.
        current: Option<StoredSessionRecord>,
    },
}

/// A single operation inside a batch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SessionOp {
    /// Unfenced point read of one record (expired records read as absent).
    Get {
        /// Key to look up.
        key: SessionKey,
    },
    /// Fenced compare-and-set, with the same expectation semantics as
    /// `SessionBackend::compare_and_set`.
    CompareAndSet(CompareAndSet),
    /// Fenced delete of the record covered by the lease. The key's recorded
    /// fence is retained after deletion so stale owners stay fenced out.
    DeleteFenced {
        /// Lease credential naming the key to delete and proving ownership.
        lease: LeaseGuard,
    },
    /// Fenced extension of the record's TTL without changing its payload or
    /// generation.
    RefreshTtl {
        /// Lease credential naming the key and proving ownership.
        lease: LeaseGuard,
        /// New time-to-live measured from the backend's current clock; it
        /// replaces (rather than adds to) the previous deadline.
        ttl: Duration,
    },
}

/// Payload-free metadata used to preflight caller-authored record expiry.
///
/// The descriptor deliberately excludes the session key, owner, generation,
/// fence, state type, and payload. It can therefore cross an authenticated
/// coordinator boundary without widening the plaintext or redaction surface.
/// At most [`MAX_RECORD_EXPIRY_PREFLIGHTS`] descriptors may be submitted in
/// one call.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordExpiryPreflight {
    expires_at: Option<Timestamp>,
    state_class: crate::model::StateClass,
}

impl RecordExpiryPreflight {
    /// Build the payload-free expiry descriptor for one record.
    pub const fn from_record(record: &StoredSessionRecord) -> Self {
        Self {
            expires_at: record.expires_at,
            state_class: record.state_class,
        }
    }

    /// Whether this descriptor carries a finite absolute deadline.
    pub const fn is_finite(self) -> bool {
        self.expires_at.is_some()
    }

    /// Validate profile-only rules without claiming clock authority.
    pub fn validate_profile(self) -> Result<(), StoreError> {
        crate::ttl::validate_record_expiry_profile(self.expires_at, self.state_class)
    }

    /// Validate this descriptor at one coordinator authority timestamp.
    pub fn validate_at(self, reference_timestamp: Timestamp) -> Result<(), StoreError> {
        crate::ttl::validate_record_expiry_at(
            self.expires_at,
            self.state_class,
            reference_timestamp,
        )
    }
}

impl std::fmt::Debug for RecordExpiryPreflight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordExpiryPreflight")
            .field("expires_at", &self.expires_at.map(|_| "<redacted>"))
            .field("state_class", &"<redacted>")
            .finish()
    }
}

/// Maximum payload-free record-expiry descriptors in one authority preflight.
pub const MAX_RECORD_EXPIRY_PREFLIGHTS: usize = 256;

/// Derive bounded, payload-free expiry descriptors for every CAS in a batch.
pub fn record_expiry_preflights(
    ops: &[SessionOp],
) -> Result<Vec<RecordExpiryPreflight>, StoreError> {
    validate_session_ops_profile(ops)?;
    let count = ops
        .iter()
        .filter(|op| matches!(op, SessionOp::CompareAndSet(_)))
        .count();
    if count > MAX_RECORD_EXPIRY_PREFLIGHTS {
        return Err(StoreError::RecordExpiryPreflightLimitExceeded);
    }
    Ok(ops
        .iter()
        .filter_map(|op| match op {
            SessionOp::CompareAndSet(op) => {
                Some(RecordExpiryPreflight::from_record(&op.new_record))
            }
            SessionOp::Get { .. }
            | SessionOp::DeleteFenced { .. }
            | SessionOp::RefreshTtl { .. } => None,
        })
        .collect())
}

/// Validate a bounded descriptor set without claiming clock authority.
pub fn validate_record_expiry_preflights_profile(
    preflights: &[RecordExpiryPreflight],
) -> Result<(), StoreError> {
    if preflights.len() > MAX_RECORD_EXPIRY_PREFLIGHTS {
        return Err(StoreError::RecordExpiryPreflightLimitExceeded);
    }
    preflights
        .iter()
        .try_for_each(|preflight| preflight.validate_profile())
}

/// Validate a bounded descriptor set at one coordinator authority timestamp.
pub fn validate_record_expiry_preflights_at(
    preflights: &[RecordExpiryPreflight],
    reference_timestamp: Timestamp,
) -> Result<(), StoreError> {
    validate_record_expiry_preflights_profile(preflights)?;
    preflights
        .iter()
        .try_for_each(|preflight| preflight.validate_at(reference_timestamp))
}

impl SessionOp {
    /// Validate every caller-supplied lease guard carried by this operation.
    pub(crate) fn validate_lease_guards(&self) -> Result<(), StoreError> {
        match self {
            Self::CompareAndSet(op) => op.lease.validate_profile(),
            Self::DeleteFenced { lease } | Self::RefreshTtl { lease, .. } => {
                lease.validate_profile()
            }
            Self::Get { .. } => Ok(()),
        }
    }

    /// Validate every caller-supplied TTL carried by this operation.
    ///
    /// Adapters should preflight an entire batch before performing any slot so
    /// a malformed later TTL cannot leave an earlier mutation committed.
    pub fn validate_ttls(&self) -> Result<(), StoreError> {
        match self {
            Self::RefreshTtl { ttl, .. } => validate_session_ttl(*ttl),
            Self::Get { .. } | Self::CompareAndSet(_) | Self::DeleteFenced { .. } => Ok(()),
        }
    }

    /// Validate every caller-authored deadline against one operation authority
    /// timestamp.
    pub fn validate_record_expiry_at(
        &self,
        reference_timestamp: Timestamp,
    ) -> Result<(), StoreError> {
        match self {
            Self::CompareAndSet(op) => {
                validate_stored_record_expiry_at(&op.new_record, reference_timestamp)
            }
            Self::Get { .. } | Self::DeleteFenced { .. } | Self::RefreshTtl { .. } => Ok(()),
        }
    }

    /// Validate time-independent record-expiry profile rules.
    pub fn validate_record_expiry_profile(&self) -> Result<(), StoreError> {
        match self {
            Self::CompareAndSet(op) => validate_stored_record_expiry_profile(&op.new_record),
            Self::Get { .. } | Self::DeleteFenced { .. } | Self::RefreshTtl { .. } => Ok(()),
        }
    }
}

/// Validate all TTL-bearing operations in a batch before executing any slot.
pub fn validate_session_ops_ttls(ops: &[SessionOp]) -> Result<(), StoreError> {
    ops.iter().try_for_each(SessionOp::validate_ttls)
}

/// Preflight all TTL and absolute-record-expiry inputs in a batch.
///
/// Callers capture `reference_timestamp` once and invoke this before any slot,
/// lock, transaction, provider, watcher, or log mutation.
pub fn validate_session_ops_at(
    ops: &[SessionOp],
    reference_timestamp: Timestamp,
) -> Result<(), StoreError> {
    validate_session_ops_ttls(ops)?;
    ops.iter()
        .try_for_each(|op| op.validate_record_expiry_at(reference_timestamp))
}

/// Validate batch TTLs and time-independent record-expiry profile rules.
///
/// This is safe at non-authoritative wrappers and clients. The mutation
/// coordinator must still call [`validate_session_ops_at`] with its own clock.
pub fn validate_session_ops_profile(ops: &[SessionOp]) -> Result<(), StoreError> {
    validate_session_ops_ttls(ops)?;
    ops.iter().try_for_each(SessionOp::validate_lease_guards)?;
    ops.iter()
        .try_for_each(SessionOp::validate_record_expiry_profile)
}

/// Result of a single batched operation.
///
/// `SessionBackend::batch` returns one entry per submitted op, in submission
/// order; partial failure is expressed per-slot rather than failing the whole
/// batch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SessionOpResult {
    /// Outcome of a `SessionOp::Get`: `Ok(None)` means no live record.
    Get(Result<Option<StoredSessionRecord>, StoreError>),
    /// Outcome of a `SessionOp::CompareAndSet`; a CAS conflict is reported
    /// inside the `Ok` value, not as a `StoreError`.
    CompareAndSet(Result<CompareAndSetResult, StoreError>),
    /// Outcome of a `SessionOp::DeleteFenced`.
    DeleteFenced(Result<(), StoreError>),
    /// Outcome of a `SessionOp::RefreshTtl`; `Err(StoreError::NotFound)`
    /// means the record no longer exists (e.g. its TTL already elapsed).
    RefreshTtl(Result<(), StoreError>),
}

/// One position in the ordered replication log (RFC 004 §11.2).
///
/// The Openraft state machine emits this application journal only after commit;
/// caches, watches, and restore consumers use it as a domain cursor. It is not
/// a second election or consensus log.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationEntry {
    /// 1-based, gap-free committed application position. Local adapters reject
    /// entries that would create a gap or diverge from an already-applied
    /// sequence.
    pub sequence: u64,
    /// Unique id of the originating write, used to tell idempotent
    /// re-delivery of the same entry apart from a divergent entry that
    /// collides on `sequence`.
    pub tx_id: ReplicationTxId,
    /// The fenced mutation to replay when applying this entry.
    /// Encoded as `effects` so older readers requiring implicit-policy `op`
    /// entries refuse this policy-bearing format.
    #[serde(rename = "effects")]
    pub op: ReplicationOp,
    /// Committed command time used for cleanup and TTL verification.
    /// Ordering authority is `sequence`, never a wall-clock last-writer-wins
    /// comparison.
    pub timestamp: Timestamp,
    /// Producer-selected cleanup, retirement, recovery and command framing.
    /// This policy is required and never inferred from the mutation tree.
    pub replay_policy: crate::ReplicationReplayPolicy,
}

impl fmt::Debug for ReplicationEntry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReplicationEntry(<redacted>)")
    }
}

impl ReplicationEntry {
    /// Validate the entry's sequence, operation-tree bounds, and all nested
    /// TTL/deadline metadata.
    ///
    /// A replicated absolute deadline may be earlier than the requested TTL
    /// (which is fail-closed), but it may not materially extend beyond
    /// `entry.timestamp + ttl`. A one-microsecond compatibility tolerance
    /// admits nanosecond rounding from legacy floating-point entries. This
    /// prevents a compatibility peer from pairing a bounded audit TTL with a
    /// deadline far beyond its claimed entry timestamp. In the production
    /// profile Openraft commits the application entry and its effective
    /// logical time.
    pub fn validate(&self) -> Result<(), StoreError> {
        self.validate_sequence()?;
        self.replay_policy.validate()?;
        self.op.validate_ttls_at(self.timestamp)
    }

    /// Whether this validated entry follows an exact outward replication cursor.
    ///
    /// Ordinary entries are contiguous. A recovery entry may bridge only its
    /// explicitly recorded predecessor to the committed recovery floor plus one.
    /// This checks ordering, not the authority of the caller supplying an entry.
    pub fn is_successor_of(&self, previous: u64) -> Result<bool, StoreError> {
        self.validate()?;
        replication_entry_follows(previous, self)
    }

    /// Whether this entry satisfies an inclusive outward watch cursor.
    ///
    /// The exact requested row is valid, including a recovery row at its own
    /// resume cursor. A recovery jump must name the preceding delivered cursor.
    /// Replication append validation uses [`Self::is_successor_of`].
    pub fn matches_watch_cursor(&self, expected: u64) -> Result<bool, StoreError> {
        self.validate()?;
        if matches!(
            self.replay_policy.recovery,
            crate::ReplicationRecoveryBoundary::Recover { .. }
        ) && self.replay_policy.async_fence_floor.checked_add(1) != Some(self.sequence)
        {
            return Ok(false);
        }
        let expected = expected.max(1);
        Ok(self.sequence == expected || replication_entry_follows(expected - 1, self)?)
    }

    /// Consume and return this entry only when all replication invariants hold.
    ///
    /// On rejection, the operation tree is dismantled iteratively before the
    /// error is returned. Backend and protocol boundaries should prefer this
    /// method for caller-owned entries so even an extremely deep value built
    /// through the direct Rust API cannot overflow the stack while being
    /// dropped.
    pub fn into_validated(self) -> Result<Self, StoreError> {
        match self.validate() {
            Ok(()) => Ok(self),
            Err(error) => {
                self.discard_operation_iteratively();
                Err(error)
            }
        }
    }

    /// Validate the scalar replication-log position.
    ///
    /// Sequence zero is reserved for an empty log head and is never a valid
    /// entry position. This check is deliberately cheap so adapters can call
    /// it before locking state, invoking cryptography, or performing I/O.
    /// It does not prove contiguity, uniqueness, leadership, or commitment.
    pub fn validate_sequence(&self) -> Result<(), StoreError> {
        if self.sequence == 0 {
            return Err(StoreError::InvalidReplicationSequence);
        }
        Ok(())
    }

    fn discard_operation_iteratively(self) {
        let Self { op, .. } = self;
        discard_replication_op_iteratively(op);
    }
}

fn discard_replication_op_iteratively(root: ReplicationOp) {
    let mut pending = vec![vec![root].into_iter()];
    while let Some(current) = pending.last_mut() {
        match current.next() {
            Some(ReplicationOp::Batch { ops }) => pending.push(ops.into_iter()),
            Some(_) => {}
            None => {
                pending.pop();
            }
        }
    }
}

fn discard_replication_entries_iteratively(entries: Vec<ReplicationEntry>) {
    for entry in entries {
        entry.discard_operation_iteratively();
    }
}

/// Normalized inclusive start position for a replication watch.
///
/// Application-journal entries are 1-based, so the empty-head sentinel zero
/// means the same thing as sequence one. Any non-zero value is retained
/// exactly. A future cursor waits without receiving lower entries, including
/// the terminal `u64::MAX` cursor. Once a terminal entry is delivered, the
/// stream closes because no reconnect position can be represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicationWatchCursor {
    first_sequence: u64,
}

impl ReplicationWatchCursor {
    /// Normalize one caller-supplied inclusive watch position.
    pub const fn new(start_sequence: u64) -> Self {
        Self {
            first_sequence: if start_sequence == 0 {
                1
            } else {
                start_sequence
            },
        }
    }

    /// Return the normalized inclusive first sequence.
    pub const fn first_sequence(self) -> u64 {
        self.first_sequence
    }

    /// Reject a position already removed from retained history.
    ///
    /// `resume_from` identifies the first retained entry, but callers may use
    /// it only after installing state that coherently covers the compacted
    /// interval.
    pub fn ensure_not_compacted(self, compacted_through: u64) -> Result<(), StoreError> {
        if compacted_through != 0 && self.first_sequence <= compacted_through {
            let resume_from = compacted_through.checked_add(1).ok_or_else(|| {
                StoreError::BackendUnavailable("replication sequence exhausted".to_string())
            })?;
            return Err(StoreError::ReplicationLogCursorCompacted { resume_from });
        }
        Ok(())
    }
}

/// Enforce the exact inclusive cursor on a delegated watch before a wrapper
/// performs provider or cache work.
pub(crate) fn enforce_replication_watch_cursor(
    stream: futures_util::stream::BoxStream<'static, Result<ReplicationEntry, StoreError>>,
    start_sequence: u64,
) -> futures_util::stream::BoxStream<'static, Result<ReplicationEntry, StoreError>> {
    use futures_util::StreamExt;

    let cursor = ReplicationWatchCursor::new(start_sequence);
    stream
        .scan(Some(cursor.first_sequence()), |next_sequence, result| {
            let output = match next_sequence.take() {
                None => None,
                Some(expected) => match result {
                    Err(error) => Some(Err(error)),
                    Ok(entry) => match entry.into_validated() {
                        Ok(entry) if entry.matches_watch_cursor(expected).unwrap_or(false) => {
                            *next_sequence = entry.sequence.checked_add(1);
                            Some(Ok(entry))
                        }
                        Ok(entry) => {
                            discard_replication_entries_iteratively(vec![entry]);
                            Some(Err(StoreError::InvalidReplicationSequence))
                        }
                        Err(error) => Some(Err(error)),
                    },
                },
            };
            std::future::ready(output)
        })
        .boxed()
}

/// Checked inclusive interval for one replication-log page request.
///
/// Sequence zero is the empty-log head sentinel and normalizes to sequence
/// one. A zero limit represents an empty interval. Non-empty intervals are
/// inclusive from [`Self::first_sequence`] through [`Self::last_sequence`]
/// and never wrap. This type describes only a local read range; it grants no
/// sequencing, commit, compaction, or snapshot authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicationLogRange {
    first_sequence: u64,
    last_sequence: Option<u64>,
    limit: usize,
}

impl ReplicationLogRange {
    /// Validate and normalize one replication-log range before backend I/O.
    pub fn try_new(start: u64, limit: usize) -> Result<Self, StoreError> {
        if limit > MAX_REPLICATION_LOG_PAGE_ENTRIES {
            return Err(StoreError::ReplicationLogPageTooLarge {
                requested: limit,
                max: MAX_REPLICATION_LOG_PAGE_ENTRIES,
            });
        }
        let first_sequence = start.max(1);
        let last_sequence = if limit == 0 {
            None
        } else {
            let offset =
                u64::try_from(limit - 1).map_err(|_| StoreError::InvalidReplicationLogRange)?;
            Some(
                first_sequence
                    .checked_add(offset)
                    .ok_or(StoreError::InvalidReplicationLogRange)?,
            )
        };
        Ok(Self {
            first_sequence,
            last_sequence,
            limit,
        })
    }

    /// First inclusive sequence after normalizing the zero sentinel to one.
    pub const fn first_sequence(self) -> u64 {
        self.first_sequence
    }

    /// Last inclusive sequence, or `None` for a zero-limit empty interval.
    pub const fn last_sequence(self) -> Option<u64> {
        self.last_sequence
    }

    /// Maximum number of entries admitted by this request.
    pub const fn limit(self) -> usize {
        self.limit
    }

    /// Whether this request describes an empty interval.
    pub const fn is_empty(self) -> bool {
        self.last_sequence.is_none()
    }

    /// Reject a cursor at or below a non-zero compaction floor.
    ///
    /// A zero-limit request is empty and succeeds without consulting the
    /// floor. The typed resume point is always the first sequence after the
    /// compacted interval.
    pub fn ensure_not_compacted(self, compacted_through: u64) -> Result<(), StoreError> {
        if !self.is_empty() && compacted_through != 0 && self.first_sequence <= compacted_through {
            let resume_from = compacted_through.checked_add(1).ok_or_else(|| {
                StoreError::BackendUnavailable("replication sequence exhausted".to_string())
            })?;
            return Err(StoreError::ReplicationLogCursorCompacted { resume_from });
        }
        Ok(())
    }

    /// Validate that a returned page is the exact available prefix of this
    /// request rather than a page before or after it.
    pub fn validate_page(self, entries: &[ReplicationEntry]) -> Result<(), StoreError> {
        validate_replication_page(entries)?;
        if entries.len() > self.limit {
            return Err(StoreError::InvalidReplicationSequence);
        }
        let Some(first) = entries.first() else {
            return Ok(());
        };
        let Some(last_sequence) = self.last_sequence else {
            return Err(StoreError::InvalidReplicationSequence);
        };
        if first.sequence != self.first_sequence
            || entries
                .last()
                .is_none_or(|last| last.sequence > last_sequence)
        {
            return Err(StoreError::InvalidReplicationSequence);
        }
        Ok(())
    }
}

/// Validate a replication-log page against its checked requested interval.
pub fn validate_replication_log_page(
    start: u64,
    limit: usize,
    entries: &[ReplicationEntry],
) -> Result<(), StoreError> {
    ReplicationLogRange::try_new(start, limit)?.validate_page(entries)
}

/// Consume and validate a replication-log page against its requested range.
///
/// Rejected operation trees are dismantled iteratively before returning.
pub fn validate_replication_log_page_owned(
    start: u64,
    limit: usize,
    entries: Vec<ReplicationEntry>,
) -> Result<Vec<ReplicationEntry>, StoreError> {
    match validate_replication_log_page(start, limit, &entries) {
        Ok(()) => Ok(entries),
        Err(error) => {
            discard_replication_entries_iteratively(entries);
            Err(error)
        }
    }
}

/// Return the position immediately after `current` without wrapping.
///
/// `current == 0` represents an empty log and therefore yields sequence one.
/// Exhaustion is a backend availability failure: no further ordered mutation
/// can be represented until the replication design introduces a new epoch.
/// This arithmetic helper neither reserves a position nor grants write
/// authority.
pub fn next_replication_sequence(current: u64) -> Result<u64, StoreError> {
    current
        .checked_add(1)
        .ok_or_else(|| StoreError::BackendUnavailable("replication sequence exhausted".to_string()))
}

/// Validate a complete replication-log prefix before rebuilding state.
///
/// Empty input is valid. Non-empty input starts at one and contains each
/// subsequent position once, in order, except an explicitly anchored recovery
/// transition to its committed cursor floor.
pub fn validate_replication_prefix(entries: &[ReplicationEntry]) -> Result<(), StoreError> {
    let mut previous = 0;
    for entry in entries {
        entry.validate()?;
        if !replication_entry_follows(previous, entry)
            .map_err(|_| StoreError::InvalidReplicationSequence)?
        {
            return Err(StoreError::InvalidReplicationSequence);
        }
        previous = entry.sequence;
    }
    Ok(())
}

pub(crate) fn replication_entry_follows(
    previous: u64,
    entry: &ReplicationEntry,
) -> Result<bool, StoreError> {
    match entry.replay_policy.recovery {
        crate::ReplicationRecoveryBoundary::None => {
            Ok(entry.sequence == next_replication_sequence(previous)?)
        }
        crate::ReplicationRecoveryBoundary::Recover { previous_sequence } => Ok(previous_sequence
            == previous
            && entry.replay_policy.async_fence_floor > previous
            && entry.sequence == entry.replay_policy.async_fence_floor + 1),
    }
}

/// Consume and validate a complete replication-log prefix.
///
/// This is the by-value counterpart to [`validate_replication_prefix`]. On
/// rejection it iteratively dismantles every supplied operation tree before
/// returning the error, avoiding recursive drop exposure at public backend
/// and wire boundaries.
pub fn validate_replication_prefix_owned(
    entries: Vec<ReplicationEntry>,
) -> Result<Vec<ReplicationEntry>, StoreError> {
    match validate_replication_prefix(&entries) {
        Ok(()) => Ok(entries),
        Err(error) => {
            discard_replication_entries_iteratively(entries);
            Err(error)
        }
    }
}

/// Validate a contiguous replication-log page returned by an adapter.
///
/// Unlike [`validate_replication_prefix`], a page may begin at any non-zero
/// sequence. Empty pages are valid.
pub fn validate_replication_page(entries: &[ReplicationEntry]) -> Result<(), StoreError> {
    let mut previous = None;
    for entry in entries {
        entry.validate()?;
        if let Some(sequence) = previous {
            if !replication_entry_follows(sequence, entry)
                .map_err(|_| StoreError::InvalidReplicationSequence)?
            {
                return Err(StoreError::InvalidReplicationSequence);
            }
        }
        previous = Some(entry.sequence);
    }
    Ok(())
}

/// Consume and validate a contiguous replication-log page.
///
/// This is the by-value counterpart to [`validate_replication_page`]. Invalid
/// operation trees are dismantled iteratively before the error is returned.
pub fn validate_replication_page_owned(
    entries: Vec<ReplicationEntry>,
) -> Result<Vec<ReplicationEntry>, StoreError> {
    match validate_replication_page(&entries) {
        Ok(()) => Ok(entries),
        Err(error) => {
            discard_replication_entries_iteratively(entries);
            Err(error)
        }
    }
}

/// Mutation payload carried by a `ReplicationEntry`.
///
/// Each variant captures everything a replica needs to re-validate the write
/// during replay: in particular the fence token (so a replica can reject
/// stale-owner mutations exactly as the original backend would) and, for
/// lease operations, the credential id that ties guards to lease entries.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ReplicationOp {
    /// Replay of a fenced compare-and-set write.
    CompareAndSet {
        /// Key being mutated.
        key: SessionKey,
        /// Generation the record must currently have (`None` = must not
        /// exist); replay fails with a CAS conflict otherwise.
        expected_generation: Option<Generation>,
        /// Lease credential id that authorized the CAS.
        credential_id: u64,
        /// Exact guard deadline from the authorizing lease.
        guard_expires_at: Timestamp,
        /// Record to install; its `fence` must not be lower than the
        /// replica's recorded fence for the key.
        new_record: StoredSessionRecord,
    },
    /// Replay of a fenced record deletion. The fence is retained on the key
    /// after deletion so stale owners remain fenced out.
    DeleteFenced {
        /// Key whose record is removed.
        key: SessionKey,
        /// Owner that issued the delete.
        owner: OwnerId,
        /// Fence under which the delete was authorized; replicas reject the
        /// replay if their recorded fence is higher.
        fence: FenceToken,
    },
    /// Replay of a fenced TTL refresh; payload and generation are unchanged.
    RefreshTtl {
        /// Key whose record deadline is extended.
        key: SessionKey,
        /// Owner that issued the refresh.
        owner: OwnerId,
        /// Fence under which the refresh was authorized.
        fence: FenceToken,
        /// Requested time-to-live, retained for audit and compatibility.
        ttl: Duration,
        /// Absolute deadline computed once by the mutation coordinator.
        expires_at: Timestamp,
    },
    /// Replay of a lease acquisition, installing the lease entry and bumping
    /// the key's recorded fence to `fence`.
    AcquireLease {
        /// Key being leased.
        key: SessionKey,
        /// Replica that acquired the lease.
        owner: OwnerId,
        /// Newly minted fence token; must be at least the replica's recorded
        /// fence for the key or the replay is rejected as stale.
        fence: FenceToken,
        /// Credential id minted with the guard; fenced mutations must present
        /// a guard with this exact id to be accepted.
        credential_id: u64,
        /// Requested lease time-to-live, retained for audit and compatibility.
        ttl: Duration,
        /// Absolute guard deadline computed once by the mutation coordinator.
        expires_at: Timestamp,
    },
    /// Replay of a lease renewal: the same fence and credential id with an
    /// extended expiry (renewal never changes the fence).
    RenewLease {
        /// Key whose lease is renewed.
        key: SessionKey,
        /// Holder renewing the lease.
        owner: OwnerId,
        /// Existing fence token, unchanged by renewal.
        fence: FenceToken,
        /// Existing credential id, unchanged by renewal.
        credential_id: u64,
        /// Requested new time-to-live, retained for audit and compatibility.
        ttl: Duration,
        /// Absolute renewed guard deadline computed once by the mutation coordinator.
        expires_at: Timestamp,
    },
    /// Replay of an explicit lease release. Marks the lease inactive but does
    /// NOT lower the key's recorded fence, so writes from the released guard
    /// keep failing with a stale fence.
    ReleaseLease {
        /// Key whose lease is released.
        key: SessionKey,
        /// Holder releasing the lease.
        owner: OwnerId,
        /// Fence of the released lease (retained as the key's fence floor).
        fence: FenceToken,
        /// Credential id of the released guard; only the matching lease entry
        /// is deactivated.
        credential_id: u64,
    },
    /// Replay of the one protected-roster `Established` materialization.
    ///
    /// The protected roster preserves immutable admission provenance at the
    /// original fence while a recovery successor can commit the terminal at a
    /// higher live fence.  Generic CAS replay cannot represent that split:
    /// its replacement record intentionally retains the original owner/fence.
    /// This operation therefore carries the exact admitted raw row and the
    /// current lease authority separately.  It deliberately contains no
    /// roster identifier, registration, terminal body, or proof material.
    ProtectedRosterEstablished {
        /// Exact key whose admission-reserved authoritative row is consumed.
        key: SessionKey,
        /// Complete authoritative row observed at admission.  Replay requires
        /// byte-for-byte equality, including its original provenance.
        expected_record: StoredSessionRecord,
        /// Explicit Established-only materialization; an aborted terminal is
        /// never represented in the replication journal.
        successor: Box<ProtectedRosterEstablishedSuccessor>,
        /// Current authenticated execution owner, which may differ from the
        /// immutable `expected_record.owner` after a fenced takeover.
        owner: OwnerId,
        /// Current authenticated execution fence and persistent floor.
        fence: FenceToken,
        /// Credential of the active execution lease.
        credential_id: u64,
        /// Exact issuance time of the execution lease.
        guard_acquired_at: Timestamp,
        /// Exact expiry of the execution lease.
        guard_expires_at: Timestamp,
    },
    /// Replay of a batch: the nested ops are applied sequentially and the
    /// first failure aborts the rest of the batch replay.
    Batch {
        /// Mutations in original submission order.
        ops: Vec<ReplicationOp>,
    },
    /// Replay of an Established protected-roster creation from exact absence.
    ///
    /// This append-only variant preserves the existing present-predecessor
    /// journal encoding. Replay authenticates the current lease and requires
    /// the row to remain absent before inserting the exact generation-one
    /// terminal record.
    ProtectedRosterEstablishedCreate {
        /// Exact key whose absence was reserved at admission.
        key: SessionKey,
        /// Exact immutable-provenance generation-one record to create.
        record: StoredSessionRecord,
        /// Current authenticated execution owner.
        owner: OwnerId,
        /// Current authenticated execution fence and persistent floor.
        fence: FenceToken,
        /// Credential of the active execution lease.
        credential_id: u64,
        /// Exact issuance time of the execution lease.
        guard_acquired_at: Timestamp,
        /// Exact expiry of the execution lease.
        guard_expires_at: Timestamp,
    },
}

/// The only legal session-record effects of a protected-roster Established
/// terminal.  This is intentionally separate from a generic optional record:
/// a terminal `NoOp` must compare the exact admitted record without violating
/// the ordinary monotonic-generation rule, while `Delete` must retain the
/// authenticated fence floor.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ProtectedRosterEstablishedSuccessor {
    /// Install this exact authoritative successor.
    Put {
        /// Exact immutable-provenance successor to install after the CAS.
        record: Box<StoredSessionRecord>,
    },
    /// Delete the exact admitted row while retaining the execution fence.
    Delete,
    /// Retain the exact admitted row; this is an Established terminal whose
    /// materialization deliberately does not advance its generation.
    NoOp,
}

impl fmt::Debug for ProtectedRosterEstablishedSuccessor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProtectedRosterEstablishedSuccessor(<redacted>)")
    }
}

impl fmt::Debug for ReplicationOp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReplicationOp(<redacted>)")
    }
}

impl ReplicationOp {
    /// Validate the fixed fleet-wide depth and operation-count limits.
    ///
    /// Validation uses a bounded explicit stack. It accounts for already
    /// scheduled siblings before extending that stack, so a wide untrusted
    /// batch is rejected without allocating work proportional to its length.
    pub fn validate_structure(&self) -> Result<(), StoreError> {
        let mut pending = Vec::with_capacity(MAX_REPLICATION_OPERATION_DEPTH);
        pending.push((self, 1_usize));
        let mut visited = 0_usize;

        while let Some((op, depth)) = pending.pop() {
            visited = visited
                .checked_add(1)
                .ok_or(StoreError::ReplicationOperationLimitExceeded)?;
            if visited > MAX_REPLICATION_OPERATIONS_PER_ENTRY
                || depth > MAX_REPLICATION_OPERATION_DEPTH
            {
                return Err(StoreError::ReplicationOperationLimitExceeded);
            }

            let ops = match op {
                Self::Batch { ops } => ops,
                _ => continue,
            };
            if !ops.is_empty() && depth >= MAX_REPLICATION_OPERATION_DEPTH {
                return Err(StoreError::ReplicationOperationLimitExceeded);
            }

            let scheduled = visited
                .checked_add(pending.len())
                .ok_or(StoreError::ReplicationOperationLimitExceeded)?;
            let remaining = MAX_REPLICATION_OPERATIONS_PER_ENTRY
                .checked_sub(scheduled)
                .ok_or(StoreError::ReplicationOperationLimitExceeded)?;
            if ops.len() > remaining {
                return Err(StoreError::ReplicationOperationLimitExceeded);
            }

            let child_depth = depth
                .checked_add(1)
                .ok_or(StoreError::ReplicationOperationLimitExceeded)?;
            pending.extend(ops.iter().rev().map(|child| (child, child_depth)));
        }

        Ok(())
    }

    /// Validate all TTL-bearing operations, including arbitrarily nested
    /// batches, against their replication-entry timestamp.
    ///
    /// Validation is iterative so hostile nesting cannot consume the call
    /// stack. It completes before any replay or rebuild mutation begins.
    pub fn validate_ttls_at(&self, reference_timestamp: Timestamp) -> Result<(), StoreError> {
        self.validate_structure()?;
        let mut pending = Vec::with_capacity(MAX_REPLICATION_OPERATION_DEPTH);
        pending.push(self);
        while let Some(op) = pending.pop() {
            match op {
                Self::RefreshTtl {
                    ttl, expires_at, ..
                }
                | Self::AcquireLease {
                    ttl, expires_at, ..
                }
                | Self::RenewLease {
                    ttl, expires_at, ..
                } => {
                    let latest = checked_session_deadline(reference_timestamp, *ttl)?;
                    let latest_with_legacy_tolerance = latest
                        .as_offset_datetime()
                        .checked_add(time::Duration::microseconds(1))
                        .map(Timestamp::from_offset_datetime)
                        .unwrap_or_else(|| {
                            Timestamp::from_offset_datetime(
                                time::PrimitiveDateTime::MAX.assume_utc(),
                            )
                        });
                    if *expires_at > latest_with_legacy_tolerance {
                        return Err(StoreError::InvalidSessionTtl);
                    }
                }
                Self::CompareAndSet { new_record, .. } => {
                    validate_stored_record_expiry_at(new_record, reference_timestamp)?;
                }
                Self::ProtectedRosterEstablished {
                    expected_record,
                    successor,
                    ..
                } => {
                    validate_stored_record_expiry_at(expected_record, reference_timestamp)?;
                    if let ProtectedRosterEstablishedSuccessor::Put { record } = &**successor {
                        validate_stored_record_expiry_at(record, reference_timestamp)?;
                    }
                }
                Self::ProtectedRosterEstablishedCreate { record, .. } => {
                    validate_stored_record_expiry_at(record, reference_timestamp)?;
                }
                Self::Batch { ops } => pending.extend(ops),
                Self::DeleteFenced { .. } | Self::ReleaseLease { .. } => {}
            }
        }
        Ok(())
    }
}

#[allow(clippy::large_enum_variant)] // bounded to 256 nodes; boxing would allocate per node
enum ReplicationTransformWork {
    Visit(ReplicationOp),
    FinishBatch { child_count: usize },
}

fn replication_transform_invariant_error() -> StoreError {
    StoreError::Serialization("replication operation transform failed".to_string())
}

async fn transform_replication_op<F, Fut>(
    root: ReplicationOp,
    mut transform_record: F,
) -> Result<ReplicationOp, StoreError>
where
    F: FnMut(StoredSessionRecord) -> Fut + Send,
    Fut: Future<Output = Result<StoredSessionRecord, StoreError>> + Send,
{
    let mut work = Vec::with_capacity(MAX_REPLICATION_OPERATION_DEPTH);
    let mut transformed = Vec::with_capacity(MAX_REPLICATION_OPERATION_DEPTH);
    work.push(ReplicationTransformWork::Visit(root));

    while let Some(item) = work.pop() {
        match item {
            ReplicationTransformWork::Visit(ReplicationOp::CompareAndSet {
                key,
                expected_generation,
                credential_id,
                guard_expires_at,
                new_record,
            }) => {
                transformed.push(ReplicationOp::CompareAndSet {
                    key,
                    expected_generation,
                    credential_id,
                    guard_expires_at,
                    new_record: transform_record(new_record).await?,
                });
            }
            ReplicationTransformWork::Visit(ReplicationOp::ProtectedRosterEstablished {
                key,
                expected_record,
                successor,
                owner,
                fence,
                credential_id,
                guard_acquired_at,
                guard_expires_at,
            }) => {
                // This is an exact durable CAS, not a public payload
                // projection. Encryption and remote sealing are generally
                // randomized, so independently re-wrapping its expected
                // record (or successor) would make the exact replica row
                // impossible to match. Preserve the opaque protected pair
                // byte-for-byte through all generic wrapper transforms.
                transformed.push(ReplicationOp::ProtectedRosterEstablished {
                    key,
                    expected_record,
                    successor,
                    owner,
                    fence,
                    credential_id,
                    guard_acquired_at,
                    guard_expires_at,
                });
            }
            ReplicationTransformWork::Visit(ReplicationOp::ProtectedRosterEstablishedCreate {
                key,
                record,
                owner,
                fence,
                credential_id,
                guard_acquired_at,
                guard_expires_at,
            }) => {
                // The record is the exact terminal materialization already
                // sealed into consensus and must not be independently wrapped.
                transformed.push(ReplicationOp::ProtectedRosterEstablishedCreate {
                    key,
                    record,
                    owner,
                    fence,
                    credential_id,
                    guard_acquired_at,
                    guard_expires_at,
                });
            }
            ReplicationTransformWork::Visit(ReplicationOp::Batch { ops }) => {
                let child_count = ops.len();
                work.push(ReplicationTransformWork::FinishBatch { child_count });
                work.extend(ops.into_iter().rev().map(ReplicationTransformWork::Visit));
            }
            ReplicationTransformWork::Visit(other) => transformed.push(other),
            ReplicationTransformWork::FinishBatch { child_count } => {
                let start = transformed
                    .len()
                    .checked_sub(child_count)
                    .ok_or_else(replication_transform_invariant_error)?;
                let ops = transformed.split_off(start);
                transformed.push(ReplicationOp::Batch { ops });
            }
        }
    }

    if transformed.len() != 1 {
        return Err(replication_transform_invariant_error());
    }
    transformed
        .pop()
        .ok_or_else(replication_transform_invariant_error)
}

async fn transform_replication_entry<F, Fut>(
    entry: ReplicationEntry,
    transform_record: F,
) -> Result<ReplicationEntry, StoreError>
where
    F: FnMut(StoredSessionRecord) -> Fut + Send,
    Fut: Future<Output = Result<StoredSessionRecord, StoreError>> + Send,
{
    let ReplicationEntry {
        sequence,
        tx_id,
        op,
        timestamp,
        replay_policy,
    } = entry;
    Ok(ReplicationEntry {
        replay_policy,
        sequence,
        tx_id,
        op: transform_replication_op(op, transform_record).await?,
        timestamp,
    })
}

/// Storage backend trait for session state.
///
/// Implementations MUST enforce their declared [`BackendCapabilities`]. In
/// particular, backends that do not support `atomic_compare_and_set` or
/// `monotonic_fencing_token` MUST reject the corresponding operations rather
/// than approximate them. Fenced mutations carry a [`LeaseGuard`] and MUST
/// fail with `StoreError::StaleFence` when the guard's token is lower than
/// the key's recorded fence (RFC 004 §9.2).
///
/// The replication-log data and mutation methods have fail-closed defaults
/// that return `StoreError::CapabilityNotSupported`; backends declaring
/// `ordered_replication_log` or `watch` must override them. The fresh-head
/// readiness method delegates to `max_replication_sequence` by default and
/// network adapters should override it to retain typed transport failures.
///
/// Durable adapters that reconstruct [`StoredSessionRecord`] from persisted
/// bytes MUST preserve payload encoding explicitly: use
/// [`EncryptedSessionPayload::try_envelope`] for RFC 003 ciphertext rows and
/// [`EncryptedSessionPayload::legacy_plaintext`] only for intentional
/// migrations of pre-envelope plaintext rows.
///
/// Standalone forwarding/compatibility adapters may expose a process-local
/// instance root and an authenticated legacy peer binding. Consensus topology
/// never derives votes, membership, or peer identity from these adapter
/// tokens. Descriptor-only topology is an engine/lab boundary; production
/// traffic additionally requires authenticated platform topology evidence and
/// the production readiness API.
///
/// Backend futures are cancellation boundaries. Dropping one signals
/// cancellation; implementations MUST retain bounded admission and supervision
/// until underlying work exits. Read resources are released after bounded
/// cancellation completes, which need not be synchronous with `Drop`. A caller
/// that drops a mutation future after polling it MUST treat the result as
/// unknown and re-read authoritative state even if supervised work later
/// finishes. Durable operation-bound replay is an additional contract provided
/// by implementations such as Openraft and direct CAS, not by every adapter. An
/// operation that remains alive long enough to report an otherwise unknown
/// result returns [`StoreError::BackendOperationOutcomeUnavailable`]. No async
/// wrapper may detach unbounded blocking work; a blocking adapter must use a
/// bounded queue/worker set and retain ownership until the worker exits.
///
/// # V1 fenced-transition extension boundary
///
/// The V1 fenced-transition hooks remain implementable so a product can
/// provide a complete local or independently transported store backend. Such
/// an implementation owns its physical transport and recovery contract; it
/// is not authority to lower an SDK-owned affine consumer handle. In
/// particular, the authenticated session-consumer crate does not expose its
/// physical V1 adapter, and its public one-voter clients reject the V1
/// `FencedTransition` and `FencedTransitionStatus` wire operations before
/// connection setup. The only SDK route to those consumer operations is its
/// opaque activated exact-roster facade.
///
/// This distinction is necessary because Rust cannot grant only the net crate
/// access to a public store extension trait. Applications that implement
/// these hooks directly are trusted backend implementations and must not
/// represent that composition as the consumer facade's all-voter, affine
/// no-replay guarantee.
#[async_trait]
pub trait SessionBackend: Send + Sync {
    /// Process-local instance root declared by this backend adapter.
    ///
    /// Clone-sharing standalone backends and forwarding wrappers should share
    /// or delegate this token when callers need to detect adapter aliasing.
    /// Remote clients identify their local client instance, not the remote
    /// store. This value is never serialized, displayed, or used as an
    /// Openraft node, vote, membership, or authenticated peer identity.
    fn backend_instance_identity(&self) -> Option<BackendInstanceIdentity> {
        None
    }

    /// Immutable configured identity scope for a peer-authenticated adapter.
    ///
    /// The default is deliberately absent. A network adapter may return a
    /// binding only when every connection and reconnect verifies the declared
    /// peer before exposing backend operations. Forwarding wrappers must
    /// delegate this value unchanged.
    ///
    /// This is legacy remote-backend composition evidence, not a cached
    /// liveness result. The dedicated consensus transport binds its own exact
    /// descriptor identity and does not consult this value.
    fn peer_binding(&self) -> Option<BackendPeerBinding> {
        None
    }

    /// Restore cursor/evidence profile implemented by this backend.
    ///
    /// `None` is fail-closed for remote capability advertisement. Production
    /// transport may expose restore only for [`RestoreScanCursorProfile::DurableOpaqueV1`].
    fn restore_scan_cursor_profile(&self) -> Option<RestoreScanCursorProfile> {
        None
    }

    /// Return the capability declaration for this backend.
    async fn capabilities(&self) -> BackendCapabilities;

    /// Current absolute-expiry authority time for direct local mutation.
    ///
    /// Standalone adapters with an injected clock return `Some`. Forwarding
    /// wrappers delegate it. Consensus and remote clients return `None`
    /// because their local wall clock is not the mutation coordinator; the
    /// leader or remote backend performs the finite verdict instead.
    fn record_expiry_reference(&self) -> Option<Timestamp> {
        None
    }

    /// Preflight caller-authored absolute deadlines before wrapper side effects.
    ///
    /// Standalone implementations validate against one captured injected-clock
    /// reference. Remote and consensus coordinators override this method to
    /// obtain an authenticated authority verdict. The input contains no key or
    /// payload and is bounded before any transport or provider work.
    /// Forwarding wrappers MUST delegate this method before performing cache,
    /// key-provider, sealing, or other externally visible work.
    ///
    /// The default accepts profile-only descriptors without a finite deadline.
    /// It fails closed for any finite deadline when
    /// [`Self::record_expiry_reference`] is absent; a backend that validates at
    /// a remote or consensus authority MUST override this method.
    async fn preflight_record_expiry(
        &self,
        preflights: &[RecordExpiryPreflight],
    ) -> Result<(), StoreError> {
        validate_record_expiry_preflights_profile(preflights)?;
        if let Some(reference) = self.record_expiry_reference() {
            validate_record_expiry_preflights_at(preflights, reference)?;
        } else if preflights.iter().any(|preflight| preflight.is_finite()) {
            return Err(StoreError::CapabilityNotSupported(
                "record_expiry_preflight".into(),
            ));
        }
        Ok(())
    }

    /// Retrieve a record by key.
    async fn get(&self, key: &SessionKey) -> Result<Option<StoredSessionRecord>, StoreError>;

    /// Freshly observe one record together with its durable per-key fence.
    ///
    /// This is the preparation read for an atomic fenced acquire. Backends
    /// must keep the default unless they can return both values from one
    /// authority-consistent read without allocating the next fence.
    async fn observe_fenced_transition(
        &self,
        _key: &SessionKey,
    ) -> Result<crate::fenced_transition::FencedTransitionObservation, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_v1".into(),
        ))
    }

    /// Advertise the exact atomic-transition contract supported end to end.
    ///
    /// This is separate from the legacy capability bitmap because independent
    /// fencing, CAS, TTL, and batch bits cannot establish one combined
    /// linearization point. Adapters fail closed unless they can prove the
    /// exact version across every layer they traverse.
    async fn fenced_transition_capability(
        &self,
    ) -> Result<Option<crate::fenced_transition::AtomicFencedTransitionCapability>, StoreError>
    {
        Ok(None)
    }

    /// Declare that this layer preserves protected record bytes unchanged.
    ///
    /// Protection wrappers require this explicit composition witness from
    /// their inner backend before advertising or preparing the atomic
    /// transition contract. A raw physical backend returns `true`; a
    /// transparent adapter forwards its inner value. Payload-transforming
    /// adapters retain the fail-closed default so nesting protection wrappers
    /// cannot double-seal a request or expose an inner envelope as plaintext.
    #[doc(hidden)]
    fn fenced_transition_preserves_protected_payloads(&self) -> bool {
        false
    }

    /// Accept the exact raw V1 token emitted by this physical backend.
    ///
    /// This synchronous, local predicate is a composition boundary for
    /// protected fenced transitions. It must not expose caller, marker, or
    /// parser detail and must not perform provider, transport, readback, clock,
    /// lock, or durable I/O. A capable raw backend returns `true` only when
    /// `prepared` has its expected physical marker and becomes a valid
    /// unprotected request after that marker is removed. Wrappers deliberately
    /// retain the default so protected layers cannot become physical
    /// boundaries for one another.
    #[doc(hidden)]
    fn fenced_transition_accepts_prepared_physical_token(
        &self,
        _prepared: &PreparedFencedTransition,
    ) -> bool {
        false
    }

    /// Locally authenticate the exact protected V1 token before a consumer
    /// reserves transport capacity for it.
    ///
    /// This is a deliberately narrow SDK-internal admission hook. The default
    /// fails closed, and only SDK-owned sealing wrappers override it. An
    /// override must validate the exact durable outer journal token and its
    /// protection locally; it must not perform provider, capability, physical
    /// backend, or transport I/O, and it must not expose an unprotected token.
    /// Execute and status retain their own immediately-before-dispatch
    /// validation as the final effect boundary.
    #[doc(hidden)]
    async fn preflight_protected_fenced_transition_token(
        &self,
        _prepared: &PreparedFencedTransition,
    ) -> Result<(), StoreError> {
        Err(unsupported_protected_fenced_transition())
    }

    /// Validate and retain the exact physical request that execute and status
    /// must reuse.
    ///
    /// Raw V1 backends return a serializable token but make no restart-recovery
    /// promise. A protected production path must prepare through a V2 outer
    /// wrapper with an SDK durable journal; that wrapper runs expiry preflight,
    /// seals a create/update body exactly once, and journals the complete
    /// physical token before returning. Backends fail closed by default. A
    /// capable unprotected backend may use
    /// [`crate::PreparedFencedTransition::from_unprotected_request`] at its
    /// exact physical admission boundary.
    async fn prepare_fenced_transition(
        &self,
        _request: crate::fenced_transition::FencedTransitionRequest,
    ) -> Result<crate::fenced_transition::PreparedFencedTransition, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_v1".into(),
        ))
    }

    /// Recover the exact durably prepared request for one caller-stable ID.
    ///
    /// `Absent` concerns only the SDK prepared-request journal and never
    /// proves exclusion from a consensus log. Backends fail closed unless
    /// they own a durable recovery boundary for this exact composition.
    async fn recover_prepared_fenced_transition(
        &self,
        _request_id: crate::fenced_transition::FencedTransitionRequestId,
    ) -> Result<crate::fenced_transition::PreparedFencedTransitionLookup, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_v2".into(),
        ))
    }

    /// Commit one prepared exact-key lease acquire/renew and one same-record
    /// mutation at a single durable linearization point.
    ///
    /// Independent CAS, fencing, batch, and TTL capabilities do not imply
    /// this contract. This method never prepares or reseals a request;
    /// retries borrow the identical caller-retained token. Unsupported
    /// adapters fail closed by default.
    async fn fenced_transition(
        &self,
        _prepared: &crate::fenced_transition::PreparedFencedTransition,
    ) -> Result<
        crate::fenced_transition::FencedTransitionOutcome,
        crate::fenced_transition::FencedTransitionExecuteError,
    > {
        Err(
            crate::fenced_transition::FencedTransitionExecuteError::Rejected(
                StoreError::CapabilityNotSupported("atomic_fenced_transition_v1".into()),
            ),
        )
    }

    /// Read the exact retained result bound to a complete transition request.
    /// Status is read-only and never replays the operation under another ID.
    async fn fenced_transition_status(
        &self,
        _prepared: &crate::fenced_transition::PreparedFencedTransition,
    ) -> Result<crate::fenced_transition::FencedTransitionStatus, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_v1".into(),
        ))
    }

    /// Advertise the explicit epoch-fenced V2 receipt-history contract.
    ///
    /// This is intentionally separate from [`Self::fenced_transition_capability`].
    /// A caller using the original V1 API must never be upgraded to V2 merely
    /// because a backend also implements it.
    async fn fenced_transition_v2_capability(
        &self,
    ) -> Result<Option<crate::fenced_transition::FencedTransitionV2Capability>, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_epoch_history_v2".into(),
        ))
    }

    /// Read the active V2 receipt-history state.
    ///
    /// This exposes only the bounded public state needed to select a V2
    /// request epoch; retirement and reclaim authority remain internal to the
    /// consensus implementation.
    async fn fenced_transition_v2_history_state(
        &self,
    ) -> Result<crate::fenced_transition::FencedTransitionV2HistoryState, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_epoch_history_v2".into(),
        ))
    }

    /// Commit one explicit V2 atomic transition.
    ///
    /// V2 has its own full request-ID commitment and bounded, non-absorbing
    /// history contract. It is never selected by the V1 method above.
    async fn fenced_transition_v2(
        &self,
        _request: crate::fenced_transition::FencedTransitionV2Request,
    ) -> Result<crate::fenced_transition::FencedTransitionOutcome, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_epoch_history_v2".into(),
        ))
    }

    /// Execute one V2 transition while preserving whether it crossed the
    /// backend effect boundary.
    ///
    /// The conservative default preserves the legacy V2 result but never
    /// reports `NotTransmitted`, because the older `Result` API did not carry
    /// enough evidence to prove that distinction. V1 is intentionally not
    /// adapted through this V2-only boundary.
    async fn fenced_transition_v2_effect(
        &self,
        request: FencedTransitionV2Request,
    ) -> FencedTransitionV2Effect<Result<FencedTransitionOutcome, StoreError>> {
        let request_id = request.request_id();
        match self.fenced_transition_v2(request).await {
            Ok(outcome) => FencedTransitionV2Effect::Resolved(Ok(outcome)),
            Err(StoreError::FencedTransitionOutcomeUnknown) => {
                FencedTransitionV2Effect::OutcomeUnknown {
                    request_ids: vec![request_id],
                }
            }
            Err(error) => FencedTransitionV2Effect::Resolved(Err(error)),
        }
    }

    /// Coalesce ordered, independent V2 transitions into one physical backend
    /// operation. Each item retains its own conditional result; this is not a
    /// caller-visible all-or-nothing transaction.
    async fn fenced_transition_v2_batch(
        &self,
        requests: Vec<FencedTransitionV2Request>,
    ) -> Result<Vec<Result<FencedTransitionOutcome, StoreError>>, StoreError> {
        validate_fenced_transition_v2_batch(&requests)?;
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_epoch_history_v2_batch".into(),
        ))
    }

    /// Execute a V2 batch while preserving its effect-boundary result.
    ///
    /// Legacy V2 implementations retain their existing batch result inside
    /// `Resolved`; they never receive a synthetic `NotTransmitted` proof.
    /// `OutcomeUnknown` names every exact V2 identity that must remain
    /// recoverable after an ambiguous legacy batch failure.
    async fn fenced_transition_v2_batch_effect(
        &self,
        requests: Vec<FencedTransitionV2Request>,
    ) -> FencedTransitionV2Effect<
        Result<Vec<Result<FencedTransitionOutcome, StoreError>>, StoreError>,
    > {
        if let Err(error) = validate_fenced_transition_v2_batch(&requests) {
            return FencedTransitionV2Effect::Resolved(Err(error));
        }
        let request_ids = requests
            .iter()
            .map(FencedTransitionV2Request::request_id)
            .collect();
        match self.fenced_transition_v2_batch(requests).await {
            Ok(outcomes) => FencedTransitionV2Effect::Resolved(Ok(outcomes)),
            Err(StoreError::FencedTransitionOutcomeUnknown) => {
                FencedTransitionV2Effect::OutcomeUnknown { request_ids }
            }
            Err(error) => FencedTransitionV2Effect::Resolved(Err(error)),
        }
    }

    /// Recover the exact status of one complete V2 transition body.
    async fn fenced_transition_v2_status(
        &self,
        _request: &crate::fenced_transition::FencedTransitionV2Request,
    ) -> Result<crate::fenced_transition::FencedTransitionV2Status, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "atomic_fenced_transition_epoch_history_v2".into(),
        ))
    }

    /// Bind a terminal no-effect receipt for one exact unbound V2 request.
    /// A separately created void profile requires a unanimous proof for its
    /// exact immutable scope before first activation. Once that proof or the
    /// durable activation certificate exists, each void requires a quorum.
    /// A prior original binding returns its real receipt. Unknown outcomes must
    /// retain the request; repeating this operation is idempotent.
    async fn fenced_transition_v2_void(
        &self,
        _request: &crate::fenced_transition::FencedTransitionV2Request,
    ) -> Result<crate::fenced_transition::FencedTransitionV2Status, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "fenced_transition_v2_void".into(),
        ))
    }

    /// Atomically compare the current generation and write the new record if it
    /// matches. Implementations MUST require a current [`LeaseGuard`] and MUST
    /// reject writes whose record owner/fence do not match that lease.
    async fn compare_and_set(&self, op: CompareAndSet) -> Result<CompareAndSetResult, StoreError>;

    /// Delete a record using the caller's current lease credential.
    async fn delete_fenced(&self, lease: &LeaseGuard) -> Result<(), StoreError>;

    /// Refresh the TTL of a record using the caller's current lease credential.
    async fn refresh_ttl(&self, lease: &LeaseGuard, ttl: Duration) -> Result<(), StoreError>;

    /// Execute a batch of operations. TTL-bearing slots are all validated
    /// before any slot executes; an invalid TTL returns an outer
    /// [`StoreError::InvalidSessionTtl`] with no partial mutation. A valid batch
    /// is processed sequentially and operational failures are represented by
    /// individual [`SessionOpResult`] variants.
    async fn batch(&self, ops: Vec<SessionOp>) -> Result<Vec<SessionOpResult>, StoreError>;

    /// Scan live session records for startup/failover restore.
    ///
    /// Implementations must apply the same expiry/pruning behavior as
    /// [`Self::get`] and return records in deterministic order for stable
    /// pagination. Backends that do not provide restore scans must keep this
    /// default fail-closed implementation.
    async fn scan_restore_records(
        &self,
        _request: RestoreScanRequest,
    ) -> Result<RestoreScanPage, StoreError> {
        Err(StoreError::CapabilityNotSupported("restore_scan".into()))
    }

    /// Check if this backend is suitable for a specific session state profile.
    async fn assert_suitable_for(
        &self,
        profile: crate::capability::SessionStateProfile,
    ) -> Result<(), crate::capability::CapabilityError> {
        let caps = self.capabilities().await;
        crate::capability::validate_backend_for_profile(profile, &caps)
    }

    /// Get the maximum sequence number in the replication log.
    async fn max_replication_sequence(&self) -> Result<u64, StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "ordered_replication_log".into(),
        ))
    }

    /// Obtain a fresh replication head for durable-readiness assessment.
    ///
    /// Network adapters should override this method to preserve typed
    /// transport, authentication, timeout, and protocol failures. The default
    /// performs a real backend request and maps its opaque failure to the
    /// generic backend category; it never consults cached capabilities.
    async fn probe_replication_head(
        &self,
    ) -> Result<u64, crate::readiness::ReplicaReadinessFailure> {
        self.max_replication_sequence()
            .await
            .map_err(|_| crate::readiness::ReplicaReadinessFailure::Backend)
    }

    /// Retrieve the available prefix of a checked inclusive log range.
    ///
    /// `start == 0` normalizes to inclusive sequence one. A zero limit returns
    /// an empty page without backend I/O. Empty logs, the terminal cursor, and
    /// future cursors return an empty page. A non-empty page must start exactly
    /// at the normalized cursor and remain within the checked interval; it may
    /// be shorter only at the current head or an outer response-size boundary.
    /// Compacted cursors return [`StoreError::ReplicationLogCursorCompacted`]
    /// with the first retained resume point rather than silently skipping.
    async fn get_replication_log(
        &self,
        start: u64,
        limit: usize,
    ) -> Result<Vec<ReplicationEntry>, StoreError> {
        let range = ReplicationLogRange::try_new(start, limit)?;
        if range.is_empty() {
            return Ok(Vec::new());
        }
        Err(StoreError::CapabilityNotSupported(
            "ordered_replication_log".into(),
        ))
    }

    /// Append a replication log entry and apply its complete operation tree
    /// locally in one atomic transaction.
    ///
    /// Implementations must reject invalid sequence and TTL/deadline metadata
    /// before locking, mutating, or invoking an external provider. If any
    /// nested operation fails, every record, lease, fence, counter, log
    /// position, and watcher-visible event must remain unchanged.
    async fn replicate_entry(&self, entry: ReplicationEntry) -> Result<(), StoreError> {
        let _entry = entry.into_validated()?;
        Err(StoreError::CapabilityNotSupported(
            "ordered_replication_log".into(),
        ))
    }

    /// Replace a standalone/legacy compatibility backend from a caller-verified
    /// application-journal prefix.
    ///
    /// Production Openraft recovery and snapshots never use this authority and
    /// [`crate::ConsensusSessionStore`] rejects it. Compatibility implementations
    /// must replace both durable state and the journal only after complete replay;
    /// failure preserves prior state, counters, and subscriptions.
    async fn rebuild_replication_state(
        &self,
        entries: Vec<ReplicationEntry>,
    ) -> Result<(), StoreError> {
        let _entries = validate_replication_prefix_owned(entries)?;
        Err(StoreError::CapabilityNotSupported(
            "ordered_replication_log".into(),
        ))
    }

    /// Watch committed, applied session changes from an inclusive sequence.
    ///
    /// The cursor follows [`ReplicationWatchCursor`]: zero normalizes to one,
    /// existing and future positions are inclusive, and `u64::MAX` is a valid
    /// terminal position whose stream closes after delivery. Registration
    /// must be atomic with backlog capture, compacted positions return
    /// [`StoreError::ReplicationLogCursorCompacted`], and a bounded backlog or
    /// slow-consumer overflow rejects or closes the watch without skipping an
    /// entry. An over-window backlog returns
    /// [`StoreError::ReplicationWatchCatchUpRequired`], which requires a
    /// coherent catch-up rather than a blind retry. Reconnect from the last
    /// processed entry uses its checked successor; a processed terminal entry
    /// has no reconnect cursor.
    ///
    /// Production implementations must expose only entries applied through
    /// their commit authority. This local contract does not grant sequencing
    /// or commit authority to standalone adapters.
    async fn watch(
        &self,
        _start_sequence: u64,
    ) -> Result<
        futures_util::stream::BoxStream<'static, Result<ReplicationEntry, StoreError>>,
        StoreError,
    > {
        Err(StoreError::CapabilityNotSupported("watch".into()))
    }

    /// Get the next fence and credential ID globals for lease coordination.
    async fn next_lease_info(&self) -> Result<(u64, u64), StoreError> {
        Err(StoreError::CapabilityNotSupported(
            "lease_coordination".into(),
        ))
    }
}

/// Administrative RFC004 storage scope for one selector ledger.
///
/// The scope is supplied once by an administrator rather than derived from a
/// crypto-provider identity.  The dataplane derives only the opaque stable ID
/// from the protected payload boundary and stable device namespace.
#[derive(Clone, PartialEq, Eq)]
pub struct SelectorLedgerStorageScope {
    tenant: TenantId,
    nf_kind: NetworkFunctionKind,
}

impl SelectorLedgerStorageScope {
    /// Construct one explicit validated storage scope.
    #[must_use]
    pub const fn new(tenant: TenantId, nf_kind: NetworkFunctionKind) -> Self {
        Self { tenant, nf_kind }
    }

    /// Tenant owning this durable ledger.
    #[must_use]
    pub const fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// Network-function kind owning this durable ledger.
    #[must_use]
    pub const fn nf_kind(&self) -> &NetworkFunctionKind {
        &self.nf_kind
    }
}

impl fmt::Debug for SelectorLedgerStorageScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SelectorLedgerStorageScope(<redacted>)")
    }
}

/// SDK-minted protected base for a selector-ledger durable-key derivation.
///
/// This value carries the administrative routing coordinates together with the
/// protected payload boundary's nonsecret commitment.  Its fields are private:
/// product code may route with the accessors, but cannot construct, clone, or
/// substitute a backend-scope commitment. This value is not authority by
/// itself; the dataplane consumes it together with an affine eBPF namespace
/// bootstrap to derive the final durable key. Making the routing projection
/// non-cloneable prevents it from becoming a replay-friendly bootstrap input.
///
/// ```compile_fail
/// use opc_session_store::ProtectedSelectorLedgerBase;
///
/// fn replay(base: ProtectedSelectorLedgerBase) {
///     let _duplicate = base.clone();
/// }
/// ```
#[derive(PartialEq, Eq)]
pub struct ProtectedSelectorLedgerBase {
    tenant: TenantId,
    nf_kind: NetworkFunctionKind,
    protected_payload_scope_commitment: [u8; 32],
}

impl ProtectedSelectorLedgerBase {
    pub(crate) fn mint(
        scope: &SelectorLedgerStorageScope,
        protected_payload_scope_commitment: [u8; 32],
    ) -> Self {
        Self {
            tenant: scope.tenant.clone(),
            nf_kind: scope.nf_kind.clone(),
            protected_payload_scope_commitment,
        }
    }

    /// Tenant that routes the resulting selector ledger.
    #[must_use]
    pub const fn tenant(&self) -> &TenantId {
        &self.tenant
    }

    /// Network-function kind that routes the resulting selector ledger.
    #[must_use]
    pub const fn nf_kind(&self) -> &NetworkFunctionKind {
        &self.nf_kind
    }

    /// Nonsecret commitment to the SDK-owned protected payload boundary.
    #[must_use]
    pub const fn protected_payload_scope_commitment(&self) -> [u8; 32] {
        self.protected_payload_scope_commitment
    }
}

impl fmt::Debug for ProtectedSelectorLedgerBase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProtectedSelectorLedgerBase(<redacted>)")
    }
}

fn protected_payload_scope_commitment(namespace: &str) -> Option<[u8; 32]> {
    if namespace.is_empty() || namespace.len() > 128 || namespace.as_bytes().contains(&b'\0') {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update(b"opc/session-store/protected-payload-scope/v1\0");
    digest.update([1]);
    digest.update((namespace.len() as u64).to_be_bytes());
    digest.update(namespace.as_bytes());
    Some(digest.finalize().into())
}

/// SDK-owned sealing boundary for protected fenced transitions.
///
/// This deliberately remains crate-private: product adapters compose under
/// [`EncryptingSessionBackend`] or [`RemoteSealingSessionBackend`] instead of
/// asserting their own payload-protection authority.
pub(crate) mod protected_fenced_transition_backend_seal {
    pub trait Sealed {
        fn protected_payload_scope_commitment(&self) -> Option<[u8; 32]>;
    }
}

/// Product-neutral proof that a backend is wrapped by one of the SDK-owned
/// authenticated payload-protection adapters.
///
/// This trait is sealed. Third-party stores compose underneath
/// [`EncryptingSessionBackend`] or [`RemoteSealingSessionBackend`]; remote seal
/// providers continue to compose through the latter wrapper. They cannot mint
/// a protected fenced-transition authority by implementing this trait
/// themselves.
///
/// The marker intentionally has no [`SessionBackend`] supertrait and no
/// dispatchable-token accessor. A protected consumer must retain the physical
/// backend privately; adding either capability here would let an external
/// caller lower an affine, receipt-only recovery handle into a replayable
/// physical transition.
///
/// ```compile_fail
/// use opc_session_store::ProtectedFencedTransitionBackend;
///
/// struct ProductBackend;
///
/// // Fails: the SDK-owned sealed supertrait is not externally nameable.
/// impl ProtectedFencedTransitionBackend for ProductBackend {}
/// ```
///
/// ```compile_fail
/// use opc_session_store::{PreparedFencedTransition, ProtectedFencedTransitionBackend};
///
/// fn cannot_lower<B: ProtectedFencedTransitionBackend>(
///     backend: &B,
///     prepared: &PreparedFencedTransition,
/// ) {
///     let _ = backend.fenced_transition(prepared);
/// }
/// ```
pub trait ProtectedFencedTransitionBackend:
    protected_fenced_transition_backend_seal::Sealed
{
}

/// Product-neutral proof that a backend supports the complete protected
/// session-store surface, including lease authority and prepared CAS.
///
/// For the narrower authenticated-consumer fenced-transition composition use
/// [`ProtectedFencedTransitionBackend`]. That boundary is a marker only:
/// the net-owned affine consumer retains its physical [`SessionBackend`]
/// privately, so it cannot be used to claim lease authority or lower an
/// affine recovery handle into a replayable request.
#[async_trait]
pub trait ProtectedSessionBackend:
    ProtectedFencedTransitionBackend + SessionBackend + SessionLeaseManager
{
    /// Create one caller-provided-ID affine acquire request before any
    /// physical mutation poll. Implementations are restricted to SDK sealing
    /// wrappers.
    fn prepare_acquire_with_id(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedLeaseAcquireRequest, PreparedLeaseAcquirePrepareError>;

    /// Run the wrapper-owned expiry preflight and seal exactly one logical CAS
    /// body into an affine local request.
    async fn prepare_compare_and_set(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedCompareAndSetRequest, PreparedCompareAndSetPrepareError>;
}

pub(crate) fn protected_payload_scope_commitment_for<B>(backend: &B) -> Option<[u8; 32]>
where
    B: ProtectedFencedTransitionBackend + ?Sized,
{
    backend.protected_payload_scope_commitment()
}

/// Opaque process-local identity for standalone adapter-alias detection.
///
/// Debug output is redacted because the value is derived from an allocation
/// address. It is intentionally not hashable, persistent, network-visible, or
/// an authentication identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BackendInstanceIdentity(usize);

impl BackendInstanceIdentity {
    /// Derive one identity shared by every clone holding the same `Arc`.
    pub fn for_shared<T: ?Sized>(value: &Arc<T>) -> Self {
        Self(Arc::as_ptr(value).cast::<()>() as usize)
    }
}

impl std::fmt::Debug for BackendInstanceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackendInstanceIdentity(<redacted>)")
    }
}

/// Fixed-width identity shared by all peer bindings in one configured scope.
///
/// Network adapters use this value to bind connections to one cluster and
/// configuration generation. Its contents are intentionally opaque to the
/// session-store core and redacted from diagnostics.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackendPeerScopeIdentity([u8; 32]);

impl BackendPeerScopeIdentity {
    /// Construct an opaque scope identity from its fixed-width representation.
    pub const fn new(value: [u8; 32]) -> Self {
        Self(value)
    }

    /// Return the fixed-width representation for protocol adapters.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BackendPeerScopeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackendPeerScopeIdentity(<redacted>)")
    }
}

/// Configured peer identity exposed by an authenticated backend adapter.
///
/// The binding connects one local topology member to one remote member under a
/// shared cluster/configuration scope. It contains no runtime health state and
/// does not replace a fresh authenticated request. Debug output deliberately
/// hides descriptor fingerprints and all identity values.
#[derive(Clone, PartialEq, Eq)]
pub struct BackendPeerBinding {
    local_replica_id: ReplicaId,
    remote_replica_id: ReplicaId,
    remote_tls_identity: ReplicaTlsIdentity,
    local_descriptor_fingerprint: [u8; 32],
    remote_descriptor_fingerprint: [u8; 32],
    configured_member_count: u16,
    scope: BackendPeerScopeIdentity,
}

impl BackendPeerBinding {
    /// Construct immutable composition evidence for one peer adapter.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_replica_id: ReplicaId,
        remote_replica_id: ReplicaId,
        remote_tls_identity: ReplicaTlsIdentity,
        local_descriptor_fingerprint: [u8; 32],
        remote_descriptor_fingerprint: [u8; 32],
        configured_member_count: u16,
        scope: BackendPeerScopeIdentity,
    ) -> Self {
        Self {
            local_replica_id,
            remote_replica_id,
            remote_tls_identity,
            local_descriptor_fingerprint,
            remote_descriptor_fingerprint,
            configured_member_count,
            scope,
        }
    }

    /// Configured local logical replica identity.
    pub const fn local_replica_id(&self) -> &ReplicaId {
        &self.local_replica_id
    }

    /// Authenticated remote logical replica identity.
    pub const fn remote_replica_id(&self) -> &ReplicaId {
        &self.remote_replica_id
    }

    /// Exact TLS identity expected from the remote replica.
    pub const fn remote_tls_identity(&self) -> &ReplicaTlsIdentity {
        &self.remote_tls_identity
    }

    /// Fingerprint of the configured local descriptor.
    pub const fn local_descriptor_fingerprint(&self) -> &[u8; 32] {
        &self.local_descriptor_fingerprint
    }

    /// Fingerprint of the configured remote descriptor.
    pub const fn remote_descriptor_fingerprint(&self) -> &[u8; 32] {
        &self.remote_descriptor_fingerprint
    }

    /// Configured voting-member count under this binding.
    pub const fn configured_member_count(&self) -> u16 {
        self.configured_member_count
    }

    /// Shared cluster/configuration scope.
    pub const fn scope(&self) -> &BackendPeerScopeIdentity {
        &self.scope
    }
}

impl std::fmt::Debug for BackendPeerBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackendPeerBinding")
            .field("local_replica_id", &self.local_replica_id)
            .field("remote_replica_id", &self.remote_replica_id)
            .field("remote_tls_identity", &self.remote_tls_identity)
            .field("local_descriptor_fingerprint", &"<redacted>")
            .field("remote_descriptor_fingerprint", &"<redacted>")
            .field("configured_member_count", &self.configured_member_count)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Maximum duration of one physical prepared checkpoint attempt.
pub const PREPARED_CHECKPOINT_MAX_PHYSICAL_ATTEMPT: Duration = Duration::from_millis(250);

/// Immutable caller-owned checkpoint time budget captured before dispatch.
#[derive(Clone, Copy)]
pub struct PreparedCheckpointBudget {
    original_deadline: tokio::time::Instant,
    physical_attempt_timeout: Duration,
}

impl PreparedCheckpointBudget {
    /// Capture an original outer deadline and one shorter physical-attempt cap.
    pub fn new(
        original_deadline: tokio::time::Instant,
        physical_attempt_timeout: Duration,
    ) -> Result<Self, PreparedCheckpointBudgetError> {
        if physical_attempt_timeout.is_zero()
            || physical_attempt_timeout > PREPARED_CHECKPOINT_MAX_PHYSICAL_ATTEMPT
        {
            return Err(PreparedCheckpointBudgetError);
        }
        Ok(Self {
            original_deadline,
            physical_attempt_timeout,
        })
    }

    /// Return the immutable deadline for the entire logical attempt.
    pub const fn original_deadline(self) -> tokio::time::Instant {
        self.original_deadline
    }
    /// Return the maximum duration of any one physical attempt.
    pub const fn physical_attempt_timeout(self) -> Duration {
        self.physical_attempt_timeout
    }
}

impl fmt::Debug for PreparedCheckpointBudget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedCheckpointBudget(<redacted>)")
    }
}

/// Invalid physical-attempt budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("prepared checkpoint physical attempt budget is invalid")]
pub struct PreparedCheckpointBudgetError;

/// Opaque, process-local request produced only after the SDK-owned wrapper
/// has completed preflight and sealed exactly one CAS body. It intentionally
/// carries no wire marker: the consumer sees the same ordinary request shape
/// as every other authenticated mutation.
///
/// ```compile_fail
/// use opc_session_store::PreparedCompareAndSetRequest;
///
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<PreparedCompareAndSetRequest>();
/// ```
///
/// ```compile_fail
/// use opc_session_store::PreparedCompareAndSetRequest;
///
/// fn requires_deserialize<T: serde::de::DeserializeOwned>() {}
/// requires_deserialize::<PreparedCompareAndSetRequest>();
/// ```
///
/// ```compile_fail
/// use opc_session_store::{PreparedCompareAndSetRequest, SessionConsumerRequest};
///
/// fn cannot_reconstruct(request: SessionConsumerRequest) -> PreparedCompareAndSetRequest {
///     request.into()
/// }
/// ```
///
/// ```compile_fail
/// use opc_session_store::PreparedCompareAndSetRequest;
///
/// let _ = PreparedCompareAndSetRequest::new();
/// ```
pub struct PreparedCompareAndSetRequest {
    request: SessionConsumerRequest,
    budget: PreparedCheckpointBudget,
}

impl PreparedCompareAndSetRequest {
    fn new(
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Self {
        Self {
            request: SessionConsumerRequest::new(
                scope,
                request_id,
                SessionConsumerOperation::CompareAndSet {
                    op: Box::new(operation),
                },
            ),
            budget,
        }
    }

    /// Consume this affine request for one local consumer-router handoff.
    ///
    /// The returned request is intentionally ordinary and has no replacement
    /// scope, request ID, body, or budget input.
    #[must_use]
    pub fn into_consumer_request(self) -> (SessionConsumerRequest, PreparedCheckpointBudget) {
        (self.request, self.budget)
    }
}

impl fmt::Debug for PreparedCompareAndSetRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedCompareAndSetRequest(<redacted>)")
    }
}

/// Redacted terminal result for an exact prepared CAS request.
///
/// This deliberately projects no row payload: checkpoint recovery needs only
/// whether the exact mutation applied, conflicted, or was deterministically
/// rejected by the authoritative consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparedCompareAndSetOutcome {
    /// The exact request was applied.
    Applied,
    /// The exact request lost its compare-and-set predicate.
    Conflict,
    /// The exact request reached the authority and was deterministically rejected.
    Rejected(SessionConsumerStoreError),
}

/// Read-only receipt projection for one prepared CAS request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreparedCompareAndSetStatus {
    /// The authoritative outcome ledger has an exact terminal result.
    Recorded(PreparedCompareAndSetOutcome),
    /// The request ID is bound to a different request body.
    RequestConflict,
    /// No exact outcome was present at the completed read barrier.
    NotFound,
}

/// Synchronous local failure while sealing a prepared CAS request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedCompareAndSetPrepareError {
    #[error("prepared compare-and-set request is invalid")]
    InvalidRequest,
    #[error("prepared compare-and-set was not transmitted")]
    NotTransmitted,
    #[error("prepared compare-and-set consumer authority is unavailable")]
    Unavailable,
}

/// Redacted effect classification from a one-shot prepared CAS dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedCompareAndSetExecuteError {
    #[error("prepared compare-and-set was not transmitted")]
    NotTransmitted,
    #[error("prepared compare-and-set outcome is unknown")]
    OutcomeUnknown,
    #[error("prepared compare-and-set topology authority was revoked")]
    TopologyAuthorityRevoked,
    #[error("prepared compare-and-set is unavailable")]
    Unavailable,
    #[error("prepared compare-and-set was already executed")]
    AlreadyExecuted,
}

/// Failure to make one prepared-CAS receipt observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedCompareAndSetStatusError {
    #[error("prepared compare-and-set has not been executed")]
    NotExecuted,
    #[error("prepared compare-and-set receipt deadline is invalid")]
    Deadline,
    #[error("prepared compare-and-set topology authority was revoked")]
    TopologyAuthorityRevoked,
    #[error("prepared compare-and-set receipt is unavailable")]
    Unavailable,
}

/// Opaque, process-local exact lease-acquire request produced by an SDK-owned
/// protected wrapper. It is affine and cannot be reconstructed from an
/// ordinary consumer request.
///
/// ```compile_fail
/// use opc_session_store::PreparedLeaseAcquireRequest;
///
/// fn requires_clone<T: Clone>() {}
/// requires_clone::<PreparedLeaseAcquireRequest>();
/// ```
///
/// ```compile_fail
/// use opc_session_store::PreparedLeaseAcquireRequest;
///
/// fn requires_deserialize<T: serde::de::DeserializeOwned>() {}
/// requires_deserialize::<PreparedLeaseAcquireRequest>();
/// ```
///
/// ```compile_fail
/// use opc_session_store::{PreparedLeaseAcquireRequest, SessionConsumerRequest};
///
/// fn cannot_reconstruct(request: SessionConsumerRequest) -> PreparedLeaseAcquireRequest {
///     request.into()
/// }
/// ```
///
/// ```compile_fail
/// use opc_session_store::PreparedLeaseAcquireRequest;
///
/// let _ = PreparedLeaseAcquireRequest::new();
/// ```
pub struct PreparedLeaseAcquireRequest {
    request: SessionConsumerRequest,
    budget: PreparedCheckpointBudget,
}

impl PreparedLeaseAcquireRequest {
    fn new(
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Self {
        Self {
            request: SessionConsumerRequest::new(
                scope,
                request_id,
                SessionConsumerOperation::AcquireLease { key, owner, ttl },
            ),
            budget,
        }
    }

    /// Consume this affine request for one local consumer-router handoff.
    #[must_use]
    pub fn into_consumer_request(self) -> (SessionConsumerRequest, PreparedCheckpointBudget) {
        (self.request, self.budget)
    }
}

impl fmt::Debug for PreparedLeaseAcquireRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreparedLeaseAcquireRequest(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedLeaseAcquirePrepareError {
    #[error("prepared lease acquire request is invalid")]
    InvalidRequest,
    #[error("prepared lease acquire was not transmitted")]
    NotTransmitted,
    #[error("prepared lease acquire consumer authority is unavailable")]
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedLeaseAcquireExecuteError {
    #[error("prepared lease acquire was not transmitted")]
    NotTransmitted,
    #[error("prepared lease acquire outcome is unknown")]
    OutcomeUnknown,
    #[error("prepared lease acquire request conflicts with its retained request identity")]
    RequestConflict,
    #[error("prepared lease acquire was deterministically rejected: {0}")]
    Rejected(LeaseError),
    #[error("prepared lease acquire topology authority was revoked")]
    TopologyAuthorityRevoked,
    #[error("prepared lease acquire is unavailable")]
    Unavailable,
    #[error("prepared lease acquire was already executed")]
    AlreadyExecuted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum PreparedLeaseAcquireStatusError {
    #[error("prepared lease acquire has not been executed")]
    NotExecuted,
    #[error("prepared lease receipt deadline is invalid")]
    Deadline,
    #[error("prepared lease receipt topology authority was revoked")]
    TopologyAuthorityRevoked,
    #[error("prepared lease receipt is unavailable")]
    Unavailable,
}

/// Physical payload admission for reads through a protection wrapper.
///
/// Existing authentication, record/namespace AAD, protected-transition, and
/// quorum checks remain mandatory. This does not establish storage freshness
/// or prevent rollback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnvelopeReadPolicy {
    /// Preserve migration decoding, including plaintext and unclassified rows.
    #[default]
    MigrationCompatible,
    /// Require a canonical `EnvelopeV1` before decrypting or unsealing.
    RequireEnvelopeV1,
}

impl EnvelopeReadPolicy {
    fn validate_payload(self, payload: &EncryptedSessionPayload) -> Result<(), StoreError> {
        match self {
            Self::MigrationCompatible => Ok(()),
            Self::RequireEnvelopeV1 => payload.validate_envelope(),
        }
    }

    // The entry has already passed replication structure/expiry validation.
    // These exact physical records deliberately bypass the generic transform;
    // strict reads must authenticate them without changing their replay bytes.
    async fn validate_opaque_records<F, Fut>(
        self,
        entry: &ReplicationEntry,
        mut decode_record: F,
    ) -> Result<(), StoreError>
    where
        F: FnMut(StoredSessionRecord) -> Fut + Send,
        Fut: Future<Output = Result<StoredSessionRecord, StoreError>> + Send,
    {
        if self == Self::MigrationCompatible {
            return Ok(());
        }
        let mut pending = vec![&entry.op];
        while let Some(op) = pending.pop() {
            match op {
                ReplicationOp::ProtectedRosterEstablished {
                    expected_record,
                    successor,
                    ..
                } => {
                    drop(decode_record(expected_record.clone()).await?);
                    if let ProtectedRosterEstablishedSuccessor::Put { record } = &**successor {
                        drop(decode_record((**record).clone()).await?);
                    }
                }
                ReplicationOp::ProtectedRosterEstablishedCreate { record, .. } => {
                    drop(decode_record(record.clone()).await?);
                }
                ReplicationOp::Batch { ops } => pending.extend(ops.iter().rev()),
                ReplicationOp::CompareAndSet { .. }
                | ReplicationOp::DeleteFenced { .. }
                | ReplicationOp::RefreshTtl { .. }
                | ReplicationOp::AcquireLease { .. }
                | ReplicationOp::RenewLease { .. }
                | ReplicationOp::ReleaseLease { .. } => {}
            }
        }
        Ok(())
    }
}

/// Session-backend wrapper that encrypts payloads before persistence and
/// decrypts them on reads using `opc-crypto` / `opc-key`.
pub struct EncryptingSessionBackend<B: ?Sized, P: ?Sized> {
    inner: Arc<B>,
    provider: Arc<P>,
    backend_namespace: Arc<str>,
    read_policy: EnvelopeReadPolicy,
    fenced_transition_journal: Option<Arc<PreparedFencedTransitionJournal>>,
    fenced_transition_v2_journal: Option<Arc<FencedTransitionV2PreparedJournal>>,
    fenced_transition_v2_journal_scope: Option<FencedTransitionV2JournalScope>,
    fenced_transition_v2_recovery_journal: Option<Arc<FencedTransitionV2RecoveryJournal>>,
}

impl<B: ?Sized, P: ?Sized> Clone for EncryptingSessionBackend<B, P> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            provider: Arc::clone(&self.provider),
            backend_namespace: Arc::clone(&self.backend_namespace),
            read_policy: self.read_policy,
            fenced_transition_journal: self.fenced_transition_journal.clone(),
            fenced_transition_v2_journal: self.fenced_transition_v2_journal.clone(),
            fenced_transition_v2_journal_scope: self.fenced_transition_v2_journal_scope,
            fenced_transition_v2_recovery_journal: self
                .fenced_transition_v2_recovery_journal
                .clone(),
        }
    }
}

impl<B: ?Sized, P: ?Sized> EncryptingSessionBackend<B, P> {
    const PROTECTED_V2_JOURNAL_MODE: ProtectedFencedTransitionV2JournalMode =
        ProtectedFencedTransitionV2JournalMode::LocalAead;

    /// Wrap `inner` so every record payload is sealed with keys from
    /// `provider` before persistence and unsealed on reads.
    ///
    /// `backend_namespace` is bound into the AEAD AAD of every envelope:
    /// ciphertext written under one namespace cannot be decrypted when read
    /// back under another, which prevents records from being silently
    /// replayed across backends or environments.
    pub fn new(inner: Arc<B>, provider: Arc<P>, backend_namespace: impl Into<String>) -> Self {
        Self {
            inner,
            provider,
            backend_namespace: Arc::<str>::from(backend_namespace.into()),
            read_policy: EnvelopeReadPolicy::default(),
            fenced_transition_journal: None,
            fenced_transition_v2_journal: None,
            fenced_transition_v2_journal_scope: None,
            fenced_transition_v2_recovery_journal: None,
        }
    }

    /// Select admission of physical payloads before read decoding.
    ///
    /// The default is [`EnvelopeReadPolicy::MigrationCompatible`]. Strict
    /// admission covers every returned record, including CAS conflicts,
    /// batch results, restore scans, replication logs, watches, and fenced
    /// observations. Ordinary records retain their caller-facing plaintext
    /// representation; exact protected-roster replication records are
    /// authenticated without changing their ciphertext. Clones and watch
    /// streams preserve this selection.
    #[must_use]
    pub fn with_read_policy(mut self, policy: EnvelopeReadPolicy) -> Self {
        self.read_policy = policy;
        self
    }

    /// Enable V2 atomic transitions with an SDK-owned durable prepared-request
    /// journal. The journal must be reopened with the same path and integrity
    /// key when this wrapper is reconstructed.
    #[must_use]
    pub fn with_fenced_transition_journal(
        mut self,
        journal: Arc<PreparedFencedTransitionJournal>,
    ) -> Self {
        self.fenced_transition_journal = Some(journal);
        self
    }

    /// Enable epoch-fenced V2 transitions with their separate durable
    /// plaintext-ID-to-sealed-body journal. This path is deliberately
    /// independent of the permanent capped V1 prepared-request journal.
    #[must_use]
    pub fn with_fenced_transition_v2_journal(
        mut self,
        journal: Arc<FencedTransitionV2PreparedJournal>,
    ) -> Self {
        self.fenced_transition_v2_journal = Some(journal);
        self
    }

    /// Bind the V2 prepared journal to one stable backend authority.
    ///
    /// Provision the same scope after restart. Prefer
    /// [`FencedTransitionV2JournalScope::for_consensus_cluster`] for a
    /// consensus-backed inner store; do not use a rotatable sealing-key or
    /// provider endpoint as this value.
    #[must_use]
    pub fn with_fenced_transition_v2_journal_scope(
        mut self,
        scope: FencedTransitionV2JournalScope,
    ) -> Self {
        self.fenced_transition_v2_journal_scope = Some(scope);
        self
    }

    /// Enable protected V2 transitions recoverable by caller-stable identity
    /// (#982) with their separate SDK-owned recovery journal.
    ///
    /// The journal binds to this wrapper's protection mode, payload
    /// namespace, and the explicit scope supplied through
    /// [`Self::with_fenced_transition_v2_journal_scope`]; both are required.
    /// Reopen the journal with the same path and key after a restart. When a
    /// #701 journal is also configured, each protected composition rejects a
    /// caller ID retained by the other.
    #[must_use]
    pub fn with_fenced_transition_v2_recovery_journal(
        mut self,
        journal: Arc<FencedTransitionV2RecoveryJournal>,
    ) -> Self {
        self.fenced_transition_v2_recovery_journal = Some(journal);
        self
    }

    fn v2_recovery_parts(&self) -> ProtectedV2RecoveryParts<'_, B> {
        ProtectedV2RecoveryParts {
            inner: self.inner.as_ref(),
            recovery_journal: self.fenced_transition_v2_recovery_journal.as_ref(),
            legacy_journal: self.fenced_transition_journal.as_ref(),
            configured_scope: self.fenced_transition_v2_journal_scope,
            backend_namespace: &self.backend_namespace,
            mode: Self::PROTECTED_V2_JOURNAL_MODE,
        }
    }

    /// The key provider used to resolve the tenant's active session key for
    /// encryption and to look up keys by id for decryption.
    pub fn provider(&self) -> &Arc<P> {
        &self.provider
    }

    /// The namespace string bound into every envelope's AAD (see
    /// `EncryptingSessionBackend::new`).
    pub fn backend_namespace(&self) -> &str {
        &self.backend_namespace
    }

    /// Create a provided-ID affine acquire request synchronously before any
    /// transport poll. The returned request owns the supplied scope.
    pub fn prepare_acquire_with_id(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedLeaseAcquireRequest, PreparedLeaseAcquirePrepareError> {
        validate_session_ttl(ttl).map_err(|_| PreparedLeaseAcquirePrepareError::InvalidRequest)?;
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedLeaseAcquirePrepareError::NotTransmitted);
        }
        Ok(PreparedLeaseAcquireRequest::new(
            scope, request_id, key, owner, ttl, budget,
        ))
    }
}

impl<B, P> EncryptingSessionBackend<B, P>
where
    B: SessionBackend + ?Sized,
    P: KeyProvider + ?Sized + 'static,
{
    async fn encrypt_record(
        &self,
        mut record: StoredSessionRecord,
    ) -> Result<StoredSessionRecord, StoreError> {
        record.payload = EncryptedSessionPayload::encrypt(
            self.provider.as_ref(),
            &record,
            self.backend_namespace(),
        )
        .await?;
        Ok(record)
    }

    async fn decrypt_record(
        &self,
        mut record: StoredSessionRecord,
    ) -> Result<StoredSessionRecord, StoreError> {
        self.read_policy.validate_payload(&record.payload)?;
        let plaintext = record
            .payload
            .decrypt(
                self.provider.as_ref(),
                &record.key,
                &record.state_type,
                record.generation,
                record.fence,
                self.backend_namespace(),
            )
            .await?;
        record.payload = EncryptedSessionPayload::new_zeroizing(plaintext);
        Ok(record)
    }

    /// Seal one CAS body exactly once, then create its opaque volatile
    /// consumer token before any mutation dispatch. A seal failure is a
    /// known-not-transmitted result; no token is returned to replay.
    pub async fn prepare_compare_and_set(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedCompareAndSetRequest, PreparedCompareAndSetPrepareError> {
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedCompareAndSetPrepareError::NotTransmitted);
        }
        let preflight = RecordExpiryPreflight::from_record(&operation.new_record);
        tokio::time::timeout_at(
            budget.original_deadline(),
            self.inner
                .preflight_record_expiry(std::slice::from_ref(&preflight)),
        )
        .await
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?;
        let sealed_record = tokio::time::timeout_at(
            budget.original_deadline(),
            self.encrypt_record(operation.new_record),
        )
        .await
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?;
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedCompareAndSetPrepareError::NotTransmitted);
        }
        Ok(PreparedCompareAndSetRequest::new(
            scope,
            request_id,
            CompareAndSet {
                key: operation.key,
                lease: operation.lease,
                expected_generation: operation.expected_generation,
                new_record: sealed_record,
            },
            budget,
        ))
    }

    async fn decrypt_optional_record(
        &self,
        record: Option<StoredSessionRecord>,
    ) -> Result<Option<StoredSessionRecord>, StoreError> {
        match record {
            Some(record) => self.decrypt_record(record).await.map(Some),
            None => Ok(None),
        }
    }

    async fn decrypt_cas_result(
        &self,
        result: CompareAndSetResult,
    ) -> Result<CompareAndSetResult, StoreError> {
        match result {
            CompareAndSetResult::Success => Ok(CompareAndSetResult::Success),
            CompareAndSetResult::Conflict { current } => Ok(CompareAndSetResult::Conflict {
                current: self.decrypt_optional_record(current).await?,
            }),
        }
    }

    async fn decrypt_batch_result(&self, result: SessionOpResult) -> SessionOpResult {
        match result {
            SessionOpResult::Get(result) => SessionOpResult::Get(match result {
                Ok(record) => self.decrypt_optional_record(record).await,
                Err(err) => Err(err),
            }),
            SessionOpResult::CompareAndSet(result) => {
                SessionOpResult::CompareAndSet(match result {
                    Ok(result) => self.decrypt_cas_result(result).await,
                    Err(err) => Err(err),
                })
            }
            SessionOpResult::DeleteFenced(result) => SessionOpResult::DeleteFenced(result),
            SessionOpResult::RefreshTtl(result) => SessionOpResult::RefreshTtl(result),
        }
    }
}

async fn decrypt_record_helper<P: KeyProvider + ?Sized>(
    provider: &P,
    mut record: StoredSessionRecord,
    backend_namespace: &str,
    read_policy: EnvelopeReadPolicy,
) -> Result<StoredSessionRecord, StoreError> {
    read_policy.validate_payload(&record.payload)?;
    let plaintext = record
        .payload
        .decrypt(
            provider,
            &record.key,
            &record.state_type,
            record.generation,
            record.fence,
            backend_namespace,
        )
        .await?;
    record.payload = EncryptedSessionPayload::new_zeroizing(plaintext);
    Ok(record)
}

enum EncryptedBatchSlot {
    BackendResult,
    SyntheticResult(Box<SessionOpResult>),
}

fn batch_result_shape_error(contains_dispatched_mutation: bool) -> StoreError {
    if contains_dispatched_mutation {
        StoreError::BackendOperationOutcomeUnavailable
    } else {
        StoreError::BackendUnavailable(
            "session batch result cardinality violated the backend contract".into(),
        )
    }
}

fn unsupported_fenced_transition() -> StoreError {
    StoreError::CapabilityNotSupported("atomic_fenced_transition_v1".into())
}

fn unsupported_protected_fenced_transition() -> StoreError {
    StoreError::CapabilityNotSupported("atomic_fenced_transition_v2".into())
}

fn require_fenced_transition_journal(
    journal: Option<&Arc<PreparedFencedTransitionJournal>>,
) -> Result<&Arc<PreparedFencedTransitionJournal>, StoreError> {
    journal.ok_or_else(unsupported_protected_fenced_transition)
}

fn unsupported_protected_fenced_transition_v2_history() -> StoreError {
    StoreError::CapabilityNotSupported("atomic_fenced_transition_epoch_history_v2".into())
}

fn require_fenced_transition_v2_journal(
    journal: Option<&Arc<FencedTransitionV2PreparedJournal>>,
) -> Result<&Arc<FencedTransitionV2PreparedJournal>, StoreError> {
    journal.ok_or_else(unsupported_protected_fenced_transition_v2_history)
}

#[derive(Clone, Copy)]
pub(crate) enum ProtectedFencedTransitionV2JournalMode {
    LocalAead,
    RemoteSeal,
}

impl ProtectedFencedTransitionV2JournalMode {
    const fn tag(self) -> u8 {
        match self {
            Self::LocalAead => 1,
            Self::RemoteSeal => 2,
        }
    }
}

pub(crate) fn protected_fenced_transition_v2_journal_scope<B>(
    backend: &B,
    configured_scope: Option<FencedTransitionV2JournalScope>,
    backend_namespace: &str,
    mode: ProtectedFencedTransitionV2JournalMode,
) -> Result<[u8; 32], StoreError>
where
    B: SessionBackend + ?Sized,
{
    let payload_scope = protected_payload_scope_commitment(backend_namespace)
        .ok_or_else(unsupported_protected_fenced_transition_v2_history)?;
    // A caller can make a cluster scope explicit.  Authenticated peer
    // adapters also expose a fixed backend scope, which preserves existing
    // source callers while still failing closed for standalone backends that
    // provide neither authority.
    let backend_scope = configured_scope
        .map(|scope| *scope.as_bytes())
        .or_else(|| {
            backend
                .peer_binding()
                .map(|binding| *binding.scope().as_bytes())
        })
        .ok_or_else(unsupported_protected_fenced_transition_v2_history)?;
    let mut digest = Sha256::new();
    digest.update(b"openpacketcore/session-store/protected-v2-journal/wrapper-scope/v1\0");
    digest.update([mode.tag()]);
    digest.update(backend_scope);
    digest.update(payload_scope);
    Ok(digest.finalize().into())
}

fn require_fenced_transition_v2_caller_plaintext(
    request: &FencedTransitionV2Request,
) -> Result<(), StoreError> {
    if request
        .mutation()
        .record()
        .is_none_or(|record| record.payload.encoding() == SessionPayloadEncoding::Plaintext)
    {
        Ok(())
    } else {
        Err(unsupported_protected_fenced_transition_v2_history())
    }
}

struct ProtectedFencedTransitionV2Batch {
    requests: Vec<FencedTransitionV2Request>,
    request_slots: Vec<usize>,
    outcomes: Vec<Option<Result<FencedTransitionOutcome, StoreError>>>,
}

impl ProtectedFencedTransitionV2Batch {
    fn prepare(requests: Vec<FencedTransitionV2Request>) -> Result<Self, StoreError> {
        validate_fenced_transition_v2_batch(&requests)?;
        let mut valid_requests = Vec::with_capacity(requests.len());
        let mut request_slots = Vec::with_capacity(requests.len());
        let mut outcomes = (0..requests.len()).map(|_| None).collect::<Vec<_>>();
        for (slot, request) in requests.into_iter().enumerate() {
            match request.validate() {
                Ok(()) => {
                    require_fenced_transition_v2_caller_plaintext(&request)?;
                    request_slots.push(slot);
                    valid_requests.push(request);
                }
                Err(StoreError::FencedTransitionRequestConflict) => {
                    outcomes[slot] = Some(Err(StoreError::FencedTransitionRequestConflict));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Self {
            requests: valid_requests,
            request_slots,
            outcomes,
        })
    }

    fn merge(
        mut self,
        dispatched: Vec<Result<FencedTransitionOutcome, StoreError>>,
    ) -> Result<Vec<Result<FencedTransitionOutcome, StoreError>>, StoreError> {
        if dispatched.len() != self.request_slots.len() {
            return Err(StoreError::BackendUnavailable(
                "protected fenced-transition V2 batch result unavailable".into(),
            ));
        }
        for (slot, outcome) in self.request_slots.into_iter().zip(dispatched) {
            self.outcomes[slot] = Some(outcome);
        }
        self.outcomes
            .into_iter()
            .map(|outcome| {
                outcome.ok_or_else(|| {
                    StoreError::BackendUnavailable(
                        "protected fenced-transition V2 batch result unavailable".into(),
                    )
                })
            })
            .collect()
    }
}

fn require_fenced_transition_v2_physical_envelope(
    request: &FencedTransitionV2Request,
) -> Result<(), StoreError> {
    if request
        .mutation()
        .record()
        .is_none_or(|record| record.payload.encoding() == SessionPayloadEncoding::EnvelopeV1)
    {
        Ok(())
    } else {
        Err(unsupported_protected_fenced_transition_v2_history())
    }
}

async fn require_fenced_transition_v2_capability<B>(backend: &B) -> Result<(), StoreError>
where
    B: SessionBackend + ?Sized,
{
    require_fenced_transition_physical_boundary(backend)?;
    match backend.fenced_transition_v2_capability().await? {
        Some(FencedTransitionV2Capability::V2) => Ok(()),
        _ => Err(unsupported_protected_fenced_transition_v2_history()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtectedFencedTransitionV2Epoch {
    Active,
    Replay,
}

fn classify_protected_fenced_transition_v2_epoch(
    request: &FencedTransitionV2Request,
    history: &FencedTransitionV2HistoryState,
) -> Result<ProtectedFencedTransitionV2Epoch, StoreError> {
    let epoch = request.request_id().epoch();
    if history
        .retired_through()
        .is_some_and(|floor| epoch <= floor)
    {
        return Err(StoreError::FencedTransitionHistoryEpochRetired);
    }
    if history.active_epoch() == Some(epoch) {
        return Ok(ProtectedFencedTransitionV2Epoch::Active);
    }
    if history.retired_through().is_none_or(|floor| epoch > floor)
        && history.active_epoch().is_some_and(|active| epoch < active)
    {
        return Ok(ProtectedFencedTransitionV2Epoch::Replay);
    }
    Err(StoreError::FencedTransitionHistoryEpochNotActive)
}

/// A protected V2 wrapper is the sole caller-to-physical payload boundary.
/// Create and update bodies must therefore be the exact caller-facing
/// plaintext representation before any capability, expiry, provider, inner,
/// or journal work occurs.
fn require_fenced_transition_caller_plaintext(
    request: &FencedTransitionRequest,
) -> Result<(), StoreError> {
    if request
        .mutation()
        .record()
        .is_none_or(|record| record.payload.encoding() == SessionPayloadEncoding::Plaintext)
    {
        Ok(())
    } else {
        Err(unsupported_protected_fenced_transition())
    }
}

/// The inner V1 physical boundary may only return the sealed representation
/// for a protected V2 observation. This intentionally does not reuse legacy
/// migration decoding, which remains available on the general read surface.
fn require_fenced_transition_physical_envelope(
    record: Option<&StoredSessionRecord>,
) -> Result<(), StoreError> {
    if record.is_none_or(|record| record.payload.encoding() == SessionPayloadEncoding::EnvelopeV1) {
        Ok(())
    } else {
        Err(unsupported_protected_fenced_transition())
    }
}

fn require_fenced_transition_physical_boundary<B>(backend: &B) -> Result<(), StoreError>
where
    B: SessionBackend + ?Sized,
{
    if backend.fenced_transition_preserves_protected_payloads() {
        Ok(())
    } else {
        Err(unsupported_fenced_transition())
    }
}

fn require_fenced_transition_physical_token<B>(
    backend: &B,
    prepared: &PreparedFencedTransition,
) -> Result<(), StoreError>
where
    B: SessionBackend + ?Sized,
{
    require_fenced_transition_physical_boundary(backend)?;
    if backend.fenced_transition_accepts_prepared_physical_token(prepared) {
        Ok(())
    } else {
        Err(unsupported_fenced_transition())
    }
}

async fn require_fenced_transition_capability<B>(backend: &B) -> Result<(), StoreError>
where
    B: SessionBackend + ?Sized,
{
    require_fenced_transition_physical_boundary(backend)?;
    match backend.fenced_transition_capability().await? {
        Some(AtomicFencedTransitionCapability::V1) => Ok(()),
        _ => Err(unsupported_fenced_transition()),
    }
}

#[async_trait]
impl<B, P> SessionBackend for EncryptingSessionBackend<B, P>
where
    B: SessionBackend + 'static + ?Sized,
    P: KeyProvider + 'static + ?Sized,
{
    fn backend_instance_identity(&self) -> Option<BackendInstanceIdentity> {
        self.inner.backend_instance_identity()
    }

    fn peer_binding(&self) -> Option<BackendPeerBinding> {
        self.inner.peer_binding()
    }

    fn restore_scan_cursor_profile(&self) -> Option<RestoreScanCursorProfile> {
        self.inner.restore_scan_cursor_profile()
    }

    /// The returned value limit describes the envelope bytes accepted by the
    /// inner store. It is not a plaintext admission promise: local and remote
    /// sealing add variable, authenticated envelope metadata before dispatch.
    async fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities().await
    }

    fn record_expiry_reference(&self) -> Option<Timestamp> {
        self.inner.record_expiry_reference()
    }

    async fn preflight_record_expiry(
        &self,
        preflights: &[RecordExpiryPreflight],
    ) -> Result<(), StoreError> {
        self.inner.preflight_record_expiry(preflights).await
    }

    async fn get(&self, key: &SessionKey) -> Result<Option<StoredSessionRecord>, StoreError> {
        let record = self.inner.get(key).await?;
        self.decrypt_optional_record(record).await
    }

    async fn observe_fenced_transition(
        &self,
        key: &SessionKey,
    ) -> Result<FencedTransitionObservation, StoreError> {
        if protected_payload_scope_commitment(self.backend_namespace()).is_none() {
            return Err(unsupported_protected_fenced_transition());
        }
        require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?
            .health_check()
            .await?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        let observation = self.inner.observe_fenced_transition(key).await?;
        require_fenced_transition_physical_envelope(observation.record())?;
        let record = self
            .decrypt_optional_record(observation.record().cloned())
            .await?;
        FencedTransitionObservation::new(record, observation.current_fence())
    }

    async fn fenced_transition_capability(
        &self,
    ) -> Result<Option<AtomicFencedTransitionCapability>, StoreError> {
        if protected_payload_scope_commitment(self.backend_namespace()).is_none() {
            return Ok(None);
        }
        let Some(journal) = self.fenced_transition_journal.as_ref() else {
            return Ok(None);
        };
        journal.health_check().await?;
        if !self.inner.fenced_transition_preserves_protected_payloads() {
            return Ok(None);
        }
        match self.inner.fenced_transition_capability().await? {
            Some(AtomicFencedTransitionCapability::V1) => {
                Ok(Some(AtomicFencedTransitionCapability::V2))
            }
            _ => Ok(None),
        }
    }

    async fn preflight_protected_fenced_transition_token(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<(), StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        let stored = journal
            .require_exact(prepared)
            .await?
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let inner =
            stored.without_outer_protection(PreparedFencedTransitionProtection::LocalAeadV1 {
                scope_commitment,
            })?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)
    }

    async fn prepare_fenced_transition(
        &self,
        request: FencedTransitionRequest,
    ) -> Result<PreparedFencedTransition, StoreError> {
        request.validate()?;
        require_fenced_transition_caller_plaintext(&request)?;
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        journal.ensure_absent(request.request_id()).await?;
        let _recovery_admission = reject_v1_id_retained_by_recovery_journal(
            self.fenced_transition_v2_recovery_journal.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            Self::PROTECTED_V2_JOURNAL_MODE,
            request.request_id(),
        )
        .await?;
        if let Some(record) = request.mutation().record() {
            let preflight = RecordExpiryPreflight::from_record(record);
            self.inner
                .preflight_record_expiry(std::slice::from_ref(&preflight))
                .await?;
        }

        let (request_id, lease, mutation) = request.into_parts();
        let mutation = match mutation {
            FencedTransitionMutation::Create { record } => {
                FencedTransitionMutation::create(self.encrypt_record(*record).await?)
            }
            FencedTransitionMutation::Update {
                expected_generation,
                record,
            } => FencedTransitionMutation::update(
                expected_generation,
                self.encrypt_record(*record).await?,
            ),
            FencedTransitionMutation::Delete {
                expected_generation,
            } => FencedTransitionMutation::delete(expected_generation),
            FencedTransitionMutation::RefreshTtl {
                expected_generation,
                ttl,
            } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
        };
        let protected_request = FencedTransitionRequest::new(request_id, lease, mutation)?;
        let inner = self
            .inner
            .prepare_fenced_transition(protected_request)
            .await?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
        let prepared = inner.with_protection(PreparedFencedTransitionProtection::LocalAeadV1 {
            scope_commitment,
        })?;
        journal.insert(&prepared).await?;
        Ok(prepared)
    }

    async fn recover_prepared_fenced_transition(
        &self,
        request_id: FencedTransitionRequestId,
    ) -> Result<PreparedFencedTransitionLookup, StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        require_fenced_transition_physical_boundary(self.inner.as_ref())?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        match journal.lookup(request_id).await? {
            PreparedFencedTransitionLookup::Found(prepared) => {
                let inner = prepared.without_outer_protection(
                    PreparedFencedTransitionProtection::LocalAeadV1 { scope_commitment },
                )?;
                require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
                Ok(PreparedFencedTransitionLookup::Found(prepared))
            }
            PreparedFencedTransitionLookup::Absent => Ok(PreparedFencedTransitionLookup::Absent),
        }
    }

    async fn fenced_transition(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<FencedTransitionOutcome, FencedTransitionExecuteError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let stored = match journal.require_exact(prepared).await {
            Ok(Some(stored)) => stored,
            Ok(None) => return Err(FencedTransitionExecuteError::NotTransmitted),
            Err(_) => return Err(FencedTransitionExecuteError::NotTransmitted),
        };
        let inner = stored
            .without_outer_protection(PreparedFencedTransitionProtection::LocalAeadV1 {
                scope_commitment,
            })
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        require_fenced_transition_capability(self.inner.as_ref())
            .await
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let request_id = stored.request_id();
        match self.inner.fenced_transition(&inner).await {
            Err(FencedTransitionExecuteError::OutcomeUnknown {
                request_id: inner_id,
            }) if inner_id != request_id => {
                Err(FencedTransitionExecuteError::OutcomeUnknown { request_id })
            }
            result => result,
        }
    }

    async fn fenced_transition_status(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<FencedTransitionStatus, StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        let stored = journal
            .require_exact(prepared)
            .await?
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let inner =
            stored.without_outer_protection(PreparedFencedTransitionProtection::LocalAeadV1 {
                scope_commitment,
            })?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        self.inner.fenced_transition_status(&inner).await
    }

    async fn fenced_transition_v2_capability(
        &self,
    ) -> Result<Option<FencedTransitionV2Capability>, StoreError> {
        let Ok(journal_scope) = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::LocalAead,
        ) else {
            return Ok(None);
        };
        let Some(journal) = self.fenced_transition_v2_journal.as_ref() else {
            return Ok(None);
        };
        journal.ensure_scope(journal_scope).await?;
        // This explicit capability probe is the deliberate full journal
        // integrity boundary. Per-operation lookup/bind paths use their
        // bounded authenticated point checks instead of rescanning the whole
        // bounded retained-epoch journal.
        journal.health_check(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        Ok(Some(FencedTransitionV2Capability::V2))
    }

    async fn fenced_transition_v2_history_state(
        &self,
    ) -> Result<FencedTransitionV2HistoryState, StoreError> {
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::LocalAead,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        Ok(history)
    }

    async fn fenced_transition_v2(
        &self,
        request: FencedTransitionV2Request,
    ) -> Result<FencedTransitionOutcome, StoreError> {
        request.validate()?;
        require_fenced_transition_v2_caller_plaintext(&request)?;
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::LocalAead,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let outer_id = request.request_id();
        let effect_guard = journal.lock_effect_boundary(&[outer_id]).await?;
        let physical = match journal.lookup(journal_scope, outer_id).await? {
            Some(stored) => {
                classify_protected_fenced_transition_v2_epoch(&request, &history)?;
                (stored, false)
            }
            None => {
                if classify_protected_fenced_transition_v2_epoch(&request, &history)?
                    != ProtectedFencedTransitionV2Epoch::Active
                {
                    return Err(StoreError::FencedTransitionHistoryEpochNotActive);
                }
                let mutation = match request.mutation().clone() {
                    FencedTransitionMutation::Create { record } => {
                        FencedTransitionMutation::create(self.encrypt_record(*record).await?)
                    }
                    FencedTransitionMutation::Update {
                        expected_generation,
                        record,
                    } => FencedTransitionMutation::update(
                        expected_generation,
                        self.encrypt_record(*record).await?,
                    ),
                    FencedTransitionMutation::Delete {
                        expected_generation,
                    } => FencedTransitionMutation::delete(expected_generation),
                    FencedTransitionMutation::RefreshTtl {
                        expected_generation,
                        ttl,
                    } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
                };
                let sealed = FencedTransitionV2Request::new(
                    outer_id.epoch(),
                    outer_id.nonce(),
                    request.lease().clone(),
                    mutation,
                )?;
                require_fenced_transition_v2_physical_envelope(&sealed)?;
                let binding = journal
                    .bind_or_lookup_with_created(journal_scope, outer_id, &sealed)
                    .await?;
                (binding.request().clone(), binding.was_created())
            }
        };
        require_fenced_transition_v2_physical_envelope(&physical.0)?;
        let _effect_guard = effect_guard;
        match self
            .inner
            .fenced_transition_v2_effect(physical.0.clone())
            .await
        {
            FencedTransitionV2Effect::NotTransmitted(error) => {
                if physical.1 {
                    journal
                        .remove_if_exact(journal_scope, outer_id, &physical.0)
                        .await?;
                }
                Err(error)
            }
            FencedTransitionV2Effect::OutcomeUnknown { .. } => {
                Err(StoreError::FencedTransitionOutcomeUnknown)
            }
            FencedTransitionV2Effect::Resolved(result) => result,
        }
    }

    async fn fenced_transition_v2_batch(
        &self,
        requests: Vec<FencedTransitionV2Request>,
    ) -> Result<Vec<Result<FencedTransitionOutcome, StoreError>>, StoreError> {
        let mut batch = ProtectedFencedTransitionV2Batch::prepare(requests)?;
        if batch.requests.is_empty() {
            return batch.merge(Vec::new());
        }
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::LocalAead,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let outer_ids = batch
            .requests
            .iter()
            .map(FencedTransitionV2Request::request_id)
            .collect::<Vec<_>>();
        let effect_guard = journal.lock_effect_boundary(&outer_ids).await?;
        let mut physical = journal
            .lookup_batch(journal_scope, outer_ids.clone())
            .await?;
        let mut missing_indices = Vec::new();
        let mut missing = Vec::new();
        for (index, request) in batch.requests.drain(..).enumerate() {
            let outer_id = request.request_id();
            match &physical[index] {
                Some(_) => {
                    classify_protected_fenced_transition_v2_epoch(&request, &history)?;
                }
                None => {
                    if classify_protected_fenced_transition_v2_epoch(&request, &history)?
                        != ProtectedFencedTransitionV2Epoch::Active
                    {
                        return Err(StoreError::FencedTransitionHistoryEpochNotActive);
                    }
                    let mutation = match request.mutation().clone() {
                        FencedTransitionMutation::Create { record } => {
                            FencedTransitionMutation::create(self.encrypt_record(*record).await?)
                        }
                        FencedTransitionMutation::Update {
                            expected_generation,
                            record,
                        } => FencedTransitionMutation::update(
                            expected_generation,
                            self.encrypt_record(*record).await?,
                        ),
                        FencedTransitionMutation::Delete {
                            expected_generation,
                        } => FencedTransitionMutation::delete(expected_generation),
                        FencedTransitionMutation::RefreshTtl {
                            expected_generation,
                            ttl,
                        } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
                    };
                    let sealed = FencedTransitionV2Request::new(
                        outer_id.epoch(),
                        outer_id.nonce(),
                        request.lease().clone(),
                        mutation,
                    )?;
                    require_fenced_transition_v2_physical_envelope(&sealed)?;
                    missing_indices.push(index);
                    missing.push((outer_id, sealed));
                }
            }
        }
        let bound = if missing.is_empty() {
            Vec::new()
        } else {
            journal
                .bind_or_lookup_batch_with_created(journal_scope, missing)
                .await?
        };
        if bound.len() != missing_indices.len() {
            return Err(StoreError::BackendUnavailable(
                "protected fenced-transition V2 journal unavailable".into(),
            ));
        }
        let mut created = vec![false; physical.len()];
        for (index, binding) in missing_indices.into_iter().zip(bound) {
            created[index] = binding.was_created();
            physical[index] = Some(binding.request().clone());
        }
        let mut prepared = Vec::with_capacity(physical.len());
        for physical in physical {
            let physical = physical.ok_or_else(|| {
                StoreError::BackendUnavailable(
                    "protected fenced-transition V2 journal unavailable".into(),
                )
            })?;
            require_fenced_transition_v2_physical_envelope(&physical)?;
            prepared.push(physical);
        }
        let _effect_guard = effect_guard;
        match self
            .inner
            .fenced_transition_v2_batch_effect(prepared.clone())
            .await
        {
            FencedTransitionV2Effect::NotTransmitted(error) => {
                let cleanup = created
                    .into_iter()
                    .zip(outer_ids)
                    .zip(&prepared)
                    .filter(|((created, _), _)| *created)
                    .map(|((_, outer_id), physical)| (outer_id, physical.clone()))
                    .collect();
                journal
                    .remove_batch_if_exact(journal_scope, cleanup)
                    .await?;
                Err(error)
            }
            // The effect API may name a subset only when it can prove all
            // other items were not transmitted. Until that stronger contract
            // exists, retain every batch mapping conservatively.
            FencedTransitionV2Effect::OutcomeUnknown { .. } => {
                Err(StoreError::FencedTransitionOutcomeUnknown)
            }
            FencedTransitionV2Effect::Resolved(result) => batch.merge(result?),
        }
    }

    async fn fenced_transition_v2_status(
        &self,
        request: &FencedTransitionV2Request,
    ) -> Result<FencedTransitionV2Status, StoreError> {
        if let Err(error) = request.validate() {
            return if matches!(error, StoreError::FencedTransitionRequestConflict) {
                Ok(FencedTransitionV2Status::RequestConflict)
            } else {
                Err(error)
            };
        }
        require_fenced_transition_v2_caller_plaintext(request)?;
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::LocalAead,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let epoch = match classify_protected_fenced_transition_v2_epoch(request, &history) {
            Ok(epoch) => epoch,
            Err(StoreError::FencedTransitionHistoryEpochRetired) => {
                return Ok(FencedTransitionV2Status::Retired);
            }
            Err(StoreError::FencedTransitionHistoryEpochNotActive) => {
                return Ok(FencedTransitionV2Status::EpochNotActive);
            }
            Err(error) => return Err(error),
        };
        match journal.lookup(journal_scope, request.request_id()).await? {
            Some(physical) => {
                require_fenced_transition_v2_physical_envelope(&physical)?;
                self.inner.fenced_transition_v2_status(&physical).await
            }
            None if epoch == ProtectedFencedTransitionV2Epoch::Active => {
                Ok(FencedTransitionV2Status::NotFound)
            }
            None => Ok(FencedTransitionV2Status::EpochNotActive),
        }
    }

    async fn compare_and_set(&self, op: CompareAndSet) -> Result<CompareAndSetResult, StoreError> {
        let preflight = RecordExpiryPreflight::from_record(&op.new_record);
        self.inner
            .preflight_record_expiry(std::slice::from_ref(&preflight))
            .await?;
        let encrypted_record = self.encrypt_record(op.new_record).await?;
        let result = self
            .inner
            .compare_and_set(CompareAndSet {
                key: op.key,
                lease: op.lease,
                expected_generation: op.expected_generation,
                new_record: encrypted_record,
            })
            .await?;
        self.decrypt_cas_result(result).await
    }

    async fn delete_fenced(&self, lease: &LeaseGuard) -> Result<(), StoreError> {
        self.inner.delete_fenced(lease).await
    }

    async fn refresh_ttl(&self, lease: &LeaseGuard, ttl: Duration) -> Result<(), StoreError> {
        validate_session_ttl(ttl)?;
        self.inner.refresh_ttl(lease, ttl).await
    }

    async fn batch(&self, ops: Vec<SessionOp>) -> Result<Vec<SessionOpResult>, StoreError> {
        let preflights = record_expiry_preflights(&ops)?;
        self.inner.preflight_record_expiry(&preflights).await?;
        if !self.inner.capabilities().await.batch_write {
            return Err(StoreError::CapabilityNotSupported("batch_write".into()));
        }

        let mut encrypted_ops = Vec::with_capacity(ops.len());
        let mut slots = Vec::with_capacity(ops.len());
        let mut contains_dispatched_mutation = false;
        for op in ops {
            match op {
                SessionOp::Get { key } => {
                    encrypted_ops.push(SessionOp::Get { key });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
                SessionOp::CompareAndSet(cas) => match self.encrypt_record(cas.new_record).await {
                    Ok(new_record) => {
                        contains_dispatched_mutation = true;
                        encrypted_ops.push(SessionOp::CompareAndSet(CompareAndSet {
                            key: cas.key,
                            lease: cas.lease,
                            expected_generation: cas.expected_generation,
                            new_record,
                        }));
                        slots.push(EncryptedBatchSlot::BackendResult);
                    }
                    Err(err) => {
                        slots.push(EncryptedBatchSlot::SyntheticResult(Box::new(
                            SessionOpResult::CompareAndSet(Err(err)),
                        )));
                    }
                },
                SessionOp::DeleteFenced { lease } => {
                    contains_dispatched_mutation = true;
                    encrypted_ops.push(SessionOp::DeleteFenced { lease });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
                SessionOp::RefreshTtl { lease, ttl } => {
                    contains_dispatched_mutation = true;
                    encrypted_ops.push(SessionOp::RefreshTtl { lease, ttl });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
            }
        }

        let backend_results = if encrypted_ops.is_empty() && !slots.is_empty() {
            Vec::new()
        } else {
            self.inner.batch(encrypted_ops).await?
        };

        let mut backend_results = backend_results.into_iter();
        let mut decrypted = vec![None; slots.len()];
        let mut pending = Vec::new();
        for (index, slot) in slots.into_iter().enumerate() {
            match slot {
                EncryptedBatchSlot::BackendResult => {
                    let Some(result) = backend_results.next() else {
                        return Err(batch_result_shape_error(contains_dispatched_mutation));
                    };
                    pending.push(async move { (index, self.decrypt_batch_result(result).await) });
                }
                EncryptedBatchSlot::SyntheticResult(result) => decrypted[index] = Some(*result),
            }
        }

        if backend_results.next().is_some() {
            return Err(batch_result_shape_error(contains_dispatched_mutation));
        }

        for (index, result) in join_all(pending).await {
            decrypted[index] = Some(result);
        }

        decrypted
            .into_iter()
            .map(|result| {
                result.ok_or_else(|| batch_result_shape_error(contains_dispatched_mutation))
            })
            .collect()
    }

    async fn scan_restore_records(
        &self,
        request: RestoreScanRequest,
    ) -> Result<RestoreScanPage, StoreError> {
        let mut page = self.inner.scan_restore_records(request).await?;
        let mut decrypted = Vec::with_capacity(page.records.len());
        for record in page.records {
            decrypted.push(self.decrypt_record(record).await?);
        }
        page.records = decrypted;
        page.loaded_count = page.records.len();
        Ok(page)
    }

    async fn max_replication_sequence(&self) -> Result<u64, StoreError> {
        self.inner.max_replication_sequence().await
    }

    async fn probe_replication_head(
        &self,
    ) -> Result<u64, crate::readiness::ReplicaReadinessFailure> {
        self.inner.probe_replication_head().await
    }

    async fn get_replication_log(
        &self,
        start: u64,
        limit: usize,
    ) -> Result<Vec<ReplicationEntry>, StoreError> {
        let range = ReplicationLogRange::try_new(start, limit)?;
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let entries = validate_replication_log_page_owned(
            start,
            limit,
            self.inner.get_replication_log(start, limit).await?,
        )?;
        let mut decrypted = Vec::with_capacity(entries.len());
        for entry in entries {
            self.read_policy
                .validate_opaque_records(&entry, |record| self.decrypt_record(record))
                .await?;
            decrypted.push(
                transform_replication_entry(entry, |record| self.decrypt_record(record)).await?,
            );
        }
        Ok(decrypted)
    }

    async fn replicate_entry(&self, entry: ReplicationEntry) -> Result<(), StoreError> {
        let entry = entry.into_validated()?;
        let entry =
            transform_replication_entry(entry, |record| self.encrypt_record(record)).await?;
        self.inner.replicate_entry(entry).await
    }

    async fn rebuild_replication_state(
        &self,
        entries: Vec<ReplicationEntry>,
    ) -> Result<(), StoreError> {
        let entries = validate_replication_prefix_owned(entries)?;
        let mut encrypted = Vec::with_capacity(entries.len());
        for entry in entries {
            encrypted.push(
                transform_replication_entry(entry, |record| self.encrypt_record(record)).await?,
            );
        }
        self.inner.rebuild_replication_state(encrypted).await
    }

    fn watch<'life0, 'async_trait>(
        &'life0 self,
        start_sequence: u64,
    ) -> std::pin::Pin<
        Box<
            dyn futures_util::Future<
                    Output = Result<
                        futures_util::stream::BoxStream<
                            'static,
                            Result<ReplicationEntry, StoreError>,
                        >,
                        StoreError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let inner = self.inner.clone();
        let provider = self.provider.clone();
        let backend_namespace = self.backend_namespace.clone();
        let read_policy = self.read_policy;
        Box::pin(async move {
            let stream = enforce_replication_watch_cursor(
                inner.watch(start_sequence).await?,
                start_sequence,
            );
            use futures_util::StreamExt;
            let stream = stream.then(move |res| {
                let provider = provider.clone();
                let backend_namespace = backend_namespace.clone();
                async move {
                    match res {
                        Ok(entry) => {
                            read_policy
                                .validate_opaque_records(&entry, |record| {
                                    decrypt_record_helper(
                                        provider.as_ref(),
                                        record,
                                        &backend_namespace,
                                        read_policy,
                                    )
                                })
                                .await?;
                            transform_replication_entry(entry, |record| {
                                decrypt_record_helper(
                                    provider.as_ref(),
                                    record,
                                    &backend_namespace,
                                    read_policy,
                                )
                            })
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
            });
            Ok(stream.boxed())
        })
    }

    async fn next_lease_info(&self) -> Result<(u64, u64), StoreError> {
        self.inner.next_lease_info().await
    }
}

#[async_trait]
impl<B, P> SessionLeaseManager for EncryptingSessionBackend<B, P>
where
    B: SessionLeaseManager + Send + Sync + ?Sized,
    P: KeyProvider + ?Sized,
{
    async fn acquire(
        &self,
        key: &SessionKey,
        owner: crate::model::OwnerId,
        ttl: Duration,
    ) -> Result<LeaseGuard, LeaseError> {
        validate_session_ttl(ttl).map_err(LeaseError::from)?;
        self.inner.acquire(key, owner, ttl).await
    }

    async fn renew(&self, lease: &LeaseGuard, ttl: Duration) -> Result<LeaseGuard, LeaseError> {
        validate_session_ttl(ttl).map_err(LeaseError::from)?;
        self.inner.renew(lease, ttl).await
    }

    async fn release(&self, lease: LeaseGuard) -> Result<(), LeaseError> {
        self.inner.release(lease).await
    }
}

impl<B, P> protected_fenced_transition_backend_seal::Sealed for EncryptingSessionBackend<B, P>
where
    B: SessionBackend + ?Sized + 'static,
    P: KeyProvider + ?Sized + 'static,
{
    fn protected_payload_scope_commitment(&self) -> Option<[u8; 32]> {
        protected_payload_scope_commitment(self.backend_namespace())
    }
}

#[async_trait]
impl<B, P> ProtectedFencedTransitionBackend for EncryptingSessionBackend<B, P>
where
    B: SessionBackend + Send + Sync + ?Sized + 'static,
    P: KeyProvider + Send + Sync + ?Sized + 'static,
{
}

#[async_trait]
impl<B, P> ProtectedSessionBackend for EncryptingSessionBackend<B, P>
where
    B: SessionBackend + SessionLeaseManager + Send + Sync + ?Sized + 'static,
    P: KeyProvider + Send + Sync + ?Sized + 'static,
{
    fn prepare_acquire_with_id(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedLeaseAcquireRequest, PreparedLeaseAcquirePrepareError> {
        EncryptingSessionBackend::prepare_acquire_with_id(
            self, scope, request_id, key, owner, ttl, budget,
        )
    }

    async fn prepare_compare_and_set(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedCompareAndSetRequest, PreparedCompareAndSetPrepareError> {
        EncryptingSessionBackend::prepare_compare_and_set(
            self, scope, request_id, operation, budget,
        )
        .await
    }
}

/// Session-backend wrapper that delegates payload sealing to a remote KMS/HSM.
///
/// This is an opt-in alternative to [`EncryptingSessionBackend`]. The default
/// local-AEAD path is unchanged; consumers choose one seal mode per durable
/// store. Do not mix local-AEAD and remote-seal records in the same store:
/// they share the record/AAD metadata shape, but key custody differs and a
/// record written in one mode is not required to decrypt in the other.
///
/// Remote seal adds one KMS round-trip per seal (for example, each checkpoint,
/// normally off the hot path) and one KMS round-trip per unseal (each restored
/// session during failover), adding KMS latency and a KMS availability
/// dependency to restore.
pub struct RemoteSealingSessionBackend<B: ?Sized, S: ?Sized> {
    inner: Arc<B>,
    provider: Arc<S>,
    backend_namespace: Arc<str>,
    read_policy: EnvelopeReadPolicy,
    fenced_transition_journal: Option<Arc<PreparedFencedTransitionJournal>>,
    fenced_transition_v2_journal: Option<Arc<FencedTransitionV2PreparedJournal>>,
    fenced_transition_v2_journal_scope: Option<FencedTransitionV2JournalScope>,
    fenced_transition_v2_recovery_journal: Option<Arc<FencedTransitionV2RecoveryJournal>>,
}

impl<B: ?Sized, S: ?Sized> Clone for RemoteSealingSessionBackend<B, S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            provider: Arc::clone(&self.provider),
            backend_namespace: Arc::clone(&self.backend_namespace),
            read_policy: self.read_policy,
            fenced_transition_journal: self.fenced_transition_journal.clone(),
            fenced_transition_v2_journal: self.fenced_transition_v2_journal.clone(),
            fenced_transition_v2_journal_scope: self.fenced_transition_v2_journal_scope,
            fenced_transition_v2_recovery_journal: self
                .fenced_transition_v2_recovery_journal
                .clone(),
        }
    }
}

impl<B: ?Sized, S: ?Sized> RemoteSealingSessionBackend<B, S> {
    const PROTECTED_V2_JOURNAL_MODE: ProtectedFencedTransitionV2JournalMode =
        ProtectedFencedTransitionV2JournalMode::RemoteSeal;

    /// Wrap `inner` so every record payload is sealed by `provider` before
    /// persistence and unsealed on reads.
    pub fn new(inner: Arc<B>, provider: Arc<S>, backend_namespace: impl Into<String>) -> Self {
        Self {
            inner,
            provider,
            backend_namespace: Arc::<str>::from(backend_namespace.into()),
            read_policy: EnvelopeReadPolicy::default(),
            fenced_transition_journal: None,
            fenced_transition_v2_journal: None,
            fenced_transition_v2_journal_scope: None,
            fenced_transition_v2_recovery_journal: None,
        }
    }

    /// Select admission of physical payloads before read decoding.
    ///
    /// The default is [`EnvelopeReadPolicy::MigrationCompatible`]. Strict
    /// admission covers every returned record, including CAS conflicts,
    /// batch results, restore scans, replication logs, watches, and fenced
    /// observations. Ordinary records retain their caller-facing plaintext
    /// representation; exact protected-roster replication records are
    /// authenticated without changing their ciphertext. Clones and watch
    /// streams preserve this selection.
    #[must_use]
    pub fn with_read_policy(mut self, policy: EnvelopeReadPolicy) -> Self {
        self.read_policy = policy;
        self
    }

    /// Enable V2 atomic transitions with an SDK-owned durable prepared-request
    /// journal. The journal must be reopened with the same path and integrity
    /// key when this wrapper is reconstructed.
    #[must_use]
    pub fn with_fenced_transition_journal(
        mut self,
        journal: Arc<PreparedFencedTransitionJournal>,
    ) -> Self {
        self.fenced_transition_journal = Some(journal);
        self
    }

    /// Enable epoch-fenced V2 transitions with their separate durable
    /// plaintext-ID-to-sealed-body journal. This path is deliberately
    /// independent of the permanent capped V1 prepared-request journal.
    #[must_use]
    pub fn with_fenced_transition_v2_journal(
        mut self,
        journal: Arc<FencedTransitionV2PreparedJournal>,
    ) -> Self {
        self.fenced_transition_v2_journal = Some(journal);
        self
    }

    /// Bind the V2 prepared journal to one stable backend authority.
    ///
    /// Provision the same scope after restart. Prefer
    /// [`FencedTransitionV2JournalScope::for_consensus_cluster`] for a
    /// consensus-backed inner store; do not use a rotatable sealing-key or
    /// provider endpoint as this value.
    #[must_use]
    pub fn with_fenced_transition_v2_journal_scope(
        mut self,
        scope: FencedTransitionV2JournalScope,
    ) -> Self {
        self.fenced_transition_v2_journal_scope = Some(scope);
        self
    }

    /// Enable protected V2 transitions recoverable by caller-stable identity
    /// (#982) with their separate SDK-owned recovery journal.
    ///
    /// The journal binds to this wrapper's protection mode, payload
    /// namespace, and the explicit scope supplied through
    /// [`Self::with_fenced_transition_v2_journal_scope`]; both are required.
    /// Reopen the journal with the same path and key after a restart. When a
    /// #701 journal is also configured, each protected composition rejects a
    /// caller ID retained by the other.
    #[must_use]
    pub fn with_fenced_transition_v2_recovery_journal(
        mut self,
        journal: Arc<FencedTransitionV2RecoveryJournal>,
    ) -> Self {
        self.fenced_transition_v2_recovery_journal = Some(journal);
        self
    }

    fn v2_recovery_parts(&self) -> ProtectedV2RecoveryParts<'_, B> {
        ProtectedV2RecoveryParts {
            inner: self.inner.as_ref(),
            recovery_journal: self.fenced_transition_v2_recovery_journal.as_ref(),
            legacy_journal: self.fenced_transition_journal.as_ref(),
            configured_scope: self.fenced_transition_v2_journal_scope,
            backend_namespace: &self.backend_namespace,
            mode: Self::PROTECTED_V2_JOURNAL_MODE,
        }
    }

    /// The remote seal provider used for payload seal/unseal.
    pub fn provider(&self) -> &Arc<S> {
        &self.provider
    }

    /// The namespace string bound into every envelope's AAD.
    pub fn backend_namespace(&self) -> &str {
        &self.backend_namespace
    }

    /// Create a provided-ID affine acquire request synchronously before any
    /// transport poll. The returned request owns the supplied scope.
    pub fn prepare_acquire_with_id(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedLeaseAcquireRequest, PreparedLeaseAcquirePrepareError> {
        validate_session_ttl(ttl).map_err(|_| PreparedLeaseAcquirePrepareError::InvalidRequest)?;
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedLeaseAcquirePrepareError::NotTransmitted);
        }
        Ok(PreparedLeaseAcquireRequest::new(
            scope, request_id, key, owner, ttl, budget,
        ))
    }
}

impl<B, S> RemoteSealingSessionBackend<B, S>
where
    B: SessionBackend + ?Sized,
    S: RemoteSealProvider + ?Sized + 'static,
{
    async fn seal_record(
        &self,
        mut record: StoredSessionRecord,
    ) -> Result<StoredSessionRecord, StoreError> {
        record.payload = EncryptedSessionPayload::remote_seal(
            self.provider.as_ref(),
            &record,
            self.backend_namespace(),
        )
        .await?;
        Ok(record)
    }

    async fn unseal_record(
        &self,
        mut record: StoredSessionRecord,
    ) -> Result<StoredSessionRecord, StoreError> {
        self.read_policy.validate_payload(&record.payload)?;
        let plaintext = record
            .payload
            .remote_unseal(
                self.provider.as_ref(),
                &record.key,
                &record.state_type,
                record.generation,
                record.fence,
                self.backend_namespace(),
            )
            .await?;
        record.payload = EncryptedSessionPayload::new_zeroizing(plaintext);
        Ok(record)
    }

    /// Seal one CAS body exactly once through the configured remote sealer,
    /// then create its opaque volatile consumer token before dispatch.
    pub async fn prepare_compare_and_set(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedCompareAndSetRequest, PreparedCompareAndSetPrepareError> {
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedCompareAndSetPrepareError::NotTransmitted);
        }
        let preflight = RecordExpiryPreflight::from_record(&operation.new_record);
        tokio::time::timeout_at(
            budget.original_deadline(),
            self.inner
                .preflight_record_expiry(std::slice::from_ref(&preflight)),
        )
        .await
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?;
        let sealed_record = tokio::time::timeout_at(
            budget.original_deadline(),
            self.seal_record(operation.new_record),
        )
        .await
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?
        .map_err(|_| PreparedCompareAndSetPrepareError::NotTransmitted)?;
        if tokio::time::Instant::now() >= budget.original_deadline() {
            return Err(PreparedCompareAndSetPrepareError::NotTransmitted);
        }
        Ok(PreparedCompareAndSetRequest::new(
            scope,
            request_id,
            CompareAndSet {
                key: operation.key,
                lease: operation.lease,
                expected_generation: operation.expected_generation,
                new_record: sealed_record,
            },
            budget,
        ))
    }

    async fn unseal_optional_record(
        &self,
        record: Option<StoredSessionRecord>,
    ) -> Result<Option<StoredSessionRecord>, StoreError> {
        match record {
            Some(record) => self.unseal_record(record).await.map(Some),
            None => Ok(None),
        }
    }

    async fn unseal_cas_result(
        &self,
        result: CompareAndSetResult,
    ) -> Result<CompareAndSetResult, StoreError> {
        match result {
            CompareAndSetResult::Success => Ok(CompareAndSetResult::Success),
            CompareAndSetResult::Conflict { current } => Ok(CompareAndSetResult::Conflict {
                current: self.unseal_optional_record(current).await?,
            }),
        }
    }

    async fn unseal_batch_result(&self, result: SessionOpResult) -> SessionOpResult {
        match result {
            SessionOpResult::Get(result) => SessionOpResult::Get(match result {
                Ok(record) => self.unseal_optional_record(record).await,
                Err(err) => Err(err),
            }),
            SessionOpResult::CompareAndSet(result) => {
                SessionOpResult::CompareAndSet(match result {
                    Ok(result) => self.unseal_cas_result(result).await,
                    Err(err) => Err(err),
                })
            }
            SessionOpResult::DeleteFenced(result) => SessionOpResult::DeleteFenced(result),
            SessionOpResult::RefreshTtl(result) => SessionOpResult::RefreshTtl(result),
        }
    }
}

async fn remote_unseal_record_helper<S: RemoteSealProvider + ?Sized>(
    provider: &S,
    mut record: StoredSessionRecord,
    backend_namespace: &str,
    read_policy: EnvelopeReadPolicy,
) -> Result<StoredSessionRecord, StoreError> {
    read_policy.validate_payload(&record.payload)?;
    let plaintext = record
        .payload
        .remote_unseal(
            provider,
            &record.key,
            &record.state_type,
            record.generation,
            record.fence,
            backend_namespace,
        )
        .await?;
    record.payload = EncryptedSessionPayload::new_zeroizing(plaintext);
    Ok(record)
}

#[async_trait]
impl<B, S> SessionBackend for RemoteSealingSessionBackend<B, S>
where
    B: SessionBackend + 'static + ?Sized,
    S: RemoteSealProvider + 'static + ?Sized,
{
    fn backend_instance_identity(&self) -> Option<BackendInstanceIdentity> {
        self.inner.backend_instance_identity()
    }

    fn peer_binding(&self) -> Option<BackendPeerBinding> {
        self.inner.peer_binding()
    }

    fn restore_scan_cursor_profile(&self) -> Option<RestoreScanCursorProfile> {
        self.inner.restore_scan_cursor_profile()
    }

    /// The returned value limit describes the sealed bytes accepted by the
    /// inner store. Remote providers choose envelope metadata, so it must not
    /// be interpreted as an equal plaintext payload limit.
    async fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities().await
    }

    fn record_expiry_reference(&self) -> Option<Timestamp> {
        self.inner.record_expiry_reference()
    }

    async fn preflight_record_expiry(
        &self,
        preflights: &[RecordExpiryPreflight],
    ) -> Result<(), StoreError> {
        self.inner.preflight_record_expiry(preflights).await
    }

    async fn get(&self, key: &SessionKey) -> Result<Option<StoredSessionRecord>, StoreError> {
        let record = self.inner.get(key).await?;
        self.unseal_optional_record(record).await
    }

    async fn observe_fenced_transition(
        &self,
        key: &SessionKey,
    ) -> Result<FencedTransitionObservation, StoreError> {
        if protected_payload_scope_commitment(self.backend_namespace()).is_none() {
            return Err(unsupported_protected_fenced_transition());
        }
        require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?
            .health_check()
            .await?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        let observation = self.inner.observe_fenced_transition(key).await?;
        require_fenced_transition_physical_envelope(observation.record())?;
        let record = self
            .unseal_optional_record(observation.record().cloned())
            .await?;
        FencedTransitionObservation::new(record, observation.current_fence())
    }

    async fn fenced_transition_capability(
        &self,
    ) -> Result<Option<AtomicFencedTransitionCapability>, StoreError> {
        if protected_payload_scope_commitment(self.backend_namespace()).is_none() {
            return Ok(None);
        }
        let Some(journal) = self.fenced_transition_journal.as_ref() else {
            return Ok(None);
        };
        journal.health_check().await?;
        if !self.inner.fenced_transition_preserves_protected_payloads() {
            return Ok(None);
        }
        match self.inner.fenced_transition_capability().await? {
            Some(AtomicFencedTransitionCapability::V1) => {
                Ok(Some(AtomicFencedTransitionCapability::V2))
            }
            _ => Ok(None),
        }
    }

    async fn preflight_protected_fenced_transition_token(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<(), StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        let stored = journal
            .require_exact(prepared)
            .await?
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let inner =
            stored.without_outer_protection(PreparedFencedTransitionProtection::RemoteSealV1 {
                scope_commitment,
            })?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)
    }

    async fn prepare_fenced_transition(
        &self,
        request: FencedTransitionRequest,
    ) -> Result<PreparedFencedTransition, StoreError> {
        request.validate()?;
        require_fenced_transition_caller_plaintext(&request)?;
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        journal.ensure_absent(request.request_id()).await?;
        let _recovery_admission = reject_v1_id_retained_by_recovery_journal(
            self.fenced_transition_v2_recovery_journal.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            Self::PROTECTED_V2_JOURNAL_MODE,
            request.request_id(),
        )
        .await?;
        if let Some(record) = request.mutation().record() {
            let preflight = RecordExpiryPreflight::from_record(record);
            self.inner
                .preflight_record_expiry(std::slice::from_ref(&preflight))
                .await?;
        }

        let (request_id, lease, mutation) = request.into_parts();
        let mutation = match mutation {
            FencedTransitionMutation::Create { record } => {
                FencedTransitionMutation::create(self.seal_record(*record).await?)
            }
            FencedTransitionMutation::Update {
                expected_generation,
                record,
            } => FencedTransitionMutation::update(
                expected_generation,
                self.seal_record(*record).await?,
            ),
            FencedTransitionMutation::Delete {
                expected_generation,
            } => FencedTransitionMutation::delete(expected_generation),
            FencedTransitionMutation::RefreshTtl {
                expected_generation,
                ttl,
            } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
        };
        let protected_request = FencedTransitionRequest::new(request_id, lease, mutation)?;
        let inner = self
            .inner
            .prepare_fenced_transition(protected_request)
            .await?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
        let prepared = inner.with_protection(PreparedFencedTransitionProtection::RemoteSealV1 {
            scope_commitment,
        })?;
        journal.insert(&prepared).await?;
        Ok(prepared)
    }

    async fn recover_prepared_fenced_transition(
        &self,
        request_id: FencedTransitionRequestId,
    ) -> Result<PreparedFencedTransitionLookup, StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        require_fenced_transition_physical_boundary(self.inner.as_ref())?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        match journal.lookup(request_id).await? {
            PreparedFencedTransitionLookup::Found(prepared) => {
                let inner = prepared.without_outer_protection(
                    PreparedFencedTransitionProtection::RemoteSealV1 { scope_commitment },
                )?;
                require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
                Ok(PreparedFencedTransitionLookup::Found(prepared))
            }
            PreparedFencedTransitionLookup::Absent => Ok(PreparedFencedTransitionLookup::Absent),
        }
    }

    async fn fenced_transition(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<FencedTransitionOutcome, FencedTransitionExecuteError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let stored = match journal.require_exact(prepared).await {
            Ok(Some(stored)) => stored,
            Ok(None) => return Err(FencedTransitionExecuteError::NotTransmitted),
            Err(_) => return Err(FencedTransitionExecuteError::NotTransmitted),
        };
        let inner = stored
            .without_outer_protection(PreparedFencedTransitionProtection::RemoteSealV1 {
                scope_commitment,
            })
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        require_fenced_transition_capability(self.inner.as_ref())
            .await
            .map_err(|_| FencedTransitionExecuteError::NotTransmitted)?;
        let request_id = stored.request_id();
        match self.inner.fenced_transition(&inner).await {
            Err(FencedTransitionExecuteError::OutcomeUnknown {
                request_id: inner_id,
            }) if inner_id != request_id => {
                Err(FencedTransitionExecuteError::OutcomeUnknown { request_id })
            }
            result => result,
        }
    }

    async fn fenced_transition_status(
        &self,
        prepared: &PreparedFencedTransition,
    ) -> Result<FencedTransitionStatus, StoreError> {
        let scope_commitment = protected_payload_scope_commitment(self.backend_namespace())
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let journal = require_fenced_transition_journal(self.fenced_transition_journal.as_ref())?;
        let stored = journal
            .require_exact(prepared)
            .await?
            .ok_or_else(unsupported_protected_fenced_transition)?;
        let inner =
            stored.without_outer_protection(PreparedFencedTransitionProtection::RemoteSealV1 {
                scope_commitment,
            })?;
        require_fenced_transition_physical_token(self.inner.as_ref(), &inner)?;
        require_fenced_transition_capability(self.inner.as_ref()).await?;
        self.inner.fenced_transition_status(&inner).await
    }

    async fn fenced_transition_v2_capability(
        &self,
    ) -> Result<Option<FencedTransitionV2Capability>, StoreError> {
        let Ok(journal_scope) = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::RemoteSeal,
        ) else {
            return Ok(None);
        };
        let Some(journal) = self.fenced_transition_v2_journal.as_ref() else {
            return Ok(None);
        };
        journal.ensure_scope(journal_scope).await?;
        journal.health_check(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        Ok(Some(FencedTransitionV2Capability::V2))
    }

    async fn fenced_transition_v2_history_state(
        &self,
    ) -> Result<FencedTransitionV2HistoryState, StoreError> {
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::RemoteSeal,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        Ok(history)
    }

    async fn fenced_transition_v2(
        &self,
        request: FencedTransitionV2Request,
    ) -> Result<FencedTransitionOutcome, StoreError> {
        request.validate()?;
        require_fenced_transition_v2_caller_plaintext(&request)?;
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::RemoteSeal,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let outer_id = request.request_id();
        let effect_guard = journal.lock_effect_boundary(&[outer_id]).await?;
        let physical = match journal.lookup(journal_scope, outer_id).await? {
            Some(stored) => {
                classify_protected_fenced_transition_v2_epoch(&request, &history)?;
                (stored, false)
            }
            None => {
                if classify_protected_fenced_transition_v2_epoch(&request, &history)?
                    != ProtectedFencedTransitionV2Epoch::Active
                {
                    return Err(StoreError::FencedTransitionHistoryEpochNotActive);
                }
                let mutation = match request.mutation().clone() {
                    FencedTransitionMutation::Create { record } => {
                        FencedTransitionMutation::create(self.seal_record(*record).await?)
                    }
                    FencedTransitionMutation::Update {
                        expected_generation,
                        record,
                    } => FencedTransitionMutation::update(
                        expected_generation,
                        self.seal_record(*record).await?,
                    ),
                    FencedTransitionMutation::Delete {
                        expected_generation,
                    } => FencedTransitionMutation::delete(expected_generation),
                    FencedTransitionMutation::RefreshTtl {
                        expected_generation,
                        ttl,
                    } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
                };
                let sealed = FencedTransitionV2Request::new(
                    outer_id.epoch(),
                    outer_id.nonce(),
                    request.lease().clone(),
                    mutation,
                )?;
                require_fenced_transition_v2_physical_envelope(&sealed)?;
                let binding = journal
                    .bind_or_lookup_with_created(journal_scope, outer_id, &sealed)
                    .await?;
                (binding.request().clone(), binding.was_created())
            }
        };
        require_fenced_transition_v2_physical_envelope(&physical.0)?;
        let _effect_guard = effect_guard;
        match self
            .inner
            .fenced_transition_v2_effect(physical.0.clone())
            .await
        {
            FencedTransitionV2Effect::NotTransmitted(error) => {
                if physical.1 {
                    journal
                        .remove_if_exact(journal_scope, outer_id, &physical.0)
                        .await?;
                }
                Err(error)
            }
            FencedTransitionV2Effect::OutcomeUnknown { .. } => {
                Err(StoreError::FencedTransitionOutcomeUnknown)
            }
            FencedTransitionV2Effect::Resolved(result) => result,
        }
    }

    async fn fenced_transition_v2_batch(
        &self,
        requests: Vec<FencedTransitionV2Request>,
    ) -> Result<Vec<Result<FencedTransitionOutcome, StoreError>>, StoreError> {
        let mut batch = ProtectedFencedTransitionV2Batch::prepare(requests)?;
        if batch.requests.is_empty() {
            return batch.merge(Vec::new());
        }
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::RemoteSeal,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let outer_ids = batch
            .requests
            .iter()
            .map(FencedTransitionV2Request::request_id)
            .collect::<Vec<_>>();
        let effect_guard = journal.lock_effect_boundary(&outer_ids).await?;
        let mut physical = journal
            .lookup_batch(journal_scope, outer_ids.clone())
            .await?;
        let mut missing_indices = Vec::new();
        let mut missing = Vec::new();
        for (index, request) in batch.requests.drain(..).enumerate() {
            let outer_id = request.request_id();
            match &physical[index] {
                Some(_) => {
                    classify_protected_fenced_transition_v2_epoch(&request, &history)?;
                }
                None => {
                    if classify_protected_fenced_transition_v2_epoch(&request, &history)?
                        != ProtectedFencedTransitionV2Epoch::Active
                    {
                        return Err(StoreError::FencedTransitionHistoryEpochNotActive);
                    }
                    let mutation = match request.mutation().clone() {
                        FencedTransitionMutation::Create { record } => {
                            FencedTransitionMutation::create(self.seal_record(*record).await?)
                        }
                        FencedTransitionMutation::Update {
                            expected_generation,
                            record,
                        } => FencedTransitionMutation::update(
                            expected_generation,
                            self.seal_record(*record).await?,
                        ),
                        FencedTransitionMutation::Delete {
                            expected_generation,
                        } => FencedTransitionMutation::delete(expected_generation),
                        FencedTransitionMutation::RefreshTtl {
                            expected_generation,
                            ttl,
                        } => FencedTransitionMutation::refresh_ttl(expected_generation, ttl)?,
                    };
                    let sealed = FencedTransitionV2Request::new(
                        outer_id.epoch(),
                        outer_id.nonce(),
                        request.lease().clone(),
                        mutation,
                    )?;
                    require_fenced_transition_v2_physical_envelope(&sealed)?;
                    missing_indices.push(index);
                    missing.push((outer_id, sealed));
                }
            }
        }
        let bound = if missing.is_empty() {
            Vec::new()
        } else {
            journal
                .bind_or_lookup_batch_with_created(journal_scope, missing)
                .await?
        };
        if bound.len() != missing_indices.len() {
            return Err(StoreError::BackendUnavailable(
                "protected fenced-transition V2 journal unavailable".into(),
            ));
        }
        let mut created = vec![false; physical.len()];
        for (index, binding) in missing_indices.into_iter().zip(bound) {
            created[index] = binding.was_created();
            physical[index] = Some(binding.request().clone());
        }
        let mut prepared = Vec::with_capacity(physical.len());
        for physical in physical {
            let physical = physical.ok_or_else(|| {
                StoreError::BackendUnavailable(
                    "protected fenced-transition V2 journal unavailable".into(),
                )
            })?;
            require_fenced_transition_v2_physical_envelope(&physical)?;
            prepared.push(physical);
        }
        let _effect_guard = effect_guard;
        match self
            .inner
            .fenced_transition_v2_batch_effect(prepared.clone())
            .await
        {
            FencedTransitionV2Effect::NotTransmitted(error) => {
                let cleanup = created
                    .into_iter()
                    .zip(outer_ids)
                    .zip(&prepared)
                    .filter(|((created, _), _)| *created)
                    .map(|((_, outer_id), physical)| (outer_id, physical.clone()))
                    .collect();
                journal
                    .remove_batch_if_exact(journal_scope, cleanup)
                    .await?;
                Err(error)
            }
            // The effect API may name a subset only when it can prove all
            // other items were not transmitted. Until that stronger contract
            // exists, retain every batch mapping conservatively.
            FencedTransitionV2Effect::OutcomeUnknown { .. } => {
                Err(StoreError::FencedTransitionOutcomeUnknown)
            }
            FencedTransitionV2Effect::Resolved(result) => batch.merge(result?),
        }
    }

    async fn fenced_transition_v2_status(
        &self,
        request: &FencedTransitionV2Request,
    ) -> Result<FencedTransitionV2Status, StoreError> {
        if let Err(error) = request.validate() {
            return if matches!(error, StoreError::FencedTransitionRequestConflict) {
                Ok(FencedTransitionV2Status::RequestConflict)
            } else {
                Err(error)
            };
        }
        require_fenced_transition_v2_caller_plaintext(request)?;
        let journal_scope = protected_fenced_transition_v2_journal_scope(
            self.inner.as_ref(),
            self.fenced_transition_v2_journal_scope,
            self.backend_namespace(),
            ProtectedFencedTransitionV2JournalMode::RemoteSeal,
        )?;
        let journal =
            require_fenced_transition_v2_journal(self.fenced_transition_v2_journal.as_ref())?;
        journal.ensure_scope(journal_scope).await?;
        require_fenced_transition_v2_capability(self.inner.as_ref()).await?;
        let history = self.inner.fenced_transition_v2_history_state().await?;
        journal
            .reclaim_retired_through(journal_scope, history.retired_through())
            .await?;
        let epoch = match classify_protected_fenced_transition_v2_epoch(request, &history) {
            Ok(epoch) => epoch,
            Err(StoreError::FencedTransitionHistoryEpochRetired) => {
                return Ok(FencedTransitionV2Status::Retired);
            }
            Err(StoreError::FencedTransitionHistoryEpochNotActive) => {
                return Ok(FencedTransitionV2Status::EpochNotActive);
            }
            Err(error) => return Err(error),
        };
        match journal.lookup(journal_scope, request.request_id()).await? {
            Some(physical) => {
                require_fenced_transition_v2_physical_envelope(&physical)?;
                self.inner.fenced_transition_v2_status(&physical).await
            }
            None if epoch == ProtectedFencedTransitionV2Epoch::Active => {
                Ok(FencedTransitionV2Status::NotFound)
            }
            None => Ok(FencedTransitionV2Status::EpochNotActive),
        }
    }

    async fn compare_and_set(&self, op: CompareAndSet) -> Result<CompareAndSetResult, StoreError> {
        let preflight = RecordExpiryPreflight::from_record(&op.new_record);
        self.inner
            .preflight_record_expiry(std::slice::from_ref(&preflight))
            .await?;
        let sealed_record = self.seal_record(op.new_record).await?;
        let result = self
            .inner
            .compare_and_set(CompareAndSet {
                key: op.key,
                lease: op.lease,
                expected_generation: op.expected_generation,
                new_record: sealed_record,
            })
            .await?;
        self.unseal_cas_result(result).await
    }

    async fn delete_fenced(&self, lease: &LeaseGuard) -> Result<(), StoreError> {
        self.inner.delete_fenced(lease).await
    }

    async fn refresh_ttl(&self, lease: &LeaseGuard, ttl: Duration) -> Result<(), StoreError> {
        validate_session_ttl(ttl)?;
        self.inner.refresh_ttl(lease, ttl).await
    }

    async fn batch(&self, ops: Vec<SessionOp>) -> Result<Vec<SessionOpResult>, StoreError> {
        let preflights = record_expiry_preflights(&ops)?;
        self.inner.preflight_record_expiry(&preflights).await?;
        if !self.inner.capabilities().await.batch_write {
            return Err(StoreError::CapabilityNotSupported("batch_write".into()));
        }

        let mut sealed_ops = Vec::with_capacity(ops.len());
        let mut slots = Vec::with_capacity(ops.len());
        let mut contains_dispatched_mutation = false;
        for op in ops {
            match op {
                SessionOp::Get { key } => {
                    sealed_ops.push(SessionOp::Get { key });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
                SessionOp::CompareAndSet(cas) => match self.seal_record(cas.new_record).await {
                    Ok(new_record) => {
                        contains_dispatched_mutation = true;
                        sealed_ops.push(SessionOp::CompareAndSet(CompareAndSet {
                            key: cas.key,
                            lease: cas.lease,
                            expected_generation: cas.expected_generation,
                            new_record,
                        }));
                        slots.push(EncryptedBatchSlot::BackendResult);
                    }
                    Err(err) => {
                        slots.push(EncryptedBatchSlot::SyntheticResult(Box::new(
                            SessionOpResult::CompareAndSet(Err(err)),
                        )));
                    }
                },
                SessionOp::DeleteFenced { lease } => {
                    contains_dispatched_mutation = true;
                    sealed_ops.push(SessionOp::DeleteFenced { lease });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
                SessionOp::RefreshTtl { lease, ttl } => {
                    contains_dispatched_mutation = true;
                    sealed_ops.push(SessionOp::RefreshTtl { lease, ttl });
                    slots.push(EncryptedBatchSlot::BackendResult);
                }
            }
        }

        let backend_results = if sealed_ops.is_empty() && !slots.is_empty() {
            Vec::new()
        } else {
            self.inner.batch(sealed_ops).await?
        };

        let mut backend_results = backend_results.into_iter();
        let mut unsealed = vec![None; slots.len()];
        let mut pending = Vec::new();
        for (index, slot) in slots.into_iter().enumerate() {
            match slot {
                EncryptedBatchSlot::BackendResult => {
                    let Some(result) = backend_results.next() else {
                        return Err(batch_result_shape_error(contains_dispatched_mutation));
                    };
                    pending.push(async move { (index, self.unseal_batch_result(result).await) });
                }
                EncryptedBatchSlot::SyntheticResult(result) => unsealed[index] = Some(*result),
            }
        }

        if backend_results.next().is_some() {
            return Err(batch_result_shape_error(contains_dispatched_mutation));
        }

        for (index, result) in join_all(pending).await {
            unsealed[index] = Some(result);
        }

        unsealed
            .into_iter()
            .map(|result| {
                result.ok_or_else(|| batch_result_shape_error(contains_dispatched_mutation))
            })
            .collect()
    }

    async fn scan_restore_records(
        &self,
        request: RestoreScanRequest,
    ) -> Result<RestoreScanPage, StoreError> {
        let mut page = self.inner.scan_restore_records(request).await?;
        let mut unsealed = Vec::with_capacity(page.records.len());
        for record in page.records {
            unsealed.push(self.unseal_record(record).await?);
        }
        page.records = unsealed;
        page.loaded_count = page.records.len();
        Ok(page)
    }

    async fn max_replication_sequence(&self) -> Result<u64, StoreError> {
        self.inner.max_replication_sequence().await
    }

    async fn probe_replication_head(
        &self,
    ) -> Result<u64, crate::readiness::ReplicaReadinessFailure> {
        self.inner.probe_replication_head().await
    }

    async fn get_replication_log(
        &self,
        start: u64,
        limit: usize,
    ) -> Result<Vec<ReplicationEntry>, StoreError> {
        let range = ReplicationLogRange::try_new(start, limit)?;
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let entries = validate_replication_log_page_owned(
            start,
            limit,
            self.inner.get_replication_log(start, limit).await?,
        )?;
        let mut unsealed = Vec::with_capacity(entries.len());
        for entry in entries {
            self.read_policy
                .validate_opaque_records(&entry, |record| self.unseal_record(record))
                .await?;
            unsealed.push(
                transform_replication_entry(entry, |record| self.unseal_record(record)).await?,
            );
        }
        Ok(unsealed)
    }

    async fn replicate_entry(&self, entry: ReplicationEntry) -> Result<(), StoreError> {
        let entry = entry.into_validated()?;
        let entry = transform_replication_entry(entry, |record| self.seal_record(record)).await?;
        self.inner.replicate_entry(entry).await
    }

    async fn rebuild_replication_state(
        &self,
        entries: Vec<ReplicationEntry>,
    ) -> Result<(), StoreError> {
        let entries = validate_replication_prefix_owned(entries)?;
        let mut sealed = Vec::with_capacity(entries.len());
        for entry in entries {
            sealed
                .push(transform_replication_entry(entry, |record| self.seal_record(record)).await?);
        }
        self.inner.rebuild_replication_state(sealed).await
    }

    fn watch<'life0, 'async_trait>(
        &'life0 self,
        start_sequence: u64,
    ) -> std::pin::Pin<
        Box<
            dyn futures_util::Future<
                    Output = Result<
                        futures_util::stream::BoxStream<
                            'static,
                            Result<ReplicationEntry, StoreError>,
                        >,
                        StoreError,
                    >,
                > + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let inner = self.inner.clone();
        let provider = self.provider.clone();
        let backend_namespace = self.backend_namespace.clone();
        let read_policy = self.read_policy;
        Box::pin(async move {
            let stream = enforce_replication_watch_cursor(
                inner.watch(start_sequence).await?,
                start_sequence,
            );
            use futures_util::StreamExt;
            let stream = stream.then(move |res| {
                let provider = provider.clone();
                let backend_namespace = backend_namespace.clone();
                async move {
                    match res {
                        Ok(entry) => {
                            read_policy
                                .validate_opaque_records(&entry, |record| {
                                    remote_unseal_record_helper(
                                        provider.as_ref(),
                                        record,
                                        &backend_namespace,
                                        read_policy,
                                    )
                                })
                                .await?;
                            transform_replication_entry(entry, |record| {
                                remote_unseal_record_helper(
                                    provider.as_ref(),
                                    record,
                                    &backend_namespace,
                                    read_policy,
                                )
                            })
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
            });
            Ok(stream.boxed())
        })
    }

    async fn next_lease_info(&self) -> Result<(u64, u64), StoreError> {
        self.inner.next_lease_info().await
    }
}

#[async_trait]
impl<B, S> SessionLeaseManager for RemoteSealingSessionBackend<B, S>
where
    B: SessionLeaseManager + Send + Sync + ?Sized,
    S: RemoteSealProvider + ?Sized,
{
    async fn acquire(
        &self,
        key: &SessionKey,
        owner: crate::model::OwnerId,
        ttl: Duration,
    ) -> Result<LeaseGuard, LeaseError> {
        validate_session_ttl(ttl).map_err(LeaseError::from)?;
        self.inner.acquire(key, owner, ttl).await
    }

    async fn renew(&self, lease: &LeaseGuard, ttl: Duration) -> Result<LeaseGuard, LeaseError> {
        validate_session_ttl(ttl).map_err(LeaseError::from)?;
        self.inner.renew(lease, ttl).await
    }

    async fn release(&self, lease: LeaseGuard) -> Result<(), LeaseError> {
        self.inner.release(lease).await
    }
}

impl<B, S> protected_fenced_transition_backend_seal::Sealed for RemoteSealingSessionBackend<B, S>
where
    B: SessionBackend + ?Sized + 'static,
    S: RemoteSealProvider + ?Sized + 'static,
{
    fn protected_payload_scope_commitment(&self) -> Option<[u8; 32]> {
        protected_payload_scope_commitment(self.backend_namespace())
    }
}

#[async_trait]
impl<B, S> ProtectedFencedTransitionBackend for RemoteSealingSessionBackend<B, S>
where
    B: SessionBackend + Send + Sync + ?Sized + 'static,
    S: RemoteSealProvider + Send + Sync + ?Sized + 'static,
{
}

#[async_trait]
impl<B, S> ProtectedSessionBackend for RemoteSealingSessionBackend<B, S>
where
    B: SessionBackend + SessionLeaseManager + Send + Sync + ?Sized + 'static,
    S: RemoteSealProvider + Send + Sync + ?Sized + 'static,
{
    fn prepare_acquire_with_id(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        key: SessionKey,
        owner: OwnerId,
        ttl: Duration,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedLeaseAcquireRequest, PreparedLeaseAcquirePrepareError> {
        RemoteSealingSessionBackend::prepare_acquire_with_id(
            self, scope, request_id, key, owner, ttl, budget,
        )
    }

    async fn prepare_compare_and_set(
        &self,
        scope: SessionConsumerScope,
        request_id: SessionConsumerRequestId,
        operation: CompareAndSet,
        budget: PreparedCheckpointBudget,
    ) -> Result<PreparedCompareAndSetRequest, PreparedCompareAndSetPrepareError> {
        RemoteSealingSessionBackend::prepare_compare_and_set(
            self, scope, request_id, operation, budget,
        )
        .await
    }
}

#[cfg(test)]
mod protected_session_backend_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use opc_key::{KeyError, KeyHandle, KeyId, KeyPurpose};

    use crate::{
        fake::FakeSessionBackend, model::SessionKeyType, EncryptedSessionPayload, StateClass,
        StateType,
    };

    #[test]
    fn only_sdk_owned_protection_wrappers_satisfy_the_sealed_authority_bound() {
        fn assert_protected<B: ProtectedSessionBackend>() {}
        fn assert_object_safe(_: &dyn ProtectedSessionBackend) {}

        let _ = assert_object_safe;

        assert_protected::<
            EncryptingSessionBackend<crate::fake::FakeSessionBackend, opc_key::MemoryKeyProvider>,
        >();
        assert_protected::<
            RemoteSealingSessionBackend<
                crate::fake::FakeSessionBackend,
                opc_key::MemoryRemoteSealProvider,
            >,
        >();
    }

    struct ControlledPreflightBackend {
        delay: Option<Duration>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl SessionBackend for ControlledPreflightBackend {
        async fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::minimal()
        }

        async fn preflight_record_expiry(
            &self,
            _preflights: &[RecordExpiryPreflight],
        ) -> Result<(), StoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match self.delay {
                Some(delay) => tokio::time::sleep(delay).await,
                None => std::future::pending::<()>().await,
            }
            Ok(())
        }

        async fn get(&self, _key: &SessionKey) -> Result<Option<StoredSessionRecord>, StoreError> {
            Ok(None)
        }

        async fn compare_and_set(
            &self,
            _op: CompareAndSet,
        ) -> Result<CompareAndSetResult, StoreError> {
            Err(StoreError::CasConflict)
        }

        async fn delete_fenced(&self, _lease: &LeaseGuard) -> Result<(), StoreError> {
            Ok(())
        }

        async fn refresh_ttl(&self, _lease: &LeaseGuard, _ttl: Duration) -> Result<(), StoreError> {
            Ok(())
        }

        async fn batch(&self, _ops: Vec<SessionOp>) -> Result<Vec<SessionOpResult>, StoreError> {
            Ok(Vec::new())
        }
    }

    #[derive(Default)]
    struct NeverReadyKeyProvider(AtomicUsize);

    #[async_trait]
    impl KeyProvider for NeverReadyKeyProvider {
        async fn get_active_key(
            &self,
            _purpose: KeyPurpose,
            _tenant: &TenantId,
        ) -> Result<KeyHandle, KeyError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<Result<KeyHandle, KeyError>>().await
        }

        async fn get_key_by_id(&self, _key_id: &KeyId) -> Result<KeyHandle, KeyError> {
            std::future::pending::<Result<KeyHandle, KeyError>>().await
        }

        async fn rotate_key(
            &self,
            _purpose: KeyPurpose,
            _tenant: &TenantId,
        ) -> Result<KeyId, KeyError> {
            std::future::pending::<Result<KeyId, KeyError>>().await
        }
    }

    async fn prepared_test_operation() -> CompareAndSet {
        let backend = FakeSessionBackend::new();
        let key = SessionKey {
            tenant: TenantId::new("prepared-deadline-test").expect("test tenant"),
            nf_kind: NetworkFunctionKind::smf(),
            key_type: SessionKeyType::PduSession,
            stable_id: Bytes::from_static(b"prepared-deadline-test")
                .try_into()
                .expect("bounded stable ID"),
        };
        let owner = OwnerId::new("prepared-deadline-owner").expect("test owner");
        let lease = backend
            .acquire(&key, owner.clone(), Duration::from_secs(30))
            .await
            .expect("test lease");
        CompareAndSet {
            key: key.clone(),
            lease: lease.clone(),
            expected_generation: None,
            new_record: StoredSessionRecord {
                key,
                generation: Generation::new(1),
                owner,
                fence: lease.fence(),
                state_class: StateClass::AuthoritativeSession,
                state_type: StateType::from_static("prepared-deadline-test"),
                expires_at: None,
                payload: EncryptedSessionPayload::new([0x51]),
            },
        }
    }

    #[tokio::test]
    async fn protected_roster_replication_cas_is_opaque_to_randomized_wrappers() {
        let operation = prepared_test_operation().await;
        let lease = operation.lease.clone();
        let expected_record = operation.new_record;
        let op = ReplicationOp::ProtectedRosterEstablished {
            key: expected_record.key.clone(),
            expected_record,
            successor: Box::new(ProtectedRosterEstablishedSuccessor::NoOp),
            owner: lease.owner().clone(),
            fence: lease.fence(),
            credential_id: lease.credential_id(),
            guard_acquired_at: lease.acquired_at(),
            guard_expires_at: lease.expires_at(),
        };
        let original = op.clone();
        let transforms = Arc::new(AtomicUsize::new(0));
        let observed = transforms.clone();
        let transformed = transform_replication_op(op, move |record| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                // A randomized encrypt/seal wrapper would produce a different
                // envelope here. The protected exact-CAS operation must never
                // call this transform for either immutable record.
                Ok(record)
            }
        })
        .await
        .expect("protected roster transform succeeds");

        assert_eq!(transformed, original);
        assert_eq!(transforms.load(Ordering::SeqCst), 0);
    }

    fn prepared_scope() -> SessionConsumerScope {
        SessionConsumerScope::new(crate::SessionConsensusIdentity::new(
            crate::SessionConsensusClusterId::from_bytes([0x81; 32]),
            crate::SessionConsensusConfigurationId::from_bytes([0x82; 32]),
            crate::SessionConsensusConfigurationEpoch::new(1).expect("non-zero epoch"),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn prepared_cas_preflight_and_seal_share_one_original_deadline() {
        let pending_preflight = Arc::new(ControlledPreflightBackend {
            delay: None,
            calls: AtomicUsize::new(0),
        });
        let never_key = Arc::new(NeverReadyKeyProvider::default());
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let protected = EncryptingSessionBackend::new(
            Arc::clone(&pending_preflight),
            Arc::clone(&never_key),
            "prepared-deadline-test",
        );
        let future = protected.prepare_compare_and_set(
            prepared_scope(),
            SessionConsumerRequestId::from_bytes([0x51; 16]),
            prepared_test_operation().await,
            PreparedCheckpointBudget::new(deadline, Duration::from_millis(25))
                .expect("explicit physical cap"),
        );
        tokio::pin!(future);
        std::future::poll_fn(|context| match future.as_mut().poll(context) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(result) => {
                panic!("never-ready preflight returned early: {result:?}")
            }
        })
        .await;
        assert_eq!(pending_preflight.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            never_key.0.load(Ordering::SeqCst),
            0,
            "preflight precedes KMS"
        );
        tokio::time::advance(Duration::from_millis(100)).await;
        assert!(matches!(
            future.await,
            Err(PreparedCompareAndSetPrepareError::NotTransmitted)
        ));
        assert_eq!(never_key.0.load(Ordering::SeqCst), 0);

        let delayed_preflight = Arc::new(ControlledPreflightBackend {
            delay: Some(Duration::from_millis(75)),
            calls: AtomicUsize::new(0),
        });
        let never_key = Arc::new(NeverReadyKeyProvider::default());
        let deadline = tokio::time::Instant::now() + Duration::from_millis(100);
        let protected = EncryptingSessionBackend::new(
            Arc::clone(&delayed_preflight),
            Arc::clone(&never_key),
            "prepared-deadline-test",
        );
        let future = protected.prepare_compare_and_set(
            prepared_scope(),
            SessionConsumerRequestId::from_bytes([0x52; 16]),
            prepared_test_operation().await,
            PreparedCheckpointBudget::new(deadline, Duration::from_millis(50))
                .expect("explicit physical cap"),
        );
        tokio::pin!(future);
        std::future::poll_fn(|context| match future.as_mut().poll(context) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(result) => {
                panic!("delayed preflight returned early: {result:?}")
            }
        })
        .await;
        tokio::time::advance(Duration::from_millis(76)).await;
        // This future is deliberately retained by the caller rather than
        // spawned: poll it once after the preflight timer fires so sealing
        // reaches the never-ready KMS provider under the *same* deadline.
        std::future::poll_fn(|context| match future.as_mut().poll(context) {
            std::task::Poll::Pending => std::task::Poll::Ready(()),
            std::task::Poll::Ready(result) => {
                panic!("KMS unexpectedly completed before the original deadline: {result:?}")
            }
        })
        .await;
        assert_eq!(delayed_preflight.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            never_key.0.load(Ordering::SeqCst),
            1,
            "KMS starts after preflight"
        );
        tokio::time::advance(Duration::from_millis(24)).await;
        assert!(matches!(
            future.await,
            Err(PreparedCompareAndSetPrepareError::NotTransmitted)
        ));
    }
}

#[cfg(test)]
mod record_expiry_preflight_default_tests {
    use super::*;

    struct NonAuthoritativeBackend;

    #[async_trait::async_trait]
    impl SessionBackend for NonAuthoritativeBackend {
        async fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::minimal()
        }

        async fn get(&self, _key: &SessionKey) -> Result<Option<StoredSessionRecord>, StoreError> {
            Ok(None)
        }

        async fn compare_and_set(
            &self,
            _op: CompareAndSet,
        ) -> Result<CompareAndSetResult, StoreError> {
            Err(StoreError::CasConflict)
        }

        async fn delete_fenced(&self, _lease: &LeaseGuard) -> Result<(), StoreError> {
            Ok(())
        }

        async fn refresh_ttl(&self, _lease: &LeaseGuard, _ttl: Duration) -> Result<(), StoreError> {
            Ok(())
        }

        async fn batch(&self, _ops: Vec<SessionOp>) -> Result<Vec<SessionOpResult>, StoreError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn finite_preflight_fails_closed_without_an_authority_reference() {
        let backend = NonAuthoritativeBackend;
        let finite = RecordExpiryPreflight {
            expires_at: Some(Timestamp::from_offset_datetime(
                time::OffsetDateTime::UNIX_EPOCH,
            )),
            state_class: crate::model::StateClass::AuthoritativeSession,
        };

        assert_eq!(
            backend.preflight_record_expiry(&[finite]).await,
            Err(StoreError::CapabilityNotSupported(
                "record_expiry_preflight".into()
            ))
        );

        let nonfinite = RecordExpiryPreflight {
            expires_at: None,
            state_class: crate::model::StateClass::AuthoritativeSession,
        };
        assert_eq!(backend.preflight_record_expiry(&[nonfinite]).await, Ok(()));
    }
}

#[cfg(test)]
mod key_retention_replication_tests {
    use super::*;

    #[tokio::test]
    async fn key_retention_batch_record_transform_preserves_committed_rotations() {
        let record = StoredSessionRecord {
            key: SessionKey {
                tenant: opc_types::TenantId::new("retention-transform").unwrap(),
                nf_kind: opc_types::NetworkFunctionKind::from_static("smf"),
                key_type: crate::SessionKeyType::PduSession,
                stable_id: bytes::Bytes::from_static(b"synthetic-transform-key")
                    .try_into()
                    .unwrap(),
            },
            generation: crate::Generation::new(1),
            owner: crate::OwnerId::new("transform-owner").unwrap(),
            fence: crate::FenceToken::new(1),
            state_class: crate::StateClass::AuthoritativeSession,
            state_type: crate::StateType::new("transform-state").unwrap(),
            expires_at: None,
            payload: crate::EncryptedSessionPayload::new(b"before".as_slice()),
        };
        let operation = ReplicationOp::Batch {
            ops: vec![ReplicationOp::CompareAndSet {
                key: record.key.clone(),
                expected_generation: None,
                credential_id: 1,
                guard_expires_at: Timestamp::now_utc().add_seconds(60).unwrap(),
                new_record: record.clone(),
            }],
        };
        let mut policy = crate::ReplicationReplayPolicy::preserve();
        policy.capacity_rotations = 2;
        policy.async_fence_floor = 100;
        policy.internal_key_count = 17;
        policy.command = crate::ReplicationCommandBoundary::Start {
            id: [0x61; 16],
            following_entries: 255,
        };
        let entry = ReplicationEntry {
            sequence: 1,
            tx_id: ReplicationTxId::new("transform").unwrap(),
            op: operation,
            timestamp: Timestamp::now_utc(),
            replay_policy: policy,
        };
        entry.validate().unwrap();
        let transformed = transform_replication_entry(entry, |mut record| async move {
            record.payload = crate::EncryptedSessionPayload::new(b"after".as_slice());
            Ok(record)
        })
        .await
        .unwrap();
        assert_eq!(transformed.replay_policy, policy);
        let ReplicationOp::Batch { ops } = transformed.op else {
            panic!("batch effects survive transform")
        };
        assert_eq!(ops.len(), 1);
        let ReplicationOp::CompareAndSet { new_record, .. } = &ops[0] else {
            panic!("mutation shape must survive transformation");
        };
        let mut expected = record;
        expected.payload = crate::EncryptedSessionPayload::new(b"after".as_slice());
        assert_eq!(*new_record, expected);
    }

    #[tokio::test]
    async fn key_retention_boundary_record_transform_preserves_all_command_metadata() {
        let record = StoredSessionRecord {
            key: SessionKey {
                tenant: opc_types::TenantId::new("retention-transform").unwrap(),
                nf_kind: opc_types::NetworkFunctionKind::from_static("smf"),
                key_type: crate::SessionKeyType::PduSession,
                stable_id: bytes::Bytes::from_static(b"synthetic-transform-key")
                    .try_into()
                    .unwrap(),
            },
            generation: crate::Generation::new(1),
            owner: crate::OwnerId::new("transform-owner").unwrap(),
            fence: crate::FenceToken::new(1),
            state_class: crate::StateClass::AuthoritativeSession,
            state_type: crate::StateType::new("transform-state").unwrap(),
            expires_at: None,
            payload: crate::EncryptedSessionPayload::new(b"before".as_slice()),
        };
        let operation = ReplicationOp::Batch {
            ops: vec![ReplicationOp::CompareAndSet {
                key: record.key.clone(),
                expected_generation: None,
                credential_id: 1,
                guard_expires_at: Timestamp::now_utc().add_seconds(60).unwrap(),
                new_record: record.clone(),
            }],
        };
        let mut policy = crate::ReplicationReplayPolicy::preserve();
        policy.capacity_rotations = 2;
        policy.async_fence_floor = 100;
        policy.internal_key_count = 17;
        policy.command = crate::ReplicationCommandBoundary::Start {
            id: [0x61; 16],
            following_entries: 255,
        };
        let entry = ReplicationEntry {
            sequence: 1,
            tx_id: ReplicationTxId::new("transform").unwrap(),
            op: operation,
            timestamp: Timestamp::now_utc(),
            replay_policy: policy,
        };
        entry.validate().unwrap();
        let transformed = transform_replication_entry(entry, |mut record| async move {
            record.payload = crate::EncryptedSessionPayload::new(b"after".as_slice());
            Ok(record)
        })
        .await
        .unwrap();
        assert_eq!(transformed.replay_policy, policy);
        let ReplicationOp::Batch { ops } = transformed.op else {
            panic!("batch effects survive transform")
        };
        assert_eq!(ops.len(), 1);
        let ReplicationOp::CompareAndSet { new_record, .. } = &ops[0] else {
            panic!("mutation shape must survive transformation");
        };
        let mut expected = record;
        expected.payload = crate::EncryptedSessionPayload::new(b"after".as_slice());
        assert_eq!(*new_record, expected);
    }
}
