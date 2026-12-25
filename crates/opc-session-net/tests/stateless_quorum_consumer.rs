//! Contract tests for the production stateless quorum-consumer boundary.

#![cfg(feature = "test-control")]

use crate::controlled_clock;

#[path = "../../opc-session-store/tests/support/election_progress.rs"]
mod election_progress;

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[path = "stateless_quorum_consumer/fenced_non_execution.rs"]
mod fenced_non_execution;
#[path = "stateless_quorum_consumer/normal_forward_hold.rs"]
mod normal_forward_hold;
#[path = "stateless_quorum_consumer/publication_authority_failover.rs"]
mod publication_authority_failover;
#[cfg(target_os = "linux")]
#[path = "stateless_quorum_consumer/scope_transport.rs"]
mod scope_transport;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
#[cfg(feature = "test-control")]
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
#[cfg(feature = "test-control")]
use std::sync::{Condvar, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream::BoxStream;
use opc_consensus::engine::raft::AppendEntriesRequest;
use opc_consensus::engine::EntryPayload;
use opc_consensus::{
    derive_configuration_id, ConsensusClusterId, ConsensusConfigurationEpoch, ConsensusIdentity,
};
#[cfg(feature = "test-control")]
use opc_consensus::{
    DURABLE_CONSENSUS_TIMING_PROFILE, DURABLE_OPENRAFT_PROFILE,
    DURABLE_OPENRAFT_PROPOSAL_ADMISSION_SLOTS,
};
use opc_identity::{build_identity_state, parse_certs_pem, parse_key_pem, TrustBundle};
#[cfg(feature = "test-control")]
use opc_key::{
    EncryptedPayload, EnvelopeAad, KeyError, MemoryRemoteSealProvider, RemoteSealProvider,
};
use opc_key::{
    KeyHandle, KeyId, KeyProvider, KeyPurpose, MemoryKeyProvider, Zeroizing,
    AES_256_GCM_SIV_KEY_LEN,
};
#[cfg(feature = "test-control")]
use opc_session_net::DEFAULT_PERSISTENT_SESSION_CONSUMER_POOL_WAIT_TIMEOUT;
use opc_session_net::{
    session_consumer_payload_budget, PersistentSessionConsumerClient,
    PersistentSessionConsumerConfig, PersistentSessionConsumerV2ExecuteError, RemoteAddrResolver,
    RemoteSessionConsensusPeer, RosterIngressSigner, RosterIngressSignerError, SessionClusterId,
    SessionConfigurationGeneration, SessionConsensusServer, SessionConsensusServerHandle,
    SessionConsumerAuthorizer, SessionConsumerClientError, SessionConsumerFencedTransitionBackend,
    SessionConsumerLeaseMutationError, SessionConsumerMutationError,
    SessionConsumerPreparedCheckpointBackend, SessionConsumerPreparedFencedTransitionBackend,
    SessionQuorumConsumerServer, SessionQuorumConsumerServerHandle, SessionReauthenticationControl,
    SessionReplicationManifest, StatelessSessionConsumerClient, MAX_NEGOTIATED_FRAME_SIZE,
    SESSION_QUORUM_CONSUMER_ALPN, SESSION_QUORUM_CONSUMER_ROSTER_V2_ALPN,
    SESSION_QUORUM_CONSUMER_ROSTER_V2_TRANSPORT_REVISION, SESSION_QUORUM_CONSUMER_V2_ALPN,
};
use opc_session_net::{
    FencedMutationRosterAbsentAdmissionProposal as AbsentAdmissionProposal,
    FencedMutationRosterAbsentRecoveryInput as AbsentRecoveryInput,
    FencedMutationRosterActive as ActiveRoster,
    FencedMutationRosterAdmissionOutcome as AdmissionOutcome,
    FencedMutationRosterAdmissionProposal as AdmissionProposal,
    FencedMutationRosterAttestationTrustRootV1,
    FencedMutationRosterClientError as RosterClientError,
    FencedMutationRosterCompactTerminalMemberSigningInputV2,
    FencedMutationRosterCompleteProofSet as CompleteProofSet,
    FencedMutationRosterEstablishedMutation as EstablishedMutation,
    FencedMutationRosterEstablishedPublicationCall as EstablishedPublicationCall,
    FencedMutationRosterEstablishedPublicationProvider as EstablishedPublicationProvider,
    FencedMutationRosterExecuteOutcome as ExecuteOutcome, FencedMutationRosterExecutorAttestor,
    FencedMutationRosterExecutorCertificatePartsV1, FencedMutationRosterExecutorError,
    FencedMutationRosterId as RosterId, FencedMutationRosterMember as Member,
    FencedMutationRosterMemberAdoption as MemberAdoption,
    FencedMutationRosterMemberCall as MemberCall,
    FencedMutationRosterMemberOperationId as MemberOperationId,
    FencedMutationRosterMemberOrdinal as MemberOrdinal,
    FencedMutationRosterMemberPrepareOutcome as MemberPrepareOutcome,
    FencedMutationRosterMemberProvider as MemberProvider,
    FencedMutationRosterMemberRecoveryOutcome as MemberRecoveryOutcome,
    FencedMutationRosterMemberRecoveryStatus as MemberRecoveryStatus, FencedMutationRosterProfile,
    FencedMutationRosterProviderCallOutcome as ProviderCallOutcome,
    FencedMutationRosterProviderReceiptCapsule as ProviderReceiptCapsule,
    FencedMutationRosterPublicationEvidence as PublicationEvidence,
    FencedMutationRosterPublicationProviderOutcome as PublicationProviderOutcome,
    FencedMutationRosterRecovered as RecoveredRoster,
    FencedMutationRosterRecoveryInput as RecoveryInput,
    FencedMutationRosterRecoveryOutcome as RecoveryOutcome,
    FencedMutationRosterTerminal as TerminalRoster,
    FencedMutationRosterTerminalAttestationSigningInputV1,
    FencedMutationRosterTerminalReceipt as TerminalReceipt,
    FencedMutationRosterTerminalStatus as TerminalStatus,
    FencedMutationRosterTerminalizationOutcome as TerminalizationOutcome,
};
#[cfg(feature = "test-control")]
use opc_session_net::{
    SESSION_QUORUM_CONSUMER_ROSTER_ALPN, SESSION_QUORUM_CONSUMER_ROSTER_TRANSPORT_REVISION,
};
use opc_session_store::fenced_mutation_roster::{
    RosterAttestationCertificateRoleV1, RosterAttestationLeafCertificatePartsV1,
    RosterAttestationLeafCertificateV1, RosterCompactAdmissionProvenanceSigningInputV2,
    RosterIngressAttestationSigningInputV1, RosterIngressAttestationSigningInputV2,
    RosterProfileV2CompactAdmissionProvenanceSigningInputV1,
};
#[cfg(feature = "test-control")]
use opc_session_store::sqlite::test_support::ProtectedRosterTerminalObservationForTest;
#[cfg(feature = "test-control")]
use opc_session_store::test_support::{
    append_consensus_padding_entry_for_test, consensus_local_durable_progress_for_test,
    consensus_local_replication_sequence_for_test, consensus_padding_receipt_status_for_test,
    ConsensusEngineStateForTest, ConsensusPaddingReceiptStatusForTest,
};
#[cfg(feature = "test-control")]
use opc_session_store::PreparedCompareAndSetPrepareError;
#[cfg(feature = "test-control")]
use opc_session_store::ProtectedRosterConsensusDiagnosticSnapshot;
use opc_session_store::{
    AtomicFencedTransitionCapability, BackendCapabilities, CompareAndSet, CompareAndSetResult,
    ConsensusSessionStore, EncryptedSessionPayload, EncryptingSessionBackend, FenceToken,
    FencedTransitionExecuteError, FencedTransitionLease, FencedTransitionMutation,
    FencedTransitionRequest, FencedTransitionRequestId, FencedTransitionStatus,
    FencedTransitionV2CallerNonce, FencedTransitionV2Capability, FencedTransitionV2HistoryEpoch,
    FencedTransitionV2Request, Generation, LeaseGuard, OwnerId, PreparedCheckpointBudget,
    PreparedCompareAndSetExecuteError, PreparedCompareAndSetOutcome, PreparedCompareAndSetStatus,
    PreparedFencedTransitionJournal, PreparedFencedTransitionJournalKey,
    PreparedFencedTransitionLookup, QuorumReplicaDescriptor, QuorumTopologyConfig,
    QuorumTopologyMode, RecordExpiryPreflight, ReplicaBackingIdentity, ReplicaEndpoint,
    ReplicaFailureDomain, ReplicaId, ReplicaTlsIdentity, RestoreScanRequest,
    RosterAttestationTrustRootIdentityV1, RosterAttestationTrustRootV1,
    RosterCompactAdmissionProvenance, RosterCompactAdmissionProvenanceInput,
    RosterIngressAttestation, RosterIngressAttestationV1, RosterIngressAttestationV2,
    SessionBackend, SessionConsensusCommand, SessionConsensusIdentity, SessionConsensusNodeId,
    SessionConsensusPeer, SessionConsensusPeerError, SessionConsensusResponse,
    SessionConsensusWireRequest, SessionConsensusWireResponse, SessionConsumerAuthorization,
    SessionConsumerAuthorizationGrant, SessionConsumerChange, SessionConsumerLeaseError,
    SessionConsumerOperation, SessionConsumerOutcomeUnknown, SessionConsumerRejection,
    SessionConsumerRequest, SessionConsumerRequestId, SessionConsumerResponse,
    SessionConsumerRosterAuthorization, SessionConsumerRosterRejection,
    SessionConsumerRosterTransportProfile, SessionConsumerScope, SessionConsumerStoreError,
    SessionConsumerTenantNfScope, SessionConsumerV2FencedTransitionError,
    SessionConsumerV2FencedTransitionStatus, SessionConsumerV2Operation, SessionConsumerV2Request,
    SessionConsumerV2Response, SessionConsumerVoterAuthority, SessionKey, SessionKeyType,
    SessionLeaseManager, SessionMutationIntent, SessionOp, SessionPayloadEncoding,
    SessionQuorumConsumer, SessionQuorumRosterIngress, SqliteSessionBackend, StateClass, StateType,
    StoreError, StoredSessionRecord, ValidatedQuorumTopology,
    FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES, FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES,
    FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES, PREPARED_CHECKPOINT_MAX_PHYSICAL_ATTEMPT,
};
#[cfg(feature = "test-control")]
use opc_session_store::{
    SessionConsumerIdentity, SessionConsumerLeaseMutationOperation,
    SessionConsumerLeaseMutationRequest, SessionConsumerLeaseMutationResult,
    SessionConsumerLeaseMutationStatus,
};

use opc_tls::{AuthenticatedClientConfig, AuthenticatedServerConfig, TlsConfigBuilder};
use opc_types::{NetworkFunctionKind, SpiffeId, TenantId, Timestamp};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::SigningKey;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

opc_consensus::engine::declare_raft_types!(
    TestSessionRaftTypeConfig:
        D = SessionConsensusCommand,
        R = SessionConsensusResponse,
        NodeId = SessionConsensusNodeId,
        Node = opc_consensus::engine::EmptyNode,
        SnapshotData = io::Cursor<Vec<u8>>,
        AsyncRuntime = opc_consensus::DurableOpenraftRuntime,
);

fn transported_capabilities() -> BackendCapabilities {
    BackendCapabilities {
        max_value_bytes: session_consumer_payload_budget(
            MAX_NEGOTIATED_FRAME_SIZE,
            MAX_NEGOTIATED_FRAME_SIZE,
        ),
        ..BackendCapabilities::all_enabled()
    }
}

#[cfg(feature = "test-control")]
fn protected_roster_terminal_apply_timing_diagnostic(
    observation: &ProtectedRosterTerminalObservationForTest,
) -> String {
    let timings = observation.timings();
    format!(
        "decode_and_proof_count={}; decode_and_proof_nanos={}; terminalization_preparation_count={}; terminalization_preparation_nanos={}; production_apply_count={}; production_apply_nanos={}; committed_outcome_count={}; committed_outcome_nanos={}; replication_notification_count={}; replication_notification_nanos={}; transaction_remainder_commit_count={}; transaction_remainder_commit_nanos={}",
        timings.decode_and_proof_count,
        timings.decode_and_proof_nanos,
        timings.terminalization_preparation_count,
        timings.terminalization_preparation_nanos,
        timings.production_apply_count,
        timings.production_apply_nanos,
        timings.committed_outcome_count,
        timings.committed_outcome_nanos,
        timings.replication_notification_count,
        timings.replication_notification_nanos,
        timings.transaction_remainder_commit_count,
        timings.transaction_remainder_commit_nanos,
    )
}

#[cfg(not(feature = "test-control"))]
fn protected_roster_terminal_apply_timing_diagnostic(
    _observation: &ProtectedRosterTerminalObservationForTest,
) -> &'static str {
    "test-control-disabled"
}

/// Fixed-cardinality, redaction-safe evidence of the server response produced
/// by an exact terminal-status read. This records response classes only; it
/// never records terminal body bytes or underlying error values.
#[cfg(feature = "test-control")]
fn protected_roster_terminal_status_response_diagnostic(
    transport: &CommitThenLoseConsumerResponse,
) -> String {
    format!(
        "calls={}; recorded_responses={}; recovery_required_responses={}; unavailable_responses={}; authority_responses={}; other_rejected_responses={}; response_elapsed_millis={}",
        transport
            .roster_terminal_status_calls
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_recorded_responses
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_recovery_required_responses
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_unavailable_responses
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_authority_responses
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_other_rejected_responses
            .load(Ordering::SeqCst),
        transport
            .roster_terminal_status_response_elapsed_millis
            .load(Ordering::SeqCst),
    )
}

#[cfg(not(feature = "test-control"))]
fn protected_roster_terminal_status_response_diagnostic(
    _transport: &CommitThenLoseConsumerResponse,
) -> &'static str {
    "test-control-disabled"
}

/// Fixed-cardinality, redaction-safe evidence for a failed protected-roster
/// terminal-status barrier.  This intentionally exposes only readiness and
/// counter deltas: never a voter identity, peer address, scope, request, or
/// protected terminal material.
#[cfg(feature = "test-control")]
fn protected_roster_terminal_status_barrier_diagnostic(
    observation: &ProtectedRosterTerminalObservationForTest,
    fleet: &ThreeVoterConsumerFleet,
    read_barrier_calls_before: usize,
    diagnostics_before: &[(u64, u64, u64, u64)],
    v2_status_stage_before: &[(u64, u64, u64, u64, u64, u64)],
    v2_validation_stage_before: (u64, u64, u64, u64, u64, u64, u64),
) -> String {
    let readiness = fleet
        .stores
        .iter()
        .map(|store| {
            let status = store.status();
            (
                status.admitted,
                status.leader_id.is_some(),
                status.last_log_index == status.applied_index,
            )
        })
        .collect::<Vec<_>>();
    let diagnostics_delta = fleet
        .stores
        .iter()
        .zip(diagnostics_before)
        .map(|(store, before)| {
            let after = store.diagnostic_snapshot();
            (
                after.route_deadline.saturating_sub(before.0),
                after.route_metrics_watch_closed.saturating_sub(before.1),
                after.raw_read_barrier_unavailable.saturating_sub(before.2),
                after.raw_read_barrier_deadline.saturating_sub(before.3),
            )
        })
        .collect::<Vec<_>>();
    let v2_status_stage_delta = fleet
        .stores
        .iter()
        .zip(v2_status_stage_before)
        .map(|(store, before)| {
            let after = store.protected_roster_v2_terminal_status_diagnostic_for_test();
            (
                after.barrier_entered.saturating_sub(before.0),
                after.backend_entered.saturating_sub(before.1),
                after.backend_error.saturating_sub(before.2),
                after.backend_invalid_key.saturating_sub(before.3),
                after.backend_unavailable.saturating_sub(before.4),
                after.backend_other.saturating_sub(before.5),
            )
        })
        .collect::<Vec<_>>();
    let validation_after = observation.validation_stages();
    let v2_validation_stage_delta = (
        validation_after
            .record_decoded
            .saturating_sub(v2_validation_stage_before.0),
        validation_after
            .retained_evidence_invariant
            .saturating_sub(v2_validation_stage_before.1),
        validation_after
            .authority_verified
            .saturating_sub(v2_validation_stage_before.2),
        validation_after
            .admission_attestation_verified
            .saturating_sub(v2_validation_stage_before.3),
        validation_after
            .terminal_attestation_verified
            .saturating_sub(v2_validation_stage_before.4),
        validation_after
            .terminal_proof_and_ingress_verified
            .saturating_sub(v2_validation_stage_before.5),
        validation_after
            .retained_shape_verified
            .saturating_sub(v2_validation_stage_before.6),
    );
    format!(
        "read_barrier_delta={}; readiness(admitted,leader_known,applied_at_log)={readiness:?}; diagnostics_delta(route_deadline,route_watch_closed,raw_barrier_unavailable,raw_barrier_deadline)={diagnostics_delta:?}; v2_status_stage_delta(barrier_entered,backend_entered,backend_error,backend_invalid_key,backend_unavailable,backend_other)={v2_status_stage_delta:?}; v2_validation_stage_delta(record_decoded,retained_evidence_invariant,authority_verified,admission_attestation_verified,terminal_attestation_verified,terminal_proof_and_ingress_verified,retained_shape_verified)={v2_validation_stage_delta:?}",
        fleet
            .read_barrier_calls()
            .saturating_sub(read_barrier_calls_before),
    )
}

#[cfg(not(feature = "test-control"))]
fn protected_roster_terminal_status_barrier_diagnostic(
    _observation: &ProtectedRosterTerminalObservationForTest,
    _fleet: &ThreeVoterConsumerFleet,
    _read_barrier_calls_before: usize,
    _diagnostics_before: &[(u64, u64, u64, u64)],
    _v2_status_stage_before: &[(u64, u64, u64, u64, u64, u64)],
    _v2_validation_stage_before: (u64, u64, u64, u64, u64, u64, u64),
) -> &'static str {
    "test-control-disabled"
}

struct TestPki {
    ca: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
}

impl TestPki {
    fn new() -> Self {
        let ca_key = rcgen::KeyPair::generate().expect("test CA key");
        let mut parameters = rcgen::CertificateParams::default();
        parameters.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        parameters
            .distinguished_name
            .push(rcgen::DnType::CommonName, "stateless consumer test CA");
        Self {
            ca: rcgen::CertifiedIssuer::self_signed(parameters, ca_key)
                .expect("test CA certificate"),
        }
    }

    fn client_config(&self, spiffe_id: &str) -> AuthenticatedClientConfig {
        let (_source, receiver) = tokio::sync::watch::channel(Some(self.identity_state(spiffe_id)));
        TlsConfigBuilder::new(receiver)
            .allow_any_trusted_peer()
            .build_authenticated_client_config()
            .expect("test client mTLS config")
    }

    fn server_config(&self, spiffe_id: &str) -> AuthenticatedServerConfig {
        let (_source, receiver) = tokio::sync::watch::channel(Some(self.identity_state(spiffe_id)));
        TlsConfigBuilder::new(receiver)
            .allow_any_trusted_peer()
            .build_authenticated_server_config()
            .expect("test server mTLS config")
    }

    fn identity_state(&self, spiffe_id: &str) -> opc_identity::IdentityState {
        let mut parameters = rcgen::CertificateParams::default();
        parameters
            .distinguished_name
            .push(rcgen::DnType::CommonName, "stateless consumer test leaf");
        parameters.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(spiffe_id).expect("test SPIFFE URI"),
        ));
        let now = time::OffsetDateTime::now_utc();
        parameters.not_before = now - time::Duration::days(1);
        parameters.not_after = now + time::Duration::days(1);
        let key = rcgen::KeyPair::generate().expect("test leaf key");
        let certificate = parameters
            .signed_by(&key, &self.ca)
            .expect("test leaf certificate");
        let certificates =
            parse_certs_pem(&(certificate.pem() + &self.ca.pem())).expect("test certificate chain");
        let private_key = parse_key_pem(&key.serialize_pem()).expect("test private key");
        let mut bundles = opc_identity::TrustBundleSet::new();
        bundles.insert(TrustBundle {
            trust_domain: opc_identity::TrustDomain::new("test.example")
                .expect("test trust domain"),
            certificates: parse_certs_pem(&self.ca.pem()).expect("test trust bundle"),
        });
        build_identity_state(certificates, private_key, bundles).expect("test identity state")
    }
}

const THREE_VOTER_COUNT: usize = 3;
const THREE_VOTER_READY_TIMEOUT: Duration = Duration::from_secs(20);
const PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS: usize = 8;
// Retain the durable recovery qualification bound for the one explicitly
// triggered OpenRaft campaign and its bounded authenticated peer calls without
// changing any production deadline.
#[cfg(feature = "test-control")]
const THREE_VOTER_ELECTION_RECOVERY_TIMEOUT: Duration = Duration::from_millis(
    DURABLE_CONSENSUS_TIMING_PROFILE
        .election_timeout_max_millis
        .saturating_mul(2)
        .saturating_add(DURABLE_CONSENSUS_TIMING_PROFILE.operation_timeout_millis),
);
// After the survivor listeners prove every admitted handler has terminated,
// the selected successor campaigns only after every possible old-leader lease
// has expired. Automatic campaigns are disabled during this interval, so the
// two survivors cannot drift into a scheduler-dependent split vote.
#[cfg(feature = "test-control")]
const THREE_VOTER_LEASE_DRAIN: Duration = Duration::from_millis(
    DURABLE_CONSENSUS_TIMING_PROFILE
        .election_timeout_max_millis
        .saturating_add(100),
);

// A request that passed the path gate immediately before isolation may still
// be inside the persistent transport's bounded AppendEntries attempt. Let that
// client-side attempt become terminal before restarting the survivor listeners;
// the subsequent handler barrier then supplies the last possible old-vote
// touch from which the complete leader-lease interval is measured.
#[cfg(feature = "test-control")]
const THREE_VOTER_APPEND_ATTEMPT_DRAIN: Duration = Duration::from_millis(
    DURABLE_CONSENSUS_TIMING_PROFILE
        .append_entries_timeout_millis
        .saturating_add(100),
);

/// Keep the consensus transport real while making each authenticated
/// read-barrier RPC consume a deterministic bounded interval.  A fresh V1
/// capability proof sends two such probes from the leader.  The test below
/// therefore distinguishes the one leader-side proof from the former
/// follower-plus-leader duplicate under the normal operation deadline.
#[derive(Debug)]
struct GatedReadBarrierPeer {
    inner: RemoteSessionConsensusPeer,
    enabled: Arc<AtomicBool>,
    delay: Duration,
    calls: Arc<AtomicUsize>,
    delay_prewrite_empty_append_entries: Arc<AtomicBool>,
    nonempty_append_entries_seen: tokio::sync::watch::Sender<bool>,
    prewrite_empty_append_entries_calls: Arc<AtomicUsize>,
    append_entries_decoded: Arc<AtomicUsize>,
    append_entries_decode_failures: Arc<AtomicUsize>,
    consumer_binding_entries: Arc<AtomicUsize>,
    consumer_acquire_entries: Arc<AtomicUsize>,
    /// Forwarded-mutation replies this path still withholds. An armed call
    /// still reaches the real target, which completes it; the sender then
    /// observes a post-transmission failure instead of the reply.
    withhold_forward_mutation_replies: Arc<AtomicUsize>,
    /// Withheld forwarded-mutation replies that the target had answered.
    withheld_forward_mutation_replies: Arc<AtomicUsize>,
}

#[async_trait]
impl SessionConsensusPeer for GatedReadBarrierPeer {
    fn node_id(&self) -> SessionConsensusNodeId {
        self.inner.node_id()
    }

    fn scope_identity(&self) -> Option<ConsensusIdentity> {
        self.inner.scope_identity()
    }

    async fn call(
        &self,
        request: SessionConsensusWireRequest,
    ) -> Result<SessionConsensusWireResponse, SessionConsensusPeerError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(SessionConsensusPeerError::Unavailable);
        }
        self.record_request(&request).await;
        let withhold = self.take_forward_mutation_reply_loss(&request);
        let response = self.inner.call(request).await;
        self.complete_forward_mutation_call(withhold, response)
    }

    async fn call_with_timeout(
        &self,
        request: SessionConsensusWireRequest,
        timeout: Duration,
    ) -> Result<SessionConsensusWireResponse, SessionConsensusPeerError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(SessionConsensusPeerError::Unavailable);
        }
        self.record_request(&request).await;
        let withhold = self.take_forward_mutation_reply_loss(&request);
        let response = self.inner.call_with_timeout(request, timeout).await;
        self.complete_forward_mutation_call(withhold, response)
    }
}

impl GatedReadBarrierPeer {
    fn take_forward_mutation_reply_loss(&self, request: &SessionConsensusWireRequest) -> bool {
        if request.family != opc_session_store::SessionConsensusRpcFamily::ForwardMutation {
            return false;
        }
        let mut remaining = self
            .withhold_forward_mutation_replies
            .load(Ordering::SeqCst);
        loop {
            let Some(next) = remaining.checked_sub(1) else {
                return false;
            };
            match self
                .withhold_forward_mutation_replies
                .compare_exchange_weak(remaining, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return true,
                Err(observed) => remaining = observed,
            }
        }
    }

    fn complete_forward_mutation_call(
        &self,
        withhold: bool,
        response: Result<SessionConsensusWireResponse, SessionConsensusPeerError>,
    ) -> Result<SessionConsensusWireResponse, SessionConsensusPeerError> {
        if !withhold {
            return response;
        }
        if matches!(&response, Ok(reply) if reply.result.is_ok()) {
            self.withheld_forward_mutation_replies
                .fetch_add(1, Ordering::SeqCst);
        }
        Err(SessionConsensusPeerError::Unavailable)
    }

    async fn record_request(&self, request: &SessionConsensusWireRequest) {
        if matches!(
            request.family,
            opc_session_store::SessionConsensusRpcFamily::ReadBarrier
        ) {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
        }
        if matches!(
            request.family,
            opc_session_store::SessionConsensusRpcFamily::AppendEntries
        ) {
            match opc_consensus::decode_bounded::<AppendEntriesRequest<TestSessionRaftTypeConfig>>(
                &request.payload,
            ) {
                Ok(append) => {
                    self.append_entries_decoded.fetch_add(1, Ordering::SeqCst);
                    for entry in &append.entries {
                        let EntryPayload::Normal(SessionConsensusCommand { intent, .. }) =
                            &entry.payload
                        else {
                            continue;
                        };
                        let intent = match intent {
                            SessionMutationIntent::Authorized { mutation, .. } => mutation.as_ref(),
                            intent => intent,
                        };
                        match intent {
                            SessionMutationIntent::BindConsumerRequest { .. } => {
                                self.consumer_binding_entries.fetch_add(1, Ordering::SeqCst);
                            }
                            SessionMutationIntent::AcquireLease { .. } => {
                                self.consumer_acquire_entries.fetch_add(1, Ordering::SeqCst);
                            }
                            _ => {}
                        }
                    }
                    if self
                        .delay_prewrite_empty_append_entries
                        .load(Ordering::Acquire)
                        && append.entries.is_empty()
                        && !*self.nonempty_append_entries_seen.borrow()
                    {
                        self.prewrite_empty_append_entries_calls
                            .fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(self.delay).await;
                    } else if !append.entries.is_empty() {
                        self.nonempty_append_entries_seen.send_replace(true);
                    }
                }
                Err(_) => {
                    self.append_entries_decode_failures
                        .fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }
}

#[allow(dead_code)]
static THREE_VOTER_FLEET_TEST_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
const FS_VERITY_QUALIFICATION_ENV: &str = "OPC_FS_VERITY_QUALIFICATION";
const FS_VERITY_SNAPSHOT_ROOT_ENV: &str = "OPC_FS_VERITY_SNAPSHOT_ROOT";

/// Creates snapshot storage on CI's dedicated fs-verity mount when required.
/// Mutable SQLite files remain below the normal tempfile root.
fn fs_verity_snapshot_tempdir(prefix: &str) -> tempfile::TempDir {
    let qualification_required = std::env::var_os(FS_VERITY_QUALIFICATION_ENV).as_deref()
        == Some(std::ffi::OsStr::new("required"));
    match std::env::var_os(FS_VERITY_SNAPSHOT_ROOT_ENV) {
        Some(root) => {
            let root = PathBuf::from(root);
            assert!(
                root.is_absolute(),
                "{FS_VERITY_SNAPSHOT_ROOT_ENV} must be an absolute fs-verity snapshot root"
            );
            tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(&root)
                .expect("create fs-verity snapshot fixture directory")
        }
        None if qualification_required => {
            panic!("required fs-verity qualification requires {FS_VERITY_SNAPSHOT_ROOT_ENV}")
        }
        None => tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("create local snapshot fixture directory"),
    }
}

/// Probe the exact immutable-snapshot seal boundary before starting the
/// multi-process process-loss workload.
///
/// The process-loss proof requires a real fixed snapshot, not a best-effort
/// substitute. Developer machines without fs-verity therefore report the
/// explicit capability absence before any voter engine starts. The qualified
/// CI lane sets `OPC_FS_VERITY_QUALIFICATION=required`, in which case any
/// inability to seal is a hard failure rather than a skip.
#[cfg(feature = "test-control")]
fn process_loss_fs_verity_available() -> bool {
    use std::os::fd::AsFd as _;

    let probe_directory = fs_verity_snapshot_tempdir("process-loss-verity-probe-");
    let probe_path = probe_directory.path().join("probe");
    let probe = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&probe_path)
        .expect("create process-loss fs-verity capability probe");
    probe
        .sync_all()
        .expect("sync process-loss fs-verity capability probe");
    drop(probe);
    let probe = std::fs::File::open(&probe_path)
        .expect("reopen process-loss fs-verity capability probe read-only");
    match opc_fs_verity_sys::enable_fixed_profile(probe.as_fd()) {
        Ok(_) => true,
        Err(error)
            if std::env::var_os(FS_VERITY_QUALIFICATION_ENV).as_deref()
                == Some(std::ffi::OsStr::new("required")) =>
        {
            panic!("required process-loss fs-verity qualification cannot seal: {error:?}");
        }
        Err(error) => {
            eprintln!(
                "process-loss qualification skipped: fixed fs-verity snapshots are unavailable: {error:?}"
            );
            false
        }
    }
}

/// Test-only listener ownership that aborts a live consumer server if an
/// assertion unwinds before the test can await its normal shutdown.
struct AbortConsumerServerOnDrop(Option<SessionQuorumConsumerServerHandle>);

impl AbortConsumerServerOnDrop {
    fn new(server: SessionQuorumConsumerServerHandle) -> Self {
        Self(Some(server))
    }

    /// Consume the live handle and await all listener and connection tasks.
    async fn abort_and_wait(mut self) {
        if let Some(server) = self.0.take() {
            server.abort_and_wait().await;
        }
    }
}

impl Drop for AbortConsumerServerOnDrop {
    fn drop(&mut self) {
        if let Some(server) = self.0.take() {
            // Drop must never start or block on a runtime. The server's
            // cancellation and accept-task abort are synchronous.
            server.abort();
        }
    }
}

/// The normal integration fixture owns its temporary directory. The
/// process-loss qualification retains that exact directory under a parent-owned
/// temporary root after phase one, then gives later child phases a non-owning reopen
/// handle. This is deliberately a fixture-lifetime distinction only: both
/// forms use the same SQLite files. Snapshot directories have separate
/// ownership because hosted fs-verity qualification places only immutable
/// snapshots on its dedicated mount.
enum ThreeVoterFleetDirectory {
    Owned(tempfile::TempDir),
    #[cfg(feature = "test-control")]
    Reopened(PathBuf),
}

enum ThreeVoterFleetSnapshotDirectory {
    Owned(tempfile::TempDir),
    Reopened(PathBuf),
}

/// Test-process guards retained across a full fleet restart. Keeping these
/// together prevents the restart constructor from accepting two independent
/// lifetime-bound arguments.
struct ThreeVoterFleetRestartGuards {
    test_gate: tokio::sync::SemaphorePermit<'static>,
    metrics_test_guard: tokio::sync::MutexGuard<'static, ()>,
}

impl ThreeVoterFleetSnapshotDirectory {
    fn path(&self) -> &Path {
        match self {
            Self::Owned(directory) => directory.path(),
            Self::Reopened(path) => path,
        }
    }
}

impl ThreeVoterFleetDirectory {
    fn path(&self) -> &Path {
        match self {
            Self::Owned(directory) => directory.path(),
            #[cfg(feature = "test-control")]
            Self::Reopened(path) => path,
        }
    }

    #[cfg(feature = "test-control")]
    fn retain_after_process_loss(self) -> PathBuf {
        match self {
            Self::Owned(directory) => directory.keep(),
            Self::Reopened(path) => path,
        }
    }
}

#[allow(dead_code)]
struct ThreeVoterConsumerFleet {
    manifest: Arc<SessionReplicationManifest>,
    fixed_durable: bool,
    topologies: Vec<ValidatedQuorumTopology>,
    pki: Arc<TestPki>,
    path_enabled: BTreeMap<(usize, usize), Arc<AtomicBool>>,
    read_barrier_calls: Arc<AtomicUsize>,
    delay_prewrite_empty_append_entries: Arc<AtomicBool>,
    nonempty_append_entries_seen: tokio::sync::watch::Sender<bool>,
    prewrite_empty_append_entries_calls: Arc<AtomicUsize>,
    append_entries_decoded: Arc<AtomicUsize>,
    append_entries_decode_failures: Arc<AtomicUsize>,
    consumer_binding_entries: Arc<AtomicUsize>,
    consumer_acquire_entries: Arc<AtomicUsize>,
    forward_mutation_reply_loss: BTreeMap<(usize, usize), Arc<AtomicUsize>>,
    withheld_forward_mutation_replies: Arc<AtomicUsize>,
    reauthentication: Vec<SessionReauthenticationControl>,
    address_slots: Vec<Arc<RwLock<Option<SocketAddr>>>>,
    servers: Vec<Option<SessionConsensusServerHandle>>,
    class_servers: Vec<Option<crate::ClassifiedSessionConsensusServerHandle>>,
    normal_reply_hold: Arc<normal_forward_hold::NormalReplyHold>,
    stores: Vec<ConsensusSessionStore>,
    backends: Vec<SqliteSessionBackend>,
    directory: Option<ThreeVoterFleetDirectory>,
    snapshot_directory: Option<ThreeVoterFleetSnapshotDirectory>,
    read_barrier_delay: Option<Duration>,
    roster_attestation_root: Option<RosterAttestationTrustRootV1>,
    test_gate: Option<tokio::sync::SemaphorePermit<'static>>,
    /// The former integration target ran in a separate process.  Now that
    /// this raw-only suite is compiled as an in-crate module, retain the
    /// package-wide metric isolation for the complete lifetime of every
    /// consensus listener and engine it creates.
    metrics_test_guard: Option<tokio::sync::MutexGuard<'static, ()>>,
}

impl Drop for ThreeVoterConsumerFleet {
    fn drop(&mut self) {
        for server in &mut self.servers {
            if let Some(server) = server.take() {
                server.abort();
            }
        }
        // Normal test completion must join the engines before fixture
        // isolation is released. On an earlier panic, retain the existing
        // non-blocking listener abort without introducing a second panic.
        if !std::thread::panicking() {
            assert!(
                self.stores.is_empty(),
                "three-voter fixture must await quiescence before releasing isolation"
            );
        }
    }
}

#[allow(dead_code)]
impl ThreeVoterConsumerFleet {
    async fn start_fixed_durable_classified(pki: Arc<TestPki>) -> Self {
        Self::start_with_topology_and_classes(
            pki,
            None,
            true,
            None,
            ThreeVoterFleetDirectory::Owned(tempfile::tempdir().unwrap()),
            ThreeVoterFleetSnapshotDirectory::Owned(fs_verity_snapshot_tempdir(
                "scope-class-voters-",
            )),
            None,
            true,
        )
        .await
    }
    async fn start(pki: Arc<TestPki>, read_barrier_delay: Option<Duration>) -> Self {
        Self::start_with_topology(pki, read_barrier_delay, false, None).await
    }

    async fn start_fixed_durable(pki: Arc<TestPki>) -> Self {
        Self::start_with_topology(pki, None, true, None).await
    }

    async fn start_fixed_durable_with_roster_attestation(
        pki: Arc<TestPki>,
        root: RosterAttestationTrustRootV1,
    ) -> Self {
        let fleet = Self::start_with_topology(pki, None, true, Some(root)).await;
        let (leader, _, _) = fleet.wait_for_observed_leader().await;
        fleet.stores[leader]
            .activate_protected_roster_profile()
            .await
            .expect("activate protected-roster profile before advertising deployment readiness");
        fleet.wait_all_ready().await;
        fleet
    }

    async fn start_fixed_durable_with_v2_roster_attestation(
        pki: Arc<TestPki>,
        root: RosterAttestationTrustRootV1,
    ) -> Self {
        let fleet = Self::start_with_topology(pki, None, true, Some(root)).await;
        fleet.wait_all_ready().await;
        let (leader, _, _) = fleet.wait_for_observed_leader().await;
        fleet.stores[leader]
            .activate_fenced_transition_capability()
            .await
            .expect(
                "activate atomic fenced-transition capability before V2 protected-roster readiness",
            );
        fleet.wait_all_ready().await;
        fleet.stores[leader]
            .activate_protected_roster_profile_v2()
            .await
            .expect("activate V2 protected-roster profile before advertising deployment readiness");
        fleet.wait_all_ready().await;
        fleet
    }

    async fn start_with_topology(
        pki: Arc<TestPki>,
        read_barrier_delay: Option<Duration>,
        fixed_durable: bool,
        roster_attestation_root: Option<RosterAttestationTrustRootV1>,
    ) -> Self {
        Self::start_with_topology_in_directory(
            pki,
            read_barrier_delay,
            fixed_durable,
            roster_attestation_root,
            ThreeVoterFleetDirectory::Owned(
                tempfile::tempdir().expect("three-voter fleet database directory"),
            ),
            ThreeVoterFleetSnapshotDirectory::Owned(fs_verity_snapshot_tempdir(
                "three-voter-fleet-snapshots-",
            )),
            None,
        )
        .await
    }

    async fn start_with_topology_in_directory(
        pki: Arc<TestPki>,
        read_barrier_delay: Option<Duration>,
        fixed_durable: bool,
        roster_attestation_root: Option<RosterAttestationTrustRootV1>,
        directory: ThreeVoterFleetDirectory,
        snapshot_directory: ThreeVoterFleetSnapshotDirectory,
        inherited_guards: Option<ThreeVoterFleetRestartGuards>,
    ) -> Self {
        Self::start_with_topology_and_classes(
            pki,
            read_barrier_delay,
            fixed_durable,
            roster_attestation_root,
            directory,
            snapshot_directory,
            inherited_guards,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_with_topology_and_classes(
        pki: Arc<TestPki>,
        read_barrier_delay: Option<Duration>,
        fixed_durable: bool,
        roster_attestation_root: Option<RosterAttestationTrustRootV1>,
        directory: ThreeVoterFleetDirectory,
        snapshot_directory: ThreeVoterFleetSnapshotDirectory,
        inherited_guards: Option<ThreeVoterFleetRestartGuards>,
        classified: bool,
    ) -> Self {
        let (test_gate, metrics_test_guard) = match inherited_guards {
            Some(ThreeVoterFleetRestartGuards {
                test_gate,
                metrics_test_guard,
            }) => (test_gate, metrics_test_guard),
            None => {
                let metrics_test_guard = crate::test_support::SESSION_CONNECTION_METRICS_TEST_LOCK
                    .lock()
                    .await;
                let test_gate = THREE_VOTER_FLEET_TEST_GATE
                    .acquire()
                    .await
                    .expect("three-voter test gate remains open");
                (test_gate, metrics_test_guard)
            }
        };
        let members = (0..THREE_VOTER_COUNT)
            .map(three_voter_member)
            .collect::<Vec<_>>();
        let manifest = Arc::new(
            SessionReplicationManifest::try_new_with_epoch_and_roster_attestation_root(
                SessionClusterId::new("consumer-three-voter-transition")
                    .expect("three-voter cluster ID"),
                [0x5a; 32],
                SessionConfigurationGeneration::new("consumer-three-voter-v1")
                    .expect("three-voter configuration generation"),
                ConsensusConfigurationEpoch::new(1).expect("three-voter epoch"),
                members.clone(),
                roster_attestation_root.clone(),
            )
            .expect("three-voter replication manifest"),
        );
        let topologies = (0..THREE_VOTER_COUNT)
            .map(|index| {
                let consensus_identity = if fixed_durable {
                    manifest.fixed_durable_quorum_consensus_identity()
                } else {
                    manifest.consensus_identity()
                };
                let config = QuorumTopologyConfig::new_consensus(
                    three_voter_replica_id(index),
                    members.clone(),
                    consensus_identity,
                );
                let config = match &roster_attestation_root {
                    Some(root) => config.with_roster_attestation_trust_root(root.clone()),
                    None => config,
                };
                if fixed_durable {
                    ValidatedQuorumTopology::try_from_fixed_durable_quorum_with_placement_policy(
                        config,
                        manifest.placement_policy(),
                    )
                    .expect("validate fixed-durable three-voter topology")
                } else {
                    ValidatedQuorumTopology::try_from(config)
                        .expect("validate three-voter topology")
                }
            })
            .collect::<Vec<_>>();
        assert!(topologies.iter().all(|topology| {
            (topology.summary().mode() == QuorumTopologyMode::FixedDurableQuorum) == fixed_durable
        }));
        let backends = (0..THREE_VOTER_COUNT)
            .map(|index| {
                SqliteSessionBackend::open(directory.path().join(format!("node-{index}.sqlite")))
                    .expect("open three-voter SQLite backend")
            })
            .collect::<Vec<_>>();
        let address_slots = (0..THREE_VOTER_COUNT)
            .map(|_| Arc::new(RwLock::new(None)))
            .collect::<Vec<_>>();
        let class_slots = (0..THREE_VOTER_COUNT)
            .map(|_| Arc::new(RwLock::new(None::<[SocketAddr; 5]>)))
            .collect::<Vec<_>>();
        let mut path_enabled = BTreeMap::new();
        let read_barrier_calls = Arc::new(AtomicUsize::new(0));
        let delay_prewrite_empty_append_entries = Arc::new(AtomicBool::new(false));
        let nonempty_append_entries_seen = tokio::sync::watch::Sender::new(false);
        let prewrite_empty_append_entries_calls = Arc::new(AtomicUsize::new(0));
        let append_entries_decoded = Arc::new(AtomicUsize::new(0));
        let append_entries_decode_failures = Arc::new(AtomicUsize::new(0));
        let consumer_binding_entries = Arc::new(AtomicUsize::new(0));
        let consumer_acquire_entries = Arc::new(AtomicUsize::new(0));
        let mut forward_mutation_reply_loss = BTreeMap::new();
        let withheld_forward_mutation_replies = Arc::new(AtomicUsize::new(0));
        let reauthentication = (0..THREE_VOTER_COUNT)
            .map(|_| SessionReauthenticationControl::new())
            .collect::<Vec<_>>();
        let mut stores = Vec::with_capacity(THREE_VOTER_COUNT);
        for index in 0..THREE_VOTER_COUNT {
            let local = if fixed_durable {
                manifest.bind_fixed_durable_quorum_local(three_voter_replica_id(index))
            } else {
                manifest.bind_local(three_voter_replica_id(index))
            }
            .expect("three-voter local consensus binding");
            let peers = (0..THREE_VOTER_COUNT)
                .filter(|target| *target != index)
                .map(|target| {
                    let binding = local
                        .bind_remote(three_voter_replica_id(target))
                        .expect("three-voter remote consensus binding");
                    let enabled = Arc::new(AtomicBool::new(true));
                    let withhold_forward_replies = Arc::new(AtomicUsize::new(0));
                    let resolver_slot = Arc::clone(&address_slots[target]);
                    let resolver_enabled = Arc::clone(&enabled);
                    let resolver: RemoteAddrResolver = Arc::new(move || {
                        let resolver_slot = Arc::clone(&resolver_slot);
                        let resolver_enabled = Arc::clone(&resolver_enabled);
                        Box::pin(async move {
                            if !resolver_enabled.load(Ordering::Acquire) {
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    "three-voter consensus path is isolated",
                                ));
                            }
                            resolver_slot
                                .read()
                                .map_err(|_| io::Error::other("three-voter address lock poisoned"))?
                                .as_ref()
                                .copied()
                                .ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::ConnectionRefused,
                                        "three-voter consensus listener is unavailable",
                                    )
                                })
                        })
                    });
                    let node_id = binding.remote_consensus_node_id();
                    let remote = RemoteSessionConsensusPeer::new_profiled_with_resolver(
                        binding,
                        resolver,
                        pki.client_config(&three_voter_spiffe(index)),
                    )
                    .with_reauthentication_control(reauthentication[index].clone());
                    let remote=if classified {
                        remote.with_class_resolvers(std::array::from_fn(|class|{
                            let slot=class_slots[target].clone();let enabled=enabled.clone();
                            Arc::new(move|| -> futures_util::future::BoxFuture<'static,io::Result<SocketAddr>> {
                                let slot=slot.clone();let enabled=enabled.clone();
                                Box::pin(async move {
                                    if !enabled.load(Ordering::Acquire){return Err(io::Error::other("isolated class path"));}
                                    slot.read().unwrap().map(|addresses|addresses[class]).ok_or_else(||io::Error::other("class listener unavailable"))
                                })
                            }) as RemoteAddrResolver
                        }))
                    }else{remote};
                    let peer = Arc::new(GatedReadBarrierPeer {
                        inner: remote,
                        enabled: Arc::clone(&enabled),
                        delay: read_barrier_delay.unwrap_or(Duration::ZERO),
                        calls: Arc::clone(&read_barrier_calls),
                        delay_prewrite_empty_append_entries: Arc::clone(
                            &delay_prewrite_empty_append_entries,
                        ),
                        nonempty_append_entries_seen: nonempty_append_entries_seen.clone(),
                        prewrite_empty_append_entries_calls: Arc::clone(
                            &prewrite_empty_append_entries_calls,
                        ),
                        append_entries_decoded: Arc::clone(&append_entries_decoded),
                        append_entries_decode_failures: Arc::clone(&append_entries_decode_failures),
                        consumer_binding_entries: Arc::clone(&consumer_binding_entries),
                        consumer_acquire_entries: Arc::clone(&consumer_acquire_entries),
                        withhold_forward_mutation_replies: Arc::clone(&withhold_forward_replies),
                        withheld_forward_mutation_replies: Arc::clone(
                            &withheld_forward_mutation_replies,
                        ),
                    });
                    path_enabled.insert((index, target), enabled);
                    forward_mutation_reply_loss.insert((index, target), withhold_forward_replies);
                    let peer: Arc<dyn SessionConsensusPeer> = peer;
                    (node_id, peer)
                })
                .collect::<BTreeMap<_, _>>();
            let store = if fixed_durable {
                ConsensusSessionStore::open_fixed_durable_quorum(
                    topologies[index].clone(),
                    backends[index].clone(),
                    snapshot_directory.path().join(format!("snapshots-{index}")),
                    peers,
                )
                .await
            } else {
                ConsensusSessionStore::open_with_operation_timeout(
                    topologies[index].clone(),
                    backends[index].clone(),
                    snapshot_directory.path().join(format!("snapshots-{index}")),
                    peers,
                    opc_session_store::DEFAULT_SESSION_CONSENSUS_OPERATION_TIMEOUT,
                )
                .await
            };
            stores.push(store.expect("open three-voter consensus store"));
        }
        let mut servers = Vec::with_capacity(THREE_VOTER_COUNT);
        let mut class_servers = Vec::with_capacity(THREE_VOTER_COUNT);
        let normal_reply_hold = Arc::new(normal_forward_hold::NormalReplyHold::default());
        for index in 0..THREE_VOTER_COUNT {
            let binding = if fixed_durable {
                manifest.bind_fixed_durable_quorum_local(three_voter_replica_id(index))
            } else {
                manifest.bind_local(three_voter_replica_id(index))
            }
            .expect("three-voter consensus server binding");
            let native = stores[index].rpc_handler();
            let native: Arc<dyn opc_session_store::SessionConsensusRpcHandler> = if classified {
                Arc::new(normal_forward_hold::Handler {
                    inner: native,
                    hold: normal_reply_hold.clone(),
                })
            } else {
                native
            };
            let server = SessionConsensusServer::new(
                native,
                pki.server_config(&three_voter_spiffe(index)),
                binding,
            )
            .with_reauthentication_control(reauthentication[index].clone());
            if classified {
                let handle = server
                    .listen_classified([SocketAddr::from(([127, 0, 0, 1], 0)); 5])
                    .await
                    .unwrap();
                *class_slots[index].write().unwrap() = Some(handle.addresses());
                *address_slots[index].write().unwrap() = Some(handle.addresses()[0]);
                class_servers.push(Some(handle));
                servers.push(None);
                continue;
            }
            class_servers.push(None);
            let (server, address) = server
                .listen(
                    "127.0.0.1:0"
                        .parse()
                        .expect("three-voter consensus listener"),
                )
                .await
                .expect("start three-voter consensus listener");
            *address_slots[index]
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(address);
            servers.push(Some(server));
        }
        let fleet = Self {
            manifest,
            fixed_durable,
            topologies,
            pki,
            path_enabled,
            read_barrier_calls,
            delay_prewrite_empty_append_entries,
            nonempty_append_entries_seen,
            prewrite_empty_append_entries_calls,
            append_entries_decoded,
            append_entries_decode_failures,
            consumer_binding_entries,
            consumer_acquire_entries,
            forward_mutation_reply_loss,
            withheld_forward_mutation_replies,
            reauthentication,
            address_slots,
            servers,
            class_servers,
            normal_reply_hold,
            stores,
            backends,
            directory: Some(directory),
            snapshot_directory: Some(snapshot_directory),
            read_barrier_delay,
            roster_attestation_root,
            test_gate: Some(test_gate),
            metrics_test_guard: Some(metrics_test_guard),
        };
        for result in futures_util::future::join_all(
            fleet
                .stores
                .iter()
                .map(ConsensusSessionStore::initialize_cluster),
        )
        .await
        {
            result.expect("initialize three-voter cluster");
        }
        fleet.wait_all_ready().await;
        fleet
    }

    async fn wait_all_ready(&self) {
        tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
            loop {
                let reports = futures_util::future::join_all(
                    self.stores
                        .iter()
                        .map(ConsensusSessionStore::probe_durable_readiness),
                )
                .await;
                if reports.iter().all(|report| report.is_ready()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("three-voter cluster reaches durable readiness");
    }

    fn voter_authority(&self, index: usize) -> SessionConsumerVoterAuthority {
        let topology = &self.topologies[index];
        topology
            .session_consumer_roster()
            .expect("three-voter consumer roster")
            .voter(topology.local_consensus_node_id().expect("local node ID"))
            .expect("local three-voter authority")
    }

    fn consensus_identity(&self, index: usize) -> SessionConsensusIdentity {
        self.topologies[index]
            .consensus_identity()
            .expect("three-voter consensus identity")
    }

    fn reset_read_barrier_calls(&self) {
        self.read_barrier_calls.store(0, Ordering::SeqCst);
    }

    fn read_barrier_calls(&self) -> usize {
        self.read_barrier_calls.load(Ordering::SeqCst)
    }

    fn set_prewrite_empty_append_entries_delay(&self, enabled: bool) {
        if enabled {
            self.prewrite_empty_append_entries_calls
                .store(0, Ordering::SeqCst);
            self.nonempty_append_entries_seen.send_replace(false);
            self.append_entries_decoded.store(0, Ordering::SeqCst);
            self.append_entries_decode_failures
                .store(0, Ordering::SeqCst);
            self.consumer_binding_entries.store(0, Ordering::SeqCst);
            self.consumer_acquire_entries.store(0, Ordering::SeqCst);
        }
        self.delay_prewrite_empty_append_entries
            .store(enabled, Ordering::Release);
    }

    fn prewrite_empty_append_entries_calls(&self) -> usize {
        self.prewrite_empty_append_entries_calls
            .load(Ordering::SeqCst)
    }

    fn append_entries_observation(&self) -> (usize, usize, bool) {
        (
            self.append_entries_decoded.load(Ordering::SeqCst),
            self.append_entries_decode_failures.load(Ordering::SeqCst),
            *self.nonempty_append_entries_seen.borrow(),
        )
    }

    fn consumer_write_entries(&self) -> (usize, usize) {
        (
            self.consumer_binding_entries.load(Ordering::SeqCst),
            self.consumer_acquire_entries.load(Ordering::SeqCst),
        )
    }

    /// Deliver the next forwarded mutation from voter `from` to voter `to`
    /// and let the target complete it, but withhold its reply: the sender
    /// observes a post-transmission failure.
    fn withhold_next_forward_mutation_reply(&self, from: usize, to: usize) {
        self.forward_mutation_reply_loss
            .get(&(from, to))
            .expect("three-voter consensus path")
            .store(1, Ordering::SeqCst);
    }

    fn withheld_forward_mutation_replies(&self) -> usize {
        self.withheld_forward_mutation_replies
            .load(Ordering::SeqCst)
    }

    fn observed_leader(&self) -> (usize, SessionConsensusNodeId, u64) {
        let statuses = self
            .stores
            .iter()
            .map(ConsensusSessionStore::status)
            .collect::<Vec<_>>();
        let leader_id = statuses
            .first()
            .and_then(|status| status.leader_id)
            .expect("three-voter leader");
        let term = statuses.first().expect("three-voter status").term;
        assert!(statuses.iter().all(|status| {
            status.leader_id == Some(leader_id) && status.term == term && status.admitted
        }));
        let leader = statuses
            .iter()
            .position(|status| status.node_id == leader_id)
            .expect("leader belongs to fleet");
        (leader, leader_id, term)
    }

    async fn wait_for_observed_leader(&self) -> (usize, SessionConsensusNodeId, u64) {
        let eligible_voters = [0, 1, 2];
        let term = eligible_voters
            .iter()
            .map(|index| self.stores[*index].status().term)
            .max()
            .unwrap_or(0);
        let observed = election_progress::wait(
            THREE_VOTER_READY_TIMEOUT,
            term,
            async {
                loop {
                    let statuses = self
                        .stores
                        .iter()
                        .map(ConsensusSessionStore::status)
                        .collect::<Vec<_>>();
                    if let (Some(leader_id), Some(term)) = (
                        statuses.first().and_then(|status| status.leader_id),
                        statuses.first().map(|status| status.term),
                    ) {
                        if statuses.iter().all(|status| {
                            status.leader_id == Some(leader_id)
                                && status.term == term
                                && status.admitted
                        }) {
                            let leader = statuses
                                .iter()
                                .position(|status| status.node_id == leader_id)
                                .expect("elected leader belongs to fleet");
                            return (leader, leader_id, term);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            },
            |term| self.next_election_term(&eligible_voters, term),
        )
        .await;
        if let Ok(observed) = observed {
            return observed;
        }
        let statuses = self
            .stores
            .iter()
            .map(ConsensusSessionStore::status)
            .collect::<Vec<_>>();
        let leaders_agree = statuses
            .first()
            .and_then(|status| status.leader_id)
            .is_some_and(|leader| {
                statuses
                    .iter()
                    .all(|status| status.leader_id == Some(leader))
            });
        let redacted = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            let status = &statuses[index];
            (
                status.term,
                status.leader_id.is_some(),
                status.admitted,
                status.applied_index,
                status.last_log_index,
            )
        });
        panic!(
            "three-voter leader converges; leaders_agree={leaders_agree}; redacted_status={redacted:?}"
        )
    }

    /// Wait only for the admitted quorum needed to make snapshot-maintenance
    /// progress. A recovering third voter may legitimately lag the leader
    /// election across compaction, so this intentionally does not require
    /// all three status observations to converge.
    #[cfg(feature = "test-control")]
    fn process_loss_durable_progress_diagnostic_for_test(&self) -> (bool, String) {
        let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            let progress = consensus_local_durable_progress_for_test(&self.stores[index]);
            (
                progress.engine_state,
                progress.storage_error_subject,
                progress.storage_error_verb,
                progress.last_log_index,
                progress.applied_index,
                progress.snapshot_index,
                progress.purged_index,
            )
        });
        let engines_running = durable_progress
            .iter()
            .all(|progress| progress.0 == ConsensusEngineStateForTest::Running);
        (engines_running, format!("{durable_progress:?}"))
    }

    async fn next_election_term(&self, eligible_voters: &[usize], term: u64) -> u64 {
        use futures_util::StreamExt;
        let mut changes = eligible_voters
            .iter()
            .map(|index| {
                self.stores[*index].wait_for_status_for_test(move |status| status.term > term)
            })
            .collect::<futures_util::stream::FuturesUnordered<_>>();
        let _ = changes.next().await;
        eligible_voters
            .iter()
            .map(|index| self.stores[*index].status().term)
            .max()
            .unwrap_or(term)
    }

    async fn wait_for_admitted_quorum_leader(
        &self,
        eligible_voters: &[usize],
        minimum_term: u64,
    ) -> (usize, SessionConsensusNodeId, u64) {
        assert!(
            eligible_voters.len() >= 2,
            "an admitted three-voter quorum needs at least two eligible voters"
        );
        assert!(
            eligible_voters
                .iter()
                .all(|index| *index < THREE_VOTER_COUNT),
            "eligible voters belong to the three-voter fleet"
        );
        assert!(
            eligible_voters
                .iter()
                .enumerate()
                .all(|(position, index)| !eligible_voters[..position].contains(index)),
            "eligible voters are unique"
        );

        let term = eligible_voters
            .iter()
            .map(|index| self.stores[*index].status().term)
            .max()
            .unwrap_or(0);
        let observed = election_progress::wait(
            THREE_VOTER_READY_TIMEOUT,
            term,
            async {
                loop {
                    let statuses = eligible_voters
                        .iter()
                        .map(|index| (*index, self.stores[*index].status()))
                        .collect::<Vec<_>>();
                    for (candidate, status) in &statuses {
                        let Some(leader_id) = status.leader_id else {
                            continue;
                        };
                        if !status.admitted
                            || status.node_id != leader_id
                            || status.term < minimum_term
                        {
                            continue;
                        }
                        let admitted_reports = statuses
                            .iter()
                            .filter(|(_, observer)| {
                                observer.admitted
                                    && observer.leader_id == Some(leader_id)
                                    && observer.term == status.term
                            })
                            .count();
                        if admitted_reports >= 2 {
                            return (*candidate, leader_id, status.term);
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            },
            |term| self.next_election_term(eligible_voters, term),
        )
        .await;
        if let Ok(observed) = observed {
            return observed;
        }
        let redacted = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            let status = self.stores[index].status();
            (
                status.term,
                status.leader_id.is_some(),
                status.admitted,
                status.applied_index,
                status.last_log_index,
            )
        });
        #[cfg(feature = "test-control")]
        {
            let (_, durable_progress) = self.process_loss_durable_progress_diagnostic_for_test();
            eprintln!(
                "admitted-quorum leader wait timed out; redacted_status={redacted:?}; durable_progress={durable_progress}"
            );
        }
        #[cfg(not(feature = "test-control"))]
        eprintln!("admitted-quorum leader wait timed out; redacted_status={redacted:?}");
        panic!(
            "an admitted quorum elects a self-reporting leader at or above term {minimum_term}; redacted_status={redacted:?}"
        )
    }

    async fn application_sequences(&self) -> [u64; THREE_VOTER_COUNT] {
        std::array::from_fn(|index| {
            self.stores[index]
                .status()
                .applied_index
                .expect("read three-voter application sequence")
        })
    }

    async fn application_sequence_observation(&self) -> [Option<u64>; THREE_VOTER_COUNT] {
        std::array::from_fn(|index| self.stores[index].status().applied_index)
    }

    async fn wait_all_application_sequences(&self, expected: u64) {
        let converged = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
            loop {
                if self
                    .application_sequence_observation()
                    .await
                    .iter()
                    .all(|sequence| sequence.is_some_and(|sequence| sequence >= expected))
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        if converged.is_err() {
            let sequences = self.application_sequence_observation().await;
            let redacted_status = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                let status = self.stores[index].status();
                (
                    status.term,
                    status.leader_id.is_some(),
                    status.admitted,
                    status.applied_index,
                    status.last_log_index,
                )
            });
            let (decoded, decode_failures, nonempty) = self.append_entries_observation();
            #[cfg(feature = "test-control")]
            {
                let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                    consensus_local_durable_progress_for_test(&self.stores[index])
                });
                panic!(
                    "three-voter application sequences converge: expected={expected}; sequences={sequences:?}; redacted_status={redacted_status:?}; durable_progress={durable_progress:?}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}"
                );
            }
            #[cfg(not(feature = "test-control"))]
            panic!(
                "three-voter application sequences converge: expected={expected}; sequences={sequences:?}; redacted_status={redacted_status:?}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}"
            );
        }
    }

    async fn isolate(&mut self, node: usize) {
        for peer in 0..THREE_VOTER_COUNT {
            if peer != node {
                self.path_enabled
                    .get(&(node, peer))
                    .expect("outbound three-voter consensus path")
                    .store(false, Ordering::Release);
                self.path_enabled
                    .get(&(peer, node))
                    .expect("inbound three-voter consensus path")
                    .store(false, Ordering::Release);
            }
        }
        if let Some(server) = self.servers[node].take() {
            server.abort_and_wait().await;
        }
        if let Some(server) = self.class_servers[node].take() {
            server.abort_and_wait().await;
        }
        *self.address_slots[node]
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.reauthentication[node]
            .request_reauthentication()
            .expect("retire isolated node consensus lanes");
    }

    async fn restore(&mut self, node: usize) {
        self.start_listener(node).await;
        for peer in 0..THREE_VOTER_COUNT {
            if peer != node {
                self.path_enabled
                    .get(&(node, peer))
                    .expect("restored outbound three-voter consensus path")
                    .store(true, Ordering::Release);
                self.path_enabled
                    .get(&(peer, node))
                    .expect("restored inbound three-voter consensus path")
                    .store(true, Ordering::Release);
            }
        }
    }

    async fn start_listener(&mut self, node: usize) {
        assert!(
            self.servers[node].is_none(),
            "three-voter consensus listener starts only from a stopped state"
        );
        let binding = if self.fixed_durable {
            self.manifest
                .bind_fixed_durable_quorum_local(three_voter_replica_id(node))
        } else {
            self.manifest.bind_local(three_voter_replica_id(node))
        }
        .expect("three-voter restored consensus server binding");
        let (server, address) = SessionConsensusServer::new(
            self.stores[node].rpc_handler(),
            self.pki.server_config(&three_voter_spiffe(node)),
            binding,
        )
        .with_reauthentication_control(self.reauthentication[node].clone())
        .listen(
            "127.0.0.1:0"
                .parse()
                .expect("three-voter restored consensus listener"),
        )
        .await
        .expect("restore three-voter consensus listener");
        *self.address_slots[node]
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(address);
        self.servers[node] = Some(server);
    }

    /// Join listeners and engines while retaining fixture isolation. Keep the
    /// original, earlier fleet binding alive until later service/transport
    /// handles have dropped; a consuming close or shadowed restart releases
    /// these guards too early. Intentional OS process-loss exits bypass Drop.
    async fn quiesce(&mut self) {
        for server in self.class_servers.iter_mut().filter_map(Option::take) {
            server.abort_and_wait().await;
        }
        for enabled in self.path_enabled.values() {
            enabled.store(false, Ordering::Release);
        }
        for slot in &self.address_slots {
            *slot
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
        for control in &self.reauthentication {
            control
                .request_reauthentication()
                .expect("retire every three-voter consensus lane");
        }
        let servers = self
            .servers
            .iter_mut()
            .filter_map(Option::take)
            .collect::<Vec<_>>();
        futures_util::future::join_all(
            servers
                .into_iter()
                .map(SessionConsensusServerHandle::abort_and_wait),
        )
        .await;
        for result in
            futures_util::future::join_all(self.stores.iter().map(ConsensusSessionStore::shutdown))
                .await
        {
            result.expect("stop three-voter Openraft engine");
        }
        self.stores.clear();
        self.backends.clear();
    }

    /// Stop every listener, consensus engine, and backing handle, retaining
    /// only the three SQLite files and their snapshots. The replacement fleet
    /// therefore proves a full-fleet durable reopen rather than a client
    /// reconnect or a single-voter listener bounce.
    async fn restart_all(mut self) -> Self {
        let classified = self.class_servers.iter().any(Option::is_some);
        self.quiesce().await;
        let pki = Arc::clone(&self.pki);
        let read_barrier_delay = self.read_barrier_delay;
        let fixed_durable = self.fixed_durable;
        let roster_attestation_root = self.roster_attestation_root.clone();
        let directory = self
            .directory
            .take()
            .expect("full restart retains durable test directory");
        let snapshot_directory = self
            .snapshot_directory
            .take()
            .expect("full restart retains durable snapshot directory");
        let test_gate = self
            .test_gate
            .take()
            .expect("full restart retains three-voter test gate");
        let metrics_test_guard = self
            .metrics_test_guard
            .take()
            .expect("full restart retains metric test isolation");
        drop(self);
        Self::start_with_topology_and_classes(
            pki,
            read_barrier_delay,
            fixed_durable,
            roster_attestation_root,
            directory,
            snapshot_directory,
            Some(ThreeVoterFleetRestartGuards {
                test_gate,
                metrics_test_guard,
            }),
            classified,
        )
        .await
    }

    #[cfg(feature = "test-control")]
    async fn quiesce_and_restart_survivors(&mut self, excluded: usize) {
        let survivors = (0..THREE_VOTER_COUNT)
            .filter(|index| *index != excluded)
            .collect::<Vec<_>>();
        for survivor in &survivors {
            *self.address_slots[*survivor]
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            self.servers[*survivor]
                .take()
                .expect("surviving consensus listener is running")
                .abort_and_drain_handlers_for_test()
                .await;
        }
        for survivor in &survivors {
            self.start_listener(*survivor).await;
        }
        for survivor in survivors {
            self.reauthentication[survivor]
                .request_reauthentication()
                .expect("retire the survivor's pre-barrier outbound consensus lanes");
        }
    }

    async fn wait_for_new_leader(
        &self,
        excluded: usize,
        previous: SessionConsensusNodeId,
        previous_term: u64,
        watchdog: Duration,
    ) -> usize {
        let survivors = (0..THREE_VOTER_COUNT)
            .filter(|index| *index != excluded)
            .collect::<Vec<_>>();
        election_progress::wait(
            watchdog,
            previous_term,
            async {
                loop {
                    let statuses = survivors
                        .iter()
                        .map(|index| self.stores[*index].status())
                        .collect::<Vec<_>>();
                    if let Some(leader) = statuses.first().and_then(|status| status.leader_id) {
                        let term = statuses.first().expect("survivor status").term;
                        if leader != previous
                            && term > previous_term
                            && statuses.iter().all(|status| {
                                status.leader_id == Some(leader)
                                    && status.term == term
                                    && status.admitted
                            })
                        {
                            return survivors
                                .iter()
                                .copied()
                                .find(|index| self.stores[*index].status().node_id == leader)
                                .expect("new leader is a survivor");
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            },
            |term| self.next_election_term(&survivors, term),
        )
        .await
        .unwrap_or_else(|_| {
            let statuses = (0..THREE_VOTER_COUNT)
                .map(|index| self.stores[index].status())
                .collect::<Vec<_>>();
            panic!("survivors elect a new leader; final statuses: {statuses:?}")
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_fixture_quiescence_retains_isolation_through_store_clones() {
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable(Arc::new(TestPki::new())).await;
    let stores = fleet.stores.clone();
    let service = Arc::new(stores[0].consumer_service());
    let service_lifetime = Arc::downgrade(&service);
    assert!(stores.iter().all(|store| {
        consensus_local_durable_progress_for_test(store).engine_state
            == ConsensusEngineStateForTest::Running
    }));

    fleet.quiesce().await;
    assert!(
        stores.iter().all(|store| {
            consensus_local_durable_progress_for_test(store).engine_state
                == ConsensusEngineStateForTest::Stopped
        }),
        "fixture quiescence must await real clone-wide engine shutdown"
    );
    assert!(service_lifetime.upgrade().is_some());
    assert!(
        THREE_VOTER_FLEET_TEST_GATE.try_acquire().is_err(),
        "a closed store-owning service still precedes fixture isolation release"
    );
    assert!(crate::test_support::SESSION_CONNECTION_METRICS_TEST_LOCK
        .try_lock()
        .is_err());

    drop(service);
    assert!(service_lifetime.upgrade().is_none());
    drop(stores);
    // Keep the outer metric guard while checking the inner gate. Every fleet
    // constructor takes the metric guard first, so another harness thread
    // cannot steal this exact admission observation.
    let metrics_guard = fleet.metrics_test_guard.take().expect("metric isolation");
    drop(fleet);
    let next = THREE_VOTER_FLEET_TEST_GATE
        .try_acquire()
        .expect("next fixture admission follows joined engines and owner retirement");
    drop(next);
    drop(metrics_guard);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_fixture_restart_keeps_one_continuous_isolation_owner() {
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable(Arc::new(TestPki::new())).await;
    // Queue a real next-fixture waiter before restart. Releasing and then
    // reacquiring the gate would hand its permit to this waiter and prevent
    // the replacement constructor from completing within the existing bound.
    let mut next = Box::pin(THREE_VOTER_FLEET_TEST_GATE.acquire());
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    fleet = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, fleet.restart_all())
        .await
        .expect("restart transfers its original isolation without reacquiring");
    assert!(futures_util::poll!(next.as_mut()).is_pending());
    drop(next);
    assert!(THREE_VOTER_FLEET_TEST_GATE.try_acquire().is_err());
    assert!(crate::test_support::SESSION_CONNECTION_METRICS_TEST_LOCK
        .try_lock()
        .is_err());
    let stores = fleet.stores.clone();
    assert!(stores.iter().all(|store| {
        consensus_local_durable_progress_for_test(store).engine_state
            == ConsensusEngineStateForTest::Running
    }));
    fleet.quiesce().await;
    assert!(stores.iter().all(|store| {
        consensus_local_durable_progress_for_test(store).engine_state
            == ConsensusEngineStateForTest::Stopped
    }));
    drop(stores);
}

fn three_voter_replica_id(index: usize) -> ReplicaId {
    ReplicaId::new(format!("consumer-three-voter-{index}")).expect("three-voter replica ID")
}

fn three_voter_member(index: usize) -> QuorumReplicaDescriptor {
    QuorumReplicaDescriptor::new(
        three_voter_replica_id(index),
        ReplicaEndpoint::new(format!("consumer-three-voter-{index}.test.invalid"), 7443)
            .expect("three-voter replica endpoint"),
        ReplicaTlsIdentity::new(three_voter_spiffe(index))
            .expect("three-voter replica TLS identity"),
        ReplicaFailureDomain::new(format!("consumer-three-voter-zone-{index}"))
            .expect("three-voter failure domain"),
        ReplicaBackingIdentity::new(format!("consumer-three-voter-disk-{index}"))
            .expect("three-voter backing identity"),
    )
}

fn three_voter_spiffe(index: usize) -> String {
    format!("spiffe://test.example/tenant/test/ns/default/sa/session/nf/consensus/instance/{index}")
}

/// Script exactly one real CAS commit whose consumer response is lost. The
/// inner service remains the real SQLite/OpenRaft consumer implementation;
/// this wrapper changes only the response delivery after a confirmed commit.
struct CommitThenLosePreparedCasResponse {
    inner: Arc<dyn SessionQuorumConsumer>,
    armed: AtomicBool,
    committed: tokio::sync::Notify,
    mutation_calls: AtomicUsize,
}

impl CommitThenLosePreparedCasResponse {
    fn new(inner: Arc<dyn SessionQuorumConsumer>) -> Self {
        Self {
            inner,
            armed: AtomicBool::new(true),
            committed: tokio::sync::Notify::new(),
            mutation_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl SessionQuorumConsumer for CommitThenLosePreparedCasResponse {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        let cas = matches!(
            request.operation(),
            SessionConsumerOperation::CompareAndSet { .. }
        );
        let response = self.inner.execute(identity, request).await;
        if cas {
            self.mutation_calls.fetch_add(1, Ordering::SeqCst);
            if matches!(response, SessionConsumerResponse::CompareAndSet(Ok(_)))
                && self
                    .armed
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                self.committed.notify_waiters();
                std::future::pending().await
            }
        }
        response
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

struct CountingPreparedCasStatusConsumer {
    inner: Arc<dyn SessionQuorumConsumer>,
    status_calls: AtomicUsize,
}

#[async_trait]
impl SessionQuorumConsumer for CountingPreparedCasStatusConsumer {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        if matches!(
            request.operation(),
            SessionConsumerOperation::CompareAndSetStatus { .. }
        ) {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.execute(identity, request).await
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

/// One compare-and-set served by a [`RecordingCompareAndSetConsumer`], with
/// the consensus state sampled when the voter answered.
#[derive(Clone)]
struct RecordedCompareAndSetCall {
    request: SessionConsumerRequest,
    response: SessionConsumerResponse,
    binding_entries_at_answer: usize,
    effects_at_answer: u64,
}

/// A real consumer listener wrapper that records every compare-and-set it
/// serves. It never changes a request or a response, and observes the local
/// application journal without adding consensus work before returning a reply.
struct RecordingCompareAndSetConsumer {
    inner: Arc<dyn SessionQuorumConsumer>,
    binding_entries: Arc<AtomicUsize>,
    effects: ConsensusSessionStore,
    calls: Mutex<Vec<RecordedCompareAndSetCall>>,
    reply_delay: Duration,
}

impl RecordingCompareAndSetConsumer {
    fn new(
        inner: Arc<dyn SessionQuorumConsumer>,
        binding_entries: Arc<AtomicUsize>,
        effects: ConsensusSessionStore,
    ) -> Self {
        Self {
            inner,
            binding_entries,
            effects,
            calls: Mutex::new(Vec::new()),
            reply_delay: Duration::ZERO,
        }
    }

    fn calls(&self) -> Vec<RecordedCompareAndSetCall> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl SessionQuorumConsumer for RecordingCompareAndSetConsumer {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        let recorded = matches!(
            request.operation(),
            SessionConsumerOperation::CompareAndSet { .. }
        )
        .then(|| request.clone());
        let response = self.inner.execute(identity, request).await;
        if let Some(request) = recorded {
            let binding_entries_at_answer = self.binding_entries.load(Ordering::SeqCst);
            // The real mutation has already returned. The public quorum read
            // would propose another logical-time fence before the reply and
            // spend the caller's physical-attempt budget on test observation.
            let effects_at_answer = consensus_local_replication_sequence_for_test(&self.effects)
                .await
                .expect("local replication sequence when the voter answers");
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(RecordedCompareAndSetCall {
                    request,
                    response: response.clone(),
                    binding_entries_at_answer,
                    effects_at_answer,
                });
            // Model a delayed test observer without adding a quorum operation.
            if !self.reply_delay.is_zero() {
                tokio::time::sleep(self.reply_delay).await;
            }
        }
        response
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

/// A real consumer listener wrapper that commits the inner operation then
/// withholds exactly one response until the test tears down its connection.
/// It never manufactures an outcome response or invokes a mutation twice.
#[allow(dead_code)]
#[derive(Default)]
struct SuccessorFenceAdmissionDelay {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    completed: tokio::sync::Notify,
    rejected: AtomicBool,
}

struct CommitThenLoseConsumerResponse {
    inner: Arc<dyn SessionQuorumConsumer>,
    roster_ingress: Option<Arc<dyn SessionQuorumRosterIngress>>,
    publication_reads: publication_authority_failover::PublicationReadControl,
    lose_transition: AtomicBool,
    lose_status: AtomicBool,
    lose_lease_acquire: AtomicBool,
    lose_roster_admission: AtomicBool,
    lose_roster_terminal: AtomicBool,
    admission_delay: Option<Arc<SuccessorFenceAdmissionDelay>>,
    transition_committed: tokio::sync::Notify,
    status_resolved: tokio::sync::Notify,
    roster_admission_committed: tokio::sync::Notify,
    roster_terminal_committed: tokio::sync::Notify,
    transition_calls: AtomicUsize,
    status_calls: AtomicUsize,
    lease_acquire_calls: AtomicUsize,
    lease_acquire_recorded_responses: AtomicUsize,
    lease_status_calls: AtomicUsize,
    roster_admission_calls: AtomicUsize,
    roster_terminal_calls: AtomicUsize,
    roster_admission_recorded_responses: AtomicUsize,
    roster_terminal_recorded_responses: AtomicUsize,
    roster_terminal_response_completions: AtomicUsize,
    roster_terminal_outcome_unknown_responses: AtomicUsize,
    roster_terminal_not_transmitted_responses: AtomicUsize,
    roster_terminal_rejected_responses: AtomicUsize,
    roster_terminal_response_elapsed_millis: AtomicU64,
    #[cfg(feature = "test-control")]
    roster_terminal_status_calls: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_recorded_responses: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_recovery_required_responses: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_unavailable_responses: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_authority_responses: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_other_rejected_responses: AtomicUsize,
    #[cfg(feature = "test-control")]
    roster_terminal_status_response_elapsed_millis: AtomicU64,
}

#[allow(dead_code)]
impl CommitThenLoseConsumerResponse {
    fn transition(inner: Arc<dyn SessionQuorumConsumer>) -> Self {
        Self {
            inner,
            roster_ingress: None,
            publication_reads: Default::default(),
            lose_transition: AtomicBool::new(true),
            lose_status: AtomicBool::new(false),
            lose_lease_acquire: AtomicBool::new(false),
            lose_roster_admission: AtomicBool::new(false),
            lose_roster_terminal: AtomicBool::new(false),
            admission_delay: None,
            transition_committed: tokio::sync::Notify::new(),
            status_resolved: tokio::sync::Notify::new(),
            roster_admission_committed: tokio::sync::Notify::new(),
            roster_terminal_committed: tokio::sync::Notify::new(),
            transition_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            lease_acquire_calls: AtomicUsize::new(0),
            lease_acquire_recorded_responses: AtomicUsize::new(0),
            lease_status_calls: AtomicUsize::new(0),
            roster_admission_calls: AtomicUsize::new(0),
            roster_terminal_calls: AtomicUsize::new(0),
            roster_admission_recorded_responses: AtomicUsize::new(0),
            roster_terminal_recorded_responses: AtomicUsize::new(0),
            roster_terminal_response_completions: AtomicUsize::new(0),
            roster_terminal_outcome_unknown_responses: AtomicUsize::new(0),
            roster_terminal_not_transmitted_responses: AtomicUsize::new(0),
            roster_terminal_rejected_responses: AtomicUsize::new(0),
            roster_terminal_response_elapsed_millis: AtomicU64::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_calls: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recorded_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recovery_required_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_unavailable_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_authority_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_other_rejected_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_response_elapsed_millis: AtomicU64::new(0),
        }
    }

    fn status(inner: Arc<dyn SessionQuorumConsumer>) -> Self {
        Self {
            inner,
            roster_ingress: None,
            publication_reads: Default::default(),
            lose_transition: AtomicBool::new(false),
            lose_status: AtomicBool::new(true),
            lose_lease_acquire: AtomicBool::new(false),
            lose_roster_admission: AtomicBool::new(false),
            lose_roster_terminal: AtomicBool::new(false),
            admission_delay: None,
            transition_committed: tokio::sync::Notify::new(),
            status_resolved: tokio::sync::Notify::new(),
            roster_admission_committed: tokio::sync::Notify::new(),
            roster_terminal_committed: tokio::sync::Notify::new(),
            transition_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            lease_acquire_calls: AtomicUsize::new(0),
            lease_acquire_recorded_responses: AtomicUsize::new(0),
            lease_status_calls: AtomicUsize::new(0),
            roster_admission_calls: AtomicUsize::new(0),
            roster_terminal_calls: AtomicUsize::new(0),
            roster_admission_recorded_responses: AtomicUsize::new(0),
            roster_terminal_recorded_responses: AtomicUsize::new(0),
            roster_terminal_response_completions: AtomicUsize::new(0),
            roster_terminal_outcome_unknown_responses: AtomicUsize::new(0),
            roster_terminal_not_transmitted_responses: AtomicUsize::new(0),
            roster_terminal_rejected_responses: AtomicUsize::new(0),
            roster_terminal_response_elapsed_millis: AtomicU64::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_calls: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recorded_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recovery_required_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_unavailable_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_authority_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_other_rejected_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_response_elapsed_millis: AtomicU64::new(0),
        }
    }

    fn roster_terminal(
        inner: Arc<dyn SessionQuorumConsumer>,
        roster_ingress: Arc<dyn SessionQuorumRosterIngress>,
    ) -> Self {
        Self::roster_loss(inner, roster_ingress, false, true)
    }

    fn roster_admission(
        inner: Arc<dyn SessionQuorumConsumer>,
        roster_ingress: Arc<dyn SessionQuorumRosterIngress>,
    ) -> Self {
        Self::roster_loss(inner, roster_ingress, true, false)
    }

    fn roster_passthrough(
        inner: Arc<dyn SessionQuorumConsumer>,
        roster_ingress: Arc<dyn SessionQuorumRosterIngress>,
    ) -> Self {
        Self::roster_loss(inner, roster_ingress, false, false)
    }

    fn roster_passthrough_with_lost_lease_acquire(
        inner: Arc<dyn SessionQuorumConsumer>,
        roster_ingress: Arc<dyn SessionQuorumRosterIngress>,
    ) -> Self {
        let transport = Self::roster_loss(inner, roster_ingress, false, false);
        transport.lose_lease_acquire.store(true, Ordering::SeqCst);
        transport
    }

    fn roster_loss(
        inner: Arc<dyn SessionQuorumConsumer>,
        roster_ingress: Arc<dyn SessionQuorumRosterIngress>,
        lose_roster_admission: bool,
        lose_roster_terminal: bool,
    ) -> Self {
        Self {
            inner,
            roster_ingress: Some(roster_ingress),
            publication_reads: Default::default(),
            lose_transition: AtomicBool::new(false),
            lose_status: AtomicBool::new(false),
            lose_lease_acquire: AtomicBool::new(false),
            lose_roster_admission: AtomicBool::new(lose_roster_admission),
            lose_roster_terminal: AtomicBool::new(lose_roster_terminal),
            admission_delay: None,
            transition_committed: tokio::sync::Notify::new(),
            status_resolved: tokio::sync::Notify::new(),
            roster_admission_committed: tokio::sync::Notify::new(),
            roster_terminal_committed: tokio::sync::Notify::new(),
            transition_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            lease_acquire_calls: AtomicUsize::new(0),
            lease_acquire_recorded_responses: AtomicUsize::new(0),
            lease_status_calls: AtomicUsize::new(0),
            roster_admission_calls: AtomicUsize::new(0),
            roster_terminal_calls: AtomicUsize::new(0),
            roster_admission_recorded_responses: AtomicUsize::new(0),
            roster_terminal_recorded_responses: AtomicUsize::new(0),
            roster_terminal_response_completions: AtomicUsize::new(0),
            roster_terminal_outcome_unknown_responses: AtomicUsize::new(0),
            roster_terminal_not_transmitted_responses: AtomicUsize::new(0),
            roster_terminal_rejected_responses: AtomicUsize::new(0),
            roster_terminal_response_elapsed_millis: AtomicU64::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_calls: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recorded_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_recovery_required_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_unavailable_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_authority_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_other_rejected_responses: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            roster_terminal_status_response_elapsed_millis: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl SessionQuorumConsumer for CommitThenLoseConsumerResponse {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        let transition = matches!(
            request.operation(),
            SessionConsumerOperation::FencedTransition { .. }
        );
        let status = matches!(
            request.operation(),
            SessionConsumerOperation::FencedTransitionStatus { .. }
        );
        let lease_acquire = matches!(
            request.operation(),
            SessionConsumerOperation::AcquireLease { .. }
        );
        let lease_status = matches!(
            request.operation(),
            SessionConsumerOperation::LeaseMutationStatus { .. }
        );
        let response = self.inner.execute(identity, request).await;
        if transition {
            self.transition_calls.fetch_add(1, Ordering::SeqCst);
            if matches!(response, SessionConsumerResponse::FencedTransition(Ok(_)))
                && self
                    .lose_transition
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                self.transition_committed.notify_waiters();
                std::future::pending().await
            }
        }
        if status {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            if matches!(
                response,
                SessionConsumerResponse::FencedTransitionStatus(Ok(_))
            ) && self
                .lose_status
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                self.status_resolved.notify_waiters();
                std::future::pending().await
            }
        }
        if lease_acquire {
            self.lease_acquire_calls.fetch_add(1, Ordering::SeqCst);
            if matches!(response, SessionConsumerResponse::AcquireLease(Ok(_))) {
                self.lease_acquire_recorded_responses
                    .fetch_add(1, Ordering::SeqCst);
                if self
                    .lose_lease_acquire
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    std::future::pending().await
                }
            }
        }
        if lease_status {
            self.lease_status_calls.fetch_add(1, Ordering::SeqCst);
        }
        response
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

#[async_trait]
impl SessionQuorumRosterIngress for CommitThenLoseConsumerResponse {
    fn expected_roster_attestation_trust_root_identity(
        &self,
    ) -> Option<RosterAttestationTrustRootIdentityV1> {
        self.roster_ingress
            .as_ref()
            .and_then(|ingress| ingress.expected_roster_attestation_trust_root_identity())
    }

    fn prepare_compact_admission_provenance_input(
        &self,
        authorization: &SessionConsumerRosterAuthorization,
        request: &SessionConsumerRequest,
        attestation: &RosterIngressAttestationV1,
        certificate_subject_identity_commitment: [u8; 32],
    ) -> Result<RosterCompactAdmissionProvenanceSigningInputV2, SessionConsumerRosterRejection>
    {
        self.roster_ingress
            .as_ref()
            .ok_or(SessionConsumerRosterRejection::Capability)?
            .prepare_compact_admission_provenance_input(
                authorization,
                request,
                attestation,
                certificate_subject_identity_commitment,
            )
    }

    fn prepare_compact_admission_provenance_input_for_profile(
        &self,
        profile: SessionConsumerRosterTransportProfile,
        authorization: &SessionConsumerRosterAuthorization,
        request: &SessionConsumerRequest,
        attestation: &RosterIngressAttestation,
        certificate_subject_identity_commitment: [u8; 32],
    ) -> Result<RosterCompactAdmissionProvenanceInput, SessionConsumerRosterRejection> {
        self.roster_ingress
            .as_ref()
            .ok_or(SessionConsumerRosterRejection::Capability)?
            .prepare_compact_admission_provenance_input_for_profile(
                profile,
                authorization,
                request,
                attestation,
                certificate_subject_identity_commitment,
            )
    }

    async fn execute_roster_ingress(
        &self,
        authorization: &SessionConsumerRosterAuthorization,
        request: SessionConsumerRequest,
        attestation: RosterIngressAttestationV1,
        admission_provenance: Option<
            opc_session_store::fenced_mutation_roster::RosterCompactAdmissionProvenanceV2,
        >,
    ) -> SessionConsumerResponse {
        let admission = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterPollAdmit { .. }
        );
        let terminal = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterTerminalize { .. }
        );
        #[cfg(feature = "test-control")]
        let terminal_status = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterTerminalStatus { .. }
        );
        if admission {
            self.roster_admission_calls.fetch_add(1, Ordering::SeqCst);
        }
        if terminal {
            self.roster_terminal_calls.fetch_add(1, Ordering::SeqCst);
        }
        #[cfg(feature = "test-control")]
        if terminal_status {
            self.roster_terminal_status_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        let roster_ingress_started = Instant::now();
        let response = self
            .roster_ingress
            .as_ref()
            .expect("only roster wrappers expose the protected ingress")
            .execute_roster_ingress(authorization, request, attestation, admission_provenance)
            .await;
        let admission_recorded = matches!(
            &response,
            SessionConsumerResponse::FencedMutationRosterPollAdmit(
                opc_session_store::consumer::SessionConsumerRosterAdmissionMutationResponse::Recorded(_)
            )
        );
        let terminal_recorded = matches!(
            &response,
            SessionConsumerResponse::FencedMutationRosterTerminalize(
                opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::Recorded(_)
            )
        );
        if admission_recorded {
            self.roster_admission_recorded_responses
                .fetch_add(1, Ordering::SeqCst);
        }
        if terminal_recorded {
            self.roster_terminal_recorded_responses
                .fetch_add(1, Ordering::SeqCst);
        }
        if terminal {
            self.roster_terminal_response_completions
                .fetch_add(1, Ordering::SeqCst);
            self.roster_terminal_response_elapsed_millis.store(
                u64::try_from(roster_ingress_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            match &response {
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::OutcomeUnknown,
                ) => {
                    self.roster_terminal_outcome_unknown_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::NotTransmitted,
                ) => {
                    self.roster_terminal_not_transmitted_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::Rejected(_),
                ) => {
                    self.roster_terminal_rejected_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        #[cfg(feature = "test-control")]
        if terminal_status {
            self.roster_terminal_status_response_elapsed_millis.store(
                u64::try_from(roster_ingress_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            match &response {
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Recorded(_),
                ) => {
                    self.roster_terminal_status_recorded_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::RecoveryRequired,
                    ),
                ) => {
                    self.roster_terminal_status_recovery_required_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::Unavailable,
                    ),
                ) => {
                    self.roster_terminal_status_unavailable_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::Authority,
                    ),
                ) => {
                    self.roster_terminal_status_authority_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(_),
                ) => {
                    self.roster_terminal_status_other_rejected_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        if admission
            && admission_recorded
            && self
                .lose_roster_admission
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.roster_admission_committed.notify_waiters();
            std::future::pending::<SessionConsumerResponse>().await;
        }
        if terminal
            && terminal_recorded
            && self
                .lose_roster_terminal
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.roster_terminal_committed.notify_waiters();
            std::future::pending::<SessionConsumerResponse>().await;
        }
        response
    }

    async fn execute_roster_ingress_for_profile(
        &self,
        profile: SessionConsumerRosterTransportProfile,
        authorization: &SessionConsumerRosterAuthorization,
        request: SessionConsumerRequest,
        attestation: RosterIngressAttestation,
        admission_provenance: Option<RosterCompactAdmissionProvenance>,
    ) -> SessionConsumerResponse {
        if let Some(response) = self.publication_reads.intercept(&request).await {
            return response;
        }
        let admission = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterPollAdmit { .. }
        );
        let terminal = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterTerminalize { .. }
        );
        #[cfg(feature = "test-control")]
        let terminal_status = matches!(
            request.operation(),
            SessionConsumerOperation::FencedMutationRosterTerminalStatus { .. }
        );
        if admission {
            self.roster_admission_calls.fetch_add(1, Ordering::SeqCst);
        }
        if terminal {
            self.roster_terminal_calls.fetch_add(1, Ordering::SeqCst);
        }
        #[cfg(feature = "test-control")]
        if terminal_status {
            self.roster_terminal_status_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        if admission {
            if let Some(delay) = &self.admission_delay {
                delay.entered.notify_one();
                delay.release.notified().await;
            }
        }
        let roster_ingress_started = Instant::now();
        let response = self
            .roster_ingress
            .as_ref()
            .expect("only roster wrappers expose the protected ingress")
            .execute_roster_ingress_for_profile(
                profile,
                authorization,
                request,
                attestation,
                admission_provenance,
            )
            .await;
        if admission {
            if let Some(delay) = &self.admission_delay {
                delay.rejected.store(
                    matches!(
                        &response,
                        SessionConsumerResponse::FencedMutationRosterPollAdmit(
                            opc_session_store::consumer::SessionConsumerRosterAdmissionMutationResponse::Rejected(
                                SessionConsumerRosterRejection::Authority
                            )
                        )
                    ),
                    Ordering::SeqCst,
                );
                delay.completed.notify_one();
            }
        }
        let admission_recorded = matches!(
            &response,
            SessionConsumerResponse::FencedMutationRosterPollAdmit(
                opc_session_store::consumer::SessionConsumerRosterAdmissionMutationResponse::Recorded(_)
            )
        );
        let terminal_recorded = matches!(
            &response,
            SessionConsumerResponse::FencedMutationRosterTerminalize(
                opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::Recorded(_)
            )
        );
        if admission_recorded {
            self.roster_admission_recorded_responses
                .fetch_add(1, Ordering::SeqCst);
        }
        if terminal_recorded {
            self.roster_terminal_recorded_responses
                .fetch_add(1, Ordering::SeqCst);
        }
        if terminal {
            self.roster_terminal_response_completions
                .fetch_add(1, Ordering::SeqCst);
            self.roster_terminal_response_elapsed_millis.store(
                u64::try_from(roster_ingress_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            match &response {
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::OutcomeUnknown,
                ) => {
                    self.roster_terminal_outcome_unknown_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::NotTransmitted,
                ) => {
                    self.roster_terminal_not_transmitted_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalize(
                    opc_session_store::consumer::SessionConsumerRosterTerminalMutationResponse::Rejected(_),
                ) => {
                    self.roster_terminal_rejected_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        #[cfg(feature = "test-control")]
        if terminal_status {
            self.roster_terminal_status_response_elapsed_millis.store(
                u64::try_from(roster_ingress_started.elapsed().as_millis()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
            match &response {
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Recorded(_),
                ) => {
                    self.roster_terminal_status_recorded_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::RecoveryRequired,
                    ),
                ) => {
                    self.roster_terminal_status_recovery_required_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::Unavailable,
                    ),
                ) => {
                    self.roster_terminal_status_unavailable_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(
                        SessionConsumerRosterRejection::Authority,
                    ),
                ) => {
                    self.roster_terminal_status_authority_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                SessionConsumerResponse::FencedMutationRosterTerminalStatus(
                    opc_session_store::consumer::SessionConsumerRosterTerminalReadResponse::Rejected(_),
                ) => {
                    self.roster_terminal_status_other_rejected_responses
                        .fetch_add(1, Ordering::SeqCst);
                }
                _ => {}
            }
        }
        if admission
            && admission_recorded
            && self
                .lose_roster_admission
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.roster_admission_committed.notify_waiters();
            std::future::pending::<SessionConsumerResponse>().await;
        }
        if terminal
            && terminal_recorded
            && self
                .lose_roster_terminal
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            self.roster_terminal_committed.notify_waiters();
            std::future::pending::<SessionConsumerResponse>().await;
        }
        response
    }
}

/// Records only wire operations while delegating every authority and physical
/// transition decision to the concrete consensus consumer service.
struct CountingFencedConsumerOperations {
    inner: Arc<dyn SessionQuorumConsumer>,
    capability_calls: AtomicUsize,
    transition_calls: AtomicUsize,
    // Zero means no completed transition has been observed.
    transition_elapsed_us: AtomicU64,
    status_calls: AtomicUsize,
}

impl CountingFencedConsumerOperations {
    fn new(inner: Arc<dyn SessionQuorumConsumer>) -> Self {
        Self {
            inner,
            capability_calls: AtomicUsize::new(0),
            transition_calls: AtomicUsize::new(0),
            transition_elapsed_us: AtomicU64::new(0),
            status_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl SessionQuorumConsumer for CountingFencedConsumerOperations {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        let transition_started = matches!(
            request.operation(),
            SessionConsumerOperation::FencedTransition { .. }
        )
        .then(Instant::now);
        match request.operation() {
            SessionConsumerOperation::FencedTransitionCapability => {
                self.capability_calls.fetch_add(1, Ordering::SeqCst);
            }
            SessionConsumerOperation::FencedTransition { .. } => {
                self.transition_calls.fetch_add(1, Ordering::SeqCst);
            }
            SessionConsumerOperation::FencedTransitionStatus { .. } => {
                self.status_calls.fetch_add(1, Ordering::SeqCst);
            }
            _ => {}
        }
        let response = self.inner.execute(identity, request).await;
        if let Some(started) = transition_started {
            self.transition_elapsed_us.store(
                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
                Ordering::SeqCst,
            );
        }
        response
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

#[derive(Default)]
struct CountingConsumer {
    calls: AtomicUsize,
    v2_calls: AtomicUsize,
}

struct HandshakeOnlySessionQuorumRosterIngress {
    expected_root_identity: RosterAttestationTrustRootIdentityV1,
    calls: AtomicUsize,
}

impl HandshakeOnlySessionQuorumRosterIngress {
    fn new(expected_root_identity: RosterAttestationTrustRootIdentityV1) -> Self {
        Self {
            expected_root_identity,
            calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SessionQuorumRosterIngress for HandshakeOnlySessionQuorumRosterIngress {
    fn expected_roster_attestation_trust_root_identity(
        &self,
    ) -> Option<RosterAttestationTrustRootIdentityV1> {
        Some(self.expected_root_identity)
    }

    async fn execute_roster_ingress(
        &self,
        _authorization: &SessionConsumerRosterAuthorization,
        _request: SessionConsumerRequest,
        _attestation: RosterIngressAttestationV1,
        _admission_provenance: Option<
            opc_session_store::fenced_mutation_roster::RosterCompactAdmissionProvenanceV2,
        >,
    ) -> SessionConsumerResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        SessionConsumerResponse::Rejected(SessionConsumerRejection::Unavailable)
    }
}

#[derive(Default)]
struct HangingConsumer {
    calls: AtomicUsize,
    calls_changed: tokio::sync::watch::Sender<()>,
}

#[async_trait]
impl SessionQuorumConsumer for HangingConsumer {
    async fn execute(
        &self,
        _identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.calls_changed.send_replace(());
        if matches!(request.operation(), SessionConsumerOperation::Watch { .. }) {
            SessionConsumerResponse::WatchOpened
        } else {
            std::future::pending().await
        }
    }

    async fn watch(
        &self,
        _identity: &SessionConsumerAuthorization,
        _scope: SessionConsumerScope,
        _start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        Ok(Box::pin(futures_util::stream::pending()))
    }
}

struct HangingV2Consumer {
    v2_calls: AtomicUsize,
    v2_call_started: tokio::sync::Notify,
}

impl HangingV2Consumer {
    fn new() -> Self {
        Self {
            v2_calls: AtomicUsize::new(0),
            v2_call_started: tokio::sync::Notify::new(),
        }
    }
}

#[async_trait]
impl SessionQuorumConsumer for HangingV2Consumer {
    async fn execute(
        &self,
        _authorization: &SessionConsumerAuthorization,
        _request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        SessionConsumerResponse::Capabilities(BackendCapabilities::all_enabled())
    }

    async fn execute_v2(
        &self,
        _authorization: &SessionConsumerAuthorization,
        _request: SessionConsumerV2Request,
    ) -> SessionConsumerV2Response {
        self.v2_calls.fetch_add(1, Ordering::SeqCst);
        self.v2_call_started.notify_waiters();
        std::future::pending().await
    }

    async fn watch(
        &self,
        _identity: &SessionConsumerAuthorization,
        _scope: SessionConsumerScope,
        _start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        Err(SessionConsumerRejection::Unavailable)
    }
}

#[async_trait]
impl SessionQuorumConsumer for CountingConsumer {
    async fn execute(
        &self,
        _identity: &SessionConsumerAuthorization,
        _request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        self.calls.fetch_add(1, Ordering::SeqCst);
        SessionConsumerResponse::Capabilities(BackendCapabilities::all_enabled())
    }

    async fn execute_v2(
        &self,
        _identity: &SessionConsumerAuthorization,
        request: SessionConsumerV2Request,
    ) -> SessionConsumerV2Response {
        self.v2_calls.fetch_add(1, Ordering::SeqCst);
        match request.operation() {
            SessionConsumerV2Operation::FencedTransitionV2Capability => {
                SessionConsumerV2Response::FencedTransitionV2Capability(Ok(
                    FencedTransitionV2Capability::V2,
                ))
            }
            _ => SessionConsumerV2Response::Rejected(SessionConsumerRejection::MalformedRequest),
        }
    }

    async fn watch(
        &self,
        _identity: &SessionConsumerAuthorization,
        _scope: SessionConsumerScope,
        _start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        Err(SessionConsumerRejection::Unavailable)
    }
}

async fn authorizer_from_admitted_store(
    client_spiffe: &str,
    server_spiffe: &str,
) -> (
    SessionConsumerAuthorizer,
    SessionConsumerScope,
    SessionConsumerVoterAuthority,
) {
    let (_snapshots, store, scope, voter_authority, authorizer) =
        admitted_store_and_authorizer([client_spiffe.to_owned()], server_spiffe).await;
    // The authorizer contains the store-issued scope and member exclusion set;
    // it remains valid after this short-lived fixture store is dropped.
    drop(store);
    (authorizer, scope, voter_authority)
}

async fn three_voter_authorizer(
    store: &ConsensusSessionStore,
    client_spiffe: &str,
) -> SessionConsumerAuthorizer {
    let manifest = store
        .consumer_authorization_manifest([three_voter_authorization_grant(client_spiffe)])
        .await
        .unwrap_or_else(|error| {
            panic!(
                "three-voter consumer manifest: {error:?}; status={:?}; diagnostics={:?}",
                store.status(),
                store.diagnostic_snapshot(),
            )
        });
    SessionConsumerAuthorizer::try_new(manifest).expect("three-voter consumer authorizer")
}

fn three_voter_authorization_grant(client_spiffe: &str) -> SessionConsumerAuthorizationGrant {
    SessionConsumerAuthorizationGrant::try_new(
        SpiffeId::new(client_spiffe).expect("three-voter client SPIFFE"),
        [SessionConsumerTenantNfScope::new(
            TenantId::new("consumer-test").expect("tenant"),
            NetworkFunctionKind::smf(),
        )],
    )
    .expect("three-voter explicit consumer grant")
}

#[cfg(feature = "test-control")]
async fn three_voter_authorizer_after_full_restart(
    fleet: &ThreeVoterConsumerFleet,
    voter: usize,
    client_spiffe: &str,
    minimum_term: u64,
) -> SessionConsumerAuthorizer {
    fleet
        .wait_for_admitted_quorum_leader(&[0, 1, 2], minimum_term)
        .await;
    let store = &fleet.stores[voter];
    let attempts = AtomicUsize::new(0);
    let manifest = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
        let mut backoff = Duration::from_millis(20);
        loop {
            attempts.fetch_add(1, Ordering::SeqCst);
            match store
                .consumer_authorization_manifest([three_voter_authorization_grant(client_spiffe)])
                .await
            {
                Ok(manifest) => return manifest,
                Err(StoreError::BackendUnavailable(_)) => {
                    let (engines_running, durable_progress) =
                        fleet.process_loss_durable_progress_diagnostic_for_test();
                    assert!(
                        engines_running,
                        "post-restart application-authority readiness requires running engines; durable_progress={durable_progress}"
                    );
                    // Manifest construction is read-only. Exponential backoff
                    // bounds exact-authority probes and cannot replay a roster
                    // mutation or create a consensus-proposal storm.
                    tokio::time::sleep(backoff).await;
                    backoff = backoff
                        .saturating_mul(2)
                        .min(Duration::from_millis(250));
                }
                Err(error) => panic!(
                    "post-restart three-voter consumer manifest failed conclusively: {error:?}; status={:?}; diagnostics={:?}",
                    store.status(),
                    store.diagnostic_snapshot(),
                ),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        let (_, durable_progress) = fleet.process_loss_durable_progress_diagnostic_for_test();
        panic!(
            "post-restart three-voter consumer manifest did not become ready after {} bounded read-only attempts; status={:?}; diagnostics={:?}; durable_progress={durable_progress}",
            attempts.load(Ordering::SeqCst),
            store.status(),
            store.diagnostic_snapshot(),
        )
    });
    SessionConsumerAuthorizer::try_new(manifest)
        .expect("post-restart three-voter consumer authorizer")
}

async fn three_voter_authorizer_for_tenants(
    store: &ConsensusSessionStore,
    grants: impl IntoIterator<Item = (String, TenantId)>,
) -> SessionConsumerAuthorizer {
    let manifest = store
        .consumer_authorization_manifest(grants.into_iter().map(|(identity, tenant)| {
            SessionConsumerAuthorizationGrant::try_new(
                SpiffeId::new(identity).expect("three-voter multi-tenant client SPIFFE"),
                [SessionConsumerTenantNfScope::new(
                    tenant,
                    NetworkFunctionKind::smf(),
                )],
            )
            .expect("three-voter explicit multi-tenant consumer grant")
        }))
        .await
        .expect("three-voter multi-tenant consumer manifest");
    SessionConsumerAuthorizer::try_new(manifest)
        .expect("three-voter multi-tenant consumer authorizer")
}

async fn admitted_store_and_authorizer(
    client_spiffes: impl IntoIterator<Item = String>,
    server_spiffe: &str,
) -> (
    tempfile::TempDir,
    ConsensusSessionStore,
    SessionConsumerScope,
    SessionConsumerVoterAuthority,
    SessionConsumerAuthorizer,
) {
    let snapshots = tempfile::tempdir().expect("snapshot directory");
    let replica_id = ReplicaId::new("stateless-consumer-authorizer-test").expect("replica ID");
    let descriptor = QuorumReplicaDescriptor::new(
        replica_id.clone(),
        ReplicaEndpoint::new("consumer-authorizer.test.invalid", 7443).expect("endpoint"),
        ReplicaTlsIdentity::new(server_spiffe).expect("member TLS identity"),
        ReplicaFailureDomain::new("consumer-authorizer-zone").expect("failure domain"),
        ReplicaBackingIdentity::new("consumer-authorizer-disk").expect("backing identity"),
    );
    let cluster =
        ConsensusClusterId::new("stateless-consumer-authorizer-test").expect("cluster ID");
    let epoch = ConsensusConfigurationEpoch::new(1).expect("configuration epoch");
    let configuration =
        derive_configuration_id(cluster, epoch, &[descriptor.configuration_fingerprint()]);
    let topology = ValidatedQuorumTopology::try_new_consensus_lab_singleton(
        replica_id,
        vec![descriptor],
        SessionConsensusIdentity::new(cluster, configuration, epoch),
    )
    .expect("singleton topology");
    let voter_authority = topology
        .session_consumer_roster()
        .expect("consumer roster")
        .voter(topology.local_consensus_node_id().expect("local node ID"))
        .expect("local voter authority");
    let store = ConsensusSessionStore::open(
        topology,
        SqliteSessionBackend::open(snapshots.path().join("sessions.sqlite"))
            .expect("file-backed SQLite backend"),
        snapshots.path(),
        Default::default(),
    )
    .await
    .expect("open store");
    store.initialize_cluster().await.expect("initialize store");
    let grants = client_spiffes
        .into_iter()
        .map(|identity| {
            SessionConsumerAuthorizationGrant::try_new(
                SpiffeId::new(identity).expect("client SPIFFE"),
                [SessionConsumerTenantNfScope::new(
                    TenantId::new("consumer-test").expect("tenant"),
                    NetworkFunctionKind::smf(),
                )],
            )
            .expect("explicit consumer grant")
        })
        .collect::<Vec<_>>();
    let manifest = store
        .consumer_authorization_manifest(grants)
        .await
        .expect("admitted consumer manifest");
    let scope = manifest.scope();
    let authorizer = SessionConsumerAuthorizer::try_new(manifest).expect("consumer authorizer");
    (snapshots, store, scope, voter_authority, authorizer)
}

fn spiffe(suffix: &str) -> String {
    format!("spiffe://test.example/tenant/test/ns/default/sa/session/nf/consumer/instance/{suffix}")
}

fn tenant_spiffe(tenant: &str, suffix: &str) -> String {
    format!(
        "spiffe://test.example/tenant/{tenant}/ns/default/sa/session/nf/consumer/instance/{suffix}"
    )
}

fn consumer_client(
    pki: &TestPki,
    address: SocketAddr,
    _server_spiffe: &str,
    client_spiffe: &str,
    voter_authority: SessionConsumerVoterAuthority,
) -> StatelessSessionConsumerClient {
    StatelessSessionConsumerClient::new(
        address,
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        voter_authority,
        pki.client_config(client_spiffe),
    )
}

async fn read_json_frame<R>(reader: &mut R) -> serde_json::Value
where
    R: AsyncRead + Unpin,
{
    let mut length = [0_u8; 4];
    reader
        .read_exact(&mut length)
        .await
        .expect("read JSON frame length");
    let mut payload = vec![
        0_u8;
        usize::try_from(u32::from_be_bytes(length))
            .expect("JSON frame length fits usize")
    ];
    reader
        .read_exact(&mut payload)
        .await
        .expect("read JSON frame payload");
    serde_json::from_slice(&payload).expect("decode JSON frame")
}

async fn accept_v2_tls(
    listener: &TcpListener,
    authenticated: &AuthenticatedServerConfig,
) -> tokio_rustls::server::TlsStream<tokio::net::TcpStream> {
    let (tcp, _) = listener.accept().await.expect("accept V2 TLS socket");
    let mut config = authenticated.rustls_config().as_ref().clone();
    config.alpn_protocols = vec![SESSION_QUORUM_CONSUMER_V2_ALPN.to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
        .accept(tcp)
        .await
        .expect("complete V2 mTLS")
}

async fn v2_mutation_request(
    scope: SessionConsumerScope,
    nonce: u8,
    owner: &str,
) -> (
    SessionConsumerV2Request,
    opc_session_store::FencedTransitionV2RequestId,
) {
    let timestamp = time::OffsetDateTime::now_utc();
    let lease: LeaseGuard = serde_json::from_value(serde_json::json!({
        "key": test_key(),
        "owner": OwnerId::new(owner).expect("owner"),
        "fence": FenceToken::new(1),
        "acquired_at": Timestamp::from_offset_datetime(timestamp),
        "expires_at": Timestamp::from_offset_datetime(timestamp + time::Duration::minutes(1)),
        "credential_id": 1,
    }))
    .expect("public lease wire shape");
    let transition = FencedTransitionV2Request::new(
        FencedTransitionV2HistoryEpoch::new(1).expect("nonzero history epoch"),
        FencedTransitionV2CallerNonce::from_bytes([nonce; 16]),
        FencedTransitionLease::renew(lease, Duration::from_secs(30)).expect("renew request"),
        FencedTransitionMutation::delete(Generation::new(1)),
    )
    .expect("self-authenticating V2 transition");
    let request_id = transition.request_id();
    (
        SessionConsumerV2Request::new(
            scope,
            SessionConsumerV2Operation::FencedTransitionV2 {
                request: Box::new(transition),
            },
        ),
        request_id,
    )
}

fn protected_roster_persistent_client(
    pki: &TestPki,
    address: SocketAddr,
    server_spiffe: &str,
    client_spiffe: &str,
    voter_authority: SessionConsumerVoterAuthority,
) -> PersistentSessionConsumerClient {
    PersistentSessionConsumerClient::try_from_fenced_mutation_roster_stateless(
        consumer_client(pki, address, server_spiffe, client_spiffe, voter_authority),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("protected-roster persistent consumer")
}

fn protected_roster_v2_persistent_client(
    pki: &TestPki,
    address: SocketAddr,
    server_spiffe: &str,
    client_spiffe: &str,
    voter_authority: SessionConsumerVoterAuthority,
) -> PersistentSessionConsumerClient {
    PersistentSessionConsumerClient::try_from_fenced_mutation_roster_v2_stateless(
        consumer_client(pki, address, server_spiffe, client_spiffe, voter_authority),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("V2 protected-roster persistent consumer")
}

fn test_key() -> SessionKey {
    SessionKey {
        tenant: TenantId::new("consumer-test").expect("tenant"),
        nf_kind: NetworkFunctionKind::smf(),
        key_type: SessionKeyType::PduSession,
        stable_id: Bytes::from_static(b"opaque-session-reference")
            .try_into()
            .expect("stable ID"),
    }
}

fn tenant_test_key(tenant: TenantId) -> SessionKey {
    SessionKey {
        tenant,
        nf_kind: NetworkFunctionKind::smf(),
        key_type: SessionKeyType::PduSession,
        stable_id: Bytes::from_static(b"opaque-session-reference")
            .try_into()
            .expect("stable ID"),
    }
}

struct CountingKeyProvider {
    inner: MemoryKeyProvider,
    calls: AtomicUsize,
}

impl CountingKeyProvider {
    fn with_active_session_key() -> Arc<Self> {
        Self::with_active_session_key_for_tenant(
            TenantId::new("consumer-test").expect("test tenant"),
            "consumer-v2-test-key",
        )
    }

    fn with_active_session_key_for_tenant(tenant: TenantId, key_id: &str) -> Arc<Self> {
        let provider = Arc::new(Self {
            inner: MemoryKeyProvider::new(),
            calls: AtomicUsize::new(0),
        });
        provider
            .inner
            .insert_active_key(
                KeyId::new(key_id).expect("test key ID"),
                KeyPurpose::Session,
                tenant,
                Zeroizing::new([0x61; AES_256_GCM_SIV_KEY_LEN]),
            )
            .expect("install test key");
        provider
    }

    fn empty() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryKeyProvider::new(),
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl KeyProvider for CountingKeyProvider {
    async fn get_active_key(
        &self,
        purpose: KeyPurpose,
        tenant: &TenantId,
    ) -> Result<KeyHandle, opc_key::KeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_active_key(purpose, tenant).await
    }

    async fn get_key_by_id(&self, key_id: &KeyId) -> Result<KeyHandle, opc_key::KeyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_key_by_id(key_id).await
    }

    async fn rotate_key(
        &self,
        purpose: KeyPurpose,
        tenant: &TenantId,
    ) -> Result<KeyId, opc_key::KeyError> {
        self.inner.rotate_key(purpose, tenant).await
    }
}

#[cfg(feature = "test-control")]
struct CountingRemoteSealProvider {
    inner: Arc<MemoryRemoteSealProvider>,
    seal_calls: AtomicUsize,
    unseal_calls: AtomicUsize,
}

#[cfg(feature = "test-control")]
impl CountingRemoteSealProvider {
    fn new(inner: Arc<MemoryRemoteSealProvider>) -> Self {
        Self {
            inner,
            seal_calls: AtomicUsize::new(0),
            unseal_calls: AtomicUsize::new(0),
        }
    }

    fn call_counts(&self) -> (usize, usize) {
        (
            self.seal_calls.load(Ordering::SeqCst),
            self.unseal_calls.load(Ordering::SeqCst),
        )
    }
}

#[cfg(feature = "test-control")]
#[async_trait]
impl RemoteSealProvider for CountingRemoteSealProvider {
    async fn seal(
        &self,
        aad: &EnvelopeAad,
        plaintext: &[u8],
    ) -> Result<EncryptedPayload, KeyError> {
        self.seal_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.seal(aad, plaintext).await
    }

    async fn unseal(
        &self,
        key_id: &KeyId,
        aad: &EnvelopeAad,
        ciphertext_and_tag: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.unseal_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.unseal(key_id, aad, ciphertext_and_tag).await
    }
}

/// For one successful physical transition, retain only the protected request
/// shape and deliberately replace the confirmed response with ambiguity.
struct OneShotOutcomeUnknownConsumer {
    inner: Arc<dyn SessionQuorumConsumer>,
    armed: AtomicBool,
    physical_payload_encoding: Mutex<Option<SessionPayloadEncoding>>,
    physical_payload_is_logical: AtomicBool,
}

impl OneShotOutcomeUnknownConsumer {
    fn new(inner: Arc<dyn SessionQuorumConsumer>) -> Self {
        Self {
            inner,
            armed: AtomicBool::new(true),
            physical_payload_encoding: Mutex::new(None),
            physical_payload_is_logical: AtomicBool::new(false),
        }
    }

    fn physical_payload_encoding(&self) -> Option<SessionPayloadEncoding> {
        *self
            .physical_payload_encoding
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn physical_payload_is_logical(&self) -> bool {
        self.physical_payload_is_logical.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SessionQuorumConsumer for OneShotOutcomeUnknownConsumer {
    async fn execute(
        &self,
        identity: &SessionConsumerAuthorization,
        request: SessionConsumerRequest,
    ) -> SessionConsumerResponse {
        let physical_evidence = match request.operation() {
            SessionConsumerOperation::FencedTransition { request } => {
                request.mutation().record().map(|record| {
                    (
                        record.payload.encoding(),
                        record.payload.as_bytes() == [0xa1],
                    )
                })
            }
            _ => None,
        };
        let request_id = request.request_id();
        let response = self.inner.execute(identity, request).await;
        if let Some((encoding, is_logical)) = physical_evidence {
            *self
                .physical_payload_encoding
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(encoding);
            self.physical_payload_is_logical
                .store(is_logical, Ordering::SeqCst);
            if matches!(response, SessionConsumerResponse::FencedTransition(Ok(_)))
                && self
                    .armed
                    .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return SessionConsumerResponse::OutcomeUnknown(
                    SessionConsumerOutcomeUnknown::Mutation { request_id },
                );
            }
        }
        response
    }

    async fn watch(
        &self,
        identity: &SessionConsumerAuthorization,
        scope: SessionConsumerScope,
        start_sequence: u64,
    ) -> Result<
        BoxStream<'static, Result<SessionConsumerChange, SessionConsumerStoreError>>,
        SessionConsumerRejection,
    > {
        self.inner.watch(identity, scope, start_sequence).await
    }
}

#[derive(Clone, Copy)]
enum FencedConsumerClientKind {
    Stateless,
    Persistent,
}

struct FencedConsumerClientHandle {
    backend: Arc<dyn SessionBackend>,
    persistent: Option<PersistentSessionConsumerClient>,
}

impl FencedConsumerClientHandle {
    async fn shutdown(self) {
        if let Some(client) = self.persistent {
            let _ = client.shutdown().await;
        }
    }
}

fn fenced_consumer_backend(
    kind: FencedConsumerClientKind,
    pki: &TestPki,
    address: SocketAddr,
    server_spiffe: &str,
    client_spiffe: &str,
    voter_authority: SessionConsumerVoterAuthority,
) -> FencedConsumerClientHandle {
    let stateless = consumer_client(pki, address, server_spiffe, client_spiffe, voter_authority);
    match kind {
        FencedConsumerClientKind::Stateless => FencedConsumerClientHandle {
            backend: Arc::new(
                SessionConsumerFencedTransitionBackend::stateless(stateless)
                    .expect("stateless fenced-transition adapter"),
            ),
            persistent: None,
        },
        FencedConsumerClientKind::Persistent => {
            let persistent = PersistentSessionConsumerClient::try_from_stateless(
                stateless,
                PersistentSessionConsumerConfig::default(),
            )
            .expect("persistent fenced-transition client");
            FencedConsumerClientHandle {
                backend: Arc::new(
                    SessionConsumerFencedTransitionBackend::persistent(persistent.clone())
                        .expect("persistent fenced-transition adapter"),
                ),
                persistent: Some(persistent),
            }
        }
    }
}

fn fenced_create_request(payload: u8) -> FencedTransitionRequest {
    fenced_create_request_with_identity(payload, [0x71; 16], b"opaque-session-reference")
}

fn fenced_create_request_with_identity(
    payload: u8,
    request_id: [u8; 16],
    stable_id: &'static [u8],
) -> FencedTransitionRequest {
    let mut key = test_key();
    key.stable_id = Bytes::from_static(stable_id)
        .try_into()
        .expect("test stable ID");
    let owner = OwnerId::new("x").expect("test owner");
    let lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        Duration::from_secs(30),
    )
    .expect("test acquire lease");
    FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes(request_id),
        lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key,
            generation: Generation::new(1),
            owner,
            fence: lease.committed_fence().expect("committed fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("x"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([payload]),
        }),
    )
    .expect("test create request")
}

async fn test_lease() -> opc_session_store::LeaseGuard {
    let backend = SqliteSessionBackend::in_memory().expect("test lease backend");
    backend
        .acquire(
            &test_key(),
            OwnerId::new("consumer-test-owner").expect("owner"),
            Duration::from_secs(30),
        )
        .await
        .expect("test lease")
}

async fn raw_authenticated_consumer_connection(
    pki: &TestPki,
    address: SocketAddr,
    client_spiffe: &str,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let handshake = pki
        .client_config(client_spiffe)
        .begin_handshake()
        .expect("raw test TLS handshake material");
    let mut config = handshake.rustls_config().as_ref().clone();
    config.alpn_protocols = vec![SESSION_QUORUM_CONSUMER_ALPN.to_vec()];
    let tcp = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect raw consumer TLS socket");
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            rustls_pki_types::ServerName::IpAddress(address.ip().into()),
            tcp,
        )
        .await
        .expect("complete raw consumer mTLS")
}

async fn counting_tcp_proxy(
    upstream: SocketAddr,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind counting proxy");
    let address = listener.local_addr().expect("counting proxy address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let task = {
        let accepted = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (mut downstream, _) = listener.accept().await.expect("accept consumer TCP");
                accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut upstream_stream) = tokio::net::TcpStream::connect(upstream).await
                    else {
                        return;
                    };
                    let _ =
                        tokio::io::copy_bidirectional(&mut downstream, &mut upstream_stream).await;
                });
            }
        })
    };
    (address, accepted, task)
}

async fn wait_for_dispatches(service: &HangingConsumer, expected: usize) {
    let mut calls = service.calls_changed.subscribe();
    tokio::time::timeout(
        Duration::from_secs(2),
        calls.wait_for(|()| service.calls.load(Ordering::SeqCst) >= expected),
    )
    .await
    .expect("bounded fixture observes authenticated dispatches")
    .expect("fixture retains its dispatch publisher");
}

#[test]
fn production_default_features_expose_a_dedicated_stateless_consumer_boundary() {
    let _ = std::any::TypeId::of::<StatelessSessionConsumerClient>();
    let _ = std::any::TypeId::of::<SessionQuorumConsumerServer>();
    let _ = std::any::TypeId::of::<SessionConsumerAuthorizer>();
    assert_ne!(SESSION_QUORUM_CONSUMER_ALPN, b"opc-session-consensus/2");
    assert_ne!(SESSION_QUORUM_CONSUMER_ALPN, b"opc-session-net/5");
}

#[test]
fn stateless_lease_response_payloads_remain_source_compatible_lease_guards() {
    fn assert_lease_payload(
        payload: Result<opc_session_store::LeaseGuard, SessionConsumerLeaseError>,
    ) {
        assert!(payload.is_err());
    }

    match SessionConsumerResponse::AcquireLease(Err(SessionConsumerLeaseError::Unavailable)) {
        SessionConsumerResponse::AcquireLease(payload) => assert_lease_payload(payload),
        _ => unreachable!("constructed acquire response"),
    }
    match SessionConsumerResponse::RenewLease(Err(SessionConsumerLeaseError::Unavailable)) {
        SessionConsumerResponse::RenewLease(payload) => assert_lease_payload(payload),
        _ => unreachable!("constructed renew response"),
    }
}

#[tokio::test]
async fn one_authenticated_consumer_call_uses_the_dedicated_alpn_without_replay() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let client_spiffe = spiffe("client");
    let service = Arc::new(CountingConsumer::default());
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start stateless consumer listener");
    let client = StatelessSessionConsumerClient::new(
        address,
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    );

    assert_eq!(
        client
            .capabilities()
            .await
            .expect("authenticated capability call"),
        transported_capabilities()
    );
    assert_eq!(
        service.calls.load(Ordering::SeqCst),
        1,
        "the client must send exactly one request and never replay it automatically"
    );

    let (_wrong_authorizer, _wrong_scope, wrong_voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &spiffe("wrong-scope-server")).await;
    let wrong_scope_client = StatelessSessionConsumerClient::new(
        address,
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        wrong_voter_authority,
        pki.client_config(&client_spiffe),
    );
    assert_eq!(
        wrong_scope_client.capabilities().await,
        Err(SessionConsumerClientError::AuthorityRevoked),
        "a topology-derived authority for another server must revoke before reaching the service"
    );
    assert_eq!(service.calls.load(Ordering::SeqCst), 1);
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn authenticated_v2_consumer_call_reaches_the_listener_on_its_dedicated_alpn() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("v2-server");
    let client_spiffe = spiffe("v2-client");
    let service = Arc::new(CountingConsumer::default());
    let (authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start stateless V2 consumer listener");
    let client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );

    let request = SessionConsumerV2Request::new(
        scope,
        SessionConsumerV2Operation::FencedTransitionV2Capability,
    );
    assert_eq!(
        client.execute_v2(&request).await,
        Ok(SessionConsumerV2Response::FencedTransitionV2Capability(Ok(
            FencedTransitionV2Capability::V2,
        ))),
        "the V2 client Hello and request reach the V2 listener lane"
    );
    assert_eq!(
        service.v2_calls.load(Ordering::SeqCst),
        1,
        "the V2 service method receives exactly one listener-dispatched request"
    );
    assert_eq!(
        service.calls.load(Ordering::SeqCst),
        0,
        "the V2 request never enters the V1 DTO service method"
    );
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn revision_five_v2_status_transports_a_retained_stale_fence_receipt() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("v2-status-error-server");
    let client_spiffe = spiffe("v2-status-error-client");
    let (_snapshots, store, scope, voter_authority, authorizer) =
        admitted_store_and_authorizer([client_spiffe.clone()], &server_spiffe).await;
    let (handle, address) = SessionQuorumConsumerServer::new(
        Arc::new(store.consumer_service()),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start revision-five consumer listener");
    let client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let timestamp = time::OffsetDateTime::now_utc();
    let absent_lease: LeaseGuard = serde_json::from_value(serde_json::json!({
        "key": test_key(),
        "owner": OwnerId::new("v2-status-error-owner").expect("owner"),
        "fence": FenceToken::new(1),
        "acquired_at": Timestamp::from_offset_datetime(timestamp),
        "expires_at": Timestamp::from_offset_datetime(timestamp + time::Duration::minutes(1)),
        "credential_id": 1,
    }))
    .expect("public lease wire shape");
    let transition = FencedTransitionV2Request::new(
        FencedTransitionV2HistoryEpoch::new(1).expect("nonzero history epoch"),
        FencedTransitionV2CallerNonce::from_bytes([0x78; 16]),
        FencedTransitionLease::renew(absent_lease, Duration::from_secs(30)).expect("renew request"),
        FencedTransitionMutation::delete(Generation::new(1)),
    )
    .expect("self-authenticating V2 transition");

    let request = SessionConsumerV2Request::new(
        scope,
        SessionConsumerV2Operation::FencedTransitionV2 {
            request: Box::new(transition),
        },
    );
    let request_id = request.request_id().expect("V2 mutation has full ID");
    let execute = client.execute_v2(&request).await;
    assert_eq!(
        execute,
        Err(PersistentSessionConsumerV2ExecuteError::OutcomeUnknown { request_id }),
        "the unbound execution error is recovered only through exact V2 status"
    );

    let SessionConsumerV2Operation::FencedTransitionV2 {
        request: original_transition,
    } = request.operation()
    else {
        panic!("retain the exact V2 mutation request")
    };
    let status = SessionConsumerV2Request::new(
        scope,
        SessionConsumerV2Operation::FencedTransitionV2Status {
            request: Box::new((**original_transition).clone()),
        },
    );
    assert_eq!(
        client.execute_v2(&status).await,
        Ok(SessionConsumerV2Response::FencedTransitionV2Status(Ok(
            SessionConsumerV2FencedTransitionStatus::Recorded(Box::new(Err(
                SessionConsumerV2FencedTransitionError::Store(
                    SessionConsumerStoreError::StaleFence,
                ),
            ))),
        )))
    );

    let mut malformed = serde_json::to_value(status).expect("status request encodes");
    let serde_json::Value::Object(fields) = &mut malformed else {
        panic!("V2 status envelope is an object");
    };
    fields.insert("request_id".into(), serde_json::Value::Null);
    let malformed: SessionConsumerV2Request =
        serde_json::from_value(malformed).expect("outer-ID mismatch decodes");
    assert_eq!(
        client.execute_v2(&malformed).await,
        Err(PersistentSessionConsumerV2ExecuteError::NotTransmitted {
            cause: SessionConsumerClientError::Protocol,
        }),
        "an outer full-ID mismatch remains rejected before dispatch"
    );
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn persistent_v2_setup_closes_retry_without_mutation_dispatch() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("v2-setup-close-server");
    let client_spiffe = spiffe("v2-setup-close-client");
    let (_authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind V2 setup-close listener");
    let address = listener.local_addr().expect("V2 setup-close address");
    let setups = Arc::new(AtomicUsize::new(0));
    let call_frames = Arc::new(AtomicUsize::new(0));
    let authenticated = pki.server_config(&server_spiffe);
    let peer = {
        let setups = Arc::clone(&setups);
        let call_frames = Arc::clone(&call_frames);
        tokio::spawn(async move {
            for _ in 0..2 {
                let mut tls = accept_v2_tls(&listener, &authenticated).await;
                let frame = read_json_frame(&mut tls).await;
                if frame["kind"] == "call" {
                    call_frames.fetch_add(1, Ordering::SeqCst);
                }
                assert_eq!(frame["kind"], "hello");
                setups.fetch_add(1, Ordering::SeqCst);
                // Drop before HelloAck: the client cannot establish a lane
                // or enqueue a mutation Call on this attempt.
            }
        })
    };
    let persistent = PersistentSessionConsumerClient::try_from_stateless(
        consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority,
        )
        .with_operation_timeout(Duration::from_secs(2)),
        PersistentSessionConsumerConfig::try_new(
            1,
            0,
            Duration::from_millis(250),
            1,
            Duration::from_millis(500),
            2,
            Duration::ZERO,
            Duration::from_secs(1),
        )
        .expect("two-attempt V2 config"),
    )
    .expect("persistent V2 client");
    let (request, _) = v2_mutation_request(scope, 0x79, "v2-setup-close-owner").await;

    assert_eq!(
        persistent.execute_v2(&request).await,
        Err(PersistentSessionConsumerV2ExecuteError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable,
        }),
        "TLS and Hello writes are setup only and remain retryable"
    );
    peer.await.expect("join setup-close peer");
    assert_eq!(
        setups.load(Ordering::SeqCst),
        2,
        "only the configured bounded setup retries are attempted"
    );
    assert_eq!(
        call_frames.load(Ordering::SeqCst),
        0,
        "no setup attempt dispatches a mutation Call"
    );
    persistent.shutdown().await;
}

#[tokio::test]
async fn persistent_v2_call_acceptance_then_close_is_exactly_outcome_unknown() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("v2-call-close-server");
    let client_spiffe = spiffe("v2-call-close-client");
    let (authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(HangingV2Consumer::new());
    let call_seen = service.v2_call_started.notified();
    tokio::pin!(call_seen);
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start V2 close-after-Call listener");
    let persistent = PersistentSessionConsumerClient::from_stateless(
        consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority,
        )
        .with_operation_timeout(Duration::from_secs(2)),
    )
    .expect("persistent V2 client");
    let (request, request_id) = v2_mutation_request(scope, 0x7a, "v2-call-close-owner").await;
    let execute = persistent.execute_v2(&request);
    tokio::pin!(execute);
    tokio::select! {
        result = &mut execute => panic!("Call completed before peer receipt: {result:?}"),
        _ = &mut call_seen => {},
    }
    handle.abort_and_wait().await;

    assert_eq!(
        execute.await,
        Err(PersistentSessionConsumerV2ExecuteError::OutcomeUnknown { request_id }),
        "a lower transport acceptance after Call retains the exact V2 ID"
    );
    assert_eq!(
        service.v2_calls.load(Ordering::SeqCst),
        1,
        "the complete mutation Call is dispatched exactly once"
    );
    persistent.shutdown().await;
}

#[tokio::test]
async fn stateless_serial_calls_authenticate_fresh_and_accumulate_setup_delay() {
    const CALLS: usize = 4;
    const SETUP_DELAY: Duration = Duration::from_millis(40);

    let pki = TestPki::new();
    let server_spiffe = spiffe("red-server");
    let client_spiffe = spiffe("red-client");
    let service = Arc::new(CountingConsumer::default());
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let (handle, upstream_address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start consumer listener");

    // Delay every end-to-end TLS connection before forwarding any handshake
    // byte. A completed capability response therefore proves that the counted
    // proxy connection completed the authenticated consumer setup.
    let proxy_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind deterministic setup-delay proxy");
    let proxy_address = proxy_listener.local_addr().expect("proxy address");
    let accepted_connections = Arc::new(AtomicUsize::new(0));
    let proxy_task = {
        let accepted_connections = Arc::clone(&accepted_connections);
        tokio::spawn(async move {
            loop {
                let (mut downstream, _) = proxy_listener.accept().await.expect("accept client");
                accepted_connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    tokio::time::sleep(SETUP_DELAY).await;
                    let Ok(mut upstream) = tokio::net::TcpStream::connect(upstream_address).await
                    else {
                        return;
                    };
                    let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                });
            }
        })
    };

    let client = consumer_client(
        &pki,
        proxy_address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let started_at = tokio::time::Instant::now();
    for _ in 0..CALLS {
        assert_eq!(client.capabilities().await, Ok(transported_capabilities()));
    }
    let elapsed = started_at.elapsed();

    assert!(
        elapsed >= SETUP_DELAY * u32::try_from(CALLS).expect("small call count"),
        "serial cold calls must accumulate the deterministic setup delay"
    );
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        CALLS,
        "the stateless client deliberately authenticates a fresh transport per call"
    );

    proxy_task.abort();
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn cloned_stateless_request_connections_fail_fast_at_the_shared_physical_cap() {
    const PHYSICAL_CAP: usize = 16;
    let pki = TestPki::new();
    let server_spiffe = spiffe("physical-request-server");
    let client_spiffe = spiffe("physical-request-client");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(HangingConsumer::default());
    let (handle, upstream) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_max_connections(64)
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start physical-cap listener");
    let (proxy, accepted, proxy_task) = counting_tcp_proxy(upstream).await;
    let client = consumer_client(&pki, proxy, &server_spiffe, &client_spiffe, voter_authority);

    let mut held = (0..PHYSICAL_CAP)
        .map(|_| {
            let clone = client.clone();
            tokio::spawn(async move { clone.capabilities().await })
        })
        .collect::<Vec<_>>();
    wait_for_dispatches(&service, PHYSICAL_CAP).await;
    assert_eq!(accepted.load(Ordering::SeqCst), PHYSICAL_CAP);
    assert_eq!(
        client.capabilities().await,
        Err(SessionConsumerClientError::Overloaded),
        "the seventeenth clone is rejected before resolve, TCP, or dispatch"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), PHYSICAL_CAP);
    assert_eq!(service.calls.load(Ordering::SeqCst), PHYSICAL_CAP);

    let released = held.pop().expect("one held caller");
    released.abort();
    assert!(
        released.await.is_err(),
        "cancelling a held connection completes"
    );
    let replacement = {
        let clone = client.clone();
        tokio::spawn(async move { clone.capabilities().await })
    };
    wait_for_dispatches(&service, PHYSICAL_CAP + 1).await;
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        PHYSICAL_CAP + 1,
        "releasing one cap slot admits one fresh authenticated TCP connection"
    );
    replacement.abort();
    let _ = replacement.await;
    for caller in held {
        caller.abort();
        let _ = caller.await;
    }
    proxy_task.abort();
    handle.abort_and_wait().await;
}

#[tokio::test]
#[allow(deprecated)]
async fn production_stateless_watch_is_denied_before_service_dispatch() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("physical-watch-server");
    let client_spiffe = spiffe("physical-watch-client");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(HangingConsumer::default());
    let (handle, upstream) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_max_connections(64)
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start physical-watch listener");
    let (proxy, accepted, proxy_task) = counting_tcp_proxy(upstream).await;
    let client = consumer_client(&pki, proxy, &server_spiffe, &client_spiffe, voter_authority);

    // The public consumer Watch cursor is global and therefore carries no
    // exact tenant authority. Reject it locally before opening a connection
    // until the protocol has an identity-and-scope-bound cursor. The physical
    // Watch-pool machinery is deliberately dormant.
    assert!(matches!(
        client.watch(0).await,
        Err(StoreError::CapabilityNotSupported(capability))
            if capability == "tenant_scoped_consumer_watch"
    ));
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    proxy_task.abort();
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn independent_stateless_constructors_do_not_share_physical_request_budgets() {
    const PHYSICAL_CAP: usize = 16;
    let pki = TestPki::new();
    let server_spiffe = spiffe("independent-physical-server");
    let client_spiffe = spiffe("independent-physical-client");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(HangingConsumer::default());
    let (handle, upstream) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_max_connections(64)
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start independent-budget listener");
    let (proxy, accepted, proxy_task) = counting_tcp_proxy(upstream).await;
    let first = consumer_client(
        &pki,
        proxy,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let second = consumer_client(&pki, proxy, &server_spiffe, &client_spiffe, voter_authority);

    let mut held = Vec::with_capacity(PHYSICAL_CAP * 2);
    for _ in 0..PHYSICAL_CAP {
        for client in [&first, &second] {
            let clone = client.clone();
            held.push(tokio::spawn(async move { clone.capabilities().await }));
            wait_for_dispatches(&service, held.len()).await;
        }
    }
    assert_eq!(accepted.load(Ordering::SeqCst), PHYSICAL_CAP * 2);
    assert_eq!(
        first.capabilities().await,
        Err(SessionConsumerClientError::Overloaded)
    );
    assert_eq!(
        second.capabilities().await,
        Err(SessionConsumerClientError::Overloaded)
    );
    assert_eq!(accepted.load(Ordering::SeqCst), PHYSICAL_CAP * 2);

    for caller in held.drain(..) {
        caller.abort();
        let _ = caller.await;
    }
    proxy_task.abort();
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn consumer_resolver_reconnects_the_same_client_after_endpoint_replacement() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("resolver-server");
    let client_spiffe = spiffe("resolver-client");
    let first_service = Arc::new(CountingConsumer::default());
    let (first_authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let (first_handle, first_address) = SessionQuorumConsumerServer::new(
        first_service.clone(),
        pki.server_config(&server_spiffe),
        first_authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start first consumer listener");

    let resolved_address = Arc::new(RwLock::new(first_address));
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver: RemoteAddrResolver = {
        let resolved_address = Arc::clone(&resolved_address);
        let resolutions = Arc::clone(&resolutions);
        Arc::new(move || {
            let resolved_address = Arc::clone(&resolved_address);
            let resolutions = Arc::clone(&resolutions);
            Box::pin(async move {
                resolutions.fetch_add(1, Ordering::SeqCst);
                Ok(*resolved_address.read().expect("resolver address lock"))
            })
        })
    };
    let client = StatelessSessionConsumerClient::new_with_resolver(
        resolver,
        rustls_pki_types::ServerName::IpAddress(first_address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    );

    assert_eq!(client.capabilities().await, Ok(transported_capabilities()));
    assert_eq!(first_service.calls.load(Ordering::SeqCst), 1);
    first_handle.abort_and_wait().await;

    let second_service = Arc::new(CountingConsumer::default());
    let (second_authorizer, second_scope, _second_voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    assert_eq!(scope, second_scope, "replacement listener keeps its scope");
    let (second_handle, second_address) = SessionQuorumConsumerServer::new(
        second_service.clone(),
        pki.server_config(&server_spiffe),
        second_authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start replacement consumer listener");
    *resolved_address.write().expect("resolver address lock") = second_address;

    assert_eq!(
        client.capabilities().await,
        Ok(transported_capabilities()),
        "the same client must reconnect through the replacement address"
    );
    assert_eq!(second_service.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "each new consumer connection must invoke the resolver"
    );
    second_handle.abort_and_wait().await;
}

#[tokio::test]
async fn pre_request_connection_budget_expires_during_a_stalled_tls_handshake() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("pre-request-stalled-server");
    let client_spiffe = spiffe("pre-request-stalled-client");
    let (_authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled TLS listener");
    let address = listener.local_addr().expect("stalled listener address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let stalled_tls = {
        let accepted = Arc::clone(&accepted);
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept TLS client");
            accepted.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
    };
    let client = StatelessSessionConsumerClient::new_with_resolver(
        Arc::new(move || Box::pin(async move { Ok(address) })),
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    )
    .with_pre_request_connection_timeout(Duration::from_millis(100))
    .with_operation_timeout(Duration::from_secs(1));

    let started_at = tokio::time::Instant::now();
    let outcome = client
        .delete_fenced_with_id(SessionConsumerRequestId::new(), test_lease().await)
        .await;
    let elapsed = started_at.elapsed();
    assert!(matches!(
        outcome,
        Err(SessionConsumerMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable
        })
    ));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < Duration::from_millis(500),
        "the pre-request budget must expire before the complete operation deadline"
    );
    stalled_tls.abort();
}

#[tokio::test]
async fn v2_pre_request_connection_budget_expires_after_hello_before_hello_ack() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("v2-pre-request-stalled-server");
    let client_spiffe = spiffe("v2-pre-request-stalled-client");
    let (_authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled V2 TLS listener");
    let address = listener.local_addr().expect("stalled V2 listener address");
    let hello_seen = Arc::new(AtomicUsize::new(0));
    let authenticated = pki.server_config(&server_spiffe);
    let stalled_hello_ack = {
        let hello_seen = Arc::clone(&hello_seen);
        tokio::spawn(async move {
            let mut tls = accept_v2_tls(&listener, &authenticated).await;
            let hello = read_json_frame(&mut tls).await;
            assert_eq!(hello["kind"], "hello");
            hello_seen.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
    };
    let client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    )
    .with_pre_request_connection_timeout(Duration::from_millis(100))
    .with_operation_timeout(Duration::from_secs(1));
    let request = SessionConsumerV2Request::new(
        scope,
        SessionConsumerV2Operation::FencedTransitionV2Capability,
    );

    // Reach the intended HelloAck stall before crossing the setup deadline.
    // Keep this controller runnable so paused time cannot auto-advance while
    // the real TCP/TLS tasks reach that phase. The original wall-clock bound
    // still bounds fixture preparation; this is a deadline-state test.
    let wall_started = Instant::now();
    tokio::time::pause();
    let started_at = tokio::time::Instant::now();
    let mut execution = Box::pin(client.execute_v2(&request));
    for _ in 0..10_000 {
        tokio::select! {
            biased;
            outcome = &mut execution => {
                panic!("V2 setup ended before the controlled HelloAck stall: {outcome:?}");
            }
            _ = tokio::task::yield_now() => {}
        }
        if hello_seen.load(Ordering::SeqCst) == 1 {
            break;
        }
        assert!(
            wall_started.elapsed() < Duration::from_millis(500),
            "the real TLS fixture must reach Hello within the original outer bound"
        );
    }
    assert_eq!(hello_seen.load(Ordering::SeqCst), 1);
    assert_eq!(started_at.elapsed(), Duration::ZERO);
    tokio::time::advance(Duration::from_millis(99)).await;
    tokio::select! {
        biased;
        outcome = &mut execution => {
            panic!("V2 setup expired before its original 100ms deadline: {outcome:?}");
        }
        _ = tokio::task::yield_now() => {}
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(
        execution.await,
        Err(PersistentSessionConsumerV2ExecuteError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable,
        }),
        "setup expiry through HelloAck remains proven not transmitted"
    );
    assert_eq!(hello_seen.load(Ordering::SeqCst), 1);
    assert!(
        started_at.elapsed() < Duration::from_millis(500),
        "the V2 setup deadline does not consume the operation response budget"
    );
    assert!(
        wall_started.elapsed() < Duration::from_millis(500),
        "the controlled setup test retains its original real wall-clock bound"
    );
    tokio::time::resume();
    stalled_hello_ack.abort();
}

#[tokio::test]
async fn pre_request_connection_budget_leaves_time_for_a_healthy_later_roster_endpoint() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("pre-request-roster-server");
    let client_spiffe = spiffe("pre-request-roster-client");
    let (_first_authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let stalled_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stalled TLS listener");
    let stalled_address = stalled_listener
        .local_addr()
        .expect("stalled listener address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let stalled_tls = {
        let accepted = Arc::clone(&accepted);
        tokio::spawn(async move {
            let (_stream, _) = stalled_listener
                .accept()
                .await
                .expect("accept stalled TLS client");
            accepted.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
        })
    };
    let healthy_service = Arc::new(CountingConsumer::default());
    let (healthy_authorizer, healthy_scope, _healthy_voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    assert_eq!(scope, healthy_scope, "fixed roster retains one scope");
    let (healthy_handle, healthy_address) = SessionQuorumConsumerServer::new(
        healthy_service.clone(),
        pki.server_config(&server_spiffe),
        healthy_authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start healthy consumer listener");

    let resolver_attempts = Arc::new(AtomicUsize::new(0));
    let resolver: RemoteAddrResolver = {
        let resolver_attempts = Arc::clone(&resolver_attempts);
        Arc::new(move || {
            let address = if resolver_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                stalled_address
            } else {
                healthy_address
            };
            Box::pin(async move { Ok(address) })
        })
    };
    let client = StatelessSessionConsumerClient::new_with_resolver(
        resolver,
        rustls_pki_types::ServerName::IpAddress(stalled_address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    )
    .with_pre_request_connection_timeout(Duration::from_millis(500))
    .with_operation_timeout(Duration::from_secs(2));

    let lease = test_lease().await;
    let started_at = tokio::time::Instant::now();
    let stalled = client
        .delete_fenced_with_id(SessionConsumerRequestId::new(), lease)
        .await;
    assert!(matches!(
        stalled,
        Err(SessionConsumerMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable
        })
    ));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(
        client.capabilities().await,
        Ok(transported_capabilities()),
        "a later admitted endpoint must remain reachable within the caller window"
    );
    assert_eq!(healthy_service.calls.load(Ordering::SeqCst), 1);
    assert!(
        started_at.elapsed() < Duration::from_millis(1_500),
        "the stalled endpoint must not consume the fixed-roster renewal window"
    );
    stalled_tls.abort();
    healthy_handle.abort_and_wait().await;
}

#[tokio::test]
async fn pre_request_connection_budget_does_not_shorten_post_call_outcome_deadline() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("pre-request-post-call-server");
    let client_spiffe = spiffe("pre-request-post-call-client");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let hanging = Arc::new(HangingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        hanging.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start hanging consumer listener");
    let request_id = SessionConsumerRequestId::new();
    let client = StatelessSessionConsumerClient::new_with_resolver(
        Arc::new(move || Box::pin(async move { Ok(address) })),
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    )
    .with_pre_request_connection_timeout(Duration::from_millis(500))
    .with_operation_timeout(Duration::from_secs(1));

    let lease = test_lease().await;
    let started_at = tokio::time::Instant::now();
    let outcome = client.delete_fenced_with_id(request_id, lease).await;
    assert!(matches!(
        outcome,
        Err(SessionConsumerMutationError::OutcomeUnknown { request_id: retry_id })
            if retry_id == request_id
    ));
    assert_eq!(hanging.calls.load(Ordering::SeqCst), 1);
    assert!(
        started_at.elapsed() >= Duration::from_millis(800),
        "the post-call response wait must retain the full operation deadline"
    );
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn resolver_failure_is_unavailable_and_not_transmitted_for_mutations_and_leases() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("resolver-failure-server");
    let client_spiffe = spiffe("resolver-failure-client");
    let (_authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver: RemoteAddrResolver = {
        let resolutions = Arc::clone(&resolutions);
        Arc::new(move || {
            let resolutions = Arc::clone(&resolutions);
            Box::pin(async move {
                resolutions.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("resolver failure is redacted"))
            })
        })
    };
    let client = StatelessSessionConsumerClient::new_with_resolver(
        resolver,
        rustls_pki_types::ServerName::IpAddress(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into(),
        ),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    );

    let mutation = client
        .delete_fenced_with_id(SessionConsumerRequestId::new(), test_lease().await)
        .await;
    assert!(matches!(
        mutation,
        Err(SessionConsumerMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable
        })
    ));
    let lease = client
        .release_with_id(SessionConsumerRequestId::new(), test_lease().await)
        .await;
    assert!(matches!(
        lease,
        Err(SessionConsumerLeaseMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable
        })
    ));
    assert_eq!(
        resolutions.load(Ordering::SeqCst),
        2,
        "each failed request resolves before its application frame is written"
    );
}

#[tokio::test]
async fn deserialized_structurally_invalid_lease_guards_fail_before_resolve_or_effect() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("invalid-guard-server");
    let client_spiffe = spiffe("invalid-guard-client");
    let (_authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver: RemoteAddrResolver = {
        let resolutions = Arc::clone(&resolutions);
        Arc::new(move || {
            let resolutions = Arc::clone(&resolutions);
            Box::pin(async move {
                resolutions.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("invalid guard must never resolve"))
            })
        })
    };
    let client = StatelessSessionConsumerClient::new_with_resolver(
        resolver,
        rustls_pki_types::ServerName::IpAddress(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into(),
        ),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    );
    let mut encoded = serde_json::to_value(test_lease().await).expect("encode valid lease guard");
    encoded["credential_id"] = serde_json::json!(0);
    let forged: opc_session_store::LeaseGuard =
        serde_json::from_value(encoded).expect("public DTO accepts a structurally forged guard");

    assert!(matches!(
        client
            .delete_fenced_with_id(
                SessionConsumerRequestId::from_bytes([0x91; 16]),
                forged.clone()
            )
            .await,
        Err(SessionConsumerMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Protocol
        })
    ));
    assert_eq!(
        client
            .execute(SessionConsumerRequest::new(
                scope,
                SessionConsumerRequestId::from_bytes([0x92; 16]),
                SessionConsumerOperation::Batch {
                    ops: vec![opc_session_store::SessionOp::DeleteFenced { lease: forged }]
                },
            ))
            .await,
        Err(SessionConsumerClientError::Protocol)
    );
    let descriptor = RecordExpiryPreflight::from_record(&StoredSessionRecord {
        key: test_key(),
        generation: Generation::new(1),
        owner: OwnerId::new("invalid-preflight-owner").expect("preflight owner"),
        fence: FenceToken::new(1),
        state_class: StateClass::AuthoritativeSession,
        state_type: StateType::from_static("invalid-preflight"),
        expires_at: None,
        payload: EncryptedSessionPayload::new(b"opaque-invalid-preflight"),
    });
    for (request_byte, operation) in [
        (
            0x93,
            SessionConsumerOperation::AcquireLease {
                key: test_key(),
                owner: OwnerId::new("invalid-ttl-owner").expect("invalid TTL owner"),
                ttl: opc_session_store::MAX_SESSION_TTL + Duration::from_nanos(1),
            },
        ),
        (
            0x94,
            SessionConsumerOperation::Batch {
                ops: vec![SessionOp::Get { key: test_key() }; 257],
            },
        ),
        (
            0x95,
            SessionConsumerOperation::PreflightRecordExpiry {
                preflights: vec![descriptor; opc_session_store::MAX_RECORD_EXPIRY_PREFLIGHTS + 1],
            },
        ),
        (
            0x96,
            SessionConsumerOperation::ScanRestoreRecords {
                request: RestoreScanRequest::all(0),
            },
        ),
    ] {
        assert_eq!(
            client
                .execute(SessionConsumerRequest::new(
                    scope,
                    SessionConsumerRequestId::from_bytes([request_byte; 16]),
                    operation,
                ))
                .await,
            Err(SessionConsumerClientError::Protocol)
        );
    }
    assert_eq!(resolutions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn outcome_unknown_is_not_replayed_and_consumer_debug_is_redacted() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("debug-server");
    let client_spiffe = spiffe("debug-client");
    let (authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let hanging = Arc::new(HangingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        hanging.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start hanging consumer listener");
    let request_id = SessionConsumerRequestId::from_bytes([0x5a; 16]);
    let client = StatelessSessionConsumerClient::new_with_resolver(
        Arc::new(move || Box::pin(async move { Ok(address) })),
        rustls_pki_types::ServerName::IpAddress(address.ip().into()),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    )
    .with_operation_timeout(Duration::from_secs(1));

    let outcome = client
        .delete_fenced_with_id(request_id, test_lease().await)
        .await;
    assert!(matches!(
        &outcome,
        Err(SessionConsumerMutationError::OutcomeUnknown { request_id: retry_id })
            if *retry_id == request_id
    ));
    assert_eq!(
        hanging.calls.load(Ordering::SeqCst),
        1,
        "the client must never replay an application mutation after its outcome is unknown"
    );

    let diagnostic_address = "203.0.113.77:7443"
        .parse::<SocketAddr>()
        .expect("diagnostic address");
    let diagnostic_dns = "voter.state.example";
    let diagnostic_client = StatelessSessionConsumerClient::new_with_resolver(
        Arc::new(move || Box::pin(async move { Ok(diagnostic_address) })),
        rustls_pki_types::ServerName::try_from(diagnostic_dns.to_owned())
            .expect("diagnostic DNS server name"),
        voter_authority.clone(),
        pki.client_config(&client_spiffe),
    );
    let client_debug = format!("{diagnostic_client:?}");
    let outcome_debug = format!("{outcome:?}");
    assert!(!client_debug.contains(&diagnostic_address.to_string()));
    assert!(!client_debug.contains(diagnostic_dns));
    assert!(!client_debug.contains(&server_spiffe));
    assert!(!client_debug.contains(&format!("{scope:?}")));
    assert!(!client_debug.contains("address"));
    assert!(!client_debug.contains("scope"));
    assert!(!outcome_debug.contains(&format!("{request_id:?}")));
    assert!(!outcome_debug.contains("request_id"));
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn lease_call_boundary_classifies_before_and_after_transmission() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let admitted_spiffe = spiffe("admitted");
    let rejected_spiffe = spiffe("rejected");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &server_spiffe).await;
    let service = Arc::new(CountingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start consumer listener");

    let request_id = SessionConsumerRequestId::new();
    let rejected = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &rejected_spiffe,
        voter_authority,
    )
    .release_with_id(request_id, test_lease().await)
    .await;
    assert!(
        matches!(
            &rejected,
            Err(SessionConsumerLeaseMutationError::NotTransmitted {
                cause: SessionConsumerClientError::Authentication
                    | SessionConsumerClientError::Unavailable
            })
        ),
        "unexpected pre-call result: {rejected:?}"
    );
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    handle.abort_and_wait().await;

    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &server_spiffe).await;
    let hanging = Arc::new(HangingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        hanging.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start hanging consumer listener");
    let uncertain = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &admitted_spiffe,
        voter_authority,
    )
    .with_operation_timeout(Duration::from_secs(1))
    .release_with_id(request_id, test_lease().await)
    .await;
    assert!(matches!(
        uncertain,
        Err(SessionConsumerLeaseMutationError::OutcomeUnknown {
            request_id: retry_id
        }) if retry_id == request_id
    ));
    assert_eq!(hanging.calls.load(Ordering::SeqCst), 1);
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn twelve_concurrent_stateless_consumers_remain_outside_member_authority() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let client_spiffes = (0..12)
        .map(|index| spiffe(&format!("concurrent-{index}")))
        .collect::<Vec<_>>();
    let (_snapshots, _store, _scope, voter_authority, authorizer) =
        admitted_store_and_authorizer(client_spiffes.clone(), &server_spiffe).await;
    assert!(format!("{authorizer:?}").contains("consensus_member_count: 1"));

    let service = Arc::new(CountingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start stateless consumer listener");
    let clients = client_spiffes
        .iter()
        .map(|client_spiffe| {
            consumer_client(
                &pki,
                address,
                &server_spiffe,
                client_spiffe,
                voter_authority.clone(),
            )
        })
        .collect::<Vec<_>>();

    let results =
        futures_util::future::join_all(clients.iter().map(|client| client.capabilities())).await;
    assert!(results
        .iter()
        .all(|result| result == &Ok(transported_capabilities())));
    assert_eq!(service.calls.load(Ordering::SeqCst), 12);
    for client in clients {
        let diagnostic = format!("{client:?}");
        assert!(!diagnostic.contains("127.0.0.1"));
        assert!(!diagnostic.contains("concurrent-"));
        assert!(!diagnostic.contains("snapshot"));
        assert!(!diagnostic.contains("replica"));
    }
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn consumer_mtls_role_identity_and_server_identity_mismatches_fail_closed() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let admitted_spiffe = spiffe("admitted");
    let member_spiffe = spiffe("member");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &server_spiffe).await;
    let service = Arc::new(CountingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start stateless consumer listener");

    let unknown_consumer = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &spiffe("not-admitted"),
        voter_authority.clone(),
    );
    assert_eq!(
        unknown_consumer.capabilities().await,
        Err(SessionConsumerClientError::Unavailable),
        "the listener must close an unauthorized authenticated connection without a role oracle"
    );

    let consensus_member_as_consumer = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &member_spiffe,
        voter_authority.clone(),
    );
    assert_eq!(
        consensus_member_as_consumer.capabilities().await,
        Err(SessionConsumerClientError::Unavailable),
        "a consensus-member certificate must not receive a consumer-role oracle"
    );

    let (_wrong_authorizer, _wrong_scope, wrong_voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &spiffe("different-server")).await;
    let wrong_server_identity = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &admitted_spiffe,
        wrong_voter_authority,
    );
    assert_eq!(
        wrong_server_identity.capabilities().await,
        Err(SessionConsumerClientError::AuthorityRevoked)
    );
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn protected_roster_client_rejects_general_capabilities_before_transport() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("protected-roster-local-gate-server");
    let client_spiffe = spiffe("protected-roster-local-gate-client");
    let (_authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let resolutions = Arc::new(AtomicUsize::new(0));
    let resolver: RemoteAddrResolver = {
        let resolutions = Arc::clone(&resolutions);
        Arc::new(move || {
            let resolutions = Arc::clone(&resolutions);
            Box::pin(async move {
                resolutions.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other(
                    "protected-roster Capabilities must never resolve",
                ))
            })
        })
    };
    let client = PersistentSessionConsumerClient::try_from_fenced_mutation_roster_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            resolver,
            rustls_pki_types::ServerName::IpAddress(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST).into(),
            ),
            voter_authority,
            pki.client_config(&client_spiffe),
        ),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("protected-roster local-gate client");

    assert_eq!(
        client.capabilities().await,
        Err(SessionConsumerClientError::Protocol),
        "the protected lane must reject general Capabilities before transport"
    );
    assert_eq!(resolutions.load(Ordering::SeqCst), 0);
    let diagnostics = client.diagnostics().await;
    assert_eq!(diagnostics.setup_attempts, 0);
    assert_eq!(diagnostics.resolve_attempts, 0);
    assert_eq!(diagnostics.tcp_attempts, 0);
    assert_eq!(diagnostics.tls_attempts, 0);
    client.shutdown().await;
}

#[tokio::test]
async fn protected_roster_mtls_identity_and_server_identity_mismatches_fail_closed() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("protected-roster-server");
    let admitted_spiffe = spiffe("protected-roster-admitted");
    let member_spiffe = server_spiffe.clone();
    let (authorizer, scope, voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &server_spiffe).await;
    let service = Arc::new(CountingConsumer::default());
    let cluster = ConsensusClusterId::new("protected-roster-handshake-only")
        .expect("protected-roster handshake cluster");
    let epoch = ConsensusConfigurationEpoch::new(1).expect("protected-roster handshake epoch");
    let issuer = ProductionRosterAttestationIssuer::new(
        SessionConsensusIdentity::new(cluster, derive_configuration_id(cluster, epoch, &[]), epoch),
        scope,
    );
    let roster_ingress = Arc::new(HandshakeOnlySessionQuorumRosterIngress::new(
        RosterIngressSigner::trust_root(issuer.as_ref()).identity(),
    ));
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(roster_ingress.clone(), issuer.clone())
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start protected-roster consumer listener");

    for (label, client_spiffe) in [
        (
            "foreign tenant A",
            tenant_spiffe("protected-roster-foreign-a", "consumer"),
        ),
        (
            "foreign tenant B",
            tenant_spiffe("protected-roster-foreign-b", "consumer"),
        ),
        ("consensus member", member_spiffe),
    ] {
        let client = protected_roster_persistent_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority.clone(),
        );
        assert_eq!(
            client.prewarm().await,
            Err(SessionConsumerClientError::Unavailable),
            "{label} must not receive a protected-roster role oracle"
        );
        assert!(
            client.diagnostics().await.tls_attempts > 0,
            "{label} protected-roster prewarm must attempt mTLS"
        );
        client.shutdown().await;
    }

    let (_wrong_authorizer, _wrong_scope, wrong_voter_authority) =
        authorizer_from_admitted_store(&admitted_spiffe, &spiffe("different-protected-server"))
            .await;
    let wrong_server_identity = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &admitted_spiffe,
        wrong_voter_authority,
    );
    assert_eq!(
        wrong_server_identity.prewarm().await,
        Err(SessionConsumerClientError::AuthorityRevoked),
        "a wrong protected-roster expected server identity must revoke topology authority"
    );
    assert!(
        wrong_server_identity.diagnostics().await.tls_attempts > 0,
        "wrong protected-roster expected server identity must attempt mTLS"
    );
    wrong_server_identity.shutdown().await;
    handle.abort_and_wait().await;
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    assert_eq!(roster_ingress.calls(), 0);
}

#[tokio::test]
async fn protected_roster_prewarm_rejects_a_listener_without_roster_ingress() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("protected-roster-missing-ingress-server");
    let client_spiffe = spiffe("protected-roster-missing-ingress-client");
    let (authorizer, _scope, voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(CountingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start /1-only consumer listener");
    let client = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );

    assert_eq!(
        client.prewarm().await,
        Err(SessionConsumerClientError::Protocol),
        "a protected-roster prewarm must reject a /1-only listener"
    );
    assert!(
        client.diagnostics().await.tls_attempts > 0,
        "a protected-roster prewarm must attempt mTLS before rejecting /1-only"
    );
    client.shutdown().await;
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn malformed_and_oversized_consumer_frames_are_rejected_before_dispatch() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let client_spiffe = spiffe("client");
    let (authorizer, scope, _voter_authority) =
        authorizer_from_admitted_store(&client_spiffe, &server_spiffe).await;
    let service = Arc::new(CountingConsumer::default());
    let (handle, address) = SessionQuorumConsumerServer::new(
        service.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
    .await
    .expect("start stateless consumer listener");

    // A frozen revision-4 peer completes the same mTLS and ALPN handshake as a
    // real caller, but must be closed before application dispatch. There is no
    // downgrade or upgrade oracle at this boundary.
    let mut wrong_revision =
        raw_authenticated_consumer_connection(&pki, address, &client_spiffe).await;
    let wrong_hello = serde_json::to_vec(&serde_json::json!({
        "kind": "hello",
        "body": {
            "transport_revision": 4_u16,
            "scope": scope,
            "response_frame_size": opc_session_net::MAX_NEGOTIATED_FRAME_SIZE,
        },
    }))
    .expect("wrong revision hello encodes");
    wrong_revision
        .write_all(
            &u32::try_from(wrong_hello.len())
                .expect("wrong revision hello fits frame")
                .to_be_bytes(),
        )
        .await
        .expect("write wrong revision prefix");
    wrong_revision
        .write_all(&wrong_hello)
        .await
        .expect("write wrong revision hello");
    wrong_revision
        .flush()
        .await
        .expect("flush wrong revision hello");
    let mut response = [0_u8; 1];
    let wrong_revision_result =
        tokio::time::timeout(Duration::from_secs(1), wrong_revision.read(&mut response))
            .await
            .expect("wrong revision connection closes promptly");
    assert!(matches!(wrong_revision_result, Err(_) | Ok(0)));

    let mut malformed = raw_authenticated_consumer_connection(&pki, address, &client_spiffe).await;
    malformed
        .write_all(&[0, 0, 0, 1, b'{'])
        .await
        .expect("write malformed consumer frame");
    let malformed_result =
        tokio::time::timeout(Duration::from_secs(1), malformed.read(&mut response))
            .await
            .expect("malformed frame connection closes promptly");
    assert!(matches!(malformed_result, Err(_) | Ok(0)));

    let mut oversized = raw_authenticated_consumer_connection(&pki, address, &client_spiffe).await;
    oversized
        .write_all(&((16 * 1024 * 1024 + 1) as u32).to_be_bytes())
        .await
        .expect("write oversized consumer frame prefix");
    let oversized_result =
        tokio::time::timeout(Duration::from_secs(1), oversized.read(&mut response))
            .await
            .expect("oversized frame connection closes promptly");
    assert!(matches!(oversized_result, Err(_) | Ok(0)));
    assert_eq!(service.calls.load(Ordering::SeqCst), 0);
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn durable_consumer_request_ids_deduplicate_lease_races_and_fence_stale_owners() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("server");
    let client_spiffe = spiffe("lease-client");
    let (_snapshots, store, scope, voter_authority, authorizer) =
        admitted_store_and_authorizer([client_spiffe.clone()], &server_spiffe).await;
    let service = Arc::new(store.consumer_service());
    let (handle, address) =
        SessionQuorumConsumerServer::new(service, pki.server_config(&server_spiffe), authorizer)
            .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
            .await
            .expect("start durable consumer listener");
    let client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let first_request = SessionConsumerRequest::new(
        scope,
        SessionConsumerRequestId::from_bytes([1; 16]),
        SessionConsumerOperation::AcquireLease {
            key: test_key(),
            owner: OwnerId::new("first-owner").expect("first owner"),
            ttl: Duration::from_secs(30),
        },
    );
    let second_request = SessionConsumerRequest::new(
        scope,
        SessionConsumerRequestId::from_bytes([2; 16]),
        SessionConsumerOperation::AcquireLease {
            key: test_key(),
            owner: OwnerId::new("second-owner").expect("second owner"),
            ttl: Duration::from_secs(30),
        },
    );
    let (first, second) = tokio::join!(
        client.execute(first_request.clone()),
        client.execute(second_request.clone())
    );
    let first = first.expect("first lease response");
    let second = second.expect("second lease response");
    assert_eq!(
        [first.clone(), second.clone()]
            .iter()
            .filter(|response| matches!(response, SessionConsumerResponse::AcquireLease(Ok(_))))
            .count(),
        1,
        "only one concurrent stateless consumer request may acquire the lease"
    );
    assert_eq!(
        [first.clone(), second.clone()]
            .iter()
            .filter(|response| {
                matches!(
                    response,
                    SessionConsumerResponse::AcquireLease(Err(
                        SessionConsumerLeaseError::AlreadyHeld
                    ))
                )
            })
            .count(),
        1
    );

    let (winner_request, winner_response) =
        if matches!(first, SessionConsumerResponse::AcquireLease(Ok(_))) {
            (first_request, first)
        } else {
            (second_request, second)
        };
    assert_eq!(
        client
            .execute(winner_request.clone())
            .await
            .expect("exact durable request retry"),
        winner_response,
        "a retained consumer request ID must replay only its prior durable result"
    );
    let lease = match winner_response {
        SessionConsumerResponse::AcquireLease(Ok(guard)) => guard,
        _ => unreachable!("winner response is an acquired lease"),
    };
    let conflicting_reuse = SessionConsumerRequest::new(
        scope,
        winner_request.request_id(),
        SessionConsumerOperation::AcquireLease {
            key: test_key(),
            owner: OwnerId::new("conflicting-owner").expect("conflicting owner"),
            ttl: Duration::from_secs(30),
        },
    );
    assert!(matches!(
        client.execute(conflicting_reuse).await,
        Ok(SessionConsumerResponse::AcquireLease(Err(
            SessionConsumerLeaseError::RequestConflict
        )))
    ));

    assert!(matches!(
        client
            .execute(SessionConsumerRequest::new(
                scope,
                SessionConsumerRequestId::from_bytes([3; 16]),
                SessionConsumerOperation::ReleaseLease {
                    lease: lease.clone()
                },
            ))
            .await,
        Ok(SessionConsumerResponse::ReleaseLease(Ok(())))
    ));
    assert!(matches!(
        client
            .execute(SessionConsumerRequest::new(
                scope,
                SessionConsumerRequestId::from_bytes([4; 16]),
                SessionConsumerOperation::AcquireLease {
                    key: test_key(),
                    owner: OwnerId::new("successor-owner").expect("successor owner"),
                    ttl: Duration::from_secs(30),
                },
            ))
            .await,
        Ok(SessionConsumerResponse::AcquireLease(Ok(_)))
    ));
    assert!(matches!(
        client
            .execute(SessionConsumerRequest::new(
                scope,
                SessionConsumerRequestId::from_bytes([5; 16]),
                SessionConsumerOperation::RenewLease {
                    lease,
                    ttl: Duration::from_secs(30),
                },
            ))
            .await,
        Ok(SessionConsumerResponse::RenewLease(Err(
            SessionConsumerLeaseError::StaleFence
        )))
    ));
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn stateless_and_persistent_consumers_accept_shorter_and_zero_ttl_renewals() {
    let pki = TestPki::new();
    let server_spiffe = spiffe("renewal-server");
    let client_spiffe = spiffe("renewal-client");
    let (_snapshots, store, _scope, voter_authority, authorizer) =
        admitted_store_and_authorizer([client_spiffe.clone()], &server_spiffe).await;
    let service = Arc::new(store.consumer_service());
    let (handle, address) =
        SessionQuorumConsumerServer::new(service, pki.server_config(&server_spiffe), authorizer)
            .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
            .await
            .expect("start renewal consumer listener");
    let stateless = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );

    let original = stateless
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0x81; 16]),
            test_key(),
            OwnerId::new("renewal-owner").expect("renewal owner"),
            Duration::from_secs(30),
        )
        .await
        .expect("acquire thirty-second lease");
    let shortened = stateless
        .renew_with_id(
            SessionConsumerRequestId::from_bytes([0x82; 16]),
            original.clone(),
            Duration::from_secs(7),
        )
        .await
        .expect("stateless renewal may shorten a live lease");
    assert!(shortened.expires_at() < original.expires_at());

    let persistent = PersistentSessionConsumerClient::from_stateless(stateless)
        .expect("valid persistent configuration");
    let zero = persistent
        .renew_with_id(
            SessionConsumerRequestId::from_bytes([0x83; 16]),
            &shortened,
            Duration::ZERO,
        )
        .await
        .expect("persistent renewal accepts the valid zero TTL boundary");
    assert!(zero.expires_at() <= shortened.expires_at());
    assert_eq!(zero.key(), shortened.key());
    assert_eq!(zero.owner(), shortened.owner());
    assert_eq!(zero.fence(), shortened.fence());

    persistent.shutdown().await;
    handle.abort_and_wait().await;
}

#[tokio::test]
async fn persistent_three_voter_first_transition_has_one_leader_activation_proof() {
    // Two leader probes are delayed together for four seconds.  That leaves
    // the normal ten-second operation deadline ample room for the one
    // authoritative leader proof.  Before the regression fix, the follower
    // spent eight seconds on a discarded local barrier+unanimity proof and
    // the same operation then timed out before the leader's activation proof.
    let pki = Arc::new(TestPki::new());
    let mut fleet =
        ThreeVoterConsumerFleet::start(Arc::clone(&pki), Some(Duration::from_secs(4))).await;
    let (leader, _, _) = fleet.observed_leader();
    let follower = (leader + 1) % THREE_VOTER_COUNT;
    let server_spiffe = three_voter_spiffe(follower);
    let client_spiffe = spiffe("three-voter-first-proof-client");
    let manifest = fleet.stores[follower]
        .consumer_authorization_manifest([SessionConsumerAuthorizationGrant::try_new(
            SpiffeId::new(&client_spiffe).expect("first-proof client SPIFFE"),
            [SessionConsumerTenantNfScope::new(
                TenantId::new("consumer-test").expect("tenant"),
                NetworkFunctionKind::smf(),
            )],
        )
        .expect("first-proof explicit consumer grant")])
        .await
        .expect("first-proof consumer manifest");
    let _scope = manifest.scope();
    let authorizer =
        SessionConsumerAuthorizer::try_new(manifest).expect("first-proof consumer authorizer");
    let voter_authority = fleet.voter_authority(follower);
    let (server, address) = SessionQuorumConsumerServer::new(
        Arc::new(fleet.stores[follower].consumer_service()),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("first-proof listener"),
    )
    .await
    .expect("start first-proof listener");
    let server = AbortConsumerServerOnDrop::new(server);
    let persistent = PersistentSessionConsumerClient::try_from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            Arc::new(move || Box::pin(async move { Ok(address) })),
            rustls_pki_types::ServerName::IpAddress(address.ip().into()),
            voter_authority,
            pki.client_config(&client_spiffe),
        ),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("persistent first-proof client");
    let request = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xa4; 16]),
        FencedTransitionLease::acquire(
            test_key(),
            OwnerId::new("x").expect("first-proof owner"),
            FenceToken::new(0),
            Duration::from_secs(30),
        )
        .expect("first-proof lease"),
        // A physical delete is valid without a payload envelope.  Its absent
        // generation records a deterministic no-effect receipt, which keeps
        // this focused proof regression independent from the protected-token
        // path covered by the response-loss test below.
        FencedTransitionMutation::delete(Generation::new(1)),
    )
    .expect("first-proof physical transition");
    let before = fleet.stores[follower]
        .max_replication_sequence()
        .await
        .expect("application sequence before first transition");
    fleet.reset_read_barrier_calls();

    let outcome = persistent
        .fenced_transition(&request)
        .await
        .expect_err("absent delete returns its committed deterministic result");
    assert!(matches!(
        outcome,
        opc_session_net::SessionConsumerFencedTransitionMutationError::Store(_)
    ));
    assert_eq!(
        2,
        fleet.read_barrier_calls(),
        "only the elected leader sends the two fresh unanimous activation probes"
    );
    let status = persistent
        .fenced_transition_status(&request)
        .await
        .expect("first transition has one durable receipt");
    assert!(matches!(
        status,
        opc_session_store::SessionConsumerFencedTransitionStatus::Recorded(ref result)
            if result.as_ref().is_err()
    ));
    assert_eq!(
        before,
        fleet.stores[leader]
            .max_replication_sequence()
            .await
            .expect("application sequence after first transition"),
        "the committed no-effect receipt, its activation proof, and its lookup do not fabricate a user mutation"
    );
    persistent.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn persistent_three_voter_consumer_write_does_not_spend_budget_on_a_read_quorum() {
    // An authenticated consumer mutation is linearized by its Raft write. A
    // separate read quorum before that write can consume the entire cellular
    // hot-path budget even though the write quorum itself is healthy. An
    // ordinary request first persists a separate idempotency binding, so make
    // that exact binding durable before measuring the one actual lease write.
    let operation_budget = Duration::from_millis(250);
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(
        Arc::clone(&pki),
        Some(operation_budget + Duration::from_millis(50)),
    )
    .await;
    let (leader, _, _) = fleet.observed_leader();
    let follower = (leader + 1) % THREE_VOTER_COUNT;
    let server_spiffe = three_voter_spiffe(follower);
    let client_spiffe = spiffe("ordinary-write-hot-path-client");
    let voter_authority = fleet.voter_authority(follower);
    let request_id = SessionConsumerRequestId::from_bytes([0xa5; 16]);
    let key = test_key();
    let owner = OwnerId::new("ordinary-write-hot-path-owner").expect("ordinary-write owner");
    let request = SessionConsumerRequest::new(
        voter_authority.scope(),
        request_id,
        SessionConsumerOperation::AcquireLease {
            key: key.clone(),
            owner: owner.clone(),
            ttl: Duration::from_secs(30),
        },
    );
    let consumer_identity = SessionConsumerIdentity::new(client_spiffe.clone())
        .expect("ordinary-write consumer identity");
    let manifest = fleet.stores[follower]
        .consumer_authorization_manifest([three_voter_authorization_grant(&client_spiffe)])
        .await
        .expect("ordinary-write consumer manifest");
    let authorization = manifest
        .authorize(&consumer_identity)
        .expect("ordinary-write consumer authorization");
    let (server, address) = SessionQuorumConsumerServer::new(
        Arc::new(fleet.stores[follower].consumer_service()),
        pki.server_config(&server_spiffe),
        SessionConsumerAuthorizer::try_new(manifest).expect("ordinary-write consumer authorizer"),
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("ordinary-write listener"),
    )
    .await
    .expect("start ordinary-write listener");
    let persistent = PersistentSessionConsumerClient::try_from_stateless(
        consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority,
        )
        .with_operation_timeout(operation_budget),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("persistent ordinary-write client");

    assert!(
        persistent.capabilities().await.is_ok(),
        "warm and authenticate the persistent connection before measuring the mutation"
    );
    fleet.stores[follower]
        .consumer_service()
        .prepare_consumer_request_binding_for_test(&authorization, &request)
        .await
        .expect("persist the exact ordinary-write idempotency binding before measurement");
    let prebound_applied_index = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter fleet has an applied pre-bound request index");
    fleet
        .wait_all_application_sequences(prebound_applied_index)
        .await;
    fleet.reset_read_barrier_calls();
    fleet.set_prewrite_empty_append_entries_delay(true);
    let started = Instant::now();
    let lease = match persistent.execute(&request).await {
        Ok(SessionConsumerResponse::AcquireLease(Ok(lease))) => lease,
        outcome => panic!(
            "one healthy write quorum must fit inside the operation budget: {outcome:?}; delayed ReadBarrier={}; delayed empty AppendEntries={}",
            fleet.read_barrier_calls(),
            fleet.prewrite_empty_append_entries_calls(),
        ),
    };
    let mutation_elapsed = started.elapsed();
    fleet.set_prewrite_empty_append_entries_delay(false);
    let mut append_progress = fleet.nonempty_append_entries_seen.subscribe();
    tokio::time::timeout(
        Duration::from_secs(1),
        append_progress.wait_for(|nonempty_seen| *nonempty_seen),
    )
    .await
    .expect("the fixture observes the actual Raft write within its original bound")
    .expect("fleet retains its AppendEntries publisher");
    assert!(
        mutation_elapsed < operation_budget,
        "ordinary consumer write exceeded its complete operation budget"
    );
    assert_eq!(
        fleet.prewrite_empty_append_entries_calls(),
        0,
        "the mutation must not issue a separate pre-write empty-AppendEntries quorum round"
    );
    assert_eq!(
        fleet.read_barrier_calls(),
        0,
        "the pre-bound mutation must not issue an application ReadBarrier quorum"
    );
    let (decoded, decode_failures, nonempty_seen) = fleet.append_entries_observation();
    assert!(
        decoded > 0,
        "the fixture must observe real AppendEntries traffic"
    );
    assert_eq!(
        decode_failures, 0,
        "the fixture must fail rather than silently ignore an undecodable AppendEntries payload"
    );
    assert!(
        nonempty_seen,
        "the fixture must observe the actual Raft write, not pass without replication"
    );
    let (binding_entries, acquire_entries) = fleet.consumer_write_entries();
    assert_eq!(
        binding_entries, 0,
        "the exact durable binding must be reused rather than proposed during the measured write"
    );
    assert!(
        acquire_entries > 0,
        "the measured request must append its actual AcquireLease command"
    );
    assert_eq!(lease.key(), &key);

    persistent.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

// These colocated voters need the SDK runtime's bounded scheduler handoff
// during synchronous SQLite commits, even with one async worker. A shared
// current-thread runtime serializes every voter's disk wait with the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn protected_consumer_chain_after_activation_elides_outer_capability_wire_calls() {
    // Functional CI still checks the real durable request and every wire-count
    // and receipt assertion. This bound contains hangs; it is not an SLO.
    protected_consumer_chain_after_activation(Duration::from_secs(10)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "CNF performance gate: python3 ci/performance-tests.py --profile core-protected"]
async fn protected_consumer_chain_after_activation_meets_100ms_request_deadline() {
    protected_consumer_chain_after_activation(Duration::from_millis(100)).await;
}

async fn protected_consumer_chain_after_activation(caller_budget: Duration) {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(Arc::clone(&pki), None).await;
    let (leader, _, _) = fleet.observed_leader();
    let follower = (leader + 1) % THREE_VOTER_COUNT;

    // This is the state-voter startup action ePDG performs before the
    // consumer listener becomes Ready. It commits the exact-scope certificate
    // once and the selected forwarding voter has locally observed it before
    // this test exposes the protected SWm chain.
    fleet.stores[follower]
        .activate_fenced_transition_capability()
        .await
        .expect("activate V1 before protected consumer readiness");
    fleet.wait_all_ready().await;
    let client_spiffe = spiffe("protected-warmed-transition-client");

    // A worker is a separate process from all state voters. Give it one
    // authenticated persistent client per public state-voter listener, then
    // require the concrete physical adapter to prewarm all three exact
    // bindings before it may be constructed.
    let mut servers = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut addresses = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut counted_services = Vec::with_capacity(THREE_VOTER_COUNT);
    for (index, store) in fleet.stores.iter().enumerate().take(THREE_VOTER_COUNT) {
        let counted = Arc::new(CountingFencedConsumerOperations::new(Arc::new(
            store.consumer_service(),
        )));
        let (server, address) = SessionQuorumConsumerServer::new(
            Arc::clone(&counted) as Arc<dyn SessionQuorumConsumer>,
            pki.server_config(&three_voter_spiffe(index)),
            three_voter_authorizer(store, &client_spiffe).await,
        )
        .listen(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("protected warmed listener"),
        )
        .await
        .expect("start protected warmed listener");
        servers.push(server);
        addresses.push(address);
        counted_services.push(counted);
    }
    let persistent_voters = addresses
        .iter()
        .copied()
        .enumerate()
        .map(|(index, address)| {
            PersistentSessionConsumerClient::try_from_stateless(
                StatelessSessionConsumerClient::new_with_resolver(
                    Arc::new(move || Box::pin(async move { Ok(address) })),
                    rustls_pki_types::ServerName::IpAddress(address.ip().into()),
                    fleet.voter_authority(index),
                    pki.client_config(&client_spiffe),
                ),
                PersistentSessionConsumerConfig::default(),
            )
            .expect("persistent protected voter consumer")
        })
        .collect::<Vec<_>>();

    let foreign_client_spiffe = spiffe("protected-warmed-foreign-client");
    let follower_address = addresses[follower];
    let foreign_identity = PersistentSessionConsumerClient::try_from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            Arc::new(move || Box::pin(async move { Ok(follower_address) })),
            rustls_pki_types::ServerName::IpAddress(follower_address.ip().into()),
            fleet.voter_authority(follower),
            pki.client_config(&foreign_client_spiffe),
        ),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("foreign-identity persistent consumer");
    assert!(
        SessionConsumerFencedTransitionBackend::persistent_exact_voter_prewarm_backends(
            persistent_voters[..THREE_VOTER_COUNT - 1].iter().cloned(),
        )
        .await
        .is_err(),
        "a missing exact voter cannot make a worker Ready"
    );
    let mut duplicate_voters = persistent_voters.clone();
    duplicate_voters[follower] = duplicate_voters[leader].clone();
    assert!(
        SessionConsumerFencedTransitionBackend::persistent_exact_voter_prewarm_backends(
            duplicate_voters,
        )
        .await
        .is_err(),
        "a duplicate voter cannot be substituted for the exact roster"
    );
    let mut changed_identity_voters = persistent_voters.clone();
    changed_identity_voters[follower] = foreign_identity;
    assert!(
        SessionConsumerFencedTransitionBackend::persistent_exact_voter_prewarm_backends(
            changed_identity_voters,
        )
        .await
        .is_err(),
        "a changed local SPIFFE identity cannot be substituted into the exact worker roster"
    );
    assert_eq!(
        0,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "semantic roster validation fails before any capability RPC"
    );
    let journal_directory = tempfile::tempdir().expect("protected warmed journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            journal_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("make protected warmed journal directory private");
    }
    let journal = Arc::new(
        PreparedFencedTransitionJournal::create_new(
            journal_directory.path().join("prepared.sqlite"),
            PreparedFencedTransitionJournalKey::from_bytes([0x44; 32]),
        )
        .expect("create protected warmed journal"),
    );
    let mut physical_backends =
        SessionConsumerFencedTransitionBackend::persistent_exact_voter_prewarm_backends(
            persistent_voters.clone(),
        )
        .await
        .expect("prewarmed authenticated physical consumer backends");
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "worker prewarm makes exactly one authenticated capability query per exact voter"
    );
    for backend in &physical_backends {
        assert_eq!(
            Some(AtomicFencedTransitionCapability::V1),
            backend
                .fenced_transition_capability()
                .await
                .expect("each prewarmed adapter has a local V1 readiness result")
        );
    }
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "every returned adapter shares the one exact roster prewarm"
    );
    let physical = Arc::new(physical_backends.remove(follower));
    let outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            physical,
            CountingKeyProvider::with_active_session_key(),
            "protected-warmed-consumer-chain",
        )
        .with_fenced_transition_journal(journal),
    );

    let before_proposal = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("activation log index");
    fleet.reset_read_barrier_calls();
    let prepared = outer
        .prepare_fenced_transition(fenced_create_request(0xC2))
        .await
        .expect("prepare exact protected physical token without a capability RPC");
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "prepare relies on exact token construction, journal health, and pre-Ready readiness"
    );

    let started = std::time::Instant::now();
    let executed = tokio::time::timeout(caller_budget, outer.fenced_transition(&prepared)).await;
    let elapsed = started.elapsed();
    // Capture the observed boundary before an assertion unwinds the fleet.
    // These counters do not infer an outcome for a cancelled physical call.
    let physical_calls = counted_services
        .iter()
        .map(|service| service.transition_calls.load(Ordering::SeqCst))
        .collect::<Vec<_>>();
    let capability_calls = counted_services
        .iter()
        .map(|service| service.capability_calls.load(Ordering::SeqCst))
        .collect::<Vec<_>>();
    let progress = fleet
        .stores
        .iter()
        .map(|store| {
            let status = store.status();
            (
                status.term,
                status.leader_id,
                status.last_log_index,
                status.applied_index,
            )
        })
        .collect::<Vec<_>>();
    eprintln!(
        "protected_prepared_execution elapsed_us={} budget_us={} timeout={} physical_calls={physical_calls:?} \
         capability_calls={capability_calls:?} read_barriers={} before_proposal={before_proposal} \
         voter_progress={progress:?}",
        elapsed.as_micros(),
        caller_budget.as_micros(),
        executed.is_err(),
        fleet.read_barrier_calls(),
    );
    eprintln!(
        "protected_runtime_observation runtime={:?} server_elapsed_us={:?}",
        tokio::runtime::Handle::current().runtime_flavor(),
        counted_services
            .iter()
            .map(|service| service.transition_elapsed_us.load(Ordering::SeqCst))
            .collect::<Vec<_>>(),
    );
    executed
        .expect("prewarmed follower route reaches the elected voter inside the caller budget")
        .expect("one real protected physical transition");
    assert!(
        elapsed <= caller_budget,
        "a ready future must not bypass the selected caller budget {caller_budget:?}: {elapsed:?}"
    );
    assert_eq!(
        1,
        counted_services[follower]
            .transition_calls
            .load(Ordering::SeqCst),
        "the exact protected token reaches the concrete consumer boundary once"
    );
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "activated V1 execute must not add a standalone capability wire call before its P1 write quorum"
    );
    assert_eq!(
        0,
        fleet.read_barrier_calls(),
        "activated V1 adds no B1/read-index; its one P1 Raft write quorum is the linearization point"
    );
    assert_eq!(
        Some(before_proposal + 1),
        fleet.stores[leader].status().last_log_index,
        "the warmed physical transition appends exactly one proposal"
    );

    let before_status_log = fleet.stores[leader].status().last_log_index;
    let before_status_barriers = fleet.read_barrier_calls();
    assert!(matches!(
        outer
            .fenced_transition_status(&prepared)
            .await
            .expect("read exact retained protected receipt"),
        FencedTransitionStatus::Recorded(ref outcome) if outcome.is_ok()
    ));
    assert_eq!(
        1,
        counted_services[follower]
            .status_calls
            .load(Ordering::SeqCst),
        "status reaches its separate bounded receipt lookup once"
    );
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "status remains a read-only receipt lookup without a capability wire call"
    );
    assert_eq!(
        before_status_barriers + 1,
        fleet.read_barrier_calls(),
        "status retains one bounded forwarded leader-linearized read"
    );
    assert_eq!(
        before_status_log,
        fleet.stores[leader].status().last_log_index,
        "status remains read-only and never appends a proposal"
    );
    let warm_prepared = outer
        .prepare_fenced_transition(fenced_create_request_with_identity(
            0xC3,
            [0x72; 16],
            b"opaque-session-reference-warm",
        ))
        .await
        .expect("prepare a distinct already-warm protected transition");
    outer
        .fenced_transition(&warm_prepared)
        .await
        .expect("second protected physical transition");
    assert_eq!(
        Some(before_proposal + 2),
        fleet.stores[leader].status().last_log_index,
        "each protected transition has exactly one durable proposal"
    );
    assert_eq!(
        2,
        counted_services[follower]
            .transition_calls
            .load(Ordering::SeqCst),
        "both first and already-warm transitions cross the concrete follower boundary once"
    );
    persistent_voters[follower]
        .request_reauthentication()
        .expect("rotate same semantic client identity");
    assert!(
        outer
            .fenced_transition_capability()
            .await
            .expect("same-SPIFFE reauthentication preserves local readiness")
            .is_some(),
        "the outer protected wrapper preserves its own capability refinement"
    );
    assert_eq!(
        THREE_VOTER_COUNT,
        counted_services
            .iter()
            .map(|service| service.capability_calls.load(Ordering::SeqCst))
            .sum::<usize>(),
        "same-SPIFFE reauthentication does not turn into a hot-path capability call"
    );
    assert_eq!(
        2,
        counted_services[follower]
            .transition_calls
            .load(Ordering::SeqCst),
        "the reauthentication proof remains prepare-only"
    );
    for client in persistent_voters {
        client.shutdown().await;
    }
    for server in servers {
        server.abort_and_wait().await;
    }
    fleet.quiesce().await;
}

#[cfg(feature = "test-control")]
#[tokio::test]
async fn prepared_cas_three_voter_receipt_converges_after_real_commit_and_lost_response() {
    prepared_cas_three_voter_receipt_converges_with_payload(
        EncryptedSessionPayload::new([0xc5]),
        Duration::from_millis(100),
    )
    .await;
}

#[cfg(feature = "test-control")]
async fn prepared_cas_three_voter_receipt_converges_with_payload(
    payload: EncryptedSessionPayload,
    physical_attempt_timeout: Duration,
) {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(Arc::clone(&pki), None).await;
    let client_spiffe = spiffe("prepared-cas-three-voter-client");
    let a_spiffe = three_voter_spiffe(0);
    let c_spiffe = three_voter_spiffe(2);
    let status_a = Arc::new(CountingPreparedCasStatusConsumer {
        inner: Arc::new(fleet.stores[0].consumer_service()),
        status_calls: AtomicUsize::new(0),
    });
    let (a_server, a_address) = SessionQuorumConsumerServer::new(
        Arc::clone(&status_a) as Arc<dyn SessionQuorumConsumer>,
        pki.server_config(&a_spiffe),
        three_voter_authorizer(&fleet.stores[0], &client_spiffe).await,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("A listener"))
    .await
    .expect("start A listener");
    let c_loss = Arc::new(CommitThenLosePreparedCasResponse::new(Arc::new(
        fleet.stores[2].consumer_service(),
    )));
    let (c_server, c_address) = SessionQuorumConsumerServer::new(
        Arc::clone(&c_loss) as Arc<dyn SessionQuorumConsumer>,
        pki.server_config(&c_spiffe),
        three_voter_authorizer(&fleet.stores[2], &client_spiffe).await,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("C listener"))
    .await
    .expect("start C listener");

    let a_calls = Arc::new(AtomicUsize::new(0));
    let a_resolver: RemoteAddrResolver = {
        let calls = Arc::clone(&a_calls);
        Arc::new(move || {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if call == 0 {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "A pre-write",
                    ))
                } else {
                    Ok(a_address)
                }
            })
        })
    };
    let b_calls = Arc::new(AtomicUsize::new(0));
    let b_resolver: RemoteAddrResolver = {
        let calls = Arc::clone(&b_calls);
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "B pre-write",
                ))
            })
        })
    };
    let c_calls = Arc::new(AtomicUsize::new(0));
    let c_resolver: RemoteAddrResolver = {
        let calls = Arc::clone(&c_calls);
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(c_address) })
        })
    };
    let server_name = rustls_pki_types::ServerName::IpAddress(a_address.ip().into());
    let client_a = PersistentSessionConsumerClient::from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            a_resolver,
            server_name.clone(),
            fleet.voter_authority(0),
            pki.client_config(&client_spiffe),
        ),
    )
    .expect("A persistent client");
    let client_b = PersistentSessionConsumerClient::from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            b_resolver,
            server_name.clone(),
            fleet.voter_authority(1),
            pki.client_config(&client_spiffe),
        ),
    )
    .expect("B persistent client");
    let client_c = PersistentSessionConsumerClient::from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            c_resolver,
            server_name,
            fleet.voter_authority(2),
            pki.client_config(&client_spiffe),
        ),
    )
    .expect("C persistent client");
    let key = test_key();
    let owner = OwnerId::new("prepared-cas-three-voter-owner").expect("owner");
    let lease = fleet.stores[2]
        .acquire(&key, owner.clone(), Duration::from_secs(30))
        .await
        .expect("real quorum lease");
    let before = fleet.stores[2]
        .max_replication_sequence()
        .await
        .expect("sequence before CAS");
    let expired_provider = CountingKeyProvider::with_active_session_key();
    let expired_wrapper = Arc::new(EncryptingSessionBackend::new(
        Arc::new(fleet.stores[2].clone()),
        Arc::clone(&expired_provider),
        "prepared-cas-three-voter",
    ));
    let expired = SessionConsumerPreparedCheckpointBackend::persistent(
        expired_wrapper,
        [client_a.clone(), client_b.clone(), client_c.clone()],
    )
    .expect("distinct same-scope protected composite");
    assert!(
        matches!(
            expired
                .prepare_compare_and_set(
                    SessionConsumerRequestId::from_bytes([0xc4; 16]),
                    CompareAndSet {
                        key: key.clone(),
                        lease: lease.clone(),
                        expected_generation: None,
                        new_record: StoredSessionRecord {
                            key: key.clone(),
                            generation: Generation::new(1),
                            owner: owner.clone(),
                            fence: lease.fence(),
                            state_class: StateClass::AuthoritativeSession,
                            state_type: StateType::from_static("prepared-cas-three-voter"),
                            expires_at: None,
                            payload: EncryptedSessionPayload::new([0xc4]),
                        },
                    },
                    PreparedCheckpointBudget::new(
                        tokio::time::Instant::now() - Duration::from_millis(1),
                        Duration::from_millis(25),
                    )
                    .expect("explicit expired physical budget"),
                )
                .await,
            Err(PreparedCompareAndSetPrepareError::NotTransmitted)
        ),
        "an expired original deadline reaches neither preflight nor seal"
    );
    assert_eq!(
        expired_provider.calls(),
        0,
        "expired prepare performs no KMS call"
    );
    let provider = CountingKeyProvider::with_active_session_key();
    let protected_wrapper = Arc::new(EncryptingSessionBackend::new(
        Arc::new(fleet.stores[2].clone()),
        Arc::clone(&provider),
        "prepared-cas-three-voter",
    ));
    let protected = SessionConsumerPreparedCheckpointBackend::persistent(
        protected_wrapper,
        [client_a.clone(), client_b.clone(), client_c.clone()],
    )
    .expect("distinct same-scope protected composite");
    let original_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut prepared = protected
        .prepare_compare_and_set(
            SessionConsumerRequestId::from_bytes([0xc5; 16]),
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
                    state_type: StateType::from_static("prepared-cas-three-voter"),
                    expires_at: None,
                    payload,
                },
            },
            PreparedCheckpointBudget::new(original_deadline, physical_attempt_timeout)
                .expect("explicit 100ms physical budget"),
        )
        .await
        .expect("one protected prepared CAS");
    assert_eq!(
        provider.calls(),
        1,
        "preparation seals the canonical CAS exactly once"
    );

    let committed = c_loss.committed.notified();
    tokio::pin!(committed);
    committed.as_mut().enable();
    let execute_result = prepared.execute_once().await;
    assert_eq!(
        execute_result,
        Err(PreparedCompareAndSetExecuteError::OutcomeUnknown),
        "C commits once but withholds its consumer response; route calls: A={}, B={}, C={}, mutations={}",
        a_calls.load(Ordering::SeqCst),
        b_calls.load(Ordering::SeqCst),
        c_calls.load(Ordering::SeqCst),
        c_loss.mutation_calls.load(Ordering::SeqCst),
    );
    tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, &mut committed)
        .await
        .expect("C reaches one real durable CAS commit after the response deadline");
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(b_calls.load(Ordering::SeqCst), 1);
    assert_eq!(c_calls.load(Ordering::SeqCst), 1);
    assert_eq!(c_loss.mutation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        before + 1,
        fleet.stores[2]
            .max_replication_sequence()
            .await
            .expect("one real CAS effect"),
        "only the C route proposed the bound CAS intent"
    );

    fleet.reset_read_barrier_calls();
    assert_eq!(
        prepared.status_once(original_deadline).await,
        Ok(PreparedCompareAndSetStatus::Recorded(
            PreparedCompareAndSetOutcome::Applied,
        )),
        "first receipt rotates to A and reads the real durable ledger"
    );
    assert_eq!(a_calls.load(Ordering::SeqCst), 2, "first receipt uses A");
    assert_eq!(status_a.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(c_loss.mutation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        before + 1,
        fleet.stores[2]
            .max_replication_sequence()
            .await
            .expect("receipt does not propose"),
        "status is a read-only ledger barrier"
    );
    assert_eq!(1, fleet.read_barrier_calls(), "one quorum receipt barrier");
    assert_eq!(
        provider.calls(),
        1,
        "receipt recovery neither reseals nor unseals the protected CAS"
    );
    assert!(client_c.diagnostics().await.reconnects >= 1);
    assert_eq!(
        prepared.execute_once().await,
        Err(PreparedCompareAndSetExecuteError::AlreadyExecuted)
    );
    client_c.shutdown().await;
    a_server.abort_and_wait().await;
    c_server.abort_and_wait().await;
    fleet.quiesce().await;
}

/// The origin follower forwards the request binding, and the leader commits
/// it, but the forwarded reply is lost. The origin therefore answers the
/// prepared compare-and-set with a closed `Rejected(Unavailable)` after its
/// binding was submitted. The prepared request moves to the next voter with
/// the identical ID and body, rebinds idempotently and applies exactly once.
/// Identical retries replay the recorded outcome on every voter, and a
/// different body under the same ID remains a request conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_cas_binding_reply_loss_fails_over_and_applies_exactly_once() {
    prepared_cas_binding_reply_loss_case(Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_cas_binding_reply_loss_survives_slow_reply_observation() {
    prepared_cas_binding_reply_loss_case(
        PREPARED_CHECKPOINT_MAX_PHYSICAL_ATTEMPT + Duration::from_millis(50),
    )
    .await;
}

async fn prepared_cas_binding_reply_loss_case(reply_delay: Duration) {
    let pki = Arc::new(TestPki::new());
    let fleet = ThreeVoterConsumerFleet::start_fixed_durable(Arc::clone(&pki)).await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    // The rotating origin must be a follower, so that it forwards its
    // binding to the leader. The successor is the other follower.
    let route = [
        (leader + 1) % THREE_VOTER_COUNT,
        (leader + 2) % THREE_VOTER_COUNT,
        leader,
    ];
    let origin = route[0];
    let client_spiffe = spiffe("prepared-cas-binding-reply-loss-client");
    let mut recorders = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut servers = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut clients = Vec::with_capacity(THREE_VOTER_COUNT);
    for voter in route {
        let mut recorder = RecordingCompareAndSetConsumer::new(
            Arc::new(fleet.stores[voter].consumer_service()),
            Arc::clone(&fleet.consumer_binding_entries),
            fleet.stores[leader].clone(),
        );
        if voter == origin {
            recorder.reply_delay = reply_delay;
        }
        let recorder = Arc::new(recorder);
        let server_spiffe = three_voter_spiffe(voter);
        let (server, address) = SessionQuorumConsumerServer::new(
            Arc::clone(&recorder) as Arc<dyn SessionQuorumConsumer>,
            pki.server_config(&server_spiffe),
            three_voter_authorizer(&fleet.stores[voter], &client_spiffe).await,
        )
        .listen(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("prepared failover listener"),
        )
        .await
        .expect("start prepared failover listener");
        clients.push(consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            fleet.voter_authority(voter),
        ));
        recorders.push(recorder);
        servers.push(server);
    }
    let key = test_key();
    let owner = OwnerId::new("prepared-cas-binding-reply-loss-owner").expect("owner");
    let lease = fleet.stores[leader]
        .acquire(&key, owner.clone(), Duration::from_secs(30))
        .await
        .expect("real quorum lease");
    let operation = CompareAndSet {
        key: key.clone(),
        lease: lease.clone(),
        expected_generation: None,
        new_record: StoredSessionRecord {
            key,
            generation: Generation::new(1),
            owner,
            fence: lease.fence(),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("prepared-cas-binding-reply-loss"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0xb1]),
        },
    };
    let before = fleet.stores[leader]
        .max_replication_sequence()
        .await
        .expect("sequence before the compare-and-set");
    let settled = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter applied index");
    fleet.wait_all_application_sequences(settled).await;
    // Only the consumer clock is controlled. Voter engines, disk I/O and the
    // delayed observer keep running on the original runtime. The shared helper
    // supplies a wall-clock watchdog and drains accepted client tasks on exit.
    let mut fleet = controlled_clock::run(async move {
        let mut persistent_clients = Vec::with_capacity(clients.len());
        for client in clients {
            persistent_clients.push(
                PersistentSessionConsumerClient::from_stateless(client)
                    .expect("prepared failover persistent client"),
            );
        }
        let clients = persistent_clients;
        let provider = CountingKeyProvider::with_active_session_key();
        // Seal over the leader so the preparation preflight forwards nothing.
        let protected = SessionConsumerPreparedCheckpointBackend::persistent(
            Arc::new(EncryptingSessionBackend::new(
                Arc::new(fleet.stores[leader].clone()),
                Arc::clone(&provider),
                "prepared-cas-binding-reply-loss",
            )),
            clients.iter().cloned(),
        )
        .expect("same-scope protected composite");
        let request_id = SessionConsumerRequestId::from_bytes([0xb1; 16]);
        let budget = || {
            PreparedCheckpointBudget::new(
                tokio::time::Instant::now() + Duration::from_secs(3),
                PREPARED_CHECKPOINT_MAX_PHYSICAL_ATTEMPT,
            )
            .expect("prepared failover budget")
        };
        let mut prepared = protected
            .prepare_compare_and_set(request_id, operation.clone(), budget())
            .await
            .expect("prepare the exact protected compare-and-set");
        fleet.consumer_binding_entries.store(0, Ordering::SeqCst);
        fleet.withhold_next_forward_mutation_reply(origin, leader);

        let protocol_started = tokio::time::Instant::now();
        let wall_started = Instant::now();
        let outcome = prepared.execute_once().await;
        assert_eq!(
            protocol_started.elapsed(),
            Duration::ZERO,
            "real voter work and reply observation do not spend the functional client budget"
        );
        if !reply_delay.is_zero() {
            assert!(
                wall_started.elapsed() >= reply_delay,
                "the origin actually withholds its reply past the physical attempt's wall-time duration"
            );
        }
        let origin_calls = recorders[0].calls();
        let successor_calls = recorders[1].calls();
        assert_eq!(
            (
                outcome,
                fleet.withheld_forward_mutation_replies(),
                origin_calls
                    .iter()
                    .map(|call| call.response.clone())
                    .collect::<Vec<_>>(),
                successor_calls
                    .iter()
                    .map(|call| call.response.clone())
                    .collect::<Vec<_>>(),
                recorders[2].calls().len(),
                fleet.stores[leader]
                    .max_replication_sequence()
                    .await
                    .expect("sequence after the compare-and-set"),
            ),
            (
                Ok(PreparedCompareAndSetOutcome::Applied),
                1,
                vec![SessionConsumerResponse::Rejected(
                    SessionConsumerRejection::Unavailable
                )],
                vec![SessionConsumerResponse::CompareAndSet(Ok(
                    CompareAndSetResult::Success
                ))],
                0,
                before + 1,
            ),
            "the origin loses its committed binding reply; the identical request applies once on the successor"
        );
        assert!(
            origin_calls[0].binding_entries_at_answer > 0,
            "the origin answered after the leader replicated its binding"
        );
        assert_eq!(
            origin_calls[0].effects_at_answer, before,
            "the origin answered before any compare-and-set effect"
        );
        assert_eq!(
            successor_calls[0].effects_at_answer,
            before + 1,
            "the successor answered after exactly one locally applied effect"
        );
        assert!(
            successor_calls[0].request == origin_calls[0].request,
            "failover carries the identical request ID and body"
        );
        let origin_diagnostics = clients[0].diagnostics().await;
        assert_eq!(
            (
                origin_diagnostics.completed_operations,
                origin_diagnostics.completed_operation_not_transmitted,
                origin_diagnostics.completed_operation_unsafe_failures,
            ),
            (1, 1, 0),
            "the closed rejection is a safe completion on the origin"
        );
        assert_eq!(
            prepared.execute_once().await,
            Err(PreparedCompareAndSetExecuteError::AlreadyExecuted)
        );

        // An identical retry replays the recorded outcome on every voter.
        let identical = origin_calls[0].request.clone();
        for client in &clients {
            assert_eq!(
                client.execute(&identical).await,
                Ok(SessionConsumerResponse::CompareAndSet(Ok(
                    CompareAndSetResult::Success
                ))),
                "an identical retry replays the recorded result without a request conflict"
            );
        }
        assert_eq!(
            fleet.stores[leader]
                .max_replication_sequence()
                .await
                .expect("sequence after identical retries"),
            before + 1,
            "identical retries add no effect"
        );

        // A different sealed body under the same ID is a closed conflict.
        let mut conflicting = protected
            .prepare_compare_and_set(request_id, operation, budget())
            .await
            .expect("prepare a different sealed body under the same request ID");
        assert_eq!(
            provider.calls(),
            2,
            "the second preparation seals a new body"
        );
        assert_eq!(
            conflicting.execute_once().await,
            Ok(PreparedCompareAndSetOutcome::Rejected(
                SessionConsumerStoreError::RequestConflict
            )),
            "a different body under the same request ID is a request conflict"
        );
        let conflicting_request = recorders[1]
            .calls()
            .last()
            .expect("the successor serves the conflicting request")
            .request
            .clone();
        assert_eq!(conflicting_request.request_id(), identical.request_id());
        assert!(
            conflicting_request != identical,
            "the conflicting request carries a different body"
        );
        assert_eq!(
            fleet.stores[leader]
                .max_replication_sequence()
                .await
                .expect("sequence after the conflicting request"),
            before + 1,
            "the conflicting body has no effect"
        );

        for client in &clients {
            client.shutdown().await;
        }
        drop((prepared, conflicting, protected, recorders));
        fleet
    })
    .await;
    for server in servers {
        server.abort_and_wait().await;
    }
    fleet.quiesce().await;
}

#[derive(Debug)]
struct WarmPreparedCasLatencySample {
    payload_bytes: usize,
    attempt_budget: Duration,
    warm_get: Duration,
    execute_to_ambiguity: Duration,
    dispatch_outcome: WarmPreparedCasDispatchOutcome,
    receipt: Duration,
    receipt_outcome: WarmPreparedCasReceiptOutcome,
    a_resolves: usize,
    c_resolves: usize,
    a_setup_successes: u64,
    c_setup_successes: u64,
    c_reconnects: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarmPreparedCasDispatchOutcome {
    OutcomeUnknown,
    NotTransmitted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarmPreparedCasReceiptOutcome {
    NotAttempted,
    RecordedApplied,
    NotFound,
    Deadline,
    TopologyAuthorityRevoked,
    Unavailable,
    RequestConflict,
    RecordedOther,
    OtherError,
}

fn warm_latency_percentile(samples: &mut [Duration], percentile: usize) -> Duration {
    assert!(!samples.is_empty(), "latency summary needs one sample");
    samples.sort_unstable();
    let index = ((samples.len() - 1) * percentile).div_ceil(100);
    samples[index]
}

async fn warm_prepared_cas_response_loss_sample(
    payload_bytes: usize,
    attempt_budget: Duration,
    warm_connections: bool,
) -> WarmPreparedCasLatencySample {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(Arc::clone(&pki), None).await;
    let client_spiffe = spiffe("prepared-cas-warm-matrix-client");
    let manifest = fleet.stores[0]
        .consumer_authorization_manifest([SessionConsumerAuthorizationGrant::try_new(
            SpiffeId::new(&client_spiffe).expect("warm matrix client SPIFFE"),
            [SessionConsumerTenantNfScope::new(
                TenantId::new("consumer-test").expect("tenant"),
                NetworkFunctionKind::smf(),
            )],
        )
        .expect("warm matrix explicit consumer grant")])
        .await
        .expect("warm matrix consumer manifest");
    let _scope = manifest.scope();
    let authorizer = SessionConsumerAuthorizer::try_new(manifest).expect("warm matrix authorizer");
    let a_spiffe = three_voter_spiffe(0);
    let c_spiffe = three_voter_spiffe(2);
    let status_a = Arc::new(CountingPreparedCasStatusConsumer {
        inner: Arc::new(fleet.stores[0].consumer_service()),
        status_calls: AtomicUsize::new(0),
    });
    let (a_server, a_address) = SessionQuorumConsumerServer::new(
        Arc::clone(&status_a) as Arc<dyn SessionQuorumConsumer>,
        pki.server_config(&a_spiffe),
        authorizer.clone(),
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("warm A listener"),
    )
    .await
    .expect("start warm A listener");
    let c_loss = Arc::new(CommitThenLosePreparedCasResponse::new(Arc::new(
        fleet.stores[2].consumer_service(),
    )));
    let (c_server, c_address) = SessionQuorumConsumerServer::new(
        Arc::clone(&c_loss) as Arc<dyn SessionQuorumConsumer>,
        pki.server_config(&c_spiffe),
        authorizer,
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("warm C listener"),
    )
    .await
    .expect("start warm C listener");

    let a_resolves = Arc::new(AtomicUsize::new(0));
    let a_resolver: RemoteAddrResolver = {
        let resolves = Arc::clone(&a_resolves);
        Arc::new(move || {
            resolves.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(a_address) })
        })
    };
    let c_resolves = Arc::new(AtomicUsize::new(0));
    let c_resolver: RemoteAddrResolver = {
        let resolves = Arc::clone(&c_resolves);
        Arc::new(move || {
            resolves.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(c_address) })
        })
    };
    let server_name = rustls_pki_types::ServerName::IpAddress(a_address.ip().into());
    let client_a = PersistentSessionConsumerClient::from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            a_resolver,
            server_name.clone(),
            fleet.voter_authority(0),
            pki.client_config(&client_spiffe),
        ),
    )
    .expect("warm A persistent client");
    let client_c = PersistentSessionConsumerClient::from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            c_resolver,
            server_name,
            fleet.voter_authority(2),
            pki.client_config(&client_spiffe),
        ),
    )
    .expect("warm C persistent client");
    let key = test_key();
    let warm_get = if warm_connections {
        let warm_started = Instant::now();
        assert!(client_c
            .get(key.clone())
            .await
            .expect("warm C Get")
            .is_none());
        assert!(client_a
            .get(key.clone())
            .await
            .expect("warm A Get")
            .is_none());
        warm_started.elapsed()
    } else {
        Duration::ZERO
    };
    let a_warm = client_a.diagnostics().await;
    let c_warm = client_c.diagnostics().await;
    if warm_connections {
        assert!(
            a_warm.setup_successes >= 1,
            "A authenticated during warm Get"
        );
        assert!(
            c_warm.setup_successes >= 1,
            "C authenticated during warm Get"
        );
        assert_eq!(a_resolves.load(Ordering::SeqCst), 1);
        assert_eq!(c_resolves.load(Ordering::SeqCst), 1);
    } else {
        assert_eq!(a_warm.setup_successes, 0);
        assert_eq!(c_warm.setup_successes, 0);
    }

    // C is the first mutation voter; after C's possibly-sent response loss,
    // the canonical router must make its first read-only receipt attempt at A.
    let owner = OwnerId::new("prepared-cas-warm-matrix-owner").expect("owner");
    let lease = fleet.stores[2]
        .acquire(&key, owner.clone(), Duration::from_secs(30))
        .await
        .expect("warm matrix lease");
    let before = fleet.stores[2]
        .max_replication_sequence()
        .await
        .expect("warm matrix sequence before CAS");
    let provider = CountingKeyProvider::with_active_session_key();
    let protected_wrapper = Arc::new(EncryptingSessionBackend::new(
        Arc::new(fleet.stores[2].clone()),
        Arc::clone(&provider),
        "prepared-cas-warm-matrix",
    ));
    let protected = SessionConsumerPreparedCheckpointBackend::persistent(
        protected_wrapper,
        [client_c.clone(), client_a.clone()],
    )
    .expect("same-scope warm protected composite");
    let mut prepared = protected
        .prepare_compare_and_set(
            SessionConsumerRequestId::from_bytes([0xd1; 16]),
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
                    state_type: StateType::from_static("prepared-cas-warm-matrix"),
                    expires_at: None,
                    payload: EncryptedSessionPayload::new(vec![0xd1; payload_bytes]),
                },
            },
            PreparedCheckpointBudget::new(
                tokio::time::Instant::now() + Duration::from_secs(3),
                attempt_budget,
            )
            .expect("explicit warm matrix budget"),
        )
        .await
        .expect("warm matrix prepare");
    assert_eq!(provider.calls(), 1, "one canonical seal");

    let committed = c_loss.committed.notified();
    tokio::pin!(committed);
    committed.as_mut().enable();
    let execute_started = Instant::now();
    let dispatch_outcome = match prepared.execute_once().await {
        Err(PreparedCompareAndSetExecuteError::OutcomeUnknown) => {
            WarmPreparedCasDispatchOutcome::OutcomeUnknown
        }
        Err(PreparedCompareAndSetExecuteError::NotTransmitted) => {
            WarmPreparedCasDispatchOutcome::NotTransmitted
        }
        other => panic!("unexpected warm prepared CAS dispatch result: {other:?}"),
    };
    let execute_to_ambiguity = execute_started.elapsed();
    if dispatch_outcome == WarmPreparedCasDispatchOutcome::NotTransmitted {
        assert_eq!(c_loss.mutation_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fleet.stores[2]
                .max_replication_sequence()
                .await
                .expect("warm matrix unchanged sequence"),
            before,
            "a proven pre-dispatch deadline has no mutation effect"
        );
        let a_after = client_a.diagnostics().await;
        let c_after = client_c.diagnostics().await;
        client_a.shutdown().await;
        client_c.shutdown().await;
        a_server.abort_and_wait().await;
        c_server.abort_and_wait().await;
        fleet.quiesce().await;
        return WarmPreparedCasLatencySample {
            payload_bytes,
            attempt_budget,
            warm_get,
            execute_to_ambiguity,
            dispatch_outcome,
            receipt: Duration::ZERO,
            receipt_outcome: WarmPreparedCasReceiptOutcome::NotAttempted,
            a_resolves: a_resolves.load(Ordering::SeqCst),
            c_resolves: c_resolves.load(Ordering::SeqCst),
            a_setup_successes: a_after.setup_successes,
            c_setup_successes: c_after.setup_successes,
            c_reconnects: c_after.reconnects,
        };
    }
    tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, &mut committed)
        .await
        .expect("C commits one durable CAS");
    assert_eq!(c_loss.mutation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fleet.stores[2]
            .max_replication_sequence()
            .await
            .expect("warm matrix sequence after CAS"),
        before + 1,
        "exactly one mutation effect is durable"
    );

    fleet.reset_read_barrier_calls();
    let receipt_started = Instant::now();
    let receipt_result = prepared
        .status_once(tokio::time::Instant::now() + attempt_budget)
        .await;
    let receipt = receipt_started.elapsed();
    let receipt_outcome = match receipt_result {
        Ok(PreparedCompareAndSetStatus::Recorded(PreparedCompareAndSetOutcome::Applied)) => {
            WarmPreparedCasReceiptOutcome::RecordedApplied
        }
        Ok(PreparedCompareAndSetStatus::Recorded(_)) => {
            WarmPreparedCasReceiptOutcome::RecordedOther
        }
        Ok(PreparedCompareAndSetStatus::NotFound) => WarmPreparedCasReceiptOutcome::NotFound,
        Ok(PreparedCompareAndSetStatus::RequestConflict) => {
            WarmPreparedCasReceiptOutcome::RequestConflict
        }
        Err(opc_session_store::PreparedCompareAndSetStatusError::Deadline) => {
            WarmPreparedCasReceiptOutcome::Deadline
        }
        Err(opc_session_store::PreparedCompareAndSetStatusError::TopologyAuthorityRevoked) => {
            WarmPreparedCasReceiptOutcome::TopologyAuthorityRevoked
        }
        Err(opc_session_store::PreparedCompareAndSetStatusError::Unavailable) => {
            WarmPreparedCasReceiptOutcome::Unavailable
        }
        Err(opc_session_store::PreparedCompareAndSetStatusError::NotExecuted) => {
            panic!("possible-send token must remain receipt-only")
        }
        Err(_) => WarmPreparedCasReceiptOutcome::OtherError,
    };
    if receipt_outcome == WarmPreparedCasReceiptOutcome::RecordedApplied {
        assert_eq!(
            status_a.status_calls.load(Ordering::SeqCst),
            1,
            "the first durable receipt is the warmed A voter"
        );
        assert_eq!(
            fleet.read_barrier_calls(),
            1,
            "the recorded receipt performs exactly one linearized barrier"
        );
    }
    assert_eq!(c_loss.mutation_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.calls(), 1, "receipt does not reseal or unseal");
    assert_eq!(
        prepared.execute_once().await,
        Err(PreparedCompareAndSetExecuteError::AlreadyExecuted),
        "possible-send permanently prohibits another mutation"
    );
    let a_after = client_a.diagnostics().await;
    let c_after = client_c.diagnostics().await;
    assert_eq!(a_resolves.load(Ordering::SeqCst), 1);
    assert_eq!(c_resolves.load(Ordering::SeqCst), 1);

    client_a.shutdown().await;
    client_c.shutdown().await;
    a_server.abort_and_wait().await;
    c_server.abort_and_wait().await;
    fleet.quiesce().await;
    WarmPreparedCasLatencySample {
        payload_bytes,
        attempt_budget,
        warm_get,
        execute_to_ambiguity,
        dispatch_outcome,
        receipt,
        receipt_outcome,
        a_resolves: a_resolves.load(Ordering::SeqCst),
        c_resolves: c_resolves.load(Ordering::SeqCst),
        a_setup_successes: a_after.setup_successes,
        c_setup_successes: c_after.setup_successes,
        c_reconnects: c_after.reconnects,
    }
}

#[tokio::test]
#[ignore = "release-only warm latency evidence matrix; run explicitly"]
async fn prepared_cas_warm_response_loss_latency_matrix() {
    // This is intentionally a bounded evidence lane, not a throughput
    // benchmark or a product retry policy. Its explicit budgets remain the
    // physical-attempt ceilings: it does not normalize a 250ms product budget.
    let payload_kib = std::env::var("OPC_WARM_MATRIX_PAYLOAD_KIB")
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .expect("OPC_WARM_MATRIX_PAYLOAD_KIB must be an integer")
        });
    let budget_millis = std::env::var("OPC_WARM_MATRIX_BUDGET_MILLIS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .expect("OPC_WARM_MATRIX_BUDGET_MILLIS must be an integer")
        });
    let payloads = payload_kib
        .map(|kib| vec![kib])
        .unwrap_or_else(|| vec![16, 32, 41, 64, 128]);
    let budgets = budget_millis
        .map(|millis| vec![millis])
        .unwrap_or_else(|| vec![25, 50, 100]);
    let repetitions = std::env::var("OPC_WARM_MATRIX_REPETITIONS")
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .expect("OPC_WARM_MATRIX_REPETITIONS must be an integer")
        })
        .unwrap_or(1);
    assert!(repetitions > 0, "warm matrix needs at least one repetition");
    for payload_bytes in payloads.into_iter().map(|kib| kib * 1024) {
        for attempt_budget in budgets.iter().copied().map(Duration::from_millis) {
            let mut samples = Vec::with_capacity(repetitions);
            for _ in 0..repetitions {
                samples.push(
                    warm_prepared_cas_response_loss_sample(payload_bytes, attempt_budget, true)
                        .await,
                );
            }
            let recorded = samples
                .iter()
                .filter(|sample| {
                    sample.receipt_outcome == WarmPreparedCasReceiptOutcome::RecordedApplied
                })
                .count();
            let ambiguous = samples
                .iter()
                .filter(|sample| {
                    sample.dispatch_outcome == WarmPreparedCasDispatchOutcome::OutcomeUnknown
                })
                .count();
            assert!(samples.iter().all(|sample| {
                sample.payload_bytes == payload_bytes
                    && sample.attempt_budget == attempt_budget
                    && sample.a_resolves == 1
                    && sample.c_resolves == 1
                    && sample.a_setup_successes >= 1
                    && sample.c_setup_successes >= 1
                    && sample.c_reconnects == 1
            }));
            let mut warm_get = samples
                .iter()
                .map(|sample| sample.warm_get)
                .collect::<Vec<_>>();
            let mut execute = samples
                .iter()
                .map(|sample| sample.execute_to_ambiguity)
                .collect::<Vec<_>>();
            let mut receipt = samples
                .iter()
                .map(|sample| sample.receipt)
                .collect::<Vec<_>>();
            eprintln!(
                "warm prepared CAS n={} ambiguous={}/{} recorded={}/{} payload={}KiB budget={}ms: warm-get(p50/max)={:?}/{:?} execute(p50/p95/p99/max)={:?}/{:?}/{:?}/{:?} receipt(p50/p95/p99/max)={:?}/{:?}/{:?}/{:?}",
                repetitions,
                ambiguous,
                repetitions,
                recorded,
                repetitions,
                payload_bytes / 1024,
                attempt_budget.as_millis(),
                warm_latency_percentile(&mut warm_get, 50),
                *warm_get.last().expect("nonempty warm samples"),
                warm_latency_percentile(&mut execute, 50),
                warm_latency_percentile(&mut execute, 95),
                warm_latency_percentile(&mut execute, 99),
                *execute.last().expect("nonempty execute samples"),
                warm_latency_percentile(&mut receipt, 50),
                warm_latency_percentile(&mut receipt, 95),
                warm_latency_percentile(&mut receipt, 99),
                *receipt.last().expect("nonempty receipt samples"),
            );
        }
    }
}

#[tokio::test]
#[ignore = "release-only cold comparison for the warm ambiguity matrix"]
async fn prepared_cas_cold_response_loss_latency_comparison() {
    let sample =
        warm_prepared_cas_response_loss_sample(16 * 1024, Duration::from_millis(100), false).await;
    eprintln!("cold prepared CAS n=1 (single observation; p50/p95/p99 not estimated): {sample:?}");
}

#[cfg(feature = "test-control")]
#[tokio::test]
async fn public_three_voter_fenced_recovery_survives_response_loss_and_full_restart() {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(Arc::clone(&pki), None).await;
    let client_spiffe = spiffe("three-voter-public-fenced-client");

    // Every endpoint is the real OpenRaft-backed consumer service. The test
    // wrapper only withholds a successful mutation response; it never
    // fabricates a receipt or submits an operation itself. Wrapping all three
    // lets the opaque public router select its canonical origin without this
    // test reaching through the facade to choose a physical voter.
    let mut loss_servers = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut loss_addresses = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut response_losses = Vec::with_capacity(THREE_VOTER_COUNT);
    for (index, store) in fleet.stores.iter().enumerate().take(THREE_VOTER_COUNT) {
        let response_loss = Arc::new(CommitThenLoseConsumerResponse::transition(Arc::new(
            store.consumer_service(),
        )));
        let (server, address) = SessionQuorumConsumerServer::new(
            response_loss.clone(),
            pki.server_config(&three_voter_spiffe(index)),
            three_voter_authorizer(store, &client_spiffe).await,
        )
        .listen(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("public response-loss listener"),
        )
        .await
        .expect("start public response-loss listener");
        response_losses.push(response_loss);
        loss_servers.push(server);
        loss_addresses.push(address);
    }
    let persistent_voters = loss_addresses
        .iter()
        .copied()
        .enumerate()
        .map(|(index, address)| {
            PersistentSessionConsumerClient::try_from_stateless(
                StatelessSessionConsumerClient::new(
                    address,
                    rustls_pki_types::ServerName::IpAddress(address.ip().into()),
                    fleet.voter_authority(index),
                    pki.client_config(&client_spiffe),
                ),
                PersistentSessionConsumerConfig::default(),
            )
            .expect("public persistent exact voter")
        })
        .collect::<Vec<_>>();
    let activated =
        SessionConsumerPreparedFencedTransitionBackend::persistent_exact_voter_prewarm_roster(
            persistent_voters,
        )
        .await
        .expect("all real V1 voters prewarm before public composition");
    let journal_directory = tempfile::tempdir().expect("public fenced journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            journal_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("make public fenced journal directory private");
    }
    let journal = Arc::new(
        PreparedFencedTransitionJournal::create_new(
            journal_directory.path().join("prepared.sqlite"),
            PreparedFencedTransitionJournalKey::from_bytes([0x3b; 32]),
        )
        .expect("create public fenced journal"),
    );
    let provider = CountingKeyProvider::with_active_session_key();
    let facade = SessionConsumerPreparedFencedTransitionBackend::persistent_encrypting(
        activated,
        Arc::clone(&provider),
        "consumer-three-voter-public-fenced",
        Arc::clone(&journal),
    )
    .expect("compose public exact-voter facade");
    let request = fenced_create_request(0xa1);
    let request_id = request.request_id();
    let key = request.lease().key().clone();
    let committed_fence = request
        .lease()
        .committed_fence()
        .expect("test acquire commits a nonzero fence");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut prepared = facade
        .prepare_fenced_transition(
            request,
            PreparedCheckpointBudget::new(deadline, Duration::from_millis(100))
                .expect("bounded public response-loss budget"),
        )
        .await
        .expect("public facade prepares the exact journaled identity");

    let (execute_result, committed_writer) = {
        let transition_committed_0 = response_losses[0].transition_committed.notified();
        let transition_committed_1 = response_losses[1].transition_committed.notified();
        let transition_committed_2 = response_losses[2].transition_committed.notified();
        tokio::pin!(transition_committed_0);
        tokio::pin!(transition_committed_1);
        tokio::pin!(transition_committed_2);
        transition_committed_0.as_mut().enable();
        transition_committed_1.as_mut().enable();
        transition_committed_2.as_mut().enable();
        let execute_result = prepared.execute_once().await;
        let committed_writer = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
            tokio::select! {
                _ = &mut transition_committed_0 => 0,
                _ = &mut transition_committed_1 => 1,
                _ = &mut transition_committed_2 => 2,
            }
        })
        .await
        .expect("the public facade reaches one real durable commit after response loss");
        (execute_result, committed_writer)
    };
    assert!(matches!(
        execute_result,
        Err(FencedTransitionExecuteError::OutcomeUnknown {
            request_id: returned_request_id
        }) if returned_request_id == request_id
    ));
    loss_servers[committed_writer].abort();
    let mutation_counts = response_losses
        .iter()
        .map(|response_loss| response_loss.transition_calls.load(Ordering::SeqCst))
        .collect::<Vec<_>>();
    assert_eq!(
        1,
        mutation_counts.iter().sum::<usize>(),
        "one real public-facade mutation commits before its response is lost"
    );
    let writer = mutation_counts
        .iter()
        .position(|calls| *calls == 1)
        .expect("one physical voter accepted the mutation");
    assert_eq!(committed_writer, writer);
    drop(prepared);
    drop(facade);
    for server in loss_servers {
        server.abort_and_wait().await;
    }
    drop(response_losses);

    // This is a full three-voter OpenRaft/SQLite restart, not a retained
    // connection or a modeled receipt map. Rebuild the public facade from the
    // retained journal without retaining a prepared execution handle; recovery
    // therefore observes the authoritative committed head through the facade.
    fleet = fleet.restart_all().await;
    fleet.wait_all_ready().await;
    let mut recovery_servers = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut recovery_addresses = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut recovery_observers = Vec::with_capacity(THREE_VOTER_COUNT);
    for (index, store) in fleet.stores.iter().enumerate().take(THREE_VOTER_COUNT) {
        let observer = Arc::new(CommitThenLoseConsumerResponse::transition(Arc::new(
            store.consumer_service(),
        )));
        observer.lose_transition.store(false, Ordering::SeqCst);
        let (server, address) = SessionQuorumConsumerServer::new(
            observer.clone(),
            pki.server_config(&three_voter_spiffe(index)),
            three_voter_authorizer(store, &client_spiffe).await,
        )
        .listen(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("public recovery listener"),
        )
        .await
        .expect("start public recovery listener");
        recovery_observers.push(observer);
        recovery_servers.push(server);
        recovery_addresses.push(address);
    }
    let canonical_recovery_index = (0..THREE_VOTER_COUNT)
        .min_by_key(|index| fleet.voter_authority(*index).node_id())
        .expect("the restarted roster has one canonical voter");
    let recovery_voters = recovery_addresses
        .iter()
        .copied()
        .enumerate()
        .map(|(index, address)| {
            PersistentSessionConsumerClient::try_from_stateless(
                StatelessSessionConsumerClient::new(
                    address,
                    rustls_pki_types::ServerName::IpAddress(address.ip().into()),
                    fleet.voter_authority(index),
                    pki.client_config(&client_spiffe),
                ),
                PersistentSessionConsumerConfig::default(),
            )
            .expect("public restarted persistent voter")
        })
        .collect::<Vec<_>>();
    let recovery_activated =
        SessionConsumerPreparedFencedTransitionBackend::persistent_exact_voter_prewarm_roster(
            recovery_voters,
        )
        .await
        .expect("restarted exact voters prewarm before recovery");
    let recovery_facade = SessionConsumerPreparedFencedTransitionBackend::persistent_encrypting(
        recovery_activated,
        Arc::clone(&provider),
        "consumer-three-voter-public-fenced",
        Arc::clone(&journal),
    )
    .expect("recompose public facade after restart");
    let before_status = fleet.application_sequences().await;
    let observed = recovery_facade
        .observe_fenced_transition(&key)
        .await
        .expect("public facade reads the restarted quorum's exact head and fence");
    let observed_record = observed
        .record()
        .expect("the committed transition leaves an authoritative head");
    assert_eq!(observed_record.key, key);
    assert_eq!(observed_record.generation, Generation::new(1));
    assert_eq!(observed_record.fence, committed_fence);
    assert_eq!(observed_record.payload.as_bytes(), [0xa1]);
    assert_eq!(
        observed_record.payload.encoding(),
        SessionPayloadEncoding::Plaintext,
        "facade observation returns the wrapper-decrypted caller view"
    );
    assert_eq!(observed.current_fence(), committed_fence);
    let after_canonical_observation = fleet.application_sequences().await;
    assert!(
        after_canonical_observation[canonical_recovery_index]
            > before_status[canonical_recovery_index],
        "the authoritative read crosses a fresh consensus barrier at its canonical ingress"
    );
    let canonical_observation_sequence = after_canonical_observation[canonical_recovery_index];
    fleet
        .wait_all_application_sequences(canonical_observation_sequence)
        .await;
    let after_observation = fleet.application_sequences().await;
    assert!(
        after_observation
            .iter()
            .all(|sequence| *sequence >= canonical_observation_sequence),
        "all voters converge through the canonical read barrier before no-mutation accounting"
    );
    assert!(
        recovery_observers
            .iter()
            .all(|observer| observer.transition_calls.load(Ordering::SeqCst) == 0),
        "head/fence observation exposes no raw transition dispatch authority"
    );
    let status_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut recovered = recovery_facade
        .recover_fenced_transition_status(
            request_id,
            PreparedCheckpointBudget::new(status_deadline, Duration::from_millis(100))
                .expect("bounded public recovery budget"),
        )
        .await
        .expect("public recovery opens the retained journal row")
        .expect("committed response-loss row remains durable");
    let status = recovered.status_until_terminal(status_deadline).await;
    assert!(matches!(
        status,
        Ok(FencedTransitionStatus::Recorded(ref outcome)) if outcome.as_ref().is_ok()
    ));
    let status_counts = recovery_observers
        .iter()
        .map(|observer| observer.status_calls.load(Ordering::SeqCst))
        .collect::<Vec<_>>();
    assert_eq!(
        1,
        status_counts.iter().sum::<usize>(),
        "recovered public handle performs one real durable receipt lookup"
    );
    assert_eq!(
        0, status_counts[writer],
        "receipt recovery begins at the successor of the actual ambiguous writer"
    );
    assert!(
        recovery_observers
            .iter()
            .all(|observer| observer.transition_calls.load(Ordering::SeqCst) == 0),
        "the recovered public handle cannot replay a mutation after restart"
    );
    assert_eq!(
        after_observation,
        fleet.application_sequences().await,
        "receipt-only recovery appends no second OpenRaft mutation"
    );

    drop(recovered);
    drop(recovery_facade);
    for server in recovery_servers {
        server.abort_and_wait().await;
    }
    fleet.quiesce().await;
}

// Use the SDK runtime flavor so these colocated voters can use the bounded
// blocking handoff for SQLite commits. Keep one async worker to exercise
// contention while the committing task retains transaction ownership.
#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn persistent_three_voter_fenced_status_converges_after_response_loss_and_compaction() {
    const SNAPSHOT_COMMANDS: usize = 4_300;
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start(Arc::clone(&pki), None).await;
    let (old_leader, old_leader_id, old_term) = fleet.observed_leader();
    let initial_follower = (old_leader + 1) % THREE_VOTER_COUNT;
    let other_survivor = (0..THREE_VOTER_COUNT)
        .find(|index| *index != old_leader && *index != initial_follower)
        .expect("three-voter second survivor");
    assert_ne!(initial_follower, old_leader, "execute starts on a follower");

    let server_spiffe = three_voter_spiffe(initial_follower);
    let client_spiffe = spiffe("three-voter-client");
    let voter_authority = fleet.voter_authority(initial_follower);
    let transition_loss = Arc::new(CommitThenLoseConsumerResponse::transition(Arc::new(
        fleet.stores[initial_follower].consumer_service(),
    )));
    let (transition_server, transition_address) = SessionQuorumConsumerServer::new(
        transition_loss.clone(),
        pki.server_config(&server_spiffe),
        three_voter_authorizer(&fleet.stores[initial_follower], &client_spiffe).await,
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("transition listener"),
    )
    .await
    .expect("start transition response-loss listener");
    let transition_server = AbortConsumerServerOnDrop::new(transition_server);
    let mut recovery_servers = Vec::with_capacity(THREE_VOTER_COUNT);
    let mut recovery_addresses = Vec::with_capacity(THREE_VOTER_COUNT);
    for (index, store) in fleet.stores.iter().enumerate().take(THREE_VOTER_COUNT) {
        let recovery_spiffe = three_voter_spiffe(index);
        let (server, address) = SessionQuorumConsumerServer::new(
            Arc::new(store.consumer_service()),
            pki.server_config(&recovery_spiffe),
            three_voter_authorizer(store, &client_spiffe).await,
        )
        .listen(
            "127.0.0.1:0"
                .parse::<SocketAddr>()
                .expect("recovery listener"),
        )
        .await
        .expect("start recovery listener");
        recovery_servers.push(AbortConsumerServerOnDrop::new(server));
        recovery_addresses.push(address);
    }

    let resolved_address = Arc::new(RwLock::new(transition_address));
    let resolver_address = Arc::clone(&resolved_address);
    let resolver: RemoteAddrResolver = Arc::new(move || {
        let address = *resolver_address
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Box::pin(async move { Ok(address) })
    });
    let persistent = PersistentSessionConsumerClient::try_from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            resolver,
            rustls_pki_types::ServerName::IpAddress(transition_address.ip().into()),
            voter_authority,
            pki.client_config(&client_spiffe),
        ),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("persistent three-voter consumer");
    let journal_directory = tempfile::tempdir().expect("three-voter prepared journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            journal_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("make three-voter prepared journal directory private");
    }
    let journal = Arc::new(
        PreparedFencedTransitionJournal::create_new(
            journal_directory.path().join("prepared.sqlite"),
            PreparedFencedTransitionJournalKey::from_bytes([0x3a; 32]),
        )
        .expect("create three-voter prepared journal"),
    );
    let provider = CountingKeyProvider::with_active_session_key();
    let physical = Arc::new(
        SessionConsumerFencedTransitionBackend::persistent(persistent.clone())
            .expect("persistent physical fenced-transition backend"),
    );
    let outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            Arc::clone(&physical),
            Arc::clone(&provider),
            "consumer-three-voter-protected",
        )
        .with_fenced_transition_journal(Arc::clone(&journal)),
    );
    let logical_request = fenced_create_request(0xa1);
    let prepared = outer
        .prepare_fenced_transition(logical_request.clone())
        .await
        .expect("prepare one retained protected token");
    let request_id = prepared.request_id();
    let expected_token = Zeroizing::new(prepared.as_bytes().to_vec());
    assert_eq!(
        1,
        provider.calls(),
        "the caller prepares one exact protected token before dispatch"
    );
    let before = fleet.stores[initial_follower]
        .max_replication_sequence()
        .await
        .expect("application sequence before transition");

    let transition_committed = transition_loss.transition_committed.notified();
    tokio::pin!(transition_committed);
    transition_committed.as_mut().enable();
    let execute_outer = Arc::clone(&outer);
    let execute_token = prepared.clone();
    let execute =
        tokio::spawn(async move { execute_outer.fenced_transition(&execute_token).await });
    if tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, &mut transition_committed)
        .await
        .is_err()
    {
        transition_server.abort_and_wait().await;
        match execute.await.expect("execute task joins") {
            Err(error) => panic!("follower did not reach durable transition commit: {error}"),
            Ok(_) => panic!("follower returned before response loss"),
        }
    }
    assert_eq!(
        1,
        transition_loss.transition_calls.load(Ordering::SeqCst),
        "one physical consumer mutation reached the follower route"
    );
    fleet.wait_all_ready().await;
    for survivor in [initial_follower, other_survivor] {
        fleet.stores[survivor].set_automatic_election_for_test(false);
    }
    assert_eq!(
        (old_leader, old_leader_id, old_term),
        fleet.observed_leader(),
        "every voter still reports the original leader and term immediately before isolation"
    );
    fleet.isolate(old_leader).await;
    tokio::time::sleep(THREE_VOTER_APPEND_ATTEMPT_DRAIN).await;
    tokio::time::timeout(
        THREE_VOTER_READY_TIMEOUT,
        fleet.quiesce_and_restart_survivors(old_leader),
    )
    .await
    .expect("survivor transports and admitted consensus handlers quiesce");
    let election_deadline = tokio::time::Instant::now() + THREE_VOTER_ELECTION_RECOVERY_TIMEOUT;
    tokio::time::timeout_at(election_deadline, async {
        tokio::time::sleep(THREE_VOTER_LEASE_DRAIN).await;
        fleet.stores[initial_follower]
            .trigger_election_for_test()
            .await
            .expect("selected survivor starts a normal Openraft campaign");
    })
    .await
    .expect("old committed-leader lease drains within the recovery deadline");
    // The controlled campaign and preceding lease drain keep their original
    // shared absolute deadline.
    let new_leader = tokio::time::timeout_at(
        election_deadline,
        fleet.wait_for_new_leader(
            old_leader,
            old_leader_id,
            old_term,
            THREE_VOTER_ELECTION_RECOVERY_TIMEOUT,
        ),
    )
    .await
    .expect("selected survivor elects within the original recovery deadline");
    assert_ne!(new_leader, old_leader, "leader changes after commit");
    for survivor in [initial_follower, other_survivor] {
        fleet.stores[survivor].set_automatic_election_for_test(true);
    }
    assert_eq!(
        initial_follower, new_leader,
        "the selected survivor wins its engine-generated campaign"
    );
    assert_eq!(
        old_term + 1,
        fleet.stores[new_leader].status().term,
        "exactly one normal Openraft campaign establishes the successor"
    );
    let status_target = (0..THREE_VOTER_COUNT)
        .find(|index| *index != old_leader && *index != new_leader)
        .expect("live follower status target after leader change");
    assert_ne!(
        status_target, new_leader,
        "status response loss targets a live follower"
    );
    let status_loss = Arc::new(CommitThenLoseConsumerResponse::status(Arc::new(
        fleet.stores[status_target].consumer_service(),
    )));
    let (status_server, status_address) = SessionQuorumConsumerServer::new(
        status_loss.clone(),
        pki.server_config(&three_voter_spiffe(status_target)),
        three_voter_authorizer(&fleet.stores[status_target], &client_spiffe).await,
    )
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("status listener"),
    )
    .await
    .expect("start follower status response-loss listener");
    let status_server = AbortConsumerServerOnDrop::new(status_server);
    let status_resolved_address = Arc::new(RwLock::new(status_address));
    let status_resolver_address = Arc::clone(&status_resolved_address);
    let status_resolver: RemoteAddrResolver = Arc::new(move || {
        let address = *status_resolver_address
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Box::pin(async move { Ok(address) })
    });
    let persistent_status = PersistentSessionConsumerClient::try_from_stateless(
        StatelessSessionConsumerClient::new_with_resolver(
            status_resolver,
            rustls_pki_types::ServerName::IpAddress(status_address.ip().into()),
            fleet.voter_authority(status_target),
            pki.client_config(&client_spiffe),
        ),
        PersistentSessionConsumerConfig::default(),
    )
    .expect("persistent follower-status consumer");
    let status_physical = Arc::new(
        SessionConsumerFencedTransitionBackend::persistent(persistent_status.clone())
            .expect("persistent follower-status fenced-transition backend"),
    );
    let status_outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            Arc::clone(&status_physical),
            Arc::clone(&provider),
            "consumer-three-voter-protected",
        )
        .with_fenced_transition_journal(Arc::clone(&journal)),
    );
    *resolved_address
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = recovery_addresses[initial_follower];
    transition_server.abort_and_wait().await;
    assert!(matches!(
        execute.await.expect("execute task joins"),
        Err(FencedTransitionExecuteError::OutcomeUnknown {
            request_id: returned_request_id
        }) if returned_request_id == request_id
    ));

    let status_resolved = status_loss.status_resolved.notified();
    tokio::pin!(status_resolved);
    status_resolved.as_mut().enable();
    let status_outer_for_recovery = Arc::clone(&status_outer);
    let status_token = prepared.clone();
    let recover = tokio::spawn(async move {
        status_outer_for_recovery
            .fenced_transition_status(&status_token)
            .await
    });
    tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, &mut status_resolved)
        .await
        .expect("status target resolves durable receipt before response loss");
    assert_eq!(
        1,
        status_loss.status_calls.load(Ordering::SeqCst),
        "the first status request performed a real durable lookup"
    );
    tokio::time::sleep(
        DEFAULT_PERSISTENT_SESSION_CONSUMER_POOL_WAIT_TIMEOUT + Duration::from_millis(50),
    )
    .await;
    *status_resolved_address
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = recovery_addresses[status_target];
    status_server.abort_and_wait().await;
    let recorded = recover
        .await
        .expect("status task joins")
        .expect("persistent retry resolves exact durable receipt");
    assert!(matches!(
        recorded,
        FencedTransitionStatus::Recorded(ref result) if result.as_ref().is_ok()
    ));
    assert!(
        persistent.diagnostics().await.reconnects >= 1
            && persistent_status.diagnostics().await.reconnects >= 1,
        "both response losses retire their exact voter-specific persistent lanes before status recovery"
    );

    let transition_log_index = fleet.stores[new_leader]
        .status()
        .last_log_index
        .expect("committed transition log index");
    let target_log_index = transition_log_index + SNAPSHOT_COMMANDS as u64;
    let mut workload_leader = new_leader;
    let mut workload_term = fleet.stores[workload_leader].status().term;
    let workload_started = tokio::time::Instant::now();
    let workload_diagnostic = || {
        let observation = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            let status = fleet.stores[index].status();
            (
                status.term,
                status.leader_id == Some(status.node_id),
                status.admitted,
                consensus_local_durable_progress_for_test(&fleet.stores[index]),
                opc_session_store::test_support::consensus_snapshot_build_phase_for_test(
                    &fleet.stores[index],
                ),
                fleet.stores[index].diagnostic_snapshot(),
            )
        });
        eprintln!(
            "status_compaction_probe elapsed_ms={} read_barrier_attempts={} append_attempts_decoded={} append_decode_failures={} configured_enabled_paths={} progress={observation:?}",
            workload_started.elapsed().as_millis(),
            fleet.read_barrier_calls.load(Ordering::Relaxed),
            fleet.append_entries_decoded.load(Ordering::Relaxed),
            fleet.append_entries_decode_failures.load(Ordering::Relaxed),
            fleet
                .path_enabled
                .values()
                .filter(|enabled| enabled.load(Ordering::Relaxed))
                .count(),
        );
    };
    let mut completed_for_diagnostic = 0_u64;
    let mut failures_for_diagnostic = 0_u64;
    let workload_result = tokio::time::timeout(Duration::from_secs(5 * 60), async {
        // Each command must finish before the next begins. Concurrent
        // logical-time reads intentionally share one bounded consensus
        // proposal, while this proof must cross the production snapshot-log
        // threshold with distinct committed entries.
        while fleet.stores[workload_leader]
            .status()
            .last_log_index
            .is_none_or(|index| index < target_log_index)
        {
            match fleet.stores[workload_leader]
                .max_replication_sequence()
                .await
            {
                Ok(_) => {
                    completed_for_diagnostic += 1;
                    if completed_for_diagnostic <= 4096
                        && completed_for_diagnostic.is_multiple_of(512)
                    {
                        workload_diagnostic();
                    }
                }
                Err(StoreError::BackendUnavailable(_)) => {
                    failures_for_diagnostic = failures_for_diagnostic.saturating_add(1);
                    if failures_for_diagnostic <= 8 {
                        workload_diagnostic();
                    }
                    let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                        consensus_local_durable_progress_for_test(&fleet.stores[index])
                    });
                    assert!(
                        durable_progress.iter().all(|progress| {
                            progress.engine_state == ConsensusEngineStateForTest::Running
                        }),
                        "status-compaction maintenance stopped an engine: durable_progress={durable_progress:?}",
                    );
                    (workload_leader, _, workload_term) = fleet
                        .wait_for_admitted_quorum_leader(&[0, 1, 2], workload_term)
                        .await;
                    tokio::task::yield_now().await;
                }
                Err(error) => panic!("snapshot qualification command was rejected: {error:?}"),
            }
        }
    })
    .await;
    if workload_result.is_err() {
        workload_diagnostic();
        let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            consensus_local_durable_progress_for_test(&fleet.stores[index])
        });
        panic!(
            "status-compaction qualification exceeded its bound: durable_progress={durable_progress:?}"
        );
    }
    assert!(
        fleet.stores[workload_leader]
            .status()
            .last_log_index
            .is_some_and(|index| index >= target_log_index),
        "the qualification workload crosses the production snapshot-log threshold"
    );
    tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
        loop {
            let progress = fleet.stores[workload_leader]
                .probe_durable_readiness()
                .await
                .recovery_progress();
            if progress
                .snapshot_index()
                .is_some_and(|index| index >= transition_log_index)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("committed transition is compacted into a snapshot");
    let after_compaction = status_outer
        .fenced_transition_status(&prepared)
        .await
        .expect("receipt lookup after snapshot compaction");
    assert_eq!(
        recorded, after_compaction,
        "response loss, reconnect, follower route, leader change, and compaction return one exact receipt"
    );

    let wrong_token_request = FencedTransitionRequest::new(
        request_id,
        FencedTransitionLease::acquire(
            test_key(),
            OwnerId::new("x").expect("test owner"),
            FenceToken::new(1),
            Duration::from_secs(30),
        )
        .expect("wrong-token lease"),
        FencedTransitionMutation::delete(Generation::new(1)),
    )
    .expect("wrong-token request remains structurally valid");
    let wrong_token = physical
        .prepare_fenced_transition(wrong_token_request)
        .await
        .expect("prepare conflicting physical token");
    assert!(matches!(
        physical.fenced_transition_status(&wrong_token).await,
        Ok(FencedTransitionStatus::RequestConflict)
    ));
    let wrong_id = outer
        .prepare_fenced_transition(
            FencedTransitionRequest::new(
                FencedTransitionRequestId::from_bytes([0x72; 16]),
                logical_request.lease().clone(),
                logical_request.mutation().clone(),
            )
            .expect("wrong-ID request remains structurally valid"),
        )
        .await
        .expect("prepare wrong-ID protected token");
    assert!(matches!(
        outer.fenced_transition_status(&wrong_id).await,
        Ok(FencedTransitionStatus::NotFound)
    ));
    assert_eq!(
        expected_token.as_slice(),
        prepared.as_bytes(),
        "execute and every status lookup retain the caller's one exact token"
    );
    assert_eq!(
        2,
        provider.calls(),
        "status-only recovery never invokes the provider or reseals the committed token"
    );
    assert_eq!(
        before + 1,
        fleet.stores[new_leader]
            .max_replication_sequence()
            .await
            .expect("application sequence after all status reads"),
        "receipt recovery and all negative lookups add no application mutation or replay"
    );
    fleet.restore(old_leader).await;
    fleet.wait_all_ready().await;
    for (index, recovery_address) in recovery_addresses.iter().copied().enumerate() {
        let recovery_client = PersistentSessionConsumerClient::try_from_stateless(
            StatelessSessionConsumerClient::new(
                recovery_address,
                rustls_pki_types::ServerName::IpAddress(recovery_address.ip().into()),
                fleet.voter_authority(index),
                pki.client_config(&client_spiffe),
            ),
            PersistentSessionConsumerConfig::default(),
        )
        .expect("persistent restored-voter consumer");
        let recovery_physical = Arc::new(
            SessionConsumerFencedTransitionBackend::persistent(recovery_client.clone())
                .expect("persistent restored-voter fenced-transition backend"),
        );
        let recovery_outer: Arc<dyn SessionBackend> = Arc::new(
            EncryptingSessionBackend::new(
                recovery_physical,
                Arc::clone(&provider),
                "consumer-three-voter-protected",
            )
            .with_fenced_transition_journal(Arc::clone(&journal)),
        );
        assert_eq!(
            recorded,
            recovery_outer
                .fenced_transition_status(&prepared)
                .await
                .expect("each restored voter returns the exact protected receipt"),
            "voter {index} returns the globally durable receipt without resubmit"
        );
        recovery_client.shutdown().await;
    }
    persistent.shutdown().await;
    persistent_status.shutdown().await;
    for server in recovery_servers {
        server.abort_and_wait().await;
    }
    fleet.quiesce().await;
}

#[tokio::test]
async fn authenticated_consumer_v2_recovers_journaled_protected_transition_after_tls_ambiguity() {
    for client_kind in [
        FencedConsumerClientKind::Stateless,
        FencedConsumerClientKind::Persistent,
    ] {
        let pki = TestPki::new();
        let server_spiffe = spiffe("v2-server");
        let client_spiffe = spiffe("v2-client");
        let (snapshots, store, _scope, voter_authority, authorizer) =
            admitted_store_and_authorizer([client_spiffe.clone()], &server_spiffe).await;
        let initial_service = Arc::new(OneShotOutcomeUnknownConsumer::new(Arc::new(
            store.consumer_service(),
        )));
        let initial_service_for_server: Arc<dyn SessionQuorumConsumer> = initial_service.clone();
        let (initial_handle, initial_address) = SessionQuorumConsumerServer::new(
            initial_service_for_server,
            pki.server_config(&server_spiffe),
            authorizer.clone(),
        )
        .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
        .await
        .expect("start initial consumer listener");

        let journal_directory = tempfile::tempdir().expect("journal directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            std::fs::set_permissions(
                journal_directory.path(),
                std::fs::Permissions::from_mode(0o700),
            )
            .expect("private journal directory");
        }
        let journal_path = journal_directory.path().join("prepared.sqlite");
        let journal_key = [0x91; 32];
        let initial_journal = Arc::new(
            PreparedFencedTransitionJournal::create_new(
                &journal_path,
                PreparedFencedTransitionJournalKey::from_bytes(journal_key),
            )
            .expect("open prepared journal"),
        );
        let initial_client = fenced_consumer_backend(
            client_kind,
            &pki,
            initial_address,
            &server_spiffe,
            &client_spiffe,
            voter_authority.clone(),
        );
        let initial_physical = Arc::clone(&initial_client.backend);
        let initial_provider = CountingKeyProvider::with_active_session_key();
        let initial_outer: Arc<dyn SessionBackend> = Arc::new(
            EncryptingSessionBackend::new(
                Arc::clone(&initial_physical),
                Arc::clone(&initial_provider),
                "consumer-v2-protected",
            )
            .with_fenced_transition_journal(Arc::clone(&initial_journal)),
        );

        assert!(matches!(
            initial_outer
                .fenced_transition_capability()
                .await
                .expect("capability"),
            Some(AtomicFencedTransitionCapability::V2)
        ));
        let prepared = initial_outer
            .prepare_fenced_transition(fenced_create_request(0xa1))
            .await
            .expect("prepare protected transition");
        assert_eq!(
            initial_provider.calls(),
            1,
            "preparation uses exactly one provider operation"
        );
        let request_id = prepared.request_id();
        let expected_token = Zeroizing::new(prepared.as_bytes().to_vec());
        assert!(matches!(
            initial_outer.fenced_transition(&prepared).await,
            Err(FencedTransitionExecuteError::OutcomeUnknown { request_id: recovered_id })
                if recovered_id == request_id
        ));
        assert_eq!(
            initial_service
                .physical_payload_encoding()
                .expect("initial service observed physical transition"),
            SessionPayloadEncoding::EnvelopeV1
        );
        assert!(
            !initial_service.physical_payload_is_logical(),
            "the physical consumer request remains sealed"
        );

        drop(initial_outer);
        drop(initial_physical);
        drop(initial_journal);
        initial_client.shutdown().await;
        drop(initial_provider);
        drop(prepared);
        initial_handle.abort_and_wait().await;

        let replacement_service = Arc::new(store.consumer_service());
        let (replacement_handle, replacement_address) = SessionQuorumConsumerServer::new(
            replacement_service,
            pki.server_config(&server_spiffe),
            authorizer,
        )
        .listen("127.0.0.1:0".parse::<SocketAddr>().expect("listen address"))
        .await
        .expect("start replacement consumer listener");
        let replacement_journal = Arc::new(
            PreparedFencedTransitionJournal::open_existing(
                &journal_path,
                PreparedFencedTransitionJournalKey::from_bytes(journal_key),
            )
            .expect("reopen prepared journal"),
        );
        let replacement_client = fenced_consumer_backend(
            client_kind,
            &pki,
            replacement_address,
            &server_spiffe,
            &client_spiffe,
            voter_authority,
        );
        let replacement_physical = Arc::clone(&replacement_client.backend);
        let replacement_provider = CountingKeyProvider::empty();
        let replacement_outer: Arc<dyn SessionBackend> = Arc::new(
            EncryptingSessionBackend::new(
                Arc::clone(&replacement_physical),
                Arc::clone(&replacement_provider),
                "consumer-v2-protected",
            )
            .with_fenced_transition_journal(replacement_journal),
        );
        let recovered = match replacement_outer
            .recover_prepared_fenced_transition(request_id)
            .await
            .expect("recover prepared transition")
        {
            PreparedFencedTransitionLookup::Found(prepared) => prepared,
            PreparedFencedTransitionLookup::Absent => panic!("prepared transition was lost"),
            _ => panic!("prepared transition lookup was unsupported"),
        };
        let recovered_is_exact = recovered.as_bytes() == expected_token.as_slice();
        assert!(recovered_is_exact, "recovered token is exact");

        let _outcome = replacement_outer
            .fenced_transition(&recovered)
            .await
            .expect("recover exact transition");
        assert!(matches!(
            replacement_outer
                .fenced_transition_status(&recovered)
                .await
                .expect("recover transition status"),
            FencedTransitionStatus::Recorded(_)
        ));
        assert_eq!(
            replacement_provider.calls(),
            0,
            "recovery never invokes the fresh provider"
        );
        assert!(matches!(
            replacement_outer
                .prepare_fenced_transition(fenced_create_request(0xa2))
                .await,
            Err(StoreError::FencedTransitionRequestConflict)
        ));
        assert_eq!(
            replacement_provider.calls(),
            0,
            "same-ID replacement is rejected before provider work"
        );

        drop(replacement_outer);
        drop(replacement_physical);
        replacement_client.shutdown().await;
        replacement_handle.abort_and_wait().await;
        drop(store);
        drop(snapshots);
    }
}

// The real consensus service runs all three authenticated voter transports at
// once. The maximum protected envelope is intentionally exercised on a
// multithreaded runtime so this remains the production topology rather than a
// serial in-process approximation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_commits_maximum_plan_and_result_then_established_terminal(
) {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let ingress = leader;
    let server_spiffe = three_voter_spiffe(ingress);
    let client_spiffe = spiffe("three-voter-roster-maximum-client");
    let authorizer = three_voter_authorizer(&fleet.stores[ingress], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(ingress);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(ingress),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[ingress].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    assert_eq!(
        roster_ingress.expected_roster_attestation_trust_root_identity(),
        Some(RosterIngressSigner::trust_root(attestor.as_ref()).identity()),
        "the fixed quorum must expose the same root that certifies /3 ingress"
    );
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("maximum protected-roster listener"),
    )
    .await
    .expect("start maximum protected-roster listener");

    // Establish the incumbent record through the public SessionBackend
    // boundary. The protected roster is therefore a real checked successor,
    // never a direct test insertion into SQLite or consensus state.
    let setup_directory = tempfile::tempdir().expect("protected-roster journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            setup_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private protected-roster journal directory");
    }
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let setup_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let setup_physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(setup_client)
            .expect("public stateless SessionBackend"),
    );
    let setup_outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            setup_physical,
            Arc::clone(&setup_provider),
            "three-voter-protected-roster",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                setup_directory.path().join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0x7a; 32]),
            )
            .expect("create protected-roster SessionBackend journal"),
        )),
    );
    let key = test_key();
    let owner = OwnerId::new("three-voter-roster-owner").expect("roster owner");
    let setup_lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        Duration::from_secs(60),
    )
    .expect("incumbent roster lease");
    let setup = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xb1; 16]),
        setup_lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner: owner.clone(),
            fence: setup_lease
                .committed_fence()
                .expect("incumbent roster fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-roster-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0x51]),
        }),
    )
    .expect("incumbent protected roster record");
    let setup = setup_outer
        .prepare_fenced_transition(setup)
        .await
        .expect("prepare incumbent through SessionBackend");
    let setup = setup_outer
        .fenced_transition(&setup)
        .await
        .expect("commit incumbent through SessionBackend");
    let roster_lease = setup.lease().clone();
    let roster_generation = setup.committed_generation();
    let sequence_before = fleet.application_sequences().await[leader];
    let log_before = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("protected-roster proposal baseline");
    fleet.wait_all_application_sequences(sequence_before).await;

    let persistent = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    assert!(persistent.fenced_mutation_roster_transport_enabled());
    assert_eq!(
        SESSION_QUORUM_CONSUMER_ROSTER_ALPN,
        b"opc-session-consumer/3"
    );
    assert_eq!(SESSION_QUORUM_CONSUMER_ROSTER_TRANSPORT_REVISION, 5);
    let shutdown_client = persistent.clone();
    let provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive roster concurrency"),
        )
        .expect("compose public protected-roster provider adapter");
    let roster_client = adapter.client().clone();

    let protected_plan = vec![0x70; FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES];
    let protected_result = vec![0x72; FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES];
    let terminal_state_type = StateType::from_static("three-voter-roster-established");
    let mut expected_terminal = StoredSessionRecord {
        key: key.clone(),
        generation: roster_generation.next().expect("terminal generation"),
        owner: owner.clone(),
        fence: roster_lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: terminal_state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([]),
    };
    let envelope_overhead = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-protected-roster",
    )
    .await
    .expect("derive SDK checkpoint envelope overhead")
    .as_bytes()
    .len();
    let terminal_plaintext =
        vec![0x73; FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES - envelope_overhead];
    expected_terminal.payload = EncryptedSessionPayload::new(&terminal_plaintext);
    let protected_checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-protected-roster",
    )
    .await
    .expect("seal exact maximum checkpoint through SessionBackend provider")
    .as_bytes()
    .to_vec();
    assert_eq!(protected_plan.len(), FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES);
    assert_eq!(
        protected_checkpoint.len(),
        FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES
    );
    assert_eq!(
        protected_result.len(),
        FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES
    );
    expected_terminal.payload = EncryptedSessionPayload::try_envelope(&protected_checkpoint)
        .expect("canonical maximum checkpoint envelope");
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 1; 16]).expect("stable opaque member ID"),
                vec![0xd0, ordinal],
                u64::from(ordinal) + 41,
            )
            .expect("ordered opaque roster member")
        })
        .collect::<Vec<_>>();
    let proposal = AdmissionProposal::new(
        FencedMutationRosterProfile::v1(),
        RosterId::from_bytes([0xb2; 16]).expect("stable roster ID"),
        members.clone(),
        EstablishedMutation::put_checkpoint(terminal_state_type),
        protected_plan.clone(),
        protected_checkpoint.clone(),
        protected_result.clone(),
    )
    .expect("maximum protected roster proposal");
    let mut admission = roster_client
        .prepare(roster_lease, roster_generation, proposal)
        .expect("prepare exact protected roster body");
    let mut roster = match roster_client
        .admit(&mut admission)
        .await
        .expect("one real PollAdmit")
    {
        AdmissionOutcome::Admitted(active) => DurableCrashRecoveredRoster::Active(active),
        AdmissionOutcome::NotTransmitted => {
            panic!(
                "fresh maximum PollAdmit must reach the authenticated roster ingress; ingress calls={}",
                transport.roster_admission_calls.load(Ordering::SeqCst)
            )
        }
        AdmissionOutcome::OutcomeUnknown(_) => {
            let mut recovered = None;
            for attempt in 0..PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                match roster_client.admission_status(&admission).await {
                    Ok(RecoveryOutcome::Admitted(value)) => {
                        recovered = Some(value);
                        break;
                    }
                    Ok(RecoveryOutcome::Terminal(_)) | Ok(RecoveryOutcome::Compacted) => {
                        panic!("lost maximum PollAdmit reply cannot already be terminal")
                    }
                    Err(RosterClientError::Unavailable)
                    | Err(RosterClientError::AdmissionRecordMissing) => {
                        if attempt + 1 < PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(_) => {
                        panic!("exact maximum PollAdmit status readback rejected its bound request")
                    }
                }
            }
            let Some(recovered) = recovered else {
                let applied = fleet.application_sequence_observation().await;
                let (decoded, decode_failures, nonempty) = fleet.append_entries_observation();
                panic!(
                    "maximum PollAdmit remained ambiguous after bounded same-request readback; applied={applied:?}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}"
                )
            };
            DurableCrashRecoveredRoster::Recovered(recovered)
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 1),
        "PollAdmitted appends exactly one real quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(roster.members(), members.as_slice());
    assert_eq!(roster.protected_plan(), protected_plan);

    let mut proofs = Vec::with_capacity(6);
    match &mut roster {
        DurableCrashRecoveredRoster::Active(active) => {
            for ordinal in 0_u8..6 {
                let mut member = active
                    .member(MemberOrdinal::new(ordinal).expect("member ordinal"))
                    .expect("issue exactly one ordered member");
                assert!(matches!(
                    roster_client
                        .prepare_member(&mut member)
                        .await
                        .expect("provider-local prepare"),
                    MemberPrepareOutcome::Prepared
                ));
                match roster_client
                    .execute(&mut member)
                    .await
                    .expect("provider-local execute")
                {
                    ExecuteOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("fresh member effect must be conclusive"),
                }
            }
        }
        DurableCrashRecoveredRoster::Recovered(recovered) => {
            for ordinal in 0_u8..6 {
                let mut member = recovered
                    .member(MemberOrdinal::new(ordinal).expect("recovered member ordinal"))
                    .expect("issue exactly one recovered member");
                assert!(matches!(
                    roster_client
                        .status(&mut member)
                        .await
                        .expect("provider-local recovery status"),
                    MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
                ));
                match roster_client
                    .adopt(&mut member)
                    .await
                    .expect("provider-local exact adoption")
                {
                    MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("NotFound cannot bypass exact member adoption"),
                }
            }
        }
    }
    let recovered_after_ambiguous_admission =
        matches!(&roster, DurableCrashRecoveredRoster::Recovered(_));
    assert_eq!(
        provider.prepare_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            0
        } else {
            6
        }
    );
    assert_eq!(
        provider.execute_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            0
        } else {
            6
        }
    );
    assert_eq!(
        provider.status_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            6
        } else {
            0
        }
    );
    assert_eq!(
        provider.adopt_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            6
        } else {
            0
        }
    );
    assert_eq!(
        provider.executions(),
        members
            .iter()
            .enumerate()
            .map(|(ordinal, member)| (
                u8::try_from(ordinal).expect("six member ordinal"),
                *member.operation_id().as_bytes(),
                member.descriptor().to_vec(),
                member.expected_version(),
            ))
            .collect::<Vec<_>>()
    );
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 1),
        "six provider effects and their local journal transitions append no quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);

    let proofs = CompleteProofSet::new(proofs).expect("six SDK-issued conclusive proofs");
    assert_eq!(proofs.len(), 6);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    let mut terminal = roster_client
        .prepare_terminal(roster.for_terminal(), &proofs)
        .await
        .expect("bind the six proofs to one exact terminal body");
    #[cfg(feature = "test-control")]
    let terminal_observation = ProtectedRosterTerminalObservationForTest::new(&fleet.backends)
        .await
        .expect("observe the three actual terminal storage backends");
    let terminalize_started = Instant::now();
    let terminalize_outcome = roster_client
        .terminalize(&mut terminal)
        .await
        .expect("one real Terminalize");
    let mut publication = match terminalize_outcome {
        TerminalizationOutcome::Committed(TerminalReceipt::Established(established)) => {
            assert_eq!(established.protected_checkpoint(), protected_checkpoint);
            assert_eq!(established.protected_result(), protected_result);
            established.into_publication()
        }
        TerminalizationOutcome::Committed(TerminalReceipt::Aborted(_)) => {
            panic!("six applied proofs must not commit an Aborted protected terminal")
        }
        TerminalizationOutcome::NotTransmitted => {
            panic!("fresh protected terminal must return its committed Established receipt")
        }
        TerminalizationOutcome::OutcomeUnknown => {
            let terminalize_elapsed_millis = terminalize_started.elapsed().as_millis();
            let terminal_status_started = Instant::now();
            let mut committed = None;
            for attempt in 0..PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                match roster_client.terminal_status(&mut terminal).await {
                    Ok(TerminalStatus::Committed(TerminalReceipt::Established(established))) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                        committed = Some(established);
                        break;
                    }
                    Ok(TerminalStatus::Committed(TerminalReceipt::Aborted(_)))
                    | Ok(TerminalStatus::Compacted) => {
                        panic!("six conclusive Applied proofs cannot recover as non-Established")
                    }
                    Ok(TerminalStatus::Admitted)
                    | Err(RosterClientError::Unavailable)
                    | Err(RosterClientError::AdmissionRecordMissing) => {
                        if attempt + 1 < PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(_) => {
                        panic!("exact maximum terminal status readback rejected its bound body")
                    }
                }
            }
            let terminal_status_elapsed_millis = terminal_status_started.elapsed().as_millis();
            if let Some(established) = committed {
                established.into_publication()
            } else {
                let applied = fleet.application_sequence_observation().await;
                let applied_deltas = applied.map(|sequence| {
                    sequence.map(|sequence| sequence.saturating_sub(sequence_before))
                });
                let terminal_record_materialized = futures_util::future::join_all(
                    fleet.stores.iter().map(|store| store.get(&key)),
                )
                .await
                .iter()
                .all(|record| matches!(record, Ok(Some(record)) if record == &expected_terminal));
                let (decoded, decode_failures, nonempty) = fleet.append_entries_observation();
                panic!(
                "protected terminal remained ambiguous after bounded exact-body readback; terminalize_elapsed_millis={terminalize_elapsed_millis}; terminal_status_elapsed_millis={terminal_status_elapsed_millis}; sequence_before={sequence_before}; applied={applied:?}; applied_deltas={applied_deltas:?}; terminal_record_materialized={terminal_record_materialized}; ingress_admission_calls={}; ingress_admission_recorded_responses={}; ingress_terminal_calls={}; ingress_terminal_recorded_responses={}; ingress_terminal_response_completions={}; ingress_terminal_outcome_unknown_responses={}; ingress_terminal_not_transmitted_responses={}; ingress_terminal_rejected_responses={}; ingress_terminal_response_elapsed_millis={}; terminal_status_server={}; terminal_apply_timings={}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}",
                transport.roster_admission_calls.load(Ordering::SeqCst),
                transport
                    .roster_admission_recorded_responses
                    .load(Ordering::SeqCst),
                transport.roster_terminal_calls.load(Ordering::SeqCst),
                transport
                    .roster_terminal_recorded_responses
                    .load(Ordering::SeqCst),
                transport
                    .roster_terminal_response_completions
                    .load(Ordering::SeqCst),
                transport
                    .roster_terminal_outcome_unknown_responses
                    .load(Ordering::SeqCst),
                transport
                    .roster_terminal_not_transmitted_responses
                    .load(Ordering::SeqCst),
                transport
                    .roster_terminal_rejected_responses
                    .load(Ordering::SeqCst),
                transport
                    .roster_terminal_response_elapsed_millis
                    .load(Ordering::SeqCst),
                protected_roster_terminal_status_response_diagnostic(transport.as_ref()),
                protected_roster_terminal_apply_timing_diagnostic(&terminal_observation),
            )
            }
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 2)
        .await;
    #[cfg(feature = "test-control")]
    {
        let timings = terminal_observation.timings();
        assert_eq!(
            [
                timings.decode_and_proof_count,
                timings.terminalization_preparation_count,
                timings.production_apply_count,
                timings.committed_outcome_count,
                timings.replication_notification_count,
                timings.transaction_remainder_commit_count,
            ],
            [THREE_VOTER_COUNT as u64; 6],
            "the terminal applies each fixed storage phase exactly once on every voter"
        );
    }
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 2),
        "terminalization is the second and final fresh-success quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 1);
    adapter
        .publish(&mut publication)
        .await
        .expect("publication needs the exact Established receipt");
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before + 2; THREE_VOTER_COUNT],
        "the Established-only authority read and provider-local publication cannot append a roster proposal"
    );
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 2),
        "publication cannot append a third fresh-success quorum proposal",
    );
    for store in &fleet.stores {
        assert_eq!(
            store
                .get(&key)
                .await
                .expect("replicated terminal row")
                .as_ref(),
            Some(&expected_terminal)
        );
    }
    let plaintext = expected_terminal
        .payload
        .decrypt(
            setup_provider.as_ref(),
            &expected_terminal.key,
            &expected_terminal.state_type,
            expected_terminal.generation,
            expected_terminal.fence,
            "three-voter-protected-roster",
        )
        .await
        .expect("decrypt exact established checkpoint");
    assert_eq!(plaintext.as_slice(), terminal_plaintext.as_slice());

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

// The real consensus service runs all three authenticated voter transports at
// once. The maximum protected envelope is intentionally exercised on a
// multithreaded runtime so this remains the production topology rather than a
// serial in-process approximation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_creates_absent_record_then_established_terminal() {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let ingress = leader;
    let server_spiffe = three_voter_spiffe(ingress);
    let client_spiffe = spiffe("three-voter-roster-maximum-client");
    let authorizer = three_voter_authorizer(&fleet.stores[ingress], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(ingress);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(ingress),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[ingress].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    assert_eq!(
        roster_ingress.expected_roster_attestation_trust_root_identity(),
        Some(RosterIngressSigner::trust_root(attestor.as_ref()).identity()),
        "the fixed quorum must expose the same root that certifies /3 ingress"
    );
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_loss(
        consumer,
        roster_ingress,
        true,
        true,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("maximum protected-roster listener"),
    )
    .await
    .expect("start maximum protected-roster listener");

    // Acquire authority through the public SessionBackend boundary while
    // deliberately leaving the authoritative session row absent. The roster
    // admission itself must reserve that exact absence; a synthetic pre-seed
    // would leave fresh product sessions unable to use this contract.
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let setup_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let key = test_key();
    let owner = OwnerId::new("three-voter-roster-owner").expect("roster owner");
    let roster_lease = setup_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xb1; 16]),
            key.clone(),
            owner.clone(),
            Duration::from_secs(60),
        )
        .await
        .expect("fresh absent-record roster lease");
    let roster_generation = Generation::new(1);
    for store in &fleet.stores {
        assert!(
            store
                .get(&key)
                .await
                .expect("fresh authoritative read")
                .is_none(),
            "lease acquisition must not pre-seed the protected business row"
        );
    }
    let lease_sequence = fleet.application_sequences().await[leader];
    fleet.wait_all_application_sequences(lease_sequence).await;

    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    assert!(persistent.fenced_mutation_roster_v2_transport_enabled());
    assert!(!persistent.fenced_mutation_roster_transport_enabled());
    assert_eq!(
        SESSION_QUORUM_CONSUMER_ROSTER_V2_ALPN,
        b"opc-session-consumer/4"
    );
    assert_eq!(SESSION_QUORUM_CONSUMER_ROSTER_V2_TRANSPORT_REVISION, 6);
    let shutdown_client = persistent.clone();
    let provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive roster concurrency"),
        )
        .expect("compose public protected-roster provider adapter");
    let roster_client = adapter.client().clone();

    let protected_plan = vec![0x70; FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES];
    let protected_result = vec![0x72; FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES];
    let terminal_state_type = StateType::from_static("three-voter-roster-established");
    let mut expected_terminal = StoredSessionRecord {
        key: key.clone(),
        generation: roster_generation,
        owner: owner.clone(),
        fence: roster_lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: terminal_state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([]),
    };
    let envelope_overhead = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-protected-roster",
    )
    .await
    .expect("derive SDK checkpoint envelope overhead")
    .as_bytes()
    .len();
    let terminal_plaintext =
        vec![0x73; FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES - envelope_overhead];
    expected_terminal.payload = EncryptedSessionPayload::new(&terminal_plaintext);
    let protected_checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-protected-roster",
    )
    .await
    .expect("seal exact maximum checkpoint through SessionBackend provider")
    .as_bytes()
    .to_vec();
    assert_eq!(protected_plan.len(), FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES);
    assert_eq!(
        protected_checkpoint.len(),
        FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES
    );
    assert_eq!(
        protected_result.len(),
        FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES
    );
    expected_terminal.payload = EncryptedSessionPayload::try_envelope(&protected_checkpoint)
        .expect("canonical maximum checkpoint envelope");
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 1; 16]).expect("stable opaque member ID"),
                vec![0xd0, ordinal],
                u64::from(ordinal) + 41,
            )
            .expect("ordered opaque roster member")
        })
        .collect::<Vec<_>>();
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        RosterId::from_bytes([0xb2; 16]).expect("stable roster ID"),
        members.clone(),
        terminal_state_type,
        protected_plan.clone(),
        protected_checkpoint.clone(),
        protected_result.clone(),
    )
    .expect("maximum protected roster proposal");
    // Maximum-size checkpoint construction is intentionally expensive and is
    // outside the admission measurement. Refresh the same exact authority at
    // the public boundary immediately before PollAdmit so a loaded test host
    // cannot turn payload preparation time into a lease-expiry result. The
    // renewal preserves the key, owner, and fence; the baseline below excludes
    // that explicit setup mutation and still proves PollAdmit appends once.
    let roster_lease = setup_client
        .renew_with_id(
            SessionConsumerRequestId::from_bytes([0xb3; 16]),
            roster_lease,
            Duration::from_secs(60),
        )
        .await
        .expect("refresh exact roster lease immediately before admission");
    assert_eq!(roster_lease.key(), &key);
    assert_eq!(roster_lease.owner(), &owner);
    assert_eq!(roster_lease.fence(), expected_terminal.fence);
    let sequence_before = fleet.application_sequences().await[leader];
    let log_before = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("protected-roster proposal baseline");
    let mut admission = roster_client
        .prepare_absent(roster_lease, proposal)
        .expect("prepare exact protected roster body");
    let admission_outcome = roster_client
        .admit(&mut admission)
        .await
        .expect("one real PollAdmit");
    assert!(
        matches!(&admission_outcome, AdmissionOutcome::OutcomeUnknown(_)),
        "the injectable committed admission reply loss must leave the client ambiguous"
    );
    let mut roster = match admission_outcome {
        AdmissionOutcome::Admitted(active) => DurableCrashRecoveredRoster::Active(active),
        AdmissionOutcome::NotTransmitted => {
            panic!(
                "fresh maximum PollAdmit must reach the authenticated roster ingress; ingress calls={}",
                transport.roster_admission_calls.load(Ordering::SeqCst)
            )
        }
        AdmissionOutcome::OutcomeUnknown(_) => {
            // The response-loss wrapper returns only after the leader has
            // committed and applied the admission.  A linearizable status read
            // may legitimately bring a follower's application metric up to
            // that already-committed index, so follower application counters
            // are not a mutation boundary.  The exact leader log assertion
            // below proves the whole admission/status sequence appended only
            // the one PollAdmit proposal without delaying this lease-bound
            // read behind follower convergence.
            let mut recovered = None;
            for attempt in 0..PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                match roster_client.admission_status(&admission).await {
                    Ok(RecoveryOutcome::Admitted(value)) => {
                        recovered = Some(value);
                        break;
                    }
                    Ok(RecoveryOutcome::Terminal(_)) | Ok(RecoveryOutcome::Compacted) => {
                        panic!("lost maximum PollAdmit reply cannot already be terminal")
                    }
                    Err(RosterClientError::Unavailable)
                    | Err(RosterClientError::AdmissionRecordMissing) => {
                        if attempt + 1 < PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(RosterClientError::AuthorityRejected) => {
                        panic!("exact maximum PollAdmit status authority was rejected")
                    }
                    Err(_) => {
                        panic!("exact maximum PollAdmit status readback rejected its bound request")
                    }
                }
            }
            let Some(recovered) = recovered else {
                let applied = fleet.application_sequence_observation().await;
                let (decoded, decode_failures, nonempty) = fleet.append_entries_observation();
                panic!(
                    "maximum PollAdmit remained ambiguous after bounded same-request readback; applied={applied:?}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}"
                )
            };
            DurableCrashRecoveredRoster::Recovered(recovered)
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 1),
        "PollAdmitted appends exactly one real quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(roster.members(), members.as_slice());
    assert_eq!(roster.protected_plan(), protected_plan);

    let mut proofs = Vec::with_capacity(6);
    match &mut roster {
        DurableCrashRecoveredRoster::Active(active) => {
            for ordinal in 0_u8..6 {
                let mut member = active
                    .member(MemberOrdinal::new(ordinal).expect("member ordinal"))
                    .expect("issue exactly one ordered member");
                assert!(matches!(
                    roster_client
                        .prepare_member(&mut member)
                        .await
                        .expect("provider-local prepare"),
                    MemberPrepareOutcome::Prepared
                ));
                match roster_client
                    .execute(&mut member)
                    .await
                    .expect("provider-local execute")
                {
                    ExecuteOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("fresh member effect must be conclusive"),
                }
            }
        }
        DurableCrashRecoveredRoster::Recovered(recovered) => {
            for ordinal in 0_u8..6 {
                let mut member = recovered
                    .member(MemberOrdinal::new(ordinal).expect("recovered member ordinal"))
                    .expect("issue exactly one recovered member");
                assert!(matches!(
                    roster_client
                        .status(&mut member)
                        .await
                        .expect("provider-local recovery status"),
                    MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
                ));
                match roster_client
                    .adopt(&mut member)
                    .await
                    .expect("provider-local exact adoption")
                {
                    MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("NotFound cannot bypass exact member adoption"),
                }
            }
        }
    }
    let recovered_after_ambiguous_admission =
        matches!(&roster, DurableCrashRecoveredRoster::Recovered(_));
    assert_eq!(
        provider.prepare_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            0
        } else {
            6
        }
    );
    assert_eq!(
        provider.execute_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            0
        } else {
            6
        }
    );
    assert_eq!(
        provider.status_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            6
        } else {
            0
        }
    );
    assert_eq!(
        provider.adopt_calls.load(Ordering::SeqCst),
        if recovered_after_ambiguous_admission {
            6
        } else {
            0
        }
    );
    assert_eq!(
        provider.executions(),
        members
            .iter()
            .enumerate()
            .map(|(ordinal, member)| (
                u8::try_from(ordinal).expect("six member ordinal"),
                *member.operation_id().as_bytes(),
                member.descriptor().to_vec(),
                member.expected_version(),
            ))
            .collect::<Vec<_>>()
    );
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 1),
        "six provider effects and their local journal transitions append no quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);

    let proofs = CompleteProofSet::new(proofs).expect("six SDK-issued conclusive proofs");
    assert_eq!(proofs.len(), 6);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    let provider_calls_before_terminal = (
        provider.prepare_calls.load(Ordering::SeqCst),
        provider.execute_calls.load(Ordering::SeqCst),
        provider.status_calls.load(Ordering::SeqCst),
        provider.adopt_calls.load(Ordering::SeqCst),
    );
    let mut terminal = roster_client
        .prepare_terminal(roster.for_terminal(), &proofs)
        .await
        .expect("bind the six proofs to one exact terminal body");
    #[cfg(feature = "test-control")]
    let terminal_observation = ProtectedRosterTerminalObservationForTest::new(&fleet.backends)
        .await
        .expect("observe the three actual terminal storage backends");
    let terminalize_started = Instant::now();
    let terminalize_outcome = roster_client
        .terminalize(&mut terminal)
        .await
        .expect("one real Terminalize");
    assert!(
        matches!(&terminalize_outcome, TerminalizationOutcome::OutcomeUnknown),
        "the injectable committed terminal reply loss must leave the client ambiguous"
    );
    let mut publication = match terminalize_outcome {
        TerminalizationOutcome::Committed(TerminalReceipt::Established(established)) => {
            assert_eq!(established.protected_checkpoint(), protected_checkpoint);
            assert_eq!(established.protected_result(), protected_result);
            established.into_publication()
        }
        TerminalizationOutcome::Committed(TerminalReceipt::Aborted(_)) => {
            panic!("six applied proofs must not commit an Aborted protected terminal")
        }
        TerminalizationOutcome::NotTransmitted => {
            panic!("fresh protected terminal must return its committed Established receipt")
        }
        TerminalizationOutcome::OutcomeUnknown => {
            // The response-loss wrapper parks only after the inner service has
            // produced its Recorded Q2 response. Openraft's metrics and the
            // two follower state machines may still be observing that already
            // committed entry, so first wait for the known second transition
            // to apply everywhere. The readback proof below then fences both
            // applied and last-log indexes: catch-up is allowed here, but a
            // third status-induced proposal is not.
            let terminal_log_index = log_before + 2;
            fleet
                .wait_all_application_sequences(terminal_log_index)
                .await;
            let sequences_before_status = fleet.application_sequences().await;
            let log_indexes_before_status =
                std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                    fleet.stores[index].status().last_log_index
                });
            let terminalize_elapsed_millis = terminalize_started.elapsed().as_millis();
            let terminal_status_started = Instant::now();
            let terminal_status_barriers_before = fleet.read_barrier_calls();
            let terminal_status_diagnostics_before = fleet
                .stores
                .iter()
                .map(|store| {
                    let snapshot = store.diagnostic_snapshot();
                    (
                        snapshot.route_deadline,
                        snapshot.route_metrics_watch_closed,
                        snapshot.raw_read_barrier_unavailable,
                        snapshot.raw_read_barrier_deadline,
                    )
                })
                .collect::<Vec<_>>();
            #[cfg(feature = "test-control")]
            let terminal_status_v2_stage_before = fleet
                .stores
                .iter()
                .map(|store| {
                    let snapshot = store.protected_roster_v2_terminal_status_diagnostic_for_test();
                    (
                        snapshot.barrier_entered,
                        snapshot.backend_entered,
                        snapshot.backend_error,
                        snapshot.backend_invalid_key,
                        snapshot.backend_unavailable,
                        snapshot.backend_other,
                    )
                })
                .collect::<Vec<_>>();
            #[cfg(not(feature = "test-control"))]
            let terminal_status_v2_stage_before = Vec::new();
            #[cfg(feature = "test-control")]
            let terminal_status_v2_validation_stage_before = {
                let snapshot = terminal_observation.validation_stages();
                (
                    snapshot.record_decoded,
                    snapshot.retained_evidence_invariant,
                    snapshot.authority_verified,
                    snapshot.admission_attestation_verified,
                    snapshot.terminal_attestation_verified,
                    snapshot.terminal_proof_and_ingress_verified,
                    snapshot.retained_shape_verified,
                )
            };
            #[cfg(not(feature = "test-control"))]
            let terminal_status_v2_validation_stage_before = (0, 0, 0, 0, 0, 0, 0);
            let mut committed = None;
            for attempt in 0..PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                match roster_client.terminal_status(&mut terminal).await {
                    Ok(TerminalStatus::Committed(TerminalReceipt::Established(established))) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                        committed = Some(established);
                        break;
                    }
                    Ok(TerminalStatus::Committed(TerminalReceipt::Aborted(_)))
                    | Ok(TerminalStatus::Compacted) => {
                        panic!("six conclusive Applied proofs cannot recover as non-Established")
                    }
                    Ok(TerminalStatus::Admitted)
                    | Err(RosterClientError::Unavailable)
                    | Err(RosterClientError::AdmissionRecordMissing) => {
                        if attempt + 1 < PROTECTED_ROSTER_STATUS_READBACK_ATTEMPTS {
                            tokio::task::yield_now().await;
                        }
                    }
                    Err(_) => {
                        panic!("exact maximum terminal status readback rejected its bound body")
                    }
                }
            }
            let terminal_status_elapsed_millis = terminal_status_started.elapsed().as_millis();
            if let Some(established) = committed {
                assert_eq!(
                    fleet.application_sequences().await,
                    sequences_before_status,
                    "exact terminal status readback cannot advance an already-applied roster mutation"
                );
                assert_eq!(
                    std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                        fleet.stores[index].status().last_log_index
                    }),
                    log_indexes_before_status,
                    "exact terminal status readback is observational and cannot append a third roster proposal"
                );
                established.into_publication()
            } else {
                let applied = fleet.application_sequence_observation().await;
                let applied_deltas = applied.map(|sequence| {
                    sequence.map(|sequence| sequence.saturating_sub(sequence_before))
                });
                let terminal_record_materialized = futures_util::future::join_all(
                    fleet.stores.iter().map(|store| store.get(&key)),
                )
                .await
                .iter()
                .all(|record| matches!(record, Ok(Some(record)) if record == &expected_terminal));
                let (decoded, decode_failures, nonempty) = fleet.append_entries_observation();
                panic!(
                    "protected terminal remained ambiguous after bounded exact-body readback; terminalize_elapsed_millis={terminalize_elapsed_millis}; terminal_status_elapsed_millis={terminal_status_elapsed_millis}; sequence_before={sequence_before}; applied={applied:?}; applied_deltas={applied_deltas:?}; terminal_record_materialized={terminal_record_materialized}; ingress_admission_calls={}; ingress_admission_recorded_responses={}; ingress_terminal_calls={}; ingress_terminal_recorded_responses={}; ingress_terminal_response_completions={}; ingress_terminal_outcome_unknown_responses={}; ingress_terminal_not_transmitted_responses={}; ingress_terminal_rejected_responses={}; ingress_terminal_response_elapsed_millis={}; terminal_status_server={}; terminal_status_barrier={}; terminal_apply_timings={}; append_entries_decoded={decoded}; append_entries_decode_failures={decode_failures}; nonempty_append_entries_seen={nonempty}",
                    transport.roster_admission_calls.load(Ordering::SeqCst),
                    transport
                        .roster_admission_recorded_responses
                        .load(Ordering::SeqCst),
                    transport.roster_terminal_calls.load(Ordering::SeqCst),
                    transport
                        .roster_terminal_recorded_responses
                        .load(Ordering::SeqCst),
                    transport
                        .roster_terminal_response_completions
                        .load(Ordering::SeqCst),
                    transport
                        .roster_terminal_outcome_unknown_responses
                        .load(Ordering::SeqCst),
                    transport
                        .roster_terminal_not_transmitted_responses
                        .load(Ordering::SeqCst),
                    transport
                        .roster_terminal_rejected_responses
                        .load(Ordering::SeqCst),
                    transport
                        .roster_terminal_response_elapsed_millis
                        .load(Ordering::SeqCst),
                    protected_roster_terminal_status_response_diagnostic(transport.as_ref()),
                    protected_roster_terminal_status_barrier_diagnostic(
                        &terminal_observation,
                        &fleet,
                        terminal_status_barriers_before,
                        &terminal_status_diagnostics_before,
                        &terminal_status_v2_stage_before,
                        terminal_status_v2_validation_stage_before,
                    ),
                    protected_roster_terminal_apply_timing_diagnostic(&terminal_observation),
                )
            }
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 2)
        .await;
    #[cfg(feature = "test-control")]
    {
        let timings = terminal_observation.timings();
        assert_eq!(
            [
                timings.decode_and_proof_count,
                timings.terminalization_preparation_count,
                timings.production_apply_count,
                timings.committed_outcome_count,
                timings.replication_notification_count,
                timings.transaction_remainder_commit_count,
            ],
            [THREE_VOTER_COUNT as u64; 6],
            "the terminal applies each fixed storage phase exactly once on every voter"
        );
    }
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 2),
        "terminalization is the second and final fresh-success quorum proposal",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        (
            provider.prepare_calls.load(Ordering::SeqCst),
            provider.execute_calls.load(Ordering::SeqCst),
            provider.status_calls.load(Ordering::SeqCst),
            provider.adopt_calls.load(Ordering::SeqCst),
        ),
        provider_calls_before_terminal,
        "terminal receipt recovery must status the exact terminal and never replay provider work",
    );
    adapter
        .publish(&mut publication)
        .await
        .expect("publication needs the exact Established receipt");
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before + 2; THREE_VOTER_COUNT],
        "the Established-only authority read and provider-local publication cannot append a roster proposal"
    );
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 2),
        "publication cannot append a third fresh-success quorum proposal",
    );
    for store in &fleet.stores {
        assert_eq!(
            store
                .get(&key)
                .await
                .expect("replicated terminal row")
                .as_ref(),
            Some(&expected_terminal)
        );
    }
    let plaintext = expected_terminal
        .payload
        .decrypt(
            setup_provider.as_ref(),
            &expected_terminal.key,
            &expected_terminal.state_type,
            expected_terminal.generation,
            expected_terminal.fence,
            "three-voter-protected-roster",
        )
        .await
        .expect("decrypt exact established checkpoint");
    assert_eq!(plaintext.as_slice(), terminal_plaintext.as_slice());

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v2_absent_roster_rejects_authoritative_incumbent_before_provider_work(
) {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-v2-absent-incumbent-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("V2 absent incumbent listener"),
    )
    .await
    .expect("start V2 absent incumbent listener");

    // This is an intentional incumbent fixture, built through the public
    // SessionBackend rather than by reaching into SQLite. The V2 admission
    // below must prove the row collision without calling a roster provider.
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority.clone(),
        ))
        .expect("public V2 absent incumbent SessionBackend"),
    );
    let setup_directory = tempfile::tempdir().expect("V2 absent incumbent journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            setup_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private V2 absent incumbent journal directory");
    }
    let outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            physical,
            Arc::clone(&setup_provider),
            "three-voter-v2-absent-incumbent",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                setup_directory.path().join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0xc3; 32]),
            )
            .expect("create V2 absent incumbent journal"),
        )),
    );
    let key = test_key();
    let owner =
        OwnerId::new("three-voter-v2-absent-incumbent-owner").expect("V2 absent incumbent owner");
    let lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        Duration::from_secs(60),
    )
    .expect("V2 absent incumbent lease");
    let incumbent = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xc4; 16]),
        lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner: owner.clone(),
            fence: lease
                .committed_fence()
                .expect("V2 absent incumbent committed fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-v2-absent-incumbent-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0x91]),
        }),
    )
    .expect("V2 absent incumbent request");
    let incumbent = outer
        .prepare_fenced_transition(incumbent)
        .await
        .expect("prepare V2 absent incumbent");
    let incumbent = outer
        .fenced_transition(&incumbent)
        .await
        .expect("commit V2 absent incumbent");
    let incumbent_before = fleet.stores[leader]
        .get(&key)
        .await
        .expect("read converged V2 incumbent")
        .expect("V2 incumbent is authoritative before admission");
    let log_before = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("V2 absent incumbent roster baseline");
    let sequence_before = log_before;
    fleet.wait_all_application_sequences(sequence_before).await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "the incumbent read barrier and every fixture entry apply before the no-effect V2 admission",
    );

    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    assert!(persistent.fenced_mutation_roster_v2_transport_enabled());
    let shutdown_client = persistent.clone();
    let provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            publication_provider,
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 absent incumbent concurrency"),
        )
        .expect("compose V2 absent incumbent adapter");
    let client = adapter.client().clone();
    let terminal_state_type = StateType::from_static("three-voter-v2-absent-incumbent-created");
    let mut terminal = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(1),
        owner,
        fence: incumbent.lease().fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: terminal_state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0x92]),
    };
    let checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &terminal,
        "three-voter-v2-absent-incumbent",
    )
    .await
    .expect("seal V2 absent incumbent terminal checkpoint")
    .as_bytes()
    .to_vec();
    terminal.payload = EncryptedSessionPayload::try_envelope(&checkpoint)
        .expect("canonical V2 absent incumbent terminal checkpoint");
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 31; 16])
                    .expect("V2 absent incumbent member ID"),
                vec![0xf0, ordinal],
                u64::from(ordinal) + 91,
            )
            .expect("V2 absent incumbent member")
        })
        .collect::<Vec<_>>();
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        RosterId::from_bytes([0xc5; 16]).expect("V2 absent incumbent roster ID"),
        members,
        terminal_state_type,
        vec![0x93],
        checkpoint,
        vec![0x94],
    )
    .expect("V2 absent incumbent proposal");
    let mut admission = client
        .prepare_absent(incumbent.lease().clone(), proposal)
        .expect("prepare V2 absence assertion against incumbent");
    assert!(matches!(
        client.admit(&mut admission).await,
        Err(RosterClientError::AdmissionRecordAlreadyExists)
    ));
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before + 1; THREE_VOTER_COUNT],
        "the incumbent rejection is one committed no-effect admission command",
    );
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        Some(log_before + 1),
        "the no-effect rejection occupies exactly one consensus position",
    );
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 0);
    for store in &fleet.stores {
        assert_eq!(
            store
                .get(&key)
                .await
                .expect("read V2 absent incumbent after rejection")
                .as_ref(),
            Some(&incumbent_before),
            "the rejected V2 create leaves the exact incumbent intact",
        );
    }

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v2_absent_roster_not_found_is_adoption_only() {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-v2-absent-not-found-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("V2 NotFound protected-roster listener"),
    )
    .await
    .expect("start V2 NotFound protected-roster listener");

    let key = test_key();
    let owner = OwnerId::new("three-voter-v2-absent-not-found-owner").expect("V2 NotFound owner");
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let roster_lease = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    )
    .acquire_with_id(
        SessionConsumerRequestId::from_bytes([0xd1; 16]),
        key.clone(),
        owner.clone(),
        Duration::from_secs(60),
    )
    .await
    .expect("V2 NotFound absent roster lease");
    let sequence_before = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter V2 replay baseline");
    fleet.wait_all_application_sequences(sequence_before).await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "all lease commands converge before V2 replay accounting",
    );

    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let shutdown_client = persistent.clone();
    let provider = Arc::new(
        SixMemberRosterEvidenceProvider::sixth_execute_outcome_unknown_then_adopted(
            attestor.clone(),
        ),
    );
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            publication_provider,
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 NotFound concurrency"),
        )
        .expect("compose V2 NotFound protected-roster adapter");
    let client = adapter.client().clone();
    let state_type = StateType::from_static("three-voter-v2-absent-not-found-created");
    let mut expected_terminal = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(1),
        owner,
        fence: roster_lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xd2]),
    };
    let checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-v2-absent-not-found",
    )
    .await
    .expect("seal V2 NotFound checkpoint")
    .as_bytes()
    .to_vec();
    expected_terminal.payload = EncryptedSessionPayload::try_envelope(&checkpoint)
        .expect("canonical V2 NotFound checkpoint");
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 41; 16]).expect("V2 NotFound member ID"),
                vec![0xe0, ordinal],
                u64::from(ordinal) + 101,
            )
            .expect("V2 NotFound member")
        })
        .collect::<Vec<_>>();
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        RosterId::from_bytes([0xd3; 16]).expect("V2 NotFound roster ID"),
        members,
        state_type,
        vec![0xd4],
        checkpoint,
        vec![0xd5],
    )
    .expect("V2 NotFound proposal");
    let mut admission = client
        .prepare_absent(roster_lease, proposal)
        .expect("prepare V2 NotFound roster");
    let mut active = match client
        .admit(&mut admission)
        .await
        .expect("admit V2 NotFound roster")
    {
        AdmissionOutcome::Admitted(active) => active,
        _ => panic!("V2 NotFound fixture needs a returned active roster"),
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;

    for ordinal in 0_u8..5 {
        let mut member = active
            .member(MemberOrdinal::new(ordinal).expect("V2 NotFound member ordinal"))
            .expect("issue conclusive V2 NotFound member");
        assert!(matches!(
            client
                .prepare_member(&mut member)
                .await
                .expect("prepare V2 NotFound member"),
            MemberPrepareOutcome::Prepared
        ));
        assert!(matches!(
            client
                .execute(&mut member)
                .await
                .expect("execute V2 NotFound member"),
            ExecuteOutcome::Conclusive(_)
        ));
    }
    let mut sixth = active
        .member(MemberOrdinal::new(5).expect("V2 NotFound sixth ordinal"))
        .expect("issue V2 NotFound sixth member");
    assert!(matches!(
        client
            .prepare_member(&mut sixth)
            .await
            .expect("prepare V2 NotFound sixth"),
        MemberPrepareOutcome::Prepared
    ));
    assert!(matches!(
        client
            .execute(&mut sixth)
            .await
            .expect("execute V2 NotFound sixth"),
        ExecuteOutcome::Ambiguous(MemberRecoveryStatus::OutcomeUnknown)
    ));
    let mut sixth = sixth
        .into_recoverable()
        .expect("ambiguous V2 NotFound sixth is recovery-only");
    assert!(matches!(
        client
            .status(&mut sixth)
            .await
            .expect("V2 NotFound exact status"),
        MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
    ));
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 6);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        client
            .adopt(&mut sixth)
            .await
            .expect("V2 NotFound exact adoption"),
        MemberRecoveryOutcome::Conclusive(_)
    ));
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before + 1; THREE_VOTER_COUNT],
        "V2 NotFound status and adoption remain outside roster consensus"
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v2_absent_roster_aborted_terminal_retains_absence_and_exact_recovery(
) {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-v2-absent-aborted-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_loss(
        consumer,
        roster_ingress,
        false,
        true,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("V2 Aborted protected-roster listener"),
    )
    .await
    .expect("start V2 Aborted protected-roster listener");

    let key = test_key();
    let owner = OwnerId::new("three-voter-v2-absent-aborted-owner").expect("V2 Aborted owner");
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let lease_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let original_lease = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xd6; 16]),
            key.clone(),
            owner.clone(),
            Duration::from_secs(60),
        )
        .await
        .expect("V2 Aborted absent roster lease");
    for store in &fleet.stores {
        assert!(
            store
                .get(&key)
                .await
                .expect("V2 Aborted absent read")
                .is_none(),
            "the admission lease must leave the V2 business row absent"
        );
    }
    let sequence_before = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter V2 replay baseline");
    fleet.wait_all_application_sequences(sequence_before).await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "all lease commands converge before V2 replay accounting",
    );

    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let shutdown_client = persistent.clone();
    let provider = Arc::new(
        SixMemberRosterEvidenceProvider::execute_outcome_unknown_then_reconciled(attestor.clone()),
    );
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 Aborted concurrency"),
        )
        .expect("compose V2 Aborted protected-roster adapter");
    let client = adapter.client().clone();
    let state_type = StateType::from_static("three-voter-v2-absent-aborted-created");
    let expected_terminal = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(1),
        owner: owner.clone(),
        fence: original_lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xd7]),
    };
    let checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &expected_terminal,
        "three-voter-v2-absent-aborted",
    )
    .await
    .expect("seal V2 Aborted checkpoint")
    .as_bytes()
    .to_vec();
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 51; 16]).expect("V2 Aborted member ID"),
                vec![0xe6, ordinal],
                u64::from(ordinal) + 111,
            )
            .expect("V2 Aborted member")
        })
        .collect::<Vec<_>>();
    let roster_id = RosterId::from_bytes([0xd8; 16]).expect("V2 Aborted roster ID");
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        roster_id,
        members,
        state_type,
        vec![0xd9],
        checkpoint.clone(),
        vec![0xda],
    )
    .expect("V2 Aborted proposal");
    let mut admission = client
        .prepare_absent(original_lease.clone(), proposal)
        .expect("prepare V2 Aborted absence admission");
    let mut active = match client
        .admit(&mut admission)
        .await
        .expect("admit V2 Aborted roster")
    {
        AdmissionOutcome::Admitted(active) => active,
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("fresh V2 Aborted admission must return its exact active roster")
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;

    // Reconcile closes execution for the whole admission, so retain every
    // ambiguous effect before starting the unchanged reconciliation checks.
    let mut recoverable = Vec::with_capacity(6);
    for ordinal in 0_u8..6 {
        let mut member = active
            .member(MemberOrdinal::new(ordinal).expect("V2 Aborted member ordinal"))
            .expect("issue V2 Aborted member");
        assert!(matches!(
            client
                .prepare_member(&mut member)
                .await
                .expect("prepare V2 Aborted member"),
            MemberPrepareOutcome::Prepared
        ));
        assert!(matches!(
            client
                .execute(&mut member)
                .await
                .expect("execute V2 Aborted member"),
            ExecuteOutcome::Ambiguous(MemberRecoveryStatus::OutcomeUnknown)
        ));
        recoverable.push(
            member
                .into_recoverable()
                .expect("ambiguous V2 Aborted member is recovery-only"),
        );
    }
    let mut proofs = Vec::with_capacity(6);
    for mut member in recoverable {
        match client
            .reconcile(&mut member)
            .await
            .expect("reconcile V2 Aborted member")
        {
            MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
            _ => panic!("each V2 Aborted member needs conclusive reconciliation"),
        }
    }
    let proofs = CompleteProofSet::new(proofs).expect("six V2 Aborted proofs");
    let provider_calls_before_terminal = (
        provider.prepare_calls.load(Ordering::SeqCst),
        provider.execute_calls.load(Ordering::SeqCst),
        provider.status_calls.load(Ordering::SeqCst),
        provider.adopt_calls.load(Ordering::SeqCst),
        provider.reconcile_calls.load(Ordering::SeqCst),
    );
    let mut terminal = client
        .prepare_terminal(active.for_terminal(), &proofs)
        .await
        .expect("prepare exact V2 Aborted terminal");
    assert!(matches!(
        client
            .terminalize(&mut terminal)
            .await
            .expect("V2 Aborted committed response loss"),
        TerminalizationOutcome::OutcomeUnknown
    ));
    let terminal_status_sequences = fleet.application_sequences().await;
    match client
        .terminal_status(&mut terminal)
        .await
        .expect("exact V2 Aborted terminal status")
    {
        TerminalStatus::Committed(TerminalReceipt::Aborted(aborted)) => {
            assert_eq!(aborted.protected_checkpoint(), checkpoint);
            assert_eq!(aborted.protected_result(), [0xda]);
        }
        TerminalStatus::Committed(TerminalReceipt::Established(_))
        | TerminalStatus::Admitted
        | TerminalStatus::Compacted => panic!("V2 reconciliation terminal must retain Aborted"),
    }
    assert_eq!(
        fleet.application_sequences().await,
        terminal_status_sequences,
        "exact V2 Aborted status is read-only"
    );
    fleet
        .wait_all_application_sequences(sequence_before + 2)
        .await;
    for store in &fleet.stores {
        assert!(
            store
                .get(&key)
                .await
                .expect("V2 Aborted final absence read")
                .is_none(),
            "an Aborted V2 create must never materialize the business record"
        );
    }
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 0);

    lease_client
        .release_with_id(
            SessionConsumerRequestId::from_bytes([0xdb; 16]),
            original_lease.clone(),
        )
        .await
        .expect("release original V2 Aborted guard");
    let successor = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xdc; 16]),
            key.clone(),
            OwnerId::new("three-voter-v2-absent-aborted-successor")
                .expect("V2 Aborted successor owner"),
            Duration::from_secs(60),
        )
        .await
        .expect("acquire V2 Aborted successor guard");
    assert!(successor.fence() > original_lease.fence());
    let recovery_baseline = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter V2 Aborted recovery baseline");
    fleet
        .wait_all_application_sequences(recovery_baseline)
        .await;
    assert_eq!(
        fleet.application_sequences().await,
        [recovery_baseline; THREE_VOTER_COUNT],
        "all lease/takeover commands converge before V2 recovery accounting",
    );
    let sequences_before_recovery = fleet.application_sequences().await;
    let recovery = AbsentRecoveryInput::new(
        roster_id,
        key.clone(),
        owner.clone(),
        original_lease.fence(),
        successor.clone(),
    )
    .expect("current V2 Aborted recovery input");
    match client
        .recover_absent(&recovery)
        .await
        .expect("recover retained V2 Aborted terminal")
    {
        RecoveryOutcome::Terminal(TerminalReceipt::Aborted(aborted)) => {
            assert_eq!(aborted.protected_checkpoint(), checkpoint);
            assert_eq!(aborted.protected_result(), [0xda]);
        }
        RecoveryOutcome::Terminal(TerminalReceipt::Established(_))
        | RecoveryOutcome::Admitted(_)
        | RecoveryOutcome::Compacted => {
            panic!("V2 Aborted recovery must retain the exact terminal")
        }
    }
    assert_eq!(
        fleet.application_sequences().await,
        sequences_before_recovery,
        "V2 Aborted recovery cannot append a roster mutation"
    );
    assert_eq!(
        (
            provider.prepare_calls.load(Ordering::SeqCst),
            provider.execute_calls.load(Ordering::SeqCst),
            provider.status_calls.load(Ordering::SeqCst),
            provider.adopt_calls.load(Ordering::SeqCst),
            provider.reconcile_calls.load(Ordering::SeqCst),
        ),
        provider_calls_before_terminal,
        "V2 Aborted status and recovery never replay provider work"
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 0);

    lease_client
        .release_with_id(
            SessionConsumerRequestId::from_bytes([0xdd; 16]),
            successor.clone(),
        )
        .await
        .expect("release current V2 Aborted recovery guard");
    let expired = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xde; 16]),
            key.clone(),
            OwnerId::new("three-voter-v2-absent-aborted-expired")
                .expect("V2 Aborted expired owner"),
            Duration::from_millis(20),
        )
        .await
        .expect("acquire deliberately expiring V2 Aborted guard");
    while Timestamp::now_utc() <= expired.expires_at() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let current = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xdf; 16]),
            key.clone(),
            OwnerId::new("three-voter-v2-absent-aborted-current")
                .expect("V2 Aborted current owner"),
            Duration::from_secs(60),
        )
        .await
        .expect("acquire V2 Aborted higher current guard");
    assert!(current.fence() > expired.fence());
    let stale_recovery_baseline = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter V2 stale-recovery baseline");
    fleet
        .wait_all_application_sequences(stale_recovery_baseline)
        .await;
    assert_eq!(
        fleet.application_sequences().await,
        [stale_recovery_baseline; THREE_VOTER_COUNT],
        "the successor lease converges before the read-only stale-recovery probe",
    );
    let sequences_before_stale_recovery = fleet.application_sequences().await;
    let stale = AbsentRecoveryInput::new(
        roster_id,
        key.clone(),
        owner,
        original_lease.fence(),
        expired,
    )
    .expect("expired V2 Aborted recovery input is syntactically valid");
    assert!(matches!(
        client.recover_absent(&stale).await,
        Err(RosterClientError::AuthorityRejected)
    ));
    assert_eq!(
        fleet.application_sequences().await,
        sequences_before_stale_recovery,
        "an expired V2 recovery guard is rejected without a roster mutation"
    );
    assert_eq!(
        (
            provider.prepare_calls.load(Ordering::SeqCst),
            provider.execute_calls.load(Ordering::SeqCst),
            provider.status_calls.load(Ordering::SeqCst),
            provider.adopt_calls.load(Ordering::SeqCst),
            provider.reconcile_calls.load(Ordering::SeqCst),
        ),
        provider_calls_before_terminal,
        "stale V2 recovery authority is rejected before provider work"
    );
    assert!(current.fence() > successor.fence());

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v2_absent_roster_tenant_scope_isolation_preserves_exact_authority()
{
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let tenant_a = TenantId::new("consumer-v2-isolation-a").expect("tenant A");
    let tenant_b = TenantId::new("consumer-v2-isolation-b").expect("tenant B");
    let client_a_spiffe = tenant_spiffe(tenant_a.as_str(), "isolation-client");
    let client_b_spiffe = tenant_spiffe(tenant_b.as_str(), "isolation-client");
    let authorizer = three_voter_authorizer_for_tenants(
        &fleet.stores[leader],
        [
            (client_a_spiffe.clone(), tenant_a.clone()),
            (client_b_spiffe.clone(), tenant_b.clone()),
        ],
    )
    .await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("V2 tenant isolation listener"),
    )
    .await
    .expect("start V2 tenant isolation listener");

    let key_a = tenant_test_key(tenant_a.clone());
    let key_b = tenant_test_key(tenant_b.clone());
    assert_eq!(key_a.stable_id, key_b.stable_id);
    let owner_a = OwnerId::new("v2-isolation-owner-a").expect("owner A");
    let owner_b = OwnerId::new("v2-isolation-owner-b").expect("owner B");
    let lease_client_a = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_a_spiffe,
        fleet.voter_authority(leader),
    );
    let lease_client_b = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_b_spiffe,
        fleet.voter_authority(leader),
    );
    let lease_a = lease_client_a
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xf1; 16]),
            key_a.clone(),
            owner_a.clone(),
            Duration::from_secs(60),
        )
        .await
        .expect("tenant A absent lease");
    let lease_b = lease_client_b
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xf2; 16]),
            key_b.clone(),
            owner_b.clone(),
            Duration::from_secs(60),
        )
        .await
        .expect("tenant B absent lease");
    assert!(lease_a.fence().get() != 0);
    assert!(lease_b.fence() > lease_a.fence());
    let sequence_before = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter tenant-isolation baseline");
    fleet.wait_all_application_sequences(sequence_before).await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "both tenant-scoped leases converge before roster accounting",
    );

    let provider_a = CountingKeyProvider::with_active_session_key_for_tenant(
        tenant_a.clone(),
        "consumer-v2-isolation-key-a",
    );
    let provider_b = CountingKeyProvider::with_active_session_key_for_tenant(
        tenant_b.clone(),
        "consumer-v2-isolation-key-b",
    );
    let state_type = StateType::from_static("three-voter-v2-isolation-created");
    let roster_id = RosterId::from_bytes([0xf3; 16]).expect("shared opaque roster ID");
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 81; 16]).expect("shared opaque member ID"),
                vec![0xf4, ordinal],
                u64::from(ordinal) + 151,
            )
            .expect("shared opaque member")
        })
        .collect::<Vec<_>>();
    let mut expected_a = StoredSessionRecord {
        key: key_a.clone(),
        generation: Generation::new(1),
        owner: owner_a.clone(),
        fence: lease_a.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xf5]),
    };
    let checkpoint_a = EncryptedSessionPayload::encrypt(
        provider_a.as_ref(),
        &expected_a,
        "three-voter-v2-isolation-a",
    )
    .await
    .expect("seal tenant A checkpoint")
    .as_bytes()
    .to_vec();
    expected_a.payload = EncryptedSessionPayload::try_envelope(&checkpoint_a)
        .expect("canonical tenant A checkpoint");
    let mut expected_b = StoredSessionRecord {
        key: key_b.clone(),
        generation: Generation::new(1),
        owner: owner_b.clone(),
        fence: lease_b.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xf6]),
    };
    let checkpoint_b = EncryptedSessionPayload::encrypt(
        provider_b.as_ref(),
        &expected_b,
        "three-voter-v2-isolation-b",
    )
    .await
    .expect("seal tenant B checkpoint")
    .as_bytes()
    .to_vec();
    expected_b.payload = EncryptedSessionPayload::try_envelope(&checkpoint_b)
        .expect("canonical tenant B checkpoint");
    let proposal_a = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        roster_id,
        members.clone(),
        state_type.clone(),
        vec![0xf7],
        checkpoint_a.clone(),
        vec![0xf8],
    )
    .expect("tenant A exact V2 admission");
    let proposal_b = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        roster_id,
        members.clone(),
        state_type.clone(),
        vec![0xf9],
        checkpoint_b.clone(),
        vec![0xfa],
    )
    .expect("tenant B exact V2 admission");

    let persistent_a = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_a_spiffe,
        fleet.voter_authority(leader),
    );
    let shutdown_a = persistent_a.clone();
    let effects_a = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let adapter_a = persistent_a
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&effects_a),
            Arc::new(EstablishedPublicationEvidenceProvider::default()),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("tenant A concurrency"),
        )
        .expect("compose tenant A V2 adapter");
    let client_a = adapter_a.client().clone();
    let persistent_b = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_b_spiffe,
        fleet.voter_authority(leader),
    );
    let shutdown_b = persistent_b.clone();
    let effects_b = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let adapter_b = persistent_b
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&effects_b),
            Arc::new(EstablishedPublicationEvidenceProvider::default()),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("tenant B concurrency"),
        )
        .expect("compose tenant B V2 adapter");
    let client_b = adapter_b.client().clone();

    let mut admission_a = client_a
        .prepare_absent(lease_a.clone(), proposal_a)
        .expect("prepare tenant A exact absence reservation");
    let mut active_a = match client_a.admit(&mut admission_a).await.expect("tenant A Q1") {
        AdmissionOutcome::Admitted(active) => active,
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("tenant A Q1 returns its exact active roster")
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    assert!(fleet.stores[leader]
        .get(&key_b)
        .await
        .expect("tenant B remains absent beside tenant A reservation")
        .is_none());
    let mut admission_b = client_b
        .prepare_absent(lease_b.clone(), proposal_b)
        .expect("prepare tenant B exact absence reservation");
    let mut active_b = match client_b.admit(&mut admission_b).await.expect("tenant B Q1") {
        AdmissionOutcome::Admitted(active) => active,
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("tenant B Q1 returns its exact active roster")
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 2)
        .await;
    for (client, admission, expected_plan) in [
        (&client_a, &admission_a, &[0xf7][..]),
        (&client_b, &admission_b, &[0xf9][..]),
    ] {
        match client
            .admission_status(admission)
            .await
            .expect("exact tenant Q1 status")
        {
            RecoveryOutcome::Admitted(recovered) => {
                assert_eq!(recovered.roster_id(), roster_id);
                assert_eq!(recovered.members(), members.as_slice());
                assert_eq!(recovered.protected_plan(), expected_plan);
            }
            RecoveryOutcome::Terminal(_) | RecoveryOutcome::Compacted => {
                panic!("live tenant reservation remains admitted")
            }
        }
    }
    assert!(matches!(
        AbsentRecoveryInput::new(
            roster_id,
            lease_a.key().clone(),
            owner_a.clone(),
            lease_a.fence(),
            lease_b.clone(),
        ),
        Err(RosterClientError::AuthorityRejected)
    ));
    let cross_tenant_recovery = AbsentRecoveryInput::new(
        roster_id,
        lease_b.key().clone(),
        owner_a.clone(),
        lease_a.fence(),
        lease_b.clone(),
    )
    .expect("syntactically valid cross-tenant recovery input");
    assert!(matches!(
        client_b.recover_absent(&cross_tenant_recovery).await,
        Err(RosterClientError::AuthorityRejected)
    ));

    for (client, active, expected_checkpoint, expected_result) in [
        (&client_a, &mut active_a, &checkpoint_a, &[0xf8][..]),
        (&client_b, &mut active_b, &checkpoint_b, &[0xfa][..]),
    ] {
        let mut proofs = Vec::with_capacity(6);
        for ordinal in 0_u8..6 {
            let mut member = active
                .member(MemberOrdinal::new(ordinal).expect("tenant member ordinal"))
                .expect("tenant member");
            assert!(matches!(
                client
                    .prepare_member(&mut member)
                    .await
                    .expect("tenant prepare"),
                MemberPrepareOutcome::Prepared
            ));
            match client.execute(&mut member).await.expect("tenant execute") {
                ExecuteOutcome::Conclusive(proof) => proofs.push(*proof),
                ExecuteOutcome::NotTransmitted => {
                    panic!("tenant effect is available on the healthy fixed quorum")
                }
                ExecuteOutcome::Ambiguous(_) => panic!("tenant effect is conclusive"),
            }
        }
        let proofs = CompleteProofSet::new(proofs).expect("tenant exact complete proofs");
        let mut terminal = client
            .prepare_terminal(active.for_terminal(), &proofs)
            .await
            .expect("prepare tenant Q2");
        match client.terminalize(&mut terminal).await.expect("tenant Q2") {
            TerminalizationOutcome::Committed(TerminalReceipt::Established(established)) => {
                assert_eq!(established.protected_checkpoint(), expected_checkpoint);
                assert_eq!(established.protected_result(), expected_result);
            }
            TerminalizationOutcome::Committed(TerminalReceipt::Aborted(_))
            | TerminalizationOutcome::NotTransmitted
            | TerminalizationOutcome::OutcomeUnknown => panic!("tenant Q2 commits exactly once"),
        }
    }
    fleet
        .wait_all_application_sequences(sequence_before + 4)
        .await;
    for store in &fleet.stores {
        assert_eq!(
            store.get(&key_a).await.expect("tenant A record").as_ref(),
            Some(&expected_a)
        );
        assert_eq!(
            store.get(&key_b).await.expect("tenant B record").as_ref(),
            Some(&expected_b)
        );
    }
    assert_eq!(effects_a.execute_calls.load(Ordering::SeqCst), 6);
    assert_eq!(effects_b.execute_calls.load(Ordering::SeqCst), 6);
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 2);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 2);

    let foreign_spiffe = tenant_spiffe("consumer-v2-isolation-foreign", "isolation-client");
    let foreign = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &foreign_spiffe,
        fleet.voter_authority(leader),
    );
    let foreign_existing = foreign
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xfb; 16]),
            key_a,
            OwnerId::new("v2-isolation-foreign-owner").expect("foreign owner"),
            Duration::from_secs(60),
        )
        .await;
    let foreign_absent = foreign
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xfc; 16]),
            tenant_test_key(
                TenantId::new("consumer-v2-isolation-foreign").expect("foreign tenant"),
            ),
            OwnerId::new("v2-isolation-foreign-owner").expect("foreign owner"),
            Duration::from_secs(60),
        )
        .await;
    assert!(matches!(
        foreign_existing,
        Err(SessionConsumerLeaseMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable,
        })
    ));
    assert!(matches!(
        foreign_absent,
        Err(SessionConsumerLeaseMutationError::NotTransmitted {
            cause: SessionConsumerClientError::Unavailable,
        })
    ));

    shutdown_a.shutdown().await;
    shutdown_b.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v1_ingress_rejects_v2_absent_roster_before_provider_work() {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-v1-v2-capability-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("mixed V1/V2 protected-roster listener"),
    )
    .await
    .expect("start mixed V1/V2 protected-roster listener");

    let key = test_key();
    let owner = OwnerId::new("three-voter-v1-v2-capability-owner").expect("mixed V1/V2 owner");
    let lease = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    )
    .acquire_with_id(
        SessionConsumerRequestId::from_bytes([0xe1; 16]),
        key.clone(),
        owner.clone(),
        Duration::from_secs(60),
    )
    .await
    .expect("mixed V1/V2 absent lease");
    let sequence_before = fleet.application_sequences().await[leader];
    fleet.wait_all_application_sequences(sequence_before).await;
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let state_type = StateType::from_static("three-voter-v1-v2-capability-created");
    let terminal = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(1),
        owner,
        fence: lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xe2]),
    };
    let checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &terminal,
        "three-voter-v1-v2-capability",
    )
    .await
    .expect("seal mixed V1/V2 checkpoint")
    .as_bytes()
    .to_vec();
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 61; 16]).expect("mixed V1/V2 member ID"),
                vec![0xe3, ordinal],
                u64::from(ordinal) + 121,
            )
            .expect("mixed V1/V2 member")
        })
        .collect::<Vec<_>>();
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        RosterId::from_bytes([0xe4; 16]).expect("mixed V1/V2 roster ID"),
        members.clone(),
        state_type,
        vec![0xe5],
        checkpoint,
        vec![0xe6],
    )
    .expect("mixed V1/V2 absent proposal");
    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let shutdown_client = persistent.clone();
    let provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive mixed V1/V2 concurrency"),
        )
        .expect("compose V2 client against V1 ingress");
    let client = adapter.client().clone();
    let mut admission = client
        .prepare_absent(lease, proposal)
        .expect("prepare V2 body before mixed-capability ingress");
    let rejected = client.admit(&mut admission).await;
    assert!(
        matches!(rejected, Err(RosterClientError::TerminalConflict)),
        "the V1-only listener rejects /4 during TLS before any Call byte: {rejected:?}"
    );
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "mixed V1/V2 capability rejection cannot append a roster mutation"
    );
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_v2_absent_roster_replays_exact_bytes_and_rejects_conflict() {
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_v2_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-v2-absent-replay-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let consumer: Arc<dyn SessionQuorumConsumer> = service.clone();
    let roster_ingress: Arc<dyn SessionQuorumRosterIngress> = service;
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        consumer,
        roster_ingress,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_v2_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("V2 replay protected-roster listener"),
    )
    .await
    .expect("start V2 replay protected-roster listener");

    let key = test_key();
    let owner = OwnerId::new("three-voter-v2-absent-replay-owner").expect("V2 replay owner");
    let lease = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    )
    .acquire_with_id(
        SessionConsumerRequestId::from_bytes([0xe7; 16]),
        key.clone(),
        owner.clone(),
        Duration::from_secs(60),
    )
    .await
    .expect("V2 replay absent lease");
    let sequence_before = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter V2 replay baseline");
    fleet.wait_all_application_sequences(sequence_before).await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before; THREE_VOTER_COUNT],
        "all lease commands converge before V2 replay accounting",
    );
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let state_type = StateType::from_static("three-voter-v2-absent-replay-created");
    let terminal = StoredSessionRecord {
        key: key.clone(),
        generation: Generation::new(1),
        owner,
        fence: lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: state_type.clone(),
        expires_at: None,
        payload: EncryptedSessionPayload::new([0xe8]),
    };
    let checkpoint = EncryptedSessionPayload::encrypt(
        setup_provider.as_ref(),
        &terminal,
        "three-voter-v2-absent-replay",
    )
    .await
    .expect("seal V2 replay checkpoint")
    .as_bytes()
    .to_vec();
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 71; 16]).expect("V2 replay member ID"),
                vec![0xe9, ordinal],
                u64::from(ordinal) + 131,
            )
            .expect("V2 replay member")
        })
        .collect::<Vec<_>>();
    let roster_id = RosterId::from_bytes([0xea; 16]).expect("V2 replay roster ID");
    let proposal = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        roster_id,
        members.clone(),
        state_type.clone(),
        vec![0xeb],
        checkpoint.clone(),
        vec![0xec],
    )
    .expect("V2 exact replay proposal");
    let conflicting = AbsentAdmissionProposal::new(
        FencedMutationRosterProfile::v2(),
        roster_id,
        members,
        state_type,
        vec![0xed],
        checkpoint,
        vec![0xec],
    )
    .expect("V2 one-byte conflict proposal");
    let persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let shutdown_client = persistent.clone();
    let provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor));
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 replay concurrency"),
        )
        .expect("compose V2 replay adapter");
    let client = adapter.client().clone();
    let mut initial = client
        .prepare_absent(lease.clone(), proposal.clone())
        .expect("prepare initial V2 admission");
    let initial = match client
        .admit(&mut initial)
        .await
        .expect("admit initial V2 roster")
    {
        AdmissionOutcome::Admitted(active) => active,
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("initial V2 replay admission must return its exact active roster")
        }
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    let replay_persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority.clone(),
    );
    let replay_shutdown = replay_persistent.clone();
    let replay_adapter = replay_persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 replay concurrency"),
        )
        .expect("compose fresh V2 replay adapter");
    let replay_client = replay_adapter.client().clone();
    let mut exact_replay = replay_client
        .prepare_absent(lease.clone(), proposal)
        .expect("prepare byte-identical V2 replay");
    assert!(matches!(
        replay_client.admit(&mut exact_replay).await,
        Err(RosterClientError::RecoveryRequired)
    ));
    match replay_client
        .admission_status(&exact_replay)
        .await
        .expect("read the byte-identical retained V2 admission")
    {
        RecoveryOutcome::Admitted(replayed) => {
            assert_eq!(replayed.roster_id(), initial.roster_id());
            assert_eq!(replayed.members(), initial.members());
            assert_eq!(replayed.protected_plan(), initial.protected_plan());
        }
        RecoveryOutcome::Terminal(_) | RecoveryOutcome::Compacted => {
            panic!("an exact admission replay remains PollAdmitted")
        }
    }
    let conflict_persistent = protected_roster_v2_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let conflict_shutdown = conflict_persistent.clone();
    let conflict_adapter = conflict_persistent
        .into_fenced_mutation_roster_v2_provider_adapter(
            Arc::clone(&provider),
            publication_provider,
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive V2 conflict concurrency"),
        )
        .expect("compose fresh V2 conflict adapter");
    let conflict_client = conflict_adapter.client().clone();
    let mut conflict = conflict_client
        .prepare_absent(lease, conflicting)
        .expect("prepare one-byte conflicting V2 replay");
    assert!(matches!(
        conflict_client.admit(&mut conflict).await,
        Err(RosterClientError::TerminalConflict)
    ));
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 0);
    fleet
        .wait_all_application_sequences(sequence_before + 3)
        .await;
    assert_eq!(
        fleet.application_sequences().await,
        [sequence_before + 3; THREE_VOTER_COUNT]
    );
    for store in &fleet.stores {
        assert!(
            store
                .get(&key)
                .await
                .expect("read V2 replay business row")
                .is_none(),
            "an admission replay or conflict cannot materialize the business row",
        );
    }
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 3);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);

    shutdown_client.shutdown().await;
    replay_shutdown.shutdown().await;
    conflict_shutdown.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_not_found_after_outcome_unknown_requires_adoption()
{
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-roster-not-found-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let voter_authority = fleet.voter_authority(leader);
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        service.clone(),
        service,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("NotFound protected-roster listener"),
    )
    .await
    .expect("start NotFound protected-roster listener");

    let physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(consumer_client(
            &pki,
            address,
            &server_spiffe,
            &client_spiffe,
            voter_authority.clone(),
        ))
        .expect("public NotFound SessionBackend"),
    );
    let setup_directory = tempfile::tempdir().expect("NotFound SessionBackend journal directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            setup_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private NotFound SessionBackend journal directory");
    }
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            physical,
            Arc::clone(&setup_provider),
            "three-voter-protected-roster-not-found",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                setup_directory.path().join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0x8a; 32]),
            )
            .expect("create NotFound SessionBackend journal"),
        )),
    );
    let key = test_key();
    let owner = OwnerId::new("three-voter-roster-not-found-owner").expect("NotFound owner");
    let lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        Duration::from_secs(60),
    )
    .expect("NotFound incumbent lease");
    let incumbent = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xc1; 16]),
        lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner,
            fence: lease.committed_fence().expect("NotFound incumbent fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-roster-not-found-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0x81]),
        }),
    )
    .expect("NotFound incumbent request");
    let incumbent = outer
        .prepare_fenced_transition(incumbent)
        .await
        .expect("prepare NotFound incumbent through SessionBackend");
    let incumbent = outer
        .fenced_transition(&incumbent)
        .await
        .expect("commit NotFound incumbent through SessionBackend");
    let sequence_before = fleet.application_sequences().await[leader];
    fleet.wait_all_application_sequences(sequence_before).await;

    let persistent = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        voter_authority,
    );
    let shutdown_client = persistent.clone();
    let provider = Arc::new(
        SixMemberRosterEvidenceProvider::sixth_execute_outcome_unknown_then_adopted(
            attestor.clone(),
        ),
    );
    let publication_provider = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let adapter = persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive NotFound concurrency"),
        )
        .expect("compose NotFound protected-roster adapter");
    let client = adapter.client().clone();
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal + 21; 16])
                    .expect("NotFound stable member ID"),
                vec![0xe0, ordinal],
                u64::from(ordinal) + 71,
            )
            .expect("NotFound ordered member")
        })
        .collect::<Vec<_>>();
    let proposal = AdmissionProposal::new(
        FencedMutationRosterProfile::v1(),
        RosterId::from_bytes([0xc2; 16]).expect("NotFound roster ID"),
        members,
        EstablishedMutation::no_op(),
        vec![0x91],
        Vec::new(),
        Vec::new(),
    )
    .expect("NotFound roster proposal");
    let mut admission = client
        .prepare(
            incumbent.lease().clone(),
            incumbent.committed_generation(),
            proposal,
        )
        .expect("prepare NotFound roster");
    let mut active = match client
        .admit(&mut admission)
        .await
        .expect("admit NotFound roster")
    {
        AdmissionOutcome::Admitted(active) => active,
        _ => panic!("NotFound fixture needs a returned admission body"),
    };
    fleet
        .wait_all_application_sequences(sequence_before + 1)
        .await;
    let mut proofs = Vec::with_capacity(5);
    for ordinal in 0_u8..5 {
        let mut member = active
            .member(MemberOrdinal::new(ordinal).expect("NotFound member ordinal"))
            .expect("issue conclusive NotFound member");
        assert!(matches!(
            client
                .prepare_member(&mut member)
                .await
                .expect("prepare member"),
            MemberPrepareOutcome::Prepared
        ));
        match client.execute(&mut member).await.expect("execute member") {
            ExecuteOutcome::Conclusive(proof) => proofs.push(*proof),
            _ => panic!("first five effects are conclusive"),
        }
    }
    let mut sixth = active
        .member(MemberOrdinal::new(5).expect("sixth ordinal"))
        .expect("issue sixth ambiguous member");
    assert!(matches!(
        client
            .prepare_member(&mut sixth)
            .await
            .expect("prepare sixth"),
        MemberPrepareOutcome::Prepared
    ));
    assert!(matches!(
        client.execute(&mut sixth).await.expect("execute sixth"),
        ExecuteOutcome::Ambiguous(MemberRecoveryStatus::OutcomeUnknown)
    ));
    let mut sixth = sixth
        .into_recoverable()
        .expect("ambiguous sixth is recovery-only");
    assert!(matches!(
        client.status(&mut sixth).await.expect("exact sixth status"),
        MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
    ));
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 6);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.publish_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        proofs.len(),
        5,
        "NotFound after OutcomeUnknown cannot manufacture the missing sixth proof"
    );
    match client
        .adopt(&mut sixth)
        .await
        .expect("NotFound remains non-exclusionary for exact sixth adoption")
    {
        MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
        _ => panic!("the exact sixth member must become conclusive only through adoption"),
    }
    let all = CompleteProofSet::new(proofs).expect("six SDK-issued proofs after exact adoption");
    let mut terminal = client
        .prepare_terminal(active.for_terminal(), &all)
        .await
        .expect("adopted sixth proof completes the exact terminal body");
    assert!(matches!(
        client
            .terminalize(&mut terminal)
            .await
            .expect("terminalize exactly once after adoption"),
        TerminalizationOutcome::Committed(TerminalReceipt::Established(_))
    ));
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 1);
    fleet
        .wait_all_application_sequences(sequence_before + 2)
        .await;
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 1);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 1);

    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_durable_crash_cut_matrix() {
    assert_eq!(DURABLE_ROSTER_CRASH_CUT_MATRIX.len(), 13);
    for cut in DURABLE_ROSTER_CRASH_CUT_MATRIX {
        match cut {
            DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown => {
                persistent_three_voter_protected_roster_terminal_reply_outcome_unknown().await;
            }
            DurableRosterCrashCut::EstablishedBeforePublication => {
                persistent_three_voter_protected_roster_established_before_publication().await;
            }
            DurableRosterCrashCut::PublicationFirstSendNotTransmitted => {
                persistent_three_voter_protected_roster_publication_first_send_not_transmitted()
                    .await;
            }
            DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement => {
                persistent_three_voter_protected_roster_publication_before_acknowledgement().await;
            }
            _ => {
                persistent_three_voter_protected_roster_recovers_provider_crash_cut(cut, false)
                    .await
            }
        }
    }
}

/// Drive each provider-local cut through the real revision-five ingress, then
/// discard every client/provider handle and recover through the newly observed
/// leader under a higher current fence. The provider journal is the only state
/// deliberately retained across that durable-reopen boundary.
async fn persistent_three_voter_protected_roster_recovers_provider_crash_cut(
    cut: DurableRosterCrashCut,
    force_snapshot_before_full_restart: bool,
) {
    assert!(
        !force_snapshot_before_full_restart
            || matches!(cut, DurableRosterCrashCut::PreparedBeforeRun),
        "the snapshot/restart evidence compacts the retained PollAdmitted body before any member effect"
    );
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-durable-roster-crash-cut-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let initial_service = Arc::new(fleet.stores[leader].consumer_service());
    let initial_transport = Arc::new(match cut {
        DurableRosterCrashCut::PollAdmittedBeforeProviderWork => {
            CommitThenLoseConsumerResponse::roster_admission(
                initial_service.clone(),
                initial_service,
            )
        }
        DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown => {
            CommitThenLoseConsumerResponse::roster_terminal(
                initial_service.clone(),
                initial_service,
            )
        }
        _ => CommitThenLoseConsumerResponse::roster_passthrough(
            initial_service.clone(),
            initial_service,
        ),
    });
    let (initial_server, initial_address) = SessionQuorumConsumerServer::new(
        initial_transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer.clone(),
    )
    .with_roster_ingress(initial_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("durable crash-cut initial listener"),
    )
    .await
    .expect("start durable crash-cut initial listener");
    let initial_server = AbortConsumerServerOnDrop::new(initial_server);

    let setup_directory = tempfile::tempdir().expect("durable crash-cut setup directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            setup_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private durable crash-cut setup directory");
    }
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let setup_physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(consumer_client(
            &pki,
            initial_address,
            &server_spiffe,
            &client_spiffe,
            fleet.voter_authority(leader),
        ))
        .expect("durable crash-cut public SessionBackend"),
    );
    let setup_outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            setup_physical,
            Arc::clone(&setup_provider),
            "three-voter-durable-roster-crash-cut",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                setup_directory.path().join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0x9a; 32]),
            )
            .expect("create durable crash-cut prepared journal"),
        )),
    );
    let key = test_key();
    let owner = OwnerId::new("three-voter-durable-roster-crash-cut-owner")
        .expect("durable crash-cut owner");
    let initial_lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        // Crossing the production 4,096-entry snapshot threshold is
        // intentionally much longer than an ordinary crash cut. Keep the
        // authenticated authority live for that qualification workload; this
        // does not alter any transport/consensus operation deadline.
        Duration::from_secs(if force_snapshot_before_full_restart {
            10 * 60
        } else {
            60
        }),
    )
    .expect("durable crash-cut incumbent lease");
    let incumbent = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0x91; 16]),
        initial_lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner: owner.clone(),
            fence: initial_lease
                .committed_fence()
                .expect("durable crash-cut incumbent fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-durable-roster-crash-cut-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0x91]),
        }),
    )
    .expect("durable crash-cut incumbent request");
    let incumbent = setup_outer
        .prepare_fenced_transition(incumbent)
        .await
        .expect("prepare durable crash-cut incumbent");
    let incumbent = setup_outer
        .fenced_transition(&incumbent)
        .await
        .expect("commit durable crash-cut incumbent");
    let original_guard = incumbent.lease().clone();
    let expected_generation = incumbent.committed_generation();
    let admission_baseline = fleet.application_sequences().await[leader];
    fleet
        .wait_all_application_sequences(admission_baseline)
        .await;

    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal.saturating_add(81); 16])
                    .expect("durable crash-cut stable member ID"),
                vec![0xc6, ordinal],
                u64::from(ordinal) + 501,
            )
            .expect("durable crash-cut member")
        })
        .collect::<Vec<_>>();
    let (protected_plan, protected_checkpoint, protected_result) =
        if force_snapshot_before_full_restart {
            let canary = |state_type: &'static str, plaintext: &'static [u8]| StoredSessionRecord {
                key: key.clone(),
                generation: expected_generation,
                owner: owner.clone(),
                fence: original_guard.fence(),
                state_class: StateClass::AuthoritativeSession,
                state_type: StateType::from_static(state_type),
                expires_at: None,
                payload: EncryptedSessionPayload::new(plaintext),
            };
            let plan = EncryptedSessionPayload::encrypt(
                setup_provider.as_ref(),
                &canary(
                    "durable-roster-rotation-plan",
                    b"durable-roster-rotation-protected-plan",
                ),
                "three-voter-durable-roster-rotation",
            )
            .await
            .expect("seal durable roster plan before rotation")
            .as_bytes()
            .to_vec();
            let checkpoint = EncryptedSessionPayload::encrypt(
                setup_provider.as_ref(),
                &canary(
                    "durable-roster-rotation-checkpoint",
                    b"durable-roster-rotation-protected-checkpoint",
                ),
                "three-voter-durable-roster-rotation",
            )
            .await
            .expect("seal durable roster checkpoint before rotation")
            .as_bytes()
            .to_vec();
            let result = EncryptedSessionPayload::encrypt(
                setup_provider.as_ref(),
                &canary(
                    "durable-roster-rotation-result",
                    b"durable-roster-rotation-protected-result",
                ),
                "three-voter-durable-roster-rotation",
            )
            .await
            .expect("seal durable roster exact result before rotation")
            .as_bytes()
            .to_vec();
            assert!(plan.len() <= FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES);
            assert!(checkpoint.len() <= FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES);
            assert!(result.len() <= FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES);
            (plan, checkpoint, result)
        } else {
            (
                format!("durable-crash-cut-plan-{}", cut.name()).into_bytes(),
                vec![0xc7, 0x01],
                vec![0xc8, 0x02],
            )
        };
    let proposal = AdmissionProposal::new(
        FencedMutationRosterProfile::v1(),
        RosterId::from_bytes([0x92; 16]).expect("durable crash-cut roster ID"),
        members.clone(),
        EstablishedMutation::no_op(),
        protected_plan.clone(),
        protected_checkpoint.clone(),
        protected_result.clone(),
    )
    .expect("durable crash-cut exact admission body");
    let provider_directory = tempfile::tempdir().expect("durable crash-cut provider directory");
    let provider_journal_path = provider_directory.path().join("provider.journal");
    let initial_journal = Arc::new(
        DurableRosterProviderJournal::create(&provider_journal_path)
            .expect("create durable crash-cut provider journal"),
    );
    initial_journal
        .append_admission(
            proposal.roster_id(),
            &protected_plan,
            &protected_checkpoint,
            &protected_result,
        )
        .expect("persist exact durable crash-cut admission body");
    let initial_persistent = protected_roster_persistent_client(
        &pki,
        initial_address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    let initial_shutdown = initial_persistent.clone();
    let initial_provider = Arc::new(DurableCrashCutProvider::initial(
        Arc::clone(&initial_journal),
        cut,
        attestor.clone(),
    ));
    let publication_directory =
        tempfile::tempdir().expect("durable crash-cut publication directory");
    let publication_journal_path = publication_directory.path().join("publication.journal");
    let initial_publication = Arc::new(DurableEstablishedPublicationProvider::initial(
        DurableEstablishedPublicationJournal::create(&publication_journal_path)
            .expect("create durable crash-cut publication journal"),
        matches!(
            cut,
            DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement
        ),
        matches!(
            cut,
            DurableRosterCrashCut::PublicationFirstSendNotTransmitted
        ),
    ));
    let initial_adapter = initial_persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&initial_provider),
            Arc::clone(&initial_publication),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive durable crash-cut concurrency"),
        )
        .expect("compose durable crash-cut initial adapter");
    let initial_client = initial_adapter.client().clone();
    let mut admission = initial_client
        .prepare(
            original_guard.clone(),
            expected_generation,
            proposal.clone(),
        )
        .expect("prepare durable crash-cut admission");
    let roster_id = admission.roster_id();
    let mut active = if matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
        None
    } else {
        let active = match initial_client
            .admit(&mut admission)
            .await
            .expect("durable crash-cut PollAdmit")
        {
            AdmissionOutcome::Admitted(active) => {
                assert!(
                    !matches!(cut, DurableRosterCrashCut::PollAdmittedBeforeProviderWork),
                    "the admission-reply-loss cut must enter same-request status recovery"
                );
                Some(active)
            }
            AdmissionOutcome::NotTransmitted => {
                panic!("durable crash-cut PollAdmit must cross the real ingress")
            }
            AdmissionOutcome::OutcomeUnknown(_) => {
                assert!(matches!(
                    cut,
                    DurableRosterCrashCut::PollAdmittedBeforeProviderWork
                ));
                match initial_client
                    .admission_status(&admission)
                    .await
                    .expect("same-request PollAdmitted status readback")
                {
                    RecoveryOutcome::Admitted(recovered) => {
                        assert_eq!(recovered.roster_id(), roster_id);
                        assert_eq!(recovered.members(), members.as_slice());
                        assert_eq!(recovered.protected_plan(), protected_plan.as_slice());
                    }
                    RecoveryOutcome::Terminal(_) | RecoveryOutcome::Compacted => {
                        panic!("lost admission reply must read back exact PollAdmitted")
                    }
                }
                None
            }
        };
        fleet
            .wait_all_application_sequences(admission_baseline + 1)
            .await;
        assert_eq!(
            initial_transport
                .roster_admission_calls
                .load(Ordering::SeqCst),
            1
        );
        assert_eq!(
            initial_transport
                .roster_terminal_calls
                .load(Ordering::SeqCst),
            0
        );
        active
    };
    assert_eq!(initial_provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(initial_provider.execute_calls.load(Ordering::SeqCst), 0);
    if force_snapshot_before_full_restart {
        let provider_calls_before_rotation = setup_provider.calls();
        let rotated_key_id = setup_provider
            .rotate_key(KeyPurpose::Session, &key.tenant)
            .await
            .expect("rotate local roster protection key after admission");
        assert_ne!(
            rotated_key_id,
            KeyId::new("consumer-v2-test-key").expect("original local roster protection key ID")
        );
        assert_eq!(
            setup_provider.calls(),
            provider_calls_before_rotation,
            "rotation changes future sealing authority without reading or rebuilding admitted bytes"
        );
    }

    let mut initial_proofs = Vec::with_capacity(6);
    for ordinal in 0..cut.initial_member_count() {
        let mut member = active
            .as_mut()
            .expect("only admitted cuts run provider work")
            .member(MemberOrdinal::new(ordinal).expect("durable crash-cut ordinal"))
            .expect("issue durable crash-cut member");
        let prepared = initial_client
            .prepare_member(&mut member)
            .await
            .expect("provider-local durable crash-cut prepare");
        if cut.pending_prepare() {
            assert!(matches!(
                prepared,
                MemberPrepareOutcome::Ambiguous(MemberRecoveryStatus::Pending)
            ));
            break;
        }
        assert!(matches!(prepared, MemberPrepareOutcome::Prepared));
        if matches!(cut, DurableRosterCrashCut::PreparedBeforeRun) {
            break;
        }
        let outcome = initial_client
            .execute(&mut member)
            .await
            .expect("provider-local durable crash-cut execute");
        if cut.outcome_unknown_ordinal() == Some(ordinal) {
            assert!(matches!(
                outcome,
                ExecuteOutcome::Ambiguous(MemberRecoveryStatus::OutcomeUnknown)
            ));
            break;
        }
        match outcome {
            ExecuteOutcome::Conclusive(proof) => initial_proofs.push(*proof),
            _ => panic!("non-ambiguous durable crash-cut execute must be conclusive"),
        }
    }
    assert_eq!(
        initial_transport
            .roster_terminal_calls
            .load(Ordering::SeqCst),
        0
    );
    if matches!(
        cut,
        DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown
            | DurableRosterCrashCut::EstablishedBeforePublication
            | DurableRosterCrashCut::PublicationFirstSendNotTransmitted
            | DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement
    ) {
        let proofs = CompleteProofSet::new(initial_proofs)
            .expect("terminal crash cuts persist all six exact proofs first");
        let mut terminal = initial_client
            .prepare_terminal(
                active
                    .as_ref()
                    .expect("terminal crash cuts retain an active roster")
                    .for_terminal(),
                &proofs,
            )
            .await
            .expect("prepare terminal crash-cut body");
        match cut {
            DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown => {
                assert!(matches!(
                    initial_client
                        .terminalize(&mut terminal)
                        .await
                        .expect("terminal reply-loss client result"),
                    TerminalizationOutcome::OutcomeUnknown
                ));
                match initial_client
                    .terminal_status(&mut terminal)
                    .await
                    .expect("same-request terminal status readback")
                {
                    TerminalStatus::Committed(TerminalReceipt::Established(established)) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                    }
                    TerminalStatus::Committed(TerminalReceipt::Aborted(_))
                    | TerminalStatus::Admitted
                    | TerminalStatus::Compacted => {
                        panic!("lost terminal reply must read back exact Established")
                    }
                }
            }
            DurableRosterCrashCut::EstablishedBeforePublication => {
                match initial_client
                    .terminalize(&mut terminal)
                    .await
                    .expect("commit Established before publication")
                {
                    TerminalizationOutcome::Committed(TerminalReceipt::Established(
                        established,
                    )) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                    }
                    _ => panic!("Established-before-publication cut requires Established"),
                }
            }
            DurableRosterCrashCut::PublicationFirstSendNotTransmitted => {
                let mut publication = match initial_client
                    .terminalize(&mut terminal)
                    .await
                    .expect("commit Established before transport-conclusive publication loss")
                {
                    TerminalizationOutcome::Committed(TerminalReceipt::Established(
                        established,
                    )) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                        established.into_publication()
                    }
                    _ => panic!("publication replay cut requires an Established receipt"),
                };
                assert!(
                    initial_adapter.publish(&mut publication).await.is_err(),
                    "the reply loss follows a retained transport-conclusive NotTransmitted marker"
                );
                assert_eq!(
                    initial_publication
                        .journal
                        .state_count(DurableEstablishedPublicationState::NotTransmitted),
                    1,
                    "the first send's exact no-transmission evidence is durable before the crash"
                );
                assert_eq!(
                    initial_publication
                        .journal
                        .state_results(DurableEstablishedPublicationState::NotTransmitted),
                    vec![durable_roster_hex(&protected_result)],
                    "the retained no-transmission marker is bound to the admitted protected result"
                );
                assert_eq!(
                    initial_publication
                        .journal
                        .state_count(DurableEstablishedPublicationState::Published),
                    0,
                    "a transport-conclusive no-transmission cannot manufacture an external effect"
                );
            }
            DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement => {
                let mut publication = match initial_client
                    .terminalize(&mut terminal)
                    .await
                    .expect("commit Established before publication acknowledgement")
                {
                    TerminalizationOutcome::Committed(TerminalReceipt::Established(
                        established,
                    )) => {
                        assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                        assert_eq!(established.protected_result(), protected_result);
                        established.into_publication()
                    }
                    _ => panic!("publication crash cut requires an Established receipt"),
                };
                assert!(
                    initial_adapter.publish(&mut publication).await.is_err(),
                    "the durable published marker must survive the lost acknowledgement"
                );
                assert_eq!(
                    initial_publication
                        .journal
                        .state_count(DurableEstablishedPublicationState::Published),
                    1
                );
            }
            _ => unreachable!("only terminal crash cuts enter this branch"),
        }
        fleet
            .wait_all_application_sequences(admission_baseline + 2)
            .await;
        assert_eq!(
            initial_transport
                .roster_terminal_calls
                .load(Ordering::SeqCst),
            1
        );
    }
    let initial_admissions = initial_transport
        .roster_admission_calls
        .load(Ordering::SeqCst);
    let initial_terminals = initial_transport
        .roster_terminal_calls
        .load(Ordering::SeqCst);
    let protected_payload_key_calls_before_restart = setup_provider.calls();
    #[cfg(feature = "test-control")]
    if force_snapshot_before_full_restart {
        const SNAPSHOT_COMMANDS: usize = 4_300;
        let mut workload_leader = leader;
        let mut workload_term = fleet.stores[workload_leader].status().term;
        let admitted_log_index = fleet.stores[workload_leader]
            .status()
            .last_log_index
            .expect("retained PollAdmitted log index before snapshot");
        let target_log_index = admitted_log_index + SNAPSHOT_COMMANDS as u64;
        let workload_result = tokio::time::timeout(Duration::from_secs(5 * 60), async {
            while fleet.stores[workload_leader]
                .status()
                .last_log_index
                .is_none_or(|index| index < target_log_index)
            {
                match fleet.stores[workload_leader]
                    .max_replication_sequence()
                    .await
                {
                    Ok(_) => {}
                    Err(StoreError::BackendUnavailable(_)) => {
                        let durable_progress =
                            std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                                consensus_local_durable_progress_for_test(&fleet.stores[index])
                            });
                        assert!(
                            durable_progress.iter().all(|progress| {
                                progress.engine_state == ConsensusEngineStateForTest::Running
                            }),
                            "crash-cut snapshot maintenance stopped an engine: durable_progress={durable_progress:?}",
                        );
                        // Snapshot installation can briefly close ordinary
                        // proposal admission. Count the committed index—not
                        // replies—and continue through any self-reporting
                        // admitted-quorum successor at a monotonic term.
                        (workload_leader, _, workload_term) = fleet
                            .wait_for_admitted_quorum_leader(&[0, 1, 2], workload_term)
                            .await;
                        tokio::task::yield_now().await;
                    }
                    Err(error) => {
                        panic!("snapshot qualification command was rejected: {error:?}")
                    }
                }
            }
        })
        .await;
        if workload_result.is_err() {
            let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                consensus_local_durable_progress_for_test(&fleet.stores[index])
            });
            panic!(
                "crash-cut snapshot qualification exceeded its bound: durable_progress={durable_progress:?}"
            );
        }
        assert!(
            fleet.stores[workload_leader]
                .status()
                .last_log_index
                .is_some_and(|index| index >= target_log_index),
            "the retained PollAdmitted body crosses the production snapshot-log threshold"
        );
        fleet.wait_all_application_sequences(target_log_index).await;
        wait_for_protected_roster_snapshot_coverage(
            &fleet,
            admitted_log_index,
            "retained PollAdmitted body",
        )
        .await;
    }
    #[cfg(not(feature = "test-control"))]
    assert!(
        !force_snapshot_before_full_restart,
        "snapshot/restart evidence requires the explicit test-control feature"
    );
    drop(active);
    drop(admission);
    drop(initial_client);
    drop(initial_adapter);
    initial_shutdown.shutdown().await;
    initial_server.abort_and_wait().await;
    fleet = if matches!(
        cut,
        DurableRosterCrashCut::EstablishedBeforePublication
            | DurableRosterCrashCut::PublicationFirstSendNotTransmitted
            | DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement
    ) || force_snapshot_before_full_restart
    {
        drop(initial_transport);
        fleet.restart_all().await
    } else {
        fleet
    };

    let (recovery_leader, _, _) = if force_snapshot_before_full_restart {
        // A snapshot/full-fleet reopen can expose one lagging voter while an
        // admitted quorum has already converged on the durable successor.
        // Recovery needs that quorum authority, not unanimous propagation of
        // the observation; the exact all-voter application equality below
        // remains the convergence proof before roster accounting resumes.
        fleet.wait_for_admitted_quorum_leader(&[0, 1, 2], 0).await
    } else {
        fleet.wait_for_observed_leader().await
    };
    // The physical snapshot/reopen qualification recovers through a voter
    // distinct from the original admission voter. Other crash cuts retain the
    // observed-leader route while all three voters independently validate and
    // apply the retained state.
    let recovery_voter = if force_snapshot_before_full_restart && recovery_leader == leader {
        (leader + 1) % THREE_VOTER_COUNT
    } else {
        recovery_leader
    };
    if force_snapshot_before_full_restart {
        assert_ne!(recovery_voter, leader);
    }
    let recovery_server_spiffe = three_voter_spiffe(recovery_voter);
    let recovery_service = Arc::new(fleet.stores[recovery_voter].consumer_service());
    let recovery_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        recovery_service.clone(),
        recovery_service,
    ));
    let (recovery_server, recovery_address) = SessionQuorumConsumerServer::new(
        recovery_transport.clone(),
        pki.server_config(&recovery_server_spiffe),
        three_voter_authorizer(&fleet.stores[recovery_voter], &client_spiffe).await,
    )
    .with_roster_ingress(recovery_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("durable crash-cut recovery listener"),
    )
    .await
    .expect("start durable crash-cut recovery listener");
    let recovery_server = AbortConsumerServerOnDrop::new(recovery_server);
    // Mutating lease acquisition uses the current leader. The read-only
    // snapshot recovery boundary uses the distinct voter selected above;
    // durable-reopen evidence also comes from discarded clients/providers and
    // the full-fleet restart.
    let lease_server_spiffe = three_voter_spiffe(recovery_leader);
    let lease_service = Arc::new(fleet.stores[recovery_leader].consumer_service());
    let lease_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        lease_service.clone(),
        lease_service,
    ));
    let (lease_server, lease_address) = SessionQuorumConsumerServer::new(
        lease_transport.clone(),
        pki.server_config(&lease_server_spiffe),
        three_voter_authorizer(&fleet.stores[recovery_leader], &client_spiffe).await,
    )
    .with_roster_ingress(lease_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("durable crash-cut leader lease listener"),
    )
    .await
    .expect("start durable crash-cut leader lease listener");
    let lease_server = AbortConsumerServerOnDrop::new(lease_server);
    let lease_client = consumer_client(
        &pki,
        lease_address,
        &lease_server_spiffe,
        &client_spiffe,
        fleet.voter_authority(recovery_leader),
    );
    let original_owner = original_guard.owner().clone();
    let original_admission_fence = original_guard.fence();
    let (expired_guard, current_guard) = if matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
        (None, original_guard.clone())
    } else {
        lease_client
            .release_with_id(
                SessionConsumerRequestId::from_bytes([0x93; 16]),
                original_guard.clone(),
            )
            .await
            .expect("release original durable crash-cut guard");
        let expired = lease_client
            .acquire_with_id(
                SessionConsumerRequestId::from_bytes([0x94; 16]),
                key.clone(),
                OwnerId::new("three-voter-durable-roster-crash-cut-expired")
                    .expect("durable crash-cut expired owner"),
                Duration::from_millis(20),
            )
            .await
            .expect("acquire expired durable crash-cut guard");
        while Timestamp::now_utc() <= expired.expires_at() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let current = lease_client
            .acquire_with_id(
                SessionConsumerRequestId::from_bytes([0x95; 16]),
                key.clone(),
                OwnerId::new("three-voter-durable-roster-crash-cut-current")
                    .expect("durable crash-cut current owner"),
                Duration::from_secs(30),
            )
            .await
            .expect("acquire current higher durable crash-cut guard");
        assert!(current.fence() > expired.fence());
        (Some(expired), current)
    };
    let mut foreign_key = key.clone();
    foreign_key.stable_id = Bytes::from_static(b"foreign-opaque-session-reference")
        .try_into()
        .expect("foreign stable session ID");
    let foreign_guard = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0x96; 16]),
            foreign_key,
            OwnerId::new("three-voter-durable-roster-crash-cut-foreign")
                .expect("foreign durable crash-cut owner"),
            Duration::from_secs(30),
        )
        .await
        .expect("acquire foreign durable crash-cut guard");
    // The deliberately distinct recovery voter can trail the leader by one
    // already-committed lease command at this instant.  Freeze the largest
    // applied index, then require every voter to converge to that exact
    // pre-roster baseline before counting provider-local work.
    let recovery_baseline = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three-voter recovery baseline");
    fleet
        .wait_all_application_sequences(recovery_baseline)
        .await;
    assert_eq!(
        fleet.application_sequences().await,
        [recovery_baseline; THREE_VOTER_COUNT],
        "all lease/takeover commands converge before roster mutation accounting",
    );
    let recovered_journal = Arc::new(
        DurableRosterProviderJournal::reopen(&provider_journal_path)
            .expect("reopen durable crash-cut provider journal"),
    );
    let recovery_provider = Arc::new(DurableCrashCutProvider::recovery(
        Arc::clone(&recovered_journal),
        attestor.clone(),
    ));
    let recovery_publication = Arc::new(DurableEstablishedPublicationProvider::recovery(
        DurableEstablishedPublicationJournal::reopen(&publication_journal_path)
            .expect("reopen durable crash-cut publication journal"),
        false,
    ));
    let (recovery_roster_address, recovery_roster_voter) =
        if matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
            (lease_address, recovery_leader)
        } else {
            (recovery_address, recovery_voter)
        };
    let recovery_roster_server_spiffe = if matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
        &lease_server_spiffe
    } else {
        &recovery_server_spiffe
    };
    let recovery_persistent = protected_roster_persistent_client(
        &pki,
        recovery_roster_address,
        recovery_roster_server_spiffe,
        &client_spiffe,
        fleet.voter_authority(recovery_roster_voter),
    );
    let recovery_shutdown = recovery_persistent.clone();
    let recovery_adapter = recovery_persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&recovery_provider),
            Arc::clone(&recovery_publication),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive recovery concurrency"),
        )
        .expect("compose durable crash-cut recovery adapter");
    let recovery_client = recovery_adapter.client().clone();
    if !matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
        assert!(matches!(
            RecoveryInput::new(
                roster_id,
                original_owner.clone(),
                original_admission_fence,
                original_guard.clone(),
                expected_generation,
            ),
            Err(RosterClientError::AuthorityRejected)
        ));
        for (authority_case, expected_error, rejected) in [
            (
                "expired",
                RosterClientError::AuthorityRejected,
                RecoveryInput::new(
                    roster_id,
                    original_owner.clone(),
                    original_admission_fence,
                    expired_guard
                        .clone()
                        .expect("expired durable crash-cut guard"),
                    expected_generation,
                )
                .expect("expired durable crash-cut recovery input"),
            ),
            (
                "foreign",
                RosterClientError::RecoveryRequired,
                RecoveryInput::new(
                    roster_id,
                    original_owner.clone(),
                    original_admission_fence,
                    foreign_guard,
                    expected_generation,
                )
                .expect("foreign durable crash-cut recovery input"),
            ),
        ] {
            let result = recovery_client.recover(&rejected).await;
            assert!(
                matches!(result, Err(error) if error == expected_error),
                "{} rejects its {} recovery authority with the fixed classification, got {result:?}",
                cut.name(),
                authority_case,
            );
        }
    }
    if matches!(
        cut,
        DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown
            | DurableRosterCrashCut::EstablishedBeforePublication
            | DurableRosterCrashCut::PublicationFirstSendNotTransmitted
            | DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement
    ) {
        let input = RecoveryInput::new(
            roster_id,
            original_owner,
            original_admission_fence,
            current_guard.clone(),
            expected_generation,
        )
        .expect("current terminal crash-cut recovery input");
        let mut publication = match recovery_client
            .recover(&input)
            .await
            .expect("recover committed terminal from another voter")
        {
            RecoveryOutcome::Terminal(TerminalReceipt::Established(established)) => {
                assert_eq!(established.protected_checkpoint(), protected_checkpoint);
                assert_eq!(established.protected_result(), protected_result);
                established.into_publication()
            }
            RecoveryOutcome::Terminal(TerminalReceipt::Aborted(_)) => {
                panic!("terminal crash cuts must retain Established")
            }
            RecoveryOutcome::Admitted(_) | RecoveryOutcome::Compacted => {
                panic!("terminal crash cuts must not reopen execution authority")
            }
        };
        recovery_adapter
            .publish(&mut publication)
            .await
            .expect("only recovered Established receipt can publish");
        assert_eq!(
            initial_admissions
                + recovery_transport
                    .roster_admission_calls
                    .load(Ordering::SeqCst)
                + lease_transport
                    .roster_admission_calls
                    .load(Ordering::SeqCst),
            1,
            "terminal crash cut accepts one PollAdmit proposal"
        );
        assert_eq!(initial_terminals, 1);
        assert_eq!(
            recovery_transport
                .roster_terminal_calls
                .load(Ordering::SeqCst)
                + lease_transport.roster_terminal_calls.load(Ordering::SeqCst),
            0
        );
        assert_eq!(
            fleet.application_sequences().await,
            [recovery_baseline; THREE_VOTER_COUNT],
            "recovery and publication cannot append after the retained terminal",
        );
        assert_eq!(
            recovery_publication
                .journal
                .state_count(DurableEstablishedPublicationState::Published),
            1,
            "the exact publication cannot be duplicated after restart recovery",
        );
        if matches!(
            cut,
            DurableRosterCrashCut::PublicationFirstSendNotTransmitted
        ) {
            assert!(
                current_guard.fence() > original_admission_fence,
                "the replay must recover under higher current authority"
            );
            assert_eq!(
                recovery_publication.begin_calls.load(Ordering::SeqCst),
                0,
                "a retained transport-conclusive marker permits status/adopt only, never a rebuilt intent"
            );
            assert_eq!(
                recovery_publication.status_calls.load(Ordering::SeqCst),
                1,
                "the successor first reads the retained exact publication identity"
            );
            assert_eq!(
                recovery_publication.adopt_calls.load(Ordering::SeqCst),
                1,
                "the successor performs one exact-byte resend through adoption"
            );
            assert_eq!(
                recovery_publication
                    .journal
                    .state_count(DurableEstablishedPublicationState::NotTransmitted),
                1,
                "the original no-transmission evidence remains durable"
            );
            assert_eq!(
                recovery_publication
                    .journal
                    .state_results(DurableEstablishedPublicationState::NotTransmitted),
                vec![durable_roster_hex(&protected_result)],
                "the retained marker remains bound to the admitted protected result"
            );
            assert_eq!(
                recovery_publication
                    .journal
                    .state_results(DurableEstablishedPublicationState::Published),
                vec![durable_roster_hex(&protected_result)],
                "the one external send uses exactly the retained protected-result bytes"
            );
            assert_eq!(
                setup_provider.calls(),
                protected_payload_key_calls_before_restart,
                "successor publication reuses retained opaque bytes without rebuilding, resealing, or drawing an IV"
            );
        }
        recovery_shutdown.shutdown().await;
        recovery_server.abort_and_wait().await;
        lease_server.abort_and_wait().await;
        fleet.quiesce().await;
        return;
    }
    let mut recovered = if matches!(cut, DurableRosterCrashCut::BeforeAdmission) {
        let mut retry = recovery_client
            .prepare(current_guard, expected_generation, proposal)
            .expect("prepare retained pre-admission roster after restart");
        match recovery_client
            .admit(&mut retry)
            .await
            .expect("admit retained pre-admission roster after restart")
        {
            AdmissionOutcome::Admitted(active) => DurableCrashRecoveredRoster::Active(active),
            AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
                panic!("pre-admission restart retry must return its exact admitted body")
            }
        }
    } else {
        let input = RecoveryInput::new(
            roster_id,
            original_owner,
            original_admission_fence,
            current_guard,
            expected_generation,
        )
        .expect("current durable crash-cut recovery input");
        match recovery_client
            .recover(&input)
            .await
            .expect("cross-voter durable crash-cut recovery")
        {
            RecoveryOutcome::Admitted(recovered) => {
                DurableCrashRecoveredRoster::Recovered(recovered)
            }
            RecoveryOutcome::Terminal(_) | RecoveryOutcome::Compacted => {
                panic!("provider-only crash cut must retain its PollAdmitted roster")
            }
        }
    };
    assert_eq!(recovered.roster_id(), roster_id);
    assert_eq!(recovered.members(), members.as_slice());
    assert_eq!(recovered.protected_plan(), protected_plan.as_slice());
    let terminal_baseline =
        recovery_baseline + u64::from(matches!(cut, DurableRosterCrashCut::BeforeAdmission));
    fleet
        .wait_all_application_sequences(terminal_baseline)
        .await;
    let mut proofs = Vec::with_capacity(6);
    match &mut recovered {
        DurableCrashRecoveredRoster::Active(active) => {
            for ordinal in 0_u8..6 {
                let mut member = active
                    .member(MemberOrdinal::new(ordinal).expect("fresh durable crash-cut ordinal"))
                    .expect("issue fresh durable crash-cut member");
                assert!(matches!(
                    recovery_client
                        .prepare_member(&mut member)
                        .await
                        .expect("fresh durable crash-cut prepare"),
                    MemberPrepareOutcome::Prepared
                ));
                match recovery_client
                    .execute(&mut member)
                    .await
                    .expect("fresh durable crash-cut execute")
                {
                    ExecuteOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("fresh durable crash-cut member must execute conclusively"),
                }
            }
        }
        DurableCrashRecoveredRoster::Recovered(recovered) => {
            for ordinal in 0_u8..6 {
                let mut member = recovered
                    .member(
                        MemberOrdinal::new(ordinal).expect("recovered durable crash-cut ordinal"),
                    )
                    .expect("issue recovered durable crash-cut member");
                assert!(matches!(
                    recovery_client
                        .status(&mut member)
                        .await
                        .expect("recovery status"),
                    MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
                ));
                match recovery_client
                    .adopt(&mut member)
                    .await
                    .expect("recovery exact adoption")
                {
                    MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
                    _ => panic!("NotFound remains non-exclusionary for exact adoption"),
                }
            }
        }
    }
    assert_eq!(recovered_journal.phase_calls("apply", 0), 1);
    for ordinal in 0_u8..6 {
        assert_eq!(
            recovered_journal.phase_calls("apply", ordinal),
            1,
            "{} must never duplicate the stable member effect",
            cut.name(),
        );
    }
    assert_eq!(
        fleet.application_sequences().await,
        [terminal_baseline; THREE_VOTER_COUNT],
        "{} provider prepare/execute/status/adopt are local and cannot append roster proposals",
        cut.name(),
    );
    let proofs = CompleteProofSet::new(proofs).expect("six exact durable crash-cut proofs");
    let mut terminal = recovery_client
        .prepare_terminal(recovered.for_terminal(), &proofs)
        .await
        .expect("prepare terminal from all six exact proofs");
    let mut publication = match recovery_client
        .terminalize(&mut terminal)
        .await
        .expect("terminalize durable crash-cut roster")
    {
        TerminalizationOutcome::Committed(TerminalReceipt::Established(established)) => {
            assert_eq!(established.protected_checkpoint(), protected_checkpoint);
            assert_eq!(established.protected_result(), protected_result);
            established.into_publication()
        }
        TerminalizationOutcome::Committed(TerminalReceipt::Aborted(_)) => {
            panic!("six exact durable crash-cut proofs must establish")
        }
        TerminalizationOutcome::NotTransmitted | TerminalizationOutcome::OutcomeUnknown => {
            panic!("fresh durable crash-cut terminal must return Established")
        }
    };
    fleet
        .wait_all_application_sequences(terminal_baseline + 1)
        .await;
    assert_eq!(
        initial_admissions
            + recovery_transport
                .roster_admission_calls
                .load(Ordering::SeqCst)
            + lease_transport
                .roster_admission_calls
                .load(Ordering::SeqCst),
        1,
        "{} accepts exactly one PollAdmit proposal",
        cut.name(),
    );
    assert_eq!(
        recovery_transport
            .roster_terminal_calls
            .load(Ordering::SeqCst)
            + lease_transport.roster_terminal_calls.load(Ordering::SeqCst),
        1
    );
    recovery_adapter
        .publish(&mut publication)
        .await
        .expect("publication requires its exact Established receipt");
    assert!(recovery_publication.status_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        fleet.application_sequences().await,
        [terminal_baseline + 1; THREE_VOTER_COUNT],
        "publication is provider-local and cannot add a third roster proposal",
    );
    if force_snapshot_before_full_restart {
        assert_eq!(
            setup_provider.calls(),
            protected_payload_key_calls_before_restart,
            "snapshot, full restart, cross-voter recovery, terminalization, and publication reuse the exact pre-rotation envelopes without key lookup, reseal, or IV draw"
        );
    }

    recovery_shutdown.shutdown().await;
    recovery_server.abort_and_wait().await;
    lease_server.abort_and_wait().await;
    fleet.quiesce().await;
}

#[cfg(feature = "test-control")]
async fn wait_for_protected_roster_snapshot_coverage(
    fleet: &ThreeVoterConsumerFleet,
    protected_log_index: u64,
    context: &'static str,
) {
    let mut last_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
        consensus_local_durable_progress_for_test(&fleet.stores[index])
    });
    let observed = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
        loop {
            last_progress = std::array::from_fn(|index| {
                consensus_local_durable_progress_for_test(&fleet.stores[index])
            });
            assert!(
                last_progress
                    .iter()
                    .all(|progress| progress.engine_state == ConsensusEngineStateForTest::Running),
                "{context} failed closed because a voter engine stopped; progress={last_progress:?}",
            );
            if last_progress
                .iter()
                .all(|progress| {
                    progress
                        .snapshot_index
                        .is_some_and(|index| index >= protected_log_index)
                })
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if observed.is_err() {
        panic!(
            "{context} did not reach the protected snapshot boundary; minimum={protected_log_index}; progress={last_progress:?}",
        );
    }
}

async fn persistent_three_voter_protected_roster_terminal_reply_outcome_unknown() {
    persistent_three_voter_protected_roster_recovers_provider_crash_cut(
        DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown,
        false,
    )
    .await;
}

async fn persistent_three_voter_protected_roster_established_before_publication() {
    persistent_three_voter_protected_roster_recovers_provider_crash_cut(
        DurableRosterCrashCut::EstablishedBeforePublication,
        false,
    )
    .await;
}

async fn persistent_three_voter_protected_roster_publication_first_send_not_transmitted() {
    persistent_three_voter_protected_roster_recovers_provider_crash_cut(
        DurableRosterCrashCut::PublicationFirstSendNotTransmitted,
        false,
    )
    .await;
}

async fn persistent_three_voter_protected_roster_publication_before_acknowledgement() {
    persistent_three_voter_protected_roster_recovers_provider_crash_cut(
        DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement,
        false,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_established_before_publication_survives_full_restart(
) {
    persistent_three_voter_protected_roster_established_before_publication().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_publication_published_before_acknowledgement_survives_full_restart(
) {
    persistent_three_voter_protected_roster_publication_before_acknowledgement().await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_exact_bytes_survive_snapshot_and_full_restart() {
    // The retained admission is compacted only after its first provider
    // prepare is durable. Recovery runs on a distinct voter under a higher
    // guard, proves the exact plan and ordered members, then establishes and
    // re-reads the exact checkpoint/result after the full-fleet restart.
    persistent_three_voter_protected_roster_recovers_provider_crash_cut(
        DurableRosterCrashCut::PreparedBeforeRun,
        true,
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_snapshot_maintenance_with_concurrent_read_barriers_keeps_engines_running(
) {
    const SNAPSHOT_COMMANDS: usize = 4_300;
    const SNAPSHOT_THRESHOLD: usize = 4_096;
    const BARRIER_START_OFFSET: usize = 128;
    const TAIL_BATCH_SIZE: usize = 32;

    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    macro_rules! panic_with_durable_progress {
        ($fleet:expr, $error:expr) => {{
            let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                let progress = consensus_local_durable_progress_for_test(&$fleet.stores[index]);
                (
                    progress.engine_state,
                    progress.last_log_index,
                    progress.applied_index,
                    progress.snapshot_index,
                    progress.purged_index,
                )
            });
            panic!("error={:?}; durable_progress={durable_progress:?}", $error);
        }};
        ($fleet:expr) => {{
            let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                let progress = consensus_local_durable_progress_for_test(&$fleet.stores[index]);
                (
                    progress.engine_state,
                    progress.last_log_index,
                    progress.applied_index,
                    progress.snapshot_index,
                    progress.purged_index,
                )
            });
            panic!("durable_progress={durable_progress:?}");
        }};
    }
    let (workload_leader, _, _) = fleet.wait_for_observed_leader().await;
    let stable_replication_sequence = fleet.stores[workload_leader]
        .max_replication_sequence()
        .await
        .unwrap_or_else(|_| panic_with_durable_progress!(fleet));
    let workload_baseline = fleet.stores[workload_leader]
        .status()
        .last_log_index
        .unwrap_or_else(|| panic_with_durable_progress!(fleet));
    let protected_log_index =
        workload_baseline + (SNAPSHOT_THRESHOLD - BARRIER_START_OFFSET) as u64;
    let target_log_index = workload_baseline + SNAPSHOT_COMMANDS as u64;
    let initial_snapshot_indexes = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
        consensus_local_durable_progress_for_test(&fleet.stores[index]).snapshot_index
    });
    let mut workload_leader = workload_leader;
    let mut workload_term = fleet.stores[workload_leader].status().term;
    macro_rules! advance_workload_to {
        ($target:expr) => {{
            while fleet.stores[workload_leader]
                .status()
                .last_log_index
                .is_none_or(|index| index < $target)
            {
                match fleet.stores[workload_leader]
                    .max_replication_sequence()
                    .await
                {
                    Ok(_) => {}
                    Err(StoreError::BackendUnavailable(_)) => {
                        let engines_running = (0..THREE_VOTER_COUNT).all(|index| {
                            consensus_local_durable_progress_for_test(&fleet.stores[index])
                                .engine_state
                                == ConsensusEngineStateForTest::Running
                        });
                        if !engines_running {
                            panic_with_durable_progress!(fleet);
                        }
                        // Snapshot maintenance may close a proposal admission
                        // boundary after the command committed. Count durable
                        // log progress rather than successful replies, retain
                        // the existing outer qualification bound, and fail
                        // immediately for any stopped engine or other error.
                        (workload_leader, _, workload_term) = fleet
                            .wait_for_admitted_quorum_leader(&[0, 1, 2], workload_term)
                            .await;
                        tokio::task::yield_now().await;
                    }
                    Err(error) => panic_with_durable_progress!(fleet, error),
                }
            }
        }};
    }

    tokio::time::timeout(Duration::from_secs(5 * 60), async {
        advance_workload_to!(protected_log_index);

        let mut completed = SNAPSHOT_THRESHOLD - BARRIER_START_OFFSET;
        while completed < SNAPSHOT_COMMANDS {
            let batch_size = (SNAPSHOT_COMMANDS - completed).min(TAIL_BATCH_SIZE);
            let batch_target = workload_baseline + (completed + batch_size) as u64;
            let readiness = futures_util::future::join_all(
                fleet
                    .stores
                    .iter()
                    .map(ConsensusSessionStore::probe_durable_readiness),
            );
            let workload = async {
                advance_workload_to!(batch_target);
            };
            let (reports, ()) = tokio::join!(readiness, workload);
            let readiness_reason_codes = reports
                .iter()
                .map(|report| report.reason_code())
                .collect::<Vec<_>>();
            let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                let progress = consensus_local_durable_progress_for_test(&fleet.stores[index]);
                (
                    progress.engine_state,
                    progress.last_log_index,
                    progress.applied_index,
                    progress.snapshot_index,
                    progress.purged_index,
                )
            });
            assert!(
                reports.iter().all(|report| report.is_ready())
                    && durable_progress.iter().all(|progress| {
                        progress.0 == ConsensusEngineStateForTest::Running
                    }),
                "readiness_reason_codes={readiness_reason_codes:?}; durable_progress={durable_progress:?}",
            );
            completed += batch_size;
        }
        completed
    })
    .await
    .unwrap_or_else(|_| panic_with_durable_progress!(fleet));

    fleet.wait_all_application_sequences(target_log_index).await;
    let mut durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
        consensus_local_durable_progress_for_test(&fleet.stores[index])
    });
    let snapshot_covered = tokio::time::timeout(THREE_VOTER_READY_TIMEOUT, async {
        loop {
            durable_progress = std::array::from_fn(|index| {
                consensus_local_durable_progress_for_test(&fleet.stores[index])
            });
            let diagnostic = durable_progress.map(|progress| {
                (
                    progress.engine_state,
                    progress.last_log_index,
                    progress.applied_index,
                    progress.snapshot_index,
                    progress.purged_index,
                )
            });
            assert!(
                durable_progress
                    .iter()
                    .all(|progress| progress.engine_state == ConsensusEngineStateForTest::Running),
                "durable_progress={diagnostic:?}",
            );
            if durable_progress.iter().zip(initial_snapshot_indexes).all(
                |(progress, initial_snapshot_index)| {
                    progress.snapshot_index.is_some_and(|snapshot_index| {
                        snapshot_index >= protected_log_index
                            && initial_snapshot_index.is_none_or(|initial| snapshot_index > initial)
                    })
                },
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if snapshot_covered.is_err() {
        panic_with_durable_progress!(fleet);
    }

    fleet = fleet.restart_all().await;
    let (restart_leader, _, _) = fleet.wait_for_observed_leader().await;
    let restarted_replication_sequence = fleet.stores[restart_leader]
        .max_replication_sequence()
        .await
        .unwrap_or_else(|_| panic_with_durable_progress!(fleet));
    if restarted_replication_sequence != stable_replication_sequence {
        panic_with_durable_progress!(fleet);
    }
    fleet.quiesce().await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_aborted_exact_bytes_survive_snapshot_and_full_restart(
) {
    // Unlike the Established snapshot case, this commits the terminal before
    // compaction. Every member first becomes recovery-only, then receives an
    // SDK-issued NotApplied + Reconciled proof; therefore the durable terminal
    // is conclusively Aborted and cannot produce publication authority.
    const SNAPSHOT_COMMANDS: usize = 4_300;

    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_fixed_durable_with_roster_attestation(
        Arc::clone(&pki),
        ProductionRosterAttestationIssuer::trust_root(),
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let recovery_voter = (leader + 1) % THREE_VOTER_COUNT;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-roster-aborted-snapshot-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let initial_service = Arc::new(fleet.stores[leader].consumer_service());
    let initial_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        initial_service.clone(),
        initial_service,
    ));
    let (initial_server, initial_address) = SessionQuorumConsumerServer::new(
        initial_transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer.clone(),
    )
    .with_roster_ingress(initial_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("Aborted snapshot initial listener"),
    )
    .await
    .expect("start Aborted snapshot initial listener");
    let initial_server = AbortConsumerServerOnDrop::new(initial_server);

    let setup_directory = tempfile::tempdir().expect("Aborted snapshot setup directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::set_permissions(
            setup_directory.path(),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private Aborted snapshot setup directory");
    }
    let setup_provider = CountingKeyProvider::with_active_session_key();
    let setup_physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(consumer_client(
            &pki,
            initial_address,
            &server_spiffe,
            &client_spiffe,
            fleet.voter_authority(leader),
        ))
        .expect("Aborted snapshot public SessionBackend"),
    );
    let setup_outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            setup_physical,
            Arc::clone(&setup_provider),
            "three-voter-roster-aborted-snapshot",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                setup_directory.path().join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0xab; 32]),
            )
            .expect("create Aborted snapshot prepared journal"),
        )),
    );
    let key = test_key();
    let owner =
        OwnerId::new("three-voter-roster-aborted-snapshot-owner").expect("Aborted snapshot owner");
    let lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        // The established physical-snapshot qualification already uses this
        // fixed lifetime; it covers the bounded 4,300-command workload only.
        Duration::from_secs(10 * 60),
    )
    .expect("Aborted snapshot incumbent lease");
    let incumbent = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xac; 16]),
        lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner: owner.clone(),
            fence: lease
                .committed_fence()
                .expect("Aborted snapshot incumbent fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-roster-aborted-snapshot-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0xad]),
        }),
    )
    .expect("Aborted snapshot incumbent request");
    let incumbent = setup_outer
        .prepare_fenced_transition(incumbent)
        .await
        .expect("prepare Aborted snapshot incumbent");
    let incumbent = setup_outer
        .fenced_transition(&incumbent)
        .await
        .expect("commit Aborted snapshot incumbent");
    let original_guard = incumbent.lease().clone();
    let expected_generation = incumbent.committed_generation();
    let admission_baseline = fleet.application_sequences().await[leader];
    fleet
        .wait_all_application_sequences(admission_baseline)
        .await;

    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal.saturating_add(101); 16])
                    .expect("Aborted snapshot member ID"),
                vec![0xae, ordinal],
                u64::from(ordinal) + 701,
            )
            .expect("Aborted snapshot member")
        })
        .collect::<Vec<_>>();
    let remote_key_material = Arc::new(MemoryRemoteSealProvider::new(
        KeyId::new("aborted-roster-remote-key-2026-08").expect("remote roster key ID"),
        KeyPurpose::Session,
        key.tenant.clone(),
        Zeroizing::new([0x6d; AES_256_GCM_SIV_KEY_LEN]),
    ));
    let remote_provider = Arc::new(CountingRemoteSealProvider::new(Arc::clone(
        &remote_key_material,
    )));
    let canary = |state_type: &'static str, plaintext: &'static [u8]| StoredSessionRecord {
        key: key.clone(),
        generation: expected_generation,
        owner: owner.clone(),
        fence: original_guard.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: StateType::from_static(state_type),
        expires_at: None,
        payload: EncryptedSessionPayload::new(plaintext),
    };
    let protected_plan = EncryptedSessionPayload::remote_seal(
        remote_provider.as_ref(),
        &canary(
            "aborted-roster-remote-plan",
            b"aborted-roster-remote-protected-plan",
        ),
        "three-voter-aborted-roster-remote-rotation",
    )
    .await
    .expect("remote-seal Aborted roster plan before admission")
    .as_bytes()
    .to_vec();
    let protected_checkpoint = EncryptedSessionPayload::remote_seal(
        remote_provider.as_ref(),
        &canary(
            "aborted-roster-remote-checkpoint",
            b"aborted-roster-remote-protected-checkpoint",
        ),
        "three-voter-aborted-roster-remote-rotation",
    )
    .await
    .expect("remote-seal Aborted roster checkpoint before admission")
    .as_bytes()
    .to_vec();
    let protected_result = EncryptedSessionPayload::remote_seal(
        remote_provider.as_ref(),
        &canary(
            "aborted-roster-remote-result",
            b"aborted-roster-remote-protected-result",
        ),
        "three-voter-aborted-roster-remote-rotation",
    )
    .await
    .expect("remote-seal Aborted roster exact result before admission")
    .as_bytes()
    .to_vec();
    assert!(protected_plan.len() <= FENCED_MUTATION_ROSTER_MAX_PLAN_BYTES);
    assert!(protected_checkpoint.len() <= FENCED_MUTATION_ROSTER_MAX_CHECKPOINT_BYTES);
    assert!(protected_result.len() <= FENCED_MUTATION_ROSTER_MAX_RESULT_BYTES);
    assert_eq!(remote_provider.call_counts(), (3, 0));
    let proposal = AdmissionProposal::new(
        FencedMutationRosterProfile::v1(),
        RosterId::from_bytes([0xb1; 16]).expect("Aborted snapshot roster ID"),
        members.clone(),
        EstablishedMutation::no_op(),
        protected_plan.clone(),
        protected_checkpoint.clone(),
        protected_result.clone(),
    )
    .expect("Aborted snapshot exact admission body");
    let initial_persistent = protected_roster_persistent_client(
        &pki,
        initial_address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    let initial_shutdown = initial_persistent.clone();
    let initial_provider = Arc::new(
        SixMemberRosterEvidenceProvider::execute_outcome_unknown_then_reconciled(attestor.clone()),
    );
    let initial_publication = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let initial_adapter = initial_persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&initial_provider),
            Arc::clone(&initial_publication),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive Aborted snapshot concurrency"),
        )
        .expect("compose Aborted snapshot initial adapter");
    let initial_client = initial_adapter.client().clone();
    let mut admission = initial_client
        .prepare(original_guard.clone(), expected_generation, proposal)
        .expect("prepare Aborted snapshot admission");
    let roster_id = admission.roster_id();
    let mut active = match initial_client
        .admit(&mut admission)
        .await
        .expect("admit Aborted snapshot roster")
    {
        AdmissionOutcome::Admitted(active) => active,
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("fresh Aborted snapshot admission must return its exact active roster")
        }
    };
    fleet
        .wait_all_application_sequences(admission_baseline + 1)
        .await;
    assert_eq!(active.members(), members.as_slice());
    assert_eq!(active.protected_plan(), protected_plan.as_slice());

    let mut recoverable_members = Vec::with_capacity(6);
    for ordinal in 0_u8..6 {
        let mut member = active
            .member(MemberOrdinal::new(ordinal).expect("Aborted snapshot member ordinal"))
            .expect("issue Aborted snapshot member");
        assert!(matches!(
            initial_client
                .prepare_member(&mut member)
                .await
                .expect("prepare Aborted snapshot member"),
            MemberPrepareOutcome::Prepared
        ));
        assert!(matches!(
            initial_client
                .execute(&mut member)
                .await
                .expect("execute Aborted snapshot member"),
            ExecuteOutcome::Ambiguous(MemberRecoveryStatus::OutcomeUnknown)
        ));
        recoverable_members.push(
            member
                .into_recoverable()
                .expect("ambiguous Aborted snapshot member is recovery-only"),
        );
    }
    // Reconciliation closes execution for the complete admission, so all six
    // ambiguous executions must precede the first member's reconciliation.
    let mut proofs = Vec::with_capacity(6);
    for mut member in recoverable_members {
        match initial_client
            .reconcile(&mut member)
            .await
            .expect("reconcile Aborted snapshot member")
        {
            MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
            _ => {
                panic!("each Aborted snapshot member needs conclusive reconciliation")
            }
        }
    }
    assert_eq!(initial_provider.prepare_calls.load(Ordering::SeqCst), 6);
    assert_eq!(initial_provider.execute_calls.load(Ordering::SeqCst), 6);
    assert_eq!(initial_provider.reconcile_calls.load(Ordering::SeqCst), 6);
    assert_eq!(initial_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(initial_provider.adopt_calls.load(Ordering::SeqCst), 0);
    let proofs =
        CompleteProofSet::new(proofs).expect("six SDK-issued NotApplied + Reconciled proofs");
    let mut terminal = initial_client
        .prepare_terminal(active.for_terminal(), &proofs)
        .await
        .expect("prepare exact Aborted terminal body");
    match initial_client
        .terminalize(&mut terminal)
        .await
        .expect("commit exact Aborted terminal")
    {
        TerminalizationOutcome::Committed(TerminalReceipt::Aborted(aborted)) => {
            assert_eq!(aborted.protected_checkpoint(), protected_checkpoint);
            assert_eq!(aborted.protected_result(), protected_result);
            // AbortedTerminal deliberately has no into_publication conversion.
        }
        TerminalizationOutcome::Committed(TerminalReceipt::Established(_)) => {
            panic!("reconciled non-applied proofs must commit Aborted")
        }
        TerminalizationOutcome::NotTransmitted | TerminalizationOutcome::OutcomeUnknown => {
            panic!("fresh conclusive Aborted terminal must return its committed receipt")
        }
    }
    fleet
        .wait_all_application_sequences(admission_baseline + 2)
        .await;
    let remote_key_id_before_rotation = remote_key_material
        .active_key_id()
        .await
        .expect("read pre-rotation remote roster key ID");
    let remote_key_id_after_rotation = remote_key_material
        .rotate_key()
        .await
        .expect("rotate remote roster protection key after Aborted commit");
    assert_ne!(remote_key_id_before_rotation, remote_key_id_after_rotation);
    let remote_provider_calls_after_rotation = remote_provider.call_counts();
    assert_eq!(remote_provider_calls_after_rotation, (3, 0));
    let terminal_log_index = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("conclusive Aborted terminal log index");
    assert_eq!(
        initial_transport
            .roster_admission_calls
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        initial_transport
            .roster_terminal_calls
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(initial_publication.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(initial_publication.publish_calls.load(Ordering::SeqCst), 0);

    let original_owner = original_guard.owner().clone();
    let original_admission_fence = original_guard.fence();
    drop(active);
    drop(admission);
    drop(initial_client);
    drop(initial_adapter);
    initial_shutdown.shutdown().await;
    initial_server.abort_and_wait().await;

    // Read the committed terminal through a voter other than the one that
    // accepted it, before the terminal is compacted into physical snapshots.
    let recovery_server_spiffe = three_voter_spiffe(recovery_voter);
    let recovery_service = Arc::new(fleet.stores[recovery_voter].consumer_service());
    let recovery_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        recovery_service.clone(),
        recovery_service,
    ));
    let (recovery_server, recovery_address) = SessionQuorumConsumerServer::new(
        recovery_transport.clone(),
        pki.server_config(&recovery_server_spiffe),
        three_voter_authorizer(&fleet.stores[recovery_voter], &client_spiffe).await,
    )
    .with_roster_ingress(recovery_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("Aborted snapshot cross-voter recovery listener"),
    )
    .await
    .expect("start Aborted snapshot cross-voter recovery listener");
    let recovery_server = AbortConsumerServerOnDrop::new(recovery_server);
    let lease_server_spiffe = three_voter_spiffe(leader);
    let lease_service = Arc::new(fleet.stores[leader].consumer_service());
    let lease_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        lease_service.clone(),
        lease_service,
    ));
    let (lease_server, lease_address) = SessionQuorumConsumerServer::new(
        lease_transport.clone(),
        pki.server_config(&lease_server_spiffe),
        three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await,
    )
    .with_roster_ingress(lease_transport.clone(), ingress_signer.clone())
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("Aborted snapshot lease listener"),
    )
    .await
    .expect("start Aborted snapshot lease listener");
    let lease_server = AbortConsumerServerOnDrop::new(lease_server);
    let lease_client = consumer_client(
        &pki,
        lease_address,
        &lease_server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    lease_client
        .release_with_id(
            SessionConsumerRequestId::from_bytes([0xb2; 16]),
            original_guard.clone(),
        )
        .await
        .expect("release original Aborted snapshot guard");
    let expired = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xb3; 16]),
            key.clone(),
            OwnerId::new("three-voter-roster-aborted-snapshot-expired")
                .expect("Aborted snapshot expired owner"),
            Duration::from_millis(20),
        )
        .await
        .expect("acquire expired Aborted snapshot guard");
    while Timestamp::now_utc() <= expired.expires_at() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let current_guard = lease_client
        .acquire_with_id(
            SessionConsumerRequestId::from_bytes([0xb4; 16]),
            key.clone(),
            OwnerId::new("three-voter-roster-aborted-snapshot-current")
                .expect("Aborted snapshot current owner"),
            Duration::from_secs(10 * 60),
        )
        .await
        .expect("acquire current Aborted snapshot guard");
    assert!(current_guard.fence() > original_admission_fence);

    let recovery_persistent = protected_roster_persistent_client(
        &pki,
        recovery_address,
        &recovery_server_spiffe,
        &client_spiffe,
        fleet.voter_authority(recovery_voter),
    );
    let recovery_shutdown = recovery_persistent.clone();
    let recovery_provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor.clone()));
    let recovery_publication = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let recovery_adapter = recovery_persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&recovery_provider),
            Arc::clone(&recovery_publication),
            executor_attestor.clone(),
            NonZeroUsize::new(THREE_VOTER_COUNT)
                .expect("positive cross-voter recovery concurrency"),
        )
        .expect("compose Aborted snapshot cross-voter recovery adapter");
    let recovery_client = recovery_adapter.client().clone();
    let recovery_input = RecoveryInput::new(
        roster_id,
        original_owner.clone(),
        original_admission_fence,
        current_guard.clone(),
        expected_generation,
    )
    .expect("current Aborted snapshot recovery input");
    match recovery_client
        .recover(&recovery_input)
        .await
        .expect("recover conclusive Aborted terminal from a different voter")
    {
        RecoveryOutcome::Terminal(TerminalReceipt::Aborted(aborted)) => {
            assert_eq!(aborted.protected_checkpoint(), protected_checkpoint);
            assert_eq!(aborted.protected_result(), protected_result);
        }
        RecoveryOutcome::Terminal(TerminalReceipt::Established(_)) => {
            panic!("cross-voter recovery must retain conclusive Aborted")
        }
        RecoveryOutcome::Admitted(_) | RecoveryOutcome::Compacted => {
            panic!("committed Aborted terminal must not reopen execution authority")
        }
    }
    assert_eq!(recovery_provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_provider.reconcile_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_publication.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(recovery_publication.publish_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        recovery_transport
            .roster_admission_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        recovery_transport
            .roster_terminal_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        remote_provider.call_counts(),
        remote_provider_calls_after_rotation,
        "cross-voter Aborted recovery returns the admitted remote-sealed bytes without unseal or reseal"
    );

    let (mut workload_leader, _, mut workload_term) = fleet.wait_for_observed_leader().await;
    let workload_baseline = fleet.stores[workload_leader]
        .status()
        .last_log_index
        .expect("Aborted snapshot workload baseline");
    let target_log_index = workload_baseline + SNAPSHOT_COMMANDS as u64;
    let workload_result = tokio::time::timeout(Duration::from_secs(5 * 60), async {
        while fleet.stores[workload_leader]
            .status()
            .last_log_index
            .is_none_or(|index| index < target_log_index)
        {
            match fleet.stores[workload_leader]
                .max_replication_sequence()
                .await
            {
                Ok(_) => {}
                Err(StoreError::BackendUnavailable(_)) => {
                    let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
                        let progress =
                            consensus_local_durable_progress_for_test(&fleet.stores[index]);
                        (
                            progress.engine_state,
                            progress.last_log_index,
                            progress.applied_index,
                            progress.snapshot_index,
                            progress.purged_index,
                        )
                    });
                    assert!(
                        durable_progress.iter().all(|progress| {
                            progress.0 == ConsensusEngineStateForTest::Running
                        }),
                        "Aborted snapshot maintenance stopped an engine: durable_progress={durable_progress:?}",
                    );
                    // Snapshot maintenance may close proposal admission after
                    // the command became durable. Count that durable progress,
                    // retain the existing outer bound, and retry only this
                    // exact transient while every engine remains Running.
                    (workload_leader, _, workload_term) = fleet
                        .wait_for_admitted_quorum_leader(&[0, 1, 2], workload_term)
                        .await;
                    tokio::task::yield_now().await;
                }
                Err(error) => {
                    panic!("Aborted snapshot qualification command was rejected: {error:?}")
                }
            }
        }
    })
    .await;
    if workload_result.is_err() {
        let durable_progress = std::array::from_fn::<_, THREE_VOTER_COUNT, _>(|index| {
            let progress = consensus_local_durable_progress_for_test(&fleet.stores[index]);
            (
                progress.engine_state,
                progress.last_log_index,
                progress.applied_index,
                progress.snapshot_index,
                progress.purged_index,
            )
        });
        panic!(
            "Aborted snapshot qualification command batch exceeded its bound: durable_progress={durable_progress:?}"
        );
    }
    assert!(
        fleet.stores[workload_leader]
            .status()
            .last_log_index
            .is_some_and(|index| index >= target_log_index),
        "conclusive Aborted terminal crosses the production snapshot-log threshold"
    );
    fleet.wait_all_application_sequences(target_log_index).await;
    wait_for_protected_roster_snapshot_coverage(
        &fleet,
        terminal_log_index,
        "conclusive Aborted terminal",
    )
    .await;
    assert_eq!(
        remote_provider.call_counts(),
        remote_provider_calls_after_rotation,
        "snapshot creation copies the exact remote-sealed Aborted bytes without provider access"
    );

    drop(recovery_client);
    drop(recovery_adapter);
    recovery_shutdown.shutdown().await;
    recovery_server.abort_and_wait().await;
    lease_server.abort_and_wait().await;
    drop(initial_transport);
    drop(recovery_transport);
    drop(lease_transport);
    fleet = fleet.restart_all().await;

    let (restart_leader, _, restart_term) =
        fleet.wait_for_admitted_quorum_leader(&[0, 1, 2], 0).await;
    let restart_voter = (restart_leader + 1) % THREE_VOTER_COUNT;
    let restart_server_spiffe = three_voter_spiffe(restart_voter);
    let restart_service = Arc::new(fleet.stores[restart_voter].consumer_service());
    let restart_transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        restart_service.clone(),
        restart_service,
    ));
    let (restart_server, restart_address) = SessionQuorumConsumerServer::new(
        restart_transport.clone(),
        pki.server_config(&restart_server_spiffe),
        three_voter_authorizer_after_full_restart(
            &fleet,
            restart_voter,
            &client_spiffe,
            restart_term,
        )
        .await,
    )
    .with_roster_ingress(restart_transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("Aborted snapshot restart listener"),
    )
    .await
    .expect("start Aborted snapshot restart listener");
    let restart_server = AbortConsumerServerOnDrop::new(restart_server);
    let restart_persistent = protected_roster_persistent_client(
        &pki,
        restart_address,
        &restart_server_spiffe,
        &client_spiffe,
        fleet.voter_authority(restart_voter),
    );
    let restart_shutdown = restart_persistent.clone();
    let restart_provider = Arc::new(SixMemberRosterEvidenceProvider::new(attestor));
    let restart_publication = Arc::new(EstablishedPublicationEvidenceProvider::default());
    let restart_adapter = restart_persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&restart_provider),
            Arc::clone(&restart_publication),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("positive restart recovery concurrency"),
        )
        .expect("compose Aborted snapshot restart adapter");
    match restart_adapter
        .client()
        .recover(&recovery_input)
        .await
        .expect("recover conclusive Aborted terminal from physical snapshot after full restart")
    {
        RecoveryOutcome::Terminal(TerminalReceipt::Aborted(aborted)) => {
            assert_eq!(aborted.protected_checkpoint(), protected_checkpoint);
            assert_eq!(aborted.protected_result(), protected_result);
        }
        RecoveryOutcome::Terminal(TerminalReceipt::Established(_)) => {
            panic!("full-restart snapshot recovery must retain conclusive Aborted")
        }
        RecoveryOutcome::Admitted(_) | RecoveryOutcome::Compacted => {
            panic!("full-restart Aborted recovery must not reopen execution authority")
        }
    }
    assert_eq!(restart_provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_provider.reconcile_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_publication.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(restart_publication.publish_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        restart_transport
            .roster_admission_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        restart_transport
            .roster_terminal_calls
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        remote_provider.call_counts(),
        remote_provider_calls_after_rotation,
        "full restart returns the byte-identical pre-rotation remote envelopes without unseal, reseal, or provider replay"
    );

    restart_shutdown.shutdown().await;
    restart_server.abort_and_wait().await;
    fleet.quiesce().await;
}

// Durable provider-only evidence shared by the protected-roster integration matrix.
enum SixMemberRosterEvidenceMode {
    ExecuteApplied,
    SixthExecuteOutcomeUnknownThenAdopted,
    ExecuteOutcomeUnknownThenReconciled,
}

enum DurableCrashRecoveredRoster {
    Active(ActiveRoster),
    Recovered(RecoveredRoster),
}

impl DurableCrashRecoveredRoster {
    fn roster_id(&self) -> RosterId {
        match self {
            Self::Active(roster) => roster.roster_id(),
            Self::Recovered(roster) => roster.roster_id(),
        }
    }

    fn members(&self) -> &[Member] {
        match self {
            Self::Active(roster) => roster.members(),
            Self::Recovered(roster) => roster.members(),
        }
    }

    fn protected_plan(&self) -> &[u8] {
        match self {
            Self::Active(roster) => roster.protected_plan(),
            Self::Recovered(roster) => roster.protected_plan(),
        }
    }

    fn for_terminal(&self) -> TerminalRoster<'_> {
        match self {
            Self::Active(roster) => roster.for_terminal(),
            Self::Recovered(roster) => roster.for_terminal(),
        }
    }
}

type ExecutionRecord = (u8, [u8; 16], Vec<u8>, u64);

struct SixMemberRosterEvidenceProvider {
    issuer: Arc<ProductionRosterAttestationIssuer>,
    mode: SixMemberRosterEvidenceMode,
    prepare_calls: AtomicUsize,
    execute_calls: AtomicUsize,
    status_calls: AtomicUsize,
    adopt_calls: AtomicUsize,
    reconcile_calls: AtomicUsize,
    executions: Mutex<Vec<ExecutionRecord>>,
}

impl SixMemberRosterEvidenceProvider {
    fn new(issuer: Arc<ProductionRosterAttestationIssuer>) -> Self {
        Self {
            issuer,
            mode: SixMemberRosterEvidenceMode::ExecuteApplied,
            prepare_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
            reconcile_calls: AtomicUsize::new(0),
            executions: Mutex::new(Vec::new()),
        }
    }

    fn sixth_execute_outcome_unknown_then_adopted(
        issuer: Arc<ProductionRosterAttestationIssuer>,
    ) -> Self {
        Self {
            issuer,
            mode: SixMemberRosterEvidenceMode::SixthExecuteOutcomeUnknownThenAdopted,
            prepare_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
            reconcile_calls: AtomicUsize::new(0),
            executions: Mutex::new(Vec::new()),
        }
    }

    fn execute_outcome_unknown_then_reconciled(
        issuer: Arc<ProductionRosterAttestationIssuer>,
    ) -> Self {
        Self {
            issuer,
            mode: SixMemberRosterEvidenceMode::ExecuteOutcomeUnknownThenReconciled,
            prepare_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
            reconcile_calls: AtomicUsize::new(0),
            executions: Mutex::new(Vec::new()),
        }
    }

    fn executions(&self) -> Vec<ExecutionRecord> {
        self.executions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn receipt(
        &self,
        call: &MemberCall<'_>,
        operation: opc_session_store::fenced_mutation_roster::RosterProviderOperationV1,
        outcome: opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1,
        evidence: Vec<u8>,
    ) -> Result<ProviderCallOutcome, ()> {
        self.issuer
            .provider_receipt(call, operation, outcome, evidence)
    }
}

#[async_trait]
impl MemberProvider for SixMemberRosterEvidenceProvider {
    type Error = ();

    async fn prepare(&self, _call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        Ok(ProviderCallOutcome::prepared_not_run())
    }

    async fn execute(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        self.executions.lock().map_err(|_| ())?.push((
            call.ordinal(),
            *call.operation_id().as_bytes(),
            call.descriptor().to_vec(),
            call.expected_version(),
        ));
        if (matches!(
            self.mode,
            SixMemberRosterEvidenceMode::SixthExecuteOutcomeUnknownThenAdopted
        ) && call.ordinal() == 5)
            || matches!(
                self.mode,
                SixMemberRosterEvidenceMode::ExecuteOutcomeUnknownThenReconciled
            )
        {
            Ok(ProviderCallOutcome::outcome_unknown())
        } else {
            self.receipt(
                call,
                opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Execute,
                opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::AppliedExecuted,
                vec![call.ordinal().saturating_add(1)],
            )
        }
    }

    async fn status(&self, _call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            SixMemberRosterEvidenceMode::ExecuteApplied
            | SixMemberRosterEvidenceMode::SixthExecuteOutcomeUnknownThenAdopted
            | SixMemberRosterEvidenceMode::ExecuteOutcomeUnknownThenReconciled => {
                Ok(ProviderCallOutcome::not_found())
            }
        }
    }

    async fn adopt(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.adopt_calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            SixMemberRosterEvidenceMode::ExecuteApplied => {
                self.executions.lock().map_err(|_| ())?.push((
                    call.ordinal(),
                    *call.operation_id().as_bytes(),
                    call.descriptor().to_vec(),
                    call.expected_version(),
                ));
                self.receipt(
                    call,
                    opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Adopt,
                    opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::AppliedAdopted,
                    vec![0xa5, call.ordinal()],
                )
            }
            SixMemberRosterEvidenceMode::SixthExecuteOutcomeUnknownThenAdopted => self.receipt(
                call,
                opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Adopt,
                opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::AppliedAdopted,
                vec![0xa6],
            ),
            SixMemberRosterEvidenceMode::ExecuteOutcomeUnknownThenReconciled => {
                Ok(ProviderCallOutcome::outcome_unknown())
            }
        }
    }

    async fn reconcile_member(
        &self,
        call: &MemberCall<'_>,
    ) -> Result<ProviderCallOutcome, Self::Error> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        self.receipt(
            call,
            opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Reconcile,
            opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::NotAppliedReconciled,
            vec![0xb6, call.ordinal()],
        )
    }
}

/// A deliberately small, test-only durable provider journal.  It is not a
/// roster journal and has no consumer or consensus capability: each newline
/// is fsync'd provider-local evidence which the replacement provider reads
/// only to prove that it did not execute an operation again after a crash.
#[derive(Clone)]
struct DurableRosterProviderJournal {
    path: PathBuf,
}

impl DurableRosterProviderJournal {
    fn create(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        std::fs::File::create(&path)?.sync_all()?;
        Ok(Self { path })
    }

    fn reopen(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let _ = std::fs::OpenOptions::new().read(true).open(&path)?;
        Ok(Self { path })
    }

    fn append(&self, phase: &str, ordinal: u8, call: &MemberCall<'_>) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        writeln!(
            file,
            "{phase}:{ordinal}:{}:{}:{}",
            durable_roster_hex(call.operation_id().as_bytes()),
            durable_roster_hex(call.descriptor()),
            call.expected_version(),
        )?;
        file.sync_data()
    }

    fn append_admission(
        &self,
        roster_id: RosterId,
        protected_plan: &[u8],
        protected_checkpoint: &[u8],
        protected_result: &[u8],
    ) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        writeln!(
            file,
            "admission:{}:{}:{}:{}",
            durable_roster_hex(roster_id.as_bytes()),
            durable_roster_hex(protected_plan),
            durable_roster_hex(protected_checkpoint),
            durable_roster_hex(protected_result),
        )?;
        file.sync_data()
    }

    fn contents(&self) -> String {
        std::fs::read_to_string(&self.path).expect("read durable provider journal")
    }

    fn phase_calls(&self, phase: &str, ordinal: u8) -> usize {
        let prefix = format!("{phase}:{ordinal}:");
        self.contents()
            .lines()
            .filter(|line| line.starts_with(&prefix))
            .count()
    }
}

fn durable_roster_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Clone, Copy, Debug)]
enum DurableRosterCrashCut {
    BeforeAdmission,
    PollAdmittedBeforeProviderWork,
    PreparePending,
    PreparedBeforeRun,
    RunOutcomeUnknown,
    AppliedBeforeFinalize,
    AdmittedBeforeSixth,
    SixthDurableApplyLostReply,
    AllSixBeforeTerminalRequest,
    TerminalCommittedReplyOutcomeUnknown,
    EstablishedBeforePublication,
    PublicationPublishedBeforeAcknowledgement,
    PublicationFirstSendNotTransmitted,
}

const DURABLE_ROSTER_CRASH_CUT_MATRIX: [DurableRosterCrashCut; 13] = [
    DurableRosterCrashCut::BeforeAdmission,
    DurableRosterCrashCut::PollAdmittedBeforeProviderWork,
    DurableRosterCrashCut::PreparePending,
    DurableRosterCrashCut::PreparedBeforeRun,
    DurableRosterCrashCut::RunOutcomeUnknown,
    DurableRosterCrashCut::AppliedBeforeFinalize,
    DurableRosterCrashCut::AdmittedBeforeSixth,
    DurableRosterCrashCut::SixthDurableApplyLostReply,
    DurableRosterCrashCut::AllSixBeforeTerminalRequest,
    DurableRosterCrashCut::TerminalCommittedReplyOutcomeUnknown,
    DurableRosterCrashCut::EstablishedBeforePublication,
    DurableRosterCrashCut::PublicationPublishedBeforeAcknowledgement,
    DurableRosterCrashCut::PublicationFirstSendNotTransmitted,
];

impl DurableRosterCrashCut {
    const fn name(self) -> &'static str {
        match self {
            Self::BeforeAdmission => "BeforeAdmission",
            Self::PollAdmittedBeforeProviderWork => "PollAdmittedBeforeProviderWork",
            Self::PreparePending => "PreparePending",
            Self::PreparedBeforeRun => "PreparedBeforeRun",
            Self::RunOutcomeUnknown => "RunOutcomeUnknown",
            Self::AppliedBeforeFinalize => "AppliedBeforeFinalize",
            Self::AdmittedBeforeSixth => "RosterAdmittedBeforeSixth",
            Self::SixthDurableApplyLostReply => "SixthDurableApplyLostReply",
            Self::AllSixBeforeTerminalRequest => "AllSixConvergedBeforeTerminalRequest",
            Self::TerminalCommittedReplyOutcomeUnknown => "TerminalCommittedReplyOutcomeUnknown",
            Self::EstablishedBeforePublication => "EstablishedBeforePublication",
            Self::PublicationFirstSendNotTransmitted => "PublicationFirstSendNotTransmitted",
            Self::PublicationPublishedBeforeAcknowledgement => {
                "PublicationPublishedBeforeAcknowledgement"
            }
        }
    }

    const fn initial_member_count(self) -> u8 {
        match self {
            Self::BeforeAdmission | Self::PollAdmittedBeforeProviderWork => 0,
            Self::PreparePending
            | Self::PreparedBeforeRun
            | Self::RunOutcomeUnknown
            | Self::AppliedBeforeFinalize => 1,
            Self::AdmittedBeforeSixth => 5,
            Self::SixthDurableApplyLostReply
            | Self::AllSixBeforeTerminalRequest
            | Self::TerminalCommittedReplyOutcomeUnknown
            | Self::EstablishedBeforePublication
            | Self::PublicationFirstSendNotTransmitted
            | Self::PublicationPublishedBeforeAcknowledgement => 6,
        }
    }

    const fn outcome_unknown_ordinal(self) -> Option<u8> {
        match self {
            Self::RunOutcomeUnknown => Some(0),
            Self::SixthDurableApplyLostReply => Some(5),
            _ => None,
        }
    }

    const fn pending_prepare(self) -> bool {
        matches!(self, Self::PreparePending)
    }
}

/// Provider implementation backed exclusively by [`DurableRosterProviderJournal`].
/// `adopt` records a durable apply only when the exact operation ID has not
/// already applied, allowing the test to catch a post-crash re-execution.
struct DurableCrashCutProvider {
    journal: Arc<DurableRosterProviderJournal>,
    issuer: Arc<ProductionRosterAttestationIssuer>,
    pending_prepare: bool,
    outcome_unknown_ordinal: Option<u8>,
    prepare_calls: AtomicUsize,
    execute_calls: AtomicUsize,
    status_calls: AtomicUsize,
    adopt_calls: AtomicUsize,
}

impl DurableCrashCutProvider {
    fn initial(
        journal: Arc<DurableRosterProviderJournal>,
        cut: DurableRosterCrashCut,
        issuer: Arc<ProductionRosterAttestationIssuer>,
    ) -> Self {
        Self {
            journal,
            issuer,
            pending_prepare: cut.pending_prepare(),
            outcome_unknown_ordinal: cut.outcome_unknown_ordinal(),
            prepare_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
        }
    }

    fn recovery(
        journal: Arc<DurableRosterProviderJournal>,
        issuer: Arc<ProductionRosterAttestationIssuer>,
    ) -> Self {
        Self {
            journal,
            issuer,
            pending_prepare: false,
            outcome_unknown_ordinal: None,
            prepare_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
        }
    }

    fn record_apply_once(&self, call: &MemberCall<'_>) -> Result<(), ()> {
        if self.journal.phase_calls("apply", call.ordinal()) == 0 {
            self.journal
                .append("apply", call.ordinal(), call)
                .map_err(|_| ())?;
        }
        Ok(())
    }

    fn applied_proof(
        &self,
        call: &MemberCall<'_>,
        adoption: MemberAdoption,
    ) -> Result<ProviderCallOutcome, ()> {
        let outcome = match adoption {
            MemberAdoption::Executed => {
                opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::AppliedExecuted
            }
            MemberAdoption::Adopted => {
                opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::AppliedAdopted
            }
            MemberAdoption::Unreconciled | MemberAdoption::Reconciled => return Err(()),
        };
        let operation = match adoption {
            MemberAdoption::Executed => {
                opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Execute
            }
            MemberAdoption::Adopted => {
                opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Adopt
            }
            MemberAdoption::Unreconciled | MemberAdoption::Reconciled => return Err(()),
        };
        self.issuer.provider_receipt(
            call,
            operation,
            outcome,
            vec![call.ordinal().saturating_add(1)],
        )
    }
}

#[async_trait]
impl MemberProvider for DurableCrashCutProvider {
    type Error = ();

    async fn prepare(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.prepare_calls.fetch_add(1, Ordering::SeqCst);
        self.journal
            .append("prepare", call.ordinal(), call)
            .map_err(|_| ())?;
        if self.pending_prepare {
            ProviderCallOutcome::pending(vec![0x50, call.ordinal()]).map_err(|_| ())
        } else {
            Ok(ProviderCallOutcome::prepared_not_run())
        }
    }

    async fn execute(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        self.journal
            .append("execute", call.ordinal(), call)
            .map_err(|_| ())?;
        self.record_apply_once(call)?;
        if self.outcome_unknown_ordinal == Some(call.ordinal()) {
            Ok(ProviderCallOutcome::outcome_unknown())
        } else {
            self.applied_proof(call, MemberAdoption::Executed)
        }
    }

    async fn status(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        self.journal
            .append("status", call.ordinal(), call)
            .map_err(|_| ())?;
        // NotFound is deliberately non-exclusionary: recovery must still be
        // able to adopt the exact persisted operation identity.
        Ok(ProviderCallOutcome::not_found())
    }

    async fn adopt(&self, call: &MemberCall<'_>) -> Result<ProviderCallOutcome, Self::Error> {
        self.adopt_calls.fetch_add(1, Ordering::SeqCst);
        self.journal
            .append("adopt", call.ordinal(), call)
            .map_err(|_| ())?;
        self.record_apply_once(call)?;
        self.applied_proof(call, MemberAdoption::Adopted)
    }

    async fn reconcile_member(
        &self,
        call: &MemberCall<'_>,
    ) -> Result<ProviderCallOutcome, Self::Error> {
        self.journal
            .append("reconcile", call.ordinal(), call)
            .map_err(|_| ())?;
        self.issuer.provider_receipt(
            call,
            opc_session_store::fenced_mutation_roster::RosterProviderOperationV1::Reconcile,
            opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1::NotAppliedReconciled,
            vec![0xb7, call.ordinal()],
        )
    }
}

/// Startup-owned publication provider for the Established-only integration
/// seam. It records provider-local work only; it has no consumer or backend
/// reference and therefore cannot add a roster consensus mutation.
#[derive(Default)]
struct EstablishedPublicationEvidenceProvider {
    status_calls: AtomicUsize,
    publish_calls: AtomicUsize,
}

/// Provider-local publication evidence used by the full-fleet reopen cuts.
///
/// The append-only file deliberately retains the stable ID, exact payload
/// commitment and payload bytes, state, and greatest accepted fence. It is
/// opened afresh after the prior journal handle is dropped; no `Arc`, lock, or
/// in-memory counter crosses the durable-reopen boundary.
#[derive(Clone)]
struct DurableEstablishedPublicationJournal {
    path: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DurableEstablishedPublicationState {
    Reserved,
    Attempted,
    NotTransmitted,
    Published,
}

struct DurableEstablishedPublicationEntry {
    state: DurableEstablishedPublicationState,
    fence: u64,
    publication_id: String,
    payload_commitment: String,
    checkpoint: String,
    result: String,
}

impl DurableEstablishedPublicationJournal {
    fn create(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        std::fs::File::create(&path)?.sync_all()?;
        Ok(Self { path })
    }

    fn reopen(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let _ = std::fs::OpenOptions::new().read(true).open(&path)?;
        Ok(Self { path })
    }

    fn append(
        &self,
        state: DurableEstablishedPublicationState,
        call: &EstablishedPublicationCall<'_>,
    ) -> io::Result<()> {
        let state = match state {
            DurableEstablishedPublicationState::Reserved => "reserved",
            DurableEstablishedPublicationState::Attempted => "attempted",
            DurableEstablishedPublicationState::NotTransmitted => "not_transmitted",
            DurableEstablishedPublicationState::Published => "published",
        };
        let mut file = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        writeln!(
            file,
            "state:{state}:{}:{}:{}:{}:{}",
            call.current_fence().get(),
            durable_roster_hex(call.publication_id().as_bytes()),
            durable_roster_hex(&call.payload_commitment()),
            durable_roster_hex(call.protected_checkpoint()),
            durable_roster_hex(call.protected_result()),
        )?;
        file.sync_data()
    }

    fn append_floor(&self, call: &EstablishedPublicationCall<'_>) -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).open(&self.path)?;
        writeln!(
            file,
            "floor:{}:{}",
            call.current_fence().get(),
            durable_roster_hex(call.publication_id().as_bytes()),
        )?;
        file.sync_data()
    }

    fn entries(&self) -> io::Result<Vec<DurableEstablishedPublicationEntry>> {
        let entries = std::fs::read_to_string(&self.path)?
            .lines()
            .filter_map(|line| {
                let mut fields = line.split(':');
                let (
                    Some("state"),
                    Some(state),
                    Some(fence),
                    Some(publication_id),
                    Some(payload_commitment),
                    Some(checkpoint),
                    Some(result),
                    None,
                ) = (
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                )
                else {
                    return None;
                };
                let state = match state {
                    "reserved" => DurableEstablishedPublicationState::Reserved,
                    "attempted" => DurableEstablishedPublicationState::Attempted,
                    "not_transmitted" => DurableEstablishedPublicationState::NotTransmitted,
                    "published" => DurableEstablishedPublicationState::Published,
                    _ => return None,
                };
                let fence = fence.parse().ok()?;
                Some(DurableEstablishedPublicationEntry {
                    state,
                    fence,
                    publication_id: publication_id.to_owned(),
                    payload_commitment: payload_commitment.to_owned(),
                    checkpoint: checkpoint.to_owned(),
                    result: result.to_owned(),
                })
            })
            .collect::<Vec<_>>();
        Ok(entries)
    }

    fn entry_for(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> io::Result<Option<DurableEstablishedPublicationEntry>> {
        let publication_id = durable_roster_hex(call.publication_id().as_bytes());
        let mut entry = self
            .entries()?
            .into_iter()
            .rfind(|entry| entry.publication_id == publication_id);
        if let Some(entry) = &mut entry {
            let floor = std::fs::read_to_string(&self.path)?
                .lines()
                .filter_map(|line| {
                    let mut fields = line.split(':');
                    match (fields.next(), fields.next(), fields.next(), fields.next()) {
                        (Some("floor"), Some(fence), Some(id), None) if id == publication_id => {
                            fence.parse().ok()
                        }
                        _ => None,
                    }
                })
                .max()
                .unwrap_or(entry.fence);
            entry.fence = entry.fence.max(floor);
        }
        Ok(entry)
    }

    fn state_count(&self, state: DurableEstablishedPublicationState) -> usize {
        self.entries()
            .expect("read durable publication journal")
            .into_iter()
            .filter(|entry| entry.state == state)
            .count()
    }

    fn state_results(&self, state: DurableEstablishedPublicationState) -> Vec<String> {
        self.entries()
            .expect("read durable publication journal")
            .into_iter()
            .filter(|entry| entry.state == state)
            .map(|entry| entry.result)
            .collect()
    }
}

/// Reopen-only provider: `begin_publication` records only Reserved, while
/// `adopt` fsyncs Attempted before the one simulated external publication.
struct DurableEstablishedPublicationProvider {
    journal: DurableEstablishedPublicationJournal,
    lose_published_reply: AtomicBool,
    lose_not_transmitted_reply: AtomicBool,
    force_absent_once: AtomicBool,
    lock: Mutex<()>,
    status_calls: AtomicUsize,
    begin_calls: AtomicUsize,
    adopt_calls: AtomicUsize,
}

impl DurableEstablishedPublicationProvider {
    fn initial(
        journal: DurableEstablishedPublicationJournal,
        lose_published_reply: bool,
        lose_not_transmitted_reply: bool,
    ) -> Self {
        Self {
            journal,
            lose_published_reply: AtomicBool::new(lose_published_reply),
            lose_not_transmitted_reply: AtomicBool::new(lose_not_transmitted_reply),
            force_absent_once: AtomicBool::new(false),
            lock: Mutex::new(()),
            status_calls: AtomicUsize::new(0),
            begin_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
        }
    }

    fn recovery(journal: DurableEstablishedPublicationJournal, force_absent_once: bool) -> Self {
        Self {
            journal,
            lose_published_reply: AtomicBool::new(false),
            lose_not_transmitted_reply: AtomicBool::new(false),
            force_absent_once: AtomicBool::new(force_absent_once),
            lock: Mutex::new(()),
            status_calls: AtomicUsize::new(0),
            begin_calls: AtomicUsize::new(0),
            adopt_calls: AtomicUsize::new(0),
        }
    }

    fn evidence(call: &EstablishedPublicationCall<'_>) -> Result<PublicationEvidence, ()> {
        PublicationEvidence::new(call, vec![0xa7]).map_err(|_| ())
    }

    fn check_and_entry(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<Option<DurableEstablishedPublicationEntry>, ()> {
        call.validate_current_lease_at(Timestamp::now_utc())
            .map_err(|_| ())?;
        let mut entry = self.journal.entry_for(call).map_err(|_| ())?;
        if let Some(entry) = &mut entry {
            if entry.fence > call.current_fence().get() {
                return Err(());
            }
            if entry.payload_commitment != durable_roster_hex(&call.payload_commitment())
                || entry.checkpoint != durable_roster_hex(call.protected_checkpoint())
                || entry.result != durable_roster_hex(call.protected_result())
            {
                return Err(());
            }
            if entry.fence < call.current_fence().get() {
                self.journal.append_floor(call).map_err(|_| ())?;
                entry.fence = call.current_fence().get();
            }
        }
        Ok(entry)
    }
}

#[async_trait]
impl EstablishedPublicationProvider for DurableEstablishedPublicationProvider {
    type Error = ();

    async fn status(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        let _guard = self.lock.lock().map_err(|_| ())?;
        let entry = self.check_and_entry(call)?;
        if self.force_absent_once.swap(false, Ordering::SeqCst) {
            return Ok(PublicationProviderOutcome::Absent);
        }
        match entry.map(|entry| entry.state) {
            Some(DurableEstablishedPublicationState::Published) => {
                Ok(PublicationProviderOutcome::Published(Self::evidence(call)?))
            }
            Some(DurableEstablishedPublicationState::Reserved)
            | Some(DurableEstablishedPublicationState::Attempted)
            | Some(DurableEstablishedPublicationState::NotTransmitted) => {
                Ok(PublicationProviderOutcome::Pending(Self::evidence(call)?))
            }
            None => Ok(PublicationProviderOutcome::Absent),
        }
    }

    async fn begin_publication(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        self.begin_calls.fetch_add(1, Ordering::SeqCst);
        let _guard = self.lock.lock().map_err(|_| ())?;
        match self.check_and_entry(call)? {
            Some(entry) if entry.state == DurableEstablishedPublicationState::Published => {
                Ok(PublicationProviderOutcome::Published(Self::evidence(call)?))
            }
            Some(_) => Ok(PublicationProviderOutcome::Pending(Self::evidence(call)?)),
            None => {
                self.journal
                    .append(DurableEstablishedPublicationState::Reserved, call)
                    .map_err(|_| ())?;
                Ok(PublicationProviderOutcome::Pending(Self::evidence(call)?))
            }
        }
    }

    async fn adopt(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        self.adopt_calls.fetch_add(1, Ordering::SeqCst);
        let _guard = self.lock.lock().map_err(|_| ())?;
        match self.check_and_entry(call)? {
            Some(DurableEstablishedPublicationEntry {
                state: DurableEstablishedPublicationState::Published,
                ..
            }) => Ok(PublicationProviderOutcome::Published(Self::evidence(call)?)),
            Some(DurableEstablishedPublicationEntry {
                state: DurableEstablishedPublicationState::Reserved,
                ..
            }) => {
                self.journal
                    .append(DurableEstablishedPublicationState::Attempted, call)
                    .map_err(|_| ())?;
                if self
                    .lose_not_transmitted_reply
                    .swap(false, Ordering::SeqCst)
                {
                    // The transport provider conclusively proves this exact
                    // attempted send never crossed transport, then its reply
                    // is discarded at the recovery boundary. The durable
                    // marker lets only successor status/adopt resend the
                    // retained bytes.
                    self.journal
                        .append(DurableEstablishedPublicationState::NotTransmitted, call)
                        .map_err(|_| ())?;
                    return Err(());
                }
                // This record is the test's external-send boundary. It is
                // fsync'd before the final Published tombstone is written.
                self.journal
                    .append(DurableEstablishedPublicationState::Published, call)
                    .map_err(|_| ())?;
                if self.lose_published_reply.swap(false, Ordering::SeqCst) {
                    Err(())
                } else {
                    Ok(PublicationProviderOutcome::Published(Self::evidence(call)?))
                }
            }
            // A retained attempted marker is an ambiguous external-send
            // boundary.  A replacement provider may reconcile that exact
            // identity, but it must not record a second send attempt.
            Some(DurableEstablishedPublicationEntry {
                state: DurableEstablishedPublicationState::Attempted,
                ..
            }) => {
                self.journal
                    .append(DurableEstablishedPublicationState::Published, call)
                    .map_err(|_| ())?;
                Ok(PublicationProviderOutcome::Published(Self::evidence(call)?))
            }
            // Only provider-local, transport-conclusive no-transmission for
            // this exact identity restores one resend. The retained body is
            // revalidated by `check_and_entry` before this external boundary.
            Some(DurableEstablishedPublicationEntry {
                state: DurableEstablishedPublicationState::NotTransmitted,
                ..
            }) => {
                // This is the one simulated external-send boundary after the
                // retained exact-byte no-transmission proof.
                self.journal
                    .append(DurableEstablishedPublicationState::Published, call)
                    .map_err(|_| ())?;
                Ok(PublicationProviderOutcome::Published(Self::evidence(call)?))
            }
            None => Ok(PublicationProviderOutcome::Absent),
        }
    }
}

#[async_trait]
impl EstablishedPublicationProvider for EstablishedPublicationEvidenceProvider {
    type Error = ();

    async fn status(
        &self,
        _call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        self.status_calls.fetch_add(1, Ordering::SeqCst);
        Ok(PublicationProviderOutcome::Absent)
    }

    async fn begin_publication(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        Ok(PublicationProviderOutcome::Pending(
            PublicationEvidence::new(call, vec![0x91])
                .expect("bind exact Established publication evidence"),
        ))
    }

    async fn adopt(
        &self,
        call: &EstablishedPublicationCall<'_>,
    ) -> Result<PublicationProviderOutcome, Self::Error> {
        self.publish_calls.fetch_add(1, Ordering::SeqCst);
        Ok(PublicationProviderOutcome::Published(
            PublicationEvidence::new(call, vec![0x91])
                .expect("bind exact Established publication evidence"),
        ))
    }
}

// Fixed-key authority for the real revision-five protected-roster fixtures.
struct ProductionRosterAttestationIssuer {
    root: RosterAttestationTrustRootV1,
    ingress_key: SigningKey,
    executor_key: SigningKey,
    provider_key: SigningKey,
    ingress_certificate: RosterAttestationLeafCertificatePartsV1,
    executor_trust_root: FencedMutationRosterAttestationTrustRootV1,
    executor_attestation_certificate: FencedMutationRosterExecutorCertificatePartsV1,
    provider_certificate: RosterAttestationLeafCertificatePartsV1,
}

/// The test-only canonical capsule shape accepted at the public provider
/// boundary. Production callers see only the bounded opaque capsule; this
/// fixture keeps the matching codec private to the integration test so it can
/// exercise a separately protected Provider leaf without exposing a product
/// receipt constructor.
#[derive(Serialize)]
struct TestProviderReceiptWire {
    operation: opc_session_store::fenced_mutation_roster::RosterProviderOperationV1,
    outcome: opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1,
    proof_epoch: u64,
    evidence: Vec<u8>,
    certificate: TestProviderCertificateWire,
    signature: Vec<u8>,
}

#[derive(Serialize)]
struct TestProviderCertificateWire {
    root_id: [u8; 32],
    role: RosterAttestationCertificateRoleV1,
    configuration_identity: SessionConsensusIdentity,
    scope: [u8; 32],
    subject_identity_commitment: [u8; 32],
    leaf_epoch: u64,
    key_id: [u8; 32],
    not_before: Timestamp,
    not_after: Timestamp,
    public_key: Vec<u8>,
    root_signature: Vec<u8>,
}

struct ProductionRosterCertificateInput<'a> {
    role: RosterAttestationCertificateRoleV1,
    configuration_identity: SessionConsensusIdentity,
    scope: [u8; 32],
    subject_identity_commitment: [u8; 32],
    key_id: [u8; 32],
    public_key: &'a p256::ecdsa::VerifyingKey,
    not_before: Timestamp,
    not_after: Timestamp,
}

impl ProductionRosterAttestationIssuer {
    fn root_signing_key() -> SigningKey {
        SigningKey::from_bytes((&[0x31; 32]).into()).expect("fixed P-256 roster root scalar")
    }

    fn trust_root() -> RosterAttestationTrustRootV1 {
        let public_key = Self::compressed_public_key(Self::root_signing_key().verifying_key());
        RosterAttestationTrustRootV1::new([0xa1; 32], public_key)
            .expect("fixed P-256 roster trust root")
    }

    fn new(
        configuration_identity: SessionConsensusIdentity,
        scope: SessionConsumerScope,
    ) -> Arc<Self> {
        let root_key = Self::root_signing_key();
        let ingress_key = SigningKey::from_bytes((&[0x32; 32]).into())
            .expect("fixed P-256 transport-ingress scalar");
        let executor_key =
            SigningKey::from_bytes((&[0x33; 32]).into()).expect("fixed P-256 executor scalar");
        let provider_key =
            SigningKey::from_bytes((&[0x34; 32]).into()).expect("fixed P-256 provider scalar");
        let root = Self::trust_root();
        let now = Timestamp::now_utc();
        let not_before = now
            .add_seconds(-60)
            .expect("test roster leaf not-before timestamp");
        let not_after = now
            .add_seconds(3_600)
            .expect("test roster leaf not-after timestamp");
        let scope = opc_session_store::consumer::session_consumer_roster_scope_commitment(scope);
        let ingress_certificate = Self::certificate(
            &root_key,
            &root,
            ProductionRosterCertificateInput {
                role: RosterAttestationCertificateRoleV1::TransportIngress,
                configuration_identity,
                scope,
                subject_identity_commitment: [0x41; 32],
                key_id: [0x51; 32],
                public_key: ingress_key.verifying_key(),
                not_before,
                not_after,
            },
        );
        let executor_certificate = Self::certificate(
            &root_key,
            &root,
            ProductionRosterCertificateInput {
                role: RosterAttestationCertificateRoleV1::Executor,
                configuration_identity,
                scope,
                subject_identity_commitment: [0x42; 32],
                key_id: [0x52; 32],
                public_key: executor_key.verifying_key(),
                not_before,
                not_after,
            },
        );
        let executor_trust_root = FencedMutationRosterAttestationTrustRootV1::new(
            root.root_id(),
            Self::compressed_public_key(root_key.verifying_key()),
        )
        .expect("net-owned executor trust root");
        let executor_attestation_certificate = FencedMutationRosterExecutorCertificatePartsV1::new(
            executor_certificate.root_id,
            executor_certificate.configuration_identity,
            executor_certificate.subject_identity_commitment,
            executor_certificate.leaf_epoch,
            executor_certificate.key_id,
            executor_certificate.not_before,
            executor_certificate.not_after,
            executor_certificate.public_key,
            executor_certificate.root_signature,
        )
        .expect("net-owned Executor certificate");
        let provider_certificate = Self::certificate(
            &root_key,
            &root,
            ProductionRosterCertificateInput {
                role: RosterAttestationCertificateRoleV1::Provider,
                configuration_identity,
                scope,
                subject_identity_commitment: [0x43; 32],
                key_id: [0x53; 32],
                public_key: provider_key.verifying_key(),
                not_before,
                not_after,
            },
        );
        Arc::new(Self {
            root,
            ingress_key,
            executor_key,
            provider_key,
            ingress_certificate,
            executor_trust_root,
            executor_attestation_certificate,
            provider_certificate,
        })
    }

    fn provider_receipt(
        &self,
        call: &MemberCall<'_>,
        operation: opc_session_store::fenced_mutation_roster::RosterProviderOperationV1,
        outcome: opc_session_store::fenced_mutation_roster::RosterProviderOutcomeV1,
        evidence: Vec<u8>,
    ) -> Result<ProviderCallOutcome, ()> {
        let digest = call
            .provider_receipt_challenge()
            .protected_provider_leaf_receipt_digest(
                self.provider_certificate.subject_identity_commitment,
                outcome,
                &evidence,
            )
            .map_err(|_| ())?;
        let certificate = &self.provider_certificate;
        let canonical = postcard::to_allocvec(&TestProviderReceiptWire {
            operation,
            outcome,
            proof_epoch: call.provider_proof_epoch(),
            evidence,
            certificate: TestProviderCertificateWire {
                root_id: certificate.root_id,
                role: certificate.role,
                configuration_identity: certificate.configuration_identity,
                scope: certificate.scope,
                subject_identity_commitment: certificate.subject_identity_commitment,
                leaf_epoch: certificate.leaf_epoch,
                key_id: certificate.key_id,
                not_before: certificate.not_before,
                not_after: certificate.not_after,
                public_key: certificate.public_key.to_vec(),
                root_signature: certificate.root_signature.to_vec(),
            },
            signature: Self::low_s_p1363(&self.provider_key, digest).to_vec(),
        })
        .map_err(|_| ())?;
        Ok(ProviderCallOutcome::conclusive_receipt(
            ProviderReceiptCapsule::from_canonical_bytes(canonical).map_err(|_| ())?,
        ))
    }

    fn certificate(
        root_key: &SigningKey,
        root: &RosterAttestationTrustRootV1,
        input: ProductionRosterCertificateInput<'_>,
    ) -> RosterAttestationLeafCertificatePartsV1 {
        let mut certificate = RosterAttestationLeafCertificatePartsV1 {
            root_id: root.root_id(),
            role: input.role,
            configuration_identity: input.configuration_identity,
            scope: input.scope,
            subject_identity_commitment: input.subject_identity_commitment,
            leaf_epoch: 1,
            key_id: input.key_id,
            not_before: input.not_before,
            not_after: input.not_after,
            public_key: Self::compressed_public_key(input.public_key),
            root_signature: [0; 64],
        };
        certificate.root_signature = Self::low_s_p1363(
            root_key,
            RosterAttestationLeafCertificateV1::signing_digest(&certificate)
                .expect("canonical roster leaf certificate digest"),
        );
        certificate
    }

    fn compressed_public_key(key: &p256::ecdsa::VerifyingKey) -> [u8; 33] {
        key.to_sec1_point(true)
            .as_bytes()
            .try_into()
            .expect("compressed P-256 public key width")
    }

    fn low_s_p1363(key: &SigningKey, digest: [u8; 32]) -> [u8; 64] {
        let signature: p256::ecdsa::Signature = key
            .sign_prehash(&digest)
            .expect("fixed P-256 prehash signature");
        signature.normalize_s().to_bytes().into()
    }
}

#[async_trait]
impl RosterIngressSigner for ProductionRosterAttestationIssuer {
    fn trust_root(&self) -> RosterAttestationTrustRootV1 {
        self.root.clone()
    }

    async fn attest(
        &self,
        input: &RosterIngressAttestationSigningInputV1,
    ) -> Result<RosterIngressAttestationV1, RosterIngressSignerError> {
        RosterIngressAttestationV1::issue_from_signed_parts(
            &self.root,
            self.ingress_certificate.clone(),
            input,
            Self::low_s_p1363(
                &self.ingress_key,
                input.digest().map_err(|_| RosterIngressSignerError)?,
            ),
        )
        .map_err(|_| RosterIngressSignerError)
    }

    async fn attest_v2(
        &self,
        input: &RosterIngressAttestationSigningInputV2,
    ) -> Result<RosterIngressAttestationV2, RosterIngressSignerError> {
        RosterIngressAttestationV2::issue_from_signed_parts(
            &self.root,
            self.ingress_certificate.clone(),
            input,
            Self::low_s_p1363(
                &self.ingress_key,
                input.digest().map_err(|_| RosterIngressSignerError)?,
            ),
        )
        .map_err(|_| RosterIngressSignerError)
    }

    fn compact_admission_certificate(
        &self,
    ) -> Result<RosterAttestationLeafCertificatePartsV1, RosterIngressSignerError> {
        Ok(self.ingress_certificate.clone())
    }

    fn compact_admission_certificate_v2(
        &self,
        attestation: &RosterIngressAttestationV2,
    ) -> Result<RosterAttestationLeafCertificatePartsV1, RosterIngressSignerError> {
        attestation
            .verify_same_leaf_certificate(&self.root, &self.ingress_certificate)
            .map_err(|_| RosterIngressSignerError)?;
        Ok(self.ingress_certificate.clone())
    }

    async fn sign_compact_admission(
        &self,
        input: &RosterCompactAdmissionProvenanceSigningInputV2,
    ) -> Result<[u8; 64], RosterIngressSignerError> {
        Ok(Self::low_s_p1363(
            &self.ingress_key,
            input.digest().map_err(|_| RosterIngressSignerError)?,
        ))
    }

    async fn sign_compact_admission_v2(
        &self,
        input: &RosterProfileV2CompactAdmissionProvenanceSigningInputV1,
        attestation: &RosterIngressAttestationV2,
    ) -> Result<[u8; 64], RosterIngressSignerError> {
        attestation
            .verify_same_leaf_certificate(&self.root, &self.ingress_certificate)
            .map_err(|_| RosterIngressSignerError)?;
        Ok(Self::low_s_p1363(
            &self.ingress_key,
            input.digest().map_err(|_| RosterIngressSignerError)?,
        ))
    }
}

#[async_trait]
impl FencedMutationRosterExecutorAttestor for ProductionRosterAttestationIssuer {
    fn trust_root(&self) -> FencedMutationRosterAttestationTrustRootV1 {
        self.executor_trust_root.clone()
    }

    fn executor_certificate(
        &self,
    ) -> Result<FencedMutationRosterExecutorCertificatePartsV1, FencedMutationRosterExecutorError>
    {
        Ok(self.executor_attestation_certificate.clone())
    }

    async fn sign_terminal(
        &self,
        input: &FencedMutationRosterTerminalAttestationSigningInputV1<'_>,
    ) -> Result<[u8; 64], FencedMutationRosterExecutorError> {
        Ok(Self::low_s_p1363(
            &self.executor_key,
            input.signing_digest()?,
        ))
    }

    async fn sign_compact_terminal(
        &self,
        input: &FencedMutationRosterCompactTerminalMemberSigningInputV2<'_>,
    ) -> Result<[u8; 64], FencedMutationRosterExecutorError> {
        Ok(Self::low_s_p1363(
            &self.executor_key,
            input.signing_digest()?,
        ))
    }
}

// The test executable is deliberately its own child binary. Each phase gets a
// fresh process image, fresh TLS material, and newly constructed client and
// provider objects; only parent-owned durable voter files and fsync'd journals
// cross an exit.
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_PHASE_ENV: &str = "OPC_PROTECTED_ROSTER_PROCESS_LOSS_PHASE";
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_STATE_ENV: &str = "OPC_PROTECTED_ROSTER_PROCESS_LOSS_STATE";
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_TEST: &str =
    "stateless_quorum_consumer::persistent_three_voter_protected_roster_survives_real_os_process_loss";
#[cfg(feature = "test-control")]
fn install_protected_roster_process_loss_child_panic_hook() {
    std::panic::set_hook(Box::new(|panic| {
        let message = panic
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| panic.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("non-string panic payload");
        match panic.location() {
            Some(location) => eprintln!(
                "process-loss child panic; test_source={}; line={}; column={}; message={message}",
                location.file().ends_with("stateless_quorum_consumer.rs"),
                location.line(),
                location.column(),
            ),
            None => eprintln!("process-loss child panic; location=unknown; message={message}"),
        }
    }));
}
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_BOUND: Duration = Duration::from_secs(5 * 60);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_COMMANDS: usize = 4_300;
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_PREFILL_COMMANDS: usize = 2_000;
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_POST_ADMISSION_COMMANDS: usize =
    PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_COMMANDS
        - PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_PREFILL_COMMANDS;
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_REQUEST_NAMESPACE: [u8; 8] = *b"OPCRPSW\0";
#[cfg(feature = "test-control")]
fn protected_roster_process_loss_snapshot_request_id(ordinal: u64) -> [u8; 16] {
    let mut request_id = [0; 16];
    request_id[..8].copy_from_slice(&PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_REQUEST_NAMESPACE);
    request_id[8..].copy_from_slice(&ordinal.to_be_bytes());
    request_id
}
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_MAX_IN_FLIGHT: usize =
    DURABLE_OPENRAFT_PROPOSAL_ADMISSION_SLOTS / 2;
#[cfg(feature = "test-control")]
const _: () = {
    assert!(
        PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_PREFILL_COMMANDS
            < DURABLE_OPENRAFT_PROFILE.logs_per_snapshot as usize
    );
    assert!(
        PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_COMMANDS
            > DURABLE_OPENRAFT_PROFILE.logs_per_snapshot as usize
    );
    assert!(PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_MAX_IN_FLIGHT > 0);
    assert!(
        PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_MAX_IN_FLIGHT
            < DURABLE_OPENRAFT_PROPOSAL_ADMISSION_SLOTS
    );
};
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_LEASE_TTL: Duration = Duration::from_secs(60);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_SCHEDULING_SLACK: Duration =
    Duration::from_secs(10);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_POLL_BOUND: Duration = Duration::from_secs(
    PROTECTED_ROSTER_PROCESS_LOSS_LEASE_TTL.as_secs()
        + PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_SCHEDULING_SLACK.as_secs(),
);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_MAX_SEQUENTIAL_READY_WAITS: u64 = 6;
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_SEQUENTIAL_READY_BOUND: Duration = Duration::from_secs(
    THREE_VOTER_READY_TIMEOUT.as_secs() * PROTECTED_ROSTER_PROCESS_LOSS_MAX_SEQUENTIAL_READY_WAITS,
);
#[cfg(feature = "test-control")]
// The fixed margin covers synchronous setup and bounded consumer operations
// between the explicitly accounted readiness, expiry, and snapshot waits.
const PROTECTED_ROSTER_PROCESS_LOSS_CHILD_OPERATION_MARGIN: Duration = Duration::from_secs(2 * 60);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_CHILD_EXIT_BOUND: Duration = Duration::from_secs(
    PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_BOUND.as_secs()
        + PROTECTED_ROSTER_PROCESS_LOSS_SEQUENTIAL_READY_BOUND.as_secs()
        + PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_POLL_BOUND.as_secs()
        + PROTECTED_ROSTER_PROCESS_LOSS_CHILD_OPERATION_MARGIN.as_secs(),
);
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_CHILD_REAP_BOUND: Duration =
    PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_SCHEDULING_SLACK;
#[cfg(feature = "test-control")]
const PROTECTED_ROSTER_PROCESS_LOSS_CHILD_POLL_INTERVAL: Duration = Duration::from_millis(20);

#[cfg(feature = "test-control")]
fn protected_roster_process_loss_state_dir() -> PathBuf {
    std::env::var_os(PROTECTED_ROSTER_PROCESS_LOSS_STATE_ENV)
        .map(PathBuf::from)
        .expect("process-loss child receives a private state directory")
}

#[cfg(feature = "test-control")]
fn write_protected_roster_process_loss_state(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .expect("create process-loss state file");
    file.write_all(bytes)
        .expect("write process-loss state file");
    file.sync_all().expect("sync process-loss state file");
    std::fs::File::open(
        path.parent()
            .expect("process-loss state file has a parent directory"),
    )
    .expect("open process-loss state directory")
    .sync_all()
    .expect("sync process-loss state directory");
}

#[cfg(feature = "test-control")]
fn read_protected_roster_process_loss_state(path: &Path) -> Vec<u8> {
    std::fs::read(path).expect("read process-loss state file")
}

#[cfg(feature = "test-control")]
fn protected_roster_process_loss_mutation_counts(admission: usize, terminal: usize) -> Vec<u8> {
    format!("{admission}:{terminal}").into_bytes()
}

#[cfg(feature = "test-control")]
fn read_protected_roster_process_loss_mutation_counts(path: &Path) -> (usize, usize) {
    let encoded = String::from_utf8(read_protected_roster_process_loss_state(path))
        .expect("process-loss roster mutation counts are UTF-8");
    let (admission, terminal) = encoded
        .split_once(':')
        .expect("process-loss roster mutation counts are delimited");
    (
        admission
            .parse()
            .expect("process-loss admission mutation count is numeric"),
        terminal
            .parse()
            .expect("process-loss terminal mutation count is numeric"),
    )
}

#[cfg(feature = "test-control")]
fn protected_roster_process_loss_voter_positions(
    fleet: &ThreeVoterConsumerFleet,
) -> ([u64; THREE_VOTER_COUNT], [u64; THREE_VOTER_COUNT]) {
    let statuses = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::status)
        .collect::<Vec<_>>();
    (
        std::array::from_fn(|index| {
            statuses[index]
                .applied_index
                .expect("process-loss voter has an applied position")
        }),
        std::array::from_fn(|index| {
            statuses[index]
                .last_log_index
                .expect("process-loss voter has a durable log position")
        }),
    )
}

#[cfg(feature = "test-control")]
fn protected_roster_process_loss_apply_total(
    snapshot: &ProtectedRosterConsensusDiagnosticSnapshot,
) -> u64 {
    snapshot
        .state_machine_sqlite_commit_latency_millis
        .iter()
        .chain(&snapshot.state_machine_native_apply_latency_millis)
        .copied()
        .sum()
}

#[cfg(feature = "test-control")]
fn assert_protected_roster_process_loss_state_unchanged(
    before: &[ProtectedRosterConsensusDiagnosticSnapshot],
    after: &[ProtectedRosterConsensusDiagnosticSnapshot],
    context: &str,
) {
    assert_eq!(before.len(), THREE_VOTER_COUNT);
    assert_eq!(after.len(), THREE_VOTER_COUNT);
    for voter in 0..THREE_VOTER_COUNT {
        assert_eq!(before[voter].occupancy_valid, 1, "{context}");
        assert_eq!(after[voter].occupancy_valid, 1, "{context}");
        assert_eq!(
            after[voter].live_reservations, before[voter].live_reservations,
            "{context}: live reservations remain unchanged on voter {voter}",
        );
        assert_eq!(
            after[voter].retained_reservations, before[voter].retained_reservations,
            "{context}: retained reservations remain unchanged on voter {voter}",
        );
        assert_eq!(
            after[voter].tombstone_reservations, before[voter].tombstone_reservations,
            "{context}: tombstone reservations remain unchanged on voter {voter}",
        );
        assert_eq!(
            protected_roster_process_loss_apply_total(&after[voter]),
            protected_roster_process_loss_apply_total(&before[voter]),
            "{context}: no roster-bearing state-machine publications on voter {voter}",
        );
    }
}

#[cfg(feature = "test-control")]
async fn wait_for_protected_roster_process_loss_lease_expiry(guard: &LeaseGuard, phase: &str) {
    tokio::time::timeout(
        PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_POLL_BOUND,
        async {
            while Timestamp::now_utc() <= guard.expires_at() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        },
    )
    .await
    .unwrap_or_else(|_| panic!("{phase} waits only for its prior held lease to expire"));
}

#[cfg(feature = "test-control")]
async fn acquire_protected_roster_process_loss_successor(
    client: &StatelessSessionConsumerClient,
    request_id: SessionConsumerRequestId,
    key: SessionKey,
    owner: OwnerId,
    ttl: Duration,
    phase: &str,
) -> LeaseGuard {
    let retained = SessionConsumerLeaseMutationRequest::new(
        request_id,
        SessionConsumerLeaseMutationOperation::Acquire {
            key: key.clone(),
            owner: owner.clone(),
            ttl,
        },
    );
    match client.acquire_with_id(request_id, key, owner, ttl).await {
        Ok(guard) => guard,
        Err(SessionConsumerLeaseMutationError::NotTransmitted { cause }) => {
            eprintln!(
                "process-loss {phase} successor acquire failed; classification=not_transmitted; transport={cause:?}"
            );
            panic!("process-loss {phase} successor acquire was not transmitted");
        }
        Err(SessionConsumerLeaseMutationError::Lease(_)) => {
            eprintln!(
                "process-loss {phase} successor acquire failed; classification=confirmed_lease_error"
            );
            panic!("process-loss {phase} successor acquire returned a confirmed lease error");
        }
        Err(SessionConsumerLeaseMutationError::OutcomeUnknown {
            request_id: uncertain_id,
        }) => {
            if uncertain_id != request_id {
                eprintln!(
                    "process-loss {phase} successor acquire failed; classification=outcome_unknown_id_mismatch"
                );
                panic!("process-loss {phase} outcome-unknown identity must remain exact");
            }
            eprintln!(
                "process-loss {phase} successor acquire requires read-only receipt resolution; classification=outcome_unknown"
            );
            let resolution = tokio::time::timeout(
                PROTECTED_ROSTER_PROCESS_LOSS_LEASE_EXPIRY_POLL_BOUND,
                async {
                    let mut backoff = PROTECTED_ROSTER_PROCESS_LOSS_CHILD_POLL_INTERVAL;
                    loop {
                        match client.lease_mutation_status(&retained).await {
                            Ok(SessionConsumerLeaseMutationStatus::Recorded(result)) => {
                                return match *result {
                                    Ok(SessionConsumerLeaseMutationResult::Acquire(guard)) => {
                                        Ok(guard)
                                    }
                                    Ok(_) => Err("recorded_operation_mismatch"),
                                    Err(_) => Err("recorded_lease_error"),
                                };
                            }
                            Ok(SessionConsumerLeaseMutationStatus::RequestConflict) => {
                                return Err("request_conflict");
                            }
                            Ok(SessionConsumerLeaseMutationStatus::NotFound) | Err(_) => {}
                            Ok(_) => return Err("unknown_status_variant"),
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(Duration::from_secs(1));
                    }
                },
            )
            .await;
            match resolution {
                Ok(Ok(guard)) => guard,
                Ok(Err(classification)) => {
                    eprintln!(
                        "process-loss {phase} successor acquire receipt failed closed; classification={classification}"
                    );
                    panic!("process-loss {phase} successor acquire receipt is not exact");
                }
                Err(_) => {
                    eprintln!(
                        "process-loss {phase} successor acquire receipt failed closed; classification=resolution_deadline"
                    );
                    panic!("process-loss {phase} successor acquire receipt remained ambiguous");
                }
            }
        }
    }
}

#[cfg(feature = "test-control")]
struct ProtectedRosterProcessLossChild {
    phase: &'static str,
    child: Option<Child>,
}

#[cfg(feature = "test-control")]
enum ProtectedRosterProcessLossChildCleanup {
    Reaped,
    HandedToProcessWideReaper,
}

#[cfg(feature = "test-control")]
struct ProtectedRosterProcessLossReaper {
    pending: Mutex<Vec<Child>>,
    available: Condvar,
}

#[cfg(feature = "test-control")]
fn protected_roster_process_loss_reaper(
    phase: &'static str,
) -> &'static Arc<ProtectedRosterProcessLossReaper> {
    static REAPER: OnceLock<Arc<ProtectedRosterProcessLossReaper>> = OnceLock::new();
    REAPER.get_or_init(|| {
        let reaper = Arc::new(ProtectedRosterProcessLossReaper {
            pending: Mutex::new(Vec::new()),
            available: Condvar::new(),
        });
        let worker = Arc::clone(&reaper);
        std::thread::Builder::new()
            .name("protected-roster-process-loss-reaper".to_owned())
            .spawn(move || loop {
                let mut child = {
                    let mut pending = worker
                        .pending
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    while pending.is_empty() {
                        pending = worker
                            .available
                            .wait(pending)
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                    }
                    pending
                        .pop()
                        .expect("process-loss reaper owns a pending child")
                };
                loop {
                    let _ = child.kill();
                    if child.wait().is_ok() {
                        break;
                    }
                    std::thread::sleep(PROTECTED_ROSTER_PROCESS_LOSS_CHILD_POLL_INTERVAL);
                }
            })
            .unwrap_or_else(|_| panic!("process-loss process-wide reaper starts; phase={phase}"));
        reaper
    })
}

#[cfg(feature = "test-control")]
impl ProtectedRosterProcessLossChild {
    fn spawn(state: &Path, phase: &'static str) -> Self {
        // Start the sole process-wide reaper before the child exists. A bounded
        // foreground cleanup can therefore always transfer ownership instead
        // of dropping an unreaped Child.
        let _ = protected_roster_process_loss_reaper(phase);
        let child = Command::new(std::env::current_exe().expect("current test binary"))
            .arg("--exact")
            .arg(PROTECTED_ROSTER_PROCESS_LOSS_TEST)
            .arg("--nocapture")
            .env(PROTECTED_ROSTER_PROCESS_LOSS_PHASE_ENV, phase)
            .env(PROTECTED_ROSTER_PROCESS_LOSS_STATE_ENV, state)
            .env("RUST_TEST_THREADS", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|_| panic!("process-loss child spawn fails; phase={phase}"));
        Self {
            phase,
            child: Some(child),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        let status = self
            .child
            .as_mut()
            .expect("process-loss child remains owned until it is reaped")
            .try_wait()?;
        if status.is_some() {
            drop(self.child.take());
        }
        Ok(status)
    }

    fn terminate_and_reap(&mut self) -> ProtectedRosterProcessLossChildCleanup {
        let reaped = {
            let Some(child) = self.child.as_mut() else {
                return ProtectedRosterProcessLossChildCleanup::Reaped;
            };
            let _ = child.kill();
            let deadline = Instant::now() + PROTECTED_ROSTER_PROCESS_LOSS_CHILD_REAP_BOUND;
            loop {
                if let Ok(Some(_)) = child.try_wait() {
                    break true;
                }
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(PROTECTED_ROSTER_PROCESS_LOSS_CHILD_POLL_INTERVAL);
            }
        };
        if reaped {
            drop(self.child.take());
            ProtectedRosterProcessLossChildCleanup::Reaped
        } else {
            let child = self
                .child
                .take()
                .expect("process-loss unreaped child remains owned for reaper handoff");
            let reaper = protected_roster_process_loss_reaper(self.phase);
            {
                let mut pending = reaper
                    .pending
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                pending.push(child);
            }
            reaper.available.notify_one();
            ProtectedRosterProcessLossChildCleanup::HandedToProcessWideReaper
        }
    }
}

#[cfg(feature = "test-control")]
impl Drop for ProtectedRosterProcessLossChild {
    fn drop(&mut self) {
        let _ = self.terminate_and_reap();
    }
}

#[cfg(feature = "test-control")]
fn run_protected_roster_process_loss_child(state: &Path, phase: &str) {
    let phase = match phase {
        "phase-one" => "phase-one",
        "phase-two" => "phase-two",
        "phase-three" => "phase-three",
        _ => panic!("process-loss child requires a closed phase label"),
    };
    let mut child = ProtectedRosterProcessLossChild::spawn(state, phase);
    let deadline = Instant::now() + PROTECTED_ROSTER_PROCESS_LOSS_CHILD_EXIT_BOUND;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                assert!(
                    status.success(),
                    "process-loss child exits successfully; phase={phase}; status={status}"
                );
                return;
            }
            Ok(None) => {}
            Err(_) => match child.terminate_and_reap() {
                ProtectedRosterProcessLossChildCleanup::Reaped => {
                    panic!("process-loss child observation fails; phase={phase}")
                }
                ProtectedRosterProcessLossChildCleanup::HandedToProcessWideReaper => {
                    panic!(
                        "process-loss child reaper handoff follows observation failure; phase={phase}"
                    )
                }
            },
        }
        if Instant::now() >= deadline {
            match child.terminate_and_reap() {
                ProtectedRosterProcessLossChildCleanup::Reaped => {
                    panic!("process-loss child exceeds its fixed exit bound; phase={phase}")
                }
                ProtectedRosterProcessLossChildCleanup::HandedToProcessWideReaper => {
                    panic!(
                        "process-loss child reaper handoff follows exit-bound failure; phase={phase}"
                    )
                }
            }
        }
        std::thread::sleep(PROTECTED_ROSTER_PROCESS_LOSS_CHILD_POLL_INTERVAL);
    }
}

#[cfg(feature = "test-control")]
async fn advance_protected_roster_process_loss_snapshot_workload(
    fleet: &ThreeVoterConsumerFleet,
    leader: usize,
    first_ordinal: u64,
    commands: usize,
    bound: Duration,
    phase: &str,
) -> (usize, Duration) {
    let workload_started = Instant::now();
    let baseline_log_index = fleet.stores[leader]
        .status()
        .last_log_index
        .expect("process-loss snapshot workload has a durable baseline");
    let target_log_index = baseline_log_index + commands as u64;
    let mut workload_leader = leader;
    let mut workload_term = fleet.stores[workload_leader].status().term;
    let mut no_progress_backoff = Duration::from_millis(20);
    let mut completed = 0usize;
    let mut previous_successful_log_index = None;
    let workload_result = tokio::time::timeout(bound, async {
        while completed < commands {
            // Keep a small closed window of exact, independently durable
            // commands in flight. This removes host-speed sensitivity from
            // serial round trips without creating an unbounded proposal storm:
            // every request in one window is resolved before the next opens.
            let window_len = (commands - completed)
                .min(PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_MAX_IN_FLIGHT);
            let mut pending_offsets = (completed..completed + window_len).collect::<Vec<_>>();
            let mut window_log_indexes = Vec::with_capacity(window_len);
            while !pending_offsets.is_empty() {
                let attempts = futures_util::future::join_all(pending_offsets.iter().map(
                    |offset| {
                        let ordinal = first_ordinal
                            .checked_add(*offset as u64)
                            .expect("process-loss snapshot request ordinal does not overflow");
                        let request_id =
                            protected_roster_process_loss_snapshot_request_id(ordinal);
                        async move {
                            (
                                *offset,
                                request_id,
                                append_consensus_padding_entry_for_test(
                                    &fleet.stores[workload_leader],
                                    request_id,
                                )
                                .await,
                            )
                        }
                    },
                ))
                .await;
                let mut retry_offsets = Vec::new();
                let mut outcome_unknown = Vec::new();
                let mut confirmed_rejections = 0usize;
                for (offset, request_id, result) in attempts {
                    match result {
                        Ok(log_index) => window_log_indexes.push(log_index),
                        Err(StoreError::BackendUnavailable(_)) => retry_offsets.push(offset),
                        Err(StoreError::BackendOperationOutcomeUnavailable) => {
                            outcome_unknown.push((offset, request_id));
                        }
                        Err(_) => confirmed_rejections = confirmed_rejections.saturating_add(1),
                    }
                }
                if confirmed_rejections != 0 {
                    let (_, durable_progress) =
                        fleet.process_loss_durable_progress_diagnostic_for_test();
                    eprintln!(
                        "process-loss {phase} snapshot command failed closed; classification=confirmed_rejection; completed={completed}; window_len={window_len}; rejected={confirmed_rejections}; durable_progress={durable_progress}"
                    );
                    panic!("process-loss {phase} snapshot command was rejected")
                }

                // Once submission crosses the accepted/outcome-unknown
                // boundary, this exact ID never re-enters proposal admission.
                // Poll all three voter-local WAL readers until one or more
                // expose the authenticated durable receipt. Any recorded
                // values must agree; conflicts and corrupt shapes fail closed.
                let mut unresolved_receipts = outcome_unknown;
                while !unresolved_receipts.is_empty() {
                    let observations = futures_util::future::join_all(
                        unresolved_receipts.iter().map(|(offset, request_id)| async move {
                            let voter_statuses = futures_util::future::join_all(
                                fleet.stores.iter().map(|store| {
                                    consensus_padding_receipt_status_for_test(store, *request_id)
                                }),
                            )
                            .await;
                            (*offset, *request_id, voter_statuses)
                        }),
                    )
                    .await;
                    let mut still_unresolved = Vec::new();
                    let mut newly_recorded = Vec::new();
                    let mut receipt_conflicts = 0usize;
                    let mut receipt_corruption = 0usize;
                    for (offset, request_id, voter_statuses) in observations {
                        let mut recorded_index = None;
                        for status in voter_statuses {
                            match status {
                                Ok(ConsensusPaddingReceiptStatusForTest::Recorded {
                                    raft_log_index,
                                }) => {
                                    if recorded_index
                                        .is_some_and(|recorded| recorded != raft_log_index)
                                    {
                                        receipt_corruption = receipt_corruption.saturating_add(1);
                                    } else {
                                        recorded_index = Some(raft_log_index);
                                    }
                                }
                                Ok(ConsensusPaddingReceiptStatusForTest::NotFound)
                                | Err(StoreError::BackendUnavailable(_)) => {}
                                Ok(ConsensusPaddingReceiptStatusForTest::Conflict) => {
                                    receipt_conflicts = receipt_conflicts.saturating_add(1);
                                }
                                Err(_) => {
                                    receipt_corruption = receipt_corruption.saturating_add(1);
                                }
                            }
                        }
                        if let Some(raft_log_index) = recorded_index {
                            newly_recorded.push((offset, raft_log_index));
                        } else {
                            still_unresolved.push((offset, request_id));
                        }
                    }
                    if receipt_conflicts != 0 || receipt_corruption != 0 {
                        let (_, durable_progress) =
                            fleet.process_loss_durable_progress_diagnostic_for_test();
                        eprintln!(
                            "process-loss {phase} snapshot receipt failed closed; completed={completed}; window_len={window_len}; conflicts={receipt_conflicts}; corrupt={receipt_corruption}; durable_progress={durable_progress}"
                        );
                        panic!("process-loss {phase} snapshot receipt is invalid")
                    }
                    window_log_indexes.extend(
                        newly_recorded
                            .iter()
                            .map(|(_, raft_log_index)| *raft_log_index),
                    );
                    if still_unresolved.is_empty() {
                        no_progress_backoff = Duration::from_millis(20);
                    } else {
                        let (engines_running, durable_progress) =
                            fleet.process_loss_durable_progress_diagnostic_for_test();
                        if !engines_running {
                            panic!(
                                "process-loss {phase} snapshot receipt fails closed because a voter engine stopped; durable_progress={durable_progress}"
                            );
                        }
                        if newly_recorded.is_empty() {
                            tokio::time::sleep(no_progress_backoff).await;
                            no_progress_backoff = no_progress_backoff
                                .saturating_mul(2)
                                .min(Duration::from_millis(250));
                        } else {
                            no_progress_backoff = Duration::from_millis(20);
                        }
                    }
                    unresolved_receipts = still_unresolved;
                }
                if !retry_offsets.is_empty() {
                    let (engines_running, durable_progress) =
                        fleet.process_loss_durable_progress_diagnostic_for_test();
                    if !engines_running {
                        panic!(
                            "process-loss {phase} snapshot maintenance retry fails closed because a voter engine stopped; durable_progress={durable_progress}"
                        );
                    }
                    // Only a proven pre-transmission unavailability is
                    // retried, with the same durable request ID. Ambiguous
                    // outcomes remain typed differently and fail above.
                    (workload_leader, _, workload_term) = fleet
                        .wait_for_admitted_quorum_leader(&[0, 1, 2], workload_term)
                        .await;
                    tokio::time::sleep(no_progress_backoff).await;
                    no_progress_backoff = no_progress_backoff
                        .saturating_mul(2)
                        .min(Duration::from_millis(250));
                } else {
                    no_progress_backoff = Duration::from_millis(20);
                }
                pending_offsets = retry_offsets;
            }
            window_log_indexes.sort_unstable();
            assert_eq!(
                window_log_indexes.len(),
                window_len,
                "process-loss {phase} snapshot window acknowledges every exact command"
            );
            for log_index in window_log_indexes {
                // Sorting is only for proof: every returned index is the
                // original acknowledged Raft index from its exact command.
                // Distinct windows never overlap, so the complete sequence is
                // strictly increasing without a process-global counter.
                assert!(
                    previous_successful_log_index
                        .is_none_or(|previous| log_index > previous),
                    "process-loss {phase} snapshot commands return strictly increasing acknowledged Raft log indexes"
                );
                previous_successful_log_index = Some(log_index);
            }
            completed += window_len;
        }
    })
    .await;
    if workload_result.is_err() {
        let (_, durable_progress) = fleet.process_loss_durable_progress_diagnostic_for_test();
        eprintln!(
            "process-loss {phase} snapshot workload exceeded its bound; baseline_log_index={baseline_log_index}; target_log_index={target_log_index}; durable_progress={durable_progress}"
        );
        panic!(
            "process-loss {phase} snapshot command batch exceeded its bound; durable_progress={durable_progress}"
        );
    }
    assert!(
        completed == commands,
        "the process-loss {phase} workload acknowledges every exact command"
    );
    assert!(
        fleet.stores[workload_leader]
            .status()
            .last_log_index
            .is_some_and(|index| index >= target_log_index),
        "the process-loss {phase} workload reaches its exact durable log target"
    );
    (workload_leader, workload_started.elapsed())
}

#[cfg(feature = "test-control")]
async fn compact_protected_roster_process_loss_admission(
    fleet: &ThreeVoterConsumerFleet,
    leader: usize,
    admitted_log_index: u64,
    bound: Duration,
) {
    let (workload_leader, _) = advance_protected_roster_process_loss_snapshot_workload(
        fleet,
        leader,
        PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_PREFILL_COMMANDS as u64,
        PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_POST_ADMISSION_COMMANDS,
        bound,
        "post-admission",
    )
    .await;
    let target_log_index = fleet.stores[workload_leader]
        .status()
        .last_log_index
        .expect("process-loss post-admission workload has a durable target");
    fleet.wait_all_application_sequences(target_log_index).await;
    wait_for_protected_roster_snapshot_coverage(
        fleet,
        admitted_log_index,
        "process-loss PollAdmitted body",
    )
    .await;
}

#[cfg(feature = "test-control")]
async fn protected_roster_process_loss_phase_one(state: &Path) {
    let durable_root = tempfile::Builder::new()
        .prefix("protected-roster-three-voter-")
        .tempdir_in(state)
        .expect("create parent-owned durable process-loss directory");
    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_with_topology_in_directory(
        Arc::clone(&pki),
        None,
        true,
        Some(ProductionRosterAttestationIssuer::trust_root()),
        ThreeVoterFleetDirectory::Owned(durable_root),
        ThreeVoterFleetSnapshotDirectory::Owned(fs_verity_snapshot_tempdir(
            "protected-roster-process-loss-snapshots-",
        )),
        None,
    )
    .await;
    let (leader, _, _) = fleet.wait_for_observed_leader().await;
    let (leader, snapshot_prefill_elapsed) =
        advance_protected_roster_process_loss_snapshot_workload(
            &fleet,
            leader,
            0,
            PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_PREFILL_COMMANDS,
            PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_BOUND,
            "pre-admission",
        )
        .await;
    let snapshot_post_admission_bound = PROTECTED_ROSTER_PROCESS_LOSS_SNAPSHOT_BOUND
        .checked_sub(snapshot_prefill_elapsed)
        .expect("process-loss prefill leaves time for post-admission snapshot commands");
    fleet.stores[leader]
        .activate_protected_roster_profile()
        .await
        .expect("phase one activates the persisted protected-roster profile");
    fleet.wait_all_ready().await;

    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-process-loss-client");
    let authorizer = three_voter_authorizer(&fleet.stores[leader], &client_spiffe).await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        service.clone(),
        service,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("phase-one protected-roster listener"),
    )
    .await
    .expect("start phase-one protected-roster listener");
    let _server = AbortConsumerServerOnDrop::new(server);

    let setup_provider = CountingKeyProvider::with_active_session_key();
    let setup_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    let setup_physical: Arc<dyn SessionBackend> = Arc::new(
        SessionConsumerFencedTransitionBackend::stateless(setup_client)
            .expect("phase-one public SessionBackend"),
    );
    let setup_outer: Arc<dyn SessionBackend> = Arc::new(
        EncryptingSessionBackend::new(
            setup_physical,
            Arc::clone(&setup_provider),
            "three-voter-process-loss-protected-roster",
        )
        .with_fenced_transition_journal(Arc::new(
            PreparedFencedTransitionJournal::create_new(
                state.join("prepared.sqlite"),
                PreparedFencedTransitionJournalKey::from_bytes([0xd4; 32]),
            )
            .expect("create phase-one prepared-transition journal"),
        )),
    );
    let key = test_key();
    let owner = OwnerId::new("three-voter-process-loss-owner").expect("process-loss owner");
    let setup_lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        PROTECTED_ROSTER_PROCESS_LOSS_LEASE_TTL,
    )
    .expect("phase-one incumbent lease");
    let incumbent = FencedTransitionRequest::new(
        FencedTransitionRequestId::from_bytes([0xd5; 16]),
        setup_lease.clone(),
        FencedTransitionMutation::create(StoredSessionRecord {
            key: key.clone(),
            generation: Generation::new(1),
            owner: owner.clone(),
            fence: setup_lease
                .committed_fence()
                .expect("phase-one incumbent fence"),
            state_class: StateClass::AuthoritativeSession,
            state_type: StateType::from_static("three-voter-process-loss-current"),
            expires_at: None,
            payload: EncryptedSessionPayload::new([0xd6]),
        }),
    )
    .expect("phase-one incumbent request");
    let incumbent = setup_outer
        .prepare_fenced_transition(incumbent)
        .await
        .expect("prepare phase-one incumbent");
    let incumbent = setup_outer
        .fenced_transition(&incumbent)
        .await
        .expect("commit phase-one incumbent");
    let original_guard = incumbent.lease().clone();
    let expected_generation = incumbent.committed_generation();
    write_protected_roster_process_loss_state(
        &state.join("original-guard.json"),
        &serde_json::to_vec(&original_guard).expect("encode original process-loss guard"),
    );

    let admission_baseline = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("phase-one three-voter admission baseline");
    fleet
        .wait_all_application_sequences(admission_baseline)
        .await;
    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal.saturating_add(111); 16])
                    .expect("process-loss member ID"),
                vec![0xe1, ordinal],
                u64::from(ordinal) + 701,
            )
            .expect("process-loss member")
        })
        .collect::<Vec<_>>();
    let protected_plan = vec![0xe2; 97];
    let protected_checkpoint = vec![0xe3; 83];
    let protected_result = vec![0xe4; 79];
    let proposal = AdmissionProposal::new(
        FencedMutationRosterProfile::v1(),
        RosterId::from_bytes([0xe5; 16]).expect("process-loss roster ID"),
        members.clone(),
        EstablishedMutation::no_op(),
        protected_plan.clone(),
        protected_checkpoint.clone(),
        protected_result.clone(),
    )
    .expect("phase-one exact protected admission");
    let provider_journal_path = state.join("provider.journal");
    let provider_journal = Arc::new(
        DurableRosterProviderJournal::create(&provider_journal_path)
            .expect("create phase-one provider journal"),
    );
    provider_journal
        .append_admission(
            proposal.roster_id(),
            &protected_plan,
            &protected_checkpoint,
            &protected_result,
        )
        .expect("persist exact process-loss admission body");
    let publication_journal_path = state.join("publication.journal");
    let publication_journal =
        DurableEstablishedPublicationJournal::create(&publication_journal_path)
            .expect("create phase-one publication journal");
    let persistent = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    assert!(persistent.fenced_mutation_roster_transport_enabled());
    assert_eq!(
        SESSION_QUORUM_CONSUMER_ROSTER_ALPN,
        b"opc-session-consumer/3"
    );
    let provider = Arc::new(DurableCrashCutProvider::initial(
        Arc::clone(&provider_journal),
        DurableRosterCrashCut::PreparedBeforeRun,
        attestor,
    ));
    let publication = Arc::new(DurableEstablishedPublicationProvider::initial(
        publication_journal,
        false,
        false,
    ));
    let adapter = persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("process-loss concurrency"),
        )
        .expect("compose phase-one protected-roster adapter");
    let client = adapter.client().clone();
    let mut admission = client
        .prepare(original_guard.clone(), expected_generation, proposal)
        .expect("prepare phase-one protected-roster admission");
    let roster_id = admission.roster_id();
    let admission_diagnostics_before = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    let (active, admission_applied_floor) = match client
        .admit(&mut admission)
        .await
        .expect("commit phase-one protected-roster admission")
    {
        AdmissionOutcome::Admitted(active) => (
            active,
            fleet.stores[leader]
                .status()
                .applied_index
                .expect("serving voter applied the admitted PollAdmit"),
        ),
        AdmissionOutcome::NotTransmitted | AdmissionOutcome::OutcomeUnknown(_) => {
            panic!("phase one must durably admit exactly once")
        }
    };
    assert_eq!(active.roster_id(), roster_id);
    assert_eq!(active.protected_plan(), protected_plan.as_slice());
    fleet
        .wait_all_application_sequences(admission_applied_floor)
        .await;
    let (admission_applied_after, admission_log_after) =
        protected_roster_process_loss_voter_positions(&fleet);
    let admission_diagnostics_after = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    for voter in 0..THREE_VOTER_COUNT {
        assert!(
            admission_applied_after[voter] >= admission_applied_floor,
            "the admitted PollAdmit is applied at the observed operation floor on every voter",
        );
        assert!(
            admission_log_after[voter] >= admission_applied_floor,
            "the admitted PollAdmit is durably present at the observed operation floor in every voter log",
        );
        assert_eq!(admission_diagnostics_after[voter].occupancy_valid, 1);
        assert_eq!(
            admission_diagnostics_after[voter].live_reservations,
            admission_diagnostics_before[voter].live_reservations + 1,
            "the admitted PollAdmit creates exactly one durable live reservation on every voter",
        );
        assert_eq!(
            admission_diagnostics_after[voter].retained_reservations,
            admission_diagnostics_before[voter].retained_reservations,
        );
        assert_eq!(
            protected_roster_process_loss_apply_total(&admission_diagnostics_after[voter]),
            protected_roster_process_loss_apply_total(&admission_diagnostics_before[voter]) + 1,
            "exactly one roster-bearing state-machine transaction commits PollAdmit on every voter",
        );
    }
    let admitted_log_index = admission_log_after[leader];
    assert_eq!(
        transport.roster_admission_calls.load(Ordering::SeqCst),
        1,
        "phase one admits exactly one protected roster"
    );
    let phase_one_admission_mutations = transport
        .roster_admission_recorded_responses
        .load(Ordering::SeqCst);
    assert_eq!(
        phase_one_admission_mutations, 1,
        "the exact per-voter admission delta pairs with one recorded success response",
    );
    assert_eq!(
        transport.roster_terminal_calls.load(Ordering::SeqCst),
        0,
        "phase one leaves the admitted cut for the replacement process"
    );
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    compact_protected_roster_process_loss_admission(
        &fleet,
        leader,
        admitted_log_index,
        snapshot_post_admission_bound,
    )
    .await;
    let phase_one_terminal_mutations = transport
        .roster_terminal_recorded_responses
        .load(Ordering::SeqCst);
    assert_eq!(
        phase_one_terminal_mutations, 0,
        "phase one exits only after the admitted durable cut",
    );

    let durable_directory = fleet
        .directory
        .take()
        .expect("phase one retains the three voter durable directory")
        .retain_after_process_loss();
    write_protected_roster_process_loss_state(
        &state.join("durable-directory"),
        durable_directory
            .to_str()
            .expect("durable directory is UTF-8")
            .as_bytes(),
    );
    let durable_snapshot_directory = fleet
        .snapshot_directory
        .as_ref()
        .expect("phase one retains the three voter durable snapshot directory")
        .path()
        .to_path_buf();
    write_protected_roster_process_loss_state(
        &state.join("durable-snapshot-directory"),
        durable_snapshot_directory
            .to_str()
            .expect("durable snapshot directory is UTF-8")
            .as_bytes(),
    );
    write_protected_roster_process_loss_state(
        &state.join("roster-mutations"),
        &protected_roster_process_loss_mutation_counts(
            phase_one_admission_mutations,
            phase_one_terminal_mutations,
        ),
    );
    write_protected_roster_process_loss_state(&state.join("phase-one-complete"), b"complete");
    // Bypass every Rust destructor while the original lease remains held.
    // Phase two must cross actual expiry before it can acquire successor
    // authority and learn this exact cut from durable voter state/journals.
    std::process::exit(0);
}

#[cfg(feature = "test-control")]
async fn protected_roster_process_loss_phase_two(state: &Path) {
    assert_eq!(
        read_protected_roster_process_loss_state(&state.join("phase-one-complete")),
        b"complete",
        "phase two requires a fully exited phase-one durable cut"
    );
    let (phase_one_admission_mutations, phase_one_terminal_mutations) =
        read_protected_roster_process_loss_mutation_counts(&state.join("roster-mutations"));
    let durable_directory = PathBuf::from(
        String::from_utf8(read_protected_roster_process_loss_state(
            &state.join("durable-directory"),
        ))
        .expect("durable directory state is UTF-8"),
    );
    assert!(durable_directory.starts_with(state));
    assert!(durable_directory.is_dir());
    let durable_snapshot_directory = PathBuf::from(
        String::from_utf8(read_protected_roster_process_loss_state(
            &state.join("durable-snapshot-directory"),
        ))
        .expect("durable snapshot directory state is UTF-8"),
    );
    assert!(durable_snapshot_directory.is_dir());
    let original_guard: LeaseGuard = serde_json::from_slice(
        &read_protected_roster_process_loss_state(&state.join("original-guard.json")),
    )
    .expect("decode original process-loss guard");
    // Expire the authority held by the exited process before reconstructing
    // the fleet. Every readiness, leader, manifest, and server observation
    // below is therefore fresh at the successor mutation boundary.
    wait_for_protected_roster_process_loss_lease_expiry(&original_guard, "phase two").await;
    let pki = Arc::new(TestPki::new());
    let fleet = ThreeVoterConsumerFleet::start_with_topology_in_directory(
        Arc::clone(&pki),
        None,
        true,
        Some(ProductionRosterAttestationIssuer::trust_root()),
        ThreeVoterFleetDirectory::Reopened(durable_directory),
        ThreeVoterFleetSnapshotDirectory::Reopened(durable_snapshot_directory.clone()),
        None,
    )
    .await;
    // The reopen intentionally does not call activate_protected_roster_profile:
    // the only post-open writes below are one current-fence acquisition and
    // the one retained roster terminalization.
    fleet.wait_all_ready().await;
    let (leader, _, reopen_term) = fleet.wait_for_admitted_quorum_leader(&[0, 1, 2], 0).await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-process-loss-client");
    let authorizer =
        three_voter_authorizer_after_full_restart(&fleet, leader, &client_spiffe, reopen_term)
            .await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let transport = Arc::new(
        CommitThenLoseConsumerResponse::roster_passthrough_with_lost_lease_acquire(
            service.clone(),
            service,
        ),
    );
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("phase-two protected-roster listener"),
    )
    .await
    .expect("start phase-two protected-roster listener");
    let _server = AbortConsumerServerOnDrop::new(server);
    let before_current_fence = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three process-loss voters have an applied sequence");
    fleet
        .wait_all_application_sequences(before_current_fence)
        .await;
    let lease_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    let current_fence_diagnostics_before = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    let current_guard = acquire_protected_roster_process_loss_successor(
        &lease_client,
        SessionConsumerRequestId::from_bytes([0xe7; 16]),
        test_key(),
        OwnerId::new("three-voter-process-loss-successor").expect("successor owner"),
        PROTECTED_ROSTER_PROCESS_LOSS_LEASE_TTL,
        "phase_two",
    )
    .await;
    assert_eq!(
        transport.lease_acquire_calls.load(Ordering::SeqCst),
        1,
        "phase two never replays the acquire after its committed response is withheld"
    );
    assert_eq!(
        transport
            .lease_acquire_recorded_responses
            .load(Ordering::SeqCst),
        1,
        "phase two commits exactly one successful acquire result"
    );
    assert!(
        transport.lease_status_calls.load(Ordering::SeqCst) >= 1,
        "phase two resolves the unknown acquire only through read-only exact receipt status"
    );
    let current_fence_applied_floor = fleet.stores[leader]
        .status()
        .applied_index
        .expect("serving voter applied the successor fence");
    assert!(
        current_guard.fence() > original_guard.fence(),
        "replacement process receives a higher current fence"
    );
    let phase_two_guard = current_guard.clone();
    write_protected_roster_process_loss_state(
        &state.join("phase-two-guard.json"),
        &serde_json::to_vec(&phase_two_guard).expect("encode phase-two process-loss guard"),
    );
    fleet
        .wait_all_application_sequences(current_fence_applied_floor)
        .await;
    let (current_fence_applied_after, current_fence_log_after) =
        protected_roster_process_loss_voter_positions(&fleet);
    let current_fence_diagnostics_after = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    for voter in 0..THREE_VOTER_COUNT {
        assert!(
            current_fence_applied_after[voter] >= current_fence_applied_floor,
            "the successor fence is applied at the observed operation floor on every reopened voter",
        );
        assert!(
            current_fence_log_after[voter] >= current_fence_applied_floor,
            "the successor fence is durably present at the observed operation floor in every reopened voter log",
        );
        assert_eq!(
            current_fence_diagnostics_after[voter].live_reservations,
            current_fence_diagnostics_before[voter].live_reservations,
            "the generic successor-fence acquisition is not a roster mutation",
        );
        assert_eq!(
            protected_roster_process_loss_apply_total(&current_fence_diagnostics_after[voter]),
            protected_roster_process_loss_apply_total(&current_fence_diagnostics_before[voter]),
            "the generic successor-fence acquisition commits no roster state-machine transaction",
        );
    }

    let members = (0_u8..6)
        .map(|ordinal| {
            Member::new(
                ordinal,
                MemberOperationId::from_bytes([ordinal.saturating_add(111); 16])
                    .expect("process-loss member ID"),
                vec![0xe1, ordinal],
                u64::from(ordinal) + 701,
            )
            .expect("process-loss member")
        })
        .collect::<Vec<_>>();
    let protected_plan = vec![0xe2; 97];
    let protected_checkpoint = vec![0xe3; 83];
    let protected_result = vec![0xe4; 79];
    let roster_id = RosterId::from_bytes([0xe5; 16]).expect("process-loss roster ID");
    let expected_generation = Generation::new(1);
    let provider_journal = Arc::new(
        DurableRosterProviderJournal::reopen(state.join("provider.journal"))
            .expect("reopen phase-one provider journal"),
    );
    let exact_admission = format!(
        "admission:{}:{}:{}:{}",
        durable_roster_hex(roster_id.as_bytes()),
        durable_roster_hex(&protected_plan),
        durable_roster_hex(&protected_checkpoint),
        durable_roster_hex(&protected_result),
    );
    assert!(
        provider_journal
            .contents()
            .lines()
            .any(|line| line == exact_admission),
        "reopened provider journal binds the exact protected plan, checkpoint, and result"
    );
    let provider = Arc::new(DurableCrashCutProvider::recovery(
        Arc::clone(&provider_journal),
        attestor,
    ));
    let publication_journal =
        DurableEstablishedPublicationJournal::reopen(state.join("publication.journal"))
            .expect("reopen phase-one publication journal");
    let publication = Arc::new(DurableEstablishedPublicationProvider::recovery(
        publication_journal,
        false,
    ));
    let persistent = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    assert!(persistent.fenced_mutation_roster_transport_enabled());
    assert_eq!(
        SESSION_QUORUM_CONSUMER_ROSTER_ALPN,
        b"opc-session-consumer/3"
    );
    let adapter = persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("process-loss concurrency"),
        )
        .expect("compose phase-two protected-roster adapter");
    let client = adapter.client().clone();
    let input = RecoveryInput::new(
        roster_id,
        OwnerId::new("three-voter-process-loss-owner").expect("process-loss owner"),
        original_guard.fence(),
        current_guard,
        expected_generation,
    )
    .expect("construct current higher-fence process-loss recovery input");
    let mut recovered = match client
        .recover(&input)
        .await
        .expect("recover phase-one admitted roster from snapshots")
    {
        RecoveryOutcome::Admitted(recovered) => recovered,
        RecoveryOutcome::Terminal(_) | RecoveryOutcome::Compacted => {
            panic!("phase-two recovery retains the exact admitted roster")
        }
    };
    assert_eq!(recovered.roster_id(), roster_id);
    assert_eq!(recovered.members(), members.as_slice());
    assert_eq!(recovered.protected_plan(), protected_plan.as_slice());
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication.begin_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication.adopt_calls.load(Ordering::SeqCst), 0);
    let recovery_diagnostics_after = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    assert_protected_roster_process_loss_state_unchanged(
        &current_fence_diagnostics_after,
        &recovery_diagnostics_after,
        "reopen and read-only recovery do not reactivate the profile or append a roster command",
    );

    let mut proofs = Vec::with_capacity(6);
    for ordinal in 0_u8..6 {
        let mut member = recovered
            .member(MemberOrdinal::new(ordinal).expect("process-loss recovered ordinal"))
            .expect("issue process-loss recovered member");
        assert!(matches!(
            client
                .status(&mut member)
                .await
                .expect("read process-loss provider status"),
            MemberRecoveryOutcome::Ambiguous(MemberRecoveryStatus::NotFound)
        ));
        match client
            .adopt(&mut member)
            .await
            .expect("adopt exact process-loss provider operation")
        {
            MemberRecoveryOutcome::Conclusive(proof) => proofs.push(*proof),
            _ => panic!("recovered member remains recovery-only and adopts exactly once"),
        }
        assert_eq!(provider_journal.phase_calls("execute", ordinal), 0);
        assert_eq!(provider_journal.phase_calls("apply", ordinal), 1);
    }
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 6);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 6);
    let proofs = CompleteProofSet::new(proofs).expect("six exact process-loss proofs");
    let terminal_diagnostics_before = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    assert_protected_roster_process_loss_state_unchanged(
        &recovery_diagnostics_after,
        &terminal_diagnostics_before,
        "provider status and adoption have no per-member consensus write",
    );
    let mut terminal = client
        .prepare_terminal(recovered.for_terminal(), &proofs)
        .await
        .expect("prepare exact process-loss terminal");
    let terminal_applied_floor = match client
        .terminalize(&mut terminal)
        .await
        .expect("terminalize exact process-loss roster")
    {
        TerminalizationOutcome::Committed(TerminalReceipt::Established(established)) => {
            let terminal_applied_floor = fleet.stores[leader]
                .status()
                .applied_index
                .expect("serving voter applied the exact Established terminal");
            assert_eq!(established.protected_checkpoint(), protected_checkpoint);
            assert_eq!(established.protected_result(), protected_result);
            terminal_applied_floor
        }
        TerminalizationOutcome::Committed(TerminalReceipt::Aborted(_))
        | TerminalizationOutcome::NotTransmitted
        | TerminalizationOutcome::OutcomeUnknown => {
            panic!("phase two returns one exact Established terminal receipt")
        }
    };
    fleet
        .wait_all_application_sequences(terminal_applied_floor)
        .await;
    let (terminal_applied_after, terminal_log_after) =
        protected_roster_process_loss_voter_positions(&fleet);
    let terminal_diagnostics_after = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    for voter in 0..THREE_VOTER_COUNT {
        assert!(
            terminal_applied_after[voter] >= terminal_applied_floor,
            "the exact Established terminal is applied at the observed operation floor on every voter",
        );
        assert!(
            terminal_log_after[voter] >= terminal_applied_floor,
            "the exact Established terminal is durably present at the observed operation floor in every voter log",
        );
        assert_eq!(terminal_diagnostics_after[voter].occupancy_valid, 1);
        assert_eq!(
            terminal_diagnostics_after[voter].live_reservations + 1,
            terminal_diagnostics_before[voter].live_reservations,
            "terminalization consumes exactly the admission's live reservation on every voter",
        );
        assert_eq!(
            terminal_diagnostics_after[voter].retained_reservations,
            terminal_diagnostics_before[voter].retained_reservations + 1,
            "terminalization converts the same reservation into one retained terminal on every voter",
        );
        assert_eq!(
            protected_roster_process_loss_apply_total(&terminal_diagnostics_after[voter]),
            protected_roster_process_loss_apply_total(&terminal_diagnostics_before[voter]) + 1,
            "exactly one roster-bearing state-machine transaction commits Established on every voter",
        );
    }
    let phase_two_admission_mutations = transport
        .roster_admission_recorded_responses
        .load(Ordering::SeqCst);
    let phase_two_terminal_mutations = transport
        .roster_terminal_recorded_responses
        .load(Ordering::SeqCst);
    assert_eq!(
        phase_two_admission_mutations, 0,
        "the rejected stale-owner admission cannot become a successful roster mutation",
    );
    assert_eq!(
        phase_two_terminal_mutations, 1,
        "the exact Established receipt records one terminal roster mutation",
    );
    let retained_admission_mutations =
        phase_one_admission_mutations + phase_two_admission_mutations;
    let retained_terminal_mutations = phase_one_terminal_mutations + phase_two_terminal_mutations;
    assert_eq!(
        retained_admission_mutations, 1,
        "the persisted observed counts retain one admission mutation",
    );
    assert_eq!(
        retained_terminal_mutations, 1,
        "the persisted observed counts retain one terminal mutation",
    );
    assert_eq!(
        transport.roster_admission_calls.load(Ordering::SeqCst),
        0,
        "phase-two recovery sends no admission mutation after the durable cut",
    );
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication.begin_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        publication
            .journal
            .state_count(DurableEstablishedPublicationState::Reserved),
        0
    );
    assert_eq!(
        publication
            .journal
            .state_count(DurableEstablishedPublicationState::Attempted),
        0
    );
    assert_eq!(
        publication
            .journal
            .state_count(DurableEstablishedPublicationState::NotTransmitted),
        0
    );
    assert_eq!(
        publication
            .journal
            .state_count(DurableEstablishedPublicationState::Published),
        0,
        "recovery returns Established but never replays an external publication",
    );

    write_protected_roster_process_loss_state(
        &state.join("phase-two-roster-mutations"),
        &protected_roster_process_loss_mutation_counts(
            retained_admission_mutations,
            retained_terminal_mutations,
        ),
    );
    write_protected_roster_process_loss_state(&state.join("phase-two-complete"), b"complete");
    // Bypass every Rust destructor after the terminal quorum commit while the
    // phase-two authority remains held. Phase three must cross actual expiry,
    // then reconstruct Established from durable voters before publication.
    std::process::exit(0);
}

#[cfg(feature = "test-control")]
async fn protected_roster_process_loss_phase_three(state: &Path) {
    assert_eq!(
        read_protected_roster_process_loss_state(&state.join("phase-two-complete")),
        b"complete",
        "phase three requires the fully exited terminal-committed cut"
    );
    let (retained_admission_mutations, retained_terminal_mutations) =
        read_protected_roster_process_loss_mutation_counts(
            &state.join("phase-two-roster-mutations"),
        );
    assert_eq!(
        retained_admission_mutations + retained_terminal_mutations,
        2,
        "the first two exited processes persist exactly two observed roster mutations",
    );
    let durable_directory = PathBuf::from(
        String::from_utf8(read_protected_roster_process_loss_state(
            &state.join("durable-directory"),
        ))
        .expect("durable directory state is UTF-8"),
    );
    assert!(durable_directory.starts_with(state));
    assert!(durable_directory.is_dir());
    let durable_snapshot_directory = PathBuf::from(
        String::from_utf8(read_protected_roster_process_loss_state(
            &state.join("durable-snapshot-directory"),
        ))
        .expect("durable snapshot directory state is UTF-8"),
    );
    assert!(durable_snapshot_directory.is_dir());
    let original_guard: LeaseGuard = serde_json::from_slice(
        &read_protected_roster_process_loss_state(&state.join("original-guard.json")),
    )
    .expect("decode original process-loss guard");
    let phase_two_guard: LeaseGuard = serde_json::from_slice(
        &read_protected_roster_process_loss_state(&state.join("phase-two-guard.json")),
    )
    .expect("decode phase-two process-loss guard");

    // As in phase two, cross the process-owned authority expiry before any
    // reopened readiness evidence can age while the prior lease is live.
    wait_for_protected_roster_process_loss_lease_expiry(&phase_two_guard, "phase three").await;

    let pki = Arc::new(TestPki::new());
    let mut fleet = ThreeVoterConsumerFleet::start_with_topology_in_directory(
        Arc::clone(&pki),
        None,
        true,
        Some(ProductionRosterAttestationIssuer::trust_root()),
        ThreeVoterFleetDirectory::Reopened(durable_directory),
        ThreeVoterFleetSnapshotDirectory::Reopened(durable_snapshot_directory.clone()),
        None,
    )
    .await;
    // This third process deliberately performs no profile activation. Its
    // only durable consumer write is the higher current-fence acquisition;
    // recovery and publication remain read-only/provider-local respectively.
    fleet.wait_all_ready().await;
    let (leader, _, reopen_term) = fleet.wait_for_admitted_quorum_leader(&[0, 1, 2], 0).await;
    let server_spiffe = three_voter_spiffe(leader);
    let client_spiffe = spiffe("three-voter-process-loss-client");
    let authorizer =
        three_voter_authorizer_after_full_restart(&fleet, leader, &client_spiffe, reopen_term)
            .await;
    let attestor = ProductionRosterAttestationIssuer::new(
        fleet.consensus_identity(leader),
        authorizer.scope(),
    );
    let ingress_signer: Arc<dyn RosterIngressSigner> = attestor.clone();
    let executor_attestor: Arc<dyn FencedMutationRosterExecutorAttestor> = attestor.clone();
    let service = Arc::new(fleet.stores[leader].consumer_service());
    let transport = Arc::new(CommitThenLoseConsumerResponse::roster_passthrough(
        service.clone(),
        service,
    ));
    let (server, address) = SessionQuorumConsumerServer::new(
        transport.clone(),
        pki.server_config(&server_spiffe),
        authorizer,
    )
    .with_roster_ingress(transport.clone(), ingress_signer)
    .listen(
        "127.0.0.1:0"
            .parse::<SocketAddr>()
            .expect("phase-three protected-roster listener"),
    )
    .await
    .expect("start phase-three protected-roster listener");
    let server = AbortConsumerServerOnDrop::new(server);
    let before_current_fence = fleet
        .application_sequences()
        .await
        .into_iter()
        .max()
        .expect("three process-loss voters retain an applied sequence");
    fleet
        .wait_all_application_sequences(before_current_fence)
        .await;
    let lease_client = consumer_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    let phase_three_diagnostics_before_fence = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    let current_guard = acquire_protected_roster_process_loss_successor(
        &lease_client,
        SessionConsumerRequestId::from_bytes([0xe9; 16]),
        test_key(),
        OwnerId::new("three-voter-process-loss-terminal-successor")
            .expect("terminal successor owner"),
        PROTECTED_ROSTER_PROCESS_LOSS_LEASE_TTL,
        "phase_three",
    )
    .await;
    let phase_three_fence_applied_floor = fleet.stores[leader]
        .status()
        .applied_index
        .expect("serving voter applied the phase-three successor fence");
    assert!(
        phase_two_guard.fence() > original_guard.fence(),
        "phase two itself used a higher successor fence"
    );
    assert!(
        current_guard.fence() > phase_two_guard.fence(),
        "phase three receives a higher current fence after phase-two expiry"
    );
    fleet
        .wait_all_application_sequences(phase_three_fence_applied_floor)
        .await;
    let phase_three_applied_after_fence = fleet.application_sequences().await;
    assert!(
        phase_three_applied_after_fence
            .iter()
            .all(|sequence| *sequence >= phase_three_fence_applied_floor),
        "the phase-three successor fence is present at its observed operation floor on every voter",
    );
    let phase_three_diagnostics_after_fence = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    assert_protected_roster_process_loss_state_unchanged(
        &phase_three_diagnostics_before_fence,
        &phase_three_diagnostics_after_fence,
        "the generic phase-three successor fence commits no roster mutation",
    );

    let protected_plan = vec![0xe2; 97];
    let protected_checkpoint = vec![0xe3; 83];
    let protected_result = vec![0xe4; 79];
    let roster_id = RosterId::from_bytes([0xe5; 16]).expect("process-loss roster ID");
    let original_owner =
        OwnerId::new("three-voter-process-loss-owner").expect("process-loss owner");
    let expected_generation = Generation::new(1);
    let stale_phase_two_input = RecoveryInput::new(
        roster_id,
        original_owner.clone(),
        original_guard.fence(),
        phase_two_guard,
        expected_generation,
    )
    .expect("phase-two guard was syntactically a higher recovery authority");

    let provider_journal = Arc::new(
        DurableRosterProviderJournal::reopen(state.join("provider.journal"))
            .expect("reopen process-loss provider journal in phase three"),
    );
    let exact_admission = format!(
        "admission:{}:{}:{}:{}",
        durable_roster_hex(roster_id.as_bytes()),
        durable_roster_hex(&protected_plan),
        durable_roster_hex(&protected_checkpoint),
        durable_roster_hex(&protected_result),
    );
    assert!(
        provider_journal
            .contents()
            .lines()
            .any(|line| line == exact_admission),
        "the third process reads the byte-exact protected plan/checkpoint/result journal body"
    );
    let provider = Arc::new(DurableCrashCutProvider::recovery(
        Arc::clone(&provider_journal),
        attestor,
    ));
    let publication_provider = Arc::new(DurableEstablishedPublicationProvider::recovery(
        DurableEstablishedPublicationJournal::reopen(state.join("publication.journal"))
            .expect("reopen process-loss publication journal in phase three"),
        false,
    ));
    let persistent = protected_roster_persistent_client(
        &pki,
        address,
        &server_spiffe,
        &client_spiffe,
        fleet.voter_authority(leader),
    );
    assert!(persistent.fenced_mutation_roster_transport_enabled());
    assert_eq!(
        SESSION_QUORUM_CONSUMER_ROSTER_ALPN,
        b"opc-session-consumer/3"
    );
    let shutdown_client = persistent.clone();
    let adapter = persistent
        .into_fenced_mutation_roster_provider_adapter(
            Arc::clone(&provider),
            Arc::clone(&publication_provider),
            executor_attestor,
            NonZeroUsize::new(THREE_VOTER_COUNT).expect("process-loss concurrency"),
        )
        .expect("compose phase-three protected-roster adapter");
    let client = adapter.client().clone();
    let stale_phase_two_result = client.recover(&stale_phase_two_input).await;
    assert!(
        matches!(
            stale_phase_two_result,
            Err(RosterClientError::AuthorityRejected)
        ),
        "the expired phase-two guard is rejected remotely under the newer fence"
    );
    let input = RecoveryInput::new(
        roster_id,
        original_owner,
        original_guard.fence(),
        current_guard,
        expected_generation,
    )
    .expect("construct phase-three current higher-fence recovery input");
    let mut publication = match client
        .recover(&input)
        .await
        .expect("recover phase-two committed terminal from durable voters")
    {
        RecoveryOutcome::Terminal(TerminalReceipt::Established(established)) => {
            assert_eq!(established.protected_checkpoint(), protected_checkpoint);
            assert_eq!(established.protected_result(), protected_result);
            // This is the only public constructor for the opaque publication
            // capability: an admitted roster or an Aborted receipt cannot
            // produce it, so no provider-local effect precedes Established.
            established.into_publication()
        }
        RecoveryOutcome::Terminal(TerminalReceipt::Aborted(_)) => {
            panic!("phase three must retain the exact Established receipt")
        }
        RecoveryOutcome::Admitted(_) | RecoveryOutcome::Compacted => {
            panic!("terminal-committed process loss must not reopen execution authority")
        }
    };
    assert_eq!(provider.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.execute_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.adopt_calls.load(Ordering::SeqCst), 0);
    for ordinal in 0_u8..6 {
        assert_eq!(provider_journal.phase_calls("execute", ordinal), 0);
        assert_eq!(provider_journal.phase_calls("apply", ordinal), 1);
    }
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.begin_calls.load(Ordering::SeqCst), 0);
    assert_eq!(publication_provider.adopt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        publication_provider
            .journal
            .state_count(DurableEstablishedPublicationState::Published),
        0,
        "recovery alone cannot replay an external publication",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    let phase_three_diagnostics_after_recovery = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    assert_protected_roster_process_loss_state_unchanged(
        &phase_three_diagnostics_after_fence,
        &phase_three_diagnostics_after_recovery,
        "stale rejection and terminal recovery append neither a roster mutation nor a member write",
    );

    adapter
        .publish(&mut publication)
        .await
        .expect("only the recovered exact Established receipt can publish once");
    assert_eq!(publication_provider.status_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication_provider.begin_calls.load(Ordering::SeqCst), 1);
    assert_eq!(publication_provider.adopt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        publication_provider
            .journal
            .state_count(DurableEstablishedPublicationState::Reserved),
        1
    );
    assert_eq!(
        publication_provider
            .journal
            .state_count(DurableEstablishedPublicationState::Attempted),
        1
    );
    assert_eq!(
        publication_provider
            .journal
            .state_count(DurableEstablishedPublicationState::NotTransmitted),
        0
    );
    assert_eq!(
        publication_provider
            .journal
            .state_count(DurableEstablishedPublicationState::Published),
        1,
        "the terminal-recovery process performs at most one provider-local external publication",
    );
    assert_eq!(
        publication_provider
            .journal
            .state_results(DurableEstablishedPublicationState::Published),
        vec![durable_roster_hex(&protected_result)],
        "the one provider-local publication retains the exact Established protected result",
    );
    assert_eq!(transport.roster_admission_calls.load(Ordering::SeqCst), 0);
    assert_eq!(transport.roster_terminal_calls.load(Ordering::SeqCst), 0);
    let phase_three_diagnostics_after_publication = fleet
        .stores
        .iter()
        .map(ConsensusSessionStore::protected_roster_diagnostic_snapshot)
        .collect::<Vec<_>>();
    assert_protected_roster_process_loss_state_unchanged(
        &phase_three_diagnostics_after_recovery,
        &phase_three_diagnostics_after_publication,
        "publication is provider-local and cannot append a third roster mutation",
    );

    drop(client);
    drop(adapter);
    shutdown_client.shutdown().await;
    server.abort_and_wait().await;
    fleet.quiesce().await;
    std::fs::remove_dir_all(&durable_snapshot_directory)
        .expect("remove completed process-loss snapshot fixture directory");
    write_protected_roster_process_loss_state(&state.join("phase-three-complete"), b"complete");
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persistent_three_voter_protected_roster_survives_real_os_process_loss() {
    let phase = std::env::var(PROTECTED_ROSTER_PROCESS_LOSS_PHASE_ENV).ok();
    if phase.is_some() {
        install_protected_roster_process_loss_child_panic_hook();
    }
    match phase.as_deref() {
        Some("phase-one") => {
            protected_roster_process_loss_phase_one(&protected_roster_process_loss_state_dir())
                .await;
        }
        Some("phase-two") => {
            protected_roster_process_loss_phase_two(&protected_roster_process_loss_state_dir())
                .await;
        }
        Some("phase-three") => {
            protected_roster_process_loss_phase_three(&protected_roster_process_loss_state_dir())
                .await;
        }
        Some(_) => panic!("invalid protected-roster process-loss phase"),
        None => {
            if !process_loss_fs_verity_available() {
                return;
            }
            // Child processes have their own process-local gate. Hold this
            // process's permit while orchestrating them so their real
            // three-voter snapshot workload cannot overlap another heavy
            // fleet in the parent test binary.
            let _test_gate = THREE_VOTER_FLEET_TEST_GATE
                .acquire()
                .await
                .expect("three-voter process-loss parent gate remains open");
            let state = tempfile::tempdir().expect("parent process-loss state directory");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(0o700))
                    .expect("make parent process-loss state directory private");
            }
            run_protected_roster_process_loss_child(state.path(), "phase-one");
            run_protected_roster_process_loss_child(state.path(), "phase-two");
            run_protected_roster_process_loss_child(state.path(), "phase-three");
            assert_eq!(
                read_protected_roster_process_loss_state(
                    &state.path().join("phase-three-complete")
                ),
                b"complete",
                "three fresh child processes complete the durable process-loss qualification",
            );
        }
    }
}

#[path = "stateless_quorum_consumer/successor_fenced_missing.rs"]
mod successor_fenced_missing;
