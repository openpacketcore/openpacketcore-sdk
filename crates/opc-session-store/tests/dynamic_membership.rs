use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::future::join_all;
use opc_consensus::engine::{
    error::{InstallSnapshotError, RaftError},
    raft::InstallSnapshotResponse,
};
#[cfg(feature = "test-control")]
use opc_consensus::DURABLE_OPENRAFT_PROFILE;
use opc_consensus::{ConsensusClusterId, ConsensusConfigurationEpoch, ConsensusIdentity};
use opc_crypto::CryptoEnvelopeV1;
use opc_key::{
    serialize_bound_aad, AeadAlgorithm, EnvelopeAad, KeyId, SessionAad, AEAD_TAG_LEN,
    AES_256_GCM_SIV_NONCE_LEN,
};
#[cfg(feature = "test-control")]
use opc_session_store::test_support::{
    assert_mixed_retired_roster_status_and_terminal_conflict_for_test,
    assert_stale_predecessor_signed_fresh_roster_admission_rejected_for_test,
    close_consensus_application_admission_for_test, consensus_local_durable_progress_for_test,
    is_replayed_joint_voting_for_test, observe_next_unstage_supervisor_for_test,
    pause_next_learner_barrier_snapshot_for_test, pause_next_outbound_learner_barrier_for_test,
    pause_next_outbound_voting_barrier_for_test,
    pause_next_reconciliation_after_staging_check_for_test,
    pause_next_staged_reconciliation_for_test, recover_signed_roster_terminal_authority_for_test,
    release_signed_fresh_roster_admission_for_test, replay_applied_learner_barrier_for_test,
    replay_joint_voting_barrier_for_test, replay_joint_voting_barrier_request_for_test,
    replay_joint_voting_barrier_with_gate_probe_for_test,
    replay_learner_barrier_with_gate_probe_for_test,
    replay_staging_barrier_with_gate_probe_for_test, roster_attestation_trust_root_for_test,
    submit_signed_fresh_roster_admission_for_test, submit_signed_fresh_roster_cycle_for_test,
    terminalize_signed_fresh_roster_admission_for_test, topology_admission_state_for_test,
    topology_transition_request_with_roster_attestation_trust_root_for_test,
    trigger_consensus_snapshot_for_test, wait_for_applied_learner_marker_for_test,
    wait_for_applied_uniform_membership_for_test, wait_for_completed_staged_transition_for_test,
    wait_for_consensus_log_purge_beyond_for_test, LocalAdmissionGatePollForTest,
};
#[cfg(not(target_os = "linux"))]
use opc_session_store::ConsensusSessionStoreOpenError;
use opc_session_store::{
    Clock, CompareAndSet, CompareAndSetResult, ConsensusSessionStore, EncryptedSessionPayload,
    FenceToken, FencedTransitionLease, FencedTransitionMutation, FencedTransitionMutationResult,
    FencedTransitionV2CallerNonce, FencedTransitionV2Capability, FencedTransitionV2HistoryEpoch,
    FencedTransitionV2Request, Generation, OwnerId, QuorumReplicaDescriptor, QuorumTopologyConfig,
    ReplicaBackingIdentity, ReplicaEndpoint, ReplicaFailureDomain, ReplicaId, ReplicaTlsIdentity,
    RosterAttestationTrustRootV1, SessionBackend, SessionConsensusIdentity, SessionConsensusNodeId,
    SessionConsensusPeer, SessionConsensusPeerError, SessionConsensusRpcFamily,
    SessionConsensusRpcHandler, SessionConsensusStorageAnchor, SessionConsensusWireRequest,
    SessionConsensusWireResponse, SessionKey, SessionKeyType, SessionLeaseManager,
    SessionTopologyAbortAdmissionProof, SessionTopologyCandidateBootstrap,
    SessionTopologyCandidateRetirementProof, SessionTopologyJointCommitAdmissionProof,
    SessionTopologyLearnersReadyAdmissionProof, SessionTopologyPrePrepareUnstageProof,
    SessionTopologyTransitionError, SessionTopologyTransitionId, SessionTopologyTransitionPeers,
    SessionTopologyTransitionPhase, SessionTopologyTransitionRequest,
    SessionTopologyTransportAdmission, SessionTopologyTransportAdmissionError,
    SessionTopologyUniformCommitAdmissionProof, SqliteSessionBackend, StateClass, StateType,
    StoreError, StoredSessionRecord, ValidatedQuorumTopology,
};
use opc_types::{NetworkFunctionKind, TenantId, Timestamp};
use tempfile::TempDir;

const INITIAL_MEMBER_COUNT: usize = 3;
const EXPANDED_MEMBER_COUNT: usize = 5;
const STORE_OPERATION_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSITION_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const TEST_DEADLINE: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Clone, Debug)]
struct MutableClock(Arc<Mutex<Timestamp>>);

impl MutableClock {
    fn new(now: Timestamp) -> Self {
        Self(Arc::new(Mutex::new(now)))
    }

    fn set(&self, now: Timestamp) {
        *self.0.lock().expect("dynamic clock mutex") = now;
    }
}

impl Clock for MutableClock {
    fn now_utc(&self) -> Timestamp {
        *self.0.lock().expect("dynamic clock mutex")
    }
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn public_dynamic_consensus_rejects_unsupported_platform_before_durable_initialization() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let snapshot_dir = directory.path().join("must-not-exist");
    let descriptor = member(0);
    let cluster_id =
        ConsensusClusterId::new("unsupported-dynamic-platform").expect("cluster identity");
    let identity = consensus_identity(std::slice::from_ref(&descriptor), cluster_id, 1);
    let topology = ValidatedQuorumTopology::try_new_consensus_lab_singleton(
        replica_id(0),
        vec![descriptor],
        identity,
    )
    .expect("valid lab singleton");
    // A file-backed backend itself performs Linux-only recovery-latch
    // authority admission. This public unsupported-platform boundary must
    // reach `ConsensusSessionStore::open` before any durable initialization,
    // so use the ephemeral fixture accepted by that boundary instead.
    let backend = SqliteSessionBackend::in_memory().expect("ephemeral backend");

    let result = ConsensusSessionStore::open(
        topology,
        backend,
        snapshot_dir.clone(),
        std::collections::BTreeMap::new(),
    )
    .await;
    assert!(matches!(
        result,
        Err(ConsensusSessionStoreOpenError::DynamicConsensusUnsupportedPlatform)
    ));
    assert!(
        !snapshot_dir.exists(),
        "unsupported construction must not create a snapshot directory"
    );
}

type LoopbackHandler = Arc<tokio::sync::RwLock<Option<LoopbackIncarnation>>>;

struct LoopbackIncarnation {
    handler: Arc<dyn SessionConsensusRpcHandler>,
    calls: Arc<tokio::sync::RwLock<()>>,
}

struct AdmittedLoopbackCall {
    // Drop the handler before releasing the call guard. Retirement must not
    // complete while this clone still retains the store's namespace lease.
    handler: Arc<dyn SessionConsensusRpcHandler>,
    _call: tokio::sync::OwnedRwLockReadGuard<()>,
}

#[derive(Debug, Default)]
struct HeldLoopbackCall {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[derive(Debug)]
struct HeldLoopbackHandler {
    gate: Arc<HeldLoopbackCall>,
    inner: Option<Arc<dyn SessionConsensusRpcHandler>>,
}

#[async_trait]
impl SessionConsensusRpcHandler for HeldLoopbackHandler {
    async fn handle(
        &self,
        authenticated_sender: SessionConsensusNodeId,
        request: SessionConsensusWireRequest,
    ) -> SessionConsensusWireResponse {
        self.gate.entered.notify_one();
        self.gate.release.notified().await;
        if let Some(inner) = &self.inner {
            return inner.handle(authenticated_sender, request).await;
        }
        SessionConsensusWireResponse {
            result: Err(SessionConsensusPeerError::Rejected),
        }
    }
}

#[tokio::test]
async fn retiring_loopback_incarnation_drains_owned_handlers() {
    for profile in [
        V2ProfilePeerOverride::Exact,
        V2ProfilePeerOverride::MismatchedV2,
    ] {
        for cancel in [false, true] {
            let members = (0..INITIAL_MEMBER_COUNT).map(member).collect::<Vec<_>>();
            let cluster = ConsensusClusterId::new("loopback-retirement").expect("cluster");
            let identity = consensus_identity(&members, cluster, 1);
            let nodes = members
                .iter()
                .map(|member| {
                    opc_consensus::derive_node_id(cluster, member.replica_id().as_str().as_bytes())
                        .expect("node ID")
                })
                .collect::<Vec<_>>();
            let sender = nodes[0];
            let target = nodes[1];
            let mut network = LoopbackNetwork::new(nodes);
            network.v2_profile_overrides[0][1].store(profile as usize, Ordering::Release);
            let held = Arc::new(HeldLoopbackCall::default());
            let handler = Arc::new(HeldLoopbackHandler {
                gate: Arc::clone(&held),
                inner: None,
            });
            let retired_handler = Arc::downgrade(&handler);
            network.install(1, handler).await;
            let peer = network
                .peers_for_indices(0, identity, [1])
                .remove(&target)
                .expect("incoming peer");
            let request = SessionConsensusWireRequest::try_new(
                identity,
                sender,
                SessionConsensusRpcFamily::ReadBarrier,
                vec![0; 32],
            )
            .expect("bounded request");
            let incoming = {
                let peer = Arc::clone(&peer);
                let request = request.clone();
                tokio::spawn(async move { peer.call(request).await })
            };
            tokio::time::timeout(STORE_OPERATION_TIMEOUT, held.entered.notified())
                .await
                .expect("RPC entered its handler");

            let mut retirement = Box::pin(network.retire_incarnation(1));
            let waited_for_call = futures_util::poll!(&mut retirement).is_pending();
            // New requests must fail promptly while an older call drains.
            assert_eq!(
                tokio::time::timeout(STORE_OPERATION_TIMEOUT, peer.call(request))
                    .await
                    .expect("retired route rejects a new request"),
                Err(SessionConsensusPeerError::Unavailable)
            );
            assert!(
                retired_handler.upgrade().is_some(),
                "in-flight handler is owned"
            );
            if cancel {
                incoming.abort();
                assert!(incoming
                    .await
                    .expect_err("caller is cancelled")
                    .is_cancelled());
            } else {
                held.release.notify_one();
                incoming
                    .await
                    .expect("owned call joined")
                    .expect("handler responded");
            }
            if waited_for_call {
                tokio::time::timeout(STORE_OPERATION_TIMEOUT, retirement)
                    .await
                    .expect("retirement finishes after the call releases its handler");
            }
            assert!(
                retired_handler.upgrade().is_none(),
                "old handler must be dropped"
            );
            assert!(
                waited_for_call,
                "incarnation retired while an RPC still owned its handler and storage lease"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn undrained_loopback_handler_retains_the_durable_namespace_lease() {
    let directory = tempfile::tempdir().expect("owned durable fixture");
    let cluster = ConsensusClusterId::new("loopback-storage-lease").expect("cluster");
    let members = vec![member(0)];
    let identity = consensus_identity(&members, cluster, 1);
    let topology =
        ValidatedQuorumTopology::try_new_consensus_lab_singleton(replica_id(0), members, identity)
            .expect("singleton topology");
    let target = topology.local_consensus_node_id().expect("local node");
    let sender = opc_consensus::derive_node_id(cluster, replica_id(1).as_str().as_bytes())
        .expect("sender node");
    let backend = SqliteSessionBackend::open(directory.path().join("node.sqlite"))
        .expect("file-backed backend");
    let clock = Arc::new(MutableClock::new(Timestamp::now_utc()));
    let open = || {
        ConsensusSessionStore::open_with_clock(
            topology.clone(),
            backend.clone(),
            directory.path().join("snapshots"),
            std::collections::BTreeMap::new(),
            clock.clone(),
            STORE_OPERATION_TIMEOUT,
        )
    };
    let store = open().await.expect("first store incarnation");
    let network = LoopbackNetwork::new(vec![target, sender]);
    let held = Arc::new(HeldLoopbackCall::default());
    network
        .install(
            0,
            Arc::new(HeldLoopbackHandler {
                gate: Arc::clone(&held),
                inner: Some(store.rpc_handler()),
            }),
        )
        .await;
    let peer = network
        .peers_for_indices(1, identity, [0])
        .remove(&target)
        .expect("incoming peer");
    let request = SessionConsensusWireRequest::try_new(
        identity,
        sender,
        SessionConsensusRpcFamily::ReadBarrier,
        Vec::new(),
    )
    .expect("bounded request");
    let incoming = tokio::spawn(async move { peer.call(request).await });
    tokio::time::timeout(STORE_OPERATION_TIMEOUT, held.entered.notified())
        .await
        .expect("RPC owns the real store handler");

    // Deliberately reproduce the former fixture retirement: remove the route
    // without draining an admitted call, then stop and drop the store handle.
    drop(network.handlers[0].write().await.take());
    store.shutdown().await.expect("core shutdown completes");
    drop(store);
    let blocked = match open().await {
        Err(error) => Some(error),
        Ok(unexpected) => {
            unexpected
                .shutdown()
                .await
                .expect("unexpected opener cleanup");
            None
        }
    };
    held.release.notify_one();
    tokio::time::timeout(STORE_OPERATION_TIMEOUT, incoming)
        .await
        .expect("held RPC finishes")
        .expect("held RPC joined")
        .expect("handler returns a response");
    let reopened = open()
        .await
        .expect("same storage opens after the RPC is dropped");
    reopened.shutdown().await.expect("replacement shutdown");
    drop(reopened);
    assert_eq!(
        blocked,
        Some(opc_session_store::ConsensusSessionStoreOpenError::StorageUnavailable),
        "an undrained RPC must reproduce the observed reopen classification"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
enum V2ProfilePeerOverride {
    Exact = 0,
    V1Only = 1,
    MismatchedV2 = 2,
}

impl V2ProfilePeerOverride {
    fn from_atomic(value: usize) -> Self {
        match value {
            1 => Self::V1Only,
            2 => Self::MismatchedV2,
            _ => Self::Exact,
        }
    }
}

#[derive(Clone)]
struct LoopbackPeer {
    target: SessionConsensusNodeId,
    scope: SessionConsensusIdentity,
    handler: LoopbackHandler,
    enabled: Arc<AtomicBool>,
    topology_response_drops_remaining: Arc<AtomicUsize>,
    topology_responses_dropped: Arc<AtomicUsize>,
    v2_profile_override: Arc<AtomicUsize>,
    v2_profile_probes: Arc<AtomicUsize>,
    install_snapshot_received: Arc<AtomicUsize>,
    install_snapshot_notify: Arc<tokio::sync::Notify>,
}

impl LoopbackPeer {
    async fn admit_call(&self) -> Result<AdmittedLoopbackCall, SessionConsensusPeerError> {
        let installed = self.handler.read().await;
        let Some(incarnation) = installed.as_ref() else {
            return Err(SessionConsensusPeerError::Unavailable);
        };
        // Admit while holding the route read lock, so retirement cannot take
        // the incarnation before this call has acquired its drain guard.
        let call = Arc::clone(&incarnation.calls).read_owned().await;
        Ok(AdmittedLoopbackCall {
            handler: Arc::clone(&incarnation.handler),
            _call: call,
        })
    }
}

impl fmt::Debug for LoopbackPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoopbackPeer")
            .field("target", &self.target)
            .field("scope", &self.scope)
            .field("enabled", &self.enabled.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl SessionConsensusPeer for LoopbackPeer {
    fn node_id(&self) -> SessionConsensusNodeId {
        self.target
    }

    fn scope_identity(&self) -> Option<SessionConsensusIdentity> {
        Some(self.scope)
    }

    async fn call(
        &self,
        request: SessionConsensusWireRequest,
    ) -> Result<SessionConsensusWireResponse, SessionConsensusPeerError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(SessionConsensusPeerError::Unavailable);
        }
        if request.identity != self.scope
            && request.family != SessionConsensusRpcFamily::TopologyAdmissionBarrier
        {
            return Err(SessionConsensusPeerError::ScopeMismatch);
        }
        let family = request.family;
        let override_reply =
            V2ProfilePeerOverride::from_atomic(self.v2_profile_override.load(Ordering::Acquire));
        let is_v2_profile_probe = matches!(
            family,
            SessionConsensusRpcFamily::TopologyAdmissionBarrier
                | SessionConsensusRpcFamily::ReadBarrier
        ) && request.payload.len() >= 32;
        if is_v2_profile_probe && override_reply != V2ProfilePeerOverride::Exact {
            self.v2_profile_probes.fetch_add(1, Ordering::AcqRel);
            match override_reply {
                // A V1-only peer rejects the unknown V2 wire shape before it
                // can decode an exact-profile probe.
                V2ProfilePeerOverride::V1Only => {
                    return Ok(SessionConsensusWireResponse {
                        result: Err(SessionConsensusPeerError::Protocol),
                    });
                }
                // Both V2 probe payloads end with the fixed-width profile
                // digest. Mutating only that byte preserves the wire shape
                // and makes the real remote handler return its fail-closed
                // mismatched-profile answer.
                V2ProfilePeerOverride::MismatchedV2 => {
                    let mut mismatched = request;
                    let last = mismatched
                        .payload
                        .last_mut()
                        .expect("V2 profile probe payload is nonempty");
                    *last ^= 0x01;
                    let call = self.admit_call().await?;
                    return Ok(call.handler.handle(mismatched.sender, mismatched).await);
                }
                V2ProfilePeerOverride::Exact => unreachable!("exact override returned early"),
            }
        }
        let call = self.admit_call().await?;
        let response = call.handler.handle(request.sender, request).await;
        if family == SessionConsensusRpcFamily::InstallSnapshot {
            let engine_accepted = response.result.as_ref().ok().is_some_and(|payload| {
                postcard::from_bytes::<
                    Result<
                        InstallSnapshotResponse<SessionConsensusNodeId>,
                        RaftError<SessionConsensusNodeId, InstallSnapshotError>,
                    >,
                >(payload)
                .is_ok_and(|result| result.is_ok())
            });
            if engine_accepted {
                self.install_snapshot_received
                    .fetch_add(1, Ordering::AcqRel);
                self.install_snapshot_notify.notify_waiters();
            }
        }
        if family == SessionConsensusRpcFamily::TopologyAdmissionBarrier
            && take_one(&self.topology_response_drops_remaining)
        {
            self.topology_responses_dropped
                .fetch_add(1, Ordering::AcqRel);
            return Err(SessionConsensusPeerError::Unavailable);
        }
        Ok(response)
    }
}

struct LoopbackNetwork {
    node_ids: Vec<SessionConsensusNodeId>,
    handlers: Vec<LoopbackHandler>,
    links: Vec<Vec<Arc<AtomicBool>>>,
    topology_response_drops_remaining: Vec<Vec<Arc<AtomicUsize>>>,
    topology_responses_dropped: Vec<Vec<Arc<AtomicUsize>>>,
    v2_profile_overrides: Vec<Vec<Arc<AtomicUsize>>>,
    v2_profile_probes: Vec<Vec<Arc<AtomicUsize>>>,
    install_snapshot_received: Vec<Arc<AtomicUsize>>,
    install_snapshot_notifies: Vec<Arc<tokio::sync::Notify>>,
}

impl LoopbackNetwork {
    fn new(node_ids: Vec<SessionConsensusNodeId>) -> Self {
        let handlers = node_ids
            .iter()
            .map(|_| Arc::new(tokio::sync::RwLock::new(None)))
            .collect::<Vec<_>>();
        let links = node_ids
            .iter()
            .map(|_| {
                node_ids
                    .iter()
                    .map(|_| Arc::new(AtomicBool::new(true)))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let topology_response_drops_remaining = atomic_usize_matrix(node_ids.len());
        let topology_responses_dropped = atomic_usize_matrix(node_ids.len());
        let v2_profile_overrides = atomic_usize_matrix(node_ids.len());
        let v2_profile_probes = atomic_usize_matrix(node_ids.len());
        let install_snapshot_received = node_ids
            .iter()
            .map(|_| Arc::new(AtomicUsize::new(0)))
            .collect();
        let install_snapshot_notifies = node_ids
            .iter()
            .map(|_| Arc::new(tokio::sync::Notify::new()))
            .collect();
        Self {
            node_ids,
            handlers,
            links,
            topology_response_drops_remaining,
            topology_responses_dropped,
            v2_profile_overrides,
            v2_profile_probes,
            install_snapshot_received,
            install_snapshot_notifies,
        }
    }

    async fn install(&self, index: usize, handler: Arc<dyn SessionConsensusRpcHandler>) {
        *self.handlers[index].write().await = Some(LoopbackIncarnation {
            handler,
            calls: Arc::new(tokio::sync::RwLock::new(())),
        });
    }

    async fn retire_incarnation(&mut self, index: usize) {
        let retired = self.handlers[index].write().await.take();
        for target in 0..self.node_ids.len() {
            if target == index {
                continue;
            }
            let retired = std::mem::replace(
                &mut self.links[index][target],
                Arc::new(AtomicBool::new(true)),
            );
            retired.store(false, Ordering::Release);
        }
        if let Some(retired) = retired {
            // Removing the route rejects new inbound calls; disabling the old
            // links stops this incarnation from forwarding more work. Drain
            // admitted calls before shutdown/reopen, including cancellation
            // paths, without holding the route lock across RPC execution.
            let _drained = retired.calls.write().await;
        }
    }

    fn peers_for_indices(
        &self,
        source: usize,
        scope: SessionConsensusIdentity,
        targets: impl IntoIterator<Item = usize>,
    ) -> SessionTopologyTransitionPeers {
        targets
            .into_iter()
            .filter(|target| *target != source)
            .map(|target| {
                let peer: Arc<dyn SessionConsensusPeer> = Arc::new(LoopbackPeer {
                    target: self.node_ids[target],
                    scope,
                    handler: Arc::clone(&self.handlers[target]),
                    enabled: Arc::clone(&self.links[source][target]),
                    topology_response_drops_remaining: Arc::clone(
                        &self.topology_response_drops_remaining[source][target],
                    ),
                    topology_responses_dropped: Arc::clone(
                        &self.topology_responses_dropped[source][target],
                    ),
                    v2_profile_override: Arc::clone(&self.v2_profile_overrides[source][target]),
                    v2_profile_probes: Arc::clone(&self.v2_profile_probes[source][target]),
                    install_snapshot_received: Arc::clone(&self.install_snapshot_received[target]),
                    install_snapshot_notify: Arc::clone(&self.install_snapshot_notifies[target]),
                });
                (self.node_ids[target], peer)
            })
            .collect()
    }

    fn peers_for_request(
        &self,
        source: usize,
        request: &SessionTopologyTransitionRequest,
    ) -> SessionTopologyTransitionPeers {
        let desired = request.desired_consensus_node_ids();
        self.peers_for_indices(
            source,
            request.desired_identity(),
            self.node_ids
                .iter()
                .enumerate()
                .filter_map(|(index, node_id)| desired.contains(node_id).then_some(index)),
        )
    }

    fn isolate(&self, index: usize) {
        for peer in 0..self.node_ids.len() {
            if peer != index {
                self.links[index][peer].store(false, Ordering::Release);
                self.links[peer][index].store(false, Ordering::Release);
            }
        }
    }

    fn heal(&self, index: usize) {
        for peer in 0..self.node_ids.len() {
            if peer != index {
                self.links[index][peer].store(true, Ordering::Release);
                self.links[peer][index].store(true, Ordering::Release);
            }
        }
    }

    fn drop_next_topology_response(&self, source: usize, target: usize) {
        self.topology_response_drops_remaining[source][target].store(1, Ordering::Release);
    }

    fn dropped_topology_responses(&self, source: usize, target: usize) -> usize {
        self.topology_responses_dropped[source][target].load(Ordering::Acquire)
    }

    fn set_v2_profile_override_for_target(
        &self,
        target: usize,
        override_reply: V2ProfilePeerOverride,
    ) {
        for (source, row) in self
            .v2_profile_overrides
            .iter()
            .enumerate()
            .take(self.node_ids.len())
        {
            if source != target {
                row[target].store(override_reply as usize, Ordering::Release);
            }
        }
    }

    fn v2_profile_probes_to(&self, target: usize) -> usize {
        (0..self.node_ids.len())
            .filter(|source| *source != target)
            .map(|source| self.v2_profile_probes[source][target].load(Ordering::Acquire))
            .sum()
    }

    fn install_snapshot_count_to(&self, target: usize) -> usize {
        self.install_snapshot_received[target].load(Ordering::Acquire)
    }

    async fn wait_for_install_snapshot_to(&self, target: usize, baseline: usize) {
        loop {
            let notified = self.install_snapshot_notifies[target].notified();
            if self.install_snapshot_count_to(target) > baseline {
                return;
            }
            notified.await;
        }
    }
}

fn atomic_usize_matrix(size: usize) -> Vec<Vec<Arc<AtomicUsize>>> {
    (0..size)
        .map(|_| (0..size).map(|_| Arc::new(AtomicUsize::new(0))).collect())
        .collect()
}

#[cfg(feature = "test-control")]
#[derive(Debug)]
struct PausedJointVotingCallback {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(feature = "test-control")]
#[derive(Debug)]
struct PausedUnstageCallback {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(feature = "test-control")]
#[derive(Debug)]
struct PausedAbortCallback {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(feature = "test-control")]
struct UnstageCallbackInFlightForTest<'a>(&'a AtomicUsize);

#[cfg(feature = "test-control")]
impl Drop for UnstageCallbackInFlightForTest<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct RecordingTransportAdmission {
    voting_admissions: AtomicUsize,
    finalizations: AtomicUsize,
    aborts: AtomicUsize,
    block_next_finalization: AtomicBool,
    finalization_entered: AtomicBool,
    finalization_entered_notify: tokio::sync::Notify,
    finalization_release: tokio::sync::Semaphore,
    #[cfg(feature = "test-control")]
    replayed_voting_pause: Mutex<Option<PausedJointVotingCallback>>,
    #[cfg(feature = "test-control")]
    unstage_pause: Mutex<Option<PausedUnstageCallback>>,
    #[cfg(feature = "test-control")]
    abort_pause: Mutex<Option<PausedAbortCallback>>,
    #[cfg(feature = "test-control")]
    unstage_calls: AtomicUsize,
    #[cfg(feature = "test-control")]
    unstage_callbacks_in_flight: AtomicUsize,
    #[cfg(feature = "test-control")]
    voting_callbacks_during_unstage: AtomicUsize,
}

impl Default for RecordingTransportAdmission {
    fn default() -> Self {
        Self {
            voting_admissions: AtomicUsize::new(0),
            finalizations: AtomicUsize::new(0),
            aborts: AtomicUsize::new(0),
            block_next_finalization: AtomicBool::new(false),
            finalization_entered: AtomicBool::new(false),
            finalization_entered_notify: tokio::sync::Notify::new(),
            finalization_release: tokio::sync::Semaphore::new(0),
            #[cfg(feature = "test-control")]
            replayed_voting_pause: Mutex::new(None),
            #[cfg(feature = "test-control")]
            unstage_pause: Mutex::new(None),
            #[cfg(feature = "test-control")]
            abort_pause: Mutex::new(None),
            #[cfg(feature = "test-control")]
            unstage_calls: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            unstage_callbacks_in_flight: AtomicUsize::new(0),
            #[cfg(feature = "test-control")]
            voting_callbacks_during_unstage: AtomicUsize::new(0),
        }
    }
}

impl RecordingTransportAdmission {
    #[cfg(feature = "test-control")]
    fn pause_unstage_callback(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let mut slot = self
            .unstage_pause
            .lock()
            .expect("unstage callback pause mutex");
        assert!(slot.is_none(), "one unstage callback pause at a time");
        let (entered, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        *slot = Some(PausedUnstageCallback {
            entered,
            release: released,
        });
        (observed, release)
    }

    #[cfg(feature = "test-control")]
    fn pause_abort_callback(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let mut slot = self.abort_pause.lock().expect("abort callback pause mutex");
        assert!(slot.is_none(), "one abort callback pause at a time");
        let (entered, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        *slot = Some(PausedAbortCallback {
            entered,
            release: released,
        });
        (observed, release)
    }

    #[cfg(feature = "test-control")]
    fn unstage_calls(&self) -> usize {
        self.unstage_calls.load(Ordering::Acquire)
    }

    #[cfg(feature = "test-control")]
    fn unstage_callbacks_in_flight(&self) -> usize {
        self.unstage_callbacks_in_flight.load(Ordering::Acquire)
    }

    #[cfg(feature = "test-control")]
    fn voting_callbacks_during_unstage(&self) -> usize {
        self.voting_callbacks_during_unstage.load(Ordering::Acquire)
    }

    #[cfg(feature = "test-control")]
    fn pause_replayed_voting_callback(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let mut slot = self
            .replayed_voting_pause
            .lock()
            .expect("voting callback pause mutex");
        assert!(
            slot.is_none(),
            "one replayed voting callback pause at a time"
        );
        let (entered, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        *slot = Some(PausedJointVotingCallback {
            entered,
            release: released,
        });
        (observed, release)
    }

    fn voting_admissions(&self) -> usize {
        self.voting_admissions.load(Ordering::Acquire)
    }

    fn finalizations(&self) -> usize {
        self.finalizations.load(Ordering::Acquire)
    }

    fn block_next_finalization(&self) {
        assert!(
            self.block_next_finalization
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            "a finalization block is already armed"
        );
        self.finalization_entered.store(false, Ordering::Release);
    }

    async fn wait_for_blocked_finalization(&self) {
        loop {
            let notified = self.finalization_entered_notify.notified();
            if self.finalization_entered.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    fn release_finalization(&self) {
        self.finalization_release.add_permits(1);
    }
}

#[async_trait]
impl SessionTopologyTransportAdmission for RecordingTransportAdmission {
    async fn unstage_successor_before_prepare(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyPrePrepareUnstageProof,
    ) -> Result<(), SessionTopologyTransportAdmissionError> {
        if !proof.validates_request(request) {
            return Err(SessionTopologyTransportAdmissionError::Rejected);
        }
        #[cfg(feature = "test-control")]
        let _in_flight = {
            self.unstage_calls.fetch_add(1, Ordering::AcqRel);
            self.unstage_callbacks_in_flight
                .fetch_add(1, Ordering::AcqRel);
            let in_flight = UnstageCallbackInFlightForTest(&self.unstage_callbacks_in_flight);
            let pause = self
                .unstage_pause
                .lock()
                .expect("unstage callback pause mutex")
                .take();
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                pause
                    .release
                    .await
                    .map_err(|_| SessionTopologyTransportAdmissionError::Unavailable)?;
            }
            in_flight
        };
        Ok(())
    }

    async fn retire_aborted_candidate(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyCandidateRetirementProof,
    ) -> Result<(), SessionTopologyTransportAdmissionError> {
        if !proof.validates_request(request) {
            return Err(SessionTopologyTransportAdmissionError::Rejected);
        }
        Ok(())
    }

    async fn admit_successor_voting(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyJointCommitAdmissionProof,
    ) -> Result<(), SessionTopologyTransportAdmissionError> {
        if !proof.validates_request(request) {
            return Err(SessionTopologyTransportAdmissionError::Rejected);
        }
        #[cfg(feature = "test-control")]
        if self.unstage_callbacks_in_flight() != 0 {
            self.voting_callbacks_during_unstage
                .fetch_add(1, Ordering::AcqRel);
        }
        self.voting_admissions.fetch_add(1, Ordering::AcqRel);
        #[cfg(feature = "test-control")]
        if is_replayed_joint_voting_for_test() {
            let pause = {
                self.replayed_voting_pause
                    .lock()
                    .expect("voting callback pause mutex")
                    .take()
            };
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                pause
                    .release
                    .await
                    .map_err(|_| SessionTopologyTransportAdmissionError::Unavailable)?;
            }
        }
        Ok(())
    }

    async fn finalize_successor(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyUniformCommitAdmissionProof,
    ) -> Result<(), SessionTopologyTransportAdmissionError> {
        if !proof.validates_request(request) {
            return Err(SessionTopologyTransportAdmissionError::Rejected);
        }
        self.finalizations.fetch_add(1, Ordering::AcqRel);
        if self.block_next_finalization.swap(false, Ordering::AcqRel) {
            self.finalization_entered.store(true, Ordering::Release);
            self.finalization_entered_notify.notify_waiters();
            self.finalization_release
                .acquire()
                .await
                .map_err(|_| SessionTopologyTransportAdmissionError::Unavailable)?
                .forget();
        }
        Ok(())
    }

    async fn abort_successor(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyAbortAdmissionProof,
    ) -> Result<(), SessionTopologyTransportAdmissionError> {
        if !proof.validates_request(request) {
            return Err(SessionTopologyTransportAdmissionError::Rejected);
        }
        self.aborts.fetch_add(1, Ordering::AcqRel);
        #[cfg(feature = "test-control")]
        {
            let pause = self
                .abort_pause
                .lock()
                .expect("abort callback pause mutex")
                .take();
            if let Some(pause) = pause {
                let _ = pause.entered.send(());
                pause
                    .release
                    .await
                    .map_err(|_| SessionTopologyTransportAdmissionError::Unavailable)?;
            }
        }
        Ok(())
    }
}

struct DynamicFleet {
    _directory: TempDir,
    _backends: Vec<SqliteSessionBackend>,
    members: Vec<QuorumReplicaDescriptor>,
    stores: Vec<ConsensusSessionStore>,
    network: LoopbackNetwork,
    transports: Vec<Arc<RecordingTransportAdmission>>,
    cluster_id: ConsensusClusterId,
    roster_attestation_trust_root: Option<RosterAttestationTrustRootV1>,
    clock: Arc<MutableClock>,
}

impl DynamicFleet {
    async fn start_three() -> Self {
        Self::start_three_with_roster_attestation_trust_root(None).await
    }

    async fn start_three_with_roster_attestation_trust_root(
        roster_attestation_trust_root: Option<RosterAttestationTrustRootV1>,
    ) -> Self {
        Self::start_three_with_profiles(
            roster_attestation_trust_root,
            opc_session_store::FencedTransitionV2Profile::V2,
        )
        .await
    }

    async fn start_three_with_profiles(
        roster_attestation_trust_root: Option<RosterAttestationTrustRootV1>,
        fenced_profile: opc_session_store::FencedTransitionV2Profile,
    ) -> Self {
        let directory = tempfile::tempdir().expect("create dynamic-membership directory");
        let clock = Arc::new(MutableClock::new(Timestamp::now_utc()));
        let members = (0..EXPANDED_MEMBER_COUNT).map(member).collect::<Vec<_>>();
        let cluster_id =
            ConsensusClusterId::new("dynamic-membership-integration").expect("cluster identity");
        let initial_identity = consensus_identity_with_roster_attestation_trust_root(
            &members[..INITIAL_MEMBER_COUNT],
            cluster_id,
            1,
            roster_attestation_trust_root.as_ref(),
        );
        let initial_topologies = (0..INITIAL_MEMBER_COUNT)
            .map(|index| {
                let configuration = QuorumTopologyConfig::new_consensus(
                    replica_id(index),
                    members[..INITIAL_MEMBER_COUNT].to_vec(),
                    initial_identity,
                );
                let configuration = match roster_attestation_trust_root.as_ref() {
                    Some(root) => configuration.with_roster_attestation_trust_root(root.clone()),
                    None => configuration,
                };
                ValidatedQuorumTopology::try_from(configuration).expect("initial topology")
            })
            .collect::<Vec<_>>();
        let node_ids = members
            .iter()
            .map(|descriptor| {
                initial_topologies[0]
                    .consensus_node_id(descriptor.replica_id())
                    .unwrap_or_else(|| {
                        opc_consensus::derive_node_id(
                            cluster_id,
                            descriptor.replica_id().as_str().as_bytes(),
                        )
                        .expect("candidate node ID")
                    })
            })
            .collect::<Vec<_>>();
        let network = LoopbackNetwork::new(node_ids);
        let backends = (0..EXPANDED_MEMBER_COUNT)
            .map(|index| {
                SqliteSessionBackend::open_with_fenced_transition_v2_profile(
                    directory.path().join(format!("node-{index}.sqlite")),
                    fenced_profile,
                )
                .expect("open SQLite node")
            })
            .collect::<Vec<_>>();

        let mut stores = Vec::with_capacity(EXPANDED_MEMBER_COUNT);
        for index in 0..INITIAL_MEMBER_COUNT {
            let peers = network.peers_for_indices(index, initial_identity, 0..INITIAL_MEMBER_COUNT);
            let store = ConsensusSessionStore::open_with_clock(
                initial_topologies[index].clone(),
                backends[index].clone(),
                directory.path().join(format!("snapshots-{index}")),
                peers,
                clock.clone(),
                STORE_OPERATION_TIMEOUT,
            )
            .await
            .expect("open initial consensus member");
            network.install(index, store.rpc_handler()).await;
            stores.push(store);
        }
        let results = join_all(stores.iter().map(ConsensusSessionStore::initialize_cluster)).await;
        for result in results {
            result.expect("initialize initial cluster");
        }
        wait_ready(&stores, &(0..INITIAL_MEMBER_COUNT).collect::<Vec<_>>()).await;

        Self {
            _directory: directory,
            _backends: backends,
            members,
            stores,
            network,
            transports: Vec::new(),
            cluster_id,
            roster_attestation_trust_root,
            clock,
        }
    }

    fn topology_configuration(
        &self,
        local_replica_id: ReplicaId,
        members: Vec<QuorumReplicaDescriptor>,
        identity: SessionConsensusIdentity,
    ) -> QuorumTopologyConfig {
        let configuration =
            QuorumTopologyConfig::new_consensus(local_replica_id, members, identity);
        match self.roster_attestation_trust_root.as_ref() {
            Some(root) => configuration.with_roster_attestation_trust_root(root.clone()),
            None => configuration,
        }
    }

    fn transition_request(
        &self,
        expected_epoch: u64,
        desired_indices: &[usize],
        transition_seed: u8,
    ) -> SessionTopologyTransitionRequest {
        let transition_id = SessionTopologyTransitionId::from_bytes([transition_seed; 16]);
        let expected_epoch =
            ConsensusConfigurationEpoch::new(expected_epoch).expect("expected epoch");
        let desired_epoch =
            ConsensusConfigurationEpoch::new(expected_epoch.get() + 1).expect("desired epoch");
        let desired_members = desired_indices
            .iter()
            .map(|index| self.members[*index].clone())
            .collect();
        let request = self.stores[0]
            .new_topology_transition_request(
                transition_id,
                desired_members,
                TRANSITION_OPERATION_TIMEOUT,
            )
            .expect("valid topology transition from the admitted current store scope");
        assert_eq!(request.expected_epoch(), expected_epoch);
        assert_eq!(request.desired_epoch(), desired_epoch);
        request
    }

    async fn add_candidates(
        &mut self,
        current_topology: &ValidatedQuorumTopology,
        request: &SessionTopologyTransitionRequest,
    ) {
        let storage_anchor: SessionConsensusStorageAnchor = self.stores[0].storage_anchor();
        for index in INITIAL_MEMBER_COUNT..EXPANDED_MEMBER_COUNT {
            if !request
                .desired_consensus_node_ids()
                .contains(&self.network.node_ids[index])
            {
                continue;
            }
            let bootstrap =
                SessionTopologyCandidateBootstrap::try_new_from_validated_current_topology(
                    storage_anchor,
                    current_topology.clone(),
                    request.clone(),
                    self.members[index].clone(),
                )
                .expect("validate candidate bootstrap");
            let store = ConsensusSessionStore::open_membership_candidate_with_clock(
                bootstrap,
                self._backends[index].clone(),
                self._directory.path().join(format!("snapshots-{index}")),
                self.network.peers_for_request(index, request),
                self.clock.clone(),
                STORE_OPERATION_TIMEOUT,
            )
            .await
            .expect("open membership candidate");
            self.network.install(index, store.rpc_handler()).await;
            self.stores.push(store);
        }
    }

    async fn provision_expansion(&mut self, request: &SessionTopologyTransitionRequest) {
        let initial_topology = ValidatedQuorumTopology::try_from(self.topology_configuration(
            replica_id(0),
            self.members[..INITIAL_MEMBER_COUNT].to_vec(),
            consensus_identity_with_roster_attestation_trust_root(
                &self.members[..INITIAL_MEMBER_COUNT],
                self.cluster_id,
                request.expected_epoch().get(),
                self.roster_attestation_trust_root.as_ref(),
            ),
        ))
        .expect("initial topology for candidate admission");
        self.add_candidates(&initial_topology, request).await;
        self.bind_transport_admission();
        self.stage_on_all(request);
    }

    async fn restart_retained_member(
        &mut self,
        index: usize,
        request: &SessionTopologyTransitionRequest,
    ) -> SessionConsensusNodeId {
        let topology = ValidatedQuorumTopology::try_from(self.topology_configuration(
            replica_id(index),
            self.members[..INITIAL_MEMBER_COUNT].to_vec(),
            consensus_identity_with_roster_attestation_trust_root(
                &self.members[..INITIAL_MEMBER_COUNT],
                self.cluster_id,
                request.expected_epoch().get(),
                self.roster_attestation_trust_root.as_ref(),
            ),
        ))
        .expect("restart predecessor topology");

        self.network.retire_incarnation(index).await;
        let placeholder_index = (0..INITIAL_MEMBER_COUNT)
            .find(|candidate| *candidate != index)
            .expect("retained restart placeholder");
        let placeholder = self.stores[placeholder_index].clone();
        let retired = std::mem::replace(&mut self.stores[index], placeholder);
        retired
            .shutdown()
            .await
            .expect("fully drain retained consensus member before durable reopen");
        drop(retired);

        let successor = tokio::time::timeout(TEST_DEADLINE, async {
            loop {
                if let Some(status) = (0..INITIAL_MEMBER_COUNT)
                    .filter(|candidate| *candidate != index)
                    .map(|candidate| self.stores[candidate].status())
                    .find(|status| status.leader_id == Some(status.node_id))
                {
                    return status.node_id;
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        })
        .await
        .expect("retained voters elect a successor while the old leader is down");

        let peers = self.network.peers_for_indices(
            index,
            topology
                .consensus_identity()
                .expect("restart predecessor identity"),
            0..INITIAL_MEMBER_COUNT,
        );
        let reopened = ConsensusSessionStore::open_with_clock(
            topology,
            self._backends[index].clone(),
            self._directory.path().join(format!("snapshots-{index}")),
            peers,
            self.clock.clone(),
            STORE_OPERATION_TIMEOUT,
        )
        .await
        .expect("reopen retained consensus member from durable state");
        self.network.install(index, reopened.rpc_handler()).await;
        let transport = Arc::new(RecordingTransportAdmission::default());
        let binding: Arc<dyn SessionTopologyTransportAdmission> = transport.clone();
        reopened
            .bind_topology_transport_admission(binding)
            .expect("bind restarted transport admission");
        reopened
            .stage_topology_transition_peers(
                request,
                self.network.peers_for_request(index, request),
            )
            .expect("restage exact transition peers after restart");
        self.transports[index] = transport;
        self.stores[index] = reopened;
        successor
    }

    async fn restart_member_in_scope(
        &mut self,
        index: usize,
        active_indices: &[usize],
        identity: SessionConsensusIdentity,
        request: &SessionTopologyTransitionRequest,
    ) {
        self.network.retire_incarnation(index).await;
        let placeholder_index = active_indices
            .iter()
            .copied()
            .find(|candidate| *candidate != index)
            .expect("restart placeholder");
        let placeholder = self.stores[placeholder_index].clone();
        let retired = std::mem::replace(&mut self.stores[index], placeholder);
        retired
            .shutdown()
            .await
            .expect("fully drain consensus member before durable reopen");
        drop(retired);

        let topology = ValidatedQuorumTopology::try_from(
            self.topology_configuration(
                replica_id(index),
                active_indices
                    .iter()
                    .map(|member| self.members[*member].clone())
                    .collect(),
                identity,
            ),
        )
        .expect("restart active topology");
        let peers = self
            .network
            .peers_for_indices(index, identity, active_indices.iter().copied());
        let reopened = ConsensusSessionStore::open_with_clock(
            topology,
            self._backends[index].clone(),
            self._directory.path().join(format!("snapshots-{index}")),
            peers,
            self.clock.clone(),
            STORE_OPERATION_TIMEOUT,
        )
        .await
        .expect("reopen member from incomplete terminal state");
        self.network.install(index, reopened.rpc_handler()).await;
        let transport = Arc::new(RecordingTransportAdmission::default());
        let binding: Arc<dyn SessionTopologyTransportAdmission> = transport.clone();
        reopened
            .bind_topology_transport_admission(binding)
            .expect("bind restarted transport admission");
        reopened
            .stage_topology_transition_peers(
                request,
                self.network.peers_for_request(index, request),
            )
            .expect("reconstruct exact incomplete terminal staging after restart");
        self.transports[index] = transport;
        self.stores[index] = reopened;
    }

    #[cfg(feature = "test-control")]
    async fn restart_current_member_without_transition_request(
        &mut self,
        index: usize,
        active_indices: &[usize],
        identity: SessionConsensusIdentity,
    ) {
        self.network.retire_incarnation(index).await;
        let placeholder_index = active_indices
            .iter()
            .copied()
            .find(|candidate| *candidate != index)
            .expect("restart placeholder");
        let placeholder = self.stores[placeholder_index].clone();
        let retired = std::mem::replace(&mut self.stores[index], placeholder);
        retired
            .shutdown()
            .await
            .expect("fully drain current follower before durable reopen");
        drop(retired);

        let topology = ValidatedQuorumTopology::try_from(
            self.topology_configuration(
                replica_id(index),
                active_indices
                    .iter()
                    .map(|member| self.members[*member].clone())
                    .collect(),
                identity,
            ),
        )
        .expect("restart current topology without a transition request");
        let peers = self
            .network
            .peers_for_indices(index, identity, active_indices.iter().copied());
        let reopened = ConsensusSessionStore::open_with_clock(
            topology,
            self._backends[index].clone(),
            self._directory.path().join(format!("snapshots-{index}")),
            peers,
            self.clock.clone(),
            STORE_OPERATION_TIMEOUT,
        )
        .await
        .expect("reopen current follower from its real durable state");
        self.network.install(index, reopened.rpc_handler()).await;
        let transport = Arc::new(RecordingTransportAdmission::default());
        let binding: Arc<dyn SessionTopologyTransportAdmission> = transport.clone();
        reopened
            .bind_topology_transport_admission(binding)
            .expect("bind current follower transport without staging a request");
        self.transports[index] = transport;
        self.stores[index] = reopened;
    }

    fn bind_transport_admission(&mut self) {
        self.transports = self
            .stores
            .iter()
            .map(|store| {
                let transport = Arc::new(RecordingTransportAdmission::default());
                let binding: Arc<dyn SessionTopologyTransportAdmission> = transport.clone();
                store
                    .bind_topology_transport_admission(binding)
                    .expect("bind topology transport admission");
                transport
            })
            .collect();
    }

    fn stage_on_all(&self, request: &SessionTopologyTransitionRequest) {
        for (index, store) in self.stores.iter().enumerate() {
            store
                .stage_topology_transition_peers(
                    request,
                    self.network.peers_for_request(index, request),
                )
                .expect("stage exact desired peers");
        }
    }

    async fn prepare(
        &self,
        request: &SessionTopologyTransitionRequest,
        desired_indices: &[usize],
    ) -> SessionTopologyLearnersReadyAdmissionProof {
        tokio::time::timeout(TEST_DEADLINE, async {
            loop {
                let Some(caller) = self.transition_caller(desired_indices) else {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                };
                match self.stores[caller]
                    .prepare_topology_transition(
                        request,
                        self.network.peers_for_request(caller, request),
                    )
                    .await
                {
                    Ok(proof) => return proof,
                    Err(
                        SessionTopologyTransitionError::NotLeader
                        | SessionTopologyTransitionError::Unavailable
                        | SessionTopologyTransitionError::DeadlineExceededResumable,
                    ) => {
                        tokio::time::sleep(POLL_INTERVAL).await;
                    }
                    Err(error) => panic!("prepare transition failed: {error:?}"),
                }
            }
        })
        .await
        .expect("prepare transition deadline")
    }

    /// Returns the member whose commit observed `Completed`.
    async fn commit(
        &self,
        request: &SessionTopologyTransitionRequest,
        proof: &SessionTopologyLearnersReadyAdmissionProof,
        desired_indices: &[usize],
    ) -> usize {
        tokio::time::timeout(TEST_DEADLINE, async {
            loop {
                let Some(caller) = self.transition_caller(desired_indices) else {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                };
                match self.stores[caller]
                    .commit_topology_transition(request, proof)
                    .await
                {
                    Ok(status) if status.phase() == SessionTopologyTransitionPhase::Completed => {
                        return caller;
                    }
                    Ok(status) => panic!("commit returned nonterminal status: {status:?}"),
                    Err(
                        SessionTopologyTransitionError::NotLeader
                        | SessionTopologyTransitionError::Unavailable
                        | SessionTopologyTransitionError::DeadlineExceededResumable,
                    ) => tokio::time::sleep(POLL_INTERVAL).await,
                    Err(error) => panic!("commit transition failed: {error:?}"),
                }
            }
        })
        .await
        .expect("commit transition deadline")
    }

    /// Returns the member whose abort observed `Aborted`.
    async fn abort(
        &self,
        request: &SessionTopologyTransitionRequest,
        current_indices: &[usize],
    ) -> usize {
        let aborted = tokio::time::timeout(TEST_DEADLINE, async {
            loop {
                let Some(caller) = self.transition_caller(current_indices) else {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                };
                match self.stores[caller].abort_topology_transition(request).await {
                    Ok(status) if status.phase() == SessionTopologyTransitionPhase::Aborted => {
                        return caller;
                    }
                    Ok(status) => panic!("abort returned nonterminal status: {status:?}"),
                    Err(
                        SessionTopologyTransitionError::NotLeader
                        | SessionTopologyTransitionError::Unavailable
                        | SessionTopologyTransitionError::DeadlineExceededResumable,
                    ) => tokio::time::sleep(POLL_INTERVAL).await,
                    Err(error) => panic!("abort transition failed: {error:?}"),
                }
            }
        })
        .await;
        let Ok(caller) = aborted else {
            for (index, store) in self.stores.iter().enumerate() {
                eprintln!(
                    "abort node {index}: transition={:?}, consensus={:?}",
                    store.topology_transition_status(request).await,
                    store.status()
                );
            }
            panic!("abort transition deadline elapsed");
        };
        caller
    }

    fn transition_caller(&self, desired_indices: &[usize]) -> Option<usize> {
        let maximum_observed_term = desired_indices
            .iter()
            .map(|index| self.stores[*index].status().term)
            .max()?;
        desired_indices
            .iter()
            .map(|index| (*index, self.stores[*index].status()))
            .find(|(_, status)| {
                status.term == maximum_observed_term && status.leader_id == Some(status.node_id)
            })
            .map(|(index, _)| index)
    }

    async fn wait_transition_caller(&self, desired_indices: &[usize]) -> usize {
        tokio::time::timeout(TEST_DEADLINE, async {
            loop {
                if let Some(caller) = self.transition_caller(desired_indices) {
                    return caller;
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        })
        .await
        .expect("active membership elects one highest-term leader")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn void_history_survives_staged_voter_addition_removal_and_replacement() {
    use opc_session_store::{FencedTransitionV2Profile, FencedTransitionV2Status};

    // Expansion/removal and a same-size replacement each begin with real
    // terminal void receipts, so every learner must admit their exact codec.
    for replacement in [false, true] {
        let mut fleet =
            DynamicFleet::start_three_with_profiles(None, FencedTransitionV2Profile::V2WithVoid)
                .await;
        let request = v2_transition_request(b"void-before-membership", 0x71);
        let expected =
            FencedTransitionV2Status::Recorded(Box::new(Err(StoreError::FencedTransitionVoided)));
        assert_eq!(
            fleet.stores[0]
                .fenced_transition_v2_void(&request)
                .await
                .unwrap(),
            expected,
        );
        let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
        let desired_members = if replacement {
            vec![0, if leader == 0 { 1 } else { leader }, 3]
        } else {
            vec![0, 1, 2, 3, 4]
        };
        let desired = desired_members.as_slice();
        let change = fleet.transition_request(1, desired, 0x72);
        fleet.provision_expansion(&change).await;
        let proof = fleet.prepare(&change, desired).await;
        fleet.commit(&change, &proof, desired).await;
        let removed = (0..3)
            .filter(|index| !desired.contains(index))
            .collect::<Vec<_>>();
        wait_completed_and_admitted(&fleet.stores, &change, desired, &removed).await;
        for &index in desired {
            assert_eq!(
                fleet.stores[index]
                    .fenced_transition_v2_status(&request)
                    .await
                    .unwrap(),
                expected,
            );
            assert_eq!(
                fleet.stores[index]
                    .fenced_transition_v2(request.clone())
                    .await,
                Err(StoreError::FencedTransitionVoided),
            );
        }
        prove_read_write_on_every_active_store(&fleet.stores, desired, "void-successor").await;
        if !replacement {
            let leader = fleet.wait_transition_caller(&[0, 1, 2, 3, 4]).await;
            let retained = [0, 1, if leader < 2 { 2 } else { leader }];
            let removed = (0..5)
                .filter(|index| !retained.contains(index))
                .collect::<Vec<_>>();
            let remove = fleet.transition_request(2, &retained, 0x73);
            fleet.stage_on_all(&remove);
            let proof = fleet.prepare(&remove, &retained).await;
            fleet.commit(&remove, &proof, &retained).await;
            wait_completed_and_admitted(&fleet.stores, &remove, &retained, &removed).await;
            for index in retained {
                assert_eq!(
                    fleet.stores[index]
                        .fenced_transition_v2_status(&request)
                        .await
                        .unwrap(),
                    expected,
                );
            }
        }
        for store in &fleet.stores {
            store.shutdown().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_three_to_five_to_three_preserves_quorum_and_fences_removed_voters() {
    let mut fleet = DynamicFleet::start_three().await;
    prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2], "epoch-1").await;

    let expand = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0x35);
    assert_eq!(
        expand.desired_identity(),
        consensus_identity(&fleet.members[..EXPANDED_MEMBER_COUNT], fleet.cluster_id, 2),
        "the legacy rootless constructor must retain its exact configuration identity"
    );
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &[0, 1, 2, 3, 4]).await;
    fleet.commit(&expand, &expand_proof, &[0, 1, 2, 3, 4]).await;
    wait_completed_and_admitted(&fleet.stores, &expand, &[0, 1, 2, 3, 4], &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2, 3, 4], "epoch-2").await;

    let leader = fleet.stores[0].status().leader_id.expect("expanded leader");
    let unavailable = (0..EXPANDED_MEMBER_COUNT)
        .filter(|index| fleet.network.node_ids[*index] != leader)
        .take(2)
        .collect::<Vec<_>>();
    for index in &unavailable {
        fleet.network.isolate(*index);
    }
    let available = (0..EXPANDED_MEMBER_COUNT)
        .filter(|index| !unavailable.contains(index))
        .collect::<Vec<_>>();
    prove_read_write_on_every_active_store(&fleet.stores, &available, "epoch-2-two-down").await;
    for index in unavailable {
        fleet.network.heal(index);
    }
    wait_ready(&fleet.stores, &[0, 1, 2, 3, 4]).await;

    let contract = fleet.transition_request(2, &[0, 1, 2], 0x53);
    fleet.stage_on_all(&contract);
    let contract_proof = fleet.prepare(&contract, &[0, 1, 2]).await;
    fleet.commit(&contract, &contract_proof, &[0, 1, 2]).await;
    wait_completed_and_admitted(&fleet.stores, &contract, &[0, 1, 2], &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2], "epoch-3").await;

    #[cfg(feature = "test-control")]
    for index in 0..INITIAL_MEMBER_COUNT {
        let sender = fleet.network.node_ids[(index + 1) % INITIAL_MEMBER_COUNT];
        let before = topology_admission_state_for_test(&fleet.stores[index], &contract)
            .expect("contracted local admission");
        assert!(
            !replay_joint_voting_barrier_for_test(&fleet.stores[index], &expand, sender).await,
            "an earlier finalized request must not acknowledge a later current scope"
        );
        assert!(
            replay_joint_voting_barrier_for_test(&fleet.stores[index], &contract, sender).await,
            "retained admitted members acknowledge the current successor"
        );
        assert!(
            !replay_joint_voting_barrier_for_test(
                &fleet.stores[index],
                &contract,
                fleet.network.node_ids[3],
            )
            .await,
            "a removed sender must not obtain a current-successor acknowledgment"
        );
        assert_eq!(
            topology_admission_state_for_test(&fleet.stores[index], &contract)
                .expect("contracted admission readback"),
            before,
        );
    }

    let contracted_leader = fleet.stores[0]
        .status()
        .leader_id
        .expect("contracted leader");
    let unavailable = (0..INITIAL_MEMBER_COUNT)
        .find(|index| fleet.network.node_ids[*index] != contracted_leader)
        .expect("nonleader retained voter");
    fleet.network.isolate(unavailable);
    let available = (0..INITIAL_MEMBER_COUNT)
        .filter(|index| *index != unavailable)
        .collect::<Vec<_>>();
    prove_read_write_on_every_active_store(&fleet.stores, &available, "epoch-3-one-down").await;
    fleet.network.heal(unavailable);
    wait_ready(&fleet.stores, &[0, 1, 2]).await;

    for (index, transport) in fleet
        .transports
        .iter()
        .enumerate()
        .take(EXPANDED_MEMBER_COUNT)
    {
        assert!(
            transport.voting_admissions() > 0,
            "node {index} never admitted a store-issued joint-voting proof"
        );
        assert!(
            transport.finalizations() > 0,
            "node {index} never admitted a store-issued uniform proof"
        );
    }
    for index in [3, 4] {
        assert!(
            fleet.stores[index]
                .get(&session_key(b"removed-voter-read"))
                .await
                .is_err(),
            "removed voter {index} retained application read authority"
        );
    }

    let retained_id_conflict = fleet.transition_request(3, &[0, 1, 2, 3, 4], 0x35);
    assert_eq!(
        fleet.stores[0]
            .topology_transition_status(&retained_id_conflict)
            .await,
        Err(SessionTopologyTransitionError::IdempotencyConflict),
        "durable status lookup ignored a transition ID retained in history"
    );
    assert_eq!(
        fleet.stores[0].stage_topology_transition_peers(
            &retained_id_conflict,
            fleet.network.peers_for_request(0, &retained_id_conflict),
        ),
        Err(SessionTopologyTransitionError::IdempotencyConflict),
        "process-local route staging accepted a transition ID retained in durable history"
    );
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    assert_eq!(
        fleet.stores[leader]
            .prepare_topology_transition(
                &retained_id_conflict,
                fleet
                    .network
                    .peers_for_request(leader, &retained_id_conflict),
            )
            .await,
        Err(SessionTopologyTransitionError::IdempotencyConflict),
        "a transition ID retained in durable history accepted a different request digest"
    );
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn root_preserving_three_to_five_reactivates_profile_and_accepts_successor_signed_roster() {
    let root = roster_attestation_trust_root_for_test();
    let mut fleet =
        DynamicFleet::start_three_with_roster_attestation_trust_root(Some(root.clone())).await;
    let initial = [0, 1, 2];
    let expanded = [0, 1, 2, 3, 4];

    // Activate the predecessor certificate first. A completed topology change
    // deliberately invalidates it, so the successor call below is a genuine
    // exact-scope reactivation rather than an initial activation.
    let predecessor_leader = fleet.wait_transition_caller(&initial).await;
    fleet.stores[predecessor_leader]
        .activate_protected_roster_profile()
        .await
        .expect("activate predecessor protected-roster profile");

    let current_identity = consensus_identity_with_roster_attestation_trust_root(
        &fleet.members[..INITIAL_MEMBER_COUNT],
        fleet.cluster_id,
        1,
        Some(&root),
    );

    // Preserve both kinds of honest predecessor history across the cutover.
    // The later real reopen must accept their root-certified predecessor
    // identity from durable membership lineage, rather than incorrectly
    // rechecking them as successor-signed artifacts.
    let predecessor_live =
        submit_signed_fresh_roster_admission_for_test(&fleet.stores[predecessor_leader], 0xD5)
            .await
            .expect("record predecessor signed live PollAdmit");
    assert_eq!(predecessor_live.authority_identity(), current_identity);
    release_signed_fresh_roster_admission_for_test(
        &fleet.stores[predecessor_leader],
        &predecessor_live,
    )
    .await
    .expect("release predecessor lease before successor takeover");
    assert_eq!(
        submit_signed_fresh_roster_cycle_for_test(&fleet.stores[predecessor_leader], 0xD6)
            .await
            .expect("record predecessor signed retained terminal"),
        current_identity,
    );

    let current_topology = ValidatedQuorumTopology::try_from(fleet.topology_configuration(
        replica_id(0),
        fleet.members[..INITIAL_MEMBER_COUNT].to_vec(),
        current_identity,
    ))
    .expect("root-aware predecessor topology");
    let rootless_request = SessionTopologyTransitionRequest::try_new(
        SessionTopologyTransitionId::from_bytes([0xD1; 16]),
        fleet.cluster_id,
        ConsensusConfigurationEpoch::new(1).expect("predecessor epoch"),
        ConsensusConfigurationEpoch::new(2).expect("successor epoch"),
        fleet.members[..EXPANDED_MEMBER_COUNT].to_vec(),
        TRANSITION_OPERATION_TIMEOUT,
    )
    .expect("well-formed rootless request");
    let wrong_root = RosterAttestationTrustRootV1::new([0xD2; 32], root.compressed_public_key())
        .expect("well-formed substituted root");
    let wrong_root_request =
        topology_transition_request_with_roster_attestation_trust_root_for_test(
            SessionTopologyTransitionId::from_bytes([0xD3; 16]),
            fleet.cluster_id,
            ConsensusConfigurationEpoch::new(1).expect("predecessor epoch"),
            ConsensusConfigurationEpoch::new(2).expect("successor epoch"),
            fleet.members[..EXPANDED_MEMBER_COUNT].to_vec(),
            TRANSITION_OPERATION_TIMEOUT,
            wrong_root,
        )
        .expect("well-formed wrong-root request");

    for rejected in [&rootless_request, &wrong_root_request] {
        assert!(matches!(
            SessionTopologyCandidateBootstrap::try_new_from_validated_current_topology(
                fleet.stores[0].storage_anchor(),
                current_topology.clone(),
                rejected.clone(),
                fleet.members[3].clone(),
            ),
            Err(SessionTopologyTransitionError::InvalidTransitionBindings)
        ));
        assert_eq!(
            fleet.stores[0].stage_topology_transition_peers(
                rejected,
                fleet.network.peers_for_request(0, rejected),
            ),
            Err(SessionTopologyTransitionError::InvalidTransitionBindings),
            "a root-aware current topology must reject a caller-supplied or missing root"
        );
    }

    let expand = fleet.transition_request(1, &expanded, 0xD4);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    fleet.commit(&expand, &expand_proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    let successor_leader = fleet.wait_transition_caller(&expanded).await;
    let restarted = expanded
        .iter()
        .copied()
        .find(|candidate| *candidate != successor_leader)
        .expect("non-leader successor for durable roster reopen");
    fleet
        .restart_member_in_scope(restarted, &expanded, expand.desired_identity(), &expand)
        .await;
    fleet.stores[restarted]
        .initialize_cluster()
        .await
        .expect("reopen accepts live and retained predecessor roster evidence");
    wait_ready(&fleet.stores, &expanded).await;

    let successor_leader = fleet.wait_transition_caller(&expanded).await;
    fleet.stores[successor_leader]
        .activate_protected_roster_profile()
        .await
        .expect("reactivate protected-roster profile under successor scope");
    assert_stale_predecessor_signed_fresh_roster_admission_rejected_for_test(
        &fleet.stores[successor_leader],
        current_identity,
        0xD8,
    )
    .await
    .expect(
        "a fresh predecessor-identity admission is rejected before consensus submission after successor activation",
    );
    let snapshot_target = expanded
        .iter()
        .copied()
        .find(|candidate| *candidate != successor_leader)
        .expect("successor follower for real snapshot installation");
    let mut predecessor_terminal = terminalize_signed_fresh_roster_admission_for_test(
        &fleet.stores[successor_leader],
        0xD5,
        &predecessor_live,
    )
    .await
    .expect("successor terminalizes predecessor live roster");
    assert_eq!(
        predecessor_terminal.authority_identity(),
        expand.desired_identity(),
        "the immutable predecessor admission and current successor terminal must both authenticate"
    );
    let retention_time = fleet
        .clock
        .now_utc()
        .add_seconds(2 * 24 * 60 * 60)
        .expect("mixed roster retention time");
    fleet.clock.set(retention_time);
    recover_signed_roster_terminal_authority_for_test(
        &fleet.stores[successor_leader],
        &predecessor_live,
        &mut predecessor_terminal,
    )
    .await
    .expect("higher-fence recovery advances replicated time and production reclaim");
    assert_mixed_retired_roster_status_and_terminal_conflict_for_test(
        &fleet.stores[successor_leader],
        0xD5,
        &predecessor_live,
        &predecessor_terminal,
        false,
    )
    .await
    .expect("the autonomous lane retires D5 with durable authority and non-definitive status");
    assert_mixed_retired_roster_status_and_terminal_conflict_for_test(
        &fleet.stores[snapshot_target],
        0xD5,
        &predecessor_live,
        &predecessor_terminal,
        false,
    )
    .await
    .expect("the snapshot target validates the same D5 retirement before isolation");
    // This fixture covers retired-to-retired snapshot installation and reopen.
    // A follower isolated before retirement is a separately tracked recovery
    // design case, outside this fixture's scope.
    let target_old_applied = fleet.stores[snapshot_target]
        .status()
        .applied_index
        .expect("isolated follower has an applied predecessor index");
    let install_snapshot_baseline = fleet.network.install_snapshot_count_to(snapshot_target);
    fleet.network.isolate(snapshot_target);
    advance_consensus_past_snapshot_retention_for_test(&fleet.stores[successor_leader]).await;
    trigger_consensus_snapshot_for_test(&fleet.stores[successor_leader])
        .await
        .expect("capture a post-rollover mixed-identity roster snapshot");
    wait_for_consensus_log_purge_beyond_for_test(
        &fleet.stores[successor_leader],
        target_old_applied,
    )
    .await
    .expect("leader purges beyond isolated follower before healing");
    fleet.network.heal(snapshot_target);
    tokio::time::timeout(
        TEST_DEADLINE,
        fleet
            .network
            .wait_for_install_snapshot_to(snapshot_target, install_snapshot_baseline),
    )
    .await
    .expect("healed follower receives a real InstallSnapshot RPC");
    wait_ready_labeled(&fleet.stores, &expanded, "post-install-snapshot").await;
    fleet
        .restart_member_in_scope(
            snapshot_target,
            &expanded,
            expand.desired_identity(),
            &expand,
        )
        .await;
    fleet.stores[snapshot_target]
        .initialize_cluster()
        .await
        .expect("post-rollover snapshot recovery authenticates mixed roster history");
    wait_ready_labeled(&fleet.stores, &expanded, "post-snapshot-restart").await;
    assert_mixed_retired_roster_status_and_terminal_conflict_for_test(
        &fleet.stores[snapshot_target],
        0xD5,
        &predecessor_live,
        &predecessor_terminal,
        true,
    )
    .await
    .expect(
        "snapshot target retains exact D5 retirement authority and authenticates non-definitive status and terminal refusal",
    );
    let verified_authority_identity =
        submit_signed_fresh_roster_cycle_for_test(&fleet.stores[successor_leader], 0xD7)
            .await
            .expect("record fresh signed PollAdmit and terminal proof under successor scope");
    assert_eq!(verified_authority_identity, expand.desired_identity());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminal_first_abort_retries_lost_candidate_ack_and_restores_old_authority() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xAB);
    fleet.provision_expansion(&request).await;
    let _proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;

    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    fleet.network.drop_next_topology_response(leader, 3);
    fleet.abort(&request, &[0, 1, 2]).await;
    assert_eq!(
        fleet.network.dropped_topology_responses(leader, 3),
        1,
        "candidate applied the abort decision but its first acknowledgement was not lost"
    );

    // Exact terminal retry must neither repeat unsafe work nor reject the
    // caller-owned transition identity.
    fleet.abort(&request, &[0, 1, 2]).await;
    wait_aborted_and_admitted(&fleet.stores, &request, &[0, 1, 2], &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2], "aborted-epoch-1").await;
    for index in [3, 4] {
        assert!(
            fleet.stores[index]
                .get(&session_key(b"aborted-candidate-read"))
                .await
                .is_err(),
            "aborted candidate {index} retained application authority"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v2_history_requires_exact_prospective_learner_and_recertifies_after_cutover_restart() {
    let mut fleet = DynamicFleet::start_three().await;
    let initial = [0, 1, 2];
    let initial_leader = fleet.wait_transition_caller(&initial).await;
    let initial_v2 = v2_transition_request(b"initial-v2", 0x61);
    assert!(matches!(
        fleet.stores[initial_leader]
            .fenced_transition_v2(initial_v2)
            .await
            .expect("initial real-fleet V2 activation"),
        outcome if matches!(outcome.mutation(), FencedTransitionMutationResult::Created)
    ));
    assert_eq!(
        fleet.stores[initial_leader]
            .fenced_transition_v2_capability()
            .await
            .expect("initial V2 certificate remains available"),
        Some(FencedTransitionV2Capability::V2)
    );

    let expanded = [0, 1, 2, 3, 4];
    let expand = fleet.transition_request(1, &expanded, 0xC2);
    fleet.provision_expansion(&expand).await;
    let candidate = 3;
    let leader = fleet.wait_transition_caller(&initial).await;
    let before_v1 = fleet.stores[leader].status();
    let candidate_before_v1 = fleet.stores[candidate].status();
    fleet
        .network
        .set_v2_profile_override_for_target(candidate, V2ProfilePeerOverride::V1Only);
    assert_eq!(
        fleet.stores[leader]
            .prepare_topology_transition(&expand, fleet.network.peers_for_request(leader, &expand))
            .await,
        Err(SessionTopologyTransitionError::InvalidTransitionBindings),
        "a V1-only candidate must fail before OpenRaft add_learner"
    );
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        before_v1.last_log_index.map(|index| index + 1),
        "the rejected V1 candidate appended only the predecessor Prepare control"
    );
    assert_eq!(
        fleet.stores[candidate].status().last_log_index,
        candidate_before_v1.last_log_index,
        "the rejected V1 candidate received neither learner replication nor membership admission"
    );
    assert!(!fleet.stores[candidate].status().admitted);
    assert_eq!(fleet.network.v2_profile_probes_to(candidate), 1);

    let before_mismatch = fleet.stores[leader].status();
    let candidate_before_mismatch = fleet.stores[candidate].status();
    fleet
        .network
        .set_v2_profile_override_for_target(candidate, V2ProfilePeerOverride::MismatchedV2);
    assert_eq!(
        fleet.stores[leader]
            .prepare_topology_transition(&expand, fleet.network.peers_for_request(leader, &expand))
            .await,
        Err(SessionTopologyTransitionError::InvalidTransitionBindings),
        "a V2 candidate with the wrong exact profile must fail before OpenRaft add_learner"
    );
    assert_eq!(
        fleet.stores[leader].status().last_log_index,
        before_mismatch.last_log_index,
        "a rejected profile retry appended no learner, replication, or membership log entry"
    );
    assert_eq!(
        fleet.stores[candidate].status().last_log_index,
        candidate_before_mismatch.last_log_index,
        "a mismatched candidate remained outside replicated learner state"
    );
    assert_eq!(fleet.network.v2_profile_probes_to(candidate), 2);

    fleet
        .network
        .set_v2_profile_override_for_target(candidate, V2ProfilePeerOverride::Exact);
    let proof = fleet.prepare(&expand, &expanded).await;
    fleet.commit(&expand, &proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    // The successful cutover deliberately clears the predecessor-scoped V2
    // certificate. Reopen a real successor voter and make its fresh proof see
    // a valid V2 wire payload with the wrong digest.
    let successor = candidate;
    fleet
        .restart_member_in_scope(successor, &expanded, expand.desired_identity(), &expand)
        .await;
    fleet.stores[successor]
        .initialize_cluster()
        .await
        .expect("reinitialize the reopened completed-cutover voter");
    wait_ready(&fleet.stores, &expanded).await;
    let recertification_peer = 4;
    let before_recertification_probe = fleet.network.v2_profile_probes_to(recertification_peer);
    let before_recertification_log = fleet.stores[successor].status().last_log_index;
    fleet.network.set_v2_profile_override_for_target(
        recertification_peer,
        V2ProfilePeerOverride::MismatchedV2,
    );
    assert!(matches!(
        fleet.stores[successor]
            .fenced_transition_v2(v2_transition_request(b"mismatched-recertification", 0x62))
            .await,
        Err(StoreError::CapabilityNotSupported(reason))
            if reason == "atomic_fenced_transition_epoch_history_v2"
    ));
    assert!(
        fleet.network.v2_profile_probes_to(recertification_peer) > before_recertification_probe,
        "the successor reused predecessor V2 proof instead of re-probing"
    );
    assert_eq!(
        fleet.stores[successor].status().last_log_index,
        before_recertification_log,
        "failed re-certification must not append a replacement V2 activation"
    );

    fleet
        .network
        .set_v2_profile_override_for_target(recertification_peer, V2ProfilePeerOverride::Exact);
    assert!(matches!(
        fleet.stores[successor]
            .fenced_transition_v2(v2_transition_request(b"exact-recertification", 0x63))
            .await
            .expect("exact V2 re-certification after cutover"),
        outcome if matches!(outcome.mutation(), FencedTransitionMutationResult::Created)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finalizing_transition_blocks_successor_staging_until_exact_resume() {
    let mut fleet = DynamicFleet::start_three().await;
    let expanded = (0..EXPANDED_MEMBER_COUNT).collect::<Vec<_>>();
    let first = fleet.transition_request(1, &expanded, 0xF1);
    fleet.provision_expansion(&first).await;
    let first_proof = fleet.prepare(&first, &expanded).await;

    // Stop the incumbent after desired-uniform membership has committed but
    // before it can publish the durable Finalize control. Releasing this hook
    // while the leader is isolated forces the exact resumable window: local
    // routes have cut over, while durable terminal evidence is Finalizing.
    let incumbent = fleet.wait_transition_caller(&[0, 1, 2]).await;
    eprintln!(
        "finalizing_exact_resume stage=role_selected role=incumbent slot={incumbent} fixture_node_id={:?} observed_monotonic={:?}",
        fleet.network.node_ids[incumbent],
        Instant::now()
    );
    let incumbent_transport = Arc::clone(&fleet.transports[incumbent]);
    incumbent_transport.block_next_finalization();
    let commit_store = fleet.stores[incumbent].clone();
    let commit_request = first.clone();
    let commit_proof = first_proof.clone();
    let incumbent_commit = tokio::spawn(async move {
        commit_store
            .commit_topology_transition(&commit_request, &commit_proof)
            .await
    });

    tokio::time::timeout(
        TEST_DEADLINE,
        incumbent_transport.wait_for_blocked_finalization(),
    )
    .await
    .expect("incumbent reaches uniform transport cutover");
    assert_eq!(
        fleet.stores[incumbent]
            .topology_transition_status(&first)
            .await
            .expect("read incumbent transition status")
            .expect("first transition has durable evidence")
            .phase(),
        SessionTopologyTransitionPhase::Finalizing,
        "transport cutover was reached outside the durable Finalizing window"
    );

    fleet.network.isolate(incumbent);
    incumbent_transport.release_finalization();
    let retained = expanded
        .iter()
        .copied()
        .filter(|index| *index != incumbent)
        .collect::<Vec<_>>();
    let successor = fleet.wait_transition_caller(&retained).await;
    eprintln!(
        "finalizing_exact_resume stage=role_selected role=successor slot={successor} fixture_node_id={:?} observed_monotonic={:?}",
        fleet.network.node_ids[successor],
        Instant::now()
    );
    assert_ne!(
        successor, incumbent,
        "isolated incumbent remained the transition caller"
    );
    assert_eq!(
        fleet.stores[successor]
            .topology_transition_status(&first)
            .await
            .expect("read successor transition status")
            .expect("successor observes first transition evidence")
            .phase(),
        SessionTopologyTransitionPhase::Finalizing,
        "successor did not inherit the incomplete terminal transition"
    );

    let restarted = retained
        .iter()
        .copied()
        .find(|candidate| *candidate != successor)
        .expect("non-leader retained member to restart");
    eprintln!(
        "finalizing_exact_resume stage=role_selected role=restarted slot={restarted} fixture_node_id={:?} observed_monotonic={:?}",
        fleet.network.node_ids[restarted],
        Instant::now()
    );
    fleet
        .restart_member_in_scope(restarted, &expanded, first.desired_identity(), &first)
        .await;

    let second = fleet.transition_request(2, &[0, 1, 2], 0xF2);
    assert_eq!(
        fleet.stores[successor].stage_topology_transition_peers(
            &second,
            fleet.network.peers_for_request(successor, &second),
        ),
        Err(SessionTopologyTransitionError::TransitionInProgress),
        "process-local staging overwrote an incomplete durable terminal"
    );
    assert_eq!(
        fleet.stores[successor]
            .prepare_topology_transition(
                &second,
                fleet.network.peers_for_request(successor, &second),
            )
            .await,
        Err(SessionTopologyTransitionError::TransitionInProgress),
        "durable Prepare admitted a successor before terminal quiescence"
    );

    let completed = fleet.stores[successor]
        .commit_topology_transition(&first, &first_proof)
        .await
        .expect("successor resumes the exact first transition");
    assert_eq!(completed.phase(), SessionTopologyTransitionPhase::Completed);
    fleet.network.heal(incumbent);
    let incumbent_result = tokio::time::timeout(TEST_DEADLINE, incumbent_commit)
        .await
        .expect("incumbent commit task terminates after exact resume")
        .expect("incumbent commit task remains live");
    let incumbent_observed_at = Instant::now();
    // The caller result does not establish drain of separately owned work.
    let (outcome, phase, reason) = match &incumbent_result {
        Ok(status) => ("ok", Some(status.phase()), status.reason_code()),
        Err(error) => ("error", None, error.reason_code()),
    };
    eprintln!(
        "finalizing_exact_resume stage=incumbent_joined slot={incumbent} observed_monotonic={incumbent_observed_at:?} outcome={outcome} phase={phase:?} reason={reason}"
    );
    wait_completed_and_admitted(&fleet.stores, &first, &expanded, &[]).await;

    fleet.stores[successor]
        .stage_topology_transition_peers(
            &second,
            fleet.network.peers_for_request(successor, &second),
        )
        .expect("successor stages only after the first terminal is complete");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pure_removal_pre_joint_abort_uses_terminal_control_without_membership_churn() {
    let mut fleet = DynamicFleet::start_three().await;
    let expanded = (0..EXPANDED_MEMBER_COUNT).collect::<Vec<_>>();
    let expand = fleet.transition_request(1, &expanded, 0x5A);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    fleet.commit(&expand, &expand_proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    // Retain the live leader so this proof exercises abort cleanup rather
    // than leadership transfer. Every desired voter already belongs to the
    // current five-voter topology, so the prepared transition has no learners.
    let leader = fleet.wait_transition_caller(&expanded).await;
    let mut retained = std::iter::once(leader)
        .chain(
            (0..EXPANDED_MEMBER_COUNT)
                .filter(|index| *index != leader)
                .take(2),
        )
        .collect::<Vec<_>>();
    retained.sort_unstable();
    let request = fleet.transition_request(2, &retained, 0xA5);
    fleet.stage_on_all(&request);
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "pure-removal-staged").await;
    let _proof = fleet.prepare(&request, &retained).await;

    let abort_leader = fleet.wait_transition_caller(&retained).await;
    let before_abort = fleet.stores[abort_leader].status();
    let before_abort_log = before_abort
        .last_log_index
        .expect("prepared pure-removal log index");
    let first_abort = fleet.stores[abort_leader]
        .abort_topology_transition(&request)
        .await;
    assert!(
        first_abort
            .as_ref()
            .is_ok_and(|status| status.phase() == SessionTopologyTransitionPhase::Aborted),
        "pure-removal abort failed with {first_abort:?}"
    );
    let after_abort = fleet.stores[abort_leader].status();
    assert_eq!(
        after_abort.term, before_abort.term,
        "pure-removal proof unexpectedly changed leader term"
    );
    assert_eq!(
        after_abort.last_log_index,
        before_abort_log.checked_add(2),
        "pre-joint abort must append only Abort and AbortCleanup controls, not an empty membership change"
    );

    fleet.abort(&request, &retained).await;
    assert_eq!(
        fleet.stores[abort_leader].status().last_log_index,
        after_abort.last_log_index,
        "exact terminal abort retry appended new durable work"
    );
    wait_aborted_and_admitted(&fleet.stores, &request, &expanded, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "pure-removal-aborted").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prepared_transition_survives_retained_leader_restart_and_exact_restage() {
    let mut fleet = DynamicFleet::start_three().await;
    let durable_key = session_key(b"leader-restart-persisted-record");
    let durable_lease = fleet.stores[0]
        .acquire(
            &durable_key,
            owner("leader-restart-owner".to_owned()),
            Duration::from_secs(30),
        )
        .await
        .expect("acquire before leader restart");
    let durable_record = sealed_record(
        durable_key.clone(),
        &durable_lease,
        b"leader-restart-payload",
    );
    assert_eq!(
        fleet.stores[1]
            .compare_and_set(CompareAndSet {
                key: durable_key.clone(),
                lease: durable_lease,
                expected_generation: None,
                new_record: durable_record.clone(),
            })
            .await
            .expect("commit record before leader restart"),
        CompareAndSetResult::Success
    );

    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0x71);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;
    wait_application_authority_fenced(&fleet.stores).await;

    let retired_leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let retired_leader_id = fleet.network.node_ids[retired_leader];
    let successor = fleet
        .restart_retained_member(retired_leader, &request)
        .await;
    assert_ne!(
        successor, retired_leader_id,
        "restart proof did not force a retained-voter leader change"
    );
    assert!(
        !fleet.stores[retired_leader].status().admitted,
        "reopened member leaked application authority before terminal cutover"
    );
    assert!(
        fleet.stores[retired_leader]
            .get(&durable_key)
            .await
            .is_err(),
        "reopened member served application state during a nonterminal transition"
    );

    fleet.commit(&request, &proof, &[0, 1, 2, 3, 4]).await;
    wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
    for store in &fleet.stores {
        assert_eq!(
            store.get(&durable_key).await.expect("read after restart"),
            Some(durable_record.clone())
        );
    }
    prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2, 3, 4], "post-leader-restart")
        .await;
}

#[derive(Clone, Copy)]
enum LostJointQuorum {
    Old,
    Desired,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn joint_transition_blocks_without_each_required_quorum_then_resumes_after_heal() {
    for (case, seed) in [
        (LostJointQuorum::Old, 0xA1),
        (LostJointQuorum::Desired, 0xA2),
    ] {
        run_lost_joint_quorum_case(case, seed).await;
    }
}

async fn run_lost_joint_quorum_case(case: LostJointQuorum, seed: u8) {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], seed);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let isolated = match case {
        LostJointQuorum::Old => (0..INITIAL_MEMBER_COUNT)
            .filter(|index| *index != leader)
            .collect::<Vec<_>>(),
        LostJointQuorum::Desired => {
            let other_old = (0..INITIAL_MEMBER_COUNT)
                .find(|index| *index != leader)
                .expect("old follower");
            vec![other_old, 3, 4]
        }
    };
    for index in &isolated {
        fleet.network.isolate(*index);
    }

    let commit = fleet.stores[leader].commit_topology_transition(&request, &proof);
    tokio::pin!(commit);
    tokio::select! {
        result = &mut commit => panic!("transition completed without both joint quorums: {result:?}"),
        () = tokio::time::sleep(Duration::from_millis(500)) => {}
    }
    let phase = fleet.stores[leader]
        .topology_transition_status(&request)
        .await
        .expect("read blocked transition status")
        .expect("prepared transition evidence")
        .phase();
    assert!(
        matches!(
            phase,
            SessionTopologyTransitionPhase::LearnersReady
                | SessionTopologyTransitionPhase::LearnersCatchingUp
                | SessionTopologyTransitionPhase::AuthorityFenced
        ),
        "transition crossed joint consensus without both quorums: {phase:?}"
    );

    for index in isolated {
        fleet.network.heal(index);
    }
    let result = tokio::time::timeout(TEST_DEADLINE, &mut commit)
        .await
        .expect("healed transition deadline");
    match result {
        Ok(status) => assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed),
        Err(
            SessionTopologyTransitionError::NotLeader
            | SessionTopologyTransitionError::Unavailable
            | SessionTopologyTransitionError::DeadlineExceededResumable,
        ) => {
            fleet.commit(&request, &proof, &[0, 1, 2, 3, 4]).await;
        }
        Err(error) => panic!("healed transition failed: {error:?}"),
    }
    wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_voting_ack_requires_live_application_admission() {
    let active = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &active, 0xA8);
    fleet.provision_expansion(&request).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let proof = fleet.stores[leader]
        .prepare_topology_transition(&request, fleet.network.peers_for_request(leader, &request))
        .await
        .expect("prepare one real expansion");
    let completed = fleet.stores[leader]
        .commit_topology_transition(&request, &proof)
        .await
        .expect("complete one real expansion at its original deadline");
    assert_eq!(completed.phase(), SessionTopologyTransitionPhase::Completed);
    wait_completed_and_admitted(&fleet.stores, &request, &active, &[]).await;

    let leader = fleet.wait_transition_caller(&active).await;
    let follower = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");
    let store = &fleet.stores[follower];
    let sender = fleet.network.node_ids[leader];
    let uniform_log = wait_for_applied_uniform_membership_for_test(
        store,
        &request,
        tokio::time::Instant::now() + STORE_OPERATION_TIMEOUT,
    )
    .await
    .expect("follower has exact durable and applied uniform membership");
    let before =
        topology_admission_state_for_test(store, &request).expect("completed follower admission");
    assert!(before.current_request && !before.staged && before.admitted_latch);
    assert!(store.status().admitted);
    let callbacks_before = (
        fleet.transports[follower].voting_admissions(),
        fleet.transports[follower].finalizations(),
    );
    assert!(
        replay_joint_voting_barrier_for_test(store, &request, sender).await,
        "the exact current request must reach the Ready path before admission closes"
    );
    assert_eq!(
        topology_admission_state_for_test(store, &request).expect("after initial Ready"),
        before
    );

    // This test-only operation can only close admission. It leaves the exact
    // durable proof, authenticated sender, request, and current bindings intact.
    close_consensus_application_admission_for_test(store);
    let closed =
        topology_admission_state_for_test(store, &request).expect("closed application admission");
    assert!(closed.current_request && !closed.staged && !closed.admitted_latch);
    assert!(!store.status().admitted);
    let closed_ready = replay_joint_voting_barrier_for_test(store, &request, sender).await;
    let after_closed = topology_admission_state_for_test(store, &request);
    let callbacks_after_closed = (
        fleet.transports[follower].voting_admissions(),
        fleet.transports[follower].finalizations(),
    );
    eprintln!(
        "current_voting_ack_admission boundary=closed uniform_log={uniform_log} current={} staged={} admitted={} ready={closed_ready}",
        closed.current_request, closed.staged, closed.admitted_latch
    );

    // Restore authority through one supported completed-request resume, before
    // evaluating the negative response. Ordinary initialization still checks
    // this incarnation's predecessor bootstrap voters after the expansion.
    let readmitted = store
        .commit_topology_transition(&request, &proof)
        .await
        .expect("exact completed-request resume restores application admission");
    assert_eq!(
        readmitted.phase(),
        SessionTopologyTransitionPhase::Completed
    );
    let restored =
        topology_admission_state_for_test(store, &request).expect("readmitted current follower");
    assert_eq!(restored, before);
    assert!(store.status().admitted);
    let restored_ready = replay_joint_voting_barrier_for_test(store, &request, sender).await;
    assert!(
        restored_ready,
        "exact readmission restores current voting acknowledgment"
    );
    wait_completed_and_admitted(&fleet.stores, &request, &active, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &active, "current-voting-ack-readmitted")
        .await;
    assert_eq!(
        after_closed.expect("closed probe admission readback"),
        closed
    );
    assert_eq!(callbacks_after_closed, callbacks_before);
    assert_eq!(
        (
            fleet.transports[follower].voting_admissions(),
            fleet.transports[follower].finalizations(),
        ),
        callbacks_before,
        "current acknowledgments and exact completed resume must not invoke transport admission"
    );
    eprintln!(
        "current_voting_ack_admission cleanup=complete admitted={} ready={restored_ready} callbacks_unchanged=true read_write=complete",
        store.status().admitted
    );
    assert!(
        !closed_ready,
        "current voting acknowledgment must reject closed application admission after cleanup"
    );

    // The retained request acknowledges only while nothing else is staged.
    let next = fleet.transition_request(2, &[0, 1, 2], 0xAA);
    store
        .stage_topology_transition_peers(&next, fleet.network.peers_for_request(follower, &next))
        .expect("stage the next request on the current follower");
    assert!(
        !replay_joint_voting_barrier_for_test(store, &request, sender).await,
        "a retained request acknowledged voting while a different request was staged"
    );
    store
        .unstage_topology_transition_peers(&next)
        .await
        .expect("withdraw the unprepared next request");
    assert!(
        replay_joint_voting_barrier_for_test(store, &request, sender).await,
        "withdrawing the next request restores the current acknowledgment"
    );
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_voting_ack_rejects_while_successor_is_durably_pending() {
    let expanded = [0, 1, 2, 3, 4];
    let contracted = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let expand = fleet.transition_request(1, &expanded, 0xAC);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    fleet.commit(&expand, &expand_proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    let leader = fleet.wait_transition_caller(&expanded).await;
    let follower = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");
    let store = &fleet.stores[follower];
    let sender = fleet.network.node_ids[leader];
    assert!(
        replay_joint_voting_barrier_for_test(store, &expand, sender).await,
        "the retained request acknowledges before any successor exists"
    );

    // A pure-removal successor is staged everywhere, withdrawn on this
    // follower before Prepare, then prepared through the remaining quorum.
    let contract = fleet.transition_request(2, &contracted, 0xAD);
    fleet.stage_on_all(&contract);
    store
        .unstage_topology_transition_peers(&contract)
        .await
        .expect("withdraw the successor on one retained follower before Prepare");
    let contract_proof = fleet.prepare(&contract, &contracted).await;
    wait_for_applied_learner_marker_for_test(
        store,
        &contract,
        tokio::time::Instant::now() + TRANSITION_OPERATION_TIMEOUT,
    )
    .await
    .expect("follower durably applied the successor's Prepare and learner marker");

    // Every process-local fact still names the finalized request: it is
    // retained, its bindings are current, nothing is staged and admission is
    // open. Only the durable scope says a successor is pending.
    let local = topology_admission_state_for_test(store, &expand)
        .expect("follower admission while the successor is pending");
    assert!(
        local.current_request && !local.staged && local.admitted_latch,
        "the unstaged follower keeps the finalized request current: {local:?}"
    );
    assert!(
        !replay_joint_voting_barrier_for_test(store, &expand, sender).await,
        "a retained request acknowledged voting while its successor was durably pending"
    );
    assert_eq!(
        topology_admission_state_for_test(store, &expand)
            .expect("follower admission after the rejected acknowledgment"),
        local
    );

    // Exact restaging rejoins the successor, which then completes normally.
    store
        .stage_topology_transition_peers(
            &contract,
            fleet.network.peers_for_request(follower, &contract),
        )
        .expect("exact restage after Prepare");
    fleet.commit(&contract, &contract_proof, &contracted).await;
    wait_completed_and_admitted(&fleet.stores, &contract, &contracted, &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &contracted, "post-pending-successor")
        .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn current_voting_ack_after_restart_requires_exact_completed_request_resume() {
    let active = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &active, 0xA9);
    fleet.provision_expansion(&request).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let proof = fleet.stores[leader]
        .prepare_topology_transition(&request, fleet.network.peers_for_request(leader, &request))
        .await
        .expect("prepare one real expansion before follower restart");
    let completed = fleet.stores[leader]
        .commit_topology_transition(&request, &proof)
        .await
        .expect("complete one real expansion before follower restart");
    assert_eq!(completed.phase(), SessionTopologyTransitionPhase::Completed);
    wait_completed_and_admitted(&fleet.stores, &request, &active, &[]).await;

    let leader = fleet.wait_transition_caller(&active).await;
    let follower = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower to reopen");
    let sender = fleet.network.node_ids[leader];
    let original = topology_admission_state_for_test(&fleet.stores[follower], &request)
        .expect("current follower before restart");
    assert!(original.current_request && !original.staged && original.admitted_latch);
    assert!(
        replay_joint_voting_barrier_for_test(&fleet.stores[follower], &request, sender).await,
        "real finalization retained the current request before restart"
    );

    // This helper has no request parameter: it drains the old incarnation and
    // opens only the durable current topology, with no staging or exact resume.
    fleet
        .restart_current_member_without_transition_request(
            follower,
            &active,
            request.desired_identity(),
        )
        .await;
    let store = &fleet.stores[follower];
    store
        .initialize_cluster()
        .await
        .expect("ordinary cold initialization of a retained current follower");
    wait_completed_and_admitted(&fleet.stores, &request, &active, &[]).await;
    let uniform_log = wait_for_applied_uniform_membership_for_test(
        store,
        &request,
        tokio::time::Instant::now() + STORE_OPERATION_TIMEOUT,
    )
    .await
    .expect("reopened follower retains exact durable and applied uniform membership");
    let cold = topology_admission_state_for_test(store, &request)
        .expect("ordinary initialization restored current admission");
    assert_eq!(cold, original);
    assert!(store.status().admitted);
    let callbacks_before = (
        fleet.transports[follower].voting_admissions(),
        fleet.transports[follower].finalizations(),
    );
    assert_eq!(callbacks_before, (0, 0));
    let cold_ready = replay_joint_voting_barrier_for_test(store, &request, sender).await;
    let after_cold = topology_admission_state_for_test(store, &request);
    let callbacks_after_cold = (
        fleet.transports[follower].voting_admissions(),
        fleet.transports[follower].finalizations(),
    );
    eprintln!(
        "current_voting_ack_restart boundary=ordinary_initialization uniform_log={uniform_log} current={} staged={} admitted={} ready={cold_ready}",
        cold.current_request, cold.staged, cold.admitted_latch
    );

    // Staging a completed retained request may be an idempotent no-op. Resume
    // the exact completed request once through its supported finalization path.
    let resumed = store
        .commit_topology_transition(&request, &proof)
        .await
        .expect("exact completed-request resume restores request retention");
    assert_eq!(resumed.phase(), SessionTopologyTransitionPhase::Completed);
    assert_eq!(
        topology_admission_state_for_test(store, &request).expect("after exact completed resume"),
        cold
    );
    assert!(store.status().admitted);
    let resumed_ready = replay_joint_voting_barrier_for_test(store, &request, sender).await;
    assert!(
        resumed_ready,
        "exact completed-request resume restores current acknowledgment"
    );
    wait_completed_and_admitted(&fleet.stores, &request, &active, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &active, "current-voting-ack-reopened")
        .await;
    assert_eq!(after_cold.expect("cold probe admission readback"), cold);
    assert_eq!(callbacks_after_cold, callbacks_before);
    assert_eq!(
        (
            fleet.transports[follower].voting_admissions(),
            fleet.transports[follower].finalizations(),
        ),
        callbacks_before,
        "the current exact-resume path and voting probes need no transport callback"
    );
    eprintln!(
        "current_voting_ack_restart cleanup=complete admitted={} ready={resumed_ready} callbacks_unchanged=true read_write=complete",
        store.status().admitted
    );
    assert!(
        !cold_ready,
        "ordinary cold initialization must not reconstruct the full request from its digest"
    );
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delayed_learner_barrier_cannot_refence_completed_successor() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xA3);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let candidate = 3;
    let (entered, release) = pause_next_learner_barrier_snapshot_for_test(&fleet.stores[candidate])
        .expect("arm one stale incoming learner barrier");
    let barrier_started = Instant::now();
    let barrier = {
        let store = fleet.stores[candidate].clone();
        let request = request.clone();
        let sender = fleet.network.node_ids[leader];
        tokio::spawn(async move {
            replay_applied_learner_barrier_for_test(&store, &request, sender).await
        })
    };
    entered
        .await
        .expect("incoming barrier captured exact staging before terminal reconciliation");

    fleet.commit(&request, &proof, &[0, 1, 2, 3, 4]).await;
    wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
    assert!(fleet.stores[candidate].status().admitted);

    release
        .send(())
        .expect("release the same authenticated barrier");
    let ready = barrier
        .await
        .expect("incoming learner barrier task")
        .expect("read the actual durable learner marker");
    assert!(
        barrier_started.elapsed() < TRANSITION_OPERATION_TIMEOUT,
        "the rejection must occur before the original transition deadline"
    );
    assert!(
        fleet.stores[candidate].status().admitted,
        "a stale incoming barrier re-fenced the completed successor"
    );
    assert!(
        !ready,
        "consumed terminal staging cannot acknowledge a stale learner barrier"
    );
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &[0, 1, 2, 3, 4],
        "post-stale-learner-barrier",
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_joint_voting_callback_cannot_refence_completed_successor() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xA4);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let candidate = 3;
    let reconciliation = pause_next_staged_reconciliation_for_test(&fleet.stores[candidate])
        .expect("hold the real candidate reconciler before its operation gate");
    let deadline = reconciliation
        .entered
        .await
        .expect("reconciler entered its actual operation");

    tokio::time::timeout_at(deadline, async {
        let status = fleet.stores[leader].commit_topology_transition(&request, &proof).await
            .expect("one real leader commit while candidate reconciliation is held");
        assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed);
        wait_for_completed_staged_transition_for_test(&fleet.stores[candidate], &request, deadline)
            .await.expect("candidate durably applied finalization with local staging retained");
        let before = topology_admission_state_for_test(&fleet.stores[candidate], &request)
            .expect("candidate admission before callback");
        assert!(before.staged && !before.current_request && !before.admitted_latch);

        let baseline = fleet.transports[candidate].voting_admissions();
        let (callback_entered, callback_release) =
            fleet.transports[candidate].pause_replayed_voting_callback();
        let mut barrier = {
            let store = fleet.stores[candidate].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move { replay_joint_voting_barrier_for_test(&store, &request, sender).await })
        };
        tokio::select! {
            entered = callback_entered => entered.expect("actual proof-validating callback entered"),
            result = &mut barrier => panic!("incoming voting barrier returned before callback pause: {result:?}"),
        }
        assert!(fleet.transports[candidate].voting_admissions() > baseline);
        reconciliation.release.send(()).expect("resume this actual reconciler");
        let first_poll = reconciliation.first_poll.await.expect("actual admission gate first poll");
        eprintln!("joint_callback_overlap first_admission_poll={first_poll:?}");
        if first_poll == LocalAdmissionGatePollForTest::Acquired {
            // Removal control: prove terminal admission and consumed staging
            // before allowing the older callback to return and write its latch.
            wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
            let terminal = topology_admission_state_for_test(&fleet.stores[candidate], &request)
                .expect("terminal admission before releasing older callback");
            assert!(terminal.admitted_latch && terminal.current_request && !terminal.staged);
        } else {
            let blocked = topology_admission_state_for_test(&fleet.stores[candidate], &request)
                .expect("reconciliation blocked by actual callback owner");
            assert!(blocked.staged && !blocked.current_request && !blocked.admitted_latch);
            assert_eq!(
                fleet.transports[candidate].voting_admissions(), baseline + 1,
                "local reconciliation entered its voting callback while the incoming callback owned the admission gate"
            );
        }
        callback_release.send(()).expect("release the same real transport callback");
        assert!(barrier.await.expect("incoming voting barrier task"), "real voting barrier must return Ready");
        assert!(tokio::time::Instant::now() < deadline, "expiry cannot stand in for callback serialization");
        if first_poll == LocalAdmissionGatePollForTest::Pending {
            wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
        }
        let after = topology_admission_state_for_test(&fleet.stores[candidate], &request)
            .expect("admission after the paused callback returned");
        assert!(
            after.admitted_latch,
            "a paused voting callback re-fenced the completed successor"
        );
        assert!(after.current_request && !after.staged);
        assert!(fleet.stores[candidate].status().admitted);
    }).await.expect("overlap schedule must fit the actual reconciliation deadline");
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &[0, 1, 2, 3, 4],
        "post-voting-callback-overlap",
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_barrier_progresses_while_concurrent_commits_hold_operation_gates() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xA5);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &[0, 1, 2, 3, 4]).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let mut entered = Vec::new();
    let mut releases = Vec::new();
    for store in &fleet.stores {
        let (observed, release) = pause_next_outbound_learner_barrier_for_test(store)
            .expect("pause each actual commit before outbound learner barriers");
        entered.push(Some(observed));
        releases.push(release);
    }
    let spawn_commit = |index: usize| {
        let store = fleet.stores[index].clone();
        let request = request.clone();
        let proof = proof.clone();
        tokio::spawn(async move { store.commit_topology_transition(&request, &proof).await })
    };
    let mut leader_commit = spawn_commit(leader);
    let leader_entered = entered[leader].take().expect("leader pause receiver");
    let deadline = tokio::select! {
        result = &mut leader_commit => panic!("leader returned before outbound boundary: {result:?}"),
        result = leader_entered => result.expect("leader's real operation gate held before outbound calls"),
    };
    tokio::time::timeout_at(deadline, async {
        let marker = wait_for_applied_learner_marker_for_test(&fleet.stores[leader], &request, deadline)
            .await.expect("leader's real applied learner marker");
        let mut commits = vec![(leader, leader_commit)];
        for index in (0..fleet.stores.len()).filter(|index| *index != leader) {
            let follower_marker = wait_for_applied_learner_marker_for_test(&fleet.stores[index], &request, deadline)
                .await.expect("follower applies the same learner marker before its commit starts");
            assert_eq!(follower_marker, marker);
            let mut commit = spawn_commit(index);
            let observed = entered[index].take().expect("follower pause receiver");
            let follower_deadline = tokio::select! {
                result = &mut commit => panic!("follower returned before outbound boundary: {result:?}"),
                result = observed => result.expect("follower's real operation gate held before outbound calls"),
            };
            assert!(follower_deadline >= deadline, "the oldest operation deadline remains the bound");
            commits.push((index, commit));
        }
        assert_eq!(commits.len(), EXPANDED_MEMBER_COUNT);
        let (observed, first_poll) = tokio::sync::oneshot::channel();
        let mut incoming = {
            let store = fleet.stores[3].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move {
                replay_learner_barrier_with_gate_probe_for_test(&store, &request, sender, observed).await
            })
        };
        let first_poll = tokio::select! {
            biased;
            result = first_poll => result.expect("actual incoming gate first poll"),
            result = &mut incoming => panic!("incoming barrier returned before gate observation: {result:?}"),
        };
        eprintln!("concurrent_commit_barrier first_admission_poll={first_poll:?} held_operation_gates=5");
        if first_poll == LocalAdmissionGatePollForTest::Pending {
            for (_, commit) in &commits {
                commit.abort();
            }
        }
        assert_eq!(
            first_poll, LocalAdmissionGatePollForTest::Acquired,
            "an incoming topology barrier waited on a caller's outbound operation gate"
        );
        assert!(incoming.await.expect("incoming barrier task").expect("actual durable learner marker"));

        // The assertion above is made with all five real operation guards held.
        // Cancel the four still-paused nonleaders before they dispatch; retain
        // the original leader future for the real durable commit and read/write.
        let mut leader_commit = None;
        for (index, commit) in commits {
            if index == leader {
                leader_commit = Some(commit);
            } else {
                commit.abort();
                assert!(commit.await.expect_err("paused nonleader cancellation").is_cancelled());
            }
        }
        // Hold one real finalization callback so a voting request can capture
        // staging and then wait while that callback consumes it under the gate.
        let raced_follower = (0..fleet.stores.len()).find(|index| *index != leader)
            .expect("follower for admission-gate revalidation");
        fleet.transports[raced_follower].block_next_finalization();
        // Let the real follower reconcilers consume uniform staging before
        // this same leader dispatches its first remote voting barriers.
        let (voting_entered, voting_release) =
            pause_next_outbound_voting_barrier_for_test(&fleet.stores[leader])
                .expect("observe the original leader's outbound voting boundary");
        for (index, release) in releases.into_iter().enumerate() {
            if index == leader {
                release.send(()).expect("release the original leader's outbound barrier");
            }
        }
        let mut leader_commit = leader_commit.expect("retained leader future");
        let voting_deadline = tokio::select! {
            result = &mut leader_commit => panic!("leader returned before voting boundary: {result:?}"),
            result = voting_entered => result.expect("original leader reached voting boundary"),
        };
        assert_eq!(voting_deadline, deadline, "the operation deadline must not renew");
        fleet.transports[raced_follower].wait_for_blocked_finalization().await;
        let before_race = topology_admission_state_for_test(&fleet.stores[raced_follower], &request)
            .expect("actual finalizer still owns staging and the admission gate");
        assert!(before_race.staged && !before_race.current_request && !before_race.admitted_latch);
        let (observed, first_poll) = tokio::sync::oneshot::channel();
        let mut waiting_vote = {
            let store = fleet.stores[raced_follower].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move {
                replay_joint_voting_barrier_with_gate_probe_for_test(&store, &request, sender, observed).await
            })
        };
        let first_poll = tokio::select! {
            biased;
            result = first_poll => result.expect("captured voting request reaches the real admission gate"),
            result = &mut waiting_vote => panic!("voting request returned before gate observation: {result:?}"),
        };
        assert_eq!(first_poll, LocalAdmissionGatePollForTest::Pending,
            "the proof-validating finalization callback must own the real admission gate");
        fleet.transports[raced_follower].release_finalization();
        let waited_vote_ready = waiting_vote.await.expect("same voting request after finalization");
        let after_race = topology_admission_state_for_test(&fleet.stores[raced_follower], &request)
            .expect("finalizer consumed staging while the voting request waited");
        assert!(after_race.current_request && !after_race.staged && after_race.admitted_latch);
        eprintln!("current_voting_ack gate_revalidation=consumed_staging ready={waited_vote_ready}");
        let sender = fleet.network.node_ids[leader];
        let identity = request.desired_identity();
        let transition_id = request.transition_id().as_bytes();
        let request_digest = request.request_digest().as_bytes();
        let mut wrong_id = transition_id;
        wrong_id[0] ^= 1;
        let mut wrong_digest = request_digest;
        wrong_digest[0] ^= 1;
        let outsider = opc_consensus::derive_node_id(request.cluster_id(), b"unlisted-voting-sender")
            .expect("synthetic outsider node ID");
        assert!(!request.desired_consensus_node_ids().contains(&outsider));
        let wrong_epoch = SessionConsensusIdentity::new(
            identity.cluster_id(), identity.configuration_id(), request.expected_epoch(),
        );
        let wrong_configuration = SessionConsensusIdentity::new(
            identity.cluster_id(),
            opc_consensus::ConsensusConfigurationId::from_bytes([0xEE; 32]),
            identity.configuration_epoch(),
        );
        let wrong_cluster = SessionConsensusIdentity::new(
            ConsensusClusterId::new("unrelated-voting-cluster").expect("synthetic cluster"),
            identity.configuration_id(), identity.configuration_epoch(),
        );
        let wrong_membership = SessionTopologyTransitionRequest::try_new(
            request.transition_id(), request.cluster_id(), request.expected_epoch(),
            request.desired_epoch(), fleet.members[..INITIAL_MEMBER_COUNT].to_vec(),
            request.operation_timeout(),
        ).expect("valid but conflicting desired membership");
        assert_ne!(wrong_membership.request_digest(), request.request_digest());

        let mut reconciled_followers = 0;
        let mut reconciled_ready = 0;
        for index in (0..fleet.stores.len()).filter(|index| *index != leader) {
            let uniform = wait_for_applied_uniform_membership_for_test(
                &fleet.stores[index], &request, deadline,
            ).await.expect("follower durably applied actual uniform membership");
            loop {
                let state = topology_admission_state_for_test(&fleet.stores[index], &request)
                    .expect("read follower admission facts");
                if state.current_request && !state.staged && state.admitted_latch {
                    break;
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
            reconciled_followers += 1;
            let before = topology_admission_state_for_test(&fleet.stores[index], &request)
                .expect("reconciled follower admission");
            let callbacks = fleet.transports[index].voting_admissions();
            for (case, probe_sender, scope, id, digest) in [
                ("transition", sender, identity, wrong_id, request_digest),
                ("request", sender, identity, transition_id, wrong_digest),
                ("sender", outsider, identity, transition_id, request_digest),
                ("epoch", sender, wrong_epoch, transition_id, request_digest),
                ("configuration", sender, wrong_configuration, transition_id, request_digest),
                ("cluster", sender, wrong_cluster, transition_id, request_digest),
            ] {
                assert!(
                    !replay_joint_voting_barrier_request_for_test(
                        &fleet.stores[index], probe_sender, scope, id, digest,
                    ).await,
                    "reconciled follower accepted a mismatched {case}"
                );
            }
            assert!(
                !replay_joint_voting_barrier_for_test(
                    &fleet.stores[index], &wrong_membership, sender,
                ).await,
                "reconciled follower accepted a conflicting desired membership"
            );
            assert!(
                !replay_applied_learner_barrier_for_test(
                    &fleet.stores[index], &request, sender,
                ).await.expect("replay the real durable learner marker"),
                "a stale learner barrier must remain NotReady"
            );
            let ready = replay_joint_voting_barrier_for_test(
                &fleet.stores[index], &request, sender,
            ).await;
            reconciled_ready += usize::from(ready);
            assert_eq!(
                topology_admission_state_for_test(&fleet.stores[index], &request)
                    .expect("admission readback after voting and stale learner replays"),
                before,
                "acknowledgment and rejected replays must not change local admission"
            );
            assert_eq!(fleet.transports[index].voting_admissions(), callbacks,
                "current-successor acknowledgment must not repeat transport admission");
            eprintln!(
                "current_voting_ack follower={index} uniform_log={uniform} ready={ready} remaining_us={}",
                deadline.saturating_duration_since(tokio::time::Instant::now()).as_micros(),
            );
        }
        assert_eq!(reconciled_followers, EXPANDED_MEMBER_COUNT - 1);
        let leader_state = topology_admission_state_for_test(&fleet.stores[leader], &request)
            .expect("leader admission at its real outbound voting boundary");
        assert!(leader_state.staged && !leader_state.current_request);
        assert!(tokio::time::Instant::now() < deadline, "reconciliation must precede original expiry");
        eprintln!(
            "current_voting_ack boundary=reconciled followers={reconciled_followers} ready={reconciled_ready} leader_staged=true leader_current=false"
        );
        voting_release.send(()).expect("release the same original leader voting boundary");
        // Defer the positive replay assertion until the real leader completes.
        // Removing the repair must reach the boundary above and fail here,
        // rather than stop at a probe before attempting the actual quorum.
        let result = tokio::select! {
            biased;
            result = &mut leader_commit => result.expect("leader commit task"),
            () = tokio::time::sleep_until(deadline) => {
                panic!("original leader completion deadline after reconciled voting boundary")
            },
        };
        let status = result.expect("real leader commit after reconciled voting boundary");
        assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed);
        assert!(waited_vote_ready, "a captured voting request must revalidate consumed staging");
        assert_eq!(reconciled_ready, EXPANDED_MEMBER_COUNT - 1,
            "every reconciled current follower must acknowledge the exact voting barrier");
        wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
    }).await.expect("concurrent boundary schedule must fit the original leader operation deadline");
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &[0, 1, 2, 3, 4],
        "post-concurrent-commit-barrier",
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_prepare_unstage_callback_cannot_overlap_incoming_joint_voting() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xA6);
    fleet.provision_expansion(&request).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower whose absence does not remove either quorum");
    let observation = observe_next_unstage_supervisor_for_test(&fleet.stores[target])
        .expect("observe the real owned unstage supervisor");
    let (callback_entered, callback_release) = fleet.transports[target].pause_unstage_callback();
    let mut unstage = {
        let store = fleet.stores[target].clone();
        let request = request.clone();
        tokio::spawn(async move { store.unstage_topology_transition_peers(&request).await })
    };
    let deadline = tokio::select! {
        result = observation.entered => result.expect("owned cleanup entered with its original deadline"),
        result = &mut unstage => panic!("unstage returned before its actual callback: {result:?}"),
    };
    tokio::time::timeout_at(deadline, async {
        tokio::select! {
            result = callback_entered => result.expect("proof-validating unstage callback entered"),
            result = &mut unstage => panic!("unstage returned before callback pause: {result:?}"),
        }
        assert_eq!(fleet.transports[target].unstage_callbacks_in_flight(), 1);
        let proof = fleet.stores[leader]
            .prepare_topology_transition(&request, fleet.network.peers_for_request(leader, &request))
            .await
            .expect("real Prepare may apply remotely while unstage owns local gates");
        let (voting_entered, voting_release) =
            pause_next_outbound_voting_barrier_for_test(&fleet.stores[leader])
                .expect("hold real commit after local voting and before remote voting");
        let mut commit = {
            let store = fleet.stores[leader].clone();
            let request = request.clone();
            tokio::spawn(async move { store.commit_topology_transition(&request, &proof).await })
        };
        let commit_deadline = tokio::select! {
            result = voting_entered => result.expect("leader holds its original operation gate at outbound boundary"),
            result = &mut commit => panic!("commit returned before outbound voting boundary: {result:?}"),
        };
        assert!(commit_deadline >= deadline, "the older unstage deadline remains the bound");
        let uniform = wait_for_applied_uniform_membership_for_test(&fleet.stores[target], &request, deadline)
            .await.expect("target applies real durable uniform membership and publishes local apply");
        assert!(uniform > 0);
        let baseline = fleet.transports[target].voting_callbacks_during_unstage();
        assert_eq!(baseline, 0, "no earlier voting callback overlaps the paused unstage");
        let (observed, first_poll) = tokio::sync::oneshot::channel();
        let mut incoming = {
            let store = fleet.stores[target].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move {
                replay_joint_voting_barrier_with_gate_probe_for_test(&store, &request, sender, observed).await
            })
        };
        let first_poll = tokio::select! {
            biased;
            result = first_poll => result.expect("actual incoming admission gate first poll"),
            result = &mut incoming => panic!("incoming voting returned before actual gate observation: {result:?}"),
        };
        eprintln!("unstage_voting_overlap first_admission_poll={first_poll:?} uniform_log={uniform}");
        if first_poll == LocalAdmissionGatePollForTest::Acquired {
            // Production-only removal control: run the same proof-validating
            // incoming callback while the same unstage callback is still held.
            assert!((&mut incoming).await.expect("incoming voting task"), "real voting callback must finish before the causal overlap assertion");
        }
        assert_eq!(
            fleet.transports[target].voting_callbacks_during_unstage(), baseline,
            "a real voting callback overlapped the pre-prepare unstage callback"
        );
        assert_eq!(first_poll, LocalAdmissionGatePollForTest::Pending);
        callback_release.send(()).expect("release the same real unstage callback");
        assert_eq!(
            unstage.await.expect("owned unstage caller"),
            Err(SessionTopologyTransitionError::InvalidTransitionBindings),
            "remote uniform publication retains the original late directory rejection"
        );
        assert!(!observation.completed.await.expect("observe original cleanup error"));
        assert!(incoming.await.expect("same incoming voting task"), "voting follows cleanup before terminal reconciliation");
        assert_eq!(fleet.transports[target].unstage_callbacks_in_flight(), 0);
        assert_eq!(fleet.transports[target].voting_callbacks_during_unstage(), baseline);
        voting_release.send(()).expect("resume the same leader's outbound voting barrier");
        let status = commit.await.expect("original commit task").expect("real durable finalization");
        assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed);
        assert!(tokio::time::Instant::now() < deadline, "expiry cannot stand in for callback ordering");
        wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
    }).await.expect("callback overlap schedule fits the original unstage deadline");
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &[0, 1, 2, 3, 4],
        "post-unstage-voting-overlap",
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pre_prepare_unstage_cleanup_survives_caller_cancellation_and_exact_restage() {
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &[0, 1, 2, 3, 4], 0xA7);
    fleet.provision_expansion(&request).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");
    let observation = observe_next_unstage_supervisor_for_test(&fleet.stores[target])
        .expect("observe cleanup independently of its public caller");
    let (callback_entered, callback_release) = fleet.transports[target].pause_unstage_callback();
    let mut unstage = {
        let store = fleet.stores[target].clone();
        let request = request.clone();
        tokio::spawn(async move { store.unstage_topology_transition_peers(&request).await })
    };
    let deadline = tokio::select! {
        result = observation.entered => result.expect("owned cleanup entered with its original deadline"),
        result = &mut unstage => panic!("unstage returned before owned cleanup: {result:?}"),
    };
    tokio::time::timeout_at(deadline, async {
        tokio::select! {
            result = callback_entered => result.expect("actual unstage callback entered"),
            result = &mut unstage => panic!("unstage returned before callback pause: {result:?}"),
        }
        unstage.abort();
        assert!(unstage.await.expect_err("public unstage caller cancelled").is_cancelled());
        assert_eq!(fleet.transports[target].unstage_callbacks_in_flight(), 1);
        let (observed, first_poll) = tokio::sync::oneshot::channel();
        let mut incoming = {
            let store = fleet.stores[target].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move {
                replay_staging_barrier_with_gate_probe_for_test(&store, &request, sender, observed).await
            })
        };
        let first_poll = tokio::select! {
            biased;
            result = first_poll => result.expect("actual staging handler admission gate first poll"),
            result = &mut incoming => panic!("staging barrier returned before actual gate observation: {result:?}"),
        };
        assert_eq!(
            first_poll, LocalAdmissionGatePollForTest::Pending,
            "cancelling the public caller released the supervisor's admission guard"
        );
        callback_release.send(()).expect("release the surviving real cleanup callback");
        assert!(observation.completed.await.expect("owned cleanup completed after cancellation"));
        assert!(!incoming.await.expect("staging barrier task").expect("actual current-scope staging barrier"), "cleanup consumed staging before the waiting handler revalidated it");
        let cleaned = topology_admission_state_for_test(&fleet.stores[target], &request)
            .expect("post-cleanup local staging state");
        assert!(!cleaned.staged);
        assert_eq!(fleet.transports[target].unstage_callbacks_in_flight(), 0);
        assert_eq!(fleet.transports[target].unstage_calls(), 1);
        fleet.stores[target].unstage_topology_transition_peers(&request).await
            .expect("exact unprepared cleanup remains idempotent");
        assert_eq!(fleet.transports[target].unstage_calls(), 2);
        prove_read_write_on_every_active_store(&fleet.stores, &[0, 1, 2], "post-cancelled-unstage").await;
        fleet.stores[target].stage_topology_transition_peers(
            &request, fleet.network.peers_for_request(target, &request)
        ).expect("the exact unprepared request may be staged again");
        let proof = fleet.stores[leader].prepare_topology_transition(
            &request, fleet.network.peers_for_request(leader, &request)
        ).await.expect("real Prepare after exact restaging");
        wait_for_applied_learner_marker_for_test(&fleet.stores[target], &request, deadline)
            .await.expect("target durably observes the same Prepare and learner marker");
        let callbacks = fleet.transports[target].unstage_calls();
        assert_eq!(
            fleet.stores[target].unstage_topology_transition_peers(&request).await,
            Err(SessionTopologyTransitionError::CancellationTooLate),
            "durable Prepare prevents late unstage"
        );
        assert_eq!(fleet.transports[target].unstage_calls(), callbacks, "late unstage never enters transport");
        let status = fleet.stores[leader].commit_topology_transition(&request, &proof).await
            .expect("one real commit after preserved cleanup behavior");
        assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed);
        assert!(tokio::time::Instant::now() < deadline, "positive controls retain the original unstage deadline");
        wait_completed_and_admitted(&fleet.stores, &request, &[0, 1, 2, 3, 4], &[]).await;
    }).await.expect("cancellation and restaging fit the original unstage deadline");
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &[0, 1, 2, 3, 4],
        "post-unstage-cancellation-restage",
    )
    .await;
}

/// Fail as soon as `store` reports closed application admission during `window`.
async fn assert_admission_stays_open(
    store: &ConsensusSessionStore,
    window: Duration,
    context: &str,
) {
    let started = Instant::now();
    loop {
        assert!(store.status().admitted, "{context}");
        if started.elapsed() >= window {
            return;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_staged_after_abort_keeps_coordinator_admitted() {
    let expanded = [0, 1, 2, 3, 4];
    let current = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let first = fleet.transition_request(1, &expanded, 0xB1);
    let replacement = fleet.transition_request(1, &expanded, 0xB2);
    assert_ne!(first.request_digest(), replacement.request_digest());
    fleet.provision_expansion(&first).await;
    let _proof = fleet.prepare(&first, &expanded).await;

    // The coordinator's reconciler captured `first` and waits behind the
    // abort's operation gate. The caller stages the replacement before that
    // pass runs, as a controller that retries with a corrected request does.
    let coordinator = fleet.abort(&first, &current).await;
    let store = &fleet.stores[coordinator];
    assert!(
        store.status().admitted,
        "abort returned Aborted without restoring predecessor admission"
    );
    store
        .stage_topology_transition_peers(
            &replacement,
            fleet.network.peers_for_request(coordinator, &replacement),
        )
        .expect("stage the replacement request right after the abort");
    assert_admission_stays_open(
        store,
        Duration::from_millis(500),
        "an unprepared replacement request closed the coordinator's application admission",
    )
    .await;
    assert_eq!(
        store.topology_transition_status(&replacement).await,
        Ok(None),
        "the replacement has no durable Prepare"
    );

    store
        .unstage_topology_transition_peers(&replacement)
        .await
        .expect("withdraw the unprepared replacement");
    assert_admission_stays_open(
        store,
        Duration::from_millis(250),
        "the coordinator lost application admission after the replacement was withdrawn",
    )
    .await;
    wait_aborted_and_admitted(&fleet.stores, &first, &current, &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &current, "replacement-withdrawn").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completed_commit_leaves_coordinator_admission_open() {
    let expanded = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xB3);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &expanded).await;
    let coordinator = fleet.commit(&request, &proof, &expanded).await;
    assert!(
        fleet.stores[coordinator].status().admitted,
        "commit returned Completed without local admission"
    );

    // The coordinator's reconciler waited behind that commit with the request
    // it captured while staged. Watch admission continuously while it runs.
    let store = fleet.stores[coordinator].clone();
    let closed_after = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(250) {
            if !store.status().admitted {
                return Some(started.elapsed());
            }
        }
        None
    })
    .await
    .expect("admission sampler");
    assert_eq!(
        closed_after, None,
        "application admission closed again after the coordinator's commit returned Completed"
    );
    wait_completed_and_admitted(&fleet.stores, &request, &expanded, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "post-completed-commit").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_completed_commit_keeps_admission_while_next_request_is_staged() {
    let expanded = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xB4);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &expanded).await;
    fleet.commit(&request, &proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &request, &expanded, &[]).await;

    // Closing the Raft leader's admission would stop the whole cluster.
    let leader = fleet.wait_transition_caller(&expanded).await;
    let store = &fleet.stores[leader];
    let next = fleet.transition_request(2, &[0, 1, 2], 0xB5);
    store
        .stage_topology_transition_peers(&next, fleet.network.peers_for_request(leader, &next))
        .expect("stage the next request without preparing it");

    // The duplicate's own result is not the subject: while a different request
    // is staged it reports a conflict. It must not fence the node, because the
    // staged request has no durable Prepare and nothing would reopen admission.
    let _duplicate = store.commit_topology_transition(&request, &proof).await;
    assert_admission_stays_open(
        store,
        Duration::from_millis(250),
        "a duplicate completed commit closed application admission while the next request was only staged",
    )
    .await;
    assert_eq!(
        store.topology_transition_status(&next).await,
        Ok(None),
        "the next request has no durable Prepare"
    );

    store
        .unstage_topology_transition_peers(&next)
        .await
        .expect("withdraw the unprepared next request");
    wait_completed_and_admitted(&fleet.stores, &request, &expanded, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "post-duplicate-commit").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commit_of_aborted_request_keeps_predecessor_admission() {
    let expanded = [0, 1, 2, 3, 4];
    let current = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xB6);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &expanded).await;
    fleet.abort(&request, &current).await;
    wait_aborted_and_admitted(&fleet.stores, &request, &current, &[3, 4]).await;

    // A caller that still holds the learners-ready proof commits too late.
    for index in current {
        assert_eq!(
            fleet.stores[index]
                .commit_topology_transition(&request, &proof)
                .await,
            Err(SessionTopologyTransitionError::IdempotencyConflict),
            "node {index} accepted a commit of the aborted request"
        );
        assert!(
            fleet.stores[index].status().admitted,
            "a late commit of the aborted request closed predecessor admission on node {index}"
        );
    }
    wait_aborted_and_admitted(&fleet.stores, &request, &current, &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &current, "late-commit-after-abort")
        .await;
}

/// Complete `request`, then finalize it on `member` through an exact resume
/// while that member's reconciler is held before its operation gate.
#[cfg(feature = "test-control")]
async fn complete_and_resume_on_held_member(
    fleet: &DynamicFleet,
    request: &SessionTopologyTransitionRequest,
    proof: &SessionTopologyLearnersReadyAdmissionProof,
    desired: &[usize],
    member: usize,
    deadline: tokio::time::Instant,
) {
    let caller = fleet.commit(request, proof, desired).await;
    if caller == member {
        // The member coordinated the commit and already finalized itself.
        return;
    }
    wait_for_completed_staged_transition_for_test(&fleet.stores[member], request, deadline)
        .await
        .expect("held member durably applied completion with staging retained");
    let resumed = fleet.stores[member]
        .commit_topology_transition(request, proof)
        .await
        .expect("exact completed-request resume finalizes the held member");
    assert_eq!(resumed.phase(), SessionTopologyTransitionPhase::Completed);
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_reconciliation_cannot_close_admission_after_a_later_transition() {
    let expanded = [0, 1, 2, 3, 4];
    let contracted = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let expand = fleet.transition_request(1, &expanded, 0xB7);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    let leader = fleet.wait_transition_caller(&contracted).await;
    // A retained voter that stays a member through both transitions.
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");

    // The real reconciler captures the staged request, then stops before its
    // operation gate.
    let reconciliation = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the real reconciler before its operation gate");
    let deadline = reconciliation
        .entered
        .await
        .expect("reconciler captured the staged request");

    complete_and_resume_on_held_member(&fleet, &expand, &expand_proof, &expanded, target, deadline)
        .await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    // A second transition completes while the first request's pass still waits.
    let contract = fleet.transition_request(2, &contracted, 0xB8);
    fleet.stage_on_all(&contract);
    let contract_proof = fleet.prepare(&contract, &contracted).await;
    complete_and_resume_on_held_member(
        &fleet,
        &contract,
        &contract_proof,
        &contracted,
        target,
        deadline,
    )
    .await;
    wait_completed_and_admitted(&fleet.stores, &contract, &contracted, &[3, 4]).await;
    let before = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission before the stale pass resumes");
    assert!(before.admitted_latch && before.current_request && !before.staged);
    assert!(
        tokio::time::Instant::now() < deadline,
        "the stale pass must resume inside its own deadline"
    );

    reconciliation
        .release
        .send(())
        .expect("resume the same stale reconciliation");
    // The pass either polls the admission gate or returns without one; both
    // happen after the point where it would have closed admission.
    let first_poll = reconciliation.first_poll.await;
    let after = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission after the stale pass");
    eprintln!(
        "stale_reconciliation later_transition first_admission_poll={first_poll:?} latch={}",
        after.admitted_latch
    );
    assert!(
        after.admitted_latch,
        "a stale reconciliation of a superseded request closed a completed member's admission"
    );
    assert_admission_stays_open(
        &fleet.stores[target],
        Duration::from_millis(250),
        "a stale reconciliation left a completed member without application admission",
    )
    .await;
    assert_eq!(
        topology_admission_state_for_test(&fleet.stores[target], &contract)
            .expect("target admission readback"),
        before
    );
    prove_read_write_on_every_active_store(&fleet.stores, &contracted, "post-stale-reconcile")
        .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_reconciliation_cannot_reopen_admission_while_successor_is_in_flight() {
    let expanded = [0, 1, 2, 3, 4];
    let contracted = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let expand = fleet.transition_request(1, &expanded, 0xB9);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    let leader = fleet.wait_transition_caller(&contracted).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");

    let stale = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the real reconciler before its operation gate");
    let deadline = stale
        .entered
        .await
        .expect("reconciler captured the first request");
    complete_and_resume_on_held_member(&fleet, &expand, &expand_proof, &expanded, target, deadline)
        .await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    // The successor is a pure removal: until joint membership its durable
    // voter set is still the first request's desired uniform set.
    let contract = fleet.transition_request(2, &contracted, 0xBA);
    fleet.stage_on_all(&contract);
    let contract_proof = fleet.prepare(&contract, &contracted).await;
    // The coordinator needs only a quorum of learner acknowledgments. Deliver
    // the successor's barrier to the target explicitly so its fence is certain.
    wait_for_applied_learner_marker_for_test(&fleet.stores[target], &contract, deadline)
        .await
        .expect("target durably applied the successor's Prepare and learner marker");
    assert!(
        replay_applied_learner_barrier_for_test(
            &fleet.stores[target],
            &contract,
            fleet.network.node_ids[leader],
        )
        .await
        .expect("replay the successor's durable learner marker"),
        "the staged target acknowledges the successor's learner barrier"
    );
    let fenced = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission after the successor's learner barrier");
    assert!(
        fenced.staged && !fenced.admitted_latch,
        "the successor's learner barrier fenced the target: {fenced:?}"
    );

    // Hold the next pass too, so the stale pass's effect is observed alone.
    let next = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the pass that follows the stale one");
    assert!(
        tokio::time::Instant::now() < deadline,
        "the stale pass must resume inside its own deadline"
    );
    stale
        .release
        .send(())
        .expect("resume the stale reconciliation of the completed request");
    next.entered
        .await
        .expect("the stale pass returned and the successor's pass began");
    let after = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission after the stale pass");
    assert!(
        after.staged && !after.admitted_latch,
        "a stale reconciliation of the completed request reopened admission while its successor was in flight: {after:?}"
    );
    // The successor was staged before the stale pass checked, so that pass
    // ended at its staging check: it never contended for the admission gate
    // that the successor's barriers need.
    assert!(
        stale.first_poll.await.is_err(),
        "a pass for a superseded request contended for the admission gate"
    );

    next.release
        .send(())
        .expect("resume the successor's own reconciliation");
    fleet.commit(&contract, &contract_proof, &contracted).await;
    wait_completed_and_admitted(&fleet.stores, &contract, &contracted, &[3, 4]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &contracted, "post-stale-reopen").await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_reconciliation_cannot_reopen_admission_for_successor_staged_after_its_check() {
    let expanded = [0, 1, 2, 3, 4];
    let contracted = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let expand = fleet.transition_request(1, &expanded, 0xBE);
    fleet.provision_expansion(&expand).await;
    let expand_proof = fleet.prepare(&expand, &expanded).await;
    let leader = fleet.wait_transition_caller(&contracted).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");

    let stale = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the real reconciler before its operation gate");
    let deadline = stale
        .entered
        .await
        .expect("reconciler captured the first request");
    complete_and_resume_on_held_member(&fleet, &expand, &expand_proof, &expanded, target, deadline)
        .await;
    wait_completed_and_admitted(&fleet.stores, &expand, &expanded, &[]).await;

    // Let the stale pass take the operation gate and check staging while no
    // successor exists, then hold it before its admission-gate wait.
    let (checked, release_checked) =
        pause_next_reconciliation_after_staging_check_for_test(&fleet.stores[target])
            .expect("hold the stale pass after its staging check");
    stale
        .release
        .send(())
        .expect("resume the stale pass through its staging check");
    tokio::time::timeout_at(deadline, checked)
        .await
        .expect("the stale pass reaches its staging check before its deadline")
        .expect("the stale pass saw no staged request");

    // Staging is synchronous and needs neither gate, and incoming barriers
    // need only the admission gate, so a pure-removal successor can be staged,
    // prepared elsewhere, and fence this member while the stale pass is held.
    let contract = fleet.transition_request(2, &contracted, 0xBF);
    fleet.stage_on_all(&contract);
    let contract_proof = fleet.prepare(&contract, &contracted).await;
    wait_for_applied_learner_marker_for_test(&fleet.stores[target], &contract, deadline)
        .await
        .expect("target durably applied the successor's Prepare and learner marker");
    assert!(
        replay_applied_learner_barrier_for_test(
            &fleet.stores[target],
            &contract,
            fleet.network.node_ids[leader],
        )
        .await
        .expect("replay the successor's durable learner marker"),
        "the staged target acknowledges the successor's learner barrier"
    );
    let fenced = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission after the successor's learner barrier");
    assert!(
        fenced.staged && !fenced.admitted_latch,
        "the successor's learner barrier fenced the target: {fenced:?}"
    );

    // Hold the next pass too, so the stale pass's effect is observed alone.
    let next = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the pass that follows the stale one");
    assert!(
        tokio::time::Instant::now() < deadline,
        "the stale pass must resume inside its own deadline"
    );
    release_checked
        .send(())
        .expect("resume the stale pass after the successor fenced the target");
    tokio::time::timeout_at(deadline, next.entered)
        .await
        .expect("the stale pass returns before its deadline")
        .expect("the stale pass returned and the successor's pass began");
    let after = topology_admission_state_for_test(&fleet.stores[target], &contract)
        .expect("target admission after the stale pass");
    assert!(
        after.staged && !after.admitted_latch,
        "a stale reconciliation reopened admission for a successor staged after its check: {after:?}"
    );

    next.release
        .send(())
        .expect("resume the successor's own reconciliation");
    fleet.commit(&contract, &contract_proof, &contracted).await;
    wait_completed_and_admitted(&fleet.stores, &contract, &contracted, &[3, 4]).await;
    prove_read_write_on_every_active_store(
        &fleet.stores,
        &contracted,
        "post-stale-reopen-after-check",
    )
    .await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_reconciliation_cannot_fence_member_that_unstaged_before_prepare() {
    let expanded = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xBB);
    fleet.provision_expansion(&request).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower whose absence keeps both quorums");

    // The reconciler captures the staged request, then the member withdraws
    // that staging before any durable Prepare exists.
    let stale = pause_next_staged_reconciliation_for_test(&fleet.stores[target])
        .expect("hold the real reconciler before its operation gate");
    let deadline = stale
        .entered
        .await
        .expect("reconciler captured the staged request");
    fleet.stores[target]
        .unstage_topology_transition_peers(&request)
        .await
        .expect("withdraw exact unprepared staging");

    // Prepare applies through the remaining current quorum. The unstaged
    // member answers its barriers NotReady and keeps predecessor admission.
    let proof = fleet.prepare(&request, &expanded).await;
    wait_for_applied_learner_marker_for_test(&fleet.stores[target], &request, deadline)
        .await
        .expect("target durably applied Prepare and the learner marker");
    let before = topology_admission_state_for_test(&fleet.stores[target], &request)
        .expect("unstaged target admission before the stale pass resumes");
    assert!(
        !before.staged && before.admitted_latch,
        "an unstaged member keeps predecessor admission: {before:?}"
    );

    stale
        .release
        .send(())
        .expect("resume the stale reconciliation");
    // The pass either polls the admission gate or returns without one; both
    // happen after the point where it would have closed admission.
    let first_poll = stale.first_poll.await;
    let after = topology_admission_state_for_test(&fleet.stores[target], &request)
        .expect("unstaged target admission after the stale pass");
    eprintln!(
        "stale_reconciliation unstaged_member first_admission_poll={first_poll:?} latch={}",
        after.admitted_latch
    );
    assert!(
        after.admitted_latch && !after.staged,
        "a stale reconciliation fenced a member that no longer stages the request: {after:?}"
    );
    assert_admission_stays_open(
        &fleet.stores[target],
        Duration::from_millis(250),
        "a stale reconciliation left an unstaged member without application admission",
    )
    .await;

    // Exact restaging rejoins the transition, which then completes normally.
    fleet.stores[target]
        .stage_topology_transition_peers(
            &request,
            fleet.network.peers_for_request(target, &request),
        )
        .expect("exact restage after Prepare");
    fleet.commit(&request, &proof, &expanded).await;
    wait_completed_and_admitted(&fleet.stores, &request, &expanded, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "post-unstaged-member").await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_abort_finish_owns_admission_gate_against_incoming_barrier() {
    let expanded = [0, 1, 2, 3, 4];
    let current = [0, 1, 2];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xBC);
    fleet.provision_expansion(&request).await;
    let _proof = fleet.prepare(&request, &expanded).await;
    let leader = fleet.wait_transition_caller(&current).await;
    let target = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");
    // Hold the target's real local abort finish inside its transport callback.
    let (callback_entered, callback_release) = fleet.transports[target].pause_abort_callback();

    let abort = fleet.abort(&request, &current);
    let gate = async {
        tokio::time::timeout(TEST_DEADLINE, callback_entered)
            .await
            .expect("target reaches its local abort finish")
            .expect("target's proof-validating abort callback entered");
        let held = topology_admission_state_for_test(&fleet.stores[target], &request)
            .expect("target admission while its abort finish is held");
        assert!(
            held.staged && !held.admitted_latch,
            "the held abort finish still owns staging and has not restored admission: {held:?}"
        );

        let (observed, first_poll) = tokio::sync::oneshot::channel();
        let mut incoming = {
            let store = fleet.stores[target].clone();
            let request = request.clone();
            let sender = fleet.network.node_ids[leader];
            tokio::spawn(async move {
                replay_learner_barrier_with_gate_probe_for_test(&store, &request, sender, observed)
                    .await
            })
        };
        let first_poll = tokio::select! {
            biased;
            result = first_poll => result.expect("incoming barrier reached the real admission gate"),
            result = &mut incoming => panic!("incoming barrier returned before gate observation: {result:?}"),
        };
        assert_eq!(
            first_poll,
            LocalAdmissionGatePollForTest::Pending,
            "the local abort finish must own the admission gate through its transport callback"
        );
        callback_release
            .send(())
            .expect("release the same real abort callback");
        let ready = incoming
            .await
            .expect("incoming barrier task")
            .expect("durable learner marker of the aborted request");
        assert!(
            !ready,
            "the abort finish consumed staging before the waiting barrier revalidated it"
        );
    };
    tokio::join!(abort, gate);

    wait_aborted_and_admitted(&fleet.stores, &request, &current, &[3, 4]).await;
    let after = topology_admission_state_for_test(&fleet.stores[target], &request)
        .expect("target admission after its abort finish");
    assert!(
        after.admitted_latch && !after.staged,
        "an incoming barrier re-fenced the restored predecessor: {after:?}"
    );
    prove_read_write_on_every_active_store(&fleet.stores, &current, "post-abort-finish-gate").await;
}

#[cfg(feature = "test-control")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coordinator_finalization_owns_admission_gate_against_incoming_voting() {
    let expanded = [0, 1, 2, 3, 4];
    let mut fleet = DynamicFleet::start_three().await;
    let request = fleet.transition_request(1, &expanded, 0xBD);
    fleet.provision_expansion(&request).await;
    let proof = fleet.prepare(&request, &expanded).await;
    let leader = fleet.wait_transition_caller(&[0, 1, 2]).await;
    let follower = (0..INITIAL_MEMBER_COUNT)
        .find(|index| *index != leader)
        .expect("retained follower");

    // Hold the coordinator's own commit inside its finalization callback.
    let transport = Arc::clone(&fleet.transports[leader]);
    transport.block_next_finalization();
    let mut commit = {
        let store = fleet.stores[leader].clone();
        let request = request.clone();
        let proof = proof.clone();
        tokio::spawn(async move { store.commit_topology_transition(&request, &proof).await })
    };
    tokio::time::timeout(TEST_DEADLINE, async {
        tokio::select! {
            () = transport.wait_for_blocked_finalization() => {}
            result = &mut commit => panic!("coordinator commit returned before its finalization callback: {result:?}"),
        }
    })
    .await
    .expect("coordinator reaches its finalization callback");
    let held = topology_admission_state_for_test(&fleet.stores[leader], &request)
        .expect("coordinator admission while its finalization is held");
    assert!(
        held.staged && !held.current_request && !held.admitted_latch,
        "the held finalization still owns staging: {held:?}"
    );

    let (observed, first_poll) = tokio::sync::oneshot::channel();
    let mut incoming = {
        let store = fleet.stores[leader].clone();
        let request = request.clone();
        let sender = fleet.network.node_ids[follower];
        tokio::spawn(async move {
            replay_joint_voting_barrier_with_gate_probe_for_test(&store, &request, sender, observed)
                .await
        })
    };
    let first_poll = tokio::select! {
        biased;
        result = first_poll => result.expect("incoming voting barrier reached the real admission gate"),
        result = &mut incoming => panic!("incoming voting barrier returned before gate observation: {result:?}"),
    };
    assert_eq!(
        first_poll,
        LocalAdmissionGatePollForTest::Pending,
        "the coordinator's finalization callback must own the admission gate"
    );

    transport.release_finalization();
    let ready = incoming.await.expect("incoming voting barrier task");
    assert!(
        !ready,
        "a coordinator that has not readmitted itself acknowledged voting"
    );
    let status = tokio::time::timeout(TEST_DEADLINE, commit)
        .await
        .expect("coordinator commit terminates")
        .expect("coordinator commit task")
        .expect("coordinator completes after its finalization");
    assert_eq!(status.phase(), SessionTopologyTransitionPhase::Completed);
    wait_completed_and_admitted(&fleet.stores, &request, &expanded, &[]).await;
    prove_read_write_on_every_active_store(&fleet.stores, &expanded, "post-finalization-gate")
        .await;
}

async fn wait_ready(stores: &[ConsensusSessionStore], active: &[usize]) {
    wait_ready_labeled(stores, active, "active-membership").await;
}

async fn wait_ready_labeled(
    stores: &[ConsensusSessionStore],
    active: &[usize],
    stage: &'static str,
) {
    let ready = tokio::time::timeout(TEST_DEADLINE, async {
        loop {
            let reports = join_all(
                active
                    .iter()
                    .map(|index| stores[*index].probe_durable_readiness()),
            )
            .await;
            if reports.iter().all(|report| report.is_ready()) {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await;
    if ready.is_err() {
        let reports = join_all(
            active
                .iter()
                .map(|index| stores[*index].probe_durable_readiness()),
        )
        .await;
        let diagnostics = reports
            .iter()
            .map(|report| {
                let progress = report.recovery_progress();
                (
                    report.reason_code(),
                    progress.reason_code(),
                    progress.local_log_index(),
                    progress.local_applied_index(),
                    progress.snapshot_index(),
                    progress.purged_index(),
                )
            })
            .collect::<Vec<_>>();
        panic!("{stage} durable readiness timed out: {diagnostics:?}");
    }
}

async fn wait_application_authority_fenced(stores: &[ConsensusSessionStore]) {
    tokio::time::timeout(TEST_DEADLINE, async {
        loop {
            if stores.iter().all(|store| !store.status().admitted) {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .expect("all members fence application authority before joint consensus");
}

async fn wait_completed_and_admitted(
    stores: &[ConsensusSessionStore],
    request: &SessionTopologyTransitionRequest,
    active: &[usize],
    removed: &[usize],
) {
    let converged = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let statuses = join_all(
                active
                    .iter()
                    .map(|index| stores[*index].topology_transition_status(request)),
            )
            .await;
            let completed = statuses.iter().all(|status| {
                status
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .is_some_and(|status| {
                        status.phase() == SessionTopologyTransitionPhase::Completed
                    })
            });
            let active_admitted = active.iter().all(|index| stores[*index].status().admitted);
            let removed_fenced = removed
                .iter()
                .all(|index| !stores[*index].status().admitted);
            if completed && active_admitted && removed_fenced {
                break;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await;
    if converged.is_err() {
        #[cfg(feature = "test-control")]
        {
            let failure_observed_at = Instant::now();
            // Openraft metrics only. Collect all passive samples before the
            // later awaited durable-status diagnostics; they are not atomic
            // with those reads or with the public consensus snapshots.
            let observations = stores
                .iter()
                .enumerate()
                .map(|(index, store)| {
                    let started = Instant::now();
                    let progress = consensus_local_durable_progress_for_test(store);
                    (index, started, Instant::now(), progress)
                })
                .collect::<Vec<_>>();
            for (index, started, finished, progress) in observations {
                eprintln!(
                    "dynamic_membership stage=uniform_completion_timeout slot={index} failure_observed_monotonic={failure_observed_at:?} sample_started_monotonic={started:?} sample_finished_monotonic={finished:?} openraft_metrics={progress:?}"
                );
            }
        }
        for (index, store) in stores.iter().enumerate() {
            eprintln!(
                "node {index}: transition={:?}, consensus={:?}",
                store.topology_transition_status(request).await,
                store.status()
            );
        }
        panic!("uniform membership and admission did not converge");
    }
    wait_ready(stores, active).await;
}

async fn wait_aborted_and_admitted(
    stores: &[ConsensusSessionStore],
    request: &SessionTopologyTransitionRequest,
    active: &[usize],
    candidates: &[usize],
) {
    tokio::time::timeout(TEST_DEADLINE, async {
        loop {
            let statuses = join_all(
                active
                    .iter()
                    .map(|index| stores[*index].topology_transition_status(request)),
            )
            .await;
            let aborted = statuses.iter().all(|status| {
                status
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .is_some_and(|status| status.phase() == SessionTopologyTransitionPhase::Aborted)
            });
            let active_admitted = active.iter().all(|index| stores[*index].status().admitted);
            let candidates_fenced = candidates
                .iter()
                .all(|index| !stores[*index].status().admitted);
            if aborted && active_admitted && candidates_fenced {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .expect("aborted topology restores only predecessor authority");
    wait_ready(stores, active).await;
}

async fn prove_read_write_on_every_active_store(
    stores: &[ConsensusSessionStore],
    active: &[usize],
    label: &str,
) {
    for (position, actor) in active.iter().copied().enumerate() {
        let key = session_key(format!("{label}-{actor}").as_bytes());
        let lease = stores[actor]
            .acquire(
                &key,
                owner(format!("{label}-owner-{actor}")),
                Duration::from_secs(30),
            )
            .await
            .expect("acquire through active member");
        let record = sealed_record(key.clone(), &lease, label.as_bytes());
        let writer = active[(position + 1) % active.len()];
        assert_eq!(
            stores[writer]
                .compare_and_set(CompareAndSet {
                    key: key.clone(),
                    lease,
                    expected_generation: None,
                    new_record: record.clone(),
                })
                .await
                .expect("CAS through active member"),
            CompareAndSetResult::Success
        );
        let reads = join_all(active.iter().map(|index| stores[*index].get(&key))).await;
        for read in reads {
            assert_eq!(
                read.expect("read through active member"),
                Some(record.clone())
            );
        }
    }
}

fn replica_id(index: usize) -> ReplicaId {
    ReplicaId::new(format!("dynamic-member-{index}")).expect("replica ID")
}

fn member(index: usize) -> QuorumReplicaDescriptor {
    QuorumReplicaDescriptor::new(
        replica_id(index),
        ReplicaEndpoint::new(format!("dynamic-member-{index}.invalid"), 7443)
            .expect("replica endpoint"),
        ReplicaTlsIdentity::new(format!("spiffe://test/session/dynamic/{index}"))
            .expect("TLS identity"),
        ReplicaFailureDomain::new(format!("dynamic-zone-{index}")).expect("failure domain"),
        ReplicaBackingIdentity::new(format!("dynamic-disk-{index}")).expect("backing identity"),
    )
}

fn consensus_identity(
    members: &[QuorumReplicaDescriptor],
    cluster_id: ConsensusClusterId,
    epoch: u64,
) -> ConsensusIdentity {
    consensus_identity_with_roster_attestation_trust_root(members, cluster_id, epoch, None)
}

fn consensus_identity_with_roster_attestation_trust_root(
    members: &[QuorumReplicaDescriptor],
    cluster_id: ConsensusClusterId,
    epoch: u64,
    roster_attestation_trust_root: Option<&RosterAttestationTrustRootV1>,
) -> ConsensusIdentity {
    let epoch = ConsensusConfigurationEpoch::new(epoch).expect("configuration epoch");
    let fingerprints = members
        .iter()
        .map(QuorumReplicaDescriptor::configuration_fingerprint)
        .collect::<Vec<_>>();
    opc_session_store::topology::derive_durable_quorum_consensus_identity_with_roster_attestation_root(
        cluster_id,
        epoch,
        &fingerprints,
        roster_attestation_trust_root,
    )
}

fn v2_transition_request(label: &[u8], nonce: u8) -> FencedTransitionV2Request {
    let key = session_key(label);
    let owner = owner(format!("v2-topology-owner-{nonce}"));
    let lease = FencedTransitionLease::acquire(
        key.clone(),
        owner.clone(),
        FenceToken::new(0),
        Duration::from_secs(30),
    )
    .expect("valid V2 acquire lease");
    let fence = lease.committed_fence().expect("V2 acquire fence");
    let mut record = StoredSessionRecord {
        key,
        generation: Generation::new(1),
        owner,
        fence,
        state_class: StateClass::AuthoritativeSession,
        state_type: StateType::from_static("dynamic-membership-v2-profile-proof"),
        expires_at: None,
        payload: EncryptedSessionPayload::new([]),
    };
    let key_id = KeyId::new("synthetic-dynamic-membership-v2-key").expect("key ID");
    let aad = EnvelopeAad::session(
        record.key.tenant.clone(),
        1,
        SessionAad::new(
            record.key.nf_kind.as_str(),
            "dynamic-membership-v2-session-digest",
            record.state_type.as_str(),
            record.generation.get(),
            record.fence.get(),
            "dynamic-membership-test-backend",
        )
        .expect("session AAD"),
    );
    let envelope = CryptoEnvelopeV1 {
        algorithm: AeadAlgorithm::Aes256GcmSiv,
        key_id: key_id.clone(),
        nonce: vec![0x63; AES_256_GCM_SIV_NONCE_LEN],
        aad: serialize_bound_aad(&aad, &key_id).expect("bound AAD"),
        ciphertext_and_tag: vec![0xB6; AEAD_TAG_LEN],
    }
    .encode()
    .expect("test envelope");
    record.payload = EncryptedSessionPayload::try_envelope(envelope).expect("valid envelope");
    FencedTransitionV2Request::new(
        FencedTransitionV2HistoryEpoch::new(1).expect("initial V2 history epoch"),
        FencedTransitionV2CallerNonce::from_bytes([nonce; 16]),
        lease,
        FencedTransitionMutation::create(record),
    )
    .expect("self-authenticating V2 request")
}

fn session_key(label: &[u8]) -> SessionKey {
    SessionKey {
        tenant: TenantId::new("dynamic-membership-test").expect("tenant"),
        nf_kind: NetworkFunctionKind::from_static("smf"),
        key_type: SessionKeyType::PduSession,
        stable_id: Bytes::copy_from_slice(label)
            .try_into()
            .expect("bounded stable ID"),
    }
}

#[cfg(feature = "test-control")]
async fn advance_consensus_past_snapshot_retention_for_test(store: &ConsensusSessionStore) {
    let key = session_key(b"roster-mixed-snapshot-gap");
    let mut lease = store
        .acquire(
            &key,
            owner("roster-mixed-snapshot-gap-owner".to_owned()),
            Duration::from_secs(60),
        )
        .await
        .expect("acquire unrelated snapshot-gap lease");
    for _ in 0..=DURABLE_OPENRAFT_PROFILE.retained_logs {
        lease = store
            .renew(&lease, Duration::from_secs(60))
            .await
            .expect("advance unrelated snapshot-gap lease");
    }
    store
        .release(lease)
        .await
        .expect("release unrelated snapshot-gap lease");
}

fn owner(label: String) -> OwnerId {
    OwnerId::new(label).expect("owner")
}

fn sealed_record(
    key: SessionKey,
    lease: &opc_session_store::LeaseGuard,
    payload: &[u8],
) -> StoredSessionRecord {
    let mut record = StoredSessionRecord {
        key,
        generation: Generation::new(1),
        owner: lease.owner().clone(),
        fence: lease.fence(),
        state_class: StateClass::AuthoritativeSession,
        state_type: StateType::from_static("dynamic-membership-proof"),
        expires_at: None,
        payload: EncryptedSessionPayload::new([]),
    };
    let key_id = KeyId::new("synthetic-dynamic-membership-key").expect("key ID");
    let aad = EnvelopeAad::session(
        record.key.tenant.clone(),
        1,
        SessionAad::new(
            record.key.nf_kind.as_str(),
            "dynamic-membership-session-digest",
            record.state_type.as_str(),
            record.generation.get(),
            record.fence.get(),
            "dynamic-membership-test-backend",
        )
        .expect("session AAD"),
    );
    let mut ciphertext_and_tag = payload.to_vec();
    ciphertext_and_tag.extend_from_slice(&[0xA5; AEAD_TAG_LEN]);
    let envelope = CryptoEnvelopeV1 {
        algorithm: AeadAlgorithm::Aes256GcmSiv,
        key_id: key_id.clone(),
        nonce: vec![0x42; AES_256_GCM_SIV_NONCE_LEN],
        aad: serialize_bound_aad(&aad, &key_id).expect("bound AAD"),
        ciphertext_and_tag,
    }
    .encode()
    .expect("test envelope");
    record.payload = EncryptedSessionPayload::try_envelope(envelope).expect("valid envelope");
    record
}

fn take_one(counter: &AtomicUsize) -> bool {
    let mut remaining = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = remaining.checked_sub(1) else {
            return false;
        };
        match counter.compare_exchange_weak(remaining, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => remaining = observed,
        }
    }
}

#[path = "dynamic_membership/scope_authority.rs"]
mod scope_authority;
