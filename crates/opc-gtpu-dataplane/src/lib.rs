//! Safe Linux GTP-U dataplane backend model for OpenPacketCore.
//!
//! This crate provides a backend trait for GTP-U dataplane device and
//! PDP-context lifecycle operations, a deterministic mock backend for tests,
//! an unsupported-platform backend, a Linux `gtp`-netdevice kernel adapter, an
//! eBPF tc datapath adapter for access-gateway (uplink-capable) roles, and
//! redaction-safe error types. It deliberately does not implement the
//! GTP-C/PFCP control plane, route steering, XFRM policy, namespace
//! management, or deployment policy; GTP-U packet handling itself lives in
//! the committed eBPF datapath object and `opc-gtpu-ebpf-common`.
//! The experimental [`n3`] module adds software G-PDU/PSC packet helpers and
//! directional intent types; all shipped backends report N3 forwarding as
//! unavailable, independently of those packet helpers.
//!
//! The additive reconciliation contract provides typed lookup by local TEID or
//! uplink identity, dual-selector classified install, and capability-gated
//! exact removal. Existing backend implementations inherit fail-closed
//! unsupported defaults. The eBPF adapter proves complete pinned-map state and
//! held mutation authority; the Linux adapter provides strict double-read
//! `GETPDP` inspection and, once a durable recovery root is bound, exact
//! restart-recovery authority: a cross-process per-device lease plus the
//! authoritative dual-axis readback that together compensate for the kernel's
//! missing compare-delete primitive. A distinct live-writer authority removes
//! one exact PDP context while the cooperating writer remains live for
//! same-process session replacement, without weakening the strict
//! prior-writer-stopped restart contract. Linux callers acquire an affine,
//! opaque `PdpLiveWriterProof` through
//! `GtpuDataplaneBackend::acquire_pdp_live_writer_proof`; the proof binds the
//! exact configured recovery root and current network-namespace identity and
//! is consumed by the removal request. It cannot be cloned or statically
//! constructed, and a wrong-root or wrong-namespace proof is rejected before
//! any netlink access. A separate identity-bearing,
//! mutation-free retained-device acquisition classifies a durable Linux
//! kernel-GTP device record after process loss — exact retained identity,
//! authoritative absence, conflicting replacement identity, structural
//! repair, or retryable authority unavailability — without reading,
//! installing, or deleting any PDP context.
//! Linux readiness and classified-install capability recognize an already
//! owned IPv4 UDP/2152 socket after rechecking the current namespace and live
//! device identity. Userspace sockets may bind any IPv4 address; recoverable
//! kernel sockets still require wildcard IPv4 and the verified v2 incarnation.
//! Exact retained-device acquisition can establish this ownership after restart;
//! name-only resolution and PDP cleanup APIs do not implicitly acquire it.
//! Kernel ownership records are scoped by namespace and interface index without
//! replacing held userspace sockets. Probes and synchronous capability getters
//! wait behind in-flight device and PDP operations.
//!
//! A separate maintenance-only drained-v2 teardown accepts an explicit typed
//! drain attestation, proves the complete frozen legacy program/map identity,
//! and retains durable identity evidence until partial hook/pin cleanup is
//! complete. Normal startup and adoption continue to reject endpoint-unbound
//! v2 state.
//!
//! Current-schema eBPF graphs orphaned after process and interface-namespace
//! loss have a separate typed recovery boundary. It leases the stable
//! canonical pin namespace independently of ifindex, validates the exact
//! current map and program graph, rejects live or foreign references, and
//! requires explicit prior-writer and populated-state drain attestations.
//! Durable proof-last cleanup is idempotently retryable; product code never
//! receives raw pin-deletion authority.
//!
//! Unmarked inner IPv4 TFT fragments use bounded affinity established by a
//! complete first fragment. [`TftUplinkFragmentSnapshot`] binds a canonical
//! classifier to its owner and publication generations; retain one
//! [`TftUplinkFragmentTable`] per attachment across publication changes and
//! removal. Its selected mark still requires the ordinary exact bearer/F-TEID
//! authority lookup. The packet-only [`TftUplinkClassifier::classify`] method
//! continues to reject fragments.
//!
//! Raw Linux netlink and socket syscalls stay in [`opc_linux_gtpu_sys`]; this
//! crate is safe Rust and never performs `unsafe` operations.
//!
//! Canonical backend persistence formats are internal. An ordinary caller
//! cannot mint selector adapter capabilities from arbitrary stored bytes.
//!
//! ```compile_fail
//! use opc_gtpu_dataplane::selector_adapter_codec::GtpuSelectorAdapterBinding;
//! let _ = GtpuSelectorAdapterBinding::decode(&[1_u8; 145]);
//! ```
//! ```compile_fail
//! use opc_gtpu_dataplane::selector_adapter_codec::GtpuSelectorAdapterTerminalCapsule;
//! let _ = GtpuSelectorAdapterTerminalCapsule::decode(&[1_u8; 110]);
//! ```
//! ```compile_fail
//! use opc_gtpu_dataplane::selector_adapter_codec::GtpuSelectorAdapterOperationStamp;
//! let _ = GtpuSelectorAdapterOperationStamp::decode(&[1_u8; 208]);
//! ```
//!

#![forbid(unsafe_code)]

#[cfg(all(test, target_os = "linux"))]
#[path = "../../opc-local-kernel-lifecycle/tests/support/quorum.rs"]
mod local_scope_quorum;

pub mod backend;
pub mod control_port;
pub mod ebpf;
pub mod error;
pub mod icmp;
pub mod injection;
mod inner_fragment;
pub mod linux;
pub mod mock;
pub mod model;
pub mod n3;
pub mod reassembly;
mod selector_adapter_codec;
pub mod selector_namespace;
mod selector_namespace_v2;
pub mod testkit;
pub mod tft_classifier;
pub mod traffic_observation;
pub mod unsupported;

pub use backend::{
    GtpuDataplaneBackend, GtpuSessionSelectorInstallRecovery, GtpuSessionSelectorInstallResume,
    GtpuSessionSelectorRetiringRecovery, GtpuSessionSelectorRetiringResume,
};
pub use ebpf::{
    historical_ebpf_recovery_compatibility_kat, probe_committed_classifier_load,
    ClassifierLoadBlocker, ClassifierLoadCapability, EbpfGtpuDatapathCounters,
    EbpfGtpuDatapathSnapshot, EbpfGtpuDataplaneBackend, EbpfGtpuDataplaneBackendConfig,
    EbpfLocalGraph, EbpfManagedDeviceIdentity, EbpfManagedDeviceInventory,
    EbpfManagedDeviceInventoryCompleteness, EbpfStrictWorkloadResetReport, EbpfWorkloadScope,
    ScopedGtpuReceipt, ATTACHMENT_BELOW_STACKED_DEVICE, ATTACHMENT_IN_NAMESPACE_WITH_HSR_DEVICE,
    ATTACHMENT_ON_ENSLAVED_INTERFACE, DEFAULT_BPFFS_PIN_ROOT, DEFAULT_TC_PRIORITY,
    MAX_EBPF_MANAGED_DEVICE_IDENTITIES,
};
pub use error::{GtpuError, ProgramLoadRefusal};
pub use icmp::{build_icmpv4_packet_too_big, build_icmpv6_packet_too_big};
pub use injection::{
    GtpuDownlinkInjection, GtpuDownlinkInjectionCounters, GtpuDownlinkInjectionError,
    GtpuDownlinkInjectionPort, GtpuDownlinkInjector, GtpuDownlinkSendFailure,
};
pub use linux::{LinuxGtpuDataplaneBackend, LinuxGtpuDataplaneBackendConfig};
pub use mock::{
    MockGtpuDataplaneBackend, MockOperation, MockPdpContextFault,
    MockPdpContextReconciliationOperation, MockSentControlDatagram,
};
pub use model::{
    CreateGtpDeviceEndpointSetRequest, CreateGtpDeviceRequest, CurrentEbpfGraphDrainProof,
    CurrentEbpfGraphRecoveryAuthority, CurrentEbpfGraphRecoveryAuthorityBinding,
    CurrentEbpfGraphRecoveryAuthorityCurrentness, CurrentEbpfGraphRecoveryAuthorityError,
    CurrentEbpfGraphRecoveryAuthorizedRequest, CurrentEbpfGraphRecoveryCommitment,
    CurrentEbpfGraphRecoveryCurrentnessGuard, CurrentEbpfGraphRecoveryHostCommitments,
    CurrentEbpfGraphRecoveryIntent, CurrentEbpfGraphRecoveryOperationId,
    CurrentEbpfGraphRecoveryOutcome, CurrentEbpfGraphRecoveryProgress,
    CurrentEbpfGraphRecoveryReceipt, CurrentEbpfGraphRecoveryRefusal,
    CurrentEbpfGraphRecoveryRequest, CurrentEbpfGraphRecoverySuccessorAdmissionOutcome,
    CurrentEbpfGraphRecoverySuccessorAdmissionRequest,
    CurrentEbpfGraphRecoverySuccessorInspectionOutcome,
    CurrentEbpfGraphRecoverySuccessorInspectionRequest, CurrentEbpfGraphRecoverySuccessorReceipt,
    CurrentEbpfGraphRecoverySuccessorTarget, CurrentEbpfGraphRecoveryTerminalAdmissionOutcome,
    CurrentEbpfGraphRecoveryTerminalAdmissionRequest, CurrentEbpfGraphRecoveryTerminalAdoption,
    CurrentEbpfGraphRecoveryTerminalInspectionOutcome, CurrentEbpfGraphRecoveryTerminalKind,
    CurrentEbpfGraphRecoveryTerminalReceiptCommitment, CurrentEbpfGraphRecoveryTerminalSource,
    CurrentEbpfGraphRecoveryTerminalTransfer, CurrentEbpfGraphRecoveryTerminalTransferRequest,
    CurrentEbpfGraphTerminalAbsenceProof, CurrentEbpfGraphWriterProof, DrainedV2TeardownOutcome,
    DrainedV2TeardownProgress, DrainedV2TeardownRefusal, DrainedV2TeardownRequest,
    EbpfDatapathGeneration, EbpfHistoricalDatapathGeneration, GtpAddressFamily, GtpBearerMark,
    GtpDevice, GtpPdpContext, GtpRole, GtpVersion, GtpuBackendKind, GtpuCapability,
    GtpuDownlinkEndpoint, GtpuDownlinkFragmentContract, GtpuDownlinkInnerMtu,
    GtpuDownlinkOversizePolicy, GtpuIpFamilyCapabilities, GtpuLocalEndpointSet,
    GtpuOuterFragmentPolicy, GtpuPeerSourcePolicy, GtpuProbe, GtpuReassemblyBounds,
    GtpuSessionAttachmentSelector, GtpuSessionDeviceId, GtpuSessionEntry, GtpuSessionGroup,
    GtpuSessionGroupConflict, GtpuSessionGroupId, GtpuSessionGroupIndeterminateReason,
    GtpuSessionGroupReadback, GtpuSessionGroupReconcileOutcome, GtpuSessionGroupReconcileRequest,
    GtpuSessionGroupRemovalOutcome, GtpuSessionGroupSelector, GtpuSessionModelError,
    GtpuSessionPaa, GtpuSessionSelectorProvenance, GtpuSessionSelectorReuseEvidence,
    GtpuSessionSelectorReuseProof, GtpuSourcePortPolicy, GtpuSourcePortRange,
    GtpuUplinkChecksumOffloadContract, GtpuUplinkMtuPolicy, GtpuUplinkSourcePortPolicy,
    GtpuV2DrainProof, HistoricalEbpfGraphDrainProof, HistoricalEbpfGraphGeneration,
    HistoricalEbpfGraphRecoveryArtifactProvenance, HistoricalEbpfGraphRecoveryAuthority,
    HistoricalEbpfGraphRecoveryAuthorityBinding, HistoricalEbpfGraphRecoveryAuthorityCurrentness,
    HistoricalEbpfGraphRecoveryAuthorityError, HistoricalEbpfGraphRecoveryCommitment,
    HistoricalEbpfGraphRecoveryCompatibilityKatReceipt,
    HistoricalEbpfGraphRecoveryCurrentnessGuard,
    HistoricalEbpfGraphRecoveryExpectedInspectionChallenge,
    HistoricalEbpfGraphRecoveryFormerLinkEvidence, HistoricalEbpfGraphRecoveryGraphInspection,
    HistoricalEbpfGraphRecoveryHostCommitments, HistoricalEbpfGraphRecoveryInspectionAuthority,
    HistoricalEbpfGraphRecoveryInspectionOutcome, HistoricalEbpfGraphRecoveryInspectionRequest,
    HistoricalEbpfGraphRecoveryIntent, HistoricalEbpfGraphRecoveryKatContractDigest,
    HistoricalEbpfGraphRecoveryKatProgramExpectation, HistoricalEbpfGraphRecoveryOperationId,
    HistoricalEbpfGraphRecoveryOutcome, HistoricalEbpfGraphRecoveryPristineInspection,
    HistoricalEbpfGraphRecoveryProgress, HistoricalEbpfGraphRecoveryReceipt,
    HistoricalEbpfGraphRecoveryRefusal, HistoricalEbpfGraphRecoveryRequest,
    HistoricalEbpfGraphRecoveryTerminalAdoption, HistoricalEbpfGraphRecoveryTerminalKind,
    HistoricalEbpfGraphTerminalAbsenceProof, HistoricalEbpfGraphWriterProof, PdpContextConflict,
    PdpContextIndeterminateReason, PdpContextInstallOutcome, PdpContextLocalTeidSelector,
    PdpContextMismatchField, PdpContextReadback, PdpContextReconciliationCapabilities,
    PdpContextRemovalOutcome, PdpContextRepairReason, PdpContextSelector,
    PdpContextSelectorOccupancy, PdpContextUplinkIdentity, PdpContextUplinkSelector,
    PdpDeviceIncarnation, PdpLiveWriterProof, PdpLiveWriterRemovalRequest, PdpRestartRecoveryProof,
    PdpRestartRecoveryRequest, PeerTeid, RemovePdpContextRequest, RetainedDeviceConflictReason,
    RetainedDeviceIdentityAcquisition, RetainedDeviceIdentityOutcome,
    RetainedDeviceIdentityRequest, RetainedDeviceIndeterminateReason, RetainedDeviceRepairReason,
    RetainedGraphCleanupClassification, RetainedGraphCleanupRefusal, RetainedGraphCleanupRequest,
    Teid, CURRENT_EBPF_GRAPH_RECOVERY_AUTHORITY_CONTRACT_ID,
    CURRENT_EBPF_GRAPH_RECOVERY_AUTHORITY_CONTRACT_VERSION,
    CURRENT_EBPF_GRAPH_RECOVERY_SUCCESSOR_RECEIPT_CODEC_ID,
    CURRENT_EBPF_GRAPH_RECOVERY_SUCCESSOR_RECEIPT_ENCODED_LEN,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_RECEIPT_CODEC_ID,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_RECEIPT_RECORD_CODEC_ID,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_RECEIPT_RECORD_ENCODED_LEN,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_TRANSFER_CODEC_ID,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_TRANSFER_ENCODED_LEN,
    CURRENT_EBPF_GRAPH_RECOVERY_TERMINAL_WAL_CODEC_ID, GTPU_PORT,
    HISTORICAL_EBPF_GRAPH_RECOVERY_ARTIFACT_PROVENANCE_ID,
    HISTORICAL_EBPF_GRAPH_RECOVERY_AUTHORITY_CONTRACT_ID,
    HISTORICAL_EBPF_GRAPH_RECOVERY_AUTHORITY_CONTRACT_VERSION,
    HISTORICAL_EBPF_GRAPH_RECOVERY_CONTRACT_ID, HISTORICAL_EBPF_GRAPH_RECOVERY_CONTROL_ROOT_ID,
    HISTORICAL_EBPF_GRAPH_RECOVERY_FORMER_LINK_EVIDENCE_ID, HISTORICAL_EBPF_GRAPH_RECOVERY_KAT_ID,
    HISTORICAL_EBPF_GRAPH_RECOVERY_RECORD_CODEC_ID, HISTORICAL_EBPF_GRAPH_SHIPPED_25_ARTIFACT_ID,
    HISTORICAL_EBPF_GRAPH_SHIPPED_25_MAP_ABI_ID,
};
pub use opc_dataplane_observation::TrafficContinuityPolicy;
pub use opc_types::DscpCodepoint;
#[cfg(target_os = "linux")]
pub use reassembly::{
    linux_reassembly_bounds, read_linux_ipv4_reassembly_stats, GtpuKernelIpv4ReassemblyStats,
    GtpuKernelReassemblyStatsError, GtpuReassemblySocket,
};
pub use reassembly::{
    reassembly_commit_authorizes_graph, DownlinkOuterProvenance, GtpuDecapsulatedDownlink,
    GtpuDownlinkCounters, GtpuDownlinkDrop, GtpuDownlinkEvent, GtpuDownlinkPacketTooBig,
    GtpuFragmentedDownlink, GtpuInnerFragmentRateLimit, GtpuPacketTooBigRateLimit,
    GtpuPacketTooBigSignal, GtpuReassemblyConsumer, GtpuReassemblyCounters, GtpuReassemblyDrop,
    GtpuReassemblyGraphIdentity, GtpuReassemblyOutcome, GtpuReassemblyPdr, GtpuReassemblySelector,
    Ipv6ExpiredFragmentTrain, Ipv6FragmentReassembler, Ipv6FragmentReassemblyConfig,
    Ipv6FragmentReassemblyCounters, Ipv6FragmentReassemblyError, Ipv6FragmentReassemblyKey,
    Ipv6FragmentReassemblyOutcome, IPV6_FRAGMENT_REASSEMBLY_TIMEOUT,
};
pub use selector_namespace::GtpuSelectorNamespaceBootstrap;
pub use selector_namespace::{
    GtpuN3EndMarkerCompletion, GtpuN3EndMarkerError, GtpuN3EndMarkerReceipt,
    GtpuN3EndMarkerRequest, GtpuSessionSelectorActiveClaim, GtpuSessionSelectorAdmission,
    GtpuSessionSelectorAuthorityGeneration, GtpuSessionSelectorBackendBinding,
    GtpuSessionSelectorBackendReceipt, GtpuSessionSelectorBindingLease,
    GtpuSessionSelectorConcurrentNamespace, GtpuSessionSelectorCoordinatorError,
    GtpuSessionSelectorDecommissionInspectRequest, GtpuSessionSelectorDecommissionReadbackRequest,
    GtpuSessionSelectorDecommissionRequest, GtpuSessionSelectorEffectRequest,
    GtpuSessionSelectorInstallingNoEffectRequest, GtpuSessionSelectorNamespaceAuthority,
    GtpuSessionSelectorNamespaceError, GtpuSessionSelectorOperation,
    GtpuSessionSelectorPristineReadbackRequest, GtpuSessionSelectorProvisionRequest,
    GtpuSessionSelectorReadbackRequest, GtpuSessionSelectorRemovalRequest,
    GtpuSessionSelectorRetiredClaim, GtpuSessionSelectorRetiringNoEffectRequest,
    GtpuSessionSelectorReuseAuthorization, GtpuSessionSelectorReuseReceipt,
    GtpuSessionSelectorReuseRequest, GtpuSessionSelectorUnadmittedClaim,
    GTPU_SHARED_PAA_MAX_LIVE_BEARERS,
};
#[cfg(test)]
pub(crate) use selector_namespace::{
    InMemoryGtpuSessionSelectorNamespace, InMemoryGtpuSessionSelectorNamespaceStore,
};
pub use selector_namespace_v2::{
    GtpuSessionSelectorNamespaceLossInspectionRequest, GtpuSessionSelectorNamespaceLossObservation,
    GtpuSessionSelectorNamespaceRestoreReadbackReceipt,
    GtpuSessionSelectorNamespaceRestoreReadbackRequest, GtpuSessionSelectorNamespaceRestoreReceipt,
    GtpuSessionSelectorNamespaceRestoreRequest, GtpuSessionSelectorRetiredDrainReceipt,
    GtpuSessionSelectorRetiredDrainRequest,
};
pub use tft_classifier::{
    TftUplinkBearer, TftUplinkClassification, TftUplinkClassificationUnavailableReason,
    TftUplinkClassifier, TftUplinkClassifierReadback, TftUplinkClassifierReconcileOutcome,
    TftUplinkClassifierRemovalOutcome, TftUplinkDropReason, TftUplinkFragmentSnapshot,
    TftUplinkFragmentTable, TftUplinkPaaSet, TFT_UPLINK_IPV6_PAA_PREFIX_LEN,
};
pub use traffic_observation::{
    GtpuTrafficProof, GtpuTrafficProofAuthority, GtpuTrafficProofAuthorityError,
    GtpuTrafficProofAuthorityLease, GtpuTrafficProofAuthorityStore,
    GtpuTrafficProofAuthorityStoreUpdateError, GtpuTrafficProofChallenge,
    GtpuTrafficProofDispatchError, GtpuTrafficProofDispatchPort, GtpuTrafficProofDispatchReceipt,
    GtpuTrafficProofDispatchRequest, GtpuTrafficProofDispatchRoute, GtpuTrafficProofInvalidation,
    GtpuTrafficProofPoll, GtpuTrafficProofSession, GtpuTrafficProofSummary,
    GtpuTrafficProofValidation, UnsupportedGtpuTrafficProofDispatchPort,
};
pub use unsupported::UnsupportedGtpuDataplaneBackend;

#[cfg(test)]
mod integration_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    fn teid(value: u32) -> Teid {
        Teid::new(value).unwrap()
    }

    fn context() -> GtpPdpContext {
        GtpPdpContext {
            local_teid: teid(0x1000_0001),
            peer_teid: teid(0x2000_0001).into(),
            ms_address: IpAddr::V4(Ipv4Addr::new(10, 23, 0, 2)),
            peer_address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            link_ifindex: 7,
            downlink_peer_source_policy: crate::GtpuPeerSourcePolicy::BackendDefault,
            downlink_source_port_policy: GtpuSourcePortPolicy::Any,
            gtp_version: GtpVersion::V1,
            bearer_mark: None,
            egress_dscp: None,
            uplink_source_port_policy: GtpuUplinkSourcePortPolicy::LegacyServicePort,
            downlink_inner_mtu: None,
        }
    }

    #[tokio::test]
    async fn mock_backend_lifecycle_round_trip() {
        let backend = MockGtpuDataplaneBackend::new();
        let dev = backend
            .create_device(CreateGtpDeviceRequest::new("gtp-test"))
            .await
            .unwrap();
        assert_eq!(dev.name, "gtp-test");
        assert_ne!(dev.ifindex, 0);

        let pdp = context();
        backend.install_pdp_context(pdp.clone()).await.unwrap();
        backend
            .remove_pdp_context(RemovePdpContextRequest::from_context(&pdp))
            .await
            .unwrap();
        backend.remove_device(&dev).await.unwrap();

        let probe = backend.probe().await.unwrap();
        assert_eq!(probe.kind, GtpuBackendKind::Mock);
        assert!(probe.platform_supported);
        assert!(!probe.kernel_reachable);
        assert!(!probe.net_admin_capable);
        assert_eq!(backend.operations().len(), 5);
    }

    #[tokio::test]
    async fn unsupported_backend_is_trait_object_safe() {
        let backend: Box<dyn GtpuDataplaneBackend> =
            Box::new(UnsupportedGtpuDataplaneBackend::new());
        let probe = backend.probe().await.unwrap();
        assert_eq!(probe, GtpuProbe::unsupported());
    }
}
