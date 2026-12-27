//! Conformance and regression suite for:
//! - PFCP Heartbeat association supervision & peer-restart detection
//!   (3GPP TS 29.244 §§6.2.1, 6.2.2, 6.4, 7.4.2, 8.2.65; TS 23.007 §19A; TS 23.527 §4.2)
//! - PFCP Session Establishment Request mandatory `Node ID` IE & Cause `66`
//!   (`MandatoryIeMissing`) mapping (TS 29.244 §7.5.2.1, §7.6.3, §8.2.1)
//! - PFCP Session Modification Request incremental rule operations
//!   (TS 29.244 §7.5.4)

use bytes::{Bytes, BytesMut};
use opc_proto_pfcp::ie::{
    ApplyAction, CauseValue, FarId, OuterHeaderCreation, PdrId, QerId, RecoveryTimeStamp,
    RemoveFar, RemovePdr, TypedIe, UpdateFar, UpdateForwardingParameters, UpdatePdr, UpdateQer,
    UpdateUrr, UrrId,
};
use opc_proto_pfcp::{
    heartbeat_request_with_recovery, heartbeat_response_with_recovery,
    session_modification_request_with_operations, Header, IeType, InformationElement, MessageType,
    OwnedMessage, PfcpAssociationState, PfcpHeartbeatConfig, PfcpHeartbeatConfigError,
    PfcpHeartbeatError, PfcpHeartbeatResponseOutcome, PfcpHeartbeatSupervisor,
    PfcpHeartbeatTickOutcome, PfcpMonotonicMillis, PfcpPeerRecoveryObservation,
    MAX_PFCP_SEQUENCE_NUMBER,
};
use opc_protocol::{DecodeContext, Encode, EncodeContext, OwnedDecode};

fn encode_msg(msg: &OwnedMessage) -> Bytes {
    let mut buf = BytesMut::new();
    msg.encode(&mut buf, EncodeContext::default())
        .expect("PFCP message encodes");
    buf.freeze()
}

fn ts(seconds: u32) -> RecoveryTimeStamp {
    RecoveryTimeStamp { seconds }
}

fn t(millis: u64) -> PfcpMonotonicMillis {
    PfcpMonotonicMillis::new(millis)
}

#[test]
fn config_rejects_zero_timers_and_out_of_range_sequence_numbers() {
    assert_eq!(
        PfcpHeartbeatConfig::new(0, 3_000, 3),
        Err(PfcpHeartbeatConfigError::ZeroHeartbeatInterval)
    );
    assert_eq!(
        PfcpHeartbeatConfig::new(10_000, 0, 3),
        Err(PfcpHeartbeatConfigError::ZeroRequestTimeout)
    );
    let valid = PfcpHeartbeatConfig::new(5_000, 1_500, 2).expect("valid config");
    assert_eq!(
        valid.with_initial_sequence_number(MAX_PFCP_SEQUENCE_NUMBER + 1),
        Err(PfcpHeartbeatConfigError::SequenceNumberOutOfRange {
            sequence_number: MAX_PFCP_SEQUENCE_NUMBER + 1,
        })
    );
    assert!(valid
        .with_initial_sequence_number(MAX_PFCP_SEQUENCE_NUMBER)
        .is_ok());
}

#[test]
fn periodic_probe_retransmits_same_sequence_on_t1_and_times_out_after_n1_retries() {
    let config = PfcpHeartbeatConfig::new(10_000, 2_000, 2)
        .expect("valid config")
        .with_initial_sequence_number(42)
        .expect("valid initial sequence");
    let mut sup = PfcpHeartbeatSupervisor::new(config, ts(1_000), None, t(100));

    // Before idle interval elapses: no probe emitted.
    assert_eq!(sup.next_deadline(), Some(t(10_100)));
    assert_eq!(
        sup.on_tick(t(10_099)),
        PfcpHeartbeatTickOutcome::NoAction {
            next_deadline: Some(t(10_100)),
        }
    );

    // At t = 10_100: initial HeartbeatRequest (retry = 0) with seq = 42.
    let PfcpHeartbeatTickOutcome::SendRequest {
        message: first_msg,
        sequence_number,
        retry,
        deadline,
    } = sup.on_tick(t(10_100))
    else {
        panic!("expected initial HeartbeatRequest");
    };
    assert_eq!(sequence_number, 42);
    assert_eq!(retry, 0);
    assert_eq!(deadline, t(12_100));
    assert_eq!(
        first_msg.header.message_type,
        MessageType::HeartbeatRequest as u8
    );
    assert!(!first_msg.header.s);
    assert_eq!(first_msg.header.seid, None);
    assert_eq!(first_msg.header.sequence_number, 42);
    first_msg
        .validate_production_v1(DecodeContext::default())
        .expect("emitted HeartbeatRequest must be profile-valid");
    let first_wire = encode_msg(&first_msg);

    // Before T1 expires: no retransmission.
    assert_eq!(
        sup.on_tick(t(12_099)),
        PfcpHeartbeatTickOutcome::NoAction {
            next_deadline: Some(t(12_100)),
        }
    );

    // Retry 1 at t = 12_100: MUST retransmit the exact same sequence number 42.
    let PfcpHeartbeatTickOutcome::SendRequest {
        message: retry_one_msg,
        sequence_number: seq1,
        retry: r1,
        deadline: d1,
    } = sup.on_tick(t(12_100))
    else {
        panic!("expected first retransmission");
    };
    assert_eq!(seq1, 42);
    assert_eq!(r1, 1);
    assert_eq!(d1, t(14_100));
    assert_eq!(encode_msg(&retry_one_msg), first_wire);

    // Retry 2 (N1 = 2) at t = 14_100: MUST still reuse sequence number 42.
    let PfcpHeartbeatTickOutcome::SendRequest {
        message: retry_two_msg,
        sequence_number: seq2,
        retry: r2,
        deadline: d2,
    } = sup.on_tick(t(14_100))
    else {
        panic!("expected second retransmission");
    };
    assert_eq!(seq2, 42);
    assert_eq!(r2, 2);
    assert_eq!(d2, t(16_100));
    assert_eq!(encode_msg(&retry_two_msg), first_wire);

    // N1 retries expire at t = 16_100 without response -> terminal TimedOut.
    assert_eq!(
        sup.on_tick(t(16_100)),
        PfcpHeartbeatTickOutcome::TimedOut {
            sequence_number: 42,
            retries_sent: 2,
        }
    );
    assert!(sup.state().is_timed_out());
    assert_eq!(sup.next_deadline(), None);

    // Subsequent ticks in TimedOut never retransmit or resurrect the association.
    assert_eq!(
        sup.on_tick(t(50_000)),
        PfcpHeartbeatTickOutcome::NoAction {
            next_deadline: None,
        }
    );
    let late_resp = heartbeat_response_with_recovery(42, ts(2_000)).expect("response");
    assert_eq!(
        sup.on_heartbeat_response(t(50_001), &late_resp),
        Err(PfcpHeartbeatError::AssociationTimedOut)
    );

    let snap = sup.snapshot();
    assert_eq!(snap.requests_sent, 1);
    assert_eq!(snap.retransmissions_sent, 2);
}

#[test]
fn stale_or_unmatched_heartbeat_response_does_not_clear_active_probe() {
    let config = PfcpHeartbeatConfig::new(5_000, 1_000, 1)
        .expect("valid config")
        .with_initial_sequence_number(100)
        .expect("valid seq");
    let mut sup = PfcpHeartbeatSupervisor::new(config, ts(500), Some(ts(900)), t(0));

    // Unsolicited response while Idle is safely ignored.
    let idle_unmatched = heartbeat_response_with_recovery(99, ts(900)).expect("response");
    assert_eq!(
        sup.on_heartbeat_response(t(1_000), &idle_unmatched),
        Ok(PfcpHeartbeatResponseOutcome::StaleOrUnmatchedSequence {
            received_sequence_number: 99,
            expected_sequence_number: None,
        })
    );
    assert_eq!(sup.next_deadline(), Some(t(5_000)));

    // Start probe seq = 100 at t = 5_000, take 1 retry at t = 6_000.
    assert!(matches!(
        sup.on_tick(t(5_000)),
        PfcpHeartbeatTickOutcome::SendRequest {
            sequence_number: 100,
            retry: 0,
            ..
        }
    ));
    assert!(matches!(
        sup.on_tick(t(6_000)),
        PfcpHeartbeatTickOutcome::SendRequest {
            sequence_number: 100,
            retry: 1,
            ..
        }
    ));

    // Stale response with seq = 99 arrives while seq = 100 (retry = 1) is in flight!
    // Must NOT clear the probe or reset retry count or extend deadline t(7_000).
    let stale_wire = encode_msg(&heartbeat_response_with_recovery(99, ts(900)).expect("response"));
    assert_eq!(
        sup.on_heartbeat_response_bytes(t(6_500), &stale_wire, DecodeContext::default()),
        Ok(PfcpHeartbeatResponseOutcome::StaleOrUnmatchedSequence {
            received_sequence_number: 99,
            expected_sequence_number: Some(100),
        })
    );
    assert_eq!(
        sup.state(),
        PfcpAssociationState::Probing {
            sequence_number: 100,
            retries_sent: 1,
            deadline: t(7_000),
        }
    );

    // Matching response seq = 100 arrives at t = 6_800 -> marks healthy and schedules next at 11_800.
    let valid_wire = encode_msg(&heartbeat_response_with_recovery(100, ts(900)).expect("response"));
    assert_eq!(
        sup.on_heartbeat_response_bytes(t(6_800), &valid_wire, DecodeContext::default()),
        Ok(PfcpHeartbeatResponseOutcome::Healthy {
            sequence_number: 100,
            peer_recovery: ts(900),
            initial_observation: false,
        })
    );
    assert_eq!(
        sup.state(),
        PfcpAssociationState::Idle {
            next_probe_at: t(11_800),
        }
    );
    assert_eq!(sup.snapshot().stale_responses_ignored, 2);
    assert_eq!(sup.snapshot().responses_accepted, 1);
}

#[test]
fn peer_restart_and_regression_detection_follow_ts_29_244_and_ts_23_007() {
    let config = PfcpHeartbeatConfig::new(4_000, 1_000, 2)
        .expect("valid config")
        .with_initial_sequence_number(MAX_PFCP_SEQUENCE_NUMBER)
        .expect("24-bit max seq");
    let mut sup = PfcpHeartbeatSupervisor::new(config, ts(10_000), None, t(0));

    // Probe 1 uses 0x00FF_FFFF, then wraps cleanly to 0 on Probe 2.
    assert!(matches!(
        sup.on_tick(t(4_000)),
        PfcpHeartbeatTickOutcome::SendRequest {
            sequence_number: MAX_PFCP_SEQUENCE_NUMBER,
            retry: 0,
            ..
        }
    ));
    let first_resp =
        heartbeat_response_with_recovery(MAX_PFCP_SEQUENCE_NUMBER, ts(20_000)).expect("resp");
    assert_eq!(
        sup.on_heartbeat_response(t(4_100), &first_resp),
        Ok(PfcpHeartbeatResponseOutcome::Healthy {
            sequence_number: MAX_PFCP_SEQUENCE_NUMBER,
            peer_recovery: ts(20_000),
            initial_observation: true,
        })
    );
    assert_eq!(sup.peer_recovery(), Some(ts(20_000)));

    // Probe 2 wraps sequence number to 0.
    assert!(matches!(
        sup.on_tick(t(8_100)),
        PfcpHeartbeatTickOutcome::SendRequest {
            sequence_number: 0,
            retry: 0,
            ..
        }
    ));

    // Regressed response (current 19_999 < stored 20_000) is discarded per TS 23.007 §19A:
    // stored peer_recovery remains 20_000 and active probe seq=0 stays in flight.
    let regressed_resp = heartbeat_response_with_recovery(0, ts(19_999)).expect("resp");
    assert_eq!(
        sup.on_heartbeat_response(t(8_200), &regressed_resp),
        Err(PfcpHeartbeatError::RecoveryTimeStampRegression {
            previous: ts(20_000),
            current: ts(19_999),
            previous_seconds: 20_000,
            current_seconds: 19_999,
        })
    );
    assert_eq!(sup.peer_recovery(), Some(ts(20_000)));
    assert!(sup.state().is_probing());

    // Newer response (current 20_500 > stored 20_000) emits PeerRestartDetected and updates stored timestamp.
    let restarted_resp = heartbeat_response_with_recovery(0, ts(20_500)).expect("resp");
    assert_eq!(
        sup.on_heartbeat_response(t(8_300), &restarted_resp),
        Ok(PfcpHeartbeatResponseOutcome::PeerRestartDetected {
            sequence_number: 0,
            previous: ts(20_000),
            current: ts(20_500),
        })
    );
    assert_eq!(sup.peer_recovery(), Some(ts(20_500)));
    assert_eq!(sup.snapshot().peer_restarts_detected, 1);
    assert_eq!(sup.snapshot().timestamp_regressions, 1);
}

#[test]
fn inbound_heartbeat_request_echoes_sequence_detects_restart_and_tolerates_optional_ies() {
    let config = PfcpHeartbeatConfig::default();
    let mut sup = PfcpHeartbeatSupervisor::new(config, ts(77_777), None, t(0));

    // Inbound HeartbeatRequest with optional Source IP Address IE (type 192) appended.
    let mut inbound = heartbeat_request_with_recovery(0x12_3456, ts(50_000)).expect("req");
    inbound.ies.push(InformationElement {
        ie_type: 192, // Source IP Address IE (TS 29.244 §8.2.135)
        enterprise_id: 0,
        value: Bytes::from_static(&[0x02, 192, 0, 2, 10]),
    });
    let inbound_wire = encode_msg(&inbound);

    let outcome = sup
        .on_heartbeat_request_bytes(&inbound_wire, DecodeContext::default())
        .expect("inbound HeartbeatRequest with optional Source IP Address succeeds");
    assert_eq!(outcome.sequence_number, 0x12_3456);
    assert_eq!(
        outcome.peer_recovery,
        PfcpPeerRecoveryObservation::Initial {
            current: ts(50_000)
        }
    );
    assert_eq!(
        outcome.response.header.message_type,
        MessageType::HeartbeatResponse as u8
    );
    assert_eq!(outcome.response.header.sequence_number, 0x12_3456);
    assert!(!outcome.response.header.s);

    // Round-trip the generated HeartbeatResponse over the wire and validate.
    let resp_wire = encode_msg(&outcome.response);
    let decoded_resp =
        OwnedMessage::decode_owned(resp_wire, DecodeContext::default()).expect("decodes");
    decoded_resp
        .validate_production_v1(DecodeContext::default())
        .expect("profile-valid HeartbeatResponse");
    assert_eq!(decoded_resp.ies.len(), 1);
    assert_eq!(
        decoded_resp.ies[0].ie_type,
        IeType::RecoveryTimeStamp as u16
    );
    assert_eq!(&decoded_resp.ies[0].value[..], &77_777_u32.to_be_bytes());

    // Subsequent HeartbeatRequest with higher timestamp reports PeerRestartDetected.
    let restart_req = heartbeat_request_with_recovery(0x12_3457, ts(50_100)).expect("req");
    let restart_outcome = sup
        .on_heartbeat_request(&restart_req)
        .expect("restarted peer HeartbeatRequest succeeds");
    assert_eq!(
        restart_outcome.peer_recovery,
        PfcpPeerRecoveryObservation::PeerRestartDetected {
            previous: ts(50_000),
            current: ts(50_100),
        }
    );

    // Regressed HeartbeatRequest is discarded without overwriting ts(50_100).
    let regressed_req = heartbeat_request_with_recovery(0x12_3458, ts(50_050)).expect("req");
    assert!(matches!(
        sup.on_heartbeat_request(&regressed_req),
        Err(PfcpHeartbeatError::RecoveryTimeStampRegression { .. })
    ));
    assert_eq!(sup.peer_recovery(), Some(ts(50_100)));

    // Malformed HeartbeatRequest missing RecoveryTimeStamp or carrying SEID is rejected.
    let missing_ts = OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: false,
            message_type: MessageType::HeartbeatRequest as u8,
            length: 4,
            seid: None,
            sequence_number: 1,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    };
    assert!(matches!(
        sup.on_heartbeat_request(&missing_ts),
        Err(PfcpHeartbeatError::ProfileValidation { .. })
    ));

    // Local restart clears remote RecoveryTimeStamp and schedules immediate probe.
    sup.on_local_restart(ts(88_888), t(25_000));
    assert_eq!(sup.local_recovery(), ts(88_888));
    assert_eq!(sup.peer_recovery(), None);
    assert_eq!(sup.next_deadline(), Some(t(25_000)));
}

#[test]
fn session_establishment_missing_node_id_maps_to_mandatory_ie_missing_cause_66() {
    // Independent hand-authored Session Establishment Request missing Node ID (IE 60):
    // contains CP F-SEID (57), Create PDR (1), and Create FAR (3) only.
    let fseid = InformationElement {
        ie_type: IeType::FSeid as u16,
        enterprise_id: 0,
        value: Bytes::from_static(&[0x02, 0, 0, 0, 0, 0, 0, 0, 1, 192, 0, 2, 1]),
    };
    let create_pdr = InformationElement {
        ie_type: IeType::CreatePdr as u16,
        enterprise_id: 0,
        value: Bytes::from_static(&[
            0, 56, 0, 2, 0, 1, // PDR ID = 1
            0, 29, 0, 4, 0, 0, 0, 100, // Precedence = 100
            0, 2, 0, 5, 0, 20, 0, 1, 0, // PDI { Source Interface = Access }
            0, 108, 0, 4, 0, 0, 0, 1, // FAR ID = 1
        ]),
    };
    let create_far = InformationElement {
        ie_type: IeType::CreateFar as u16,
        enterprise_id: 0,
        value: Bytes::from_static(&[
            0, 108, 0, 4, 0, 0, 0, 1, // FAR ID = 1
            0, 44, 0, 2, 0x01, 0x00, // Apply Action = DROP
        ]),
    };
    let msg = OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: true,
            message_type: MessageType::SessionEstablishmentRequest as u8,
            length: 0,
            seid: Some(1),
            sequence_number: 7,
            message_priority: None,
            spare_octet: 0,
        },
        ies: vec![fseid, create_pdr, create_far],
    };

    let err = msg
        .validate_production_v1(DecodeContext::default())
        .expect_err("Session Establishment Request without Node ID must fail");
    assert_eq!(err.rejection_cause(), CauseValue::MandatoryIeMissing);
    assert_eq!(u8::from(err.rejection_cause()), 66);
    assert_eq!(err.offending_ie_type(), Some(IeType::NodeId as u16));
    assert_eq!(err.offending_ie().map(|ie| ie.ie_type), Some(60));
}

#[test]
fn session_modification_supports_all_incremental_rule_update_and_removal_forms() {
    // 1. UpdateFar with UpdateForwardingParameters only (no ApplyAction repeated).
    let update_far_params_only = TypedIe::UpdateFar(UpdateFar {
        members: vec![
            TypedIe::FarId(FarId { value: 3 }),
            TypedIe::UpdateForwardingParameters(UpdateForwardingParameters {
                members: vec![TypedIe::OuterHeaderCreation(OuterHeaderCreation {
                    description: 0x0100,
                    teid: Some(0xdead_beef),
                    ipv4: Some([198, 51, 100, 2]),
                    ipv6: None,
                    port: None,
                    c_tag: None,
                    s_tag: None,
                })],
            }),
        ],
    });
    // 2. UpdateFar changing ApplyAction from BUFF to FORW without repeating parameters.
    let update_far_action_only = TypedIe::UpdateFar(UpdateFar {
        members: vec![
            TypedIe::FarId(FarId { value: 3 }),
            TypedIe::ApplyAction(ApplyAction {
                drop: false,
                forward: true,
                buffer: false,
                notify_cp: false,
                duplicate: false,
                ip_masquerade: false,
                ip_masquerade_decap: false,
                dfrt: false,
                edrt: false,
                bdpn: false,
                ddpn: false,
                fssm: false,
                mbsu: false,
                spare: 0,
            }),
        ],
    });
    // 3. UpdatePdr referencing existing session FAR/QER/URR IDs.
    let update_pdr_delta = TypedIe::UpdatePdr(UpdatePdr {
        members: vec![
            TypedIe::PdrId(PdrId { value: 1 }),
            TypedIe::FarId(FarId { value: 99 }),
            TypedIe::QerId(QerId { value: 88 }),
            TypedIe::UrrId(UrrId { value: 77 }),
        ],
    });
    // 4. UpdateQer / UpdateUrr / RemovePdr / RemoveFar incremental operations.
    let update_qer = TypedIe::UpdateQer(UpdateQer {
        members: vec![TypedIe::QerId(QerId { value: 88 })],
    });
    let update_urr = TypedIe::UpdateUrr(UpdateUrr {
        members: vec![TypedIe::UrrId(UrrId { value: 77 })],
    });
    let remove_pdr = TypedIe::RemovePdr(RemovePdr {
        pdr_id: PdrId { value: 2 },
    });
    let remove_far = TypedIe::RemoveFar(RemoveFar {
        far_id: FarId { value: 4 },
    });

    for ops in [
        vec![update_far_params_only],
        vec![update_far_action_only],
        vec![update_pdr_delta],
        vec![update_qer, update_urr],
        vec![remove_pdr, remove_far],
    ] {
        let msg = session_modification_request_with_operations(55, 0x1020_3040, ops)
            .expect("incremental Session Modification Request builds");
        let wire = encode_msg(&msg);
        let decoded =
            OwnedMessage::decode_owned(wire, DecodeContext::default()).expect("wire decodes");
        decoded
            .validate_production_v1(DecodeContext::default())
            .expect("incremental Session Modification Request validates");
    }
}
