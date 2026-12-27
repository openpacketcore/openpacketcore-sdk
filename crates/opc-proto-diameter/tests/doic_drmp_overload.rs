#![cfg(feature = "base")]

use std::time::{Duration, Instant};

use bytes::Bytes;
use opc_proto_diameter::overload::{
    extract_drmp_priority, extract_optional_drmp_priority, AbatementDecision, DoicErrorCode,
    DoicOverloadTracker, DoicTrackerConfig, DrmpMessageEnqueueError, DrmpPriority,
    DrmpPriorityQueue, LossAbatementPolicy, OcOlrReport, OcReportType, OlrUpdateOutcome, AVP_DRMP,
    AVP_OC_FEATURE_VECTOR, AVP_OC_OLR, AVP_OC_REDUCTION_PERCENTAGE, AVP_OC_REPORT_TYPE,
    AVP_OC_SEQUENCE_NUMBER, AVP_OC_SUPPORTED_FEATURES, AVP_OC_VALIDITY_DURATION,
};
use opc_proto_diameter::{
    base, ApplicationId, AvpCode, AvpFlags, CommandCode, CommandFlags, Header, Message,
    OwnedMessage, VendorId,
};
use opc_protocol::{BorrowDecode, DecodeContext, DecodeErrorCode};

const APP_SWM_ID: ApplicationId = ApplicationId::new(16_777_264);
const APP_S6B_ID: ApplicationId = ApplicationId::new(16_777_272);
const CMD_DER: CommandCode = CommandCode::new(268);

fn put_u24(dst: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).expect("test fixture fits u32");
    dst.extend_from_slice(&value.to_be_bytes()[1..]);
}

fn raw_avp(code: AvpCode, flags: u8, vendor_id: Option<VendorId>, value: &[u8]) -> Vec<u8> {
    let header_len = if vendor_id.is_some() { 12 } else { 8 };
    let length = header_len + value.len();
    let padded = (length + 3) & !3;
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&code.get().to_be_bytes());
    out.push(flags);
    put_u24(&mut out, length);
    if let Some(vendor) = vendor_id {
        out.extend_from_slice(&vendor.get().to_be_bytes());
    }
    out.extend_from_slice(value);
    out.resize(padded, 0);
    out
}

fn ietf_avp(code: AvpCode, mandatory: bool, value: &[u8]) -> Vec<u8> {
    raw_avp(
        code,
        if mandatory { AvpFlags::MANDATORY } else { 0 },
        None,
        value,
    )
}

fn owned_message(
    flags: CommandFlags,
    app_id: ApplicationId,
    hbh: u32,
    e2e: u32,
    avps: Vec<Vec<u8>>,
) -> OwnedMessage {
    let raw_avps: Vec<u8> = avps.into_iter().flatten().collect();
    let total_len = u32::try_from(20 + raw_avps.len()).expect("fixture fits u32");
    OwnedMessage {
        header: Header::new(flags, CMD_DER, app_id, hbh, e2e).with_length(total_len),
        raw_avps: Bytes::from(raw_avps),
    }
}

fn wire_bytes(msg: &OwnedMessage) -> Vec<u8> {
    let mut out = bytes::BytesMut::new();
    opc_protocol::Encode::encode(msg, &mut out, opc_protocol::EncodeContext::default())
        .expect("encode fixture");
    out.to_vec()
}

fn decode_msg(wire: &[u8]) -> Message<'_> {
    let (tail, msg) = Message::decode(wire, DecodeContext::default()).expect("decode fixture");
    assert!(tail.is_empty());
    msg
}

fn build_oc_supported_features(feature_vector: Option<u64>) -> Vec<u8> {
    let inner = match feature_vector {
        Some(bits) => ietf_avp(AVP_OC_FEATURE_VECTOR, false, &bits.to_be_bytes()),
        None => Vec::new(),
    };
    ietf_avp(AVP_OC_SUPPORTED_FEATURES, false, &inner)
}

fn build_oc_olr(
    seq: Option<u64>,
    report_type: Option<u32>,
    validity_secs: Option<u32>,
    reduction_pct: Option<u32>,
) -> Vec<u8> {
    let mut inner = Vec::new();
    if let Some(seq) = seq {
        inner.extend_from_slice(&ietf_avp(AVP_OC_SEQUENCE_NUMBER, false, &seq.to_be_bytes()));
    }
    if let Some(rt) = report_type {
        inner.extend_from_slice(&ietf_avp(AVP_OC_REPORT_TYPE, false, &rt.to_be_bytes()));
    }
    if let Some(v) = validity_secs {
        inner.extend_from_slice(&ietf_avp(AVP_OC_VALIDITY_DURATION, false, &v.to_be_bytes()));
    }
    if let Some(r) = reduction_pct {
        inner.extend_from_slice(&ietf_avp(
            AVP_OC_REDUCTION_PERCENTAGE,
            false,
            &r.to_be_bytes(),
        ));
    }
    ietf_avp(AVP_OC_OLR, false, &inner)
}

fn build_answer_with_doic(
    app_id: ApplicationId,
    origin_host: &[u8],
    origin_realm: &[u8],
    supported_features: Option<Vec<u8>>,
    olrs: Vec<Vec<u8>>,
) -> Vec<u8> {
    let mut avps = vec![
        ietf_avp(base::AVP_ORIGIN_HOST, true, origin_host),
        ietf_avp(base::AVP_ORIGIN_REALM, true, origin_realm),
        ietf_avp(
            base::AVP_RESULT_CODE,
            true,
            &base::RESULT_CODE_DIAMETER_SUCCESS.to_be_bytes(),
        ),
    ];
    if let Some(sf) = supported_features {
        avps.push(sf);
    }
    avps.extend(olrs);
    wire_bytes(&owned_message(
        CommandFlags::answer(true, false),
        app_id,
        0x1111_2222,
        0x3333_4444,
        avps,
    ))
}

fn build_request_with_routing(
    app_id: ApplicationId,
    dest_realm: &[u8],
    dest_host: Option<&[u8]>,
    drmp: Option<u32>,
    e2e: u32,
) -> OwnedMessage {
    let mut avps = vec![
        ietf_avp(base::AVP_ORIGIN_HOST, true, b"epdg.visited.invalid"),
        ietf_avp(base::AVP_ORIGIN_REALM, true, b"visited.invalid"),
        ietf_avp(base::AVP_DESTINATION_REALM, true, dest_realm),
    ];
    if let Some(host) = dest_host {
        avps.push(ietf_avp(base::AVP_DESTINATION_HOST, true, host));
    }
    if let Some(p) = drmp {
        avps.push(ietf_avp(AVP_DRMP, false, &p.to_be_bytes()));
    }
    owned_message(
        CommandFlags::request(true),
        app_id,
        0xaaaa_0000 | e2e,
        e2e,
        avps,
    )
}

#[test]
fn rfc7683_sequence_freshness_rejects_stale_and_duplicate_and_applies_strictly_newer() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();

    let r_initial =
        OcOlrReport::new_loss(10, OcReportType::Host, Some(60), 25).expect("valid loss OLR");
    let out1 = tracker
        .apply_report(APP_SWM_ID, "aaa1.home.invalid", &r_initial, t0)
        .expect("initial OLR accepted");
    assert_eq!(
        out1,
        OlrUpdateOutcome::Activated {
            report_type: OcReportType::Host,
            sequence_number: 10,
            reduction_percentage: 25,
            expires_at: t0 + Duration::from_secs(60),
        }
    );

    // Duplicate sequence number (10 <= 10) MUST be silently ignored without updating state.
    let r_dup = OcOlrReport::new_loss(10, OcReportType::Host, Some(120), 90).expect("valid OLR");
    let out_dup = tracker
        .apply_report(
            APP_SWM_ID,
            "AAA1.HOME.INVALID",
            &r_dup,
            t0 + Duration::from_secs(5),
        )
        .expect("duplicate OLR handled");
    assert_eq!(
        out_dup,
        OlrUpdateOutcome::IgnoredStaleSequence {
            report_type: OcReportType::Host,
            received_sequence_number: 10,
            active_sequence_number: 10,
        }
    );

    // Stale sequence number (9 < 10) MUST also be ignored.
    let r_stale = OcOlrReport::new_loss(9, OcReportType::Host, Some(120), 80).expect("valid OLR");
    let out_stale = tracker
        .apply_report(
            APP_SWM_ID,
            "aaa1.home.invalid",
            &r_stale,
            t0 + Duration::from_secs(6),
        )
        .expect("stale OLR handled");
    assert_eq!(
        out_stale,
        OlrUpdateOutcome::IgnoredStaleSequence {
            report_type: OcReportType::Host,
            received_sequence_number: 9,
            active_sequence_number: 10,
        }
    );

    let snap = tracker
        .active_host_overload(APP_SWM_ID, "aaa1.home.invalid", t0 + Duration::from_secs(6))
        .expect("original entry remains untouched");
    assert_eq!(snap.sequence_number, 10);
    assert_eq!(snap.reduction_percentage, 25);
    assert_eq!(snap.expires_at, t0 + Duration::from_secs(60));

    // Strictly newer sequence number (11 > 10) updates the entry.
    let r_newer = OcOlrReport::new_loss(11, OcReportType::Host, Some(90), 60).expect("valid OLR");
    let t_update = t0 + Duration::from_secs(10);
    let out_newer = tracker
        .apply_report(APP_SWM_ID, "aaa1.home.invalid", &r_newer, t_update)
        .expect("newer OLR accepted");
    assert_eq!(
        out_newer,
        OlrUpdateOutcome::Updated {
            report_type: OcReportType::Host,
            sequence_number: 11,
            reduction_percentage: 60,
            expires_at: t_update + Duration::from_secs(90),
        }
    );
    let snap2 = tracker
        .active_host_overload(APP_SWM_ID, "aaa1.home.invalid", t_update)
        .expect("updated entry active");
    assert_eq!(snap2.sequence_number, 11);
    assert_eq!(snap2.reduction_percentage, 60);
}

#[test]
fn rfc7683_zero_validity_duration_immediately_terminates_overload_and_fences_stale_reorders() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();

    let active =
        OcOlrReport::new_loss(20, OcReportType::Realm, Some(60), 100).expect("100% overload");
    tracker
        .apply_report(APP_SWM_ID, "home.invalid", &active, t0)
        .expect("activate realm overload");
    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            None,
            DrmpPriority::DEFAULT,
            t0 + Duration::from_secs(1)
        )
        .expect("evaluate")
        .is_throttled());

    // OC-Validity-Duration == 0 with strictly newer sequence number immediately terminates abatement!
    let terminate = OcOlrReport::new_loss(21, OcReportType::Realm, Some(0), 0)
        .expect("zero-validity termination report");
    let out = tracker
        .apply_report(
            APP_SWM_ID,
            "home.invalid",
            &terminate,
            t0 + Duration::from_secs(2),
        )
        .expect("termination applied");
    assert_eq!(
        out,
        OlrUpdateOutcome::Terminated {
            report_type: OcReportType::Realm,
            sequence_number: 21,
        }
    );
    assert!(tracker
        .active_realm_overload(APP_SWM_ID, "home.invalid", t0 + Duration::from_secs(2))
        .is_none());
    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            None,
            DrmpPriority::DEFAULT,
            t0 + Duration::from_secs(2)
        )
        .expect("evaluate after termination")
        .should_forward());

    // An out-of-order stale report with seq <= 21 arriving before t0 + 60s MUST NOT resurrect overload.
    let reordered_old =
        OcOlrReport::new_loss(20, OcReportType::Realm, Some(60), 100).expect("old report");
    let reordered_out = tracker
        .apply_report(
            APP_SWM_ID,
            "home.invalid",
            &reordered_old,
            t0 + Duration::from_secs(3),
        )
        .expect("stale reorder handled");
    assert!(matches!(
        reordered_out,
        OlrUpdateOutcome::IgnoredStaleSequence {
            active_sequence_number: 21,
            ..
        }
    ));
    assert!(tracker
        .active_realm_overload(APP_SWM_ID, "home.invalid", t0 + Duration::from_secs(3))
        .is_none());
}

#[test]
fn rfc7683_ttl_expiry_and_absent_default_30s_validity_stop_throttling_automatically() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();

    // Absent OC-Validity-Duration defaults to 30 seconds per RFC 7683 §7.5.
    let default_ttl_report =
        OcOlrReport::new_loss(1, OcReportType::Host, None, 100).expect("default validity OLR");
    assert_eq!(default_ttl_report.effective_validity_duration_secs(), 30);
    tracker
        .apply_report(APP_SWM_ID, "aaa2.home.invalid", &default_ttl_report, t0)
        .expect("apply default-TTL OLR");

    // At t0 + 29s: still active and throttling 100%.
    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            Some("aaa2.home.invalid"),
            DrmpPriority::DEFAULT,
            t0 + Duration::from_secs(29),
        )
        .expect("evaluate before expiry")
        .is_throttled());

    // At t0 + 30s: expired — must stop throttling immediately without manual intervention.
    assert!(tracker
        .active_host_overload(
            APP_SWM_ID,
            "aaa2.home.invalid",
            t0 + Duration::from_secs(30)
        )
        .is_none());
    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            Some("aaa2.home.invalid"),
            DrmpPriority::DEFAULT,
            t0 + Duration::from_secs(30),
        )
        .expect("evaluate at expiry boundary")
        .should_forward());
}

#[test]
fn rfc7683_loss_abatement_enforces_0_25_50_100_percent_and_rejects_over_100() {
    assert_eq!(
        OcOlrReport::new_loss(1, OcReportType::Host, Some(30), 101)
            .expect_err("reduction > 100 must be rejected")
            .code(),
        DoicErrorCode::ReductionPercentageOutOfRange
    );
    assert_eq!(
        OcOlrReport::new_loss(1, OcReportType::Host, Some(86_401), 50)
            .expect_err("validity > 86400 must be rejected")
            .code(),
        DoicErrorCode::ValidityDurationOutOfRange
    );

    let t0 = Instant::now();
    for (seq, expected_pct) in [(1_u64, 0_u8), (2, 25), (3, 50), (4, 100)] {
        let mut tracker = DoicOverloadTracker::with_defaults();
        let report = OcOlrReport::new_loss(seq, OcReportType::Host, Some(60), expected_pct)
            .expect("valid percentage");
        tracker
            .apply_report(APP_SWM_ID, "aaa.home.invalid", &report, t0)
            .expect("apply report");

        let mut throttled_count = 0usize;
        for i in 0..100u32 {
            let req = build_request_with_routing(
                APP_SWM_ID,
                b"home.invalid",
                Some(b"aaa.home.invalid"),
                None,
                i + 1,
            );
            let wire = wire_bytes(&req);
            let msg = decode_msg(&wire);
            if tracker
                .evaluate_request(&msg, t0 + Duration::from_secs(1), DecodeContext::default())
                .expect("evaluate request")
                .is_throttled()
            {
                throttled_count += 1;
            }
        }
        assert_eq!(
            throttled_count,
            usize::from(expected_pct),
            "deterministic RFC 7683 loss algorithm must throttle {expected_pct}/100 requests"
        );
    }
}

#[test]
fn rfc7683_host_vs_realm_reports_isolate_scopes_and_match_case_insensitively() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();

    // Host report on aaa1.home.invalid (100% loss) does NOT throttle realm-routed requests
    // or requests to aaa2.home.invalid, nor requests for a different Application-Id.
    let host_report = OcOlrReport::new_loss(1, OcReportType::Host, Some(60), 100).expect("valid");
    tracker
        .apply_report(APP_SWM_ID, "AAA1.Home.Invalid", &host_report, t0)
        .expect("apply host report");

    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            Some("aaa1.home.invalid"),
            DrmpPriority::DEFAULT,
            t0
        )
        .expect("matching host throttled")
        .is_throttled());
    assert!(tracker
        .evaluate_outbound(
            APP_SWM_ID,
            "home.invalid",
            Some("aaa2.home.invalid"),
            DrmpPriority::DEFAULT,
            t0
        )
        .expect("other host unaffected")
        .should_forward());
    assert!(tracker
        .evaluate_outbound(APP_SWM_ID, "home.invalid", None, DrmpPriority::DEFAULT, t0)
        .expect("realm-routed request unaffected by host report")
        .should_forward());
    assert!(tracker
        .evaluate_outbound(
            APP_S6B_ID,
            "home.invalid",
            Some("aaa1.home.invalid"),
            DrmpPriority::DEFAULT,
            t0
        )
        .expect("different Application-Id unaffected")
        .should_forward());

    // Now install a Realm report for home.invalid (100% loss): realm-routed requests are throttled.
    let realm_report = OcOlrReport::new_loss(1, OcReportType::Realm, Some(60), 100).expect("valid");
    tracker
        .apply_report(APP_SWM_ID, "HOME.INVALID", &realm_report, t0)
        .expect("apply realm report");
    let decision = tracker
        .evaluate_outbound(APP_SWM_ID, "home.invalid", None, DrmpPriority::DEFAULT, t0)
        .expect("realm-routed request evaluated");
    assert_eq!(
        decision,
        AbatementDecision::Throttle {
            report_type: OcReportType::Realm,
            sequence_number: 1,
            reduction_percentage: 100,
            effective_reduction_percentage: 100,
        }
    );
}

#[test]
fn rfc7683_answer_wire_ingestion_processes_dual_host_and_realm_olrs_and_rejects_malformed() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();

    // Answer carrying BOTH a HOST_REPORT (0) and REALM_REPORT (1) per RFC 7683 §5.2.1.3.
    let dual_wire = build_answer_with_doic(
        APP_SWM_ID,
        b"aaa1.home.invalid",
        b"home.invalid",
        Some(build_oc_supported_features(None)),
        vec![
            build_oc_olr(Some(5), Some(0), Some(45), Some(30)),
            build_oc_olr(Some(8), Some(1), None, Some(70)),
        ],
    );
    let outcomes = tracker
        .ingest_answer(&decode_msg(&dual_wire), t0, DecodeContext::conservative())
        .expect("dual host + realm OLRs must parse");
    assert_eq!(outcomes.len(), 2);
    assert_eq!(
        tracker
            .active_host_overload(APP_SWM_ID, "aaa1.home.invalid", t0)
            .map(|s| (s.sequence_number, s.reduction_percentage)),
        Some((5, 30))
    );
    assert_eq!(
        tracker
            .active_realm_overload(APP_SWM_ID, "home.invalid", t0)
            .map(|s| (s.sequence_number, s.reduction_percentage, s.expires_at)),
        Some((8, 70, t0 + Duration::from_secs(30)))
    );

    // Answer without OC-OLR is a valid no-op ("no change" per RFC 7683 §5.2.1.3).
    let no_olr_wire = build_answer_with_doic(
        APP_SWM_ID,
        b"aaa1.home.invalid",
        b"home.invalid",
        None,
        Vec::new(),
    );
    let empty_outcomes = tracker
        .ingest_answer(&decode_msg(&no_olr_wire), t0, DecodeContext::conservative())
        .expect("answer without DOIC AVPs is a no-op");
    assert!(empty_outcomes.is_empty());
    assert_eq!(tracker.active_count(t0), 2);

    // OC-OLR without OC-Supported-Features MUST be rejected per RFC 7683 §5.1.2.
    let missing_sf = build_answer_with_doic(
        APP_SWM_ID,
        b"aaa1.home.invalid",
        b"home.invalid",
        None,
        vec![build_oc_olr(Some(10), Some(0), Some(30), Some(50))],
    );
    assert_eq!(
        tracker
            .ingest_answer(&decode_msg(&missing_sf), t0, DecodeContext::default())
            .expect_err("OC-OLR without OC-Supported-Features")
            .code(),
        DoicErrorCode::MissingSupportedFeatures
    );

    // OC-Reduction-Percentage > 100 on wire MUST be rejected.
    let over_100 = build_answer_with_doic(
        APP_SWM_ID,
        b"aaa1.home.invalid",
        b"home.invalid",
        Some(build_oc_supported_features(Some(1))),
        vec![build_oc_olr(Some(10), Some(0), Some(30), Some(101))],
    );
    assert_eq!(
        tracker
            .ingest_answer(&decode_msg(&over_100), t0, DecodeContext::default())
            .expect_err("wire reduction > 100")
            .code(),
        DoicErrorCode::ReductionPercentageOutOfRange
    );

    // Duplicate HOST_REPORT in the same answer MUST be rejected.
    let dup_type = build_answer_with_doic(
        APP_SWM_ID,
        b"aaa1.home.invalid",
        b"home.invalid",
        Some(build_oc_supported_features(Some(1))),
        vec![
            build_oc_olr(Some(10), Some(0), Some(30), Some(20)),
            build_oc_olr(Some(11), Some(0), Some(30), Some(40)),
        ],
    );
    assert_eq!(
        tracker
            .ingest_answer(&decode_msg(&dup_type), t0, DecodeContext::default())
            .expect_err("duplicate report type in one answer")
            .code(),
        DoicErrorCode::DuplicateReportType
    );
}

#[test]
fn rfc7683_bounded_tracker_evicts_expired_and_terminated_first_then_soonest_expiring() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::new(DoicTrackerConfig::default().with_max_entries(2))
        .expect("bounded tracker");

    let r_short = OcOlrReport::new_loss(1, OcReportType::Host, Some(20), 50).expect("short");
    let r_long = OcOlrReport::new_loss(1, OcReportType::Host, Some(120), 50).expect("long");
    let r_mid = OcOlrReport::new_loss(1, OcReportType::Host, Some(60), 50).expect("mid");

    tracker
        .apply_report(APP_SWM_ID, "short.home.invalid", &r_short, t0)
        .expect("insert short");
    tracker
        .apply_report(APP_SWM_ID, "long.home.invalid", &r_long, t0)
        .expect("insert long");
    assert_eq!(tracker.tracked_len(), 2);

    // Third distinct active target at t0 + 1s must evict short.home.invalid (soonest expiring).
    tracker
        .apply_report(
            APP_SWM_ID,
            "mid.home.invalid",
            &r_mid,
            t0 + Duration::from_secs(1),
        )
        .expect("insert mid with bounded eviction");
    assert_eq!(tracker.tracked_len(), 2);
    assert!(tracker
        .active_host_overload(
            APP_SWM_ID,
            "short.home.invalid",
            t0 + Duration::from_secs(1)
        )
        .is_none());
    assert!(tracker
        .active_host_overload(APP_SWM_ID, "long.home.invalid", t0 + Duration::from_secs(1))
        .is_some());
    assert!(tracker
        .active_host_overload(APP_SWM_ID, "mid.home.invalid", t0 + Duration::from_secs(1))
        .is_some());
}

#[test]
fn rfc7944_drmp_extraction_defaults_to_priority_10_and_orders_0_through_15_strict_fifo() {
    // Message without DRMP AVP defaults to PRIORITY_10 (10) per RFC 7944 §8 & §9.1.
    let no_drmp = build_request_with_routing(APP_SWM_ID, b"home.invalid", None, None, 100);
    let no_drmp_wire = wire_bytes(&no_drmp);
    let no_drmp_msg = decode_msg(&no_drmp_wire);
    assert_eq!(
        extract_optional_drmp_priority(&no_drmp_msg, DecodeContext::default())
            .expect("optional DRMP"),
        None
    );
    assert_eq!(
        extract_drmp_priority(&no_drmp_msg, DecodeContext::default()).expect("default DRMP"),
        DrmpPriority::PRIORITY_10
    );

    // Invalid DRMP value (16) fails closed with InvalidEnumValue.
    let bad_drmp = build_request_with_routing(APP_SWM_ID, b"home.invalid", None, Some(16), 999);
    let bad_wire = wire_bytes(&bad_drmp);
    let err = extract_drmp_priority(&decode_msg(&bad_wire), DecodeContext::default())
        .expect_err("DRMP 16 is unassigned");
    assert!(matches!(
        err.code(),
        DecodeErrorCode::InvalidEnumValue { value: 16, .. }
    ));

    // Enqueue messages across priorities 15, 10 (absent DRMP), 10 (explicit DRMP), 5, 0, 5, 0.
    let mut queue = DrmpPriorityQueue::<OwnedMessage>::new(32).expect("bounded queue");
    let inputs = [
        (Some(15), 1_u32),
        (None, 2),     // default PRIORITY_10, first at 10
        (Some(10), 3), // explicit PRIORITY_10, second at 10
        (Some(5), 4),  // first at 5
        (Some(0), 5),  // first at 0 (highest)
        (Some(5), 6),  // second at 5
        (Some(0), 7),  // second at 0
        (Some(1), 8),  // first at 1
        (Some(14), 9), // first at 14
    ];
    for (drmp, e2e) in inputs {
        let msg = build_request_with_routing(APP_SWM_ID, b"home.invalid", None, drmp, e2e);
        queue
            .push_message(msg, DecodeContext::default())
            .expect("enqueue message");
    }
    assert_eq!(queue.len(), 9);

    let mut dequeued = Vec::new();
    while let Some((prio, msg)) = queue.pop() {
        dequeued.push((prio.value(), msg.header.end_to_end_identifier));
    }
    assert_eq!(
        dequeued,
        vec![
            (0, 5),
            (0, 7),
            (1, 8),
            (5, 4),
            (5, 6),
            (10, 2),
            (10, 3),
            (14, 9),
            (15, 1),
        ]
    );
}

#[test]
fn rfc7944_bounded_priority_queue_enforces_capacity_and_supports_lower_priority_preemption() {
    assert!(DrmpPriorityQueue::<u32>::new(0).is_err());

    let mut queue = DrmpPriorityQueue::new(3).expect("capacity 3");
    queue
        .push(DrmpPriority::PRIORITY_10, "default-a")
        .expect("slot 1");
    queue
        .push(DrmpPriority::PRIORITY_15, "low-a")
        .expect("slot 2");
    queue
        .push(DrmpPriority::PRIORITY_15, "low-b")
        .expect("slot 3");
    assert!(queue.is_full());

    // Strict push fails closed when full.
    let full_err = queue
        .push(DrmpPriority::PRIORITY_0, "emergency")
        .expect_err("full queue rejects non-evicting push");
    assert_eq!(full_err.priority(), DrmpPriority::PRIORITY_0);
    assert_eq!(full_err.into_inner(), "emergency");

    // Preempting push evicts the oldest item at the lowest priority (PRIORITY_15 "low-a").
    let evicted = queue
        .push_evicting_lower_priority(DrmpPriority::PRIORITY_0, "emergency")
        .expect("PRIORITY_0 preempts PRIORITY_15")
        .expect("an item was evicted");
    assert_eq!(evicted, (DrmpPriority::PRIORITY_15, "low-a"));

    // Lower priority item cannot evict higher-or-equal priority items when full.
    let mut high_queue = DrmpPriorityQueue::new(2).expect("capacity 2");
    high_queue
        .push(DrmpPriority::PRIORITY_1, "high-1")
        .expect("slot 1");
    high_queue
        .push(DrmpPriority::PRIORITY_2, "high-2")
        .expect("slot 2");
    assert!(high_queue
        .push_evicting_lower_priority(DrmpPriority::PRIORITY_2, "equal-prio")
        .is_err());
    assert!(high_queue
        .push_evicting_lower_priority(DrmpPriority::PRIORITY_10, "lower-prio")
        .is_err());

    // Malformed DRMP on OwnedMessage enqueue fails closed without inserting into queue.
    let mut msg_queue = DrmpPriorityQueue::<OwnedMessage>::new(4).expect("msg queue");
    let bad = build_request_with_routing(APP_SWM_ID, b"home.invalid", None, Some(99), 42);
    assert!(matches!(
        msg_queue.push_message(bad, DecodeContext::default()),
        Err(DrmpMessageEnqueueError::MalformedDrmp { .. })
    ));
    assert!(msg_queue.is_empty());
}

#[test]
fn rfc7944_priority_aware_doic_abatement_protects_emergency_priority_0_and_sheds_priority_15() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::new(
        DoicTrackerConfig::default().with_abatement_policy(LossAbatementPolicy::DrmpPriorityAware),
    )
    .expect("priority-aware tracker");

    let report_50 = OcOlrReport::new_loss(1, OcReportType::Host, Some(60), 50).expect("50% OLR");
    tracker
        .apply_report(APP_SWM_ID, "aaa.home.invalid", &report_50, t0)
        .expect("apply 50% OLR");

    let count_for = |tracker: &mut DoicOverloadTracker, priority: DrmpPriority| -> usize {
        (0..100)
            .filter(|_| {
                tracker
                    .evaluate_outbound(
                        APP_SWM_ID,
                        "home.invalid",
                        Some("aaa.home.invalid"),
                        priority,
                        t0,
                    )
                    .expect("evaluate")
                    .is_throttled()
            })
            .count()
    };

    let throttled_p0 = count_for(&mut tracker, DrmpPriority::PRIORITY_0);
    let throttled_p5 = count_for(&mut tracker, DrmpPriority::PRIORITY_5);
    let throttled_p10 = count_for(&mut tracker, DrmpPriority::PRIORITY_10);
    let throttled_p15 = count_for(&mut tracker, DrmpPriority::PRIORITY_15);

    assert_eq!(
        throttled_p0, 0,
        "PRIORITY_0 protected under partial overload"
    );
    assert!(throttled_p5 < throttled_p10);
    assert_eq!(throttled_p10, 50, "default PRIORITY_10 sees exact 50% loss");
    assert_eq!(throttled_p15, 100, "lowest PRIORITY_15 shed first");

    // At 100% reduction, even PRIORITY_0 MUST throttle 100%; at 0%, even PRIORITY_15 throttles 0%.
    let report_100 = OcOlrReport::new_loss(2, OcReportType::Host, Some(60), 100).expect("100%");
    tracker
        .apply_report(APP_SWM_ID, "aaa.home.invalid", &report_100, t0)
        .expect("apply 100%");
    assert_eq!(count_for(&mut tracker, DrmpPriority::PRIORITY_0), 100);

    let report_0 = OcOlrReport::new_loss(3, OcReportType::Host, Some(60), 0).expect("0%");
    tracker
        .apply_report(APP_SWM_ID, "aaa.home.invalid", &report_0, t0)
        .expect("apply 0%");
    assert_eq!(count_for(&mut tracker, DrmpPriority::PRIORITY_15), 0);
}

#[test]
fn doic_and_drmp_diagnostics_are_redaction_safe() {
    let t0 = Instant::now();
    let mut tracker = DoicOverloadTracker::with_defaults();
    let secret_host = "secret-hss-node.private.invalid";
    let report = OcOlrReport::new_loss(1, OcReportType::Host, Some(60), 40).expect("valid");
    tracker
        .apply_report(APP_SWM_ID, secret_host, &report, t0)
        .expect("apply report");
    let rendered = format!("{tracker:?}");
    assert!(!rendered.contains(secret_host));
}

#[cfg(feature = "app-swm")]
#[test]
fn swm_overload_and_drmp_types_convert_losslessly_into_protocol_engine() {
    use opc_proto_diameter::apps::swm::{SwmOcOlr, SwmOcReportType, SwmRoutingMessagePriority};

    let swm_prio = SwmRoutingMessagePriority::new(3).expect("valid SWm DRMP");
    let drmp = DrmpPriority::from(swm_prio);
    assert_eq!(drmp, DrmpPriority::PRIORITY_3);
    assert_eq!(SwmRoutingMessagePriority::from(drmp), swm_prio);

    let swm_olr =
        SwmOcOlr::new_loss(42, SwmOcReportType::Realm, Some(90), 35).expect("valid SWm OLR");
    let report = OcOlrReport::try_from(&swm_olr).expect("convert SwmOcOlr to OcOlrReport");
    assert_eq!(report.sequence_number(), 42);
    assert_eq!(report.report_type(), OcReportType::Realm);
    assert_eq!(report.effective_validity_duration_secs(), 90);
    assert_eq!(report.reduction_percentage(), 35);
}
