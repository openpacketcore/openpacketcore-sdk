//! RFC 8200 §4.5 IPv6 fragment reassembly timer expiration isolation and
//! RFC 5722 / RFC 6946 safety contract tests.

use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use opc_gtpu_dataplane::{
    Ipv6ExpiredFragmentTrain, Ipv6FragmentReassembler, Ipv6FragmentReassemblyConfig,
    Ipv6FragmentReassemblyCounters, Ipv6FragmentReassemblyError, Ipv6FragmentReassemblyOutcome,
    IPV6_FRAGMENT_REASSEMBLY_TIMEOUT,
};

fn build_ipv6_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    extension_headers: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = u16::try_from(extension_headers.len() + payload.len()).unwrap();
    let mut pkt = Vec::with_capacity(40 + usize::from(payload_len));
    pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(&payload_len.to_be_bytes());
    pkt.push(next_header);
    pkt.push(64);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    pkt.extend_from_slice(extension_headers);
    pkt.extend_from_slice(payload);
    pkt
}

#[allow(clippy::too_many_arguments)]
fn build_ipv6_fragment(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    unfragmentable_next_header: u8,
    unfragmentable_extensions: &[u8],
    inner_next_header: u8,
    offset_octets: usize,
    more_fragments: bool,
    identification: u32,
    fragment_payload: &[u8],
) -> Vec<u8> {
    assert_eq!(offset_octets % 8, 0);
    let offset_units = u16::try_from(offset_octets / 8).unwrap();
    let off_and_flags = (offset_units << 3) | u16::from(more_fragments);
    let mut ext = Vec::with_capacity(unfragmentable_extensions.len() + 8);
    ext.extend_from_slice(unfragmentable_extensions);
    ext.push(inner_next_header);
    ext.push(0); // Reserved
    ext.extend_from_slice(&off_and_flags.to_be_bytes());
    ext.extend_from_slice(&identification.to_be_bytes());
    build_ipv6_packet(src, dst, unfragmentable_next_header, &ext, fragment_payload)
}

#[test]
fn ipv6_reassembly_timer_expiration_isolates_drop_to_incomplete_train() {
    assert_eq!(IPV6_FRAGMENT_REASSEMBLY_TIMEOUT, Duration::from_secs(60));
    let mut reassembler = Ipv6FragmentReassembler::default();
    let t0 = Instant::now();

    let src_a: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let dst_a: Ipv6Addr = "2001:db8:2::20".parse().unwrap();
    let src_b: Ipv6Addr = "2001:db8:1::11".parse().unwrap();
    let dst_b: Ipv6Addr = "2001:db8:2::21".parse().unwrap();

    // Train A starts at t0 (first fragment at offset 0, M=1), and receives a
    // second middle fragment at t0 + 50s, but never receives its final fragment.
    // Per RFC 8200 §4.5, the 60s timer starts at reception of the *first-arriving*
    // fragment (t0), so Train A MUST expire at t0 + 60s (NOT t0 + 110s!).
    let a_frag0 = build_ipv6_fragment(src_a, dst_a, 44, &[], 17, 0, true, 0x1111_2222, &[0xa1; 16]);
    let a_frag1 = build_ipv6_fragment(
        src_a,
        dst_a,
        44,
        &[],
        17,
        16,
        true,
        0x1111_2222,
        &[0xa2; 16],
    );

    // Train B starts at t0 + 25s (same addresses, different ID) and Train C
    // starts at t0 + 30s (different scope, identical addresses AND ID as Train A!).
    let b_frag0 = build_ipv6_fragment(src_a, dst_a, 44, &[], 17, 0, true, 0x3333_4444, &[0xb1; 24]);
    let b_frag1 = build_ipv6_fragment(
        src_a,
        dst_a,
        44,
        &[],
        17,
        24,
        false,
        0x3333_4444,
        &[0xb2; 10],
    );

    let c_frag1_out_of_order = build_ipv6_fragment(
        src_a,
        dst_a,
        44,
        &[],
        6,
        16,
        false,
        0x1111_2222,
        &[0xc2; 12],
    );
    let c_frag0_out_of_order =
        build_ipv6_fragment(src_a, dst_a, 44, &[], 6, 0, true, 0x1111_2222, &[0xc1; 16]);

    assert_eq!(
        reassembler.ingest(1, &a_frag0, t0).unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(
        reassembler
            .ingest(1, &b_frag0, t0 + Duration::from_secs(25))
            .unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(
        reassembler
            .ingest(2, &c_frag1_out_of_order, t0 + Duration::from_secs(30))
            .unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(
        reassembler
            .ingest(1, &a_frag1, t0 + Duration::from_secs(50))
            .unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(reassembler.active_trains(), 3);

    // At t0 + 59s, no train has reached 60s yet.
    assert!(reassembler.expire(t0 + Duration::from_secs(59)).is_empty());
    assert_eq!(reassembler.active_trains(), 3);

    // Unfragmented packets pass through untouched without affecting any train.
    let unfragmented = build_ipv6_packet(src_b, dst_b, 17, &[], &[0xdd; 20]);
    assert_eq!(
        reassembler
            .ingest(1, &unfragmented, t0 + Duration::from_secs(59))
            .unwrap(),
        Ipv6FragmentReassemblyOutcome::Unfragmented
    );
    assert_eq!(reassembler.active_trains(), 3);

    // At t0 + 60s, ONLY Train A expires (even though it got a fragment at t0 + 50s).
    let expired = reassembler.expire(t0 + Duration::from_secs(60));
    assert_eq!(
        expired,
        vec![Ipv6ExpiredFragmentTrain {
            first_fragment_received: true,
            buffered_fragments: 2,
        }]
    );
    assert_eq!(reassembler.active_trains(), 2);

    // A late tail fragment for already-expired Train A at t0 + 61s starts a
    // fresh incomplete train rather than reviving the discarded fragments.
    let a_late_tail = build_ipv6_fragment(
        src_a,
        dst_a,
        44,
        &[],
        17,
        32,
        false,
        0x1111_2222,
        &[0xa3; 8],
    );
    assert_eq!(
        reassembler
            .ingest(1, &a_late_tail, t0 + Duration::from_secs(61))
            .unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );

    // Concurrent Train B (started at t0 + 25s) and Train C (started at t0 + 30s
    // in scope 2 with the same ID as Train A) both complete cleanly at t0 + 62s!
    let Ipv6FragmentReassemblyOutcome::Reassembled(reassembled_b) = reassembler
        .ingest(1, &b_frag1, t0 + Duration::from_secs(62))
        .unwrap()
    else {
        panic!("concurrent Train B must reassemble unaffected by Train A expiry");
    };
    let mut expected_b_payload = vec![0xb1; 24];
    expected_b_payload.extend_from_slice(&[0xb2; 10]);
    assert_eq!(
        reassembled_b.as_ref(),
        build_ipv6_packet(src_a, dst_a, 17, &[], &expected_b_payload).as_slice()
    );

    let Ipv6FragmentReassemblyOutcome::Reassembled(reassembled_c) = reassembler
        .ingest(2, &c_frag0_out_of_order, t0 + Duration::from_secs(62))
        .unwrap()
    else {
        panic!("concurrent Train C in scope 2 must reassemble unaffected by Train A expiry");
    };
    let mut expected_c_payload = vec![0xc1; 16];
    expected_c_payload.extend_from_slice(&[0xc2; 12]);
    assert_eq!(
        reassembled_c.as_ref(),
        build_ipv6_packet(src_a, dst_a, 6, &[], &expected_c_payload).as_slice()
    );

    // Now expire the orphan `a_late_tail` (which never received offset 0!) at t0 + 121s:
    // RFC 8200 §4.5 distinguishes `first_fragment_received == false`.
    let expired_late = reassembler.expire(t0 + Duration::from_secs(121));
    assert_eq!(
        expired_late,
        vec![Ipv6ExpiredFragmentTrain {
            first_fragment_received: false,
            buffered_fragments: 1,
        }]
    );
    assert_eq!(reassembler.active_trains(), 0);
    assert_eq!(reassembler.inflight_bytes(), 0);
    assert_eq!(
        reassembler.counters(),
        Ipv6FragmentReassemblyCounters {
            unfragmented_passthrough: 1,
            packets_reassembled: 2,
            trains_expired: 2,
            fragments_discarded_expired: 3,
            trains_discarded_overlap: 0,
            malformed_fragments: 0,
            capacity_exhausted: 0,
        }
    );
}

#[test]
fn ipv6_reassembly_atomic_fragments_overlap_discard_unfragmentable_headers_and_redaction() {
    let config = Ipv6FragmentReassemblyConfig::new(4, 8, 4096).unwrap();
    let mut reassembler = Ipv6FragmentReassembler::with_config(config);
    let t0 = Instant::now();
    let src: Ipv6Addr = "2001:db8:cafe::1".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8:cafe::2".parse().unwrap();

    // 1. Unfragmentable Part with Destination Options (60) before Fragment Header (44):
    // Reassembly must rewrite the Destination Options Next Header from 44 -> 17 (UDP)!
    let dest_opts = [44_u8, 0, 1, 4, 0, 0, 0, 0]; // 8-byte Destination Options header pointing to 44
    let f0 = build_ipv6_fragment(src, dst, 60, &dest_opts, 17, 0, true, 77, &[0x11; 16]);
    let f1 = build_ipv6_fragment(src, dst, 60, &dest_opts, 17, 16, false, 77, &[0x22; 5]);

    assert_eq!(
        reassembler.ingest(9, &f0, t0).unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );

    // 2. RFC 8200 §4.5 / RFC 6946 atomic fragment (offset == 0, M == 0) with the
    // SAME (scope, src, dst, id = 77) MUST be processed independently without
    // interfering with the in-flight train 77!
    let atomic = build_ipv6_fragment(src, dst, 44, &[], 58, 0, false, 77, &[0x99; 12]);
    let Ipv6FragmentReassemblyOutcome::Reassembled(atomic_out) =
        reassembler.ingest(9, &atomic, t0).unwrap()
    else {
        panic!("atomic fragment must reassemble immediately");
    };
    assert_eq!(
        atomic_out.as_ref(),
        build_ipv6_packet(src, dst, 58, &[], &[0x99; 12]).as_slice()
    );
    assert_eq!(reassembler.active_trains(), 1);

    // Debug formatting must never leak subscriber addresses or fragment IDs.
    let debug = format!("{reassembler:?}");
    for secret in ["2001:db8", "cafe", "77"] {
        assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
    }

    // Complete train 77 and verify Unfragmentable Part Next Header restoration.
    let Ipv6FragmentReassemblyOutcome::Reassembled(with_ext) =
        reassembler.ingest(9, &f1, t0).unwrap()
    else {
        panic!("in-flight train 77 must still complete after atomic fragment");
    };
    let expected_dest_opts = [17_u8, 0, 1, 4, 0, 0, 0, 0];
    let mut expected_payload = vec![0x11; 16];
    expected_payload.extend_from_slice(&[0x22; 5]);
    assert_eq!(
        with_ext.as_ref(),
        build_ipv6_packet(src, dst, 60, &expected_dest_opts, &expected_payload).as_slice()
    );

    // 3. RFC 8200 §4.5 / RFC 5722 overlapping fragments discard ONLY the
    // offending train while leaving a concurrent healthy train intact.
    let good0 = build_ipv6_fragment(src, dst, 44, &[], 17, 0, true, 88, &[0x33; 8]);
    let good1 = build_ipv6_fragment(src, dst, 44, &[], 17, 8, false, 88, &[0x44; 8]);
    let bad0 = build_ipv6_fragment(src, dst, 44, &[], 17, 0, true, 99, &[0x55; 16]);
    let bad_overlap = build_ipv6_fragment(src, dst, 44, &[], 17, 8, false, 99, &[0x66; 16]);

    assert_eq!(
        reassembler.ingest(9, &good0, t0).unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(
        reassembler.ingest(9, &bad0, t0).unwrap(),
        Ipv6FragmentReassemblyOutcome::Buffered
    );
    assert_eq!(
        reassembler.ingest(9, &bad_overlap, t0).unwrap_err(),
        Ipv6FragmentReassemblyError::OverlappingFragment
    );
    assert_eq!(reassembler.active_trains(), 1);
    assert!(matches!(
        reassembler.ingest(9, &good1, t0).unwrap(),
        Ipv6FragmentReassemblyOutcome::Reassembled(_)
    ));

    // 4. Non-8-octet fragment length with M=1 is rejected without disturbing state.
    let unaligned = build_ipv6_fragment(src, dst, 44, &[], 17, 0, true, 105, &[0x77; 13]);
    assert_eq!(
        reassembler.ingest(9, &unaligned, t0).unwrap_err(),
        Ipv6FragmentReassemblyError::UnalignedFragment
    );
    assert_eq!(reassembler.active_trains(), 0);

    // 5. Fragment exceeding 65,535-octet IPv6 Payload Length ceiling is rejected.
    let too_big = build_ipv6_fragment(src, dst, 44, &[], 17, 65_520, false, 106, &[0x88; 24]);
    assert_eq!(
        reassembler.ingest(9, &too_big, t0).unwrap_err(),
        Ipv6FragmentReassemblyError::PayloadTooLarge
    );
    assert_eq!(reassembler.active_trains(), 0);
}
