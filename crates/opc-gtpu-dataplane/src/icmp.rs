//! Minimal ICMP Packet-Too-Big generation for host callers of
//! `decide_uplink_encap`.
//!
//! When a host-side encapsulator receives
//! [`UplinkEncapOutcome::RejectTooBig`](opc_gtpu_ebpf_common::UplinkEncapOutcome::RejectTooBig)
//! it can turn the typed [`GtpuPmtuSignal`] into a wire packet toward the
//! inner source here: RFC 792 type 3 code 4 with the RFC 1191 next-hop MTU
//! for IPv4, or RFC 8200 section 5 / RFC 8201 type 2 for IPv6. The eBPF tc
//! uplink reject path deliberately does not use this helper: it is a silent,
//! counted drop, and operators of that backend must size the inner MTU out
//! of band (for example MSS clamping) unless they run a host component that
//! consumes the signal. The eBPF backend's downlink tunnel-MTU enforcement
//! uses the IPv4 builder for its opt-in in-tunnel RFC 1191 error and the
//! IPv6 builder for the ordinary inner-IPv6 opt-in's RFC 4443 Packet Too Big;
//! see [`GtpPdpContext::downlink_inner_mtu`](crate::GtpPdpContext::downlink_inner_mtu).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use opc_gtpu_ebpf_common::{
    internet_checksum, GtpuPmtuSignal, ICMPV4_CODE_FRAGMENTATION_NEEDED_DF_SET,
    ICMPV4_TYPE_DESTINATION_UNREACHABLE, ICMPV6_TYPE_PACKET_TOO_BIG,
};

use opc_gtpu_ebpf_common::GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN;

/// Maximum bytes of the invoking packet quoted inside one ICMPv6 Packet Too
/// Big message: the minimum IPv6 MTU minus the outer IPv6 and ICMP headers.
const ICMPV6_MAX_QUOTE: usize = 1280 - 40 - 8;

const ICMP_ECHO_HEADER_LEN: usize = 8;
const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;

/// Build the fixed, optionless traffic-proof ICMP Echo Request inner packet.
///
/// This is crate-visible because only the affine traffic-proof dispatcher may
/// select the PAA and authenticated payload. Callers cannot use this helper to
/// construct arbitrary probe packets.
pub(crate) fn build_traffic_proof_icmp_echo_request(
    source: IpAddr,
    destination: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8; GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN],
) -> Option<Vec<u8>> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => Some(build_traffic_proof_icmpv4_echo(
            source,
            destination,
            identifier,
            sequence,
            payload,
        )),
        (IpAddr::V6(source), IpAddr::V6(destination)) => Some(build_traffic_proof_icmpv6_echo(
            source,
            destination,
            identifier,
            sequence,
            payload,
        )),
        _ => None,
    }
}

fn build_traffic_proof_icmpv4_echo(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8; GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN],
) -> Vec<u8> {
    const IPV4_HEADER_LEN: usize = 20;
    const TOTAL_LEN: u16 = (IPV4_HEADER_LEN
        + ICMP_ECHO_HEADER_LEN
        + GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN)
        as u16;
    let mut packet = vec![0; usize::from(TOTAL_LEN)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&TOTAL_LEN.to_be_bytes());
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let header_checksum = internet_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    let icmp = IPV4_HEADER_LEN;
    packet[icmp] = ICMPV4_ECHO_REQUEST;
    packet[icmp + 4..icmp + 6].copy_from_slice(&identifier.to_be_bytes());
    packet[icmp + 6..icmp + 8].copy_from_slice(&sequence.to_be_bytes());
    packet[icmp + ICMP_ECHO_HEADER_LEN..].copy_from_slice(payload);
    let checksum = internet_checksum(&packet[icmp..]);
    packet[icmp + 2..icmp + 4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

fn build_traffic_proof_icmpv6_echo(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8; GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN],
) -> Vec<u8> {
    const IPV6_HEADER_LEN: usize = 40;
    const ICMP_LEN: u16 =
        (ICMP_ECHO_HEADER_LEN + GTPU_TRAFFIC_OBSERVATION_ICMP_ECHO_CHALLENGE_PAYLOAD_LEN) as u16;
    let mut packet = vec![0; IPV6_HEADER_LEN + usize::from(ICMP_LEN)];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&ICMP_LEN.to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let icmp = IPV6_HEADER_LEN;
    packet[icmp] = ICMPV6_ECHO_REQUEST;
    packet[icmp + 4..icmp + 6].copy_from_slice(&identifier.to_be_bytes());
    packet[icmp + 6..icmp + 8].copy_from_slice(&sequence.to_be_bytes());
    packet[icmp + ICMP_ECHO_HEADER_LEN..].copy_from_slice(payload);

    let mut checksum_input = Vec::with_capacity(40 + usize::from(ICMP_LEN));
    checksum_input.extend_from_slice(&source.octets());
    checksum_input.extend_from_slice(&destination.octets());
    checksum_input.extend_from_slice(&u32::from(ICMP_LEN).to_be_bytes());
    checksum_input.extend_from_slice(&[0, 0, 0, 58]);
    checksum_input.extend_from_slice(&packet[icmp..]);
    let checksum = internet_checksum(&checksum_input);
    packet[icmp + 2..icmp + 4].copy_from_slice(&checksum.to_be_bytes());
    packet
}

/// Build an ICMPv4 Destination Unreachable "fragmentation needed and DF set"
/// message (RFC 792 type 3 code 4) with the RFC 1191 next-hop MTU, quoting
/// the invoking IPv4 header and its first 64 bits as required by RFC 792.
///
/// `signal` must be [`GtpuPmtuSignal::Icmpv4FragmentationNeeded`] and
/// `invoking_packet` must start with a complete IPv4 header followed by at
/// least eight payload bytes; anything else returns `None`.
#[must_use]
pub fn build_icmpv4_packet_too_big(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    signal: GtpuPmtuSignal,
    invoking_packet: &[u8],
) -> Option<Vec<u8>> {
    let GtpuPmtuSignal::Icmpv4FragmentationNeeded { inner_mtu } = signal else {
        return None;
    };
    let version_ihl = *invoking_packet.first()?;
    let ihl = usize::from(version_ihl & 0x0f) * 4;
    if version_ihl >> 4 != 4 || ihl < 20 || invoking_packet.len() < ihl + 8 {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([invoking_packet[2], invoking_packet[3]]));
    let datagram_len = invoking_packet.len().min(total_len);
    if datagram_len < ihl + 8 {
        return None;
    }
    let quote = &invoking_packet[..ihl + 8];

    let total_length = u16::try_from(20 + 8 + quote.len()).ok()?;
    let mut packet = Vec::with_capacity(usize::from(total_length));
    packet.push(0x45);
    packet.push(0);
    packet.extend_from_slice(&total_length.to_be_bytes());
    packet.extend_from_slice(&[0, 0]); // identification
    packet.extend_from_slice(&[0, 0]); // flags/fragment offset
    packet.push(64); // TTL
    packet.push(1); // ICMPv4
    packet.extend_from_slice(&[0, 0]); // header checksum (filled below)
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());
    let header_checksum = internet_checksum(&packet);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    let icmp_offset = packet.len();
    packet.push(ICMPV4_TYPE_DESTINATION_UNREACHABLE);
    packet.push(ICMPV4_CODE_FRAGMENTATION_NEEDED_DF_SET);
    packet.extend_from_slice(&[0, 0]); // checksum (filled below)
    packet.extend_from_slice(&[0, 0]); // unused
    packet.extend_from_slice(&inner_mtu.to_be_bytes()); // RFC 1191 next-hop MTU
    packet.extend_from_slice(quote);
    let icmp_checksum = internet_checksum(&packet[icmp_offset..]);
    packet[icmp_offset + 2..icmp_offset + 4].copy_from_slice(&icmp_checksum.to_be_bytes());
    Some(packet)
}

/// Return the wire addresses of the RFC 4443 Packet Too Big generated for this
/// invoking IPv6 packet.
///
/// The error's source is the invoking packet's own destination: the subscriber
/// address whose path is too small, and the only inner source the PGW's
/// anti-spoofing admits. Its destination is the invoking packet's source, the
/// originator whose path MTU must shrink. Failing to invert the invoking order
/// would address the error from the originator to the subscriber.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn icmpv6_ptb_addresses(invoking: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr)> {
    if invoking.len() < 40 || invoking[0] >> 4 != 6 {
        return None;
    }
    let mut error_source = [0_u8; 16];
    error_source.copy_from_slice(&invoking[24..40]);
    let mut error_destination = [0_u8; 16];
    error_destination.copy_from_slice(&invoking[8..24]);
    Some((
        Ipv6Addr::from(error_source),
        Ipv6Addr::from(error_destination),
    ))
}

/// Build an ICMPv6 Packet Too Big message (RFC 8200 section 5, RFC 8201 type
/// 2) quoting as much of the invoking packet as fits within the minimum IPv6
/// MTU.
///
/// `signal` must be [`GtpuPmtuSignal::Icmpv6PacketTooBig`] and
/// `invoking_packet` must start with a complete 40-byte IPv6 header;
/// anything else returns `None`.
#[must_use]
pub fn build_icmpv6_packet_too_big(
    source: Ipv6Addr,
    destination: Ipv6Addr,
    signal: GtpuPmtuSignal,
    invoking_packet: &[u8],
) -> Option<Vec<u8>> {
    let GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu } = signal else {
        return None;
    };
    if invoking_packet.len() < 40 || invoking_packet[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([invoking_packet[4], invoking_packet[5]]));
    // Bound against the IPv6 header's declared Payload Length so trailing L2
    // link padding is never quoted, while preserving RFC 2675 Hop-by-Hop
    // jumbograms (`Payload Length == 0` with `Next Header == 0`).
    let declared_len = if payload_len == 0 && invoking_packet[6] == 0 {
        invoking_packet.len()
    } else {
        40_usize.saturating_add(payload_len)
    };
    let quote_len = invoking_packet
        .len()
        .min(declared_len)
        .min(ICMPV6_MAX_QUOTE);

    let mut packet = Vec::with_capacity(40 + 8 + quote_len);
    // Outer IPv6 header: version, payload length, next header 58, hop limit.
    packet.push(0x60);
    packet.extend_from_slice(&[0, 0, 0]);
    let payload_length = u16::try_from(8 + quote_len).ok()?;
    packet.extend_from_slice(&payload_length.to_be_bytes());
    packet.push(58); // ICMPv6
    packet.push(64); // hop limit
    packet.extend_from_slice(&source.octets());
    packet.extend_from_slice(&destination.octets());

    let icmp_offset = packet.len();
    packet.push(ICMPV6_TYPE_PACKET_TOO_BIG);
    packet.push(0); // code
    packet.extend_from_slice(&[0, 0]); // checksum (filled below)
    packet.extend_from_slice(&u32::from(inner_mtu).to_be_bytes());
    packet.extend_from_slice(&invoking_packet[..quote_len]);

    // Pseudo-header checksum over source, destination, upper-layer length,
    // and next header, then the ICMPv6 message.
    let mut checksum_input = Vec::with_capacity(40 + packet.len() - icmp_offset);
    checksum_input.extend_from_slice(&source.octets());
    checksum_input.extend_from_slice(&destination.octets());
    checksum_input.extend_from_slice(&u32::from(payload_length).to_be_bytes());
    checksum_input.extend_from_slice(&[0, 0, 0, 58]);
    checksum_input.extend_from_slice(&packet[icmp_offset..]);
    let checksum = internet_checksum(&checksum_input);
    packet[icmp_offset + 2..icmp_offset + 4].copy_from_slice(&checksum.to_be_bytes());
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL_LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const UE: Ipv4Addr = Ipv4Addr::new(10, 45, 0, 2);

    fn invoking_ipv4(payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut packet = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 10, 45, 0, 2, 198, 51, 100, 7,
        ];
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn icmpv4_ptb_matches_rfc1191_layout_and_verifies_checksums() {
        let signal = GtpuPmtuSignal::Icmpv4FragmentationNeeded { inner_mtu: 1464 };
        let invoking = invoking_ipv4(b"0123456789abcdef");
        let packet = build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &invoking).unwrap();

        // IPv4 header.
        assert_eq!(packet[0], 0x45);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 20 + 8 + 28);
        assert_eq!(packet[8], 64);
        assert_eq!(packet[9], 1);
        assert_eq!(&packet[12..16], &TUNNEL_LOCAL.octets());
        assert_eq!(&packet[16..20], &UE.octets());
        assert_eq!(internet_checksum(&packet[..20]), 0, "IPv4 header checksum");

        // ICMP header: type 3 code 4, zero unused, RFC 1191 MTU.
        assert_eq!(packet[20], 3);
        assert_eq!(packet[21], 4);
        assert_eq!(&packet[24..26], &[0, 0]);
        assert_eq!(u16::from_be_bytes([packet[26], packet[27]]), 1464);
        assert_eq!(internet_checksum(&packet[20..]), 0, "ICMP checksum");

        // Quote: the complete invoking IPv4 header plus its first 64 bits.
        assert_eq!(&packet[28..], &invoking[..28]);
    }

    #[test]
    fn icmpv4_ptb_rejects_wrong_signal_and_short_invoking_packet() {
        let v6_signal = GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1464 };
        assert!(build_icmpv4_packet_too_big(
            TUNNEL_LOCAL,
            UE,
            v6_signal,
            &invoking_ipv4(b"01234567")
        )
        .is_none());
        let signal = GtpuPmtuSignal::Icmpv4FragmentationNeeded { inner_mtu: 1464 };
        assert!(build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &[]).is_none());
        assert!(build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &[0x45; 27]).is_none());
        // IPv6-looking invoking packet is rejected on the IPv4 path.
        assert!(build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &[0x60; 48]).is_none());
    }

    #[test]
    fn icmpv6_ptb_matches_rfc8201_layout_and_verifies_checksum() {
        let signal = GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1464 };
        let mut invoking = vec![0x60; 48];
        invoking[6] = 6; // next header TCP
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let packet = build_icmpv6_packet_too_big(source, destination, signal, &invoking).unwrap();

        assert_eq!(packet[0] >> 4, 6);
        assert_eq!(u16::from_be_bytes([packet[4], packet[5]]), 8 + 48);
        assert_eq!(packet[6], 58);
        assert_eq!(&packet[8..24], &source.octets());
        assert_eq!(&packet[24..40], &destination.octets());

        assert_eq!(packet[40], 2);
        assert_eq!(packet[41], 0);
        assert_eq!(
            u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]),
            1464
        );
        assert_eq!(&packet[48..], &invoking[..]);

        // Verify the pseudo-header checksum the same way the receiver does.
        let mut check = Vec::new();
        check.extend_from_slice(&source.octets());
        check.extend_from_slice(&destination.octets());
        check.extend_from_slice(&(8_u32 + 48).to_be_bytes());
        check.extend_from_slice(&[0, 0, 0, 58]);
        check.extend_from_slice(&packet[40..]);
        assert_eq!(internet_checksum(&check), 0, "ICMPv6 checksum");
    }

    #[test]
    fn icmpv6_ptb_bounds_the_quote_to_the_minimum_ipv6_mtu() {
        let signal = GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1280 };
        let invoking = vec![0x60; 9000];
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let packet = build_icmpv6_packet_too_big(source, destination, signal, &invoking).unwrap();
        assert_eq!(packet.len(), 1280);
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]),
            (1280 - 40) as u16
        );
    }

    #[test]
    fn icmpv6_ptb_is_addressed_from_the_invoking_destination_to_its_source() {
        let originator: Ipv6Addr = "2001:db8:ffff::8".parse().unwrap();
        let subscriber: Ipv6Addr = "2001:db8:45:1::abcd".parse().unwrap();
        let mut invoking = vec![0x60, 0, 0, 0];
        let payload = vec![0x5a; 1_400 - 40];
        invoking.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        invoking.extend_from_slice(&[17, 64]);
        invoking.extend_from_slice(&originator.octets()); // invoking source
        invoking.extend_from_slice(&subscriber.octets()); // invoking destination
        invoking.extend_from_slice(&payload);

        // The error reports from the subscriber (the invoking destination) to
        // the originator (the invoking source), never the other way round.
        let (error_source, error_destination) =
            icmpv6_ptb_addresses(&invoking).expect("valid invoking IPv6 packet");
        assert_eq!(error_source, subscriber);
        assert_eq!(error_destination, originator);

        let error = build_icmpv6_packet_too_big(
            error_source,
            error_destination,
            GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1_300 },
            &invoking,
        )
        .unwrap();
        assert_eq!(&error[8..24], &subscriber.octets(), "outer IPv6 source");
        assert_eq!(
            &error[24..40],
            &originator.octets(),
            "outer IPv6 destination"
        );

        assert!(icmpv6_ptb_addresses(&[0x60; 39]).is_none());
        assert!(icmpv6_ptb_addresses(&[0x45; 40]).is_none());
    }

    #[test]
    fn icmpv6_ptb_rejects_wrong_signal_and_non_ipv6_invoking_packet() {
        let v4_signal = GtpuPmtuSignal::Icmpv4FragmentationNeeded { inner_mtu: 1464 };
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();
        assert!(build_icmpv6_packet_too_big(source, destination, v4_signal, &[0x60; 40]).is_none());
        let signal = GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1464 };
        assert!(build_icmpv6_packet_too_big(source, destination, signal, &[0x45; 40]).is_none());
        assert!(build_icmpv6_packet_too_big(source, destination, signal, &[0x60; 39]).is_none());
    }

    #[test]
    fn icmpv4_ptb_bounds_quote_across_option_headers_and_excludes_l2_padding() {
        let signal = GtpuPmtuSignal::Icmpv4FragmentationNeeded { inner_mtu: 1380 };
        // RFC 792 / RFC 1812 §4.3.2.3: quote IHL * 4 + 8 octets across all valid
        // header lengths 20..=60 (IHL 5..=15), keeping total IPv4 length <= 96 <= 576.
        for ihl_words in 5_u8..=15 {
            let ihl = usize::from(ihl_words) * 4;
            let mut invoking = vec![0x40 | ihl_words, 0];
            let total_len = u16::try_from(ihl + 64).unwrap();
            invoking.extend_from_slice(&total_len.to_be_bytes());
            invoking.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, 17, 0, 0]);
            invoking.extend_from_slice(&UE.octets());
            invoking.extend_from_slice(&[198, 51, 100, 7]);
            // Pad IPv4 options (NOPs + EOL) to `ihl`, followed by recognizable payload.
            invoking.resize(ihl, 1);
            if ihl > 20 {
                invoking[ihl - 1] = 0;
            }
            for byte in 0..64_u8 {
                invoking.push(0xa0 + byte);
            }
            let hdr_csum = internet_checksum(&invoking[..ihl]);
            invoking[10..12].copy_from_slice(&hdr_csum.to_be_bytes());

            let packet = build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &invoking).unwrap();
            assert_eq!(packet.len(), 20 + 8 + ihl + 8);
            assert!(packet.len() <= 576);
            assert_eq!(internet_checksum(&packet[..20]), 0);
            assert_eq!(internet_checksum(&packet[20..]), 0);
            assert_eq!(&packet[28..], &invoking[..ihl + 8]);
        }

        // L2 Ethernet minimum-frame trailer padding beyond IPv4 Total Length must
        // never satisfy the 8-byte payload requirement or be quoted into ICMPv4.
        for bad_total_len in [12_u16, 20, 24, 27] {
            let mut padded = vec![0xee; 46];
            padded[0] = 0x45;
            padded[2..4].copy_from_slice(&bad_total_len.to_be_bytes());
            padded[8] = 64;
            padded[9] = 17;
            assert!(
                build_icmpv4_packet_too_big(TUNNEL_LOCAL, UE, signal, &padded).is_none(),
                "total_len={bad_total_len} with L2 trailer padding must not quote padding bytes"
            );
        }
    }

    #[test]
    fn icmpv6_ptb_excludes_l2_padding_beyond_declared_payload_and_caps_at_1232() {
        let signal = GtpuPmtuSignal::Icmpv6PacketTooBig { inner_mtu: 1280 };
        let source: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::2".parse().unwrap();

        // A 140-octet IPv6 packet (Payload Length = 100) inside a 200-octet buffer
        // with 60 octets of L2 trailer padding must quote only the 140 IPv6 octets.
        let mut padded = vec![0x60, 0, 0, 0];
        padded.extend_from_slice(&100_u16.to_be_bytes());
        padded.extend_from_slice(&[17, 64]);
        padded.extend_from_slice(&destination.octets());
        padded.extend_from_slice(&source.octets());
        padded.extend(std::iter::repeat_n(0x5a, 100));
        padded.extend(std::iter::repeat_n(0xee, 60));
        assert_eq!(padded.len(), 200);

        let error = build_icmpv6_packet_too_big(source, destination, signal, &padded).unwrap();
        assert_eq!(error.len(), 40 + 8 + 140);
        assert_eq!(&error[48..], &padded[..140]);
        assert!(!error[48..].contains(&0xee));

        // RFC 4443 §2.4(c): exact boundary around the 1,232-octet quote ceiling
        // (1,280-octet minimum IPv6 MTU minus 40-octet outer IPv6 and 8-octet ICMPv6).
        for (invoking_len, expected_quote) in [
            (1231_usize, 1231_usize),
            (1232, 1232),
            (1233, 1232),
            (9000, 1232),
        ] {
            let payload_len = u16::try_from(invoking_len - 40).unwrap();
            let mut invoking = vec![0x60, 0, 0, 0];
            invoking.extend_from_slice(&payload_len.to_be_bytes());
            invoking.extend_from_slice(&[17, 64]);
            invoking.extend_from_slice(&destination.octets());
            invoking.extend_from_slice(&source.octets());
            invoking.extend((0..usize::from(payload_len)).map(|i| (i % 251) as u8));
            invoking.extend(std::iter::repeat_n(0xee, 32));

            let packet =
                build_icmpv6_packet_too_big(source, destination, signal, &invoking).unwrap();
            assert_eq!(packet.len(), 40 + 8 + expected_quote);
            assert!(packet.len() <= 1280);
            assert_eq!(&packet[48..], &invoking[..expected_quote]);

            let outer_payload = u16::from_be_bytes([packet[4], packet[5]]);
            let mut check = Vec::with_capacity(40 + usize::from(outer_payload));
            check.extend_from_slice(&source.octets());
            check.extend_from_slice(&destination.octets());
            check.extend_from_slice(&u32::from(outer_payload).to_be_bytes());
            check.extend_from_slice(&[0, 0, 0, 58]);
            check.extend_from_slice(&packet[40..]);
            assert_eq!(internet_checksum(&check), 0);
        }
    }
}
