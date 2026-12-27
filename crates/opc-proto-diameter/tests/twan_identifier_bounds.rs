#![cfg(feature = "base")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use opc_proto_diameter::avp::twan::{
    TwanIdentifierAvp, TwanIdentifierAvpErrorCode, TwanLogicalAccessId, TwanPlmnId,
    TwanRelayIdentity, AVP_3GPP_TWAN_IDENTIFIER, TWAN_FLAG_BSSIDI, TWAN_FLAG_CAI, TWAN_FLAG_LAII,
    TWAN_FLAG_OPNAI, TWAN_FLAG_PLMNI, VENDOR_ID_3GPP,
};
use opc_proto_diameter::{AvpCode, AvpFlags, RawAvp, VendorId};
use opc_protocol::{BorrowDecode, DecodeContext, DecodeErrorCode, EncodeContext, ValidationLevel};

fn put_u24(dst: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).expect("fits u32");
    dst.extend_from_slice(&value.to_be_bytes()[1..]);
}

fn raw_vendor_avp(code: AvpCode, flags: u8, vendor_id: Option<VendorId>, value: &[u8]) -> Vec<u8> {
    let header_len = if vendor_id.is_some() { 12 } else { 8 };
    let length = header_len + value.len();
    let padded = (length + 3) & !3;
    let mut wire = Vec::with_capacity(padded);
    wire.extend_from_slice(&code.get().to_be_bytes());
    wire.push(flags);
    put_u24(&mut wire, length);
    if let Some(vendor) = vendor_id {
        wire.extend_from_slice(&vendor.get().to_be_bytes());
    }
    wire.extend_from_slice(value);
    wire.resize(padded, 0);
    wire
}

#[test]
fn ts29061_ts29274_twan_identifier_avp_round_trips_ssid_bounds_and_exact_6_octet_bssid() {
    // 1-octet minimum SSID and 32-octet maximum SSID with 6-octet BSSID.
    for ssid in [b"a".to_vec(), vec![b'W'; 32]] {
        let bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let plmn = TwanPlmnId::try_from_bcd([0x00, 0xf1, 0x10]).expect("MCC 001, MNC 01");
        let lai = TwanLogicalAccessId::try_new(
            TwanRelayIdentity::IpAddress(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            b"circuit-42".to_vec(),
        )
        .expect("valid LAI");
        let built = TwanIdentifierAvp::try_new(ssid.clone())
            .expect("valid SSID bound")
            .with_bssid(bssid)
            .with_civic_address(b"CA\x03\x04City".to_vec())
            .expect("valid civic")
            .with_plmn(plmn)
            .expect("valid PLMN")
            .with_logical_access_id(lai);

        let mut encoded = BytesMut::new();
        built
            .encode_avp(&mut encoded, true, EncodeContext::default())
            .expect("encode TWAN-Identifier AVP");
        let (rest, raw) =
            RawAvp::decode(&encoded, DecodeContext::conservative()).expect("decode RawAvp");
        assert!(rest.is_empty());
        assert_eq!(raw.header.code, AVP_3GPP_TWAN_IDENTIFIER);
        assert_eq!(raw.header.vendor_id, Some(VENDOR_ID_3GPP));
        assert!(raw.header.flags.is_mandatory());

        let decoded = TwanIdentifierAvp::decode_avp(&raw, DecodeContext::conservative())
            .expect("decode TWAN");
        assert_eq!(decoded, built);
        assert_eq!(decoded.ssid(), ssid.as_slice());
        assert_eq!(decoded.bssid(), Some(bssid));
        assert_eq!(decoded.plmn(), Some(plmn));
    }

    // IPv6 relay + DNS label-encoded FQDN relay round-trip cleanly too.
    let ipv6_lai = TwanLogicalAccessId::try_new(
        TwanRelayIdentity::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Vec::new(),
    )
    .expect("IPv6 LAI");
    let fqdn_lai = TwanLogicalAccessId::try_new(
        TwanRelayIdentity::Fqdn(vec![5, b'r', b'e', b'l', b'a', b'y', 3, b'l', b'a', b'b']),
        b"port-7".to_vec(),
    )
    .expect("FQDN LAI");
    for lai in [ipv6_lai, fqdn_lai] {
        let avp = TwanIdentifierAvp::try_new(b"corp-wifi".to_vec())
            .expect("valid")
            .with_operator_name(b"1operator.example".to_vec())
            .expect("operator")
            .with_logical_access_id(lai);
        let mut payload = BytesMut::new();
        avp.encode_payload(&mut payload).expect("encode payload");
        let decoded = TwanIdentifierAvp::decode_payload(&payload, DecodeContext::default(), 0)
            .expect("decode payload");
        assert_eq!(decoded, avp);
    }
}

#[test]
fn ts29274_twan_identifier_rejects_empty_overlong_and_truncated_ssid() {
    assert_eq!(
        TwanIdentifierAvp::try_new(Vec::new())
            .expect_err("0-octet SSID rejected")
            .code(),
        TwanIdentifierAvpErrorCode::EmptySsid
    );
    assert_eq!(
        TwanIdentifierAvp::try_new(vec![b'x'; 33])
            .expect_err("33-octet SSID rejected")
            .code(),
        TwanIdentifierAvpErrorCode::SsidTooLong
    );

    // Wire decode: 0-octet SSID ([flags=0, ssid_len=0]) rejected.
    assert!(TwanIdentifierAvp::decode_payload(&[0x00, 0x00], DecodeContext::default(), 0).is_err());

    // Wire decode: 33-octet SSID ([flags=0, ssid_len=33, 33 bytes...]) rejected.
    let mut overlong = vec![0x00, 33];
    overlong.extend_from_slice(&[b'a'; 33]);
    assert!(TwanIdentifierAvp::decode_payload(&overlong, DecodeContext::default(), 0).is_err());

    // Wire decode: truncated SSID (declared ssid_len=8, only 5 octets present) rejected.
    let truncated = [0x00, 8, b'w', b'l', b'a', b'n', b'1'];
    let err = TwanIdentifierAvp::decode_payload(&truncated, DecodeContext::default(), 0)
        .expect_err("truncated SSID must fail");
    assert!(matches!(
        err.code(),
        DecodeErrorCode::InvalidLength { .. } | DecodeErrorCode::Truncated
    ));

    // Wire decode: payload shorter than 2-byte header rejected.
    assert!(TwanIdentifierAvp::decode_payload(&[0x00], DecodeContext::default(), 0).is_err());
}

#[test]
fn ts29274_twan_identifier_rejects_truncated_and_trailing_overlong_bssid_octets() {
    // BSSIDI set (0x01) with 0, 1, 5 BSSID octets (< 6 required octets) MUST fail!
    for short_bssid_len in [0usize, 1, 5] {
        let mut wire = vec![TWAN_FLAG_BSSIDI, 4, b't', b'e', b's', b't'];
        wire.extend(std::iter::repeat_n(0x02, short_bssid_len));
        assert!(
            TwanIdentifierAvp::decode_payload(&wire, DecodeContext::default(), 0).is_err(),
            "BSSID with {short_bssid_len} octets must be rejected"
        );
    }

    // BSSIDI set (0x01) with 7 octets (1 extra trailing octet when no other flag is set) MUST fail!
    let mut seven_bssid = vec![TWAN_FLAG_BSSIDI, 4, b't', b'e', b's', b't'];
    seven_bssid.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    assert!(
        TwanIdentifierAvp::decode_payload(&seven_bssid, DecodeContext::default(), 0).is_err(),
        "7-octet BSSID with no extension flags must be rejected"
    );

    // Exact 6-octet BSSID succeeds.
    let mut exact_six = vec![TWAN_FLAG_BSSIDI, 4, b't', b'e', b's', b't'];
    exact_six.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let parsed = TwanIdentifierAvp::decode_payload(&exact_six, DecodeContext::default(), 0)
        .expect("exact 6-octet BSSID succeeds");
    assert_eq!(parsed.bssid(), Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]));
}

#[test]
fn ts29274_twan_identifier_validates_civic_plmn_operator_relay_and_conflicting_flags() {
    // Conflicting PLMNI | OPNAI flags on wire MUST fail closed.
    let conflicting = [
        TWAN_FLAG_PLMNI | TWAN_FLAG_OPNAI,
        3,
        b'l',
        b'a',
        b'b',
        0x00,
        0xf1,
        0x10,
        3,
        b'o',
        b'p',
        b'1',
    ];
    assert!(
        TwanIdentifierAvp::decode_payload(&conflicting, DecodeContext::default(), 0).is_err(),
        "PLMNI and OPNAI are mutually exclusive"
    );

    // Non-zero spare bits (0x80) rejected in Strict validation mode.
    let spare_bit = [0x80, 3, b'l', b'a', b'b'];
    let strict_ctx = DecodeContext {
        validation_level: ValidationLevel::Strict,
        ..DecodeContext::default()
    };
    assert!(
        TwanIdentifierAvp::decode_payload(&spare_bit, strict_ctx, 0).is_err(),
        "strict mode rejects non-zero spare TWAN flag bits"
    );

    // Invalid BCD PLMN digits (e.g. 0xAA) rejected.
    assert!(TwanPlmnId::try_from_bcd([0xaa, 0xf1, 0x10]).is_err());
    let bad_plmn_wire = [TWAN_FLAG_PLMNI, 3, b'l', b'a', b'b', 0xaa, 0xf1, 0x10];
    assert!(
        TwanIdentifierAvp::decode_payload(&bad_plmn_wire, DecodeContext::default(), 0).is_err()
    );

    // Truncated CAI, OPNAI, and LAII fields rejected.
    let truncated_cai = [TWAN_FLAG_CAI, 3, b'l', b'a', b'b', 5, b'C', b'A'];
    assert!(
        TwanIdentifierAvp::decode_payload(&truncated_cai, DecodeContext::default(), 0).is_err()
    );

    let bad_relay_ip_len = [TWAN_FLAG_LAII, 3, b'l', b'a', b'b', 0, 5, 1, 2, 3, 4, 5, 0];
    assert!(
        TwanIdentifierAvp::decode_payload(&bad_relay_ip_len, DecodeContext::default(), 0).is_err()
    );

    // Wrong AVP header (wrong vendor or P-bit set) rejected by decode_avp.
    let valid_payload = [0x00, 3, b'l', b'a', b'b'];
    let wrong_vendor = raw_vendor_avp(
        AVP_3GPP_TWAN_IDENTIFIER,
        AvpFlags::VENDOR,
        Some(VendorId::new(999)),
        &valid_payload,
    );
    let (_, raw_wrong_vendor) = RawAvp::decode(&wrong_vendor, DecodeContext::default()).unwrap();
    assert!(TwanIdentifierAvp::decode_avp(&raw_wrong_vendor, DecodeContext::default()).is_err());

    let protected_flag = raw_vendor_avp(
        AVP_3GPP_TWAN_IDENTIFIER,
        AvpFlags::VENDOR | AvpFlags::PROTECTED,
        Some(VENDOR_ID_3GPP),
        &valid_payload,
    );
    let (_, raw_protected) = RawAvp::decode(&protected_flag, DecodeContext::default()).unwrap();
    assert!(TwanIdentifierAvp::decode_avp(&raw_protected, DecodeContext::default()).is_err());
}

#[test]
fn twan_identifier_diagnostics_redact_subscriber_location() {
    let avp = TwanIdentifierAvp::try_new(b"secret-home-ssid".to_vec())
        .expect("valid")
        .with_bssid([0x02, 0xde, 0xad, 0xbe, 0xef, 0x01])
        .with_operator_name(b"1secret-operator.invalid".to_vec())
        .expect("operator");
    let rendered = format!("{avp:?}");
    assert!(!rendered.contains("secret-home-ssid"));
    assert!(!rendered.contains("secret-operator"));
    assert!(!rendered.contains("dead"));
}
