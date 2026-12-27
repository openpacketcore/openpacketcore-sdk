//! Independent codepoints from TS 24.501 V19.8.0 Tables 9.7.1/2, 9.11.3.7.1
//! and 9.11.3.34.1. Naming a codepoint does not implement its procedure.

use bytes::BytesMut;
use opc_proto_nas::{
    messages::{
        decode_mm_message_body, decode_sm_message_body, RegistrationRequest, RegistrationType,
        SecurityModeCommand, SelectedNasSecurityAlgorithms,
    },
    MmMessageType, SmMessageType,
};
use opc_protocol::{DecodeContext, Encode, EncodeContext, ValidationLevel};

#[test]
fn all_registration_values_follow_receiver_rules_and_preserve_raw_octet() {
    for validation_level in [
        ValidationLevel::HeaderOnly,
        ValidationLevel::Structural,
        ValidationLevel::Strict,
        ValidationLevel::ProcedureAware,
    ] {
        for value in 0..=7 {
            let mut body = vec![0xb8 | value, 0, 11];
            body.extend_from_slice(&[0xf2, 0x00, 0xf1, 0x10, 1, 0, 0x41, 0, 0, 0, 1]);
            let ctx = DecodeContext {
                validation_level,
                ..DecodeContext::default()
            };
            let (_, request) = RegistrationRequest::decode_body(&body, ctx).unwrap();
            assert_eq!(request.registration_type as u8, value.max(1));
            assert!(request.follow_on_request);
            assert_eq!(request.ng_ksi.value, 3);
            assert!(request.ng_ksi.no_key_available);
            assert_eq!(request.raw_first_octet, body[0]);
            let mut encoded = BytesMut::new();
            request
                .encode(
                    &mut encoded,
                    EncodeContext {
                        raw_preserving: true,
                        ..EncodeContext::default()
                    },
                )
                .unwrap();
            assert_eq!(encoded.as_ref(), body);
            // Table 9.11.3.7.1 gives typed InitialRegistration sender value 1.
            encoded.clear();
            request
                .encode(&mut encoded, EncodeContext::default())
                .unwrap();
            body[0] = 0xb8 | value.max(1);
            assert_eq!(encoded.as_ref(), body);
        }
    }
    assert_eq!(RegistrationType::InitialRegistration as u8, 1);
}

#[test]
fn security_algorithm_registry_accepts_defined_codes_and_rejects_reserved_codes() {
    for raw in 0..=255 {
        let decoded = SelectedNasSecurityAlgorithms::from_octet(raw);
        if raw >> 4 > 7 || raw & 15 > 7 {
            assert!(decoded.is_err(), "reserved algorithm {raw:#x}");
            continue;
        }
        let algorithms = decoded.unwrap();
        assert_eq!(algorithms.ciphering as u8, raw >> 4);
        assert_eq!(algorithms.integrity as u8, raw & 15);
        let body = [raw, 0, 2, 0xff, 0xff];
        let (_, command) =
            SecurityModeCommand::decode_body(&body, DecodeContext::default()).unwrap();
        let mut encoded = BytesMut::new();
        command
            .encode(&mut encoded, EncodeContext::default())
            .unwrap();
        assert_eq!(encoded.as_ref(), body);
    }
}

#[test]
fn named_message_types_keep_their_raw_body_dispatch() {
    let body = [0x01, 0x23, 0x45];
    for code in [0x50, 0x51, 0x52, 0x69, 0x6a, 0x6b, 0x6c, 0x6d] {
        assert_eq!(MmMessageType::from_u8(code).map(|t| t as u8), Some(code));
        let decoded = decode_mm_message_body(code, &body, DecodeContext::default()).unwrap();
        let mut encoded = BytesMut::new();
        decoded
            .encode(&mut encoded, EncodeContext::default())
            .unwrap();
        assert_eq!(encoded.as_ref(), body);
    }
    for code in [0xd8, 0xd9, 0xda, 0xdb] {
        assert_eq!(SmMessageType::from_u8(code).map(|t| t as u8), Some(code));
        let decoded = decode_sm_message_body(code, &body, DecodeContext::default()).unwrap();
        let mut encoded = BytesMut::new();
        decoded
            .encode(&mut encoded, EncodeContext::default())
            .unwrap();
        assert_eq!(encoded.as_ref(), body);
    }
}

#[test]
fn ue_security_capability_enforces_two_octet_minimum_and_maps_all_5g_bit_positions() {
    use opc_proto_nas::{NasCipheringAlgorithm, NasIntegrityAlgorithm, UeSecurityCapability};

    // Fewer than 2 octets or odd 3-octet half-EPS capability fail closed (§9.11.3.54).
    for invalid in [&[][..], &[0x80][..], &[0x80, 0x80, 0xc0][..]] {
        assert!(
            UeSecurityCapability::decode_value(invalid).is_err(),
            "invalid capability {invalid:02x?} must fail"
        );
    }
    // SecurityModeCommand also rejects 1-octet replayed UE security capability LV.
    assert!(
        SecurityModeCommand::decode_body(&[0x22, 0x00, 0x01, 0x80], DecodeContext::default())
            .is_err()
    );

    let all_ciphering = [
        NasCipheringAlgorithm::Nea0,
        NasCipheringAlgorithm::Nea1,
        NasCipheringAlgorithm::Nea2,
        NasCipheringAlgorithm::Nea3,
        NasCipheringAlgorithm::Nea4,
        NasCipheringAlgorithm::Nea5,
        NasCipheringAlgorithm::Nea6,
        NasCipheringAlgorithm::Nea7,
    ];
    let all_integrity = [
        NasIntegrityAlgorithm::Nia0,
        NasIntegrityAlgorithm::Nia1,
        NasIntegrityAlgorithm::Nia2,
        NasIntegrityAlgorithm::Nia3,
        NasIntegrityAlgorithm::Nia4,
        NasIntegrityAlgorithm::Nia5,
        NasIntegrityAlgorithm::Nia6,
        NasIntegrityAlgorithm::Nia7,
    ];

    for (idx, &ea) in all_ciphering.iter().enumerate() {
        let mask = 1u8 << (7 - idx);
        let cap = UeSecurityCapability::decode_value(&[mask, 0x00]).unwrap();
        for &probe in &all_ciphering {
            assert_eq!(cap.supports_ciphering(probe), probe == ea);
        }
        assert_eq!(cap.encode_value(), vec![mask, 0x00]);
    }
    for (idx, &ia) in all_integrity.iter().enumerate() {
        let mask = 1u8 << (7 - idx);
        let cap = UeSecurityCapability::decode_value(&[0x00, mask]).unwrap();
        for &probe in &all_integrity {
            assert_eq!(cap.supports_integrity(probe), probe == ia);
        }
    }

    // 4-octet EPS + spare octets 5..8 ignored on receive per §9.11.3.54.
    let with_eps_and_spares =
        UeSecurityCapability::decode_value(&[0xa0, 0x60, 0xe0, 0x70, 0x00, 0x00]).unwrap();
    assert_eq!(with_eps_and_spares.eps_capabilities(), Some((0xe0, 0x70)));
    let selected_nea2_nia2 = SelectedNasSecurityAlgorithms::from_octet(0x22).unwrap();
    assert!(with_eps_and_spares.supports_selected(selected_nea2_nia2));
    let selected_nea1_nia2 = SelectedNasSecurityAlgorithms::from_octet(0x12).unwrap();
    assert!(!with_eps_and_spares.supports_selected(selected_nea1_nia2));

    let smc_body = [0x22, 0x00, 0x02, 0xa0, 0x60];
    let (_, command) =
        SecurityModeCommand::decode_body(&smc_body, DecodeContext::default()).unwrap();
    let replayed = command.parsed_replayed_ue_security_capability().unwrap();
    assert!(replayed.supports_selected(command.selected_algorithms));
}

#[test]
fn bundled_security_providers_fail_closed_for_unimplemented_snow3g_zuc_and_ia4_to_7() {
    use opc_key::{KeyHandle, KeyId, KeyPurpose, Zeroizing, AES_256_GCM_SIV_KEY_LEN};
    use opc_proto_nas::{
        AesNasSecurityAlgorithms, NasAesKey, NasCipheringAlgorithm, NasConnectionId, NasCount,
        NasIntegrityAlgorithm, NasKeyUsage, NasSecurityAlgorithms, NasSecurityDirection,
        NasSecurityError, NullNasSecurityAlgorithms,
    };
    use opc_types::TenantId;

    let key = KeyHandle::new(
        KeyId::new("nas-key").unwrap(),
        KeyPurpose::Session,
        TenantId::from_static("tenant-a"),
        Zeroizing::new([0x33; AES_256_GCM_SIV_KEY_LEN]),
    );
    let aes = AesNasSecurityAlgorithms::new(|_: &KeyHandle, _: NasKeyUsage| {
        Ok(NasAesKey::new(Zeroizing::new([0x44; 16])))
    });
    let null = NullNasSecurityAlgorithms;
    let count = NasCount::new(0, 1);

    // AES provider supports NIA2 and NEA0/NEA2; SNOW 3G (1), ZUC (3), and 4..7 fail closed.
    assert!(aes
        .compute_mac(
            NasIntegrityAlgorithm::Nia2,
            &key,
            count,
            NasConnectionId::ThreeGpp,
            NasSecurityDirection::Uplink,
            b"\x01\x7e\x00\x41",
        )
        .is_ok());
    for unsupported_int in [
        NasIntegrityAlgorithm::Nia0,
        NasIntegrityAlgorithm::Nia1,
        NasIntegrityAlgorithm::Nia3,
        NasIntegrityAlgorithm::Nia4,
        NasIntegrityAlgorithm::Nia5,
        NasIntegrityAlgorithm::Nia6,
        NasIntegrityAlgorithm::Nia7,
    ] {
        assert_eq!(
            aes.compute_mac(
                unsupported_int,
                &key,
                count,
                NasConnectionId::ThreeGpp,
                NasSecurityDirection::Uplink,
                b"\x01\x7e\x00\x41",
            ),
            Err(NasSecurityError::UnsupportedAlgorithm)
        );
    }

    for supported_enc in [NasCipheringAlgorithm::Nea0, NasCipheringAlgorithm::Nea2] {
        assert!(aes
            .apply_cipher(
                supported_enc,
                &key,
                count,
                NasConnectionId::ThreeGpp,
                NasSecurityDirection::Uplink,
                b"\x7e\x00\x41",
            )
            .is_ok());
    }
    for unsupported_enc in [
        NasCipheringAlgorithm::Nea1,
        NasCipheringAlgorithm::Nea3,
        NasCipheringAlgorithm::Nea4,
        NasCipheringAlgorithm::Nea5,
        NasCipheringAlgorithm::Nea6,
        NasCipheringAlgorithm::Nea7,
    ] {
        assert_eq!(
            aes.apply_cipher(
                unsupported_enc,
                &key,
                count,
                NasConnectionId::ThreeGpp,
                NasSecurityDirection::Uplink,
                b"\x7e\x00\x41",
            ),
            Err(NasSecurityError::UnsupportedAlgorithm)
        );
        assert_eq!(
            null.apply_cipher(
                unsupported_enc,
                &key,
                count,
                NasConnectionId::ThreeGpp,
                NasSecurityDirection::Uplink,
                b"\x7e\x00\x41",
            ),
            Err(NasSecurityError::UnsupportedAlgorithm)
        );
    }
}
