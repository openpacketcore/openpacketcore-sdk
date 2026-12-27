#![cfg(feature = "base")]

use bytes::{Bytes, BytesMut};
use opc_proto_diameter::avp::nai::{NaiErrorCode, NaiView, Rfc7542Nai, UserNameAvp};
use opc_proto_diameter::{
    base, ApplicationId, AvpCode, AvpFlags, CommandCode, CommandFlags, Header, Message,
    OwnedMessage, RawAvp,
};
use opc_protocol::{BorrowDecode, DecodeContext, Encode, EncodeContext};

fn put_u24(dst: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).expect("fits u32");
    dst.extend_from_slice(&value.to_be_bytes()[1..]);
}

fn raw_ietf_avp(code: AvpCode, flags: u8, value: &[u8]) -> Vec<u8> {
    let length = 8 + value.len();
    let padded = (length + 3) & !3;
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&code.get().to_be_bytes());
    out.push(flags);
    put_u24(&mut out, length);
    out.extend_from_slice(value);
    out.resize(padded, 0);
    out
}

fn message_with_avps(avps: Vec<Vec<u8>>) -> Vec<u8> {
    let raw_avps: Vec<u8> = avps.into_iter().flatten().collect();
    let len = u32::try_from(20 + raw_avps.len()).expect("fits u32");
    let msg = OwnedMessage {
        header: Header::new(
            CommandFlags::request(true),
            CommandCode::new(268),
            ApplicationId::new(16_777_264),
            1,
            2,
        )
        .with_length(len),
        raw_avps: Bytes::from(raw_avps),
    };
    let mut buf = BytesMut::new();
    msg.encode(&mut buf, EncodeContext::default()).unwrap();
    buf.to_vec()
}

#[test]
fn rfc7542_user_name_avp_preserves_utf8_bytes_without_saslprep_or_nfc_mutation() {
    // RFC 7542 §§1.4, 2.4, 2.6, 3 explicitly obsolete RFC 4282 SASLprep/stringprep
    // and prohibit AAA intermediaries/parsers from modifying User-Name bytes:
    // 1. Mixed-case & decomposed Unicode (e.g. 'e' + U+0301 combining acute vs U+00E9)
    //    and U+00DF ('ß') or U+2126 ('Ω') MUST be preserved byte-for-byte!
    let decomposed_nai = "Amelie\u{0301}.User@Example.COM";
    let eszett_nai = "stra\u{00df}e@mnc001.mcc001.3gppnetwork.org";
    // Non-NAI legacy identifier permitted on AAA transports by RFC 7542 §1.3 & §2.6.1.
    let non_nai_identity = "DOMAIN\\legacy-device-id";

    for exact_identity in [decomposed_nai, eszett_nai, non_nai_identity] {
        let wire = message_with_avps(vec![raw_ietf_avp(
            base::AVP_USER_NAME,
            AvpFlags::MANDATORY,
            exact_identity.as_bytes(),
        )]);
        let (tail, msg) = Message::decode(&wire, DecodeContext::default()).unwrap();
        assert!(tail.is_empty());

        let parsed = UserNameAvp::extract_from_message(&msg, DecodeContext::default())
            .expect("valid UTF-8 User-Name")
            .expect("User-Name present");
        assert_eq!(
            parsed.as_str().as_bytes(),
            exact_identity.as_bytes(),
            "Diameter User-Name parser must preserve exact received UTF-8 bytes"
        );

        let mut reencoded = BytesMut::new();
        parsed
            .encode_avp(&mut reencoded, EncodeContext::default())
            .expect("re-encode User-Name");
        let (rest, raw_avp) = RawAvp::decode(&reencoded, DecodeContext::default()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(raw_avp.value, exact_identity.as_bytes());
        assert!(raw_avp.header.flags.is_mandatory());
        assert!(!raw_avp.header.flags.is_vendor_specific());
        assert!(!raw_avp.header.flags.is_protected());
    }
}

#[test]
fn rfc7542_abnf_accepts_normative_valid_examples_including_utf8_and_anonymous_realm() {
    // Normative valid NAIs from RFC 7542 §3.4 (including hex UTF-8 example `bob@δοκιμή.com`
    // and §2.8 3GPP private user identity).
    let greek_hex: [u8; 20] = [
        0x62, 0x6f, 0x62, 0x40, 0xce, 0xb4, 0xce, 0xbf, 0xce, 0xba, 0xce, 0xb9, 0xce, 0xbc, 0xce,
        0xae, 0x2e, 0x63, 0x6f, 0x6d,
    ];
    let greek_nai = std::str::from_utf8(&greek_hex).expect("valid RFC 7542 §3.4 UTF-8 vector");

    let valid_cases: &[(&str, Option<&str>, Option<&str>)] = &[
        ("bob", Some("bob"), None),
        ("joe@example.com", Some("joe"), Some("example.com")),
        (
            "fred@foo-9.example.com",
            Some("fred"),
            Some("foo-9.example.com"),
        ),
        (
            "jack@3rd.depts.example.com",
            Some("jack"),
            Some("3rd.depts.example.com"),
        ),
        (
            "fred.smith@example.com",
            Some("fred.smith"),
            Some("example.com"),
        ),
        (
            "fred_smith@example.com",
            Some("fred_smith"),
            Some("example.com"),
        ),
        ("fred$@example.com", Some("fred$"), Some("example.com")),
        (
            "fred=?#$&*+-/^smith@example.com",
            Some("fred=?#$&*+-/^smith"),
            Some("example.com"),
        ),
        (
            "nancy@eng.example.net",
            Some("nancy"),
            Some("eng.example.net"),
        ),
        (
            "eng.example.net!nancy@example.net",
            Some("eng.example.net!nancy"),
            Some("example.net"),
        ),
        (
            "eng%nancy@example.net",
            Some("eng%nancy"),
            Some("example.net"),
        ),
        (
            "@privatecorp.example.net",
            None,
            Some("privatecorp.example.net"),
        ),
        (greek_nai, Some("bob"), Some("δοκιμή.com")),
        (
            "234150999999999@ims.mnc015.mcc234.3gppnetwork.org",
            Some("234150999999999"),
            Some("ims.mnc015.mcc234.3gppnetwork.org"),
        ),
    ];

    for &(input, expected_user, expected_realm) in valid_cases {
        let view = NaiView::parse(input).unwrap_or_else(|e| panic!("valid NAI {input:?}: {e}"));
        assert_eq!(view.as_str(), input);
        assert_eq!(view.username(), expected_user);
        assert_eq!(view.realm(), expected_realm);
        assert_eq!(view.is_anonymous(), expected_user.is_none());

        let owned = Rfc7542Nai::try_new(input).expect("owned Rfc7542Nai");
        assert_eq!(owned.as_str(), input);
    }
}

#[test]
fn rfc7542_abnf_rejects_normative_invalid_examples_and_single_label_realms() {
    // Every normative invalid example from RFC 7542 §3.4 plus structural edge cases.
    let invalid_cases: &[(&str, NaiErrorCode)] = &[
        ("", NaiErrorCode::Empty),
        ("@", NaiErrorCode::InvalidRealmSyntax),
        ("fred@", NaiErrorCode::InvalidRealmSyntax),
        ("fred@example", NaiErrorCode::InvalidRealmSyntax),
        ("fred@example_9.com", NaiErrorCode::InvalidRealmSyntax),
        ("fred@-example.com", NaiErrorCode::InvalidRealmSyntax),
        ("fred@example-.com", NaiErrorCode::InvalidRealmSyntax),
        ("fred@example..com", NaiErrorCode::InvalidRealmSyntax),
        ("fred@.example.com", NaiErrorCode::InvalidRealmSyntax),
        ("fred@example.com.", NaiErrorCode::InvalidRealmSyntax),
        (
            "fred@example.net@example.net",
            NaiErrorCode::MultipleAtSeparators,
        ),
        ("fred.@example.net", NaiErrorCode::InvalidUsernameSyntax),
        (".fred@example.net", NaiErrorCode::InvalidUsernameSyntax),
        (
            "fred..smith@example.net",
            NaiErrorCode::InvalidUsernameSyntax,
        ),
        ("eng:nancy@example.net", NaiErrorCode::InvalidUsernameSyntax),
        ("eng;nancy@example.net", NaiErrorCode::InvalidUsernameSyntax),
        ("(user)@example.net", NaiErrorCode::InvalidUsernameSyntax),
        ("<nancy>@example.net", NaiErrorCode::InvalidUsernameSyntax),
        (
            "fred smith@example.net",
            NaiErrorCode::InvalidUsernameSyntax,
        ),
    ];

    for &(input, expected_code) in invalid_cases {
        let err = NaiView::parse(input).unwrap_err();
        assert_eq!(
            err.code(),
            expected_code,
            "input {input:?} should fail with {expected_code:?}"
        );
        assert!(Rfc7542Nai::try_new(input).is_err());
    }
}

#[test]
fn rfc7542_and_user_name_avp_reject_invalid_utf8_nul_c0_del_and_c1_control_characters() {
    // 1. Invalid UTF-8 bytes on wire (lone 0xFF, overlong 2-byte '/', lone continuation 0x80).
    for bad_utf8 in [&[0xff][..], &[0xc0, 0xaf][..], &[0x80][..], b""] {
        let wire = message_with_avps(vec![raw_ietf_avp(
            base::AVP_USER_NAME,
            AvpFlags::MANDATORY,
            bad_utf8,
        )]);
        let (_, msg) = Message::decode(&wire, DecodeContext::default()).unwrap();
        assert!(
            UserNameAvp::extract_from_message(&msg, DecodeContext::default()).is_err(),
            "invalid or empty UTF-8 {bad_utf8:?} must fail"
        );
    }

    // 2. Trailing NUL (RFC 6733 §4.3.1), embedded NUL, ASCII C0 controls (\r, \n, \t, 0x1B),
    //    DEL (0x7F), and Unicode C1 controls (U+0080, U+0085 NEL, U+009F).
    for control_str in [
        "alice@example.com\0",
        "ali\0ce@example.com",
        "alice\n@example.com",
        "alice\r@example.com",
        "alice\t@example.com",
        "alice\x1b@example.com",
        "alice\x7f@example.com",
        "alice\u{0080}@example.com",
        "alice\u{0085}@example.com",
        "alice\u{009f}@example.com",
    ] {
        assert_eq!(
            UserNameAvp::try_new(control_str)
                .expect_err("UserNameAvp must reject control characters")
                .code(),
            NaiErrorCode::ControlCharacter,
            "control input {control_str:?}"
        );
        assert_eq!(
            NaiView::parse(control_str)
                .expect_err("NaiView must reject control characters")
                .code(),
            NaiErrorCode::ControlCharacter,
            "control input {control_str:?}"
        );

        let wire = message_with_avps(vec![raw_ietf_avp(
            base::AVP_USER_NAME,
            AvpFlags::MANDATORY,
            control_str.as_bytes(),
        )]);
        let (_, msg) = Message::decode(&wire, DecodeContext::default()).unwrap();
        assert!(UserNameAvp::extract_from_message(&msg, DecodeContext::default()).is_err());
    }
}

#[test]
fn rfc7542_decorated_nai_validates_home_realm_prefix_and_redacts_sensitive_storage() {
    let valid_decorated =
        NaiView::parse("homerealm.example.org!nancy@otherrealm.example.net").expect("valid ABNF");
    assert_eq!(
        valid_decorated
            .validate_decorated_routing()
            .expect("RFC 7542 §3.3.1 decorated prefix is a valid utf8-realm"),
        Some(("homerealm.example.org", "nancy"))
    );

    // Single-label prefix before '!' violates RFC 7542 §3.3.1 ("the part before '!' MUST be a utf8-realm").
    let bad_decorated = NaiView::parse("singlelabel!nancy@otherrealm.example.net")
        .expect("'!' is in utf8-atext at §2.2 layer");
    assert_eq!(
        bad_decorated
            .validate_decorated_routing()
            .expect_err("single-label home realm before '!' must fail §3.3.1 check")
            .code(),
        NaiErrorCode::InvalidDecoratedPrefix
    );

    // Redaction check: neither Debug nor Display may leak subscriber User-Name / NAI!
    let secret = "imsi001010123456789@wlan.mnc001.mcc001.3gppnetwork.org";
    let user_avp = UserNameAvp::try_new(secret).expect("valid");
    let nai = Rfc7542Nai::try_new(secret).expect("valid");
    let view = nai.view();
    let rendered = format!("{user_avp:?} {user_avp} {nai:?} {nai} {view:?}");
    assert!(!rendered.contains("001010123456789"));
    assert!(!rendered.contains("3gppnetwork.org"));
}
