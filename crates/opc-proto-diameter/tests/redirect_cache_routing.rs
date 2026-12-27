#![cfg(feature = "base")]

use std::time::{Duration, Instant};

use bytes::Bytes;
use opc_proto_diameter::routing::{
    DiameterRedirectTarget, RedirectCache, RedirectCacheConfig, RedirectErrorCode,
    RedirectHostUsage, RedirectRequestContext, RedirectResolution,
};
use opc_proto_diameter::{
    base, ApplicationId, AvpCode, AvpFlags, CommandCode, CommandFlags, Header, Message,
    OwnedMessage,
};
use opc_protocol::{BorrowDecode, DecodeContext, Encode, EncodeContext};

const APP_SWM: ApplicationId = ApplicationId::new(16_777_264);
const APP_S6B: ApplicationId = ApplicationId::new(16_777_272);
const CMD_DER: CommandCode = CommandCode::new(268);
const HBH: u32 = 0x1020_3040;
const E2E: u32 = 0x5060_7080;

fn put_u24(dst: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).expect("fixture fits u32");
    dst.extend_from_slice(&value.to_be_bytes()[1..]);
}

fn ietf_avp(code: AvpCode, mandatory: bool, value: &[u8]) -> Vec<u8> {
    let length = 8 + value.len();
    let padded = (length + 3) & !3;
    let mut out = Vec::with_capacity(padded);
    out.extend_from_slice(&code.get().to_be_bytes());
    out.push(if mandatory { AvpFlags::MANDATORY } else { 0 });
    put_u24(&mut out, length);
    out.extend_from_slice(value);
    out.resize(padded, 0);
    out
}

fn build_wire(
    flags: CommandFlags,
    app_id: ApplicationId,
    cmd: CommandCode,
    hbh: u32,
    e2e: u32,
    avps: Vec<Vec<u8>>,
) -> Vec<u8> {
    let raw_avps: Vec<u8> = avps.into_iter().flatten().collect();
    let total_len = u32::try_from(20 + raw_avps.len()).expect("fits u32");
    let msg = OwnedMessage {
        header: Header::new(flags, cmd, app_id, hbh, e2e).with_length(total_len),
        raw_avps: Bytes::from(raw_avps),
    };
    let mut buf = bytes::BytesMut::new();
    msg.encode(&mut buf, EncodeContext::default())
        .expect("encode fixture");
    buf.to_vec()
}

fn decode_msg(wire: &[u8]) -> Message<'_> {
    let (tail, msg) = Message::decode(wire, DecodeContext::default()).expect("decode fixture");
    assert!(tail.is_empty());
    msg
}

#[allow(clippy::too_many_arguments)]
fn request_wire(
    app_id: ApplicationId,
    origin_host: &[u8],
    dest_realm: &[u8],
    dest_host: Option<&[u8]>,
    session_id: Option<&[u8]>,
    user_name: Option<&[u8]>,
    route_records: &[&[u8]],
) -> Vec<u8> {
    let mut avps = vec![
        ietf_avp(base::AVP_ORIGIN_HOST, true, origin_host),
        ietf_avp(base::AVP_ORIGIN_REALM, true, b"visited.example.invalid"),
        ietf_avp(base::AVP_DESTINATION_REALM, true, dest_realm),
    ];
    if let Some(dh) = dest_host {
        avps.push(ietf_avp(base::AVP_DESTINATION_HOST, true, dh));
    }
    if let Some(sid) = session_id {
        avps.push(ietf_avp(base::AVP_SESSION_ID, true, sid));
    }
    if let Some(user) = user_name {
        avps.push(ietf_avp(base::AVP_USER_NAME, true, user));
    }
    for rr in route_records {
        avps.push(ietf_avp(base::AVP_ROUTE_RECORD, true, rr));
    }
    build_wire(CommandFlags::request(true), app_id, CMD_DER, HBH, E2E, avps)
}

fn redirect_answer_wire(
    app_id: ApplicationId,
    error_bit: bool,
    result_code: u32,
    agent_host: &[u8],
    hosts: &[&str],
    usage: Option<u32>,
    max_cache_time: Option<u32>,
) -> Vec<u8> {
    let mut avps = vec![
        ietf_avp(base::AVP_ORIGIN_HOST, true, agent_host),
        ietf_avp(base::AVP_ORIGIN_REALM, true, b"home.example.invalid"),
        ietf_avp(base::AVP_RESULT_CODE, true, &result_code.to_be_bytes()),
    ];
    for h in hosts {
        avps.push(ietf_avp(base::AVP_REDIRECT_HOST, true, h.as_bytes()));
    }
    if let Some(u) = usage {
        avps.push(ietf_avp(
            base::AVP_REDIRECT_HOST_USAGE,
            true,
            &u.to_be_bytes(),
        ));
    }
    if let Some(ttl) = max_cache_time {
        avps.push(ietf_avp(
            base::AVP_REDIRECT_MAX_CACHE_TIME,
            true,
            &ttl.to_be_bytes(),
        ));
    }
    build_wire(
        CommandFlags::answer(true, error_bit),
        app_id,
        CMD_DER,
        HBH,
        E2E,
        avps,
    )
}

#[test]
fn rfc6733_dont_cache_and_absent_usage_return_immediate_targets_without_caching() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::with_defaults();

    let req = request_wire(
        APP_SWM,
        b"epdg.visited.invalid",
        b"home.example.invalid",
        Some(b"old-aaa.home.example.invalid"),
        Some(b"epdg;sess;1"),
        Some(b"user1@home.example.invalid"),
        &[],
    );

    // 1. Omitted Redirect-Host-Usage defaults to DONT_CACHE (0) per RFC 6733 §6.13.
    let ans_absent = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"redirect-agent.home.example.invalid",
        &[
            "aaa://aaa1.home.example.invalid:3868",
            "aaas://aaa2.home.example.invalid;transport=sctp",
        ],
        None,
        Some(300),
    );
    let res_absent = cache
        .ingest_redirect_answer(
            &decode_msg(&req),
            &decode_msg(&ans_absent),
            t0,
            DecodeContext::default(),
        )
        .expect("absent usage defaults to DONT_CACHE");
    assert!(!res_absent.was_cached());
    assert!(matches!(res_absent, RedirectResolution::Immediate { .. }));
    assert_eq!(res_absent.targets().len(), 2);
    assert_eq!(
        res_absent.targets()[0].as_uri(),
        "aaa://aaa1.home.example.invalid:3868"
    );
    assert_eq!(res_absent.targets()[0].port(), Some(3868));
    assert!(!res_absent.targets()[0].is_secure());
    assert!(res_absent.targets()[1].is_secure());
    assert!(cache.is_empty());

    // 2. Explicit DONT_CACHE (0) also MUST NOT insert into cache.
    let ans_zero = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"redirect-agent.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        Some(RedirectHostUsage::DontCache.value()),
        None,
    );
    let res_zero = cache
        .ingest_redirect_answer(
            &decode_msg(&req),
            &decode_msg(&ans_zero),
            t0,
            DecodeContext::default(),
        )
        .expect("explicit DONT_CACHE");
    assert!(!res_zero.was_cached());
    assert!(cache.is_empty());
    assert!(cache
        .lookup_request(&decode_msg(&req), t0, DecodeContext::default())
        .expect("lookup")
        .is_none());
}

#[test]
fn rfc6733_cacheable_usages_require_positive_max_cache_time_and_expire_on_ttl() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::with_defaults();

    let req = request_wire(
        APP_SWM,
        b"epdg.visited.invalid",
        b"home.example.invalid",
        None,
        Some(b"epdg;sess;2"),
        None,
        &[],
    );

    // Missing Redirect-Max-Cache-Time with ALL_REALM MUST fail per RFC 6733 §6.14.
    let missing_ttl = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"redirect.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        Some(RedirectHostUsage::AllRealm.value()),
        None,
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&missing_ttl),
                t0,
                DecodeContext::default()
            )
            .expect_err("missing Redirect-Max-Cache-Time")
            .code(),
        RedirectErrorCode::MissingMaxCacheTime
    );

    // Zero Redirect-Max-Cache-Time with cacheable usage MUST also fail closed.
    let zero_ttl = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"redirect.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        Some(RedirectHostUsage::AllRealm.value()),
        Some(0),
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&zero_ttl),
                t0,
                DecodeContext::default()
            )
            .expect_err("zero Redirect-Max-Cache-Time")
            .code(),
        RedirectErrorCode::ZeroMaxCacheTime
    );

    // Positive Redirect-Max-Cache-Time = 120 caches until t0 + 120s.
    let valid_cached = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"redirect.home.example.invalid",
        &["aaas://aaa1.home.example.invalid:5868;transport=sctp"],
        Some(RedirectHostUsage::AllRealm.value()),
        Some(120),
    );
    let res = cache
        .ingest_redirect_answer(
            &decode_msg(&req),
            &decode_msg(&valid_cached),
            t0,
            DecodeContext::default(),
        )
        .expect("valid ALL_REALM redirect cached");
    assert!(res.was_cached());
    assert_eq!(cache.len(), 1);

    // Lookup with uppercase realm at t0 + 119s succeeds (ASCII case-insensitive DiameterIdentity).
    let req_later = request_wire(
        APP_S6B,
        b"epdg.visited.invalid",
        b"HOME.EXAMPLE.INVALID",
        None,
        Some(b"epdg;sess;other"),
        None,
        &[],
    );
    let hit = cache
        .lookup_request(
            &decode_msg(&req_later),
            t0 + Duration::from_secs(119),
            DecodeContext::default(),
        )
        .expect("lookup succeeds")
        .expect("cache hit before TTL expiry");
    assert_eq!(hit.usage(), RedirectHostUsage::AllRealm);
    assert_eq!(
        hit.remaining_ttl(t0 + Duration::from_secs(119)),
        Duration::from_secs(1)
    );
    assert_eq!(
        hit.targets()[0].host_identity(),
        "aaa1.home.example.invalid"
    );

    // At t0 + 120s: entry has expired and is pruned at lookup time!
    assert!(cache
        .lookup_request(
            &decode_msg(&req_later),
            t0 + Duration::from_secs(120),
            DecodeContext::default(),
        )
        .expect("lookup after expiry")
        .is_none());
    assert_eq!(cache.len(), 0);
}

#[test]
fn rfc6733_redirect_precedence_ranks_session_user_realm_app_realm_app_host() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::with_defaults();

    let full_ctx = RedirectRequestContext::new(APP_SWM)
        .with_origin_host("epdg.visited.invalid")
        .with_destination_realm("home.example.invalid")
        .with_candidate_peer_host("agent.home.example.invalid")
        .with_session_id("sess-42")
        .with_user_name("alice@home.example.invalid");

    // Insert all 6 cacheable scopes in reverse order (lowest precedence to highest precedence),
    // verifying each newly added higher-precedence entry wins per RFC 6733 §6.13:
    // ALL_HOST (6) < ALL_APPLICATION (5) < ALL_REALM (4) < REALM_AND_APPLICATION (3) < ALL_USER (2) < ALL_SESSION (1).
    let ladder = [
        (RedirectHostUsage::AllHost, "aaa://by-host.example.invalid"),
        (
            RedirectHostUsage::AllApplication,
            "aaa://by-app.example.invalid",
        ),
        (
            RedirectHostUsage::AllRealm,
            "aaa://by-realm.example.invalid",
        ),
        (
            RedirectHostUsage::RealmAndApplication,
            "aaa://by-realm-app.example.invalid",
        ),
        (RedirectHostUsage::AllUser, "aaa://by-user.example.invalid"),
        (
            RedirectHostUsage::AllSession,
            "aaa://by-session.example.invalid",
        ),
    ];

    for (usage, uri) in ladder {
        let ans = redirect_answer_wire(
            APP_SWM,
            true,
            base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
            b"agent.home.example.invalid",
            &[uri],
            Some(usage.value()),
            Some(300),
        );
        cache
            .ingest_redirect_for_context(&full_ctx, &decode_msg(&ans), t0, DecodeContext::default())
            .expect("ingest scope");
        let matched = cache
            .lookup(&full_ctx, t0)
            .expect("highest precedence route matched");
        assert_eq!(matched.usage(), usage);
        assert_eq!(matched.targets()[0].as_uri(), uri);
    }

    // Verify selective queries hit the exact matching scope when higher scopes don't match:
    let user_only_ctx = RedirectRequestContext::new(APP_S6B)
        .with_origin_host("epdg.visited.invalid")
        .with_destination_realm("other.example.invalid")
        .with_session_id("different-session")
        .with_user_name("alice@home.example.invalid");
    assert_eq!(
        cache
            .lookup(&user_only_ctx, t0)
            .expect("ALL_USER match")
            .usage(),
        RedirectHostUsage::AllUser
    );

    let realm_app_ctx = RedirectRequestContext::new(APP_SWM)
        .with_origin_host("epdg.visited.invalid")
        .with_destination_realm("home.example.invalid")
        .with_session_id("different-session")
        .with_user_name("bob@home.example.invalid");
    assert_eq!(
        cache
            .lookup(&realm_app_ctx, t0)
            .expect("REALM_AND_APPLICATION beats ALL_REALM and ALL_APPLICATION")
            .usage(),
        RedirectHostUsage::RealmAndApplication
    );
}

#[test]
fn rfc6733_answer_validation_requires_error_bit_3006_valid_diameter_uri_and_correlation() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::with_defaults();

    let req = request_wire(
        APP_SWM,
        b"epdg.visited.invalid",
        b"home.example.invalid",
        None,
        None, // Note: no Session-Id!
        None,
        &[],
    );

    // 1. E-bit clear with Result-Code 3006 MUST fail per RFC 6733 §6.1.8 & §7.1.3.
    let no_e_bit = redirect_answer_wire(
        APP_SWM,
        false,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        None,
        None,
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&no_e_bit),
                t0,
                DecodeContext::default()
            )
            .expect_err("E-bit required")
            .code(),
        RedirectErrorCode::ExpectedErrorAnswerMessage
    );

    // 2. Non-3006 Result-Code MUST fail with NotRedirectIndication.
    let wrong_rc = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_UNABLE_TO_DELIVER,
        b"agent.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        None,
        None,
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&wrong_rc),
                t0,
                DecodeContext::default()
            )
            .expect_err("not 3006")
            .code(),
        RedirectErrorCode::NotRedirectIndication
    );

    // 3. Invalid DiameterURI (e.g. http:// or udp+diameter) MUST fail per RFC 6733 §4.3.1.
    for bad_uri in [
        "http://aaa1.home.example.invalid",
        "aaa://bad_host.example.invalid",
        "aaa://aaa1.home.example.invalid:0",
        "aaa://aaa1.home.example.invalid:70000",
        "aaa://aaa1.home.example.invalid;transport=udp;protocol=diameter",
    ] {
        assert!(
            DiameterRedirectTarget::parse(bad_uri).is_err(),
            "URI {bad_uri} must be rejected"
        );
    }

    // 4. ALL_SESSION when request omitted Session-Id MUST fail with MissingScopeAttribute.
    let all_session_ans = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.home.example.invalid",
        &["aaa://aaa1.home.example.invalid"],
        Some(RedirectHostUsage::AllSession.value()),
        Some(60),
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&all_session_ans),
                t0,
                DecodeContext::default()
            )
            .expect_err("request omitted Session-Id")
            .code(),
        RedirectErrorCode::MissingScopeAttribute
    );
}

#[test]
fn rfc6733_loop_prevention_rejects_self_redirect_agent_loop_and_visited_route_records() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::new(
        RedirectCacheConfig::default().with_local_origin_host("epdg.visited.invalid"),
    )
    .expect("configured cache");

    let req = request_wire(
        APP_SWM,
        b"epdg.visited.invalid",
        b"home.example.invalid",
        None,
        Some(b"sess-loop"),
        None,
        &[b"visited-proxy.example.invalid"],
    );

    // 1. Redirecting solely back to local Origin-Host (even with trailing dot & uppercase) fails closed.
    let self_redirect = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.home.example.invalid",
        &["aaas://EPDG.VISITED.INVALID.:5868"],
        Some(RedirectHostUsage::AllRealm.value()),
        Some(60),
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&self_redirect),
                t0,
                DecodeContext::default()
            )
            .expect_err("self-redirect loop")
            .code(),
        RedirectErrorCode::RedirectLoopDetected
    );
    assert!(cache.is_empty());

    // 2. Redirecting back to the redirect agent itself or a Route-Record hop fails when no clean target remains,
    // and strips loop targets when a clean target is also provided!
    let agent_only = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.home.example.invalid",
        &[
            "aaa://agent.home.example.invalid",
            "aaa://visited-proxy.example.invalid",
        ],
        None,
        None,
    );
    assert_eq!(
        cache
            .ingest_redirect_answer(
                &decode_msg(&req),
                &decode_msg(&agent_only),
                t0,
                DecodeContext::default()
            )
            .expect_err("agent + route-record loop")
            .code(),
        RedirectErrorCode::RedirectLoopDetected
    );

    let mixed = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.home.example.invalid",
        &[
            "aaa://epdg.visited.invalid",
            "aaa://clean-aaa.home.example.invalid",
        ],
        Some(RedirectHostUsage::AllRealm.value()),
        Some(60),
    );
    let res = cache
        .ingest_redirect_answer(
            &decode_msg(&req),
            &decode_msg(&mixed),
            t0,
            DecodeContext::default(),
        )
        .expect("mixed targets filter self-redirect and keep clean target");
    assert_eq!(res.targets().len(), 1);
    assert_eq!(
        res.targets()[0].host_identity(),
        "clean-aaa.home.example.invalid"
    );
}

#[test]
fn rfc6733_bounded_redirect_cache_prunes_expired_first_and_evicts_soonest_expiring() {
    let t0 = Instant::now();
    let mut cache =
        RedirectCache::new(RedirectCacheConfig::default().with_max_entries(2)).expect("cap 2");

    let ingest_realm = |cache: &mut RedirectCache, realm: &str, ttl: u32, now: Instant| {
        let ctx = RedirectRequestContext::new(APP_SWM)
            .with_origin_host("epdg.visited.invalid")
            .with_destination_realm(realm);
        let ans = redirect_answer_wire(
            APP_SWM,
            true,
            base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
            b"agent.home.example.invalid",
            &["aaa://target.home.example.invalid"],
            Some(RedirectHostUsage::AllRealm.value()),
            Some(ttl),
        );
        cache
            .ingest_redirect_for_context(&ctx, &decode_msg(&ans), now, DecodeContext::default())
            .expect("ingest realm redirect");
    };

    ingest_realm(&mut cache, "short.example.invalid", 15, t0);
    ingest_realm(&mut cache, "long.example.invalid", 120, t0);
    assert_eq!(cache.len(), 2);

    // Insert third realm at t0 + 1s (neither expired yet): short.example.invalid (soonest expiring) is evicted.
    ingest_realm(
        &mut cache,
        "mid.example.invalid",
        60,
        t0 + Duration::from_secs(1),
    );
    assert_eq!(cache.len(), 2);

    let ctx_for = |realm: &str| {
        RedirectRequestContext::new(APP_SWM)
            .with_origin_host("epdg.visited.invalid")
            .with_destination_realm(realm)
    };
    assert!(cache
        .peek_lookup(
            &ctx_for("short.example.invalid"),
            t0 + Duration::from_secs(1)
        )
        .is_none());
    assert!(cache
        .peek_lookup(
            &ctx_for("long.example.invalid"),
            t0 + Duration::from_secs(1)
        )
        .is_some());
    assert!(cache
        .peek_lookup(&ctx_for("mid.example.invalid"), t0 + Duration::from_secs(1))
        .is_some());
}

#[test]
fn redirect_cache_diagnostics_redact_identities_uris_sessions_and_users() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::new(
        RedirectCacheConfig::default().with_local_origin_host("secret-epdg.private.invalid"),
    )
    .expect("cache");
    let ctx = RedirectRequestContext::new(APP_SWM)
        .with_origin_host("secret-epdg.private.invalid")
        .with_destination_realm("secret-realm.private.invalid")
        .with_session_id("secret-session-999")
        .with_user_name("secret-subscriber@private.invalid");
    let ans = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"agent.private.invalid",
        &["aaas://secret-target.private.invalid:5868"],
        Some(RedirectHostUsage::AllUser.value()),
        Some(60),
    );
    cache
        .ingest_redirect_for_context(&ctx, &decode_msg(&ans), t0, DecodeContext::default())
        .expect("ingest redirect");
    let debug = format!("{cache:?} {ctx:?}");
    for secret in [
        "secret-epdg.private.invalid",
        "secret-realm.private.invalid",
        "secret-session-999",
        "secret-subscriber@private.invalid",
        "secret-target.private.invalid",
    ] {
        assert!(!debug.contains(secret));
    }
}

#[cfg(feature = "app-swm")]
#[test]
fn swm_redirect_host_usage_converts_losslessly_with_routing_cache_usage() {
    use opc_proto_diameter::apps::swm::SwmRedirectHostUsage;

    for raw in 0..=6u32 {
        let swm_usage = SwmRedirectHostUsage::from_value(raw).expect("assigned SWm usage");
        let routing_usage = RedirectHostUsage::from(swm_usage);
        assert_eq!(routing_usage.value(), raw);
        assert_eq!(
            routing_usage.routing_precedence_rank(),
            swm_usage.routing_precedence_rank()
        );
        assert_eq!(SwmRedirectHostUsage::from(routing_usage), swm_usage);
    }
}

#[test]
fn rfc6733_all_host_keys_on_redirect_generator_origin_host_for_realm_routed_requests() {
    let t0 = Instant::now();
    let mut cache = RedirectCache::with_defaults();

    // Realm-routed initial request (Destination-Host omitted, e.g. initial SWm DER)
    // sent to redirect-agent.home.example.invalid, which replies 3006 with ALL_HOST (5).
    let realm_routed_req = request_wire(
        APP_SWM,
        b"epdg.visited.invalid",
        b"home.example.invalid",
        None,
        Some(b"epdg;sess;initial-der"),
        Some(b"subscriber@home.example.invalid"),
        &[],
    );
    let all_host_ans = redirect_answer_wire(
        APP_SWM,
        true,
        base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION,
        b"Redirect-Agent.Home.Example.Invalid.",
        &["aaas://aaa1.home.example.invalid:5868;transport=sctp"],
        Some(RedirectHostUsage::AllHost.value()),
        Some(180),
    );

    let resolution = cache
        .ingest_redirect_answer(
            &decode_msg(&realm_routed_req),
            &decode_msg(&all_host_ans),
            t0,
            DecodeContext::default(),
        )
        .expect("RFC 6733 §6.13 ALL_HOST keys on redirect answer Origin-Host even without Destination-Host");
    assert!(resolution.was_cached());
    assert_eq!(cache.len(), 1);

    // 1. A subsequent realm-routed request (Destination-Host = None) that would be sent
    //    to redirect-agent.home.example.invalid matches ALL_HOST via next-hop / candidate peer!
    let next_hop_ctx = RedirectRequestContext::from_request(
        &decode_msg(&realm_routed_req),
        DecodeContext::default(),
    )
    .expect("extract request context")
    .with_next_hop_host("redirect-agent.home.example.invalid");
    let matched_peer = cache
        .lookup(&next_hop_ctx, t0 + Duration::from_secs(10))
        .expect("realm-routed request targeting redirect generator host matches ALL_HOST");
    assert_eq!(matched_peer.usage(), RedirectHostUsage::AllHost);
    assert_eq!(
        matched_peer.targets()[0].host_identity(),
        "aaa1.home.example.invalid"
    );
    let matched_wire_peer = cache
        .lookup_request_for_peer(
            &decode_msg(&realm_routed_req),
            "REDIRECT-AGENT.HOME.EXAMPLE.INVALID.",
            t0 + Duration::from_secs(10),
            DecodeContext::default(),
        )
        .expect("lookup_request_for_peer succeeds")
        .expect("wire realm-routed request matches ALL_HOST for candidate peer");
    assert_eq!(matched_wire_peer.usage(), RedirectHostUsage::AllHost);

    // 2. A host-routed request explicitly addressing Destination-Host = redirect-agent
    //    for a different realm/application also matches ALL_HOST!
    let direct_host_ctx = RedirectRequestContext::new(APP_S6B)
        .with_origin_host("epdg.visited.invalid")
        .with_destination_realm("other.example.invalid")
        .with_destination_host("REDIRECT-AGENT.HOME.EXAMPLE.INVALID");
    let matched_dest = cache
        .lookup(&direct_host_ctx, t0 + Duration::from_secs(10))
        .expect("Destination-Host matching redirect generator also hits ALL_HOST");
    assert_eq!(matched_dest.usage(), RedirectHostUsage::AllHost);

    // 3. A request that would be sent to a different peer does NOT match ALL_HOST.
    let other_peer_ctx = RedirectRequestContext::new(APP_SWM)
        .with_origin_host("epdg.visited.invalid")
        .with_destination_realm("home.example.invalid")
        .with_candidate_peer_host("other-agent.home.example.invalid");
    assert!(cache
        .lookup(&other_peer_ctx, t0 + Duration::from_secs(10))
        .is_none());
}
