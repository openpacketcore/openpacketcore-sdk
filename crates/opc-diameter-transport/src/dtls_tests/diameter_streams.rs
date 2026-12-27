//! RFC 6733 section 2.1.1 admits application messages on any SCTP stream.
use super::*;
use crate::dtls::{SctpDeliveryOrder, SctpUserMessage};

#[tokio::test]
async fn diameter_accepts_peer_application_streams_in_both_roles_and_runtimes() {
    for reverse in [false, true] {
        for concurrent in [false, true] {
            for (stream, order) in [
                (1, SctpDeliveryOrder::Ordered),
                (u16::MAX - 1, SctpDeliveryOrder::Ordered),
                (0, SctpDeliveryOrder::Unordered),
                (7, SctpDeliveryOrder::Unordered),
            ] {
                let material = dtls_material();
                let (mut client, mut server, log) = establish_pair(
                    &material,
                    DtlsSctpPolicy::default(),
                    DtlsSctpPolicy::default(),
                )
                .await
                .expect("protected association");
                let deadline = Instant::now() + Duration::from_secs(5);
                negotiate_capabilities(&mut client, &mut server, deadline).await;
                let (mut sender, mut receiver) = if reverse {
                    (server, client)
                } else {
                    (client, server)
                };
                log.set_next_dtls_metadata(
                    !reverse,
                    SctpUserMessage::new(
                        Bytes::new(),
                        DIAMETER_DTLS_SCTP_PPID,
                        stream,
                        order,
                        false,
                        false,
                        false,
                    ),
                );
                let request = application_request();
                sender
                    .send_message(&request, deadline)
                    .await
                    .expect("send protected message");
                if concurrent {
                    let capacity = NonZeroUsize::new(2).expect("capacity");
                    let config = DiameterPeerRuntimeConfig::new(capacity, capacity, capacity, None)
                        .expect("runtime bounds");
                    let (_handle, mut incoming) = receiver
                        .into_peer_runtime(config)
                        .expect("peer runtime")
                        .into_parts();
                    let received = tokio::time::timeout_at(deadline, incoming.receive())
                        .await
                        .expect("bounded receive")
                        .expect("application stream");
                    assert_eq!(received.into_message(), request);
                } else {
                    let (received, admission) = receiver
                        .receive_message(deadline)
                        .await
                        .expect("application stream");
                    assert_eq!(received, request);
                    assert!(admission.is_protected());
                }
                assert!(log.records().iter().all(|record| {
                    record.record_header.is_some_and(|header| header[0] == 23)
                        || record.stream_id == 0
                }));
            }
        }
    }
}

#[tokio::test]
async fn diameter_selected_streams_keep_protection_and_reserved_stream_fails_closed() {
    let material = dtls_material();
    for reverse in [false, true] {
        let (mut client, mut server, log) = establish_pair(
            &material,
            DtlsSctpPolicy::default(),
            DtlsSctpPolicy::default(),
        )
        .await
        .expect("protected association");
        let deadline = Instant::now() + Duration::from_secs(5);
        negotiate_capabilities(&mut client, &mut server, deadline).await;
        let (mut sender, mut receiver) = if reverse {
            (server, client)
        } else {
            (client, server)
        };
        for stream in [0, 1, 7, u16::MAX - 1] {
            let request = application_request();
            let admission = sender
                .send_message_on_stream(&request, stream, deadline)
                .await
                .expect("selected application stream");
            assert!(admission.is_protected());
            let sent = log.records().last().copied().expect("wire record");
            assert_eq!(sent.stream_id, stream);
            assert_eq!(sent.ppid, DIAMETER_DTLS_SCTP_PPID);
            assert_eq!(sent.auth_key_id, 1);
            let (received, admission) = receiver.receive_message(deadline).await.expect("receive");
            assert_eq!(received, request);
            assert!(admission.is_protected());
        }
        let sent = log.records().len();
        assert_eq!(
            sender
                .send_message_on_stream(&application_request(), u16::MAX, deadline)
                .await
                .err(),
            Some(DiameterTlsError::Transport)
        );
        assert_eq!(
            log.records().len(),
            sent,
            "reserved stream never reaches the carrier"
        );
        assert!(sender.protection_readiness().is_err());
    }
}

#[tokio::test]
async fn diameter_application_streams_retain_metadata_and_control_refusals() {
    for invalid in [
        (DIAMETER_DTLS_SCTP_PPID, u16::MAX, false, false, false),
        (DIAMETER_DTLS_SCTP_PPID, 7, true, false, false),
        (DIAMETER_DTLS_SCTP_PPID, 7, false, true, false),
        (DIAMETER_DTLS_SCTP_PPID, 7, false, false, true),
        (46, 7, false, false, false),
    ] {
        let material = dtls_material();
        let (mut sender, mut receiver, log) = establish_pair(
            &material,
            DtlsSctpPolicy::default(),
            DtlsSctpPolicy::default(),
        )
        .await
        .expect("protected association");
        let deadline = Instant::now() + Duration::from_secs(5);
        negotiate_capabilities(&mut sender, &mut receiver, deadline).await;
        log.set_next_dtls_metadata(
            true,
            SctpUserMessage::new(
                Bytes::new(),
                invalid.0,
                invalid.1,
                SctpDeliveryOrder::Unordered,
                invalid.2,
                invalid.3,
                invalid.4,
            ),
        );
        sender
            .send_message(&application_request(), deadline)
            .await
            .expect("send");
        assert!(matches!(
            receiver.receive_message(deadline).await,
            Err(DiameterTlsError::Transport | DiameterTlsError::CleartextInput)
        ));
        assert!(receiver.protection_readiness().is_err());
    }
    for (stream, order) in [
        (1, SctpDeliveryOrder::Ordered),
        (0, SctpDeliveryOrder::Unordered),
    ] {
        let material = dtls_material();
        let (mut sender, mut receiver, log) = establish_pair(
            &material,
            DtlsSctpPolicy::default(),
            DtlsSctpPolicy::default(),
        )
        .await
        .expect("protected association");
        let deadline = Instant::now() + Duration::from_secs(5);
        negotiate_capabilities(&mut sender, &mut receiver, deadline).await;
        log.set_next_dtls_metadata(
            true,
            SctpUserMessage::new(
                Bytes::new(),
                DIAMETER_DTLS_SCTP_PPID,
                stream,
                order,
                false,
                false,
                false,
            ),
        );
        let (_, received) =
            tokio::join!(sender.close(deadline), receiver.receive_message(deadline));
        assert_eq!(received.err(), Some(DiameterTlsError::Transport));
        assert!(receiver.protection_readiness().is_err());
    }
}

#[tokio::test]
async fn unordered_application_record_overtaking_initial_finished_is_buffered_until_authenticated()
{
    // Negative case first: if an unordered epoch-1 application record arrives
    // between ChangeCipherSpec and a corrupted Finished (or missing Finished),
    // the handshake MUST fail closed without ever exposing the connection or
    // releasing buffered application data.
    {
        let material = dtls_material();
        let (client_io, mut client_peer, _) = in_memory_sctp_link(64);
        let (mut server_peer, server_io, _) = in_memory_sctp_link(64);
        client_peer
            .begin_inband_cleartext()
            .expect("client peer prelude");
        server_peer
            .begin_inband_cleartext()
            .expect("server peer prelude");
        let client_injector = client_peer.injector();
        let server_injector = server_peer.injector();

        let policy = DtlsSctpPolicy::default();
        let connector = super::connector(&material, super::expected(SERVER_ID), policy);
        let acceptor = super::acceptor(&material, super::expected(CLIENT_ID), policy);
        let deadline = Instant::now() + Duration::from_secs(5);

        let client = connector
            .begin_inband(
                Box::new(client_io),
                inband_capabilities("client.example.test"),
                peer_policy(),
            )
            .expect("begin client prelude");
        let server = acceptor
            .begin_inband(
                Box::new(server_io),
                inband_capabilities("server.example.test"),
                peer_policy(),
            )
            .expect("begin server prelude");

        let bridge_prelude = async {
            let cer = client_peer
                .receive_inband_cleartext()
                .await
                .expect("cer io")
                .expect("cer msg");
            server_peer
                .send_inband_cleartext(cer.payload())
                .await
                .expect("forward cer");
        };
        let (client, server, ()) = tokio::join!(
            client.send_capabilities_request(0x3100, 0x3200, deadline),
            server.receive_capabilities_request(deadline),
            bridge_prelude,
        );
        let client = client.expect("client CER sent");
        let (server, _) = server.expect("server CER received");
        let answer = CapabilitiesExchangeAnswer {
            result_code: RESULT_CODE_DIAMETER_SUCCESS,
            capabilities: inband_capabilities("server.example.test"),
            diagnostics: AnswerDiagnostics::default(),
        };

        let early_request = application_request();
        let bridge_tampered = tokio::spawn(async move {
            let cea = server_peer
                .receive_inband_cleartext()
                .await
                .expect("cea io")
                .expect("cea msg");
            client_peer
                .send_inband_cleartext(cea.payload())
                .await
                .expect("forward cea");
            client_peer
                .seal_inband_cleartext()
                .expect("seal client peer");
            server_peer
                .seal_inband_cleartext()
                .expect("seal server peer");

            let mut held_ccs = None;
            let mut held_finished = None;
            let mut held_app = None;
            loop {
                tokio::select! {
                    msg = client_peer.receive_message() => {
                        let Some(msg) = msg.expect("client->server rx") else { break; };
                        let _ = server_injector.send_message(msg).await;
                    }
                    msg = server_peer.receive_message() => {
                        let Some(msg) = msg.expect("server->client rx") else { break; };
                        let payload = msg.payload();
                        let content_type = payload[0];
                        let epoch = u16::from_be_bytes([payload[3], payload[4]]);
                        if content_type == 20 {
                            held_ccs = Some(msg);
                        } else if content_type == 22 && epoch == 1 {
                            held_finished = Some(msg);
                        } else if content_type == 23 && epoch == 1 {
                            held_app = Some(SctpUserMessage::new(
                                Bytes::copy_from_slice(payload),
                                DIAMETER_DTLS_SCTP_PPID,
                                7,
                                SctpDeliveryOrder::Unordered,
                                false,
                                false,
                                false,
                            ));
                        } else {
                            let _ = client_injector.send_message(msg).await;
                            continue;
                        }
                        if held_ccs.is_some() && held_finished.is_some() && held_app.is_some() {
                            let ccs = held_ccs.take().expect("ccs");
                            let finished = held_finished.take().expect("finished");
                            let unordered_app = held_app.take().expect("app");
                            let _ = client_injector.send_message(ccs).await;
                            tokio::task::yield_now().await;
                            let _ = client_injector.send_message(unordered_app).await;
                            tokio::task::yield_now().await;
                            let mut corrupted = finished.payload().to_vec();
                            if let Some(last) = corrupted.last_mut() {
                                *last ^= 0xff;
                            }
                            let bad_finished = SctpUserMessage::new(
                                Bytes::from(corrupted),
                                DIAMETER_DTLS_SCTP_PPID,
                                0,
                                SctpDeliveryOrder::Ordered,
                                false,
                                false,
                                false,
                            );
                            let _ = client_injector.send_message(bad_finished).await;
                            break;
                        }
                    }
                }
            }
        });

        let server_task = tokio::spawn(async move {
            let mut server = server
                .send_capabilities_answer_and_upgrade(&answer, deadline)
                .await
                .expect("server completes handshake first");
            server
                .send_message_on_stream(&early_request, 7, deadline)
                .await
                .expect("server emits early application frame on stream 7");
            server
        });

        let short_deadline = Instant::now() + Duration::from_millis(250);
        let err = client
            .receive_capabilities_answer_and_upgrade(short_deadline)
            .await
            .expect_err("tampered Finished must never complete or release early app data");
        assert!(matches!(
            err,
            DiameterTlsError::Transport
                | DiameterTlsError::DeadlineExceeded
                | DiameterTlsError::TlsHandshake
        ));
        let _ = bridge_tampered.await;
        let _ = server_task.await;
    }

    // Positive RFC 6083 §§4.4 & 4.7 cases:
    // - before_ccs = true: unordered stream-7 epoch-1 ApplicationData overtakes BOTH CCS and Finished
    // - before_ccs = false: unordered stream-7 epoch-1 ApplicationData arrives between CCS and Finished
    // Verified across BOTH sequential `DiameterDtlsSctpConnection` and concurrent `DiameterPeerRuntime`.
    for before_ccs in [true, false] {
        for use_runtime in [false, true] {
            let material = dtls_material();
            let (client_io, mut client_peer, _) = in_memory_sctp_link(64);
            let (mut server_peer, server_io, _) = in_memory_sctp_link(64);
            client_peer
                .begin_inband_cleartext()
                .expect("client peer prelude");
            server_peer
                .begin_inband_cleartext()
                .expect("server peer prelude");
            let client_injector = client_peer.injector();
            let server_injector = server_peer.injector();

            let policy = DtlsSctpPolicy::default();
            let connector = super::connector(&material, super::expected(SERVER_ID), policy);
            let acceptor = super::acceptor(&material, super::expected(CLIENT_ID), policy);
            let deadline = Instant::now() + Duration::from_secs(5);

            let client = connector
                .begin_inband(
                    Box::new(client_io),
                    inband_capabilities("client.example.test"),
                    peer_policy(),
                )
                .expect("begin client prelude");
            let server = acceptor
                .begin_inband(
                    Box::new(server_io),
                    inband_capabilities("server.example.test"),
                    peer_policy(),
                )
                .expect("begin server prelude");

            let bridge_prelude = async {
                let cer = client_peer
                    .receive_inband_cleartext()
                    .await
                    .expect("cer io")
                    .expect("cer msg");
                server_peer
                    .send_inband_cleartext(cer.payload())
                    .await
                    .expect("forward cer");
            };
            let (client, server, ()) = tokio::join!(
                client.send_capabilities_request(0x4100, 0x4200, deadline),
                server.receive_capabilities_request(deadline),
                bridge_prelude,
            );
            let client = client.expect("client CER sent");
            let (server, _) = server.expect("server CER received");
            let answer = CapabilitiesExchangeAnswer {
                result_code: RESULT_CODE_DIAMETER_SUCCESS,
                capabilities: inband_capabilities("server.example.test"),
                diagnostics: AnswerDiagnostics::default(),
            };

            let early_request = application_request();
            let expected_request = early_request.clone();
            let bridge = tokio::spawn(async move {
                let cea = server_peer
                    .receive_inband_cleartext()
                    .await
                    .expect("cea io")
                    .expect("cea msg");
                client_peer
                    .send_inband_cleartext(cea.payload())
                    .await
                    .expect("forward cea");
                client_peer
                    .seal_inband_cleartext()
                    .expect("seal client peer");
                server_peer
                    .seal_inband_cleartext()
                    .expect("seal server peer");

                let mut held_ccs = None;
                let mut held_finished = None;
                let mut held_app = None;
                let mut reordered_done = false;
                loop {
                    tokio::select! {
                        msg = client_peer.receive_message() => {
                            let Some(msg) = msg.expect("client->server rx") else { break; };
                            if server_injector.send_message(msg).await.is_err() {
                                break;
                            }
                        }
                        msg = server_peer.receive_message() => {
                            let Some(msg) = msg.expect("server->client rx") else { break; };
                            if !reordered_done {
                                let payload = msg.payload();
                                let content_type = payload[0];
                                let epoch = u16::from_be_bytes([payload[3], payload[4]]);
                                if content_type == 20 {
                                    held_ccs = Some(msg);
                                } else if content_type == 22 && epoch == 1 {
                                    held_finished = Some(msg);
                                } else if content_type == 23 && epoch == 1 {
                                    held_app = Some(SctpUserMessage::new(
                                        Bytes::copy_from_slice(payload),
                                        DIAMETER_DTLS_SCTP_PPID,
                                        7,
                                        SctpDeliveryOrder::Unordered,
                                        false,
                                        false,
                                        false,
                                    ));
                                } else {
                                    if client_injector.send_message(msg).await.is_err() {
                                        break;
                                    }
                                    continue;
                                }
                                if held_ccs.is_some() && held_finished.is_some() && held_app.is_some() {
                                    let ccs = held_ccs.take().expect("CCS");
                                    let finished = held_finished.take().expect("Finished");
                                    let unordered_app = held_app.take().expect("app");
                                    if before_ccs {
                                        client_injector.send_message(unordered_app).await.expect("deliver early app before CCS");
                                        tokio::task::yield_now().await;
                                        client_injector.send_message(ccs).await.expect("deliver CCS");
                                    } else {
                                        client_injector.send_message(ccs).await.expect("deliver CCS");
                                        tokio::task::yield_now().await;
                                        client_injector.send_message(unordered_app).await.expect("deliver early app between CCS and Finished");
                                    }
                                    tokio::task::yield_now().await;
                                    client_injector.send_message(finished).await.expect("deliver Finished");
                                    reordered_done = true;
                                }
                                continue;
                            }
                            if client_injector.send_message(msg).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let server_task = tokio::spawn(async move {
                let mut server = server
                    .send_capabilities_answer_and_upgrade(&answer, deadline)
                    .await
                    .expect("server completes DTLS handshake");
                server
                    .send_message_on_stream(&early_request, 7, deadline)
                    .await
                    .expect("server sends unordered/stream-7 application message immediately");
                server
            });

            let (mut client, _) = client
                .receive_capabilities_answer_and_upgrade(deadline)
                .await
                .expect("client completes DTLS handshake with early app record buffered");
            let _server = server_task.await.expect("join server");

            if use_runtime {
                let capacity = NonZeroUsize::new(4).expect("capacity");
                let config = DiameterPeerRuntimeConfig::new(capacity, capacity, capacity, None)
                    .expect("runtime config");
                let (_handle, mut incoming) = client
                    .into_peer_runtime(config)
                    .expect(
                        "buffered post-Finished frame must transition cleanly into peer runtime",
                    )
                    .into_parts();
                let delivered =
                    tokio::time::timeout(Duration::from_millis(500), incoming.receive())
                        .await
                        .expect(
                            "buffered frame must be delivered without waiting for further traffic",
                        )
                        .expect("admitted runtime application message");
                assert_eq!(delivered.sctp_stream_id(), Some(7));
                assert_eq!(delivered.into_message(), expected_request);
            } else {
                let (delivered, stream_id, admission) = tokio::time::timeout(
                    Duration::from_millis(500),
                    client.receive_message_with_stream(deadline),
                )
                .await
                .expect(
                    "early post-Finished application record must not be dropped during handshake",
                )
                .expect("admitted sequential application message");
                assert_eq!(stream_id, 7);
                assert_eq!(delivered, expected_request);
                assert!(admission.is_protected());
            }
            bridge.abort();
        }
    }
}

#[tokio::test]
async fn diameter_peer_runtime_sends_and_receives_multi_stream_application_traffic_with_stream_ids()
{
    let material = dtls_material();
    let (mut client, mut server, log) = establish_pair(
        &material,
        DtlsSctpPolicy::default(),
        DtlsSctpPolicy::default(),
    )
    .await
    .expect("protected association");
    let deadline = Instant::now() + Duration::from_secs(5);
    negotiate_capabilities(&mut client, &mut server, deadline).await;

    let capacity = NonZeroUsize::new(8).expect("capacity");
    let config =
        DiameterPeerRuntimeConfig::new(capacity, capacity, capacity, None).expect("runtime bounds");
    let (client_handle, mut client_incoming) = client
        .into_peer_runtime(config)
        .expect("client runtime")
        .into_parts();
    let (server_handle, mut server_incoming) = server
        .into_peer_runtime(config)
        .expect("server runtime")
        .into_parts();

    for (idx, stream) in [0_u16, 1, 7, u16::MAX - 1].into_iter().enumerate() {
        let mut req = application_request();
        req.header.hop_by_hop_identifier = 0x5000 + u32::try_from(idx).unwrap();
        let admission = client_handle
            .send_application_on_stream(req.clone(), stream, deadline)
            .await
            .expect("client runtime send on selected SCTP stream");
        assert!(admission.is_protected());
        let wire = log.records().last().copied().expect("emitted wire record");
        assert_eq!(wire.stream_id, stream);
        assert_eq!(wire.ppid, DIAMETER_DTLS_SCTP_PPID);
        assert_eq!(wire.auth_key_id, 1);

        let observed = tokio::time::timeout_at(deadline, server_incoming.receive())
            .await
            .expect("bounded server runtime receive")
            .expect("admitted server runtime application");
        assert_eq!(observed.sctp_stream_id(), Some(stream));
        assert_eq!(observed.into_message(), req);

        let mut reply = application_request();
        reply.header.hop_by_hop_identifier = 0x6000 + u32::try_from(idx).unwrap();
        let reply_stream = u16::MAX - 1 - stream;
        server_handle
            .send_application_on_stream(reply.clone(), reply_stream, deadline)
            .await
            .expect("server runtime send on selected SCTP stream");
        let observed_reply = tokio::time::timeout_at(deadline, client_incoming.receive())
            .await
            .expect("bounded client runtime receive")
            .expect("admitted client runtime application");
        assert_eq!(observed_reply.sctp_stream_id(), Some(reply_stream));
        assert_eq!(observed_reply.into_message(), reply);
    }

    let before_reserved = log.records().len();
    let err = client_handle
        .send_application_on_stream(application_request(), u16::MAX, deadline)
        .await
        .expect_err("reserved stream u16::MAX must fail closed in runtime");
    assert_eq!(
        err,
        crate::DiameterPeerRuntimeError::Transport(DiameterTlsError::Transport)
    );
    assert_eq!(
        log.records().len(),
        before_reserved,
        "reserved stream u16::MAX must never reach the SCTP carrier"
    );
}

#[tokio::test]
async fn diameter_dtls_connection_rekey_rotates_epochs_and_preserves_multi_stream_traffic() {
    let material = dtls_material();

    // 1. Default policy without `with_rekey()` refuses `rekey()` and fails closed.
    {
        let (mut client, mut server, _log) = establish_pair(
            &material,
            DtlsSctpPolicy::default(),
            DtlsSctpPolicy::default(),
        )
        .await
        .expect("establish default pair");
        let deadline = Instant::now() + Duration::from_secs(5);
        negotiate_capabilities(&mut client, &mut server, deadline).await;
        assert!(!client.evidence().allows_rekey());
        assert_eq!(client.evidence().record_epoch(), 1);
        assert_eq!(
            client.rekey(deadline).await,
            Err(DiameterTlsError::ProtectionPolicyMismatch)
        );
        assert!(client.protection_readiness().is_err());
    }

    // 2. Policy with `with_rekey()` performs successive coordinated RFC 6083 §§4.6–4.8
    // rekeys (epochs 1 -> 2 -> 3, SCTP-AUTH key IDs 1 -> 2 -> 3) while retaining
    // in-flight multi-stream Diameter application messages across each transition.
    let rekey_policy = DtlsSctpPolicy::default().with_rekey();
    assert!(rekey_policy.allows_rekey());
    let (mut client, mut server, log) = establish_pair(&material, rekey_policy, rekey_policy)
        .await
        .expect("establish rekey-enabled pair");
    let deadline = Instant::now() + Duration::from_secs(10);
    negotiate_capabilities(&mut client, &mut server, deadline).await;
    assert!(client.evidence().allows_rekey());
    assert!(server.evidence().allows_rekey());
    assert_eq!(client.evidence().record_epoch(), 1);
    assert_eq!(server.evidence().record_epoch(), 1);

    for target_epoch in [2_u16, 3_u16] {
        // Queue in-flight multi-stream application traffic in BOTH directions on
        // the current epoch right before initiating the coordinated rekey.
        let mut c_to_s_pre = application_request();
        c_to_s_pre.header.hop_by_hop_identifier = 0x7000 + u32::from(target_epoch);
        let mut s_to_c_pre = application_request();
        s_to_c_pre.header.hop_by_hop_identifier = 0x8000 + u32::from(target_epoch);
        let pre_stream_c = 3 + target_epoch;
        let pre_stream_s = 11 + target_epoch;

        client
            .send_message_on_stream(&c_to_s_pre, pre_stream_c, deadline)
            .await
            .expect("send pre-rekey client application message");
        server
            .send_message_on_stream(&s_to_c_pre, pre_stream_s, deadline)
            .await
            .expect("send pre-rekey server application message");

        let (c_rekey, s_rekey) = tokio::join!(client.rekey(deadline), server.rekey(deadline));
        c_rekey.expect("client coordinated RFC 6083 rekey");
        s_rekey.expect("server coordinated RFC 6083 rekey");
        assert_eq!(client.evidence().record_epoch(), target_epoch);
        assert_eq!(server.evidence().record_epoch(), target_epoch);

        // Immediately transmit post-rekey multi-stream application traffic under the new epoch
        // BEFORE draining the pre-rekey application messages, proving both epochs' payloads and
        // stream IDs remain strictly ordered and intact across the transition.
        let mut c_to_s_post = application_request();
        c_to_s_post.header.hop_by_hop_identifier = 0x9000 + u32::from(target_epoch);
        let mut s_to_c_post = application_request();
        s_to_c_post.header.hop_by_hop_identifier = 0xA000 + u32::from(target_epoch);
        let post_stream_c = 21 + target_epoch;
        let post_stream_s = 31 + target_epoch;

        client
            .send_message_on_stream(&c_to_s_post, post_stream_c, deadline)
            .await
            .expect("send post-rekey client application message");
        let last_c_wire = log
            .records()
            .last()
            .copied()
            .expect("post-rekey wire record");
        assert_eq!(last_c_wire.auth_key_id, target_epoch);
        assert_eq!(last_c_wire.stream_id, post_stream_c);

        server
            .send_message_on_stream(&s_to_c_post, post_stream_s, deadline)
            .await
            .expect("send post-rekey server application message");
        let last_s_wire = log
            .records()
            .last()
            .copied()
            .expect("post-rekey server wire record");
        assert_eq!(last_s_wire.auth_key_id, target_epoch);
        assert_eq!(last_s_wire.stream_id, post_stream_s);

        let (obs_pre_s, obs_pre_s_stream, _) = server
            .receive_message_with_stream(deadline)
            .await
            .expect("server receives retained pre-rekey message");
        assert_eq!(obs_pre_s, c_to_s_pre);
        assert_eq!(obs_pre_s_stream, pre_stream_c);

        let (obs_post_s, obs_post_s_stream, _) = server
            .receive_message_with_stream(deadline)
            .await
            .expect("server receives post-rekey message");
        assert_eq!(obs_post_s, c_to_s_post);
        assert_eq!(obs_post_s_stream, post_stream_c);

        let (obs_pre_c, obs_pre_c_stream, _) = client
            .receive_message_with_stream(deadline)
            .await
            .expect("client receives retained pre-rekey message");
        assert_eq!(obs_pre_c, s_to_c_pre);
        assert_eq!(obs_pre_c_stream, pre_stream_s);

        let (obs_post_c, obs_post_c_stream, _) = client
            .receive_message_with_stream(deadline)
            .await
            .expect("client receives post-rekey message");
        assert_eq!(obs_post_c, s_to_c_post);
        assert_eq!(obs_post_c_stream, post_stream_s);
    }

    // Verify all DTLS control records (Handshake, ChangeCipherSpec, Alert) stayed on stream 0.
    assert!(log.records().iter().all(|record| {
        record.record_header.is_some_and(|header| header[0] == 23) || record.stream_id == 0
    }));
}
