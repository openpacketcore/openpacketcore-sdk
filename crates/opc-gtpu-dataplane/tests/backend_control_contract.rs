use opc_gtpu_dataplane::{
    GtpDevice, GtpuDataplaneBackend, GtpuError, LinuxGtpuDataplaneBackend,
    MockGtpuDataplaneBackend, UnsupportedGtpuDataplaneBackend,
};

#[tokio::test]
async fn unqualified_backends_report_exact_control_port_unsupported() {
    let backends: Vec<Box<dyn GtpuDataplaneBackend>> = vec![
        Box::new(MockGtpuDataplaneBackend::new()),
        Box::new(LinuxGtpuDataplaneBackend::new()),
        Box::new(UnsupportedGtpuDataplaneBackend::new()),
    ];
    let device = GtpDevice {
        name: "sensitive-synthetic-device".into(),
        ifindex: 73,
    };
    for backend in backends {
        let error = backend.open_gtpu_control_port(&device).await.unwrap_err();
        assert!(matches!(
            error,
            GtpuError::UnsupportedFeature {
                feature: "gtpu_control_port"
            }
        ));
        assert!(!format!("{error:?} {error}").contains(&device.name));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_control_port_requires_backend_socket_ownership() {
    let device = GtpDevice {
        name: "sensitive-synthetic-device".into(),
        ifindex: 73,
    };
    let error = LinuxGtpuDataplaneBackend::new()
        .open_gtpu_control_port(&device)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        GtpuError::UnsupportedFeature {
            feature: "gtpu_control_port",
            ..
        }
    ));
    assert!(!format!("{error:?} {error}").contains(&device.name));
}

#[test]
fn external_consumer_fake_accepts_testkit_downlink_inputs() {
    use opc_gtpu_dataplane::{
        testkit, GtpAddressFamily, GtpBearerMark, GtpuDownlinkInjection,
        GtpuDownlinkInjectionCounters, GtpuDownlinkInjectionError, GtpuDownlinkInjectionPort,
    };

    #[derive(Debug, Default)]
    struct ConsumerFake {
        counters: GtpuDownlinkInjectionCounters,
    }

    impl GtpuDownlinkInjectionPort for ConsumerFake {
        fn inject(
            &mut self,
            outcome: GtpuDownlinkInjection<'_>,
        ) -> Result<usize, GtpuDownlinkInjectionError> {
            let count = match outcome {
                GtpuDownlinkInjection::Decapsulated(packet) => {
                    assert_eq!(packet.inner_packet(), b"synthetic unvalidated packet");
                    assert_eq!(packet.bearer_mark(), GtpBearerMark::new(37));
                    assert_eq!(packet.family(), GtpAddressFamily::Ipv4);
                    1
                }
                GtpuDownlinkInjection::Fragmented(batch) => {
                    assert_eq!(batch.bearer_mark(), None);
                    assert_eq!(batch.mtu(), 576);
                    assert_eq!(batch.fragments()[0].as_ref(), b"first synthetic piece");
                    assert_eq!(batch.fragments()[1].as_ref(), b"second synthetic piece");
                    batch.fragments().len()
                }
                _ => panic!("unexpected input contract"),
            };
            self.counters.packets_accepted += u64::try_from(count).unwrap();
            Ok(count)
        }

        fn counters(&self) -> GtpuDownlinkInjectionCounters {
            self.counters
        }
    }

    let packet = testkit::decapsulated_downlink(
        bytes::Bytes::from_static(b"synthetic unvalidated packet"),
        GtpBearerMark::new(37),
        GtpAddressFamily::Ipv4,
    );
    let batch = testkit::fragmented_downlink(
        vec![
            bytes::Bytes::from_static(b"first synthetic piece"),
            bytes::Bytes::from_static(b"second synthetic piece"),
        ],
        None,
        576,
    );
    let mut fake: Box<dyn GtpuDownlinkInjectionPort> = Box::<ConsumerFake>::default();
    assert_eq!(fake.inject((&packet).into()), Ok(1));
    assert_eq!(fake.inject((&batch).into()), Ok(2));
    assert_eq!(fake.counters().packets_accepted, 3);
    assert!(!format!("{fake:?} {packet:?} {batch:?}").contains("synthetic"));
}

#[tokio::test]
async fn mock_control_port_parity_covers_ipv4_ipv6_echo_responses_end_marker_and_fencing() {
    use bytes::Bytes;
    use opc_gtpu_dataplane::control_port::{
        GtpuControlDatagramKind, GtpuControlPortError, GtpuControlResponseBudget,
    };
    use opc_gtpu_dataplane::{
        CreateGtpDeviceEndpointSetRequest, CreateGtpDeviceRequest, GtpPdpContext, GtpVersion,
        GtpuDownlinkDrop, GtpuDownlinkEvent, GtpuLocalEndpointSet, GtpuPeerSourcePolicy,
        GtpuSessionDeviceId, GtpuSourcePortPolicy, GtpuUplinkSourcePortPolicy, MockPdpContextFault,
        PeerTeid, Teid, GTPU_PORT,
    };
    use opc_proto_gtpu::{
        GtpuControlMessage, GtpuEndMarker, GtpuExtensionHeaderType, GtpuExtensionHeaderTypeList,
        GtpuTunnelEndpointId, PduSessionContainer,
    };
    use opc_protocol::EncodeContext;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let backend = MockGtpuDataplaneBackend::new();
    let local_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let peer_v4 = Ipv4Addr::new(198, 51, 100, 20);
    let local_v6: Ipv6Addr = "2001:db8:10::1".parse().unwrap();
    let peer_v6: Ipv6Addr = "2001:db8:20::2".parse().unwrap();
    let endpoints = GtpuLocalEndpointSet::new(IpAddr::V4(local_v4), Some(IpAddr::V6(local_v6)))
        .expect("dual-stack local endpoint set");
    let device_id = GtpuSessionDeviceId::new([0x42; 16]).unwrap();
    let device = backend
        .create_device_with_endpoints(
            CreateGtpDeviceEndpointSetRequest::new(
                CreateGtpDeviceRequest::new("gtp-dual0"),
                device_id,
                endpoints,
            )
            .unwrap(),
        )
        .await
        .unwrap();

    // Wrong name -> NotFound; nonstandard UDP port -> gtpu_control_port_port.
    assert!(matches!(
        backend
            .open_gtpu_control_port(&GtpDevice {
                name: "wrong-name".into(),
                ifindex: device.ifindex,
            })
            .await,
        Err(GtpuError::NotFound)
    ));
    let mut custom_port_req = CreateGtpDeviceRequest::new("gtp-altport");
    custom_port_req.bind_port = 9999;
    let custom_port_dev = backend.create_device(custom_port_req).await.unwrap();
    assert!(matches!(
        backend.open_gtpu_control_port(&custom_port_dev).await,
        Err(GtpuError::UnsupportedFeature {
            feature: "gtpu_control_port_port"
        })
    ));

    let port = backend.open_gtpu_control_port(&device).await.unwrap();
    let reopened = backend.open_gtpu_control_port(&device).await.unwrap();
    let budget = GtpuControlResponseBudget::new(1024, 4).unwrap();

    // 1. Outgoing Echo Request over both IPv4 and IPv6 concrete bound endpoints.
    let local_v4_sa = SocketAddr::new(IpAddr::V4(local_v4), GTPU_PORT);
    let peer_v4_sa = SocketAddr::new(IpAddr::V4(peer_v4), GTPU_PORT);
    let local_v6_sa = SocketAddr::new(IpAddr::V6(local_v6), GTPU_PORT);
    let peer_v6_sa = SocketAddr::new(IpAddr::V6(peer_v6), GTPU_PORT);

    assert_eq!(
        port.send_echo_request(local_v4_sa, peer_v4_sa, 0x1234),
        Ok(12)
    );
    assert_eq!(
        port.send_echo_request(local_v6_sa, peer_v6_sa, 0xabcd),
        Ok(12)
    );
    // Unowned source address or non-2152 peer port is refused.
    assert_eq!(
        port.send_echo_request(
            SocketAddr::new(IpAddr::V6("2001:db8:99::1".parse().unwrap()), GTPU_PORT),
            peer_v6_sa,
            1
        ),
        Err(GtpuControlPortError::InvalidTuple)
    );
    assert_eq!(
        port.send_echo_request(local_v6_sa, SocketAddr::new(IpAddr::V6(peer_v6), 49152), 1),
        Err(GtpuControlPortError::InvalidTuple)
    );

    let sent = backend.take_sent_control_datagrams();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].source(), local_v4_sa);
    assert_eq!(sent[0].destination(), peer_v4_sa);
    assert_eq!(
        sent[0].bytes(),
        &[0x32, 1, 0, 4, 0, 0, 0, 0, 0x12, 0x34, 0, 0]
    );
    assert_eq!(sent[1].source(), local_v6_sa);
    assert_eq!(sent[1].destination(), peer_v6_sa);
    assert_eq!(
        sent[1].bytes(),
        &[0x32, 1, 0, 4, 0, 0, 0, 0, 0xab, 0xcd, 0, 0]
    );

    // 2. Inbound IPv6 Echo Request from dynamic source port -> Echo Response
    // back to dynamic source port with matching sequence and Recovery = 0.
    let dyn_peer_v6 = SocketAddr::new(IpAddr::V6(peer_v6), 49152);
    const ECHO_REQ: &[u8] = &[0x32, 1, 0, 4, 0, 0, 0, 0, 0x77, 0x88, 0, 0];
    backend
        .enqueue_control_datagram(
            &device,
            dyn_peer_v6,
            local_v6_sa,
            Bytes::from_static(ECHO_REQ),
        )
        .unwrap();
    let datagram = port.try_receive_datagram(1024).unwrap().unwrap();
    assert_eq!(datagram.kind(), GtpuControlDatagramKind::Control);
    assert_eq!(datagram.sequence_number(), Some(0x7788));
    let plan = datagram.echo_response(budget).unwrap();
    // Reopened handle of the same attachment generation shares socket identity.
    assert_eq!(reopened.send_control_response(plan), Ok(14));
    let sent = backend.take_sent_control_datagrams();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].source(), local_v6_sa);
    assert_eq!(sent[0].destination(), dyn_peer_v6);
    assert_eq!(
        sent[0].bytes(),
        &[0x32, 2, 0, 6, 0, 0, 0, 0, 0x77, 0x88, 0, 0, 14, 0]
    );

    // 3. Inbound IPv6 unknown-TEID G-PDU from dynamic source port 51234 ->
    // UnknownTunnel -> Error Indication to UDP/2152 with UDP Port ext (0x40)
    // and 16-octet IPv6 GTP-U Peer Address IE (133).
    let trigger_peer_v6 = SocketAddr::new(IpAddr::V6(peer_v6), 0xc822);
    const UNKNOWN_GPDU: &[u8] = &[0x30, 255, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0x60];
    backend
        .enqueue_control_datagram(
            &device,
            trigger_peer_v6,
            local_v6_sa,
            Bytes::from_static(UNKNOWN_GPDU),
        )
        .unwrap();
    let Some(GtpuDownlinkEvent::UnknownTunnel(short_obs)) =
        port.try_receive_downlink(1024).unwrap()
    else {
        panic!("absent TEID must yield UnknownTunnel");
    };
    // 9-octet input * 4x amplification = 36 < 40-octet IPv6 Error Indication.
    assert_eq!(
        short_obs.unknown_tunnel_error(budget).unwrap_err(),
        GtpuControlPortError::ResponseBudgetExceeded
    );

    backend
        .enqueue_control_datagram(
            &device,
            trigger_peer_v6,
            local_v6_sa,
            Bytes::from_static(UNKNOWN_GPDU),
        )
        .unwrap();
    let Some(GtpuDownlinkEvent::UnknownTunnel(unknown_obs)) =
        port.try_receive_downlink(1024).unwrap()
    else {
        panic!("absent TEID must yield UnknownTunnel");
    };
    let ipv6_err_budget = GtpuControlResponseBudget::new(1024, 5).unwrap();
    let err_plan = unknown_obs.unknown_tunnel_error(ipv6_err_budget).unwrap();
    assert_eq!(port.send_control_response(err_plan), Ok(40));
    let sent = backend.take_sent_control_datagrams();
    assert_eq!(sent[0].source(), local_v6_sa);
    assert_eq!(sent[0].destination(), peer_v6_sa);
    let mut expected_err = vec![
        0x36, 26, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0x40, 1, 0xc8, 0x22, 0, 16, 0xde, 0xad, 0xbe, 0xef,
        133, 0, 16,
    ];
    expected_err.extend_from_slice(&local_v6.octets());
    assert_eq!(sent[0].bytes(), expected_err.as_slice());

    // Installing an IPv6 PDP context for that TEID causes try_receive_downlink
    // to classify declined G-PDUs as DestinationMismatch (and StateUnavailable
    // when a PDP readback fault is injected), never UnknownTunnel.
    let installed_ctx = GtpPdpContext {
        local_teid: Teid::new(0xdead_beef).unwrap(),
        peer_teid: PeerTeid::ZERO,
        ms_address: IpAddr::V6("2001:db8:45:1::".parse().unwrap()),
        peer_address: IpAddr::V6(peer_v6),
        link_ifindex: device.ifindex,
        downlink_peer_source_policy: GtpuPeerSourcePolicy::BackendDefault,
        downlink_source_port_policy: GtpuSourcePortPolicy::Any,
        gtp_version: GtpVersion::V1,
        bearer_mark: None,
        egress_dscp: None,
        uplink_source_port_policy: GtpuUplinkSourcePortPolicy::LegacyServicePort,
        downlink_inner_mtu: None,
    };
    backend.install_pdp_context(installed_ctx).await.unwrap();
    backend
        .enqueue_control_datagram(
            &device,
            trigger_peer_v6,
            local_v6_sa,
            Bytes::from_static(UNKNOWN_GPDU),
        )
        .unwrap();
    assert!(matches!(
        port.try_receive_downlink(1024).unwrap(),
        Some(GtpuDownlinkEvent::Dropped(
            GtpuDownlinkDrop::DestinationMismatch
        ))
    ));
    backend.set_pdp_context_fault(Some(MockPdpContextFault::CorruptState));
    backend
        .enqueue_control_datagram(
            &device,
            trigger_peer_v6,
            local_v6_sa,
            Bytes::from_static(UNKNOWN_GPDU),
        )
        .unwrap();
    assert!(matches!(
        port.try_receive_downlink(1024).unwrap(),
        Some(GtpuDownlinkEvent::Dropped(
            GtpuDownlinkDrop::StateUnavailable
        ))
    ));
    backend.set_pdp_context_fault(None);

    // 4. Unsupported required extension over IPv6 -> Supported Extension Headers Notification.
    const REQ_EXT: &[u8] = &[0x34, 255, 0, 9, 1, 2, 3, 4, 0, 0, 0, 0x80, 1, 0, 0, 0, 0x60];
    backend
        .enqueue_control_datagram(
            &device,
            dyn_peer_v6,
            local_v6_sa,
            Bytes::from_static(REQ_EXT),
        )
        .unwrap();
    let Some(GtpuDownlinkEvent::Control(ext_obs)) = port.try_receive_downlink(1024).unwrap() else {
        panic!("required extension must surface as Control");
    };
    let supported = GtpuExtensionHeaderTypeList::new([GtpuExtensionHeaderType::new(0x85)]).unwrap();
    let ext_plan = ext_obs.extension_notification(supported, budget).unwrap();
    assert_eq!(port.send_control_response(ext_plan), Ok(15));
    let sent = backend.take_sent_control_datagrams();
    assert_eq!(sent[0].destination(), peer_v6_sa);
    assert_eq!(
        sent[0].bytes(),
        &[0x32, 31, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 141, 1, 0x85]
    );

    // 5. End Marker (with 5GS PSC extension and TEID) over IPv6 decodes cleanly.
    let psc = PduSessionContainer::new_downlink(9, None, false).unwrap();
    let end_marker = GtpuControlMessage::EndMarker(
        GtpuEndMarker::new(GtpuTunnelEndpointId::new(0x0102_0304))
            .with_pdu_session_container(psc)
            .unwrap(),
    )
    .to_bytes(EncodeContext::default())
    .unwrap();
    backend
        .enqueue_control_datagram(&device, peer_v6_sa, local_v6_sa, end_marker)
        .unwrap();
    let Some(GtpuDownlinkEvent::Control(em_obs)) = port.try_receive_downlink(1024).unwrap() else {
        panic!("End Marker must surface as Control");
    };
    assert!(matches!(
        em_obs.control(),
        Some(GtpuControlMessage::EndMarker(marker)) if marker.teid().value() == 0x0102_0304
    ));

    // 6. Wildcard IPv6 attachment pins response source to observed local destination
    // (including link-local scope), and rejects plans from another attachment.
    let mut wildcard_req = CreateGtpDeviceRequest::new("gtp-wild6");
    wildcard_req.bind_address = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let wildcard_dev = backend.create_device(wildcard_req).await.unwrap();
    let wildcard_port = backend.open_gtpu_control_port(&wildcard_dev).await.unwrap();
    let ll_local: SocketAddr = format!("[fe80::1%{}]:2152", wildcard_dev.ifindex)
        .parse()
        .unwrap();
    let ll_peer: SocketAddr = format!("[fe80::2%{}]:50000", wildcard_dev.ifindex)
        .parse()
        .unwrap();
    backend
        .enqueue_control_datagram(
            &wildcard_dev,
            ll_peer,
            ll_local,
            Bytes::from_static(ECHO_REQ),
        )
        .unwrap();
    let ll_plan = wildcard_port
        .try_receive_datagram(1024)
        .unwrap()
        .unwrap()
        .echo_response(budget)
        .unwrap();
    assert_eq!(ll_plan.source(), ll_local);
    // Foreign port rejects plan with SocketMismatch.
    assert_eq!(
        port.send_control_response(ll_plan),
        Err(GtpuControlPortError::SocketMismatch)
    );

    // 7. Redaction check (#341) and retirement fencing on device removal.
    backend
        .enqueue_control_datagram(
            &wildcard_dev,
            ll_peer,
            ll_local,
            Bytes::from_static(ECHO_REQ),
        )
        .unwrap();
    let wildcard_obs = wildcard_port.try_receive_datagram(1024).unwrap().unwrap();
    let wildcard_plan = wildcard_obs.echo_response(budget).unwrap();
    assert_eq!(wildcard_port.send_control_response(wildcard_plan), Ok(14));
    let recorded = backend.take_sent_control_datagrams();
    let debug = format!("{backend:?} {port:?} {wildcard_port:?} {recorded:?}");
    for secret in [
        "192.0.2.10",
        "198.51.100.20",
        "2001:db8",
        "fe80::",
        "deadbeef",
        "3735928559",
    ] {
        assert!(
            !debug.to_lowercase().contains(secret),
            "Debug leaked {secret}: {debug}"
        );
    }

    backend
        .enqueue_control_datagram(
            &device,
            dyn_peer_v6,
            local_v6_sa,
            Bytes::from_static(ECHO_REQ),
        )
        .unwrap();
    let stale_plan = port
        .try_receive_datagram(1024)
        .unwrap()
        .unwrap()
        .echo_response(budget)
        .unwrap();
    backend.remove_device(&device).await.unwrap();
    assert_eq!(
        port.try_receive_datagram(1024).unwrap_err(),
        GtpuControlPortError::Unavailable
    );
    assert_eq!(
        port.send_control_response(stale_plan),
        Err(GtpuControlPortError::Unavailable)
    );
    assert_eq!(
        port.send_echo_request(local_v6_sa, peer_v6_sa, 1),
        Err(GtpuControlPortError::Unavailable)
    );
}
