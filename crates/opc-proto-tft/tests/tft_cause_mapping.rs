//! Clause-by-clause conformance tests for TS 24.008 §6.1.3.3.4 / §10.5.6.12
//! TFT semantic/syntactical cause mapping (`#41`, `#42`, `#44`, `#45` and
//! GTPv2-C `#74`, `#75`, `#76`, `#77`) and C-TAG/S-TAG VLAN identifier
//! boundaries (`0..=4095` plus IEEE 802.1Q Table 9-2 predicates).

use opc_proto_tft::{
    PacketFilter, PacketFilterComponent, PacketFilterDirection, PacketFilterIdentifier,
    TftProtocolCause, TrafficFlowTemplate, VlanIdentifier,
};

fn simple_filter(
    id: u8,
    direction: PacketFilterDirection,
    precedence: u8,
    port: u16,
) -> PacketFilter {
    PacketFilter::new(
        PacketFilterIdentifier::new(id).expect("valid filter id"),
        direction,
        precedence,
        vec![PacketFilterComponent::SingleRemotePort(port)],
    )
    .expect("valid simple filter")
}

#[test]
fn cause_enum_exposes_canonical_esm_and_gtpv2c_numeric_codes() {
    for (cause, esm, gtp) in [
        (TftProtocolCause::SemanticErrorInTftOperation, 41, 74),
        (TftProtocolCause::SyntacticalErrorInTftOperation, 42, 75),
        (TftProtocolCause::SemanticErrorsInPacketFilters, 44, 76),
        (TftProtocolCause::SyntacticalErrorsInPacketFilters, 45, 77),
    ] {
        assert_eq!(cause.esm_cause_code(), esm);
        assert_eq!(cause.gtpv2c_cause_code(), gtp);
    }
}

#[test]
fn syntactical_tft_operation_errors_map_to_cause_42() {
    // TS 24.008 §6.1.3.3.4(b) / §10.5.6.12 operation-header, list-count, and parameter syntax errors.
    let wire_cases: &[(&str, &[u8])] = &[
        ("empty value", &[]),
        ("reserved operation 7", &[0xe0]),
        ("Create new TFT with 0 packet filters (E=0)", &[0x20]),
        ("Add packet filters with 0 packet filters (E=0)", &[0x60]),
        (
            "Replace packet filters with 0 packet filters (E=0)",
            &[0x80],
        ),
        ("Delete packet filters with 0 packet filters (E=0)", &[0xa0]),
        (
            "Delete existing TFT with non-zero filter count",
            &[0x41, 0x01],
        ),
        ("No TFT operation without parameters (E=0)", &[0xc0]),
        (
            "No TFT operation with E=1 but empty parameter list",
            &[0xd0],
        ),
        (
            "No TFT operation with non-zero filter count",
            &[0xd1, 0xfe, 1, 0],
        ),
        ("Ignore with non-zero filter count", &[0x01, 0x00]),
        ("Ignore with E=1", &[0x10]),
        ("trailing bytes with E=0", &[0x40, 0x00]),
        (
            "Flow Identifier parameter wrong length",
            &[0xd0, 0x02, 0x03, 0, 1, 2],
        ),
        (
            "Packet Filter Identifier parameter spare bits",
            &[0xd0, 0x03, 0x01, 0xf1],
        ),
        (
            "Packet Filter Identifier parameter duplicate ID",
            &[0xd0, 0x03, 0x02, 1, 1],
        ),
        (
            "Authorization Token without following Flow Identifier",
            &[0xd0, 0x01, 0x01, 0xaa],
        ),
        ("truncated parameter header", &[0xd0, 0xfe]),
        ("truncated parameter contents", &[0xd0, 0xfe, 2, 1]),
    ];

    for (label, wire) in wire_cases {
        let err =
            TrafficFlowTemplate::decode_value(wire).expect_err("malformed TFT operation must fail");
        assert_eq!(
            err.protocol_cause(),
            TftProtocolCause::SyntacticalErrorInTftOperation,
            "{label} ({wire:02x?}) got {err:?}"
        );
    }
}

#[test]
fn semantic_packet_filter_errors_map_to_cause_44() {
    // TS 24.008 §6.1.3.3.4(c): conflicting components or inverted port ranges
    // render the packet filter semantically unsatisfiable (#44 / GTPv2-C #76).
    let wire_cases: &[(&str, &[u8])] = &[
        (
            "SingleLocalPort + LocalPortRange conflict",
            &[0x21, 0x31, 0, 8, 0x40, 0, 80, 0x41, 0, 80, 0, 90],
        ),
        (
            "SingleRemotePort + RemotePortRange conflict",
            &[0x21, 0x31, 0, 8, 0x50, 0x01, 0xbb, 0x51, 1, 0, 2, 0],
        ),
        (
            "mixed IPv4 remote + IPv6 remote prefix conflict",
            &[
                0x21, 0x31, 0, 27, 0x10, 192, 0, 2, 1, 255, 255, 255, 0, 0x21, 0x20, 0x01, 0x0d,
                0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 64,
            ],
        ),
        (
            "SingleLocalPort + SecurityParameterIndex conflict",
            &[0x21, 0x31, 0, 8, 0x40, 0, 80, 0x60, 0, 0, 0, 1],
        ),
        (
            "ProtocolIdentifier + IPv6 FlowLabel conflict",
            &[0x21, 0x31, 0, 6, 0x30, 17, 0x80, 0, 0, 1],
        ),
        (
            "non-IP EtherType (ARP 0x0806) + IPv4 component conflict",
            &[
                0x21, 0x31, 0, 12, 0x87, 0x08, 0x06, 0x10, 192, 0, 2, 1, 255, 255, 255, 0,
            ],
        ),
        (
            "LocalPortRange low > high semantic inversion (8080..=80)",
            &[0x21, 0x31, 0, 5, 0x41, 0x1f, 0x90, 0x00, 0x50],
        ),
        (
            "RemotePortRange low > high semantic inversion (443..=80)",
            &[0x21, 0x31, 0, 5, 0x51, 0x01, 0xbb, 0x00, 0x50],
        ),
    ];

    for (label, wire) in wire_cases {
        let err = TrafficFlowTemplate::decode_value(wire)
            .expect_err("semantically conflicting packet filter must fail");
        assert_eq!(
            err.protocol_cause(),
            TftProtocolCause::SemanticErrorsInPacketFilters,
            "{label} ({wire:02x?}) got {err:?}"
        );
    }

    let range_err = opc_proto_tft::PortRange::new(5000, 4000).expect_err("low > high");
    assert_eq!(
        range_err.protocol_cause(),
        TftProtocolCause::SemanticErrorsInPacketFilters
    );
}

#[test]
fn syntactical_packet_filter_errors_map_to_cause_45() {
    // TS 24.008 §6.1.3.3.4(d) / §10.5.6.12 packet-filter coding, duplicate IDs,
    // duplicate evaluation precedence, reserved components, and component ranges.
    let wire_cases: &[(&str, &[u8])] = &[
        (
            "duplicate packet filter identifiers in CreateNew",
            &[0x22, 0x31, 1, 2, 0x30, 17, 0x31, 2, 2, 0x30, 6],
        ),
        (
            "duplicate packet filter identifiers in DeletePacketFilters",
            &[0xa2, 0x03, 0x03],
        ),
        (
            "duplicate evaluation precedence in CreateNew",
            &[0x22, 0x31, 5, 2, 0x30, 17, 0x32, 5, 2, 0x30, 6],
        ),
        (
            "full-filter header spare bits",
            &[0x21, 0xf1, 0, 2, 0x30, 17],
        ),
        ("delete-filter identifier spare bits", &[0xa1, 0x11]),
        ("empty packet filter contents", &[0x21, 0x31, 0, 0]),
        (
            "truncated packet filter contents",
            &[0x21, 0x31, 0, 2, 0x30],
        ),
        ("reserved component type 0x12", &[0x21, 0x31, 0, 1, 0x12]),
        (
            "truncated IPv4 component value",
            &[0x21, 0x31, 0, 5, 0x10, 1, 2, 3, 4],
        ),
        (
            "duplicate component type 0x30 in one filter",
            &[0x21, 0x31, 0, 4, 0x30, 17, 0x30, 6],
        ),
        (
            "IPv6 flow label non-zero spare bits",
            &[0x21, 0x31, 0, 4, 0x80, 0xf0, 0, 1],
        ),
        (
            "C-TAG VID non-zero spare bits",
            &[0x21, 0x31, 0, 3, 0x83, 0xf0, 1],
        ),
        (
            "S-TAG VID non-zero spare bits",
            &[0x21, 0x31, 0, 3, 0x84, 0x10, 0],
        ),
        (
            "C-TAG PCP/DEI non-zero spare bits",
            &[0x21, 0x31, 0, 2, 0x85, 0xf1],
        ),
        (
            "IPv6 prefix length > 128",
            &[
                0x21, 0x31, 0, 18, 0x21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 129,
            ],
        ),
    ];

    for (label, wire) in wire_cases {
        let err = TrafficFlowTemplate::decode_value(wire)
            .expect_err("syntactically invalid packet filter must fail");
        assert_eq!(
            err.protocol_cause(),
            TftProtocolCause::SyntacticalErrorsInPacketFilters,
            "{label} ({wire:02x?}) got {err:?}"
        );
    }
}

#[test]
fn bearer_activation_and_modification_semantics_map_to_cause_41_and_44() {
    let bidir_create = TrafficFlowTemplate::create_new(
        vec![simple_filter(
            1,
            PacketFilterDirection::Bidirectional,
            10,
            443,
        )],
        Vec::new(),
    )
    .expect("create new");
    let dl_only_create = TrafficFlowTemplate::create_new(
        vec![simple_filter(
            1,
            PacketFilterDirection::DownlinkOnly,
            10,
            443,
        )],
        Vec::new(),
    )
    .expect("downlink-only create");
    let add_filters = TrafficFlowTemplate::add_packet_filters(
        vec![simple_filter(
            2,
            PacketFilterDirection::UplinkOnly,
            20,
            8443,
        )],
        Vec::new(),
    )
    .expect("add filters");
    let delete_existing = TrafficFlowTemplate::delete_existing();

    // Dedicated bearer activation:
    assert_eq!(bidir_create.validate_for_bearer_activation(), Ok(()));
    assert_eq!(
        add_filters.validate_for_bearer_activation(),
        Err(TftProtocolCause::SemanticErrorInTftOperation)
    );
    assert_eq!(
        dl_only_create.validate_for_bearer_activation(),
        Err(TftProtocolCause::SemanticErrorsInPacketFilters)
    );

    // Bearer modification:
    assert_eq!(
        bidir_create.validate_for_bearer_modification(false, false),
        Ok(())
    );
    assert_eq!(
        bidir_create.validate_for_bearer_modification(true, true),
        Err(TftProtocolCause::SemanticErrorInTftOperation)
    );
    assert_eq!(
        add_filters.validate_for_bearer_modification(false, false),
        Err(TftProtocolCause::SemanticErrorInTftOperation)
    );
    assert_eq!(
        add_filters.validate_for_bearer_modification(true, true),
        Ok(())
    );
    // Default bearer may delete its existing TFT, dedicated bearer may not:
    assert_eq!(
        delete_existing.validate_for_bearer_modification(true, false),
        Ok(())
    );
    assert_eq!(
        delete_existing.validate_for_bearer_modification(true, true),
        Err(TftProtocolCause::SemanticErrorInTftOperation)
    );
    assert_eq!(
        delete_existing.validate_for_bearer_modification(false, false),
        Err(TftProtocolCause::SemanticErrorInTftOperation)
    );
}

#[test]
fn vlan_identifier_preserves_12bit_wire_range_and_exposes_ieee8021q_predicates() {
    let priority_only = VlanIdentifier::new(0).expect("VID 0 is valid on TS 24.008 wire");
    assert!(priority_only.is_priority_tagged());
    assert!(!priority_only.is_ieee8021q_reserved());
    assert!(!priority_only.is_assignable_vlan_id());

    for vid in [1, 100, 4094] {
        let normal = VlanIdentifier::new(vid).expect("VID 1..=4094 valid");
        assert!(!normal.is_priority_tagged());
        assert!(!normal.is_ieee8021q_reserved());
        assert!(normal.is_assignable_vlan_id());
    }

    let reserved =
        VlanIdentifier::new(4095).expect("VID 4095 is valid 12-bit TS 24.008 wire value");
    assert!(!reserved.is_priority_tagged());
    assert!(reserved.is_ieee8021q_reserved());
    assert!(!reserved.is_assignable_vlan_id());

    let out_of_range = VlanIdentifier::new(4096).expect_err("VID > 4095 exceeds 12 bits");
    assert_eq!(
        out_of_range.protocol_cause(),
        TftProtocolCause::SyntacticalErrorsInPacketFilters
    );
}
