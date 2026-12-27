#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![deny(missing_docs)]

//! PFCP protocol codec (TS 29.244) for OpenPacketCore.
//!
//! [`ie::decode_typed_ie_sequence`] is the unknown-IE policy boundary for
//! top-level and grouped typed views. The raw [`InformationElement`] message
//! layer remains independently byte-preserving.
//!
//! @spec 3GPP TS29244 R18
//! @req REQ-3GPP-TS29244-R18-001
//! @conformance v0 — see CONFORMANCE.md

pub mod heartbeat;
pub mod ie;
pub mod profile;

pub use heartbeat::{
    extract_heartbeat_recovery, PfcpAssociationState, PfcpHeartbeatConfig,
    PfcpHeartbeatConfigError, PfcpHeartbeatError, PfcpHeartbeatRequestOutcome,
    PfcpHeartbeatResponseOutcome, PfcpHeartbeatSnapshot, PfcpHeartbeatSupervisor,
    PfcpHeartbeatTickOutcome, PfcpMonotonicMillis, PfcpPeerRecoveryObservation,
    MAX_PFCP_SEQUENCE_NUMBER,
};

use bytes::{BufMut, Bytes, BytesMut};
use opc_protocol::{
    BorrowDecode, DecodeContext, DecodeError, DecodeErrorCode, DecodeResult, Encode, EncodeContext,
    EncodeError, EncodeErrorCode, OwnedDecode, SpecRef,
};

/// PFCP message type constants (TS 29.244 Table 7.3-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Heartbeat Request
    HeartbeatRequest = 1,
    /// Heartbeat Response
    HeartbeatResponse = 2,
    /// PFCP PfdManagementRequest.
    PfdManagementRequest = 3,
    /// PFCP PfdManagementResponse.
    PfdManagementResponse = 4,
    /// Association Setup Request
    AssociationSetupRequest = 5,
    /// Association Setup Response
    AssociationSetupResponse = 6,
    /// PFCP AssociationUpdateRequest.
    AssociationUpdateRequest = 7,
    /// PFCP AssociationUpdateResponse.
    AssociationUpdateResponse = 8,
    /// Association Release Request
    AssociationReleaseRequest = 9,
    /// Association Release Response
    AssociationReleaseResponse = 10,
    /// PFCP VersionNotSupportedResponse.
    VersionNotSupportedResponse = 11,
    /// PFCP NodeReportRequest.
    NodeReportRequest = 12,
    /// PFCP NodeReportResponse.
    NodeReportResponse = 13,
    /// PFCP SessionSetDeletionRequest.
    SessionSetDeletionRequest = 14,
    /// PFCP SessionSetDeletionResponse.
    SessionSetDeletionResponse = 15,
    /// PFCP SessionSetModificationRequest.
    SessionSetModificationRequest = 16,
    /// PFCP SessionSetModificationResponse.
    SessionSetModificationResponse = 17,
    /// Session Establishment Request
    SessionEstablishmentRequest = 50,
    /// Session Establishment Response
    SessionEstablishmentResponse = 51,
    /// Session Modification Request
    SessionModificationRequest = 52,
    /// Session Modification Response
    SessionModificationResponse = 53,
    /// Session Deletion Request
    SessionDeletionRequest = 54,
    /// Session Deletion Response
    SessionDeletionResponse = 55,
    /// Session Report Request
    SessionReportRequest = 56,
    /// Session Report Response
    SessionReportResponse = 57,
}

/// PFCP message header (TS 29.244 Section 7.2.2).
///
/// Octet 1 bit layout per TS 29.244 §7.2.2.1: bits 8–6 carry the version,
/// bits 5–4 are spare, bit 3 is FO (Follow On), bit 2 is MP (message
/// priority present), and bit 1 is S (SEID present).
///
/// @spec 3GPP TS29244 R18 7.2.2
/// @req REQ-3GPP-TS29244-R18-7.2.2-001
/// @conformance v0
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Version (must be 1).
    pub version: u8,
    /// Received spare bits 5–4 of octet 1; ignored on receive, cleared on encode.
    pub spare: u8,
    /// FO flag, octet 1 bit 3: another message follows in this datagram.
    pub fo: bool,
    /// MP flag, octet 1 bit 2 (message priority present).
    pub mp: bool,
    /// S flag, octet 1 bit 1 (SEID present).
    pub s: bool,
    /// Message type.
    pub message_type: u8,
    /// Message length (excluding the first 4 octets).
    pub length: u16,
    /// SEID (present if S flag is set).
    pub seid: Option<u64>,
    /// Sequence number (24-bit).
    pub sequence_number: u32,
    /// Message priority (bits 8–5 of the final header octet, when MP is set).
    /// Encoded as `message_priority.unwrap_or(0)` if `mp` is true.
    pub message_priority: Option<u8>,
    /// Final header octet spare bits. When `mp` is set this holds only the
    /// low nibble (bits 4–1); otherwise the entire octet. Cleared on encode.
    pub spare_octet: u8,
}

impl Header {
    /// Header size in octets when SEID is present.
    const SIZE_WITH_SEID: usize = 16;
    /// Header size in octets when SEID is absent.
    const SIZE_WITHOUT_SEID: usize = 8;

    /// Compute the on-wire header size.
    pub fn wire_len(&self) -> usize {
        if self.s {
            Self::SIZE_WITH_SEID
        } else {
            Self::SIZE_WITHOUT_SEID
        }
    }
}

/// Decode a PFCP header from a byte slice.
///
/// @spec 3GPP TS29244 R18 7.2.2
/// @req REQ-3GPP-TS29244-R18-7.2.2-002
/// @conformance v0
fn decode_header(input: &[u8], _ctx: DecodeContext) -> DecodeResult<'_, Header> {
    let spec_ref = SpecRef::new("3gpp", "TS29244", "7.2.2");
    if input.len() < Header::SIZE_WITHOUT_SEID {
        return Err(DecodeError::new(DecodeErrorCode::Truncated, 0).with_spec_ref(spec_ref));
    }

    // TS 29.244 §7.2.2.1: bits 8-6 version, 5-4 spare, 3 FO, 2 MP, 1 S.
    let b1 = input[0];
    let version = (b1 >> 5) & 0x07;
    let spare = (b1 >> 3) & 0x03;
    let fo = (b1 & 0x04) != 0;
    let mp = (b1 & 0x02) != 0;
    let s = (b1 & 0x01) != 0;

    if version != 1 {
        return Err(DecodeError::new(
            DecodeErrorCode::InvalidEnumValue {
                field: "version",
                value: version as u64,
            },
            0,
        )
        .with_spec_ref(spec_ref.clone()));
    }

    let message_type = input[1];
    let length = u16::from_be_bytes([input[2], input[3]]);

    let total_len = if s {
        Header::SIZE_WITH_SEID
    } else {
        Header::SIZE_WITHOUT_SEID
    };

    if input.len() < total_len {
        return Err(DecodeError::new(DecodeErrorCode::Truncated, 0).with_spec_ref(spec_ref.clone()));
    }

    let (seid, seq_bytes, last_octet) = if s {
        let seid = u64::from_be_bytes([
            input[4], input[5], input[6], input[7], input[8], input[9], input[10], input[11],
        ]);
        let seq = u32::from_be_bytes([0, input[12], input[13], input[14]]);
        (Some(seid), seq, input[15])
    } else {
        let seq = u32::from_be_bytes([0, input[4], input[5], input[6]]);
        (None, seq, input[7])
    };

    // The final header octet carries the message priority in its high nibble
    // when MP is set; otherwise the whole octet is spare.
    let (message_priority, spare_octet) = if mp {
        (Some(last_octet >> 4), last_octet & 0x0F)
    } else {
        (None, last_octet)
    };

    let header = Header {
        version,
        spare,
        fo,
        mp,
        s,
        message_type,
        length,
        seid,
        sequence_number: seq_bytes & 0x00FF_FFFF,
        message_priority,
        spare_octet,
    };

    Ok((&input[total_len..], header))
}

/// Encode a PFCP header into a buffer.
///
/// @spec 3GPP TS29244 R18 7.2.2
/// @req REQ-3GPP-TS29244-R18-7.2.2-003
/// @conformance v0
fn encode_header(
    header: &Header,
    dst: &mut BytesMut,
    _ctx: EncodeContext,
) -> Result<(), EncodeError> {
    // TS 29.244 §7.2.2.1: bits 8-6 version, 5-4 spare, 3 FO, 2 MP, 1 S.
    let mut b1 = (header.version & 0x07) << 5;
    if header.fo {
        b1 |= 0x04;
    }
    if header.mp {
        b1 |= 0x02;
    }
    if header.s {
        b1 |= 0x01;
    }

    dst.put_u8(b1);
    dst.put_u8(header.message_type);
    dst.put_u16(header.length);

    if let Some(seid) = header.seid {
        dst.put_u64(seid);
    }

    let seq = header.sequence_number & 0x00FF_FFFF;
    dst.put_u8(((seq >> 16) & 0xFF) as u8);
    dst.put_u8(((seq >> 8) & 0xFF) as u8);
    dst.put_u8((seq & 0xFF) as u8);

    let last_octet = if header.mp {
        (header.message_priority.unwrap_or(0) & 0x0F) << 4
    } else {
        0
    };
    dst.put_u8(last_octet);

    Ok(())
}

/// PFCP Information Element type constants (TS 29.244 Table 8.1.2-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeType {
    /// Create PDR
    CreatePdr = 1,
    /// PDI
    Pdi = 2,
    /// Create FAR
    CreateFar = 3,
    /// Forwarding Parameters
    ForwardingParameters = 4,
    /// Create URR
    CreateUrr = 6,
    /// Create QER
    CreateQer = 7,
    /// Created PDR
    CreatedPdr = 8,
    /// Update PDR
    UpdatePdr = 9,
    /// Update FAR
    UpdateFar = 10,
    /// Update Forwarding Parameters
    UpdateForwardingParameters = 11,
    /// Update URR
    UpdateUrr = 13,
    /// Update QER
    UpdateQer = 14,
    /// Remove PDR
    RemovePdr = 15,
    /// Remove FAR
    RemoveFar = 16,
    /// Remove URR
    RemoveUrr = 17,
    /// Remove QER
    RemoveQer = 18,
    /// Cause
    Cause = 19,
    /// Source Interface
    SourceInterface = 20,
    /// F-TEID
    FTeid = 21,
    /// Network Instance
    NetworkInstance = 22,
    /// Gate Status
    GateStatus = 25,
    /// MBR
    Mbr = 26,
    /// GBR
    Gbr = 27,
    /// Precedence
    Precedence = 29,
    /// Volume Threshold
    VolumeThreshold = 31,
    /// Time Threshold
    TimeThreshold = 32,
    /// Monitoring Time
    MonitoringTime = 33,
    /// Reporting Triggers
    ReportingTriggers = 37,
    /// Report Type
    ReportType = 39,
    /// Offending IE
    OffendingIe = 40,
    /// Destination Interface
    DestinationInterface = 42,
    /// Apply Action
    ApplyAction = 44,
    /// PDR ID
    PdrId = 56,
    /// F-SEID
    FSeid = 57,
    /// Node ID
    NodeId = 60,
    /// Measurement Method
    MeasurementMethod = 62,
    /// Usage Report Trigger
    UsageReportTrigger = 63,
    /// Volume Measurement
    VolumeMeasurement = 66,
    /// Duration Measurement
    DurationMeasurement = 67,
    /// Volume Quota
    VolumeQuota = 73,
    /// Time Quota
    TimeQuota = 74,
    /// URR ID
    UrrId = 81,
    /// Outer Header Creation
    OuterHeaderCreation = 84,
    /// Outer Header Removal
    OuterHeaderRemoval = 95,
    /// Recovery Time Stamp
    RecoveryTimeStamp = 96,
    /// Node Report Type (§8.2.69).
    NodeReportType = 101,
    /// UE IP Address
    UeIpAddress = 93,
    /// FAR ID
    FarId = 108,
    /// QER ID
    QerId = 109,
    /// User Plane Inactivity Timer (§8.2.83).
    UserPlaneInactivityTimer = 117,
    /// UR-SEQN
    UrSeqn = 104,
    /// Usage Report (Session Report Request)
    UsageReport = 80,
    /// QoS Flow Identifier
    Qfi = 124,
    /// PFCP Session Change Info (Table 7.4.7.1-2).
    PfcpSessionChangeInfo = 290,
}

/// A generic PFCP IE with type/length framing and raw byte preservation.
///
/// Per TS 29.244 §8.1.1 the Length field excludes the first four octets
/// (Type and Length) but INCLUDES the two Enterprise ID octets present on
/// vendor-specific IEs (type ≥ 32768).
///
/// @spec 3GPP TS29244 R18 8.1.1
/// @req REQ-3GPP-TS29244-R18-8.1.1-001
/// @conformance v0
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InformationElement {
    /// IE type.
    pub ie_type: u16,
    /// Enterprise ID (0 for standard IEs; meaningful for type ≥ 32768).
    pub enterprise_id: u16,
    /// Raw IE value bytes (excluding the Enterprise ID octets).
    pub value: Bytes,
}

impl InformationElement {
    /// Decode a single IE from the input buffer.
    ///
    /// @spec 3GPP TS29244 R18 8.1.1
    /// @req REQ-3GPP-TS29244-R18-8.1.1-002
    /// @conformance v0
    pub fn decode(input: &[u8]) -> DecodeResult<'_, Self> {
        let spec_ref = SpecRef::new("3gpp", "TS29244", "8.1.1");
        if input.len() < 4 {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0).with_spec_ref(spec_ref));
        }

        let ie_type = u16::from_be_bytes([input[0], input[1]]);
        let length = u16::from_be_bytes([input[2], input[3]]) as usize;

        let total_len = match 4usize.checked_add(length) {
            Some(l) => l,
            None => {
                return Err(
                    DecodeError::new(DecodeErrorCode::LengthOverflow, 2).with_spec_ref(spec_ref)
                )
            }
        };

        if input.len() < total_len {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0).with_spec_ref(spec_ref));
        }

        let (enterprise_id, value_start) = if ie_type >= 0x8000 {
            // The Length field counts the Enterprise ID octets (§8.1.1).
            if length < 2 {
                return Err(DecodeError::new(
                    DecodeErrorCode::Structural {
                        reason: "vendor-specific IE length must include enterprise id",
                    },
                    2,
                )
                .with_spec_ref(spec_ref));
            }
            (u16::from_be_bytes([input[4], input[5]]), 6usize)
        } else {
            (0, 4usize)
        };

        let value = Bytes::copy_from_slice(&input[value_start..total_len]);

        Ok((
            &input[total_len..],
            Self {
                ie_type,
                enterprise_id,
                value,
            },
        ))
    }

    /// Encode this IE into a buffer.
    ///
    /// @spec 3GPP TS29244 R18 8.1.1
    /// @req REQ-3GPP-TS29244-R18-8.1.1-003
    /// @conformance v0
    pub fn encode(&self, dst: &mut BytesMut) -> Result<(), EncodeError> {
        let spec_ref = SpecRef::new("3gpp", "TS29244", "8.1.1");
        let mut length = self.value.len();
        if self.ie_type >= 0x8000 {
            length = length
                .checked_add(2)
                .ok_or_else(|| EncodeError::length_overflow().with_spec_ref(spec_ref.clone()))?;
        }
        let length_u16 = u16::try_from(length)
            .map_err(|_| EncodeError::length_overflow().with_spec_ref(spec_ref.clone()))?;

        dst.put_u16(self.ie_type);
        dst.put_u16(length_u16);
        if self.ie_type >= 0x8000 {
            dst.put_u16(self.enterprise_id);
        }
        dst.put_slice(&self.value);

        Ok(())
    }

    /// On-wire length of this IE.
    pub fn wire_len(&self) -> usize {
        let header_len = if self.ie_type >= 0x8000 { 6 } else { 4 };
        header_len + self.value.len()
    }

    /// Build a raw [`InformationElement`] from a typed IE.
    ///
    /// The typed value is encoded and wrapped with the correct type code and
    /// zero enterprise id. This lets consumers compose responses directly from
    /// the typed layer instead of hand-building raw value bytes.
    ///
    /// @spec 3GPP TS29244 R18 8.1.1
    /// @req REQ-3GPP-TS29244-R18-8.1.1-004
    ///
    /// # Example
    ///
    /// ```rust
    /// use opc_proto_pfcp::ie::{Cause, CauseValue, TypedIe};
    /// use opc_proto_pfcp::InformationElement;
    ///
    /// let typed = TypedIe::Cause(Cause {
    ///     value: CauseValue::RequestAccepted,
    /// });
    /// let raw = InformationElement::from_typed(&typed).expect("encodes");
    /// assert_eq!(raw.ie_type, 19);
    /// assert_eq!(raw.value.as_ref(), &[1]);
    /// ```
    pub fn from_typed(typed: &crate::ie::TypedIe) -> Result<Self, EncodeError> {
        match typed {
            crate::ie::TypedIe::Raw(raw) => Ok(raw.clone()),
            other => {
                let value = other.encode_value()?;
                Ok(Self {
                    ie_type: typed.ie_type(),
                    enterprise_id: 0,
                    value,
                })
            }
        }
    }
}

/// A borrowed PFCP message.
///
/// @spec 3GPP TS29244 R18 7.2.2
/// @req REQ-3GPP-TS29244-R18-7.2.2-004
/// @conformance v0
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    /// Parsed header.
    pub header: Header,
    /// Information Elements.
    pub ies: Vec<InformationElement>,
    /// Bytes beyond the message boundary declared by the header Length
    /// field (e.g. a following PDU in the same buffer). Also returned as
    /// the unconsumed remainder from [`BorrowDecode::decode`].
    pub tail: &'a [u8],
}

impl<'a> BorrowDecode<'a> for Message<'a> {
    /// Decode a PFCP message from a byte slice.
    ///
    /// The header Length field is honored: the message ends `4 + length`
    /// octets in; any following bytes are returned as the unconsumed
    /// remainder (and mirrored in [`Message::tail`]). Inputs shorter than
    /// the declared length are rejected as truncated.
    ///
    /// @spec 3GPP TS29244 R18 7.2.2
    /// @req REQ-3GPP-TS29244-R18-7.2.2-005
    /// @conformance v0
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        let spec_ref = SpecRef::new("3gpp", "TS29244", "7.2.2");
        if input.len() > ctx.max_message_len {
            return Err(
                DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0).with_spec_ref(spec_ref)
            );
        }

        let (_, header) = decode_header(input, ctx)?;

        // The Length field excludes the first 4 octets (§7.2.2).
        let msg_end = match 4usize.checked_add(header.length as usize) {
            Some(l) => l,
            None => {
                return Err(
                    DecodeError::new(DecodeErrorCode::LengthOverflow, 2).with_spec_ref(spec_ref)
                )
            }
        };
        if msg_end > input.len() {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 2).with_spec_ref(spec_ref));
        }
        if msg_end < header.wire_len() {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "message length shorter than header",
                },
                2,
            )
            .with_spec_ref(spec_ref));
        }

        let region = &input[header.wire_len()..msg_end];
        let mut ies = Vec::new();
        let mut offset = 0usize;
        let mut ie_count = 0usize;

        while offset < region.len() {
            ie_count += 1;
            if ie_count > ctx.max_ies {
                return Err(DecodeError::new(DecodeErrorCode::IeCountExceeded, offset)
                    .with_spec_ref(spec_ref));
            }

            let (remaining, ie) = InformationElement::decode(&region[offset..])?;
            ies.push(ie);
            offset = region.len() - remaining.len();
        }

        let tail = &input[msg_end..];
        Ok((tail, Self { header, ies, tail }))
    }
}

impl Message<'_> {
    /// Validate this message against PFCP Production Profile v1.
    ///
    /// This performs semantic profile checks after structural decode: SEID
    /// presence, mandatory IE presence, singleton duplicate rejection, grouped
    /// IE rule shape, and profile-owned rule references.
    pub fn validate_production_v1(&self, ctx: DecodeContext) -> profile::ProfileResult<()> {
        profile::validate_production_v1(&self.header, &self.ies, ctx)
    }

    fn encoded_lens(&self) -> Result<(usize, u16), EncodeError> {
        let spec_ref = SpecRef::new("3gpp", "TS29244", "7.2.2");
        let ie_len: usize = self.ies.iter().try_fold(0usize, |acc, ie| {
            acc.checked_add(ie.wire_len())
                .ok_or_else(|| EncodeError::length_overflow().with_spec_ref(spec_ref.clone()))
        })?;

        let total_len = self
            .header
            .wire_len()
            .checked_add(ie_len)
            .ok_or_else(|| EncodeError::length_overflow().with_spec_ref(spec_ref.clone()))?;

        let len_u16 = u16::try_from(total_len.checked_sub(4).ok_or_else(|| {
            EncodeError::new(EncodeErrorCode::Structural {
                reason: "message length underflow",
            })
        })?)
        .map_err(|_| EncodeError::length_overflow().with_spec_ref(spec_ref))?;

        Ok((total_len, len_u16))
    }
}

impl Encode for Message<'_> {
    /// Encode this message, recomputing the header Length field.
    ///
    /// @spec 3GPP TS29244 R18 7.2.2
    /// @req REQ-3GPP-TS29244-R18-7.2.2-006
    /// @conformance v0
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let (_, len_u16) = self.encoded_lens()?;
        let mut header = self.header.clone();
        header.length = len_u16;

        encode_header(&header, dst, ctx)?;
        for ie in &self.ies {
            ie.encode(dst)?;
        }

        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        let (total_len, _) = self.encoded_lens()?;
        Ok(total_len)
    }
}

/// An owned PFCP message.
///
/// @spec 3GPP TS29244 R18 7.2.2
/// @req REQ-3GPP-TS29244-R18-7.2.2-007
/// @conformance v0
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedMessage {
    /// Parsed header.
    pub header: Header,
    /// Information Elements.
    pub ies: Vec<InformationElement>,
}

impl OwnedMessage {
    fn as_borrowed(&self) -> Message<'_> {
        Message {
            header: self.header.clone(),
            ies: self.ies.clone(),
            tail: &[],
        }
    }

    /// Validate this owned message against PFCP Production Profile v1.
    pub fn validate_production_v1(&self, ctx: DecodeContext) -> profile::ProfileResult<()> {
        self.as_borrowed().validate_production_v1(ctx)
    }
}

fn production_header(message_type: MessageType, seq: u32, seid: Option<u64>) -> Header {
    Header {
        version: 1,
        spare: 0,
        fo: false,
        mp: false,
        s: seid.is_some(),
        message_type: message_type as u8,
        length: 0,
        seid,
        sequence_number: seq,
        message_priority: None,
        spare_octet: 0,
    }
}

fn build_production_v1_message(
    message_type: MessageType,
    seq: u32,
    seid: Option<u64>,
    typed_ies: Vec<ie::TypedIe>,
) -> profile::ProfileBuildResult<OwnedMessage> {
    let ies = typed_ies
        .iter()
        .map(InformationElement::from_typed)
        .collect::<Result<Vec<_>, _>>()?;
    let message = OwnedMessage {
        header: production_header(message_type, seq, seid),
        ies,
    };
    message.validate_production_v1(DecodeContext::default())?;
    Ok(message)
}

impl OwnedDecode for OwnedMessage {
    /// Decode an owned PFCP message.
    ///
    /// @spec 3GPP TS29244 R18 7.2.2
    /// @req REQ-3GPP-TS29244-R18-7.2.2-008
    /// @conformance v0
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Message::decode(&input, ctx)?;
        Ok(Self {
            header: msg.header,
            ies: msg.ies,
        })
    }
}

impl Encode for OwnedMessage {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        self.as_borrowed().encode(dst, ctx)
    }

    fn wire_len(&self, ctx: EncodeContext) -> Result<usize, EncodeError> {
        self.as_borrowed().wire_len(ctx)
    }
}

/// Build a Heartbeat Request message.
///
/// @spec 3GPP TS29244 R18 7.4.2
/// @req REQ-3GPP-TS29244-R18-7.4.2-004
/// @conformance v0
pub fn heartbeat_request(seq: u32) -> OwnedMessage {
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: false,
            message_type: MessageType::HeartbeatRequest as u8,
            length: 0,
            seid: None,
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    }
}

/// Build a Heartbeat Response message.
///
/// @spec 3GPP TS29244 R18 7.4.2
/// @req REQ-3GPP-TS29244-R18-7.4.2-005
/// @conformance v0
pub fn heartbeat_response(seq: u32) -> OwnedMessage {
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: false,
            message_type: MessageType::HeartbeatResponse as u8,
            length: 0,
            seid: None,
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    }
}

/// Build a Production Profile v1 Heartbeat Request message.
pub fn heartbeat_request_with_recovery(
    seq: u32,
    recovery_time_stamp: ie::RecoveryTimeStamp,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::HeartbeatRequest,
        seq,
        None,
        vec![ie::TypedIe::RecoveryTimeStamp(recovery_time_stamp)],
    )
}

/// Build a Production Profile v1 Heartbeat Response message.
pub fn heartbeat_response_with_recovery(
    seq: u32,
    recovery_time_stamp: ie::RecoveryTimeStamp,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::HeartbeatResponse,
        seq,
        None,
        vec![ie::TypedIe::RecoveryTimeStamp(recovery_time_stamp)],
    )
}

/// Build a Production Profile v1 Association Setup Request message.
pub fn association_setup_request(
    seq: u32,
    node_id: ie::NodeId,
    recovery_time_stamp: ie::RecoveryTimeStamp,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::AssociationSetupRequest,
        seq,
        None,
        vec![
            ie::TypedIe::NodeId(node_id),
            ie::TypedIe::RecoveryTimeStamp(recovery_time_stamp),
        ],
    )
}

/// Build a Production Profile v1 Association Setup Response message.
pub fn association_setup_response(
    seq: u32,
    node_id: ie::NodeId,
    recovery_time_stamp: ie::RecoveryTimeStamp,
    cause: ie::Cause,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::AssociationSetupResponse,
        seq,
        None,
        vec![
            ie::TypedIe::NodeId(node_id),
            ie::TypedIe::RecoveryTimeStamp(recovery_time_stamp),
            ie::TypedIe::Cause(cause),
        ],
    )
}

/// Build a Production Profile v1 Association Release Request message.
pub fn association_release_request(
    seq: u32,
    node_id: ie::NodeId,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::AssociationReleaseRequest,
        seq,
        None,
        vec![ie::TypedIe::NodeId(node_id)],
    )
}

/// Build a Production Profile v1 Association Release Response message.
pub fn association_release_response(
    seq: u32,
    node_id: ie::NodeId,
    cause: ie::Cause,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::AssociationReleaseResponse,
        seq,
        None,
        vec![ie::TypedIe::NodeId(node_id), ie::TypedIe::Cause(cause)],
    )
}

/// Build a Production Profile v1 Session Establishment Request message.
pub fn session_establishment_request(
    seq: u32,
    seid: u64,
    node_id: ie::NodeId,
    cp_fseid: ie::FSeid,
    create_pdr: ie::CreatePdr,
    create_far: ie::CreateFar,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::SessionEstablishmentRequest,
        seq,
        Some(seid),
        vec![
            ie::TypedIe::NodeId(node_id),
            ie::TypedIe::FSeid(cp_fseid),
            ie::TypedIe::CreatePdr(create_pdr),
            ie::TypedIe::CreateFar(create_far),
        ],
    )
}

/// Build a Production Profile v1 Session Establishment Response message.
pub fn session_establishment_response(
    seq: u32,
    seid: u64,
    node_id: ie::NodeId,
    up_fseid: Option<ie::FSeid>,
    cause: ie::Cause,
) -> profile::ProfileBuildResult<OwnedMessage> {
    let mut ies = vec![ie::TypedIe::NodeId(node_id), ie::TypedIe::Cause(cause)];
    if let Some(fseid) = up_fseid {
        ies.push(ie::TypedIe::FSeid(fseid));
    }
    build_production_v1_message(
        MessageType::SessionEstablishmentResponse,
        seq,
        Some(seid),
        ies,
    )
}

/// Build a Production Profile v1 Session Modification Request message.
pub fn session_modification_request_with_operations(
    seq: u32,
    seid: u64,
    operations: Vec<ie::TypedIe>,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::SessionModificationRequest,
        seq,
        Some(seid),
        operations,
    )
}

/// Build a Production Profile v1 Session Modification Response message.
pub fn session_modification_response(
    seq: u32,
    seid: u64,
    cause: ie::Cause,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::SessionModificationResponse,
        seq,
        Some(seid),
        vec![ie::TypedIe::Cause(cause)],
    )
}

/// Build a Production Profile v1 Session Deletion Request message.
pub fn session_deletion_request(seq: u32, seid: u64) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::SessionDeletionRequest,
        seq,
        Some(seid),
        Vec::new(),
    )
}

/// Build a Production Profile v1 Session Deletion Response message.
pub fn session_deletion_response(
    seq: u32,
    seid: u64,
    cause: ie::Cause,
) -> profile::ProfileBuildResult<OwnedMessage> {
    build_production_v1_message(
        MessageType::SessionDeletionResponse,
        seq,
        Some(seid),
        vec![ie::TypedIe::Cause(cause)],
    )
}

/// Build a Production Profile v1 Session Report Request message.
pub fn session_report_request_with_report_type(
    seq: u32,
    seid: u64,
    report_type: ie::ReportType,
    usage_reports: Vec<ie::UsageReport>,
) -> profile::ProfileBuildResult<OwnedMessage> {
    let mut typed_ies = vec![ie::TypedIe::ReportType(report_type)];
    typed_ies.extend(usage_reports.into_iter().map(ie::TypedIe::UsageReport));
    build_production_v1_message(
        MessageType::SessionReportRequest,
        seq,
        Some(seid),
        typed_ies,
    )
}

/// Build a Session Modification Request message.
///
/// The caller must populate the IEs (e.g., Update FAR, Remove PDR).
///
/// @spec 3GPP TS29244 R18 7.5.4
/// @req REQ-3GPP-TS29244-R18-7.5.4-001
/// @conformance v0
pub fn session_modification_request(seq: u32, seid: u64) -> OwnedMessage {
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: true,
            message_type: MessageType::SessionModificationRequest as u8,
            length: 0,
            seid: Some(seid),
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    }
}

/// Build a Session Report Request message.
///
/// The caller must populate the IEs (e.g., Report Type, Usage Report).
///
/// @spec 3GPP TS29244 R18 7.5.8
/// @req REQ-3GPP-TS29244-R18-7.5.8-001
/// @conformance v0
pub fn session_report_request(seq: u32, seid: u64) -> OwnedMessage {
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: true,
            message_type: MessageType::SessionReportRequest as u8,
            length: 0,
            seid: Some(seid),
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    }
}

/// Build a Session Report Response message.
///
/// The caller must populate the IEs (e.g., Cause).
///
/// @spec 3GPP TS29244 R18 7.5.8
/// @req REQ-3GPP-TS29244-R18-7.5.8-002
/// @conformance v0
pub fn session_report_response(seq: u32, seid: u64) -> OwnedMessage {
    OwnedMessage {
        header: Header {
            version: 1,
            spare: 0,
            fo: false,
            mp: false,
            s: true,
            message_type: MessageType::SessionReportResponse as u8,
            length: 0,
            seid: Some(seid),
            sequence_number: seq,
            message_priority: None,
            spare_octet: 0,
        },
        ies: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::ie::{
        ApplyAction, Cause, CauseValue, CreateFar, CreatePdr, DestinationInterface, FSeid, FarId,
        ForwardingParameters, NetworkInstance, NodeId, NodeIdType, Pdi, PdrId, Precedence,
        RecoveryTimeStamp, ReportType, SourceInterface, TypedIe,
    };

    fn encode_owned(msg: &OwnedMessage) -> Bytes {
        let mut buf = BytesMut::new();
        msg.encode(&mut buf, EncodeContext::default()).unwrap();
        buf.freeze()
    }

    /// decode(bytes) → encode must reproduce `bytes` exactly.
    fn assert_byte_exact_roundtrip(bytes: &[u8]) {
        let decoded =
            OwnedMessage::decode_owned(Bytes::copy_from_slice(bytes), DecodeContext::default())
                .unwrap();
        assert_eq!(
            &encode_owned(&decoded)[..],
            bytes,
            "round-trip not byte-exact"
        );
    }

    fn recovery_time_stamp() -> RecoveryTimeStamp {
        RecoveryTimeStamp { seconds: 42 }
    }

    fn accepted_cause() -> Cause {
        Cause {
            value: CauseValue::RequestAccepted,
        }
    }

    fn node_id() -> NodeId {
        NodeId {
            node_id_type: NodeIdType::Fqdn,
            value: b"upf.local".to_vec(),
        }
    }

    fn cp_fseid() -> FSeid {
        FSeid {
            v4: true,
            v6: false,
            seid: 1,
            ipv4: Some([127, 0, 0, 1]),
            ipv6: None,
        }
    }

    fn forwarding_action() -> ApplyAction {
        ApplyAction {
            drop: false,
            forward: true,
            buffer: false,
            notify_cp: false,
            duplicate: false,
            ip_masquerade: false,
            ip_masquerade_decap: false,
            dfrt: false,
            edrt: false,
            bdpn: false,
            ddpn: false,
            fssm: false,
            mbsu: false,
            spare: 0,
        }
    }

    fn create_pdr_with_far(far_id: u32) -> CreatePdr {
        CreatePdr {
            members: vec![
                TypedIe::PdrId(PdrId { value: 1 }),
                TypedIe::Precedence(Precedence { value: 1 }),
                TypedIe::Pdi(Pdi {
                    members: vec![
                        TypedIe::SourceInterface(SourceInterface { value: 0, spare: 0 }),
                        TypedIe::NetworkInstance(NetworkInstance {
                            value: b"internet".to_vec(),
                        }),
                    ],
                }),
                TypedIe::FarId(FarId { value: far_id }),
            ],
        }
    }

    fn create_far(far_id: u32) -> CreateFar {
        CreateFar {
            members: vec![
                TypedIe::FarId(FarId { value: far_id }),
                TypedIe::ApplyAction(forwarding_action()),
                TypedIe::ForwardingParameters(ForwardingParameters {
                    members: vec![TypedIe::DestinationInterface(DestinationInterface {
                        value: 0,
                        spare: 0,
                    })],
                }),
            ],
        }
    }

    #[test]
    fn test_heartbeat_request_roundtrip() {
        let msg = heartbeat_request(42);
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(
            decoded.header.message_type,
            MessageType::HeartbeatRequest as u8
        );
        assert_eq!(decoded.header.sequence_number, 42);
        assert!(decoded.ies.is_empty());
        assert_eq!(encode_owned(&decoded), bytes);
    }

    #[test]
    fn test_heartbeat_response_roundtrip() {
        let msg = heartbeat_response(99);
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(
            decoded.header.message_type,
            MessageType::HeartbeatResponse as u8
        );
        assert_eq!(decoded.header.sequence_number, 99);
        assert!(decoded.ies.is_empty());
        assert_eq!(encode_owned(&decoded), bytes);
    }

    #[test]
    fn test_production_heartbeat_builder_validates() {
        let msg = heartbeat_request_with_recovery(42, recovery_time_stamp()).unwrap();
        assert_eq!(msg.header.message_type, MessageType::HeartbeatRequest as u8);
        msg.validate_production_v1(DecodeContext::default())
            .unwrap();
    }

    #[test]
    fn test_production_association_setup_builder_validates() {
        let msg = association_setup_request(42, node_id(), recovery_time_stamp()).unwrap();
        assert_eq!(
            msg.header.message_type,
            MessageType::AssociationSetupRequest as u8
        );
        msg.validate_production_v1(DecodeContext::default())
            .unwrap();
    }

    #[test]
    fn test_production_association_setup_response_builder_validates() {
        let msg =
            association_setup_response(42, node_id(), recovery_time_stamp(), accepted_cause())
                .unwrap();
        assert_eq!(
            msg.header.message_type,
            MessageType::AssociationSetupResponse as u8
        );
        msg.validate_production_v1(DecodeContext::default())
            .unwrap();
    }

    #[test]
    fn test_production_session_establishment_builder_validates() {
        let msg = session_establishment_request(
            42,
            10,
            node_id(),
            cp_fseid(),
            create_pdr_with_far(7),
            create_far(7),
        )
        .unwrap();
        assert_eq!(
            msg.header.message_type,
            MessageType::SessionEstablishmentRequest as u8
        );
        msg.validate_production_v1(DecodeContext::default())
            .unwrap();
    }

    #[test]
    fn test_production_validation_rejects_missing_far_reference() {
        let msg = session_establishment_request(
            42,
            10,
            node_id(),
            cp_fseid(),
            create_pdr_with_far(7),
            create_far(8),
        );

        assert!(matches!(
            msg,
            Err(profile::ProfileBuildError::Validate {
                source: profile::ProfileValidationError::MissingRuleReference {
                    reference: "FAR",
                    id: 7,
                    ..
                }
            })
        ));
    }

    #[test]
    fn test_production_validation_rejects_duplicate_fseid() {
        let msg = OwnedMessage {
            header: production_header(MessageType::SessionEstablishmentRequest, 42, Some(10)),
            ies: vec![
                InformationElement::from_typed(&TypedIe::NodeId(node_id())).unwrap(),
                InformationElement::from_typed(&TypedIe::FSeid(cp_fseid())).unwrap(),
                InformationElement::from_typed(&TypedIe::FSeid(cp_fseid())).unwrap(),
                InformationElement::from_typed(&TypedIe::CreatePdr(create_pdr_with_far(7)))
                    .unwrap(),
                InformationElement::from_typed(&TypedIe::CreateFar(create_far(7))).unwrap(),
            ],
        };

        assert!(matches!(
            msg.validate_production_v1(DecodeContext::default()),
            Err(profile::ProfileValidationError::DuplicateIe { ie: "F-SEID", .. })
        ));
    }

    #[test]
    fn test_production_session_report_requires_usage_report() {
        let report_type = ReportType {
            downlink_data_report: false,
            usage_report: true,
            error_indication_report: false,
            user_plane_inactivity_report: false,
            tsc_management_info_report: false,
            session_report: false,
            up_initiated_session_request: false,
        };

        let msg = session_report_request_with_report_type(42, 10, report_type, Vec::new());
        assert!(matches!(
            msg,
            Err(profile::ProfileBuildError::Validate {
                source: profile::ProfileValidationError::MissingUsageReport
            })
        ));
    }

    #[test]
    fn test_session_modification_request_builder_roundtrip() {
        let msg = session_modification_request(102, 1);
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(
            decoded.header.message_type,
            MessageType::SessionModificationRequest as u8
        );
        assert!(decoded.header.s);
        assert_eq!(decoded.header.seid, Some(1));
        assert_eq!(decoded.header.sequence_number, 102);
        assert!(decoded.ies.is_empty());
        assert_eq!(encode_owned(&decoded), bytes);
    }

    #[test]
    fn test_session_report_request_builder_roundtrip() {
        let msg = session_report_request(200, 1);
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(
            decoded.header.message_type,
            MessageType::SessionReportRequest as u8
        );
        assert!(decoded.header.s);
        assert_eq!(decoded.header.seid, Some(1));
        assert_eq!(decoded.header.sequence_number, 200);
        assert!(decoded.ies.is_empty());
        assert_eq!(encode_owned(&decoded), bytes);
    }

    #[test]
    fn test_session_report_response_builder_roundtrip() {
        let msg = session_report_response(200, 1);
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(
            decoded.header.message_type,
            MessageType::SessionReportResponse as u8
        );
        assert!(decoded.header.s);
        assert_eq!(decoded.header.seid, Some(1));
        assert_eq!(decoded.header.sequence_number, 200);
        assert!(decoded.ies.is_empty());
        assert_eq!(encode_owned(&decoded), bytes);
    }

    /// Octet-1 flag layout per TS 29.244 §7.2.2.1, asserted against
    /// hand-authored spec bytes (NOT against this codec's own encoder):
    /// 0x21 = version 1 | S; SEID-bearing 16-octet header.
    #[test]
    fn test_spec_byte_layout_seid_message() {
        let bytes: &[u8] = &[
            0x21, 0x32, 0x00, 0x0C, // version 1, S=1, Session Est Req, length 12
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, // SEID
            0x00, 0x00, 0x07, // sequence 7
            0x00, // spare
        ];
        let decoded =
            OwnedMessage::decode_owned(Bytes::copy_from_slice(bytes), DecodeContext::default())
                .unwrap();
        assert!(decoded.header.s);
        assert!(!decoded.header.mp);
        assert!(!decoded.header.fo);
        assert_eq!(decoded.header.seid, Some(0x1234_5678_9ABC_DEF0));
        assert_eq!(decoded.header.sequence_number, 7);
        assert_byte_exact_roundtrip(bytes);
    }

    /// 0x23 = version 1 | MP | S; message priority lives in the high nibble
    /// of the final header octet (TS 29.244 §7.2.2).
    #[test]
    fn test_spec_byte_layout_message_priority() {
        let bytes: &[u8] = &[
            0x23, 0x32, 0x00, 0x0C, // version 1, MP=1, S=1
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, // SEID
            0x00, 0x00, 0x07, // sequence 7
            0x50, // priority 5, spare nibble 0
        ];
        let decoded =
            OwnedMessage::decode_owned(Bytes::copy_from_slice(bytes), DecodeContext::default())
                .unwrap();
        assert!(decoded.header.mp);
        assert_eq!(decoded.header.message_priority, Some(5));
        assert_eq!(decoded.header.spare_octet, 0);
        assert_byte_exact_roundtrip(bytes);
    }

    #[test]
    fn test_message_with_unknown_ie_roundtrip() {
        let mut msg = heartbeat_request(1);
        msg.ies.push(InformationElement {
            ie_type: 9999,
            enterprise_id: 0,
            value: Bytes::from_static(b"hello"),
        });
        let bytes = encode_owned(&msg);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(decoded.ies.len(), 1);
        assert_eq!(decoded.ies[0].ie_type, 9999);
        assert_eq!(&decoded.ies[0].value[..], b"hello");
        assert_byte_exact_roundtrip(&bytes);
    }

    /// Vendor-specific IE per §8.1.1: Length counts the Enterprise ID octets,
    /// which sit between the Length field and the value.
    #[test]
    fn test_enterprise_ie_spec_bytes_roundtrip() {
        let bytes: &[u8] = &[
            0x20, 0x01, 0x00,
            0x0D, // version 1, Heartbeat Req, length 13 (4 seq/spare + 9 IE)
            0x00, 0x00, 0x01, 0x00, // sequence 1, spare
            0x80, 0x01, // vendor IE type 0x8001
            0x00, 0x05, // length 5 = enterprise id (2) + value (3)
            0x00, 0x42, // enterprise id 0x42
            0x61, 0x62, 0x63, // value "abc"
        ];
        let decoded =
            OwnedMessage::decode_owned(Bytes::copy_from_slice(bytes), DecodeContext::default())
                .unwrap();
        assert_eq!(decoded.ies.len(), 1);
        assert_eq!(decoded.ies[0].ie_type, 0x8001);
        assert_eq!(decoded.ies[0].enterprise_id, 0x42);
        assert_eq!(&decoded.ies[0].value[..], b"abc");
        assert_byte_exact_roundtrip(bytes);
    }

    #[test]
    fn test_message_with_seid_roundtrip() {
        let msg = OwnedMessage {
            header: Header {
                version: 1,
                spare: 0,
                fo: false,
                mp: false,
                s: true,
                message_type: MessageType::SessionEstablishmentRequest as u8,
                length: 0,
                seid: Some(0x123456789ABCDEF0),
                sequence_number: 7,
                message_priority: None,
                spare_octet: 0,
            },
            ies: Vec::new(),
        };
        let bytes = encode_owned(&msg);
        // S flag is octet-1 bit 1 per the spec.
        assert_eq!(bytes[0], 0x21);
        let decoded = OwnedMessage::decode_owned(bytes.clone(), DecodeContext::default()).unwrap();
        assert_eq!(decoded.header.seid, Some(0x123456789ABCDEF0));
        assert_eq!(decoded.header.sequence_number, 7);
        assert!(decoded.header.s);
        assert_byte_exact_roundtrip(&bytes);
    }

    /// Trailing bytes beyond the declared message length are returned as the
    /// unconsumed remainder, enabling multiple PDUs per buffer.
    #[test]
    fn test_trailing_bytes_returned_as_tail() {
        let mut bytes = encode_owned(&heartbeat_request(3)).to_vec();
        bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (rest, msg) = Message::decode(&bytes, DecodeContext::default()).unwrap();
        assert_eq!(rest, &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(msg.tail, rest);
        assert!(msg.ies.is_empty());
    }

    #[test]
    fn test_truncated_header_rejected() {
        let result =
            OwnedMessage::decode_owned(Bytes::from_static(&[0x20, 0x01]), DecodeContext::default());
        assert!(result.is_err());
    }

    /// A header Length field claiming more payload than the input carries
    /// must be rejected as truncated, not silently re-bounded.
    #[test]
    fn test_lying_length_field_rejected() {
        let result = OwnedMessage::decode_owned(
            Bytes::from_static(&[0x20, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]),
            DecodeContext::default(),
        );
        assert!(result.is_err());
    }

    /// A SEID-bearing header whose Length field is smaller than its own
    /// SEID/sequence octets is structurally invalid.
    #[test]
    fn test_length_shorter_than_header_rejected() {
        let result = OwnedMessage::decode_owned(
            Bytes::from_static(&[
                0x21, 0x32, 0x00, 0x04, // S=1 but length 4 < 12 header octets after length
                0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x00, 0x00, 0x07, 0x00,
            ]),
            DecodeContext::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_truncated_ie_value_rejected() {
        // Message claims a 5-octet IE value but only 1 octet follows.
        let result = OwnedMessage::decode_owned(
            Bytes::from_static(&[
                0x20, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, // header, length 9
                0x27, 0x0F, 0x00, 0x05, 0xAB, // IE claims length 5, has 1
            ]),
            DecodeContext::default(),
        );
        assert!(result.is_err());
    }

    /// Vendor-specific IEs must carry at least the 2-octet Enterprise ID.
    #[test]
    fn test_enterprise_ie_short_length_rejected() {
        let result = OwnedMessage::decode_owned(
            Bytes::from_static(&[
                0x20, 0x01, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, // header, length 9
                0x80, 0x01, 0x00, 0x01, 0xAB, // vendor IE with length 1 (< 2)
            ]),
            DecodeContext::default(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_version_mismatch_rejected() {
        let result = OwnedMessage::decode_owned(
            Bytes::from_static(&[0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00]),
            DecodeContext::default(),
        );
        assert!(result.is_err());
    }

    quickcheck::quickcheck! {
        /// Property: any IE (standard or vendor-specific) survives
        /// encode → decode → encode byte-exactly.
        fn prop_ie_roundtrip_byte_exact(ie_type: u16, enterprise_id: u16, value: Vec<u8>) -> bool {
            let value = &value[..value.len().min(60_000)];
            let ie = InformationElement {
                ie_type,
                enterprise_id: if ie_type >= 0x8000 { enterprise_id } else { 0 },
                value: Bytes::copy_from_slice(value),
            };

            let mut buf = BytesMut::new();
            if ie.encode(&mut buf).is_err() {
                return false;
            }
            let bytes = buf.freeze();

            let (rest, decoded) = match InformationElement::decode(&bytes) {
                Ok(v) => v,
                Err(_) => return false,
            };
            if !rest.is_empty() || decoded != ie {
                return false;
            }

            let mut buf2 = BytesMut::new();
            if decoded.encode(&mut buf2).is_err() {
                return false;
            }
            buf2.freeze() == bytes
        }
    }
}
