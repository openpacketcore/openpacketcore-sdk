//! Parsed 5GMM message bodies (TS 24.501 §8.2).
//!
//! v2 adds first-CNF message body dispatch plus selected IE-level decoding for
//! Registration Request, Registration Accept, Security Mode Command,
//! Security Mode Complete, Configuration Update Command, and Configuration
//! Update Complete. Their optional IE tables are pinned to TS 24.501 V18.11.1.
//! Authentication bodies are typed in
//! [`crate::authentication`]. Message bodies outside the typed subset are
//! raw-preserved through named variants.

use std::fmt;

mod optional_ie_tables;

use crate::authentication::{
    AuthenticationFailure, AuthenticationReject, AuthenticationRequest, AuthenticationResponse,
    AuthenticationResult,
};

use bytes::{BufMut, Bytes, BytesMut};
use opc_protocol::{
    BorrowDecode, DecodeContext, DecodeError, DecodeErrorCode, DecodeResult, DuplicateIePolicy,
    Encode, EncodeContext, EncodeError, OwnedDecode, SpecRef, UnknownIePolicy, ValidationLevel,
};

use crate::{
    identity::MobileIdentity, MmMessageType, NasCipheringAlgorithm, NasIntegrityAlgorithm,
    SmMessageType,
};

fn spec_ref() -> SpecRef {
    SpecRef::new("3gpp", "TS24501", "8.2")
}

fn message_spec_ref(section: &'static str) -> SpecRef {
    SpecRef::new("3gpp", "TS24501", section)
}

/// 5GS registration-type values (TS 24.501 §9.11.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationType {
    /// Initial registration (001).
    InitialRegistration = 0x01,
    /// Mobility registration updating (010).
    MobilityRegistrationUpdating = 0x02,
    /// Periodic registration updating (011).
    PeriodicRegistrationUpdating = 0x03,
    /// Emergency registration (100).
    EmergencyRegistration = 0x04,
    /// SNPN onboarding registration (101).
    SnpnOnboardingRegistration = 0x05,
    /// Disaster roaming mobility registration updating (110).
    DisasterRoamingMobilityRegistrationUpdating = 0x06,
    /// Disaster roaming initial registration (111).
    DisasterRoamingInitialRegistration = 0x07,
}

impl RegistrationType {
    /// Map the 3-bit value to the enum; `None` for reserved codes.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value & 0x07 {
            0x01 => Self::InitialRegistration,
            0x02 => Self::MobilityRegistrationUpdating,
            0x03 => Self::PeriodicRegistrationUpdating,
            0x04 => Self::EmergencyRegistration,
            0x05 => Self::SnpnOnboardingRegistration,
            0x06 => Self::DisasterRoamingMobilityRegistrationUpdating,
            0x07 => Self::DisasterRoamingInitialRegistration,
            _ => return None,
        })
    }
}

/// 5GS registration-result values (TS 24.501 §9.11.3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationResult {
    /// 3GPP access (001).
    Access3gpp = 0x01,
    /// Non-3GPP access (010).
    AccessNon3gpp = 0x02,
    /// 3GPP access and non-3GPP access (011).
    AccessBoth = 0x03,
}

impl RegistrationResult {
    /// Map the 3-bit value to the enum; `None` for reserved codes.
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value & 0x07 {
            0x01 => Self::Access3gpp,
            0x02 => Self::AccessNon3gpp,
            0x03 => Self::AccessBoth,
            _ => return None,
        })
    }
}

/// Flag bits carried in the 5GS registration result IE above the access result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationResultFlags {
    /// Raw flag bits from the registration-result octet, excluding bits 1-3
    /// used by [`RegistrationResult`]. Canonical encoding uses bit 7 for the
    /// disaster-roaming result, the typed booleans for bits 4-6, and clears bit 8.
    pub raw_upper_bits: u8,
    /// `true` when SMS over NAS transport is allowed.
    pub sms_allowed: bool,
    /// `true` when network slice-specific authentication and authorization is
    /// indicated by the registration result.
    pub nssaa_to_be_performed: bool,
    /// `true` when the UE is registered for emergency services.
    pub emergency_registered: bool,
}

impl RegistrationResultFlags {
    /// Project flag bits out of the raw 5GS registration result octet.
    pub const fn from_octet(octet: u8) -> Self {
        Self {
            raw_upper_bits: octet & !0x07,
            sms_allowed: octet & 0x08 != 0,
            nssaa_to_be_performed: octet & 0x10 != 0,
            emergency_registered: octet & 0x20 != 0,
        }
    }
}

/// Selected NAS security algorithms (TS 24.501 §9.11.3.34).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedNasSecurityAlgorithms {
    /// Selected ciphering algorithm.
    pub ciphering: NasCipheringAlgorithm,
    /// Selected integrity algorithm.
    pub integrity: NasIntegrityAlgorithm,
    /// Original algorithm octet.
    pub raw: u8,
}

impl SelectedNasSecurityAlgorithms {
    /// Decode selected algorithms from their single-octet representation.
    pub fn from_octet(raw: u8) -> Result<Self, DecodeError> {
        let ciphering = NasCipheringAlgorithm::from_nibble(raw >> 4).ok_or_else(|| {
            DecodeError::new(
                DecodeErrorCode::InvalidEnumValue {
                    field: "nas_ciphering_algorithm",
                    value: u64::from(raw >> 4),
                },
                0,
            )
            .with_spec_ref(message_spec_ref("9.11.3.34"))
        })?;
        let integrity = NasIntegrityAlgorithm::from_nibble(raw & 0x0F).ok_or_else(|| {
            DecodeError::new(
                DecodeErrorCode::InvalidEnumValue {
                    field: "nas_integrity_algorithm",
                    value: u64::from(raw & 0x0F),
                },
                0,
            )
            .with_spec_ref(message_spec_ref("9.11.3.34"))
        })?;
        Ok(Self {
            ciphering,
            integrity,
            raw,
        })
    }
}

/// Typed 5GS UE security capability IE value (TS 24.501 §9.11.3.54; TS 33.501 §5.1.3.2).
///
/// The first two value octets are mandatory and carry the `5G-EA0..7` encryption
/// bitmap (bits 8..1) and `5G-IA0..7` integrity bitmap (bits 8..1). When EPS
/// security capabilities are included, octets 3 and 4 (`EEA0..7` and `EIA0..7`)
/// must appear together. Additional spare octets beyond octet 4 are ignored on
/// receive per TS 24.501 §9.11.3.54 / TS 24.007 §11.4.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UeSecurityCapability {
    ea_octet: u8,
    ia_octet: u8,
    eps_capabilities: Option<(u8, u8)>,
}

impl UeSecurityCapability {
    /// Construct a 5G-only UE security capability from its mandatory `5G-EA`
    /// and `5G-IA` bitmaps.
    #[must_use]
    pub const fn new(ea_octet: u8, ia_octet: u8) -> Self {
        Self {
            ea_octet,
            ia_octet,
            eps_capabilities: None,
        }
    }

    /// Attach optional EPS `EEA0..7` and `EIA0..7` capability bitmaps.
    #[must_use]
    pub const fn with_eps_capabilities(mut self, eea_octet: u8, eia_octet: u8) -> Self {
        self.eps_capabilities = Some((eea_octet, eia_octet));
        self
    }

    /// Decode a `UE security capability` value (after IEI/length framing is stripped).
    ///
    /// # Errors
    ///
    /// Fails closed if fewer than two value octets are present or if an odd
    /// three-octet value includes `EEA` without `EIA` (TS 24.501 §9.11.3.54).
    pub fn decode_value(value: &[u8]) -> Result<Self, DecodeError> {
        if value.len() < 2 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "UE security capability requires at least two value octets",
                },
                0,
            )
            .with_spec_ref(message_spec_ref("9.11.3.54")));
        }
        if value.len() == 3 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "UE security capability EPS EEA octet requires accompanying EIA octet",
                },
                2,
            )
            .with_spec_ref(message_spec_ref("9.11.3.54")));
        }
        let eps_capabilities = (value.len() >= 4).then(|| (value[2], value[3]));
        Ok(Self {
            ea_octet: value[0],
            ia_octet: value[1],
            eps_capabilities,
        })
    }

    /// Encode canonical value octets (2 octets for 5G-only, 4 octets with EPS).
    #[must_use]
    pub fn encode_value(self) -> Vec<u8> {
        match self.eps_capabilities {
            Some((eea, eia)) => vec![self.ea_octet, self.ia_octet, eea, eia],
            None => vec![self.ea_octet, self.ia_octet],
        }
    }

    /// Raw `5G-EA0..7` bitmap octet (`5G-EA0` is bit 8 / `0x80`).
    #[must_use]
    pub const fn ea_octet(self) -> u8 {
        self.ea_octet
    }

    /// Raw `5G-IA0..7` bitmap octet (`5G-IA0` is bit 8 / `0x80`).
    #[must_use]
    pub const fn ia_octet(self) -> u8 {
        self.ia_octet
    }

    /// Optional EPS `(EEA, EIA)` bitmap octets when present.
    #[must_use]
    pub const fn eps_capabilities(self) -> Option<(u8, u8)> {
        self.eps_capabilities
    }

    /// Return `true` when the UE advertises support for `algorithm`.
    #[must_use]
    pub const fn supports_ciphering(self, algorithm: NasCipheringAlgorithm) -> bool {
        let bit = 7 - (algorithm as u8);
        (self.ea_octet & (1u8 << bit)) != 0
    }

    /// Return `true` when the UE advertises support for `algorithm`.
    #[must_use]
    pub const fn supports_integrity(self, algorithm: NasIntegrityAlgorithm) -> bool {
        let bit = 7 - (algorithm as u8);
        (self.ia_octet & (1u8 << bit)) != 0
    }

    /// Return `true` when both `selected.ciphering` and `selected.integrity`
    /// are advertised by this UE security capability.
    #[must_use]
    pub const fn supports_selected(self, selected: SelectedNasSecurityAlgorithms) -> bool {
        self.supports_ciphering(selected.ciphering) && self.supports_integrity(selected.integrity)
    }
}

/// Raw-preserved NAS message body.
///
/// Debug output redacts the bytes, which may carry authentication material.
#[derive(Clone, PartialEq, Eq)]
pub struct RawMessageBody {
    /// Original body bytes.
    pub raw: Bytes,
}

impl fmt::Debug for RawMessageBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawMessageBody")
            .field("raw", &"<redacted>")
            .finish()
    }
}

impl RawMessageBody {
    /// Capture a raw-preserved message body.
    pub fn new(input: &[u8]) -> Self {
        Self {
            raw: Bytes::copy_from_slice(input),
        }
    }
}

impl<'a> BorrowDecode<'a> for RawMessageBody {
    fn decode(input: &'a [u8], _ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Ok((&[], Self::new(input)))
    }
}

impl OwnedDecode for RawMessageBody {
    fn decode_owned(input: Bytes, _ctx: DecodeContext) -> Result<Self, DecodeError> {
        Ok(Self { raw: input })
    }
}

impl Encode for RawMessageBody {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        ctx.check_capacity(self.raw.len())?;
        dst.extend_from_slice(&self.raw);
        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        Ok(self.raw.len())
    }
}

/// Decoded Security Mode Command body (TS 24.501 §8.2.25).
///
/// Mandatory fields are structurally decoded; optional IEs remain
/// raw-preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityModeCommand {
    /// Selected NAS security algorithms.
    pub selected_algorithms: SelectedNasSecurityAlgorithms,
    /// NAS key set identifier.
    pub ng_ksi: NasKeySetIdentifier,
    /// Original ngKSI octet.
    pub raw_ng_ksi: u8,
    /// Replayed UE security capability value.
    pub replayed_ue_security_capability: Bytes,
    /// Original LV bytes for replayed UE security capability.
    pub raw_replayed_ue_security_capability_lv: Bytes,
    /// Optional IEs in message order, raw-preserved.
    pub optional_ies: Vec<OptionalIe>,
}

impl SecurityModeCommand {
    /// Parse [`Self::replayed_ue_security_capability`] into a typed
    /// [`UeSecurityCapability`] (TS 24.501 §9.11.3.54).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the retained bytes violate §9.11.3.54.
    pub fn parsed_replayed_ue_security_capability(
        &self,
    ) -> Result<UeSecurityCapability, DecodeError> {
        UeSecurityCapability::decode_value(&self.replayed_ue_security_capability)
    }

    /// Decode a Security Mode Command from its body bytes.
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.25")));
        }
        if input.len() < 4 {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0)
                .with_spec_ref(message_spec_ref("8.2.25")));
        }

        let selected_algorithms = SelectedNasSecurityAlgorithms::from_octet(input[0])?;
        let raw_ng_ksi = input[1];
        let ng_ksi = NasKeySetIdentifier {
            value: raw_ng_ksi & 0x07,
            no_key_available: (raw_ng_ksi & 0x08) != 0,
        };
        let capability_len = usize::from(input[2]);
        if capability_len < 2 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "replayed UE security capability requires at least two octets",
                },
                2,
            )
            .with_spec_ref(message_spec_ref("9.11.3.54")));
        }
        let capability_end = 3usize.saturating_add(capability_len);
        if capability_end > input.len() {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 2)
                .with_spec_ref(message_spec_ref("9.11.3.54")));
        }

        let raw_replayed_ue_security_capability_lv =
            Bytes::copy_from_slice(&input[2..capability_end]);
        let replayed_ue_security_capability = Bytes::copy_from_slice(&input[3..capability_end]);
        let (_, optional_ies) = decode_optional_ies(
            &input[capability_end..],
            ctx,
            MmMessageType::SecurityModeCommand,
        )?;

        Ok((
            &[],
            Self {
                selected_algorithms,
                ng_ksi,
                raw_ng_ksi,
                replayed_ue_security_capability,
                raw_replayed_ue_security_capability_lv,
                optional_ies,
            },
        ))
    }
}

impl<'a> BorrowDecode<'a> for SecurityModeCommand {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for SecurityModeCommand {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for SecurityModeCommand {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        dst.put_u8(self.selected_algorithms.raw);
        dst.put_u8(self.raw_ng_ksi);
        dst.extend_from_slice(&self.raw_replayed_ue_security_capability_lv);
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        let mut len = 2usize.saturating_add(self.raw_replayed_ue_security_capability_lv.len());
        for ie in &self.optional_ies {
            len = len.saturating_add(ie.raw.len());
        }
        Ok(len)
    }
}

/// Decoded Security Mode Complete body (TS 24.501 §8.2.26).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityModeComplete {
    /// Optional IEs in message order, raw-preserved.
    pub optional_ies: Vec<OptionalIe>,
}

impl SecurityModeComplete {
    /// Decode a Security Mode Complete from its body bytes.
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.26")));
        }
        let (_, optional_ies) =
            decode_optional_ies(input, ctx, MmMessageType::SecurityModeComplete)?;
        Ok((&[], Self { optional_ies }))
    }
}

impl<'a> BorrowDecode<'a> for SecurityModeComplete {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for SecurityModeComplete {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for SecurityModeComplete {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        let mut len = 0usize;
        for ie in &self.optional_ies {
            len = len.saturating_add(ie.raw.len());
        }
        Ok(len)
    }
}

/// Decoded Configuration Update Command body (TS 24.501 §8.2.19).
///
/// All fields are optional and retain their original bytes. Their framing and
/// lengths follow Table 8.2.19.1.1; element contents remain opaque. Debug output
/// redacts values, which can contain identities and network configuration.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigurationUpdateCommand {
    /// Optional IEs in message order, raw-preserved.
    pub optional_ies: Vec<OptionalIe>,
}

impl fmt::Debug for ConfigurationUpdateCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurationUpdateCommand")
            .field("optional_ies_len", &self.optional_ies.len())
            .finish()
    }
}

impl ConfigurationUpdateCommand {
    /// Decode a Configuration Update Command from its body bytes.
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.19")));
        }
        let (_, optional_ies) =
            decode_optional_ies(input, ctx, MmMessageType::ConfigurationUpdateCommand)?;
        Ok((&[], Self { optional_ies }))
    }
}

impl<'a> BorrowDecode<'a> for ConfigurationUpdateCommand {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for ConfigurationUpdateCommand {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for ConfigurationUpdateCommand {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        Ok(self
            .optional_ies
            .iter()
            .fold(0usize, |len, ie| len.saturating_add(ie.raw.len())))
    }
}

/// Decoded Configuration Update Complete body (TS 24.501 §8.2.20).
///
/// Table 8.2.20.1.1 has no optional elements. Non-critical unknown elements
/// follow [`UnknownIePolicy`] at every validation level; only its `Reject`
/// policy requires an empty body. Comprehension-required unknown elements
/// are rejected at every level, including [`ValidationLevel::HeaderOnly`].
/// Debug output reports only the element count.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigurationUpdateComplete {
    /// Unknown optional IEs retained by permissive decoding, in message order.
    pub optional_ies: Vec<OptionalIe>,
}

impl fmt::Debug for ConfigurationUpdateComplete {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurationUpdateComplete")
            .field("optional_ies_len", &self.optional_ies.len())
            .finish()
    }
}

impl ConfigurationUpdateComplete {
    /// Decode a Configuration Update Complete from its body bytes.
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.20")));
        }
        let (_, optional_ies) =
            decode_optional_ies(input, ctx, MmMessageType::ConfigurationUpdateComplete)?;
        Ok((&[], Self { optional_ies }))
    }
}

impl<'a> BorrowDecode<'a> for ConfigurationUpdateComplete {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for ConfigurationUpdateComplete {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for ConfigurationUpdateComplete {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, _ctx: EncodeContext) -> Result<usize, EncodeError> {
        Ok(self
            .optional_ies
            .iter()
            .fold(0usize, |len, ie| len.saturating_add(ie.raw.len())))
    }
}

/// Decoded 5GMM message body for the first-CNF subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmMessageBody {
    /// Registration Request.
    RegistrationRequest(RegistrationRequest),
    /// Registration Accept.
    RegistrationAccept(RegistrationAccept),
    /// Registration Complete.
    RegistrationComplete(RawMessageBody),
    /// Registration Reject.
    RegistrationReject(RawMessageBody),
    /// Service Request.
    ServiceRequest(RawMessageBody),
    /// Service Accept.
    ServiceAccept(RawMessageBody),
    /// Service Reject.
    ServiceReject(RawMessageBody),
    /// Configuration Update Command.
    ConfigurationUpdateCommand(ConfigurationUpdateCommand),
    /// Configuration Update Complete.
    ConfigurationUpdateComplete(ConfigurationUpdateComplete),
    /// Authentication Request.
    AuthenticationRequest(AuthenticationRequest),
    /// Authentication Response.
    AuthenticationResponse(AuthenticationResponse),
    /// Authentication Reject.
    AuthenticationReject(AuthenticationReject),
    /// Authentication Failure.
    AuthenticationFailure(AuthenticationFailure),
    /// Authentication Result.
    AuthenticationResult(AuthenticationResult),
    /// Identity Request.
    IdentityRequest(RawMessageBody),
    /// Identity Response.
    IdentityResponse(RawMessageBody),
    /// Security Mode Command.
    SecurityModeCommand(SecurityModeCommand),
    /// Security Mode Complete.
    SecurityModeComplete(SecurityModeComplete),
    /// Security Mode Reject.
    SecurityModeReject(RawMessageBody),
    /// 5GMM Status.
    Status5gmm(RawMessageBody),
    /// Notification.
    Notification(RawMessageBody),
    /// Notification Response.
    NotificationResponse(RawMessageBody),
    /// Uplink NAS Transport.
    UlNasTransport(RawMessageBody),
    /// Downlink NAS Transport.
    DlNasTransport(RawMessageBody),
    /// Registered but not in the first-CNF typed subset, or unknown.
    Unknown(RawMessageBody),
}

/// Decoded 5GSM message body for the first-CNF subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmMessageBody {
    /// PDU Session Establishment Request.
    PduSessionEstablishmentRequest(RawMessageBody),
    /// PDU Session Establishment Accept.
    PduSessionEstablishmentAccept(RawMessageBody),
    /// PDU Session Establishment Reject.
    PduSessionEstablishmentReject(RawMessageBody),
    /// PDU Session Authentication Command.
    PduSessionAuthenticationCommand(RawMessageBody),
    /// PDU Session Authentication Complete.
    PduSessionAuthenticationComplete(RawMessageBody),
    /// PDU Session Authentication Result.
    PduSessionAuthenticationResult(RawMessageBody),
    /// PDU Session Modification Request.
    PduSessionModificationRequest(RawMessageBody),
    /// PDU Session Modification Reject.
    PduSessionModificationReject(RawMessageBody),
    /// PDU Session Modification Command.
    PduSessionModificationCommand(RawMessageBody),
    /// PDU Session Modification Complete.
    PduSessionModificationComplete(RawMessageBody),
    /// PDU Session Modification Command Reject.
    PduSessionModificationCommandReject(RawMessageBody),
    /// PDU Session Release Request.
    PduSessionReleaseRequest(RawMessageBody),
    /// PDU Session Release Reject.
    PduSessionReleaseReject(RawMessageBody),
    /// PDU Session Release Command.
    PduSessionReleaseCommand(RawMessageBody),
    /// PDU Session Release Complete.
    PduSessionReleaseComplete(RawMessageBody),
    /// 5GSM Status.
    Status5gsm(RawMessageBody),
    /// Unknown 5GSM message type.
    Unknown(RawMessageBody),
}

fn raw_body(input: &[u8]) -> RawMessageBody {
    RawMessageBody::new(input)
}

/// ngKSI carried in the first half-octet of a Registration Request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NasKeySetIdentifier {
    /// Key set identifier value (0–7, bits 5–7).
    pub value: u8,
    /// `true` when no native 5G NAS security context is available (bit 8).
    pub no_key_available: bool,
}

/// A raw optional IE, preserving its original bytes for byte-exact re-encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalIe {
    /// Original information-element identifier octet, including the low-nibble
    /// value for type-1 IEs. Their lookup and duplicate key is `iei & 0xF0`.
    pub iei: u8,
    /// Value bytes excluding IEI and length octets and, for known elements,
    /// any extension beyond the supported table length. `raw` retains extensions.
    ///
    /// For type-1 half-octet IEs this is empty because the value is part of
    /// the same octet as the IEI.
    pub value: Bytes,
    /// Full original IE bytes (iei + length + value, or the single type-1
    /// octet). Re-encoding writes this verbatim.
    pub raw: Bytes,
}

/// Format of an optional IE, used to locate its length field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptionalIeFormat {
    /// Type 1: single octet, IEI in high nibble, value in low nibble.
    Type1,
    /// Type 3: IEI followed by a fixed-length value of `usize` octets.
    Type3(usize),
    /// Type 4: IEI followed by a one-octet length.
    Type4,
    /// Type 6 (extended): IEI followed by a two-octet length.
    Type6,
}

fn optional_ie_key(iei: u8) -> u8 {
    // TS 24.007 §11.2.4: bit 8 marks a one-octet IE. Its low nibble is
    // the value, so both table lookup and duplicate detection use the high nibble.
    if iei & 0x80 != 0 {
        iei & 0xF0
    } else {
        iei
    }
}

fn unknown_optional_ie_format(iei: u8) -> OptionalIeFormat {
    if iei & 0x80 != 0 {
        OptionalIeFormat::Type1
    } else if (0x70..=0x7F).contains(&iei) {
        OptionalIeFormat::Type6
    } else {
        // Preserve the existing permissive framing guess for unknown full-octet
        // IEs. Rejecting contexts fail before this guess is used.
        OptionalIeFormat::Type4
    }
}

fn rejects_unknown_optional_ie(ctx: DecodeContext) -> bool {
    matches!(ctx.unknown_ie_policy, UnknownIePolicy::Reject)
}

fn decode_optional_ies(
    input: &[u8],
    ctx: DecodeContext,
    message_type: MmMessageType,
) -> DecodeResult<'_, Vec<OptionalIe>> {
    let table = optional_ie_tables::for_message(message_type).ok_or_else(|| {
        DecodeError::new(
            DecodeErrorCode::Structural {
                reason: "message has no optional IE table",
            },
            0,
        )
        .with_spec_ref(spec_ref())
    })?;
    let mut out: Vec<OptionalIe> = Vec::new();
    let mut rest = input;
    let mut offset = 0usize;
    let mut ie_count = 0usize;
    let mut seen = [false; 256];

    while !rest.is_empty() {
        if ie_count >= ctx.max_ies {
            return Err(DecodeError::new(DecodeErrorCode::IeCountExceeded, offset)
                .with_spec_ref(message_spec_ref(table.section)));
        }
        ie_count += 1;
        let iei = rest[0];
        let duplicate_key = optional_ie_key(iei);
        let descriptor = table
            .entries
            .iter()
            .find(|entry| entry.iei == duplicate_key);
        if descriptor.is_none() && (iei <= 0x0F || matches!(iei, 0x7E | 0x7F)) {
            // TS 24.007 §11.2.5 comprehension required; TS 24.501 §7.5.1.
            return Err(DecodeError::new(DecodeErrorCode::UnknownCriticalIe, offset)
                .with_spec_ref(message_spec_ref("7.5")));
        }
        if descriptor.is_none() && rejects_unknown_optional_ie(ctx) {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "unknown optional IE",
                },
                offset,
            )
            .with_spec_ref(message_spec_ref(table.section)));
        }
        let duplicate = seen[usize::from(duplicate_key)];
        if duplicate && matches!(ctx.duplicate_ie_policy, DuplicateIePolicy::Reject) {
            return Err(DecodeError::new(DecodeErrorCode::DuplicateIe, offset)
                .with_spec_ref(message_spec_ref(table.section)));
        }
        let format = descriptor.map_or_else(|| unknown_optional_ie_format(iei), |ie| ie.format);
        let section = descriptor.map_or(table.section, |ie| ie.section);
        let (header_len, total) = match format {
            OptionalIeFormat::Type1 => (1, 1),
            OptionalIeFormat::Type3(value_len) => (1, 1 + value_len),
            OptionalIeFormat::Type4 => {
                if rest.len() < 2 {
                    return Err(DecodeError::new(DecodeErrorCode::Truncated, offset)
                        .with_spec_ref(message_spec_ref(section)));
                }
                let value_len = usize::from(rest[1]);
                (2, 2 + value_len)
            }
            OptionalIeFormat::Type6 => {
                if rest.len() < 3 {
                    return Err(DecodeError::new(DecodeErrorCode::Truncated, offset)
                        .with_spec_ref(message_spec_ref(section)));
                }
                let value_len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
                (3, 3 + value_len)
            }
        };
        if rest.len() < total {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, offset)
                .with_spec_ref(message_spec_ref(section)));
        }
        // TS 24.501 §7.6.3: only the first occurrence has semantic effect.
        if duplicate {
            rest = &rest[total..];
            offset += total;
            continue;
        }
        if matches!(
            ctx.validation_level,
            ValidationLevel::Strict | ValidationLevel::ProcedureAware
        ) && descriptor.is_some_and(|ie| total < ie.min_len)
        {
            return Err(DecodeError::new(
                DecodeErrorCode::InvalidLength {
                    reason: "optional IE length outside message bounds",
                },
                offset,
            )
            .with_spec_ref(message_spec_ref(section)));
        }
        let ie = OptionalIe {
            iei,
            // TS 24.007 §11.4.2: ignore extra octets in an extensible IE.
            value: Bytes::copy_from_slice(
                &rest[header_len..descriptor.map_or(total, |ie| total.min(ie.max_len))],
            ),
            raw: Bytes::copy_from_slice(&rest[..total]),
        };
        rest = &rest[total..];
        offset += total;
        if descriptor.is_none() && matches!(ctx.unknown_ie_policy, UnknownIePolicy::Drop) {
            continue;
        }
        seen[usize::from(duplicate_key)] = true;
        out.push(ie);
    }

    Ok((&[], out))
}

/// Decoded Registration Request body (TS 24.501 §8.2.6).
///
/// The first octet carries the 5GS registration type (low nibble) and ngKSI
/// (high nibble). The mandatory 5GS mobile identity follows as an LV-E
/// (two-octet length + value). All remaining bytes are optional IEs.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    /// 5GS registration type; unused received values mean initial registration.
    pub registration_type: RegistrationType,
    /// Follow-on request pending bit (bit 4 of the first body octet).
    pub follow_on_request: bool,
    /// NAS key set identifier.
    pub ng_ksi: NasKeySetIdentifier,
    /// Decoded 5GS mobile identity.
    pub mobile_identity: MobileIdentity,
    /// Original first body octet (registration type + ngKSI), used only when
    /// [`EncodeContext::raw_preserving`] is set. Otherwise typed fields are used.
    pub raw_first_octet: u8,
    /// Original LV-E bytes for the mobile identity (length + value).
    pub raw_mobile_identity_lv: Bytes,
    /// Optional IEs in message order, raw-preserved.
    pub optional_ies: Vec<OptionalIe>,
}

impl fmt::Debug for RegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationRequest")
            .field("registration_type", &self.registration_type)
            .field("follow_on_request", &self.follow_on_request)
            .field("ng_ksi", &self.ng_ksi)
            .field("mobile_identity", &self.mobile_identity)
            .field("raw_first_octet", &self.raw_first_octet)
            .field("mobile_identity_lv_len", &self.raw_mobile_identity_lv.len())
            .field("optional_ies_len", &self.optional_ies.len())
            .finish()
    }
}

impl RegistrationRequest {
    /// Decode a Registration Request from its body bytes (everything after the
    /// 3-octet plain 5GMM header).
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.6")));
        }
        if input.len() < 4 {
            // First octet + 2-octet LV-E length + at least one value octet.
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0)
                .with_spec_ref(message_spec_ref("8.2.6")));
        }

        let raw_first_octet = input[0];
        // TS 24.501 §9.11.3.7 requires the network to interpret unused values as initial.
        let registration_type = RegistrationType::from_u8(raw_first_octet & 0x07)
            .unwrap_or(RegistrationType::InitialRegistration);
        let follow_on_request = (raw_first_octet & 0x08) != 0;
        let ng_ksi = NasKeySetIdentifier {
            value: (raw_first_octet >> 4) & 0x07,
            no_key_available: (raw_first_octet & 0x80) != 0,
        };

        let mi_len = usize::from(u16::from_be_bytes([input[1], input[2]]));
        let mi_end = 3usize.saturating_add(mi_len);
        if mi_end > input.len() {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 1)
                .with_spec_ref(message_spec_ref("9.11.3.4")));
        }
        if mi_len < 6 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "5GS mobile identity length below minimum",
                },
                1,
            )
            .with_spec_ref(message_spec_ref("9.11.3.4")));
        }

        let raw_mobile_identity_lv = Bytes::copy_from_slice(&input[1..mi_end]);
        let mobile_identity = MobileIdentity::decode(&input[3..mi_end]).map_err(|e| {
            DecodeError::new(e.code().clone(), 3).with_spec_ref(
                e.spec_ref()
                    .cloned()
                    .unwrap_or_else(|| message_spec_ref("9.11.3.4")),
            )
        })?;

        let (_, optional_ies) =
            decode_optional_ies(&input[mi_end..], ctx, MmMessageType::RegistrationRequest)?;

        Ok((
            &[],
            Self {
                registration_type,
                follow_on_request,
                ng_ksi,
                mobile_identity,
                raw_first_octet,
                raw_mobile_identity_lv,
                optional_ies,
            },
        ))
    }
}

impl<'a> BorrowDecode<'a> for RegistrationRequest {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for RegistrationRequest {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for RegistrationRequest {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        let first = if ctx.raw_preserving {
            self.raw_first_octet
        } else {
            (u8::from(self.ng_ksi.no_key_available) << 7)
                | (self.ng_ksi.value << 4)
                | (u8::from(self.follow_on_request) << 3)
                | self.registration_type as u8
        };
        dst.put_u8(first);
        dst.extend_from_slice(&self.raw_mobile_identity_lv);
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, ctx: EncodeContext) -> Result<usize, EncodeError> {
        if !ctx.raw_preserving && self.ng_ksi.value > 7 {
            return Err(EncodeError::new(
                opc_protocol::EncodeErrorCode::Structural {
                    reason: "NAS key set identifier exceeds three bits",
                },
            ));
        }
        let mut len = 1usize.saturating_add(self.raw_mobile_identity_lv.len());
        for ie in &self.optional_ies {
            len = len.saturating_add(ie.raw.len());
        }
        Ok(len)
    }
}

/// Decoded Registration Accept body (TS 24.501 §8.2.7).
///
/// The mandatory 5GS registration result is an LV IE (one-octet length +
/// one-octet value). All remaining bytes are optional IEs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationAccept {
    /// 5GS registration result.
    pub registration_result: RegistrationResult,
    /// Flag bits carried alongside the registration result value.
    pub registration_result_flags: RegistrationResultFlags,
    /// Original LV bytes for the registration result, used only when
    /// [`EncodeContext::raw_preserving`] is set. Otherwise typed fields are used.
    pub raw_registration_result_lv: Bytes,
    /// Optional IEs in message order, raw-preserved.
    pub optional_ies: Vec<OptionalIe>,
}

impl RegistrationAccept {
    /// Decode a Registration Accept from its body bytes.
    pub fn decode_body(input: &[u8], ctx: DecodeContext) -> DecodeResult<'_, Self> {
        if input.len() > ctx.max_message_len {
            return Err(DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0)
                .with_spec_ref(message_spec_ref("8.2.7")));
        }
        if input.len() < 2 {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0)
                .with_spec_ref(message_spec_ref("8.2.7")));
        }

        let result_len = usize::from(input[0]);
        let result_end = 1usize.saturating_add(result_len);
        if result_end > input.len() {
            return Err(DecodeError::new(DecodeErrorCode::Truncated, 0)
                .with_spec_ref(message_spec_ref("9.11.3.6")));
        }
        if result_len != 1 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "5GS registration result length must be 1",
                },
                0,
            )
            .with_spec_ref(message_spec_ref("9.11.3.6")));
        }

        let raw_registration_result_lv = Bytes::copy_from_slice(&input[0..result_end]);
        let registration_result_octet = input[result_len];
        let registration_result = RegistrationResult::from_u8(registration_result_octet)
            .ok_or_else(|| {
                DecodeError::new(
                    DecodeErrorCode::InvalidEnumValue {
                        field: "5gs_registration_result",
                        value: u64::from(registration_result_octet),
                    },
                    result_len,
                )
                .with_spec_ref(message_spec_ref("9.11.3.6"))
            })?;
        let registration_result_flags =
            RegistrationResultFlags::from_octet(registration_result_octet);

        let (_, optional_ies) =
            decode_optional_ies(&input[result_end..], ctx, MmMessageType::RegistrationAccept)?;

        Ok((
            &[],
            Self {
                registration_result,
                registration_result_flags,
                raw_registration_result_lv,
                optional_ies,
            },
        ))
    }
}

impl<'a> BorrowDecode<'a> for RegistrationAccept {
    fn decode(input: &'a [u8], ctx: DecodeContext) -> DecodeResult<'a, Self> {
        Self::decode_body(input, ctx)
    }
}

impl OwnedDecode for RegistrationAccept {
    fn decode_owned(input: Bytes, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let (_, msg) = Self::decode(&input, ctx)?;
        Ok(msg)
    }
}

impl Encode for RegistrationAccept {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let len = self.wire_len(ctx)?;
        ctx.check_capacity(len)?;
        dst.reserve(len);
        if ctx.raw_preserving {
            dst.extend_from_slice(&self.raw_registration_result_lv);
        } else {
            let flags = self.registration_result_flags;
            // §9.11.3.6: bit 7 is disaster roaming; only bit 8 is spare.
            let result = self.registration_result as u8
                | (u8::from(flags.sms_allowed) << 3)
                | (u8::from(flags.nssaa_to_be_performed) << 4)
                | (u8::from(flags.emergency_registered) << 5)
                | (flags.raw_upper_bits & 0x40);
            dst.extend_from_slice(&[1, result]);
        }
        for ie in &self.optional_ies {
            dst.extend_from_slice(&ie.raw);
        }
        Ok(())
    }

    fn wire_len(&self, ctx: EncodeContext) -> Result<usize, EncodeError> {
        let mut len = if ctx.raw_preserving {
            self.raw_registration_result_lv.len()
        } else {
            2
        };
        for ie in &self.optional_ies {
            len = len.saturating_add(ie.raw.len());
        }
        Ok(len)
    }
}

/// Decode a 5GMM body according to the registered message type.
pub fn decode_mm_message_body(
    message_type: u8,
    body: &[u8],
    ctx: DecodeContext,
) -> Result<MmMessageBody, DecodeError> {
    if body.len() > ctx.max_message_len {
        return Err(
            DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0).with_spec_ref(spec_ref())
        );
    }

    Ok(match MmMessageType::from_u8(message_type) {
        Some(MmMessageType::RegistrationRequest) => {
            let (_, msg) = RegistrationRequest::decode_body(body, ctx)?;
            MmMessageBody::RegistrationRequest(msg)
        }
        Some(MmMessageType::RegistrationAccept) => {
            let (_, msg) = RegistrationAccept::decode_body(body, ctx)?;
            MmMessageBody::RegistrationAccept(msg)
        }
        Some(MmMessageType::RegistrationComplete) => {
            MmMessageBody::RegistrationComplete(raw_body(body))
        }
        Some(MmMessageType::RegistrationReject) => {
            MmMessageBody::RegistrationReject(raw_body(body))
        }
        Some(MmMessageType::ServiceRequest) => MmMessageBody::ServiceRequest(raw_body(body)),
        Some(MmMessageType::ServiceAccept) => MmMessageBody::ServiceAccept(raw_body(body)),
        Some(MmMessageType::ServiceReject) => MmMessageBody::ServiceReject(raw_body(body)),
        Some(MmMessageType::ConfigurationUpdateCommand) => {
            let (_, msg) = ConfigurationUpdateCommand::decode_body(body, ctx)?;
            MmMessageBody::ConfigurationUpdateCommand(msg)
        }
        Some(MmMessageType::ConfigurationUpdateComplete) => {
            let (_, msg) = ConfigurationUpdateComplete::decode_body(body, ctx)?;
            MmMessageBody::ConfigurationUpdateComplete(msg)
        }
        Some(MmMessageType::AuthenticationRequest) => {
            MmMessageBody::AuthenticationRequest(AuthenticationRequest::decode_body(body, ctx)?.1)
        }
        Some(MmMessageType::AuthenticationResponse) => {
            MmMessageBody::AuthenticationResponse(AuthenticationResponse::decode_body(body, ctx)?.1)
        }
        Some(MmMessageType::AuthenticationReject) => {
            MmMessageBody::AuthenticationReject(AuthenticationReject::decode_body(body, ctx)?.1)
        }
        Some(MmMessageType::AuthenticationFailure) => {
            MmMessageBody::AuthenticationFailure(AuthenticationFailure::decode_body(body, ctx)?.1)
        }
        Some(MmMessageType::AuthenticationResult) => {
            MmMessageBody::AuthenticationResult(AuthenticationResult::decode_body(body, ctx)?.1)
        }
        Some(MmMessageType::IdentityRequest) => MmMessageBody::IdentityRequest(raw_body(body)),
        Some(MmMessageType::IdentityResponse) => MmMessageBody::IdentityResponse(raw_body(body)),
        Some(MmMessageType::SecurityModeCommand) => {
            let (_, msg) = SecurityModeCommand::decode_body(body, ctx)?;
            MmMessageBody::SecurityModeCommand(msg)
        }
        Some(MmMessageType::SecurityModeComplete) => {
            let (_, msg) = SecurityModeComplete::decode_body(body, ctx)?;
            MmMessageBody::SecurityModeComplete(msg)
        }
        Some(MmMessageType::SecurityModeReject) => {
            MmMessageBody::SecurityModeReject(raw_body(body))
        }
        Some(MmMessageType::Status5gmm) => MmMessageBody::Status5gmm(raw_body(body)),
        Some(MmMessageType::Notification) => MmMessageBody::Notification(raw_body(body)),
        Some(MmMessageType::NotificationResponse) => {
            MmMessageBody::NotificationResponse(raw_body(body))
        }
        Some(MmMessageType::UlNasTransport) => MmMessageBody::UlNasTransport(raw_body(body)),
        Some(MmMessageType::DlNasTransport) => MmMessageBody::DlNasTransport(raw_body(body)),
        Some(
            MmMessageType::DeregistrationRequestUeOriginating
            | MmMessageType::DeregistrationAcceptUeOriginating
            | MmMessageType::DeregistrationRequestUeTerminated
            | MmMessageType::DeregistrationAcceptUeTerminated
            | MmMessageType::ControlPlaneServiceRequest
            | MmMessageType::NetworkSliceSpecificAuthenticationCommand
            | MmMessageType::NetworkSliceSpecificAuthenticationComplete
            | MmMessageType::NetworkSliceSpecificAuthenticationResult
            | MmMessageType::RelayKeyRequest
            | MmMessageType::RelayKeyAccept
            | MmMessageType::RelayKeyReject
            | MmMessageType::RelayAuthenticationRequest
            | MmMessageType::RelayAuthenticationResponse,
        )
        | None => MmMessageBody::Unknown(raw_body(body)),
    })
}

/// Decode a 5GSM body according to the registered message type.
pub fn decode_sm_message_body(
    message_type: u8,
    body: &[u8],
    ctx: DecodeContext,
) -> Result<SmMessageBody, DecodeError> {
    if body.len() > ctx.max_message_len {
        return Err(
            DecodeError::new(DecodeErrorCode::MessageLengthExceeded, 0).with_spec_ref(spec_ref())
        );
    }

    Ok(match SmMessageType::from_u8(message_type) {
        Some(SmMessageType::PduSessionEstablishmentRequest) => {
            SmMessageBody::PduSessionEstablishmentRequest(raw_body(body))
        }
        Some(SmMessageType::PduSessionEstablishmentAccept) => {
            SmMessageBody::PduSessionEstablishmentAccept(raw_body(body))
        }
        Some(SmMessageType::PduSessionEstablishmentReject) => {
            SmMessageBody::PduSessionEstablishmentReject(raw_body(body))
        }
        Some(SmMessageType::PduSessionAuthenticationCommand) => {
            SmMessageBody::PduSessionAuthenticationCommand(raw_body(body))
        }
        Some(SmMessageType::PduSessionAuthenticationComplete) => {
            SmMessageBody::PduSessionAuthenticationComplete(raw_body(body))
        }
        Some(SmMessageType::PduSessionAuthenticationResult) => {
            SmMessageBody::PduSessionAuthenticationResult(raw_body(body))
        }
        Some(SmMessageType::PduSessionModificationRequest) => {
            SmMessageBody::PduSessionModificationRequest(raw_body(body))
        }
        Some(SmMessageType::PduSessionModificationReject) => {
            SmMessageBody::PduSessionModificationReject(raw_body(body))
        }
        Some(SmMessageType::PduSessionModificationCommand) => {
            SmMessageBody::PduSessionModificationCommand(raw_body(body))
        }
        Some(SmMessageType::PduSessionModificationComplete) => {
            SmMessageBody::PduSessionModificationComplete(raw_body(body))
        }
        Some(SmMessageType::PduSessionModificationCommandReject) => {
            SmMessageBody::PduSessionModificationCommandReject(raw_body(body))
        }
        Some(SmMessageType::PduSessionReleaseRequest) => {
            SmMessageBody::PduSessionReleaseRequest(raw_body(body))
        }
        Some(SmMessageType::PduSessionReleaseReject) => {
            SmMessageBody::PduSessionReleaseReject(raw_body(body))
        }
        Some(SmMessageType::PduSessionReleaseCommand) => {
            SmMessageBody::PduSessionReleaseCommand(raw_body(body))
        }
        Some(SmMessageType::PduSessionReleaseComplete) => {
            SmMessageBody::PduSessionReleaseComplete(raw_body(body))
        }
        Some(SmMessageType::Status5gsm) => SmMessageBody::Status5gsm(raw_body(body)),
        Some(
            SmMessageType::ServiceLevelAuthenticationCommand
            | SmMessageType::ServiceLevelAuthenticationComplete
            | SmMessageType::RemoteUeReport
            | SmMessageType::RemoteUeReportResponse,
        )
        | None => SmMessageBody::Unknown(raw_body(body)),
    })
}

impl Encode for MmMessageBody {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        match self {
            Self::RegistrationRequest(body) => body.encode(dst, ctx),
            Self::RegistrationAccept(body) => body.encode(dst, ctx),
            Self::ConfigurationUpdateCommand(body) => body.encode(dst, ctx),
            Self::ConfigurationUpdateComplete(body) => body.encode(dst, ctx),
            Self::RegistrationComplete(body)
            | Self::RegistrationReject(body)
            | Self::ServiceRequest(body)
            | Self::ServiceAccept(body)
            | Self::ServiceReject(body)
            | Self::IdentityRequest(body)
            | Self::IdentityResponse(body)
            | Self::SecurityModeReject(body)
            | Self::Status5gmm(body)
            | Self::Notification(body)
            | Self::NotificationResponse(body)
            | Self::UlNasTransport(body)
            | Self::DlNasTransport(body)
            | Self::Unknown(body) => body.encode(dst, ctx),
            Self::SecurityModeCommand(body) => body.encode(dst, ctx),
            Self::AuthenticationRequest(body) => body.encode(dst, ctx),
            Self::AuthenticationResponse(body) => body.encode(dst, ctx),
            Self::AuthenticationReject(body) => body.encode(dst, ctx),
            Self::AuthenticationFailure(body) => body.encode(dst, ctx),
            Self::AuthenticationResult(body) => body.encode(dst, ctx),
            Self::SecurityModeComplete(body) => body.encode(dst, ctx),
        }
    }

    fn wire_len(&self, ctx: EncodeContext) -> Result<usize, EncodeError> {
        match self {
            Self::RegistrationRequest(body) => body.wire_len(ctx),
            Self::RegistrationAccept(body) => body.wire_len(ctx),
            Self::ConfigurationUpdateCommand(body) => body.wire_len(ctx),
            Self::ConfigurationUpdateComplete(body) => body.wire_len(ctx),
            Self::RegistrationComplete(body)
            | Self::RegistrationReject(body)
            | Self::ServiceRequest(body)
            | Self::ServiceAccept(body)
            | Self::ServiceReject(body)
            | Self::IdentityRequest(body)
            | Self::IdentityResponse(body)
            | Self::SecurityModeReject(body)
            | Self::Status5gmm(body)
            | Self::Notification(body)
            | Self::NotificationResponse(body)
            | Self::UlNasTransport(body)
            | Self::DlNasTransport(body)
            | Self::Unknown(body) => body.wire_len(ctx),
            Self::SecurityModeCommand(body) => body.wire_len(ctx),
            Self::AuthenticationRequest(body) => body.wire_len(ctx),
            Self::AuthenticationResponse(body) => body.wire_len(ctx),
            Self::AuthenticationReject(body) => body.wire_len(ctx),
            Self::AuthenticationFailure(body) => body.wire_len(ctx),
            Self::AuthenticationResult(body) => body.wire_len(ctx),
            Self::SecurityModeComplete(body) => body.wire_len(ctx),
        }
    }
}

impl Encode for SmMessageBody {
    fn encode(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        match self {
            Self::PduSessionEstablishmentRequest(body)
            | Self::PduSessionEstablishmentAccept(body)
            | Self::PduSessionEstablishmentReject(body)
            | Self::PduSessionAuthenticationCommand(body)
            | Self::PduSessionAuthenticationComplete(body)
            | Self::PduSessionAuthenticationResult(body)
            | Self::PduSessionModificationRequest(body)
            | Self::PduSessionModificationReject(body)
            | Self::PduSessionModificationCommand(body)
            | Self::PduSessionModificationComplete(body)
            | Self::PduSessionModificationCommandReject(body)
            | Self::PduSessionReleaseRequest(body)
            | Self::PduSessionReleaseReject(body)
            | Self::PduSessionReleaseCommand(body)
            | Self::PduSessionReleaseComplete(body)
            | Self::Status5gsm(body)
            | Self::Unknown(body) => body.encode(dst, ctx),
        }
    }

    fn wire_len(&self, ctx: EncodeContext) -> Result<usize, EncodeError> {
        match self {
            Self::PduSessionEstablishmentRequest(body)
            | Self::PduSessionEstablishmentAccept(body)
            | Self::PduSessionEstablishmentReject(body)
            | Self::PduSessionAuthenticationCommand(body)
            | Self::PduSessionAuthenticationComplete(body)
            | Self::PduSessionAuthenticationResult(body)
            | Self::PduSessionModificationRequest(body)
            | Self::PduSessionModificationReject(body)
            | Self::PduSessionModificationCommand(body)
            | Self::PduSessionModificationComplete(body)
            | Self::PduSessionModificationCommandReject(body)
            | Self::PduSessionReleaseRequest(body)
            | Self::PduSessionReleaseReject(body)
            | Self::PduSessionReleaseCommand(body)
            | Self::PduSessionReleaseComplete(body)
            | Self::Status5gsm(body)
            | Self::Unknown(body) => body.wire_len(ctx),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use opc_protocol::{BorrowDecode, Encode};

    fn round_trip_body<T>(bytes: &[u8])
    where
        for<'a> T: BorrowDecode<'a> + Encode,
    {
        let (_, msg) = T::decode(bytes, DecodeContext::default()).unwrap();
        let mut buf = BytesMut::new();
        msg.encode(&mut buf, EncodeContext::default()).unwrap();
        assert_eq!(&buf[..], bytes, "{}", std::any::type_name::<T>());
    }

    #[test]
    fn optional_ies_honor_unknown_ie_policy() {
        let unknown_type4_guess = &[0x53, 0x01, 0xAA];
        let message_type = MmMessageType::SecurityModeComplete;

        let preserve = DecodeContext {
            unknown_ie_policy: UnknownIePolicy::Preserve,
            ..DecodeContext::default()
        };
        let (_, preserved) =
            decode_optional_ies(unknown_type4_guess, preserve, message_type).unwrap();
        assert_eq!(preserved.len(), 1);
        assert_eq!(preserved[0].iei, 0x53);
        assert_eq!(&preserved[0].value[..], &[0xAA]);

        let drop = DecodeContext {
            unknown_ie_policy: UnknownIePolicy::Drop,
            ..DecodeContext::default()
        };
        let (_, dropped) = decode_optional_ies(unknown_type4_guess, drop, message_type).unwrap();
        assert!(dropped.is_empty());

        let reject = DecodeContext {
            unknown_ie_policy: UnknownIePolicy::Reject,
            ..DecodeContext::default()
        };
        let err = decode_optional_ies(unknown_type4_guess, reject, message_type).unwrap_err();
        assert!(matches!(
            err.code(),
            DecodeErrorCode::Structural {
                reason: "unknown optional IE"
            }
        ));

        let strict_preserve = DecodeContext {
            unknown_ie_policy: UnknownIePolicy::Preserve,
            validation_level: ValidationLevel::Strict,
            ..DecodeContext::default()
        };
        assert!(decode_optional_ies(unknown_type4_guess, strict_preserve, message_type).is_ok());
    }

    #[test]
    fn optional_ies_honor_duplicate_ie_policy() {
        let duplicate = &[0x2E, 0x01, 0xAA, 0x2E, 0x01, 0xBB];
        let message_type = MmMessageType::RegistrationRequest;

        let first = DecodeContext {
            duplicate_ie_policy: DuplicateIePolicy::First,
            ..DecodeContext::default()
        };
        let (_, first_ies) = decode_optional_ies(duplicate, first, message_type).unwrap();
        assert_eq!(first_ies.len(), 1);
        assert_eq!(&first_ies[0].value[..], &[0xAA]);

        let last = DecodeContext {
            duplicate_ie_policy: DuplicateIePolicy::Last,
            ..DecodeContext::default()
        };
        let (_, last_ies) = decode_optional_ies(duplicate, last, message_type).unwrap();
        assert_eq!(last_ies.len(), 1);
        assert_eq!(&last_ies[0].value[..], &[0xAA]);

        let reject = DecodeContext {
            duplicate_ie_policy: DuplicateIePolicy::Reject,
            ..DecodeContext::default()
        };
        let err = decode_optional_ies(duplicate, reject, message_type).unwrap_err();
        assert_eq!(err.code(), &DecodeErrorCode::DuplicateIe);
    }

    #[test]
    fn registration_request_minimal() {
        // 0x01 -> ngKSI=0, registration type=initial, FOR=0.
        // Mobile identity: LV-E length 7, SUCI type 1, SUPI format 0, PLMN
        // 0x02F839, routing indicator 0x21 0xF3, null scheme, pki 0, scheme
        // output 0x13 0x57.
        let body: &[u8] = &[
            0x01, // reg type + ngKSI
            0x00, 0x0A, // LV-E length
            0x01, 0x02, 0xF8, 0x39, 0x21, 0xF3, 0x00, 0x00, 0x13, 0x57,
        ];
        let (_, req) = RegistrationRequest::decode_body(body, DecodeContext::default()).unwrap();
        assert_eq!(req.registration_type, RegistrationType::InitialRegistration);
        assert!(!req.follow_on_request);
        assert_eq!(req.ng_ksi.value, 0);
        assert!(!req.ng_ksi.no_key_available);
        assert_eq!(
            req.mobile_identity.identity_type,
            crate::identity::IdentityType::Suci
        );
        assert!(req.optional_ies.is_empty());
        round_trip_body::<RegistrationRequest>(body);
    }

    #[test]
    fn registration_request_with_optional_ies() {
        // Minimal body plus a TLV IE (IEI 0x2E, length 2, value 0x80 0x00)
        // and a type-1 IE (IEI 0xB0).
        let body: &[u8] = &[
            0x01, 0x00, 0x0A, 0x01, 0x02, 0xF8, 0x39, 0x21, 0xF3, 0x00, 0x00, 0x13, 0x57, 0x2E,
            0x02, 0x80, 0x00, 0xB0,
        ];
        let (_, req) = RegistrationRequest::decode_body(body, DecodeContext::default()).unwrap();
        assert_eq!(req.optional_ies.len(), 2);
        assert_eq!(req.optional_ies[0].iei, 0x2E);
        assert_eq!(&req.optional_ies[0].value[..], &[0x80, 0x00]);
        assert_eq!(req.optional_ies[1].iei, 0xB0);
        round_trip_body::<RegistrationRequest>(body);
    }

    #[test]
    fn registration_request_debug_redacts_mobile_identity_and_raw_ies() {
        let body: &[u8] = &[
            0x01, 0x00, 0x0A, 0x01, 0x02, 0xF8, 0x39, 0x21, 0xF3, 0x00, 0x00, 0x13, 0x57, 0x2E,
            0x02, 0x80, 0x00,
        ];
        let (_, req) = RegistrationRequest::decode_body(body, DecodeContext::default()).unwrap();

        let rendered = format!("{req:?}");
        assert!(rendered.contains("scheme_output: <redacted>"));
        assert!(rendered.contains("mobile_identity_lv_len"));
        assert!(rendered.contains("optional_ies_len"));
        assert!(!rendered.contains("raw_mobile_identity_lv"));
        assert!(!rendered.contains("optional_ies:"));
        assert!(!rendered.contains("13, 57"));
        assert!(!rendered.contains("128"));
    }

    #[test]
    fn registration_accept_minimal() {
        let body: &[u8] = &[0x01, 0x01]; // LV length=1, value=1 (3GPP access)
        let (_, acc) = RegistrationAccept::decode_body(body, DecodeContext::default()).unwrap();
        assert_eq!(acc.registration_result, RegistrationResult::Access3gpp);
        assert_eq!(acc.registration_result_flags.raw_upper_bits, 0);
        assert!(!acc.registration_result_flags.sms_allowed);
        assert!(!acc.registration_result_flags.nssaa_to_be_performed);
        assert!(!acc.registration_result_flags.emergency_registered);
        assert!(acc.optional_ies.is_empty());
        round_trip_body::<RegistrationAccept>(body);
    }

    #[test]
    fn registration_accept_preserves_result_flag_bits_in_typed_view() {
        let body: &[u8] = &[0x01, 0x39]; // access=3GPP, flags bits 4/5/6 set.
        let (_, acc) = RegistrationAccept::decode_body(body, DecodeContext::default()).unwrap();

        assert_eq!(acc.registration_result, RegistrationResult::Access3gpp);
        assert_eq!(acc.registration_result_flags.raw_upper_bits, 0x38);
        assert!(acc.registration_result_flags.sms_allowed);
        assert!(acc.registration_result_flags.nssaa_to_be_performed);
        assert!(acc.registration_result_flags.emergency_registered);
        round_trip_body::<RegistrationAccept>(body);
    }

    #[test]
    fn registration_accept_with_guti() {
        // 5GS registration result + 5G-GUTI TLV-E (IEI 0x77, length 13, 13
        // content octets).
        let guti_content = &[
            0xF2u8, 0x02, 0xF8, 0x39, 0x11, 0x01, 0x41, 0xDE, 0xAD, 0xBE, 0xEF,
        ];
        let mut body = vec![0x01, 0x01];
        body.push(0x77);
        body.extend_from_slice(&(guti_content.len() as u16).to_be_bytes());
        body.extend_from_slice(guti_content);

        let (_, acc) = RegistrationAccept::decode_body(&body, DecodeContext::default()).unwrap();
        assert_eq!(acc.registration_result, RegistrationResult::Access3gpp);
        assert_eq!(acc.optional_ies.len(), 1);
        assert_eq!(acc.optional_ies[0].iei, 0x77);
        assert_eq!(&acc.optional_ies[0].value[..], guti_content);
        round_trip_body::<RegistrationAccept>(&body);
    }

    #[test]
    fn registration_request_truncated_identity_length_rejected() {
        let body: &[u8] = &[0x01, 0x00, 0x10, 0x01];
        assert!(RegistrationRequest::decode_body(body, DecodeContext::default()).is_err());
    }

    #[test]
    fn security_mode_command_round_trip() {
        let body: &[u8] = &[
            0x21, // NEA2 + NIA1
            0x00, // ngKSI
            0x02, 0x80, 0x00, // replayed UE security capability LV
            0xE0, // type-1 optional IE
        ];
        let (_, command) =
            SecurityModeCommand::decode_body(body, DecodeContext::default()).unwrap();
        assert_eq!(
            command.selected_algorithms.ciphering,
            NasCipheringAlgorithm::Nea2
        );
        assert_eq!(
            command.selected_algorithms.integrity,
            NasIntegrityAlgorithm::Nia1
        );
        assert_eq!(command.ng_ksi.value, 0);
        assert!(!command.ng_ksi.no_key_available);
        assert_eq!(&command.replayed_ue_security_capability[..], &[0x80, 0x00]);
        assert_eq!(command.optional_ies.len(), 1);
        assert_eq!(command.optional_ies[0].iei, 0xE0);
        round_trip_body::<SecurityModeCommand>(body);
    }

    #[test]
    fn security_mode_complete_round_trip() {
        let body: &[u8] = &[
            // IMEISV 1234567890123456: 12 total octets, Table 8.2.26.1.1.
            0x77, 0x00, 0x09, 0x15, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6,
        ];
        let (_, complete) =
            SecurityModeComplete::decode_body(body, DecodeContext::default()).unwrap();
        assert_eq!(complete.optional_ies.len(), 1);
        assert_eq!(complete.optional_ies[0].iei, 0x77);
        assert_eq!(
            &complete.optional_ies[0].value[..],
            &[0x15, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6]
        );
        round_trip_body::<SecurityModeComplete>(body);
    }

    #[test]
    fn security_mode_complete_short_imeisv_is_rejected_under_strict_validation() {
        for body in [
            &[0x77, 0x00, 0x02, 0x12, 0x34][..],
            &[0x77, 0x00, 0x01, 0xAA][..],
        ] {
            let err =
                SecurityModeComplete::decode_body(body, DecodeContext::conservative()).unwrap_err();
            assert_eq!(
                err,
                DecodeError::new(
                    DecodeErrorCode::InvalidLength {
                        reason: "optional IE length outside message bounds",
                    },
                    0,
                )
                .with_spec_ref(message_spec_ref("9.11.3.4"))
            );
        }
    }

    #[test]
    fn security_mode_complete_short_imeisv_is_framed_under_structural_validation() {
        for body in [
            &[0x77, 0x00, 0x02, 0x12, 0x34][..],
            &[0x77, 0x00, 0x01, 0xAA][..],
        ] {
            let (_, complete) =
                SecurityModeComplete::decode_body(body, DecodeContext::default()).unwrap();
            assert_eq!(complete.optional_ies.len(), 1);
            assert_eq!(complete.optional_ies[0].iei, 0x77);
            assert_eq!(&complete.optional_ies[0].value[..], &body[3..]);
            assert_eq!(&complete.optional_ies[0].raw[..], body);
            round_trip_body::<SecurityModeComplete>(body);
        }
    }

    #[test]
    fn security_mode_command_rejects_truncated_or_empty_capability() {
        for body in [
            &[][..],
            &[0x21][..],
            &[0x21, 0x00][..],
            &[0x21, 0x00, 0x00][..],
        ] {
            assert!(
                SecurityModeCommand::decode_body(body, DecodeContext::default()).is_err(),
                "body should reject: {body:02X?}"
            );
        }

        assert!(SecurityModeCommand::decode_body(
            &[0x21, 0x00, 0x02, 0x80],
            DecodeContext::default()
        )
        .is_err());
    }

    #[test]
    fn mm_body_dispatch_covers_first_cnf_messages() {
        let smc = decode_mm_message_body(
            MmMessageType::SecurityModeCommand as u8,
            &[0x21, 0x00, 0x02, 0x80, 0x00],
            DecodeContext::default(),
        )
        .unwrap();
        assert!(matches!(smc, MmMessageBody::SecurityModeCommand(_)));

        let complete = decode_mm_message_body(
            MmMessageType::SecurityModeComplete as u8,
            &[
                0x77, 0x00, 0x09, 0x15, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xF6,
            ],
            DecodeContext::default(),
        )
        .unwrap();
        assert!(matches!(complete, MmMessageBody::SecurityModeComplete(_)));

        let raw_cases = [
            (
                MmMessageType::RegistrationComplete as u8,
                "registration complete",
            ),
            (MmMessageType::UlNasTransport as u8, "uplink NAS transport"),
            (
                MmMessageType::DlNasTransport as u8,
                "downlink NAS transport",
            ),
        ];
        for (message_type, name) in raw_cases {
            let body =
                decode_mm_message_body(message_type, &[0xAA, 0xBB], DecodeContext::default())
                    .unwrap();
            let mut encoded = BytesMut::new();
            body.encode(&mut encoded, EncodeContext::default()).unwrap();
            assert_eq!(&encoded[..], &[0xAA, 0xBB], "{name}");
        }

        let unknown = decode_mm_message_body(0xFE, &[0x12], DecodeContext::default()).unwrap();
        assert!(matches!(unknown, MmMessageBody::Unknown(_)));
    }

    #[test]
    fn sm_body_dispatch_covers_first_cnf_messages() {
        let cases = [
            (
                SmMessageType::PduSessionEstablishmentRequest as u8,
                "establishment request",
            ),
            (
                SmMessageType::PduSessionEstablishmentAccept as u8,
                "establishment accept",
            ),
            (
                SmMessageType::PduSessionReleaseCommand as u8,
                "release command",
            ),
            (
                SmMessageType::PduSessionReleaseComplete as u8,
                "release complete",
            ),
            (SmMessageType::Status5gsm as u8, "status"),
        ];

        for (message_type, name) in cases {
            let body =
                decode_sm_message_body(message_type, &[0x01, 0x02], DecodeContext::default())
                    .unwrap();
            let mut encoded = BytesMut::new();
            body.encode(&mut encoded, EncodeContext::default()).unwrap();
            assert_eq!(&encoded[..], &[0x01, 0x02], "{name}");
        }

        let unknown = decode_sm_message_body(0xFE, &[0x12], DecodeContext::default()).unwrap();
        assert!(matches!(unknown, SmMessageBody::Unknown(_)));
    }
}
