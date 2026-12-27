//! 3GPP `3GPP-TWAN-Identifier` (`TWAN-Identifier`, AVP Code 29, Vendor-Id 10415)
//! binary `OctetString` codec with strict SSID (`1..=32`) and 6-octet BSSID bounds.
//!
//! Note on 3GPP WLAN location specifications:
//! - On SWm (`3GPP TS 29.273 §5.2.3.22` & `§5.2.3.24`; note `§5.2.3.8` is `AMBR`),
//!   WLAN access location is carried in `Access-Network-Info` (`AVP 1526`) using
//!   `SSID` (`AVP 1524`, `UTF8String` `1..=32` octets) and `BSSID` (`AVP 2716`,
//!   `TS 32.299 §7.2.30A`, 17-octet canonical MAC `UTF8String`).
//! - On Gi/SGi, Gx, and Rf (`3GPP TS 29.061 §16.4.7.2`, `TS 29.212`, `TS 32.299`),
//!   `3GPP-TWAN-Identifier` (`AVP 29`, Vendor-Id `10415`, `OctetString`) carries
//!   the binary `3GPP TS 29.274 §8.100` `TWAN Identifier` payload starting at
//!   the flags byte (`flags` + `SSID Length` `1..=32` + `SSID` + optional
//!   6-octet `BSSID` + optional `Civic` / `PLMN-Id` / `Operator-Name` /
//!   `Logical-Access-ID`).
//!
//! @spec 3GPP TS29061 16.4.7.2
//! @spec 3GPP TS29274 8.100
//! @spec 3GPP TS29212 5.3

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, BytesMut};
use opc_protocol::{
    DecodeContext, DecodeError, DecodeErrorCode, Encode, EncodeContext, EncodeError,
    EncodeErrorCode, SpecRef, ValidationLevel,
};

use crate::{AvpCode, AvpHeader, RawAvp, VendorId};

/// 3GPP `3GPP-TWAN-Identifier` AVP code (3GPP TS 29.061 §16.4.7.2).
pub const AVP_3GPP_TWAN_IDENTIFIER: AvpCode = AvpCode::new(29);
/// 3GPP Vendor-Id (`10415`).
pub const VENDOR_ID_3GPP: VendorId = VendorId::new(10_415);

/// `BSSIDI` presence bit (`bit 1`, `0x01`): 6-octet BSSID follows SSID.
pub const TWAN_FLAG_BSSIDI: u8 = 0x01;
/// `CAI` presence bit (`bit 2`, `0x02`): length-prefixed Civic Address follows.
pub const TWAN_FLAG_CAI: u8 = 0x02;
/// `PLMNI` presence bit (`bit 3`, `0x04`): 3-octet BCD TWAN PLMN-Id follows.
pub const TWAN_FLAG_PLMNI: u8 = 0x04;
/// `OPNAI` presence bit (`bit 4`, `0x08`): length-prefixed TWAN Operator-Name follows.
pub const TWAN_FLAG_OPNAI: u8 = 0x08;
/// `LAII` presence bit (`bit 5`, `0x10`): Relay Identity + Circuit-ID follows.
pub const TWAN_FLAG_LAII: u8 = 0x10;
/// Mask of Release 18 defined TWAN Identifier presence flags.
pub const TWAN_KNOWN_FLAGS_MASK: u8 = 0x1F;

/// Minimum IEEE 802.11 / 3GPP TWAN SSID octet length.
pub const MIN_TWAN_SSID_LEN: usize = 1;
/// Maximum IEEE 802.11 / 3GPP TWAN SSID octet length.
pub const MAX_TWAN_SSID_LEN: usize = 32;
/// Exact IEEE 802.11 BSSID octet length in `TWAN-Identifier`.
pub const TWAN_BSSID_LEN: usize = 6;
/// Exact BCD PLMN-Id octet length in `TWAN-Identifier`.
pub const TWAN_PLMN_LEN: usize = 3;
const MAX_SUBFIELD_LEN: usize = 255;

/// Redaction-safe validation failure codes for [`TwanIdentifierAvp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TwanIdentifierAvpErrorCode {
    /// SSID is empty (`0` octets).
    EmptySsid,
    /// SSID exceeds `32` octets.
    SsidTooLong,
    /// BSSID is invalid.
    InvalidBssid,
    /// Civic Address exceeds 255 octets.
    CivicAddressTooLong,
    /// BCD PLMN-Id contains invalid digits.
    InvalidPlmn,
    /// Operator-Name is empty or exceeds 255 octets.
    InvalidOperatorName,
    /// Both `PLMNI` and `OPNAI` were set simultaneously.
    ConflictingOperatorIdentifiers,
    /// Relay Identity FQDN or IP address is malformed.
    InvalidRelayIdentity,
    /// Circuit-ID exceeds 255 octets.
    CircuitIdTooLong,
}

impl TwanIdentifierAvpErrorCode {
    /// Stable value-free diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmptySsid => "twan_identifier_empty_ssid",
            Self::SsidTooLong => "twan_identifier_ssid_too_long",
            Self::InvalidBssid => "twan_identifier_invalid_bssid",
            Self::CivicAddressTooLong => "twan_identifier_civic_address_too_long",
            Self::InvalidPlmn => "twan_identifier_invalid_plmn",
            Self::InvalidOperatorName => "twan_identifier_invalid_operator_name",
            Self::ConflictingOperatorIdentifiers => "twan_identifier_conflicting_operator_ids",
            Self::InvalidRelayIdentity => "twan_identifier_invalid_relay_identity",
            Self::CircuitIdTooLong => "twan_identifier_circuit_id_too_long",
        }
    }
}

/// Redaction-safe construction error for [`TwanIdentifierAvp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TwanIdentifierAvpError {
    code: TwanIdentifierAvpErrorCode,
}

impl TwanIdentifierAvpError {
    pub(crate) const fn new(code: TwanIdentifierAvpErrorCode) -> Self {
        Self { code }
    }

    /// Return the stable failure category.
    #[must_use]
    pub const fn code(self) -> TwanIdentifierAvpErrorCode {
        self.code
    }
}

impl fmt::Display for TwanIdentifierAvpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl Error for TwanIdentifierAvpError {}

/// Validated 3-octet BCD-encoded 3GPP PLMN-Id inside `TWAN-Identifier`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TwanPlmnId([u8; TWAN_PLMN_LEN]);

impl TwanPlmnId {
    /// Validate a 3-octet 3GPP BCD PLMN-Id (TS 29.274 §8.100).
    pub fn try_from_bcd(octets: [u8; TWAN_PLMN_LEN]) -> Result<Self, TwanIdentifierAvpError> {
        let mcc1 = octets[0] & 0x0f;
        let mcc2 = octets[0] >> 4;
        let mcc3 = octets[1] & 0x0f;
        let mnc3 = octets[1] >> 4;
        let mnc1 = octets[2] & 0x0f;
        let mnc2 = octets[2] >> 4;

        let valid_decimal = mcc1 <= 9
            && mcc2 <= 9
            && mcc3 <= 9
            && mnc1 <= 9
            && mnc2 <= 9
            && (mnc3 <= 9 || mnc3 == 0x0f);
        if !valid_decimal {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::InvalidPlmn,
            ));
        }
        Ok(Self(octets))
    }

    /// Return the 3 BCD octets.
    #[must_use]
    pub const fn bcd_octets(self) -> [u8; TWAN_PLMN_LEN] {
        self.0
    }
}

impl fmt::Debug for TwanPlmnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TwanPlmnId(<redacted>)")
    }
}

/// Relay identity carried inside `TWAN-Identifier` Logical Access ID.
#[derive(Clone, PartialEq, Eq)]
pub enum TwanRelayIdentity {
    /// Type `0`: IPv4 (4 octets) or IPv6 (16 octets) address.
    IpAddress(IpAddr),
    /// Type `1`: DNS label-encoded FQDN without trailing root zero octet.
    Fqdn(Vec<u8>),
}

impl TwanRelayIdentity {
    fn validate(&self) -> Result<(), TwanIdentifierAvpError> {
        match self {
            Self::IpAddress(_) => Ok(()),
            Self::Fqdn(bytes) => {
                if !is_valid_dns_labels_without_root(bytes) {
                    return Err(TwanIdentifierAvpError::new(
                        TwanIdentifierAvpErrorCode::InvalidRelayIdentity,
                    ));
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for TwanRelayIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IpAddress(IpAddr::V4(_)) => f.write_str("TwanRelayIdentity::Ipv4(<redacted>)"),
            Self::IpAddress(IpAddr::V6(_)) => f.write_str("TwanRelayIdentity::Ipv6(<redacted>)"),
            Self::Fqdn(_) => f.write_str("TwanRelayIdentity::Fqdn(<redacted>)"),
        }
    }
}

/// Logical Access ID (`Relay Identity` + `Circuit-ID`) in `TWAN-Identifier`.
#[derive(Clone, PartialEq, Eq)]
pub struct TwanLogicalAccessId {
    relay_identity: TwanRelayIdentity,
    circuit_id: Vec<u8>,
}

impl TwanLogicalAccessId {
    /// Validate and construct a Logical Access ID.
    pub fn try_new(
        relay_identity: TwanRelayIdentity,
        circuit_id: Vec<u8>,
    ) -> Result<Self, TwanIdentifierAvpError> {
        relay_identity.validate()?;
        if circuit_id.len() > MAX_SUBFIELD_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::CircuitIdTooLong,
            ));
        }
        Ok(Self {
            relay_identity,
            circuit_id,
        })
    }

    /// Borrow the relay identity.
    #[must_use]
    pub const fn relay_identity(&self) -> &TwanRelayIdentity {
        &self.relay_identity
    }

    /// Borrow the circuit ID bytes.
    #[must_use]
    pub fn circuit_id(&self) -> &[u8] {
        &self.circuit_id
    }
}

impl fmt::Debug for TwanLogicalAccessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwanLogicalAccessId")
            .field("relay_identity", &self.relay_identity)
            .field("circuit_id_len", &self.circuit_id.len())
            .finish()
    }
}

/// Typed, redaction-safe 3GPP `3GPP-TWAN-Identifier` (`AVP 29`, Vendor `10415`).
#[derive(Clone, PartialEq, Eq)]
pub struct TwanIdentifierAvp {
    ssid: Vec<u8>,
    bssid: Option<[u8; TWAN_BSSID_LEN]>,
    civic_address: Option<Vec<u8>>,
    plmn: Option<TwanPlmnId>,
    operator_name: Option<Vec<u8>>,
    logical_access_id: Option<TwanLogicalAccessId>,
}

impl TwanIdentifierAvp {
    /// Construct a `TWAN-Identifier` with a validated `1..=32`-octet SSID.
    pub fn try_new(ssid: impl Into<Vec<u8>>) -> Result<Self, TwanIdentifierAvpError> {
        let ssid = ssid.into();
        if ssid.len() < MIN_TWAN_SSID_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::EmptySsid,
            ));
        }
        if ssid.len() > MAX_TWAN_SSID_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::SsidTooLong,
            ));
        }
        Ok(Self {
            ssid,
            bssid: None,
            civic_address: None,
            plmn: None,
            operator_name: None,
            logical_access_id: None,
        })
    }

    /// Attach a 6-octet IEEE 802.11 BSSID.
    #[must_use]
    pub fn with_bssid(mut self, bssid: [u8; TWAN_BSSID_LEN]) -> Self {
        self.bssid = Some(bssid);
        self
    }

    /// Attach an RFC 4776 civic address payload (`0..=255` octets).
    pub fn with_civic_address(
        mut self,
        civic_address: Vec<u8>,
    ) -> Result<Self, TwanIdentifierAvpError> {
        if civic_address.len() > MAX_SUBFIELD_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::CivicAddressTooLong,
            ));
        }
        self.civic_address = Some(civic_address);
        Ok(self)
    }

    /// Attach a 3-octet BCD TWAN PLMN-Id (mutually exclusive with `operator_name`).
    pub fn with_plmn(mut self, plmn: TwanPlmnId) -> Result<Self, TwanIdentifierAvpError> {
        if self.operator_name.is_some() {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::ConflictingOperatorIdentifiers,
            ));
        }
        self.plmn = Some(plmn);
        Ok(self)
    }

    /// Attach a non-empty TWAN Operator-Name (`1..=255` octets, mutually exclusive with `plmn`).
    pub fn with_operator_name(
        mut self,
        operator_name: Vec<u8>,
    ) -> Result<Self, TwanIdentifierAvpError> {
        if self.plmn.is_some() {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::ConflictingOperatorIdentifiers,
            ));
        }
        if operator_name.is_empty() || operator_name.len() > MAX_SUBFIELD_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::InvalidOperatorName,
            ));
        }
        self.operator_name = Some(operator_name);
        Ok(self)
    }

    /// Attach a Logical Access ID (`LAII`).
    #[must_use]
    pub fn with_logical_access_id(mut self, lai: TwanLogicalAccessId) -> Self {
        self.logical_access_id = Some(lai);
        self
    }

    fn validate(&self) -> Result<(), TwanIdentifierAvpError> {
        if self.ssid.len() < MIN_TWAN_SSID_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::EmptySsid,
            ));
        }
        if self.ssid.len() > MAX_TWAN_SSID_LEN {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::SsidTooLong,
            ));
        }
        if self.plmn.is_some() && self.operator_name.is_some() {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::ConflictingOperatorIdentifiers,
            ));
        }
        if self
            .civic_address
            .as_ref()
            .is_some_and(|c| c.len() > MAX_SUBFIELD_LEN)
        {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::CivicAddressTooLong,
            ));
        }
        if self
            .operator_name
            .as_ref()
            .is_some_and(|o| o.is_empty() || o.len() > MAX_SUBFIELD_LEN)
        {
            return Err(TwanIdentifierAvpError::new(
                TwanIdentifierAvpErrorCode::InvalidOperatorName,
            ));
        }
        if let Some(lai) = &self.logical_access_id {
            lai.relay_identity.validate()?;
            if lai.circuit_id.len() > MAX_SUBFIELD_LEN {
                return Err(TwanIdentifierAvpError::new(
                    TwanIdentifierAvpErrorCode::CircuitIdTooLong,
                ));
            }
        }
        Ok(())
    }

    /// Decode a `3GPP-TWAN-Identifier` (`Code 29`, `Vendor-Id 10415`) from a `RawAvp`.
    pub fn decode_avp(avp: &RawAvp<'_>, ctx: DecodeContext) -> Result<Self, DecodeError> {
        let spec_avp = SpecRef::new("3gpp", "TS29061", "16.4.7.2");
        if avp.header.code != AVP_3GPP_TWAN_IDENTIFIER {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "AVP code does not match 3GPP-TWAN-Identifier (29)",
                },
                0,
            )
            .with_spec_ref(spec_avp));
        }
        if avp.header.vendor_id != Some(VENDOR_ID_3GPP) || avp.header.flags.is_protected() {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "3GPP-TWAN-Identifier must use Vendor-Id 10415 (3GPP) with P=0",
                },
                4,
            )
            .with_spec_ref(spec_avp));
        }
        Self::decode_payload(avp.value, ctx, avp.header.header_len())
    }

    /// Decode a raw `TWAN-Identifier` value payload (starting at the flags octet).
    pub fn decode_payload(
        payload: &[u8],
        ctx: DecodeContext,
        base_offset: usize,
    ) -> Result<Self, DecodeError> {
        if payload.len() < 2 {
            return Err(DecodeError::new(
                DecodeErrorCode::InvalidLength {
                    reason: "TWAN-Identifier payload must contain flags and SSID length octets",
                },
                base_offset,
            )
            .with_spec_ref(twan_spec()));
        }

        let raw_flags = payload[0];
        let spare_bits = raw_flags & !TWAN_KNOWN_FLAGS_MASK;
        if ctx.validation_level == ValidationLevel::Strict && spare_bits != 0 {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "TWAN-Identifier contains non-zero spare flag bits in strict mode",
                },
                base_offset,
            )
            .with_spec_ref(twan_spec()));
        }

        let flags = raw_flags & TWAN_KNOWN_FLAGS_MASK;
        if (flags & TWAN_FLAG_PLMNI != 0) && (flags & TWAN_FLAG_OPNAI != 0) {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "TWAN-Identifier PLMNI and OPNAI flags are mutually exclusive",
                },
                base_offset,
            )
            .with_spec_ref(twan_spec()));
        }

        let ssid_len = usize::from(payload[1]);
        let ssid_len_offset = base_offset.saturating_add(1);
        if !(MIN_TWAN_SSID_LEN..=MAX_TWAN_SSID_LEN).contains(&ssid_len) {
            return Err(DecodeError::new(
                DecodeErrorCode::InvalidLength {
                    reason: "TWAN-Identifier SSID length must be between 1 and 32 octets",
                },
                ssid_len_offset,
            )
            .with_spec_ref(twan_spec()));
        }

        let mut cursor = 2usize;
        let ssid = take_slice(
            payload,
            &mut cursor,
            ssid_len,
            base_offset,
            "TWAN-Identifier SSID truncated before declared SSID length",
        )?
        .to_vec();

        let bssid = if flags & TWAN_FLAG_BSSIDI != 0 {
            let bytes = take_slice(
                payload,
                &mut cursor,
                TWAN_BSSID_LEN,
                base_offset,
                "TWAN-Identifier BSSID must be exactly 6 octets when BSSIDI is set",
            )?;
            let mut arr = [0u8; TWAN_BSSID_LEN];
            arr.copy_from_slice(bytes);
            Some(arr)
        } else {
            None
        };

        let civic_address = if flags & TWAN_FLAG_CAI != 0 {
            let len = usize::from(take_u8(
                payload,
                &mut cursor,
                base_offset,
                "TWAN-Identifier Civic Address length octet missing",
            )?);
            let bytes = take_slice(
                payload,
                &mut cursor,
                len,
                base_offset,
                "TWAN-Identifier Civic Address truncated",
            )?;
            Some(bytes.to_vec())
        } else {
            None
        };

        let plmn = if flags & TWAN_FLAG_PLMNI != 0 {
            let plmn_offset = base_offset.saturating_add(cursor);
            let bytes = take_slice(
                payload,
                &mut cursor,
                TWAN_PLMN_LEN,
                base_offset,
                "TWAN-Identifier PLMN-Id must be 3 octets when PLMNI is set",
            )?;
            let octets = [bytes[0], bytes[1], bytes[2]];
            let parsed_plmn = TwanPlmnId::try_from_bcd(octets).map_err(|_| {
                DecodeError::new(
                    DecodeErrorCode::Structural {
                        reason: "TWAN-Identifier PLMN-Id contains invalid BCD digits",
                    },
                    plmn_offset,
                )
                .with_spec_ref(twan_spec())
            })?;
            Some(parsed_plmn)
        } else {
            None
        };

        let operator_name = if flags & TWAN_FLAG_OPNAI != 0 {
            let len_offset = base_offset.saturating_add(cursor);
            let len = usize::from(take_u8(
                payload,
                &mut cursor,
                base_offset,
                "TWAN-Identifier Operator-Name length octet missing",
            )?);
            if len == 0 {
                return Err(DecodeError::new(
                    DecodeErrorCode::InvalidLength {
                        reason: "TWAN-Identifier Operator-Name must not be empty when OPNAI is set",
                    },
                    len_offset,
                )
                .with_spec_ref(twan_spec()));
            }
            let bytes = take_slice(
                payload,
                &mut cursor,
                len,
                base_offset,
                "TWAN-Identifier Operator-Name truncated",
            )?;
            Some(bytes.to_vec())
        } else {
            None
        };

        let logical_access_id = if flags & TWAN_FLAG_LAII != 0 {
            let relay_type_offset = base_offset.saturating_add(cursor);
            let relay_type = take_u8(
                payload,
                &mut cursor,
                base_offset,
                "TWAN-Identifier Relay Identity Type missing",
            )?;
            let relay_len_offset = base_offset.saturating_add(cursor);
            let relay_len = usize::from(take_u8(
                payload,
                &mut cursor,
                base_offset,
                "TWAN-Identifier Relay Identity length missing",
            )?);
            let relay_offset = base_offset.saturating_add(cursor);
            let relay_bytes = take_slice(
                payload,
                &mut cursor,
                relay_len,
                base_offset,
                "TWAN-Identifier Relay Identity truncated",
            )?;
            let relay_identity = match relay_type {
                0 => match relay_bytes {
                    [a, b, c, d] => {
                        TwanRelayIdentity::IpAddress(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)))
                    }
                    bytes if bytes.len() == 16 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(bytes);
                        TwanRelayIdentity::IpAddress(IpAddr::V6(Ipv6Addr::from(octets)))
                    }
                    _ => {
                        return Err(DecodeError::new(
                            DecodeErrorCode::InvalidLength {
                                reason:
                                    "TWAN-Identifier IP Relay Identity must be 4 (IPv4) or 16 (IPv6) octets",
                            },
                            relay_len_offset,
                        )
                        .with_spec_ref(twan_spec()));
                    }
                },
                1 => {
                    if !is_valid_dns_labels_without_root(relay_bytes) {
                        return Err(DecodeError::new(
                            DecodeErrorCode::Structural {
                                reason:
                                    "TWAN-Identifier Relay FQDN is not a valid DNS label sequence",
                            },
                            relay_offset,
                        )
                        .with_spec_ref(twan_spec()));
                    }
                    TwanRelayIdentity::Fqdn(relay_bytes.to_vec())
                }
                other => {
                    return Err(DecodeError::new(
                        DecodeErrorCode::InvalidEnumValue {
                            field: "TWAN Relay Identity Type",
                            value: u64::from(other),
                        },
                        relay_type_offset,
                    )
                    .with_spec_ref(twan_spec()));
                }
            };

            let circuit_len = usize::from(take_u8(
                payload,
                &mut cursor,
                base_offset,
                "TWAN-Identifier Circuit-ID length missing",
            )?);
            let circuit_id = take_slice(
                payload,
                &mut cursor,
                circuit_len,
                base_offset,
                "TWAN-Identifier Circuit-ID truncated",
            )?
            .to_vec();

            Some(TwanLogicalAccessId {
                relay_identity,
                circuit_id,
            })
        } else {
            None
        };

        // When no future-release spare flag bit is set, every octet in the
        // AVP payload must have been accounted for by the declared fields.
        if cursor < payload.len() && spare_bits == 0 {
            return Err(DecodeError::new(
                DecodeErrorCode::InvalidLength {
                    reason:
                        "TWAN-Identifier contains unexpected trailing octets beyond declared fields",
                },
                base_offset.saturating_add(cursor),
            )
            .with_spec_ref(twan_spec()));
        }

        let decoded = Self {
            ssid,
            bssid,
            civic_address,
            plmn,
            operator_name,
            logical_access_id,
        };
        decoded.validate().map_err(|_| {
            DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "TWAN-Identifier failed structural validation",
                },
                base_offset,
            )
            .with_spec_ref(twan_spec())
        })?;
        Ok(decoded)
    }

    /// Encode as a full `3GPP-TWAN-Identifier` Diameter AVP (`Code 29`, `Vendor-Id 10415`).
    pub fn encode_avp(
        &self,
        dst: &mut BytesMut,
        mandatory: bool,
        ctx: EncodeContext,
    ) -> Result<(), EncodeError> {
        let mut payload = BytesMut::new();
        self.encode_payload(&mut payload)?;
        let raw = RawAvp {
            header: AvpHeader::vendor(AVP_3GPP_TWAN_IDENTIFIER, VENDOR_ID_3GPP, mandatory),
            value: &payload,
            padding: &[],
        };
        let canonical_ctx = EncodeContext {
            raw_preserving: false,
            ..ctx
        };
        raw.encode(dst, canonical_ctx)
    }

    /// Encode only the `TWAN-Identifier` OctetString value payload.
    pub fn encode_payload(&self, dst: &mut BytesMut) -> Result<(), EncodeError> {
        self.validate().map_err(|_| {
            EncodeError::new(EncodeErrorCode::Structural {
                reason: "TWAN-Identifier failed validation before encoding",
            })
            .with_spec_ref(twan_spec())
        })?;

        let mut flags = 0u8;
        if self.bssid.is_some() {
            flags |= TWAN_FLAG_BSSIDI;
        }
        if self.civic_address.is_some() {
            flags |= TWAN_FLAG_CAI;
        }
        if self.plmn.is_some() {
            flags |= TWAN_FLAG_PLMNI;
        }
        if self.operator_name.is_some() {
            flags |= TWAN_FLAG_OPNAI;
        }
        if self.logical_access_id.is_some() {
            flags |= TWAN_FLAG_LAII;
        }

        dst.put_u8(flags);
        put_u8_len(self.ssid.len(), dst)?;
        dst.put_slice(&self.ssid);

        if let Some(bssid) = self.bssid {
            dst.put_slice(&bssid);
        }
        if let Some(civic) = &self.civic_address {
            put_u8_len(civic.len(), dst)?;
            dst.put_slice(civic);
        }
        if let Some(plmn) = self.plmn {
            dst.put_slice(&plmn.bcd_octets());
        }
        if let Some(op) = &self.operator_name {
            put_u8_len(op.len(), dst)?;
            dst.put_slice(op);
        }
        if let Some(lai) = &self.logical_access_id {
            match &lai.relay_identity {
                TwanRelayIdentity::IpAddress(IpAddr::V4(v4)) => {
                    dst.put_u8(0);
                    dst.put_u8(4);
                    dst.put_slice(&v4.octets());
                }
                TwanRelayIdentity::IpAddress(IpAddr::V6(v6)) => {
                    dst.put_u8(0);
                    dst.put_u8(16);
                    dst.put_slice(&v6.octets());
                }
                TwanRelayIdentity::Fqdn(fqdn) => {
                    dst.put_u8(1);
                    put_u8_len(fqdn.len(), dst)?;
                    dst.put_slice(fqdn);
                }
            }
            put_u8_len(lai.circuit_id.len(), dst)?;
            dst.put_slice(&lai.circuit_id);
        }
        Ok(())
    }

    /// Reveal the `1..=32` SSID octets.
    #[must_use]
    pub fn ssid(&self) -> &[u8] {
        &self.ssid
    }

    /// Return the optional 6-octet BSSID.
    #[must_use]
    pub const fn bssid(&self) -> Option<[u8; TWAN_BSSID_LEN]> {
        self.bssid
    }

    /// Borrow the optional Civic Address octets.
    #[must_use]
    pub fn civic_address(&self) -> Option<&[u8]> {
        self.civic_address.as_deref()
    }

    /// Return the optional 3-octet BCD PLMN-Id.
    #[must_use]
    pub const fn plmn(&self) -> Option<TwanPlmnId> {
        self.plmn
    }

    /// Borrow the optional TWAN Operator-Name octets.
    #[must_use]
    pub fn operator_name(&self) -> Option<&[u8]> {
        self.operator_name.as_deref()
    }

    /// Borrow the optional Logical Access ID.
    #[must_use]
    pub const fn logical_access_id(&self) -> Option<&TwanLogicalAccessId> {
        self.logical_access_id.as_ref()
    }
}

impl fmt::Debug for TwanIdentifierAvp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TwanIdentifierAvp")
            .field("ssid_len", &self.ssid.len())
            .field("bssid_present", &self.bssid.is_some())
            .field("civic_address_present", &self.civic_address.is_some())
            .field("plmn_present", &self.plmn.is_some())
            .field("operator_name_present", &self.operator_name.is_some())
            .field(
                "logical_access_id_present",
                &self.logical_access_id.is_some(),
            )
            .finish()
    }
}

const fn twan_spec() -> SpecRef {
    SpecRef::new("3gpp", "TS29274", "8.100")
}

fn take_u8(
    payload: &[u8],
    cursor: &mut usize,
    base_offset: usize,
    reason: &'static str,
) -> Result<u8, DecodeError> {
    let offset = base_offset.saturating_add(*cursor);
    let byte = *payload.get(*cursor).ok_or_else(|| {
        DecodeError::new(DecodeErrorCode::InvalidLength { reason }, offset)
            .with_spec_ref(twan_spec())
    })?;
    *cursor += 1;
    Ok(byte)
}

fn take_slice<'a>(
    payload: &'a [u8],
    cursor: &mut usize,
    len: usize,
    base_offset: usize,
    reason: &'static str,
) -> Result<&'a [u8], DecodeError> {
    let offset = base_offset.saturating_add(*cursor);
    let end = cursor.checked_add(len).ok_or_else(|| {
        DecodeError::new(DecodeErrorCode::LengthOverflow, offset).with_spec_ref(twan_spec())
    })?;
    let slice = payload.get(*cursor..end).ok_or_else(|| {
        DecodeError::new(DecodeErrorCode::InvalidLength { reason }, offset)
            .with_spec_ref(twan_spec())
    })?;
    *cursor = end;
    Ok(slice)
}

fn put_u8_len(len: usize, dst: &mut BytesMut) -> Result<(), EncodeError> {
    let byte =
        u8::try_from(len).map_err(|_| EncodeError::length_overflow().with_spec_ref(twan_spec()))?;
    dst.put_u8(byte);
    Ok(())
}

fn is_valid_dns_labels_without_root(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_SUBFIELD_LEN {
        return false;
    }
    let mut cursor = 0usize;
    let mut total_wire_chars = 0usize;
    while cursor < bytes.len() {
        let label_len = usize::from(bytes[cursor]);
        cursor += 1;
        if label_len == 0 || label_len > 63 {
            return false;
        }
        let Some(label) = bytes.get(cursor..cursor + label_len) else {
            return false;
        };
        if !label.first().is_some_and(u8::is_ascii_alphanumeric)
            || !label.last().is_some_and(u8::is_ascii_alphanumeric)
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        total_wire_chars = total_wire_chars.saturating_add(label_len + 1);
        if total_wire_chars > 254 {
            return false;
        }
        cursor += label_len;
    }
    true
}
