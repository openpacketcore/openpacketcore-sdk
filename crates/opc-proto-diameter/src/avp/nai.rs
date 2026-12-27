//! Diameter `User-Name` AVP (`RFC 6733 §8.14`) and `RFC 7542` Network Access
//! Identifier (NAI) validation without SASLprep/stringprep mutation.
//!
//! RFC 7542 explicitly obsoletes RFC 4282 (including RFC 4282 §2.4's
//! stringprep/SASLprep mapping rules), prohibits AAA intermediaries from
//! modifying `User-Name` bytes (`RFC 7542 §3`: *"Intermediate nodes MUST NOT
//! modify the identifiers that they forward. The data as entered by the user
//! is inviolate"*), and requires AAA transports to carry non-NAI user
//! identifiers when needed (`RFC 7542 §1.3`, `§2.6.1`). Automatic SASLprep or
//! NFC rewriting inside a Diameter AVP parser would also break byte-exact
//! `EAP-Response/Identity` correlation (`RFC 4072`).
//!
//! Accordingly:
//! - [`UserNameAvp`] validates RFC 3629 UTF-8, non-emptiness, and rejection of
//!   NUL (`RFC 6733 §4.3.1`), ASCII C0/DEL, and Unicode C1 control characters
//!   (`RFC 5198 §2`, `RFC 7542 §2.1`) while preserving exact wire UTF-8 octets
//!   in redacted zeroize-on-drop [`Sensitive`] storage.
//! - [`NaiView`] and [`Rfc7542Nai`] validate the formal RFC 7542 §§2.1–2.2 and
//!   §3.3.1 ABNF (`utf8-username`, `@utf8-realm`, `utf8-username@utf8-realm`,
//!   and `!`-decorated routing prefixes) without mutating or normalizing the
//!   received bytes.
//!
//! @spec IETF RFC6733 4.3.1, 8.14
//! @spec IETF RFC7542 1.3, 1.4, 2.1, 2.2, 2.4, 2.6, 3, 3.3.1

use std::error::Error;
use std::fmt;

use bytes::BytesMut;
use opc_protocol::{
    BorrowDecode, DecodeContext, DecodeError, DecodeErrorCode, Encode, EncodeContext, EncodeError,
    SpecRef,
};

use crate::avp::dictionary::Sensitive;
use crate::{base, AvpHeader, Message, RawAvp, DIAMETER_HEADER_LEN};

/// Redaction-safe error categories for `User-Name` and RFC 7542 NAI validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NaiErrorCode {
    /// `User-Name` or NAI string is empty.
    Empty,
    /// Input contains C0 (`U+0000..=U+001F`), DEL (`U+007F`), or C1 (`U+0080..=U+009F`) control characters.
    ControlCharacter,
    /// NAI contains multiple unescaped `@` separators.
    MultipleAtSeparators,
    /// `utf8-username` violates RFC 7542 §2.2 `dot-string` (`1*utf8-atext` separated by single `.`).
    InvalidUsernameSyntax,
    /// `utf8-realm` violates RFC 7542 §2.2 (`1*(label ".") label` with valid `ldh-str` labels).
    InvalidRealmSyntax,
    /// Decorated NAI (`homerealm!user@otherrealm`, RFC 7542 §3.3.1) has an invalid home realm or target user.
    InvalidDecoratedPrefix,
}

impl NaiErrorCode {
    /// Stable value-free diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "nai_empty",
            Self::ControlCharacter => "nai_control_character",
            Self::MultipleAtSeparators => "nai_multiple_at_separators",
            Self::InvalidUsernameSyntax => "nai_invalid_username_syntax",
            Self::InvalidRealmSyntax => "nai_invalid_realm_syntax",
            Self::InvalidDecoratedPrefix => "nai_invalid_decorated_prefix",
        }
    }
}

/// Redaction-safe error returned by [`UserNameAvp`], [`NaiView`], and [`Rfc7542Nai`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NaiError {
    code: NaiErrorCode,
}

impl NaiError {
    pub(crate) const fn new(code: NaiErrorCode) -> Self {
        Self { code }
    }

    /// Return the stable error category.
    #[must_use]
    pub const fn code(self) -> NaiErrorCode {
        self.code
    }
}

impl fmt::Display for NaiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl Error for NaiError {}

/// Borrowed RFC 7542 §2.2 NAI decomposition (`utf8-username`, `@utf8-realm`, or `utf8-username@utf8-realm`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NaiView<'a> {
    raw: &'a str,
    username: Option<&'a str>,
    realm: Option<&'a str>,
}

impl<'a> NaiView<'a> {
    /// Validate `input` against the RFC 7542 §§2.1–2.2 ABNF without modifying bytes.
    pub fn parse(input: &'a str) -> Result<Self, NaiError> {
        if input.is_empty() {
            return Err(NaiError::new(NaiErrorCode::Empty));
        }
        if contains_prohibited_control_char(input) {
            return Err(NaiError::new(NaiErrorCode::ControlCharacter));
        }

        match input.split_once('@') {
            None => {
                if !is_valid_utf8_username(input) {
                    return Err(NaiError::new(NaiErrorCode::InvalidUsernameSyntax));
                }
                Ok(Self {
                    raw: input,
                    username: Some(input),
                    realm: None,
                })
            }
            Some((user, realm)) => {
                if realm.contains('@') {
                    return Err(NaiError::new(NaiErrorCode::MultipleAtSeparators));
                }
                let username = if user.is_empty() {
                    None
                } else {
                    if !is_valid_utf8_username(user) {
                        return Err(NaiError::new(NaiErrorCode::InvalidUsernameSyntax));
                    }
                    Some(user)
                };
                if !is_valid_utf8_realm(realm) {
                    return Err(NaiError::new(NaiErrorCode::InvalidRealmSyntax));
                }
                Ok(Self {
                    raw: input,
                    username,
                    realm: Some(realm),
                })
            }
        }
    }

    /// Return the exact unmodified NAI string slice.
    #[must_use]
    pub const fn as_str(&self) -> &'a str {
        self.raw
    }

    /// Return the `utf8-username` portion, or `None` for anonymous `@realm` NAIs (RFC 7542 §2.4).
    #[must_use]
    pub const fn username(&self) -> Option<&'a str> {
        self.username
    }

    /// Return the `utf8-realm` portion, if present.
    #[must_use]
    pub const fn realm(&self) -> Option<&'a str> {
        self.realm
    }

    /// Return true when the NAI omits `utf8-username` (`@utf8-realm` privacy form, RFC 7542 §2.4).
    #[must_use]
    pub const fn is_anonymous(&self) -> bool {
        self.username.is_none() && self.realm.is_some()
    }

    /// Validate RFC 7542 §3.3.1 `!`-decorated routing syntax (`homerealm!rest@otherrealm`),
    /// returning `Ok(Some((home_realm, inner_user)))` when `!` is present.
    pub fn validate_decorated_routing(&self) -> Result<Option<(&'a str, &'a str)>, NaiError> {
        let Some(username) = self.username else {
            return Ok(None);
        };
        let Some((first_home_realm, rest)) = username.split_once('!') else {
            return Ok(None);
        };
        if self.realm.is_none() || !is_valid_utf8_realm(first_home_realm) || rest.is_empty() {
            return Err(NaiError::new(NaiErrorCode::InvalidDecoratedPrefix));
        }
        // If chained `!` decorations exist (`r1!r2!user@r0`), every intermediate
        // segment before the final `!` must also be a valid `utf8-realm`, and the
        // trailing user segment must be a valid `utf8-username`.
        let mut remaining = rest;
        while let Some((intermediate_realm, tail)) = remaining.split_once('!') {
            if !is_valid_utf8_realm(intermediate_realm) || tail.is_empty() {
                return Err(NaiError::new(NaiErrorCode::InvalidDecoratedPrefix));
            }
            remaining = tail;
        }
        if !is_valid_utf8_username(remaining) {
            return Err(NaiError::new(NaiErrorCode::InvalidDecoratedPrefix));
        }
        Ok(Some((first_home_realm, rest)))
    }
}

impl fmt::Debug for NaiView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NaiView")
            .field("has_username", &self.username.is_some())
            .field("has_realm", &self.realm.is_some())
            .finish()
    }
}

/// Owned, zeroize-on-drop validated RFC 7542 NAI preserving exact wire UTF-8 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Rfc7542Nai(Sensitive<String>);

impl Rfc7542Nai {
    /// Validate an owned string against RFC 7542 §§2.1–2.2 without normalizing or rewriting it.
    pub fn try_new(value: impl Into<String>) -> Result<Self, NaiError> {
        let value = value.into();
        let _ = NaiView::parse(&value)?;
        Ok(Self(Sensitive::from(value)))
    }

    /// Borrow a decomposed [`NaiView`].
    #[must_use]
    pub fn view(&self) -> NaiView<'_> {
        // Safe because `Self::try_new` already validated `self.0`.
        NaiView::parse(self.0.as_ref()).unwrap_or(NaiView {
            raw: self.0.as_ref(),
            username: None,
            realm: None,
        })
    }

    /// Reveal the exact unmodified NAI string to an authorized consumer.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    /// Consume into redacted zeroize-on-drop [`Sensitive<String>`] storage.
    #[must_use]
    pub fn into_sensitive(self) -> Sensitive<String> {
        self.0
    }
}

impl fmt::Debug for Rfc7542Nai {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REDACTED")
    }
}

impl fmt::Display for Rfc7542Nai {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REDACTED")
    }
}

/// Redacted, zeroize-on-drop Diameter `User-Name` AVP (`Code 1`, `RFC 6733 §8.14`)
/// preserving exact wire UTF-8 octets without SASLprep mutation (`RFC 7542 §2.6, §3`).
#[derive(Clone, PartialEq, Eq)]
pub struct UserNameAvp(Sensitive<String>);

impl UserNameAvp {
    /// Validate a `User-Name` value (non-empty UTF-8 free of C0/DEL/C1 control characters)
    /// while preserving exact code points byte-for-byte.
    pub fn try_new(value: impl Into<String>) -> Result<Self, NaiError> {
        let value = value.into();
        if value.is_empty() {
            return Err(NaiError::new(NaiErrorCode::Empty));
        }
        if contains_prohibited_control_char(&value) {
            return Err(NaiError::new(NaiErrorCode::ControlCharacter));
        }
        Ok(Self(Sensitive::from(value)))
    }

    /// Decode a `User-Name` AVP (`Code 1`, IETF `V=0, M=1, P=0`) from a [`RawAvp`].
    pub fn decode_avp(avp: &RawAvp<'_>, offset: usize) -> Result<Self, DecodeError> {
        let spec = SpecRef::new("ietf", "RFC6733", "8.14");
        if avp.header.code != base::AVP_USER_NAME
            || avp.header.vendor_id.is_some()
            || !avp.header.flags.is_mandatory()
            || avp.header.flags.is_protected()
        {
            return Err(DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "User-Name AVP must use code 1 with IETF M=1, V=0, P=0 flags",
                },
                offset.saturating_add(4),
            )
            .with_spec_ref(spec));
        }

        let value_offset = offset.saturating_add(avp.header.header_len());
        let text = std::str::from_utf8(avp.value).map_err(|_| {
            DecodeError::new(
                DecodeErrorCode::Structural {
                    reason: "User-Name AVP value is not valid RFC 3629 UTF-8",
                },
                value_offset,
            )
            .with_spec_ref(spec)
        })?;

        Self::try_new(text.to_owned()).map_err(|err| {
            let reason = match err.code() {
                NaiErrorCode::Empty => "User-Name AVP value must not be empty",
                NaiErrorCode::ControlCharacter => {
                    "User-Name AVP value must not contain NUL, C0, DEL, or C1 control characters"
                }
                _ => "User-Name AVP value failed validation",
            };
            DecodeError::new(DecodeErrorCode::Structural { reason }, value_offset)
                .with_spec_ref(SpecRef::new("ietf", "RFC7542", "2.1"))
        })
    }

    /// Extract the optional singleton `User-Name` AVP (`Code 1`) from a Diameter [`Message`].
    pub fn extract_from_message(
        message: &Message<'_>,
        ctx: DecodeContext,
    ) -> Result<Option<Self>, DecodeError> {
        const fn spec_avp() -> SpecRef {
            SpecRef::new("ietf", "RFC6733", "4")
        }
        const fn spec_user() -> SpecRef {
            SpecRef::new("ietf", "RFC6733", "8.14")
        }

        let mut found: Option<Self> = None;
        let mut remaining = message.raw_avps;
        let mut relative_offset = 0usize;
        let mut count = 0usize;

        while !remaining.is_empty() {
            let offset = DIAMETER_HEADER_LEN
                .checked_add(relative_offset)
                .ok_or_else(|| {
                    DecodeError::new(DecodeErrorCode::LengthOverflow, DIAMETER_HEADER_LEN)
                        .with_spec_ref(spec_avp())
                })?;
            count = count.checked_add(1).ok_or_else(|| {
                DecodeError::new(DecodeErrorCode::LengthOverflow, offset).with_spec_ref(spec_avp())
            })?;
            if count > ctx.max_ies {
                return Err(DecodeError::new(DecodeErrorCode::IeCountExceeded, offset)
                    .with_spec_ref(spec_avp()));
            }

            let before = remaining.len();
            let (next, avp) = RawAvp::decode(remaining, ctx).map_err(|err| {
                let shifted =
                    DecodeError::new(err.code().clone(), err.offset().saturating_add(offset));
                match err.spec_ref().cloned() {
                    Some(s) => shifted.with_spec_ref(s),
                    None => shifted,
                }
            })?;
            let consumed = before - next.len();

            if avp.header.vendor_id.is_some_and(|v| v.get() == 0) {
                return Err(DecodeError::new(
                    DecodeErrorCode::Structural {
                        reason: "Diameter AVP Vendor-Id must not be zero when V bit is set",
                    },
                    offset,
                )
                .with_spec_ref(spec_avp()));
            }

            if avp.header.code == base::AVP_USER_NAME && avp.header.vendor_id.is_none() {
                if found.is_some() {
                    return Err(DecodeError::new(DecodeErrorCode::DuplicateIe, offset)
                        .with_spec_ref(spec_user()));
                }
                found = Some(Self::decode_avp(&avp, offset)?);
            }

            relative_offset = relative_offset.checked_add(consumed).ok_or_else(|| {
                DecodeError::new(DecodeErrorCode::LengthOverflow, offset).with_spec_ref(spec_avp())
            })?;
            remaining = next;
        }

        Ok(found)
    }

    /// Encode as a canonical RFC 6733 §8.14 `User-Name` AVP (`Code 1`, `V=0, M=1, P=0`).
    pub fn encode_avp(&self, dst: &mut BytesMut, ctx: EncodeContext) -> Result<(), EncodeError> {
        let raw = RawAvp {
            header: AvpHeader::ietf(base::AVP_USER_NAME, true),
            value: self.as_str().as_bytes(),
            padding: &[],
        };
        let canonical_ctx = EncodeContext {
            raw_preserving: false,
            ..ctx
        };
        raw.encode(dst, canonical_ctx)
    }

    /// Reveal the exact unmodified `User-Name` string to an authorized consumer.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    /// Parse this `User-Name` as a strict RFC 7542 §2.2 NAI without modifying bytes.
    pub fn as_nai(&self) -> Result<NaiView<'_>, NaiError> {
        NaiView::parse(self.0.as_ref())
    }

    /// Consume into redacted zeroize-on-drop [`Sensitive<String>`] storage.
    #[must_use]
    pub fn into_sensitive(self) -> Sensitive<String> {
        self.0
    }
}

impl fmt::Debug for UserNameAvp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REDACTED")
    }
}

impl fmt::Display for UserNameAvp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("REDACTED")
    }
}

fn contains_prohibited_control_char(value: &str) -> bool {
    value
        .chars()
        .any(|ch| matches!(ch, '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}'))
}

fn is_utf8_atext(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
            )
    } else {
        !matches!(ch, '\u{0080}'..='\u{009F}')
    }
}

fn is_utf8_rtext(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
    } else {
        !matches!(ch, '\u{0080}'..='\u{009F}')
    }
}

fn is_valid_utf8_username(username: &str) -> bool {
    !username.is_empty()
        && username
            .split('.')
            .all(|segment| !segment.is_empty() && segment.chars().all(is_utf8_atext))
}

fn is_valid_utf8_realm(realm: &str) -> bool {
    if realm.is_empty() {
        return false;
    }
    let mut label_count = 0usize;
    for label in realm.split('.') {
        let mut chars = label.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        if !is_utf8_rtext(first) {
            return false;
        }
        let mut last = first;
        for ch in chars {
            if !(is_utf8_rtext(ch) || ch == '-') {
                return false;
            }
            last = ch;
        }
        if !is_utf8_rtext(last) {
            return false;
        }
        label_count += 1;
    }
    // RFC 7542 §2.2 & §3: `utf8-realm = 1*( label "." ) label` forbids single-label realms.
    label_count >= 2
}
