//! Sans-IO RFC 6733 Diameter redirect cache (`DIAMETER_REDIRECT_INDICATION`,
//! `Redirect-Host`, `Redirect-Host-Usage`, and `Redirect-Max-Cache-Time`).
//!
//! Note on RFC 6733 section numbering:
//! - RFC 6733 §6.1.7 specifies Predictive Loop Avoidance (`Route-Record` /
//!   peer-table loop checks), while §6.1.8 specifies Redirecting Requests
//!   (`DIAMETER_REDIRECT_INDICATION` = `3006` with header `'E'` bit set) and
//!   §§6.12–6.14 specify `Redirect-Host`, `Redirect-Host-Usage`, and
//!   `Redirect-Max-Cache-Time`.
//!
//! @spec IETF RFC6733 4.3.1, 6.1.7, 6.1.8, 6.12, 6.13, 6.14, 7.1.3

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::time::{Duration, Instant};

use opc_protocol::{BorrowDecode, DecodeContext};

use crate::avp::dictionary::{Redacted, Sensitive};
use crate::{base, ApplicationId, Message, RawAvp};

/// Default maximum number of cached redirect routes.
pub const DEFAULT_MAX_REDIRECT_CACHE_ENTRIES: usize = 1_024;
/// Hard defensive ceiling on cached redirect routes.
pub const MAX_REDIRECT_CACHE_ENTRIES_LIMIT: usize = 65_536;
/// Maximum `Redirect-Host` AVPs accepted in a single redirect answer.
pub const MAX_REDIRECT_HOSTS: usize = 128;
/// Maximum `Route-Record` AVPs extracted from a single request.
pub const MAX_ROUTE_RECORDS: usize = 128;

/// RFC 6733 §6.13 `Redirect-Host-Usage` cache scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RedirectHostUsage {
    /// `DONT_CACHE` (`0`, default when omitted): apply only to the current request.
    #[default]
    DontCache,
    /// `ALL_SESSION` (`1`): route all requests with the same `Session-Id`.
    AllSession,
    /// `ALL_REALM` (`2`): route all requests with the same `Destination-Realm`.
    AllRealm,
    /// `REALM_AND_APPLICATION` (`3`): route all requests matching realm and `Application-Id`.
    RealmAndApplication,
    /// `ALL_APPLICATION` (`4`): route all requests matching `Application-Id`.
    AllApplication,
    /// `ALL_HOST` (`5`): route all requests that would be sent to the host that generated `Redirect-Host`.
    AllHost,
    /// `ALL_USER` (`6`): route all requests matching `User-Name`.
    AllUser,
}

impl RedirectHostUsage {
    /// Parse an assigned RFC 6733 §6.13 Enumerated value (`0..=6`).
    #[must_use]
    pub const fn from_value(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::DontCache),
            1 => Some(Self::AllSession),
            2 => Some(Self::AllRealm),
            3 => Some(Self::RealmAndApplication),
            4 => Some(Self::AllApplication),
            5 => Some(Self::AllHost),
            6 => Some(Self::AllUser),
            _ => None,
        }
    }

    /// Return the RFC 6733 §6.13 Enumerated wire value.
    #[must_use]
    pub const fn value(self) -> u32 {
        match self {
            Self::DontCache => 0,
            Self::AllSession => 1,
            Self::AllRealm => 2,
            Self::RealmAndApplication => 3,
            Self::AllApplication => 4,
            Self::AllHost => 5,
            Self::AllUser => 6,
        }
    }

    /// Return true when this usage creates a cached redirect entry.
    #[must_use]
    pub const fn is_cacheable(self) -> bool {
        !matches!(self, Self::DontCache)
    }

    /// Return RFC 6733 §6.13's routing precedence rank (`1` = highest specificity).
    #[must_use]
    pub const fn routing_precedence_rank(self) -> Option<u8> {
        match self {
            Self::DontCache => None,
            Self::AllSession => Some(1),
            Self::AllUser => Some(2),
            Self::RealmAndApplication => Some(3),
            Self::AllRealm => Some(4),
            Self::AllApplication => Some(5),
            Self::AllHost => Some(6),
        }
    }
}

#[cfg(feature = "app-swm")]
impl From<crate::apps::swm::SwmRedirectHostUsage> for RedirectHostUsage {
    fn from(value: crate::apps::swm::SwmRedirectHostUsage) -> Self {
        match value {
            crate::apps::swm::SwmRedirectHostUsage::DontCache => Self::DontCache,
            crate::apps::swm::SwmRedirectHostUsage::AllSession => Self::AllSession,
            crate::apps::swm::SwmRedirectHostUsage::AllRealm => Self::AllRealm,
            crate::apps::swm::SwmRedirectHostUsage::RealmAndApplication => {
                Self::RealmAndApplication
            }
            crate::apps::swm::SwmRedirectHostUsage::AllApplication => Self::AllApplication,
            crate::apps::swm::SwmRedirectHostUsage::AllHost => Self::AllHost,
            crate::apps::swm::SwmRedirectHostUsage::AllUser => Self::AllUser,
        }
    }
}

#[cfg(feature = "app-swm")]
impl From<RedirectHostUsage> for crate::apps::swm::SwmRedirectHostUsage {
    fn from(value: RedirectHostUsage) -> Self {
        match value {
            RedirectHostUsage::DontCache => Self::DontCache,
            RedirectHostUsage::AllSession => Self::AllSession,
            RedirectHostUsage::AllRealm => Self::AllRealm,
            RedirectHostUsage::RealmAndApplication => Self::RealmAndApplication,
            RedirectHostUsage::AllApplication => Self::AllApplication,
            RedirectHostUsage::AllHost => Self::AllHost,
            RedirectHostUsage::AllUser => Self::AllUser,
        }
    }
}

/// Redaction-safe error categories for redirect answer ingestion and cache lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RedirectErrorCode {
    /// Cache capacity or `local_origin_host` configuration is invalid.
    InvalidConfig,
    /// Expected a Diameter request (`R=1`, `E=0`).
    ExpectedRequestMessage,
    /// Expected a Diameter error answer (`R=0`, `E=1`) per RFC 6733 §6.1.8 & §7.1.3.
    ExpectedErrorAnswerMessage,
    /// Request and answer transaction/command/application identifiers did not correlate.
    CorrelationMismatch,
    /// `Result-Code` was missing or not `DIAMETER_REDIRECT_INDICATION` (`3006`).
    NotRedirectIndication,
    /// Required `Origin-Host` or `Origin-Realm` was missing or invalid ASCII.
    InvalidIdentity,
    /// Answer omitted `Redirect-Host`.
    MissingRedirectHost,
    /// Answer carried more than [`MAX_REDIRECT_HOSTS`] `Redirect-Host` AVPs.
    TooManyRedirectHosts,
    /// A `Redirect-Host` violated RFC 6733 §4.3.1 `DiameterURI` syntax.
    InvalidRedirectUri,
    /// `Redirect-Host-Usage` used an unassigned Enumerated value.
    InvalidRedirectHostUsage,
    /// Cacheable `Redirect-Host-Usage` omitted `Redirect-Max-Cache-Time` (RFC 6733 §6.14).
    MissingMaxCacheTime,
    /// Cacheable `Redirect-Host-Usage` specified `Redirect-Max-Cache-Time == 0`.
    ZeroMaxCacheTime,
    /// Correlated request lacked the attribute required by `Redirect-Host-Usage`.
    MissingScopeAttribute,
    /// Every `Redirect-Host` target would self-redirect or loop through a visited host.
    RedirectLoopDetected,
    /// Monotonic expiration instant overflowed.
    CacheTimeOverflow,
    /// Malformed AVP framing, flags, width, or duplicate singleton AVP.
    MalformedAvp,
}

impl RedirectErrorCode {
    /// Stable value-free diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "redirect_invalid_config",
            Self::ExpectedRequestMessage => "redirect_expected_request_message",
            Self::ExpectedErrorAnswerMessage => "redirect_expected_error_answer_message",
            Self::CorrelationMismatch => "redirect_correlation_mismatch",
            Self::NotRedirectIndication => "redirect_not_redirect_indication",
            Self::InvalidIdentity => "redirect_invalid_identity",
            Self::MissingRedirectHost => "redirect_missing_redirect_host",
            Self::TooManyRedirectHosts => "redirect_too_many_redirect_hosts",
            Self::InvalidRedirectUri => "redirect_invalid_redirect_uri",
            Self::InvalidRedirectHostUsage => "redirect_invalid_redirect_host_usage",
            Self::MissingMaxCacheTime => "redirect_missing_max_cache_time",
            Self::ZeroMaxCacheTime => "redirect_zero_max_cache_time",
            Self::MissingScopeAttribute => "redirect_missing_scope_attribute",
            Self::RedirectLoopDetected => "redirect_loop_detected",
            Self::CacheTimeOverflow => "redirect_cache_time_overflow",
            Self::MalformedAvp => "redirect_malformed_avp",
        }
    }
}

/// Redaction-safe redirect error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedirectError {
    code: RedirectErrorCode,
}

impl RedirectError {
    pub(crate) const fn new(code: RedirectErrorCode) -> Self {
        Self { code }
    }

    /// Return the stable error category.
    #[must_use]
    pub const fn code(self) -> RedirectErrorCode {
        self.code
    }
}

impl fmt::Display for RedirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}

impl Error for RedirectError {}

/// Validated RFC 6733 §4.3.1 `DiameterURI` redirect target.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DiameterRedirectTarget {
    uri: Redacted<String>,
    canonical_host: Redacted<String>,
    port: Option<u16>,
    secure: bool,
}

impl DiameterRedirectTarget {
    /// Validate and parse a `DiameterURI` string (`RFC 6733 §4.3.1`).
    pub fn parse(uri: &str) -> Result<Self, RedirectError> {
        if !uri.is_ascii() {
            return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
        }

        let (secure, authority_and_params) = if uri
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aaa://"))
        {
            (false, &uri[6..])
        } else if uri
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aaas://"))
        {
            (true, &uri[7..])
        } else {
            return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
        };

        let (authority, parameters) = match authority_and_params.split_once(';') {
            Some((auth, params)) => (auth, Some(params)),
            None => (authority_and_params, None),
        };
        let (raw_host, port_str) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };

        let canonical_fqdn = validate_and_canonicalize_fqdn(raw_host)
            .ok_or(RedirectError::new(RedirectErrorCode::InvalidRedirectUri))?;
        let port = match port_str {
            Some(p) => Some(
                parse_uri_port(p)
                    .ok_or(RedirectError::new(RedirectErrorCode::InvalidRedirectUri))?,
            ),
            None => None,
        };

        let mut transport: Option<&str> = None;
        let mut protocol: Option<&str> = None;
        if let Some(parameters) = parameters {
            if parameters.is_empty() {
                return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
            }
            for param in parameters.split(';') {
                let Some((name, val)) = param.split_once('=') else {
                    return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
                };
                if name.eq_ignore_ascii_case("transport") {
                    if transport.is_some() || protocol.is_some() {
                        return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
                    }
                    if !(val.eq_ignore_ascii_case("tcp")
                        || val.eq_ignore_ascii_case("sctp")
                        || val.eq_ignore_ascii_case("udp"))
                    {
                        return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
                    }
                    transport = Some(val);
                } else if name.eq_ignore_ascii_case("protocol") {
                    if protocol.is_some()
                        || !(val.eq_ignore_ascii_case("diameter")
                            || val.eq_ignore_ascii_case("radius")
                            || val.eq_ignore_ascii_case("tacacs+"))
                    {
                        return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
                    }
                    protocol = Some(val);
                } else {
                    return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
                }
            }
        }

        if transport.is_some_and(|v| v.eq_ignore_ascii_case("udp"))
            && protocol
                .map(|v| v.eq_ignore_ascii_case("diameter"))
                .unwrap_or(true)
        {
            return Err(RedirectError::new(RedirectErrorCode::InvalidRedirectUri));
        }

        Ok(Self {
            uri: Redacted::from(uri.to_owned()),
            canonical_host: Redacted::from(canonical_fqdn),
            port,
            secure,
        })
    }

    /// Reveal the exact wire `DiameterURI` to an authorized consumer.
    #[must_use]
    pub fn as_uri(&self) -> &str {
        self.uri.as_ref()
    }

    /// Reveal the canonical lowercase FQDN without trailing dot.
    #[must_use]
    pub fn host_identity(&self) -> &str {
        self.canonical_host.as_ref()
    }

    /// Return the explicit port if present in the URI.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Return true when the URI uses `aaas://`.
    #[must_use]
    pub const fn is_secure(&self) -> bool {
        self.secure
    }
}

impl fmt::Debug for DiameterRedirectTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiameterRedirectTarget")
            .field("uri", &self.uri)
            .field("secure", &self.secure)
            .field("port_present", &self.port.is_some())
            .finish()
    }
}

/// Redaction-safe routing attributes of an outbound or redirected Diameter request.
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectRequestContext {
    application_id: ApplicationId,
    origin_host: Option<Redacted<String>>,
    destination_realm: Option<Redacted<String>>,
    destination_host: Option<Redacted<String>>,
    candidate_peer_host: Option<Redacted<String>>,
    session_id: Option<Sensitive<String>>,
    user_name: Option<Sensitive<String>>,
    route_records: Vec<Redacted<String>>,
}

impl RedirectRequestContext {
    /// Start a request context for `application_id`.
    #[must_use]
    pub const fn new(application_id: ApplicationId) -> Self {
        Self {
            application_id,
            origin_host: None,
            destination_realm: None,
            destination_host: None,
            candidate_peer_host: None,
            session_id: None,
            user_name: None,
            route_records: Vec::new(),
        }
    }

    /// Extract routing attributes from a raw Diameter request message.
    pub fn from_request(request: &Message<'_>, ctx: DecodeContext) -> Result<Self, RedirectError> {
        if !request.header.flags.is_request() || request.header.flags.is_error() {
            return Err(RedirectError::new(
                RedirectErrorCode::ExpectedRequestMessage,
            ));
        }

        let mut origin_host: Option<Redacted<String>> = None;
        let mut destination_realm: Option<Redacted<String>> = None;
        let mut destination_host: Option<Redacted<String>> = None;
        let mut session_id: Option<Sensitive<String>> = None;
        let mut user_name: Option<Sensitive<String>> = None;
        let mut route_records: Vec<Redacted<String>> = Vec::new();

        let mut remaining = request.raw_avps;
        let mut count = 0usize;
        while !remaining.is_empty() {
            count = count
                .checked_add(1)
                .ok_or(RedirectError::new(RedirectErrorCode::MalformedAvp))?;
            if count > ctx.max_ies {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            let (next, avp) = RawAvp::decode(remaining, ctx)
                .map_err(|_| RedirectError::new(RedirectErrorCode::MalformedAvp))?;
            remaining = next;

            if avp.header.vendor_id.is_some_and(|v| v.get() == 0) {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            if avp.header.vendor_id.is_some() {
                continue;
            }

            if avp.header.code == base::AVP_ORIGIN_HOST {
                if avp.header.flags.is_protected() || origin_host.is_some() {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                origin_host = Some(Redacted::from(parse_ascii_identity_bytes(avp.value)?));
            } else if avp.header.code == base::AVP_DESTINATION_REALM {
                if avp.header.flags.is_protected() || destination_realm.is_some() {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                destination_realm = Some(Redacted::from(parse_ascii_identity_bytes(avp.value)?));
            } else if avp.header.code == base::AVP_DESTINATION_HOST {
                if avp.header.flags.is_protected() || destination_host.is_some() {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                destination_host = Some(Redacted::from(parse_ascii_identity_bytes(avp.value)?));
            } else if avp.header.code == base::AVP_SESSION_ID {
                if avp.header.flags.is_protected() || session_id.is_some() {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                session_id = Some(Sensitive::from(parse_nonempty_utf8_no_nul(avp.value)?));
            } else if avp.header.code == base::AVP_USER_NAME {
                if avp.header.flags.is_protected() || user_name.is_some() {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                user_name = Some(Sensitive::from(parse_nonempty_utf8_no_nul(avp.value)?));
            } else if avp.header.code == base::AVP_ROUTE_RECORD {
                if avp.header.flags.is_protected() || route_records.len() >= MAX_ROUTE_RECORDS {
                    return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
                }
                route_records.push(Redacted::from(parse_ascii_identity_bytes(avp.value)?));
            }
        }

        Ok(Self {
            application_id: request.header.application_id,
            origin_host,
            destination_realm,
            destination_host,
            candidate_peer_host: None,
            session_id,
            user_name,
            route_records,
        })
    }

    /// Attach `Origin-Host`.
    #[must_use]
    pub fn with_origin_host(mut self, host: impl Into<String>) -> Self {
        self.origin_host = Some(Redacted::from(host.into()));
        self
    }

    /// Attach `Destination-Realm`.
    #[must_use]
    pub fn with_destination_realm(mut self, realm: impl Into<String>) -> Self {
        self.destination_realm = Some(Redacted::from(realm.into()));
        self
    }

    /// Attach `Destination-Host`.
    #[must_use]
    pub fn with_destination_host(mut self, host: impl Into<String>) -> Self {
        self.destination_host = Some(Redacted::from(host.into()));
        self
    }

    /// Attach the candidate peer / next-hop host to which an outbound request
    /// would be sent (used to match RFC 6733 §6.13 `ALL_HOST` entries for
    /// realm-routed requests).
    #[must_use]
    pub fn with_candidate_peer_host(mut self, host: impl Into<String>) -> Self {
        self.candidate_peer_host = Some(Redacted::from(host.into()));
        self
    }

    /// Alias for [`Self::with_candidate_peer_host`].
    #[must_use]
    pub fn with_next_hop_host(self, host: impl Into<String>) -> Self {
        self.with_candidate_peer_host(host)
    }

    /// Attach `Session-Id` in zeroize-on-drop storage.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(Sensitive::from(session_id.into()));
        self
    }

    /// Attach `User-Name` in zeroize-on-drop storage.
    #[must_use]
    pub fn with_user_name(mut self, user_name: impl Into<String>) -> Self {
        self.user_name = Some(Sensitive::from(user_name.into()));
        self
    }

    /// Attach visited `Route-Record` identities.
    #[must_use]
    pub fn with_route_records<I, S>(mut self, records: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.route_records = records
            .into_iter()
            .map(|item| Redacted::from(item.into()))
            .collect();
        self
    }

    /// Return header `Application-Id`.
    #[must_use]
    pub const fn application_id(&self) -> ApplicationId {
        self.application_id
    }
}

impl fmt::Debug for RedirectRequestContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectRequestContext")
            .field("application_id", &self.application_id)
            .field("origin_host_present", &self.origin_host.is_some())
            .field(
                "destination_realm_present",
                &self.destination_realm.is_some(),
            )
            .field("destination_host_present", &self.destination_host.is_some())
            .field(
                "candidate_peer_host_present",
                &self.candidate_peer_host.is_some(),
            )
            .field("session_id_present", &self.session_id.is_some())
            .field("user_name_present", &self.user_name.is_some())
            .field("route_record_count", &self.route_records.len())
            .finish()
    }
}

/// Outcome of ingesting a `DIAMETER_REDIRECT_INDICATION` (`3006`) answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectResolution {
    /// `DONT_CACHE` (`0`): apply immediately to the single request without caching.
    Immediate {
        /// Ordered non-loop redirect targets.
        targets: Vec<DiameterRedirectTarget>,
        /// Number of loop targets filtered out.
        filtered_loop_targets: usize,
    },
    /// Cached route entry stored until `expires_at`.
    Cached {
        /// Cache scope (`1..=6`).
        usage: RedirectHostUsage,
        /// Ordered non-loop redirect targets.
        targets: Vec<DiameterRedirectTarget>,
        /// Monotonic cache entry expiration instant.
        expires_at: Instant,
        /// Number of loop targets filtered out.
        filtered_loop_targets: usize,
    },
}

impl RedirectResolution {
    /// Borrow the actionable non-loop redirect targets.
    #[must_use]
    pub fn targets(&self) -> &[DiameterRedirectTarget] {
        match self {
            Self::Immediate { targets, .. } | Self::Cached { targets, .. } => targets,
        }
    }

    /// Return true when the redirect was inserted into [`RedirectCache`].
    #[must_use]
    pub const fn was_cached(&self) -> bool {
        matches!(self, Self::Cached { .. })
    }
}

/// Active cached redirect route matched for an outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRedirectMatch {
    usage: RedirectHostUsage,
    targets: Vec<DiameterRedirectTarget>,
    expires_at: Instant,
}

impl CachedRedirectMatch {
    /// Return the matched RFC 6733 §6.13 scope.
    #[must_use]
    pub const fn usage(&self) -> RedirectHostUsage {
        self.usage
    }

    /// Borrow the ordered non-loop redirect targets.
    #[must_use]
    pub fn targets(&self) -> &[DiameterRedirectTarget] {
        &self.targets
    }

    /// Return the monotonic expiration instant.
    #[must_use]
    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Return remaining cache lifetime at `now`.
    #[must_use]
    pub fn remaining_ttl(&self, now: Instant) -> Duration {
        self.expires_at.saturating_duration_since(now)
    }
}

/// Configuration for [`RedirectCache`].
#[derive(Clone, PartialEq, Eq)]
pub struct RedirectCacheConfig {
    max_entries: usize,
    local_origin_host: Option<Redacted<String>>,
}

impl Default for RedirectCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_REDIRECT_CACHE_ENTRIES,
            local_origin_host: None,
        }
    }
}

impl RedirectCacheConfig {
    /// Set maximum cached redirect entries (`1..=MAX_REDIRECT_CACHE_ENTRIES_LIMIT`).
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Configure local `Origin-Host` so self-redirects are always rejected.
    #[must_use]
    pub fn with_local_origin_host(mut self, host: impl Into<String>) -> Self {
        self.local_origin_host = Some(Redacted::from(host.into()));
        self
    }
}

impl fmt::Debug for RedirectCacheConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectCacheConfig")
            .field("max_entries", &self.max_entries)
            .field(
                "local_origin_host_present",
                &self.local_origin_host.is_some(),
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum RedirectScopeKey {
    Session(Sensitive<String>),
    User(Sensitive<String>),
    RealmAndApplication {
        canonical_realm: Redacted<String>,
        application_id: ApplicationId,
    },
    Realm(Redacted<String>),
    Application(ApplicationId),
    Host(Redacted<String>),
}

impl RedirectScopeKey {
    const fn usage(&self) -> RedirectHostUsage {
        match self {
            Self::Session(_) => RedirectHostUsage::AllSession,
            Self::User(_) => RedirectHostUsage::AllUser,
            Self::RealmAndApplication { .. } => RedirectHostUsage::RealmAndApplication,
            Self::Realm(_) => RedirectHostUsage::AllRealm,
            Self::Application(_) => RedirectHostUsage::AllApplication,
            Self::Host(_) => RedirectHostUsage::AllHost,
        }
    }
}

struct RedirectCacheEntry {
    targets: Vec<DiameterRedirectTarget>,
    expires_at: Instant,
    insertion_order: u64,
}

/// Bounded sans-IO RFC 6733 Diameter redirect cache.
pub struct RedirectCache {
    config: RedirectCacheConfig,
    canonical_local_host: Option<Redacted<String>>,
    entries: HashMap<RedirectScopeKey, RedirectCacheEntry>,
    next_insertion_order: u64,
}

impl RedirectCache {
    /// Construct a bounded redirect cache from `config`.
    pub fn new(config: RedirectCacheConfig) -> Result<Self, RedirectError> {
        if config.max_entries == 0 || config.max_entries > MAX_REDIRECT_CACHE_ENTRIES_LIMIT {
            return Err(RedirectError::new(RedirectErrorCode::InvalidConfig));
        }
        let canonical_local_host = match config.local_origin_host.as_ref() {
            Some(host) => Some(Redacted::from(
                canonicalize_ascii_identity(host.as_ref())
                    .map_err(|_| RedirectError::new(RedirectErrorCode::InvalidConfig))?,
            )),
            None => None,
        };
        Ok(Self {
            config,
            canonical_local_host,
            entries: HashMap::new(),
            next_insertion_order: 0,
        })
    }

    /// Construct a redirect cache with default configuration.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: RedirectCacheConfig::default(),
            canonical_local_host: None,
            entries: HashMap::new(),
            next_insertion_order: 0,
        }
    }

    /// Correlate a request and `DIAMETER_REDIRECT_INDICATION` (`3006`) answer,
    /// returning immediate targets for `DONT_CACHE` or caching per `Redirect-Max-Cache-Time`.
    pub fn ingest_redirect_answer(
        &mut self,
        request: &Message<'_>,
        answer: &Message<'_>,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<RedirectResolution, RedirectError> {
        if !request.header.flags.is_request() || request.header.flags.is_error() {
            return Err(RedirectError::new(
                RedirectErrorCode::ExpectedRequestMessage,
            ));
        }
        if answer.header.flags.is_request() || !answer.header.flags.is_error() {
            return Err(RedirectError::new(
                RedirectErrorCode::ExpectedErrorAnswerMessage,
            ));
        }
        if request.header.hop_by_hop_identifier != answer.header.hop_by_hop_identifier
            || request.header.end_to_end_identifier != answer.header.end_to_end_identifier
            || request.header.command_code != answer.header.command_code
            || request.header.application_id != answer.header.application_id
        {
            return Err(RedirectError::new(RedirectErrorCode::CorrelationMismatch));
        }

        let request_ctx = RedirectRequestContext::from_request(request, ctx)?;
        self.ingest_redirect_for_context(&request_ctx, answer, now, ctx)
    }

    /// Ingest a `DIAMETER_REDIRECT_INDICATION` (`3006`) answer against a pre-extracted request context.
    pub fn ingest_redirect_for_context(
        &mut self,
        request_ctx: &RedirectRequestContext,
        answer: &Message<'_>,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<RedirectResolution, RedirectError> {
        if answer.header.flags.is_request() || !answer.header.flags.is_error() {
            return Err(RedirectError::new(
                RedirectErrorCode::ExpectedErrorAnswerMessage,
            ));
        }
        if answer.header.application_id != request_ctx.application_id {
            return Err(RedirectError::new(RedirectErrorCode::CorrelationMismatch));
        }

        let parsed = parse_redirect_answer(answer, ctx)?;
        self.prune_expired(now);

        let mut forbidden = self.collect_forbidden_hosts(request_ctx);
        forbidden.insert(parsed.canonical_agent_host.clone());

        let mut usable_targets = Vec::with_capacity(parsed.targets.len());
        let mut seen_uris: HashSet<String> = HashSet::with_capacity(parsed.targets.len());
        let mut filtered_loop_targets = 0usize;
        for target in parsed.targets {
            if forbidden.contains(target.host_identity()) {
                filtered_loop_targets += 1;
                continue;
            }
            if seen_uris.insert(target.as_uri().to_owned()) {
                usable_targets.push(target);
            }
        }
        if usable_targets.is_empty() {
            return Err(RedirectError::new(RedirectErrorCode::RedirectLoopDetected));
        }

        let usage = parsed.usage.unwrap_or(RedirectHostUsage::DontCache);
        if !usage.is_cacheable() {
            return Ok(RedirectResolution::Immediate {
                targets: usable_targets,
                filtered_loop_targets,
            });
        }

        let ttl_secs = parsed
            .max_cache_time
            .ok_or(RedirectError::new(RedirectErrorCode::MissingMaxCacheTime))?;
        if ttl_secs == 0 {
            return Err(RedirectError::new(RedirectErrorCode::ZeroMaxCacheTime));
        }
        let expires_at = now
            .checked_add(Duration::from_secs(u64::from(ttl_secs)))
            .ok_or(RedirectError::new(RedirectErrorCode::CacheTimeOverflow))?;

        let scope_key = build_scope_key(usage, request_ctx, &parsed.canonical_agent_host)?;

        if !self.entries.contains_key(&scope_key) && self.entries.len() >= self.config.max_entries {
            self.evict_one();
        }

        let insertion_order = self.next_insertion_order;
        self.next_insertion_order = self.next_insertion_order.wrapping_add(1);
        self.entries.insert(
            scope_key,
            RedirectCacheEntry {
                targets: usable_targets.clone(),
                expires_at,
                insertion_order,
            },
        );

        Ok(RedirectResolution::Cached {
            usage,
            targets: usable_targets,
            expires_at,
            filtered_loop_targets,
        })
    }

    /// Prune expired entries and look up the highest-precedence redirect route for a wire request.
    pub fn lookup_request(
        &mut self,
        request: &Message<'_>,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<Option<CachedRedirectMatch>, RedirectError> {
        let request_ctx = RedirectRequestContext::from_request(request, ctx)?;
        Ok(self.lookup(&request_ctx, now))
    }

    /// Prune expired entries and look up the highest-precedence redirect route
    /// for a wire request that would be sent to `candidate_peer_host` (matching
    /// RFC 6733 §6.13 `ALL_HOST` entries even when `Destination-Host` is omitted).
    pub fn lookup_request_for_peer(
        &mut self,
        request: &Message<'_>,
        candidate_peer_host: &str,
        now: Instant,
        ctx: DecodeContext,
    ) -> Result<Option<CachedRedirectMatch>, RedirectError> {
        let request_ctx = RedirectRequestContext::from_request(request, ctx)?
            .with_candidate_peer_host(candidate_peer_host);
        Ok(self.lookup(&request_ctx, now))
    }

    /// Prune expired entries and look up the highest-precedence redirect route for `request_ctx`.
    pub fn lookup(
        &mut self,
        request_ctx: &RedirectRequestContext,
        now: Instant,
    ) -> Option<CachedRedirectMatch> {
        self.prune_expired(now);
        self.peek_lookup(request_ctx, now)
    }

    /// Non-mutating lookup skipping entries expired at or before `now`.
    #[must_use]
    pub fn peek_lookup(
        &self,
        request_ctx: &RedirectRequestContext,
        now: Instant,
    ) -> Option<CachedRedirectMatch> {
        let candidates = candidate_scope_keys_in_precedence_order(request_ctx);
        let forbidden = self.collect_forbidden_hosts(request_ctx);

        for key in candidates {
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            if entry.expires_at <= now {
                continue;
            }
            let non_loop_targets: Vec<DiameterRedirectTarget> = entry
                .targets
                .iter()
                .filter(|target| !forbidden.contains(target.host_identity()))
                .cloned()
                .collect();
            if !non_loop_targets.is_empty() {
                return Some(CachedRedirectMatch {
                    usage: key.usage(),
                    targets: non_loop_targets,
                    expires_at: entry.expires_at,
                });
            }
        }
        None
    }

    fn collect_forbidden_hosts(&self, request_ctx: &RedirectRequestContext) -> HashSet<String> {
        let mut forbidden = HashSet::new();
        if let Some(local) = self.canonical_local_host.as_ref() {
            forbidden.insert(local.as_ref().clone());
        }
        if let Some(req_origin) = request_ctx.origin_host.as_ref() {
            if let Ok(canonical) = canonicalize_ascii_identity(req_origin.as_ref()) {
                forbidden.insert(canonical);
            }
        }
        for rr in &request_ctx.route_records {
            if let Ok(canonical) = canonicalize_ascii_identity(rr.as_ref()) {
                forbidden.insert(canonical);
            }
        }
        forbidden
    }

    /// Prune all cached entries with `expires_at <= now`.
    pub fn prune_expired(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.expires_at > now);
        before - self.entries.len()
    }

    fn evict_one(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by(|(_, a), (_, b)| {
                a.expires_at
                    .cmp(&b.expires_at)
                    .then_with(|| a.insertion_order.cmp(&b.insertion_order))
            })
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            self.entries.remove(&key);
        }
    }

    /// Total currently stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return true when no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Count of non-expired entries at `now`.
    #[must_use]
    pub fn active_count(&self, now: Instant) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.expires_at > now)
            .count()
    }

    /// Maximum entries permitted in the cache.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.config.max_entries
    }

    /// Remove all cached entries.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl fmt::Debug for RedirectCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedirectCache")
            .field("len", &self.entries.len())
            .field("max_entries", &self.config.max_entries)
            .field(
                "local_origin_host_configured",
                &self.canonical_local_host.is_some(),
            )
            .finish()
    }
}

struct ParsedRedirectAnswer {
    canonical_agent_host: String,
    targets: Vec<DiameterRedirectTarget>,
    usage: Option<RedirectHostUsage>,
    max_cache_time: Option<u32>,
}

fn parse_redirect_answer(
    answer: &Message<'_>,
    ctx: DecodeContext,
) -> Result<ParsedRedirectAnswer, RedirectError> {
    let mut result_code: Option<u32> = None;
    let mut origin_host: Option<String> = None;
    let mut origin_realm: Option<String> = None;
    let mut targets: Vec<DiameterRedirectTarget> = Vec::new();
    let mut usage: Option<RedirectHostUsage> = None;
    let mut max_cache_time: Option<u32> = None;

    let mut remaining = answer.raw_avps;
    let mut count = 0usize;
    while !remaining.is_empty() {
        count = count
            .checked_add(1)
            .ok_or(RedirectError::new(RedirectErrorCode::MalformedAvp))?;
        if count > ctx.max_ies {
            return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
        }
        let (next, avp) = RawAvp::decode(remaining, ctx)
            .map_err(|_| RedirectError::new(RedirectErrorCode::MalformedAvp))?;
        remaining = next;

        if avp.header.vendor_id.is_some_and(|v| v.get() == 0) {
            return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
        }
        if avp.header.vendor_id.is_some() {
            continue;
        }

        if avp.header.code == base::AVP_RESULT_CODE {
            validate_base_mandatory_flags(&avp)?;
            if result_code.is_some() {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            result_code = Some(parse_u32_bytes(avp.value)?);
        } else if avp.header.code == base::AVP_ORIGIN_HOST {
            validate_base_mandatory_flags(&avp)?;
            if origin_host.is_some() {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            origin_host = Some(canonicalize_ascii_identity(&parse_ascii_identity_bytes(
                avp.value,
            )?)?);
        } else if avp.header.code == base::AVP_ORIGIN_REALM {
            validate_base_mandatory_flags(&avp)?;
            if origin_realm.is_some() {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            origin_realm = Some(parse_ascii_identity_bytes(avp.value)?);
        } else if avp.header.code == base::AVP_REDIRECT_HOST {
            validate_base_mandatory_flags(&avp)?;
            if targets.len() >= MAX_REDIRECT_HOSTS {
                return Err(RedirectError::new(RedirectErrorCode::TooManyRedirectHosts));
            }
            let uri_str = std::str::from_utf8(avp.value)
                .map_err(|_| RedirectError::new(RedirectErrorCode::InvalidRedirectUri))?;
            targets.push(DiameterRedirectTarget::parse(uri_str)?);
        } else if avp.header.code == base::AVP_REDIRECT_HOST_USAGE {
            validate_base_mandatory_flags(&avp)?;
            if usage.is_some() {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            let raw = parse_u32_bytes(avp.value)?;
            let parsed_usage = RedirectHostUsage::from_value(raw).ok_or(RedirectError::new(
                RedirectErrorCode::InvalidRedirectHostUsage,
            ))?;
            usage = Some(parsed_usage);
        } else if avp.header.code == base::AVP_REDIRECT_MAX_CACHE_TIME {
            validate_base_mandatory_flags(&avp)?;
            if max_cache_time.is_some() {
                return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
            }
            max_cache_time = Some(parse_u32_bytes(avp.value)?);
        }
    }

    let rc = result_code.ok_or(RedirectError::new(RedirectErrorCode::NotRedirectIndication))?;
    if rc != base::RESULT_CODE_DIAMETER_REDIRECT_INDICATION {
        return Err(RedirectError::new(RedirectErrorCode::NotRedirectIndication));
    }
    let canonical_agent_host =
        origin_host.ok_or(RedirectError::new(RedirectErrorCode::InvalidIdentity))?;
    let _ = origin_realm.ok_or(RedirectError::new(RedirectErrorCode::InvalidIdentity))?;
    if targets.is_empty() {
        return Err(RedirectError::new(RedirectErrorCode::MissingRedirectHost));
    }

    Ok(ParsedRedirectAnswer {
        canonical_agent_host,
        targets,
        usage,
        max_cache_time,
    })
}

fn build_scope_key(
    usage: RedirectHostUsage,
    ctx: &RedirectRequestContext,
    canonical_redirect_generator_host: &str,
) -> Result<RedirectScopeKey, RedirectError> {
    match usage {
        RedirectHostUsage::DontCache => Err(RedirectError::new(RedirectErrorCode::MalformedAvp)),
        RedirectHostUsage::AllSession => {
            let sid = ctx
                .session_id
                .as_ref()
                .filter(|s| !s.as_ref().is_empty())
                .ok_or(RedirectError::new(RedirectErrorCode::MissingScopeAttribute))?;
            Ok(RedirectScopeKey::Session(sid.clone()))
        }
        RedirectHostUsage::AllUser => {
            let user = ctx
                .user_name
                .as_ref()
                .filter(|u| !u.as_ref().is_empty())
                .ok_or(RedirectError::new(RedirectErrorCode::MissingScopeAttribute))?;
            Ok(RedirectScopeKey::User(user.clone()))
        }
        RedirectHostUsage::RealmAndApplication => {
            let realm = ctx
                .destination_realm
                .as_ref()
                .ok_or(RedirectError::new(RedirectErrorCode::MissingScopeAttribute))?;
            let canonical = canonicalize_ascii_identity(realm.as_ref())?;
            Ok(RedirectScopeKey::RealmAndApplication {
                canonical_realm: Redacted::from(canonical),
                application_id: ctx.application_id,
            })
        }
        RedirectHostUsage::AllRealm => {
            let realm = ctx
                .destination_realm
                .as_ref()
                .ok_or(RedirectError::new(RedirectErrorCode::MissingScopeAttribute))?;
            let canonical = canonicalize_ascii_identity(realm.as_ref())?;
            Ok(RedirectScopeKey::Realm(Redacted::from(canonical)))
        }
        RedirectHostUsage::AllApplication => Ok(RedirectScopeKey::Application(ctx.application_id)),
        // RFC 6733 §6.13: ALL_HOST (5) redirects all messages that would be sent
        // to the host that generated the Redirect-Host AVP (the 3006 answer's
        // Origin-Host), even when the redirected request was realm-routed.
        RedirectHostUsage::AllHost => Ok(RedirectScopeKey::Host(Redacted::from(
            canonical_redirect_generator_host.to_owned(),
        ))),
    }
}

fn candidate_scope_keys_in_precedence_order(ctx: &RedirectRequestContext) -> Vec<RedirectScopeKey> {
    // Exact RFC 6733 §6.13 precedence order:
    // 1. ALL_SESSION, 2. ALL_USER, 3. REALM_AND_APPLICATION,
    // 4. ALL_REALM, 5. ALL_APPLICATION, 6. ALL_HOST.
    let mut keys = Vec::with_capacity(7);
    if let Some(sid) = ctx.session_id.as_ref().filter(|s| !s.as_ref().is_empty()) {
        keys.push(RedirectScopeKey::Session(sid.clone()));
    }
    if let Some(user) = ctx.user_name.as_ref().filter(|u| !u.as_ref().is_empty()) {
        keys.push(RedirectScopeKey::User(user.clone()));
    }
    if let Some(realm) = ctx.destination_realm.as_ref() {
        if let Ok(canonical) = canonicalize_ascii_identity(realm.as_ref()) {
            let redacted = Redacted::from(canonical);
            keys.push(RedirectScopeKey::RealmAndApplication {
                canonical_realm: redacted.clone(),
                application_id: ctx.application_id,
            });
            keys.push(RedirectScopeKey::Realm(redacted));
        }
    }
    keys.push(RedirectScopeKey::Application(ctx.application_id));

    let mut pushed_peer_host: Option<String> = None;
    if let Some(peer_host) = ctx.candidate_peer_host.as_ref() {
        if let Ok(canonical) = canonicalize_ascii_identity(peer_host.as_ref()) {
            pushed_peer_host = Some(canonical.clone());
            keys.push(RedirectScopeKey::Host(Redacted::from(canonical)));
        }
    }
    if let Some(dest_host) = ctx.destination_host.as_ref() {
        if let Ok(canonical) = canonicalize_ascii_identity(dest_host.as_ref()) {
            if pushed_peer_host.as_deref() != Some(canonical.as_str()) {
                keys.push(RedirectScopeKey::Host(Redacted::from(canonical)));
            }
        }
    }
    keys
}

fn validate_base_mandatory_flags(avp: &RawAvp<'_>) -> Result<(), RedirectError> {
    if !avp.header.flags.is_mandatory() || avp.header.flags.is_protected() {
        return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
    }
    Ok(())
}

fn parse_u32_bytes(value: &[u8]) -> Result<u32, RedirectError> {
    match value {
        [a, b, c, d] => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(RedirectError::new(RedirectErrorCode::MalformedAvp)),
    }
}

fn parse_ascii_identity_bytes(value: &[u8]) -> Result<String, RedirectError> {
    let text = std::str::from_utf8(value)
        .map_err(|_| RedirectError::new(RedirectErrorCode::InvalidIdentity))?;
    let trimmed = text.strip_suffix('.').unwrap_or(text);
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RedirectError::new(RedirectErrorCode::InvalidIdentity));
    }
    Ok(text.to_owned())
}

fn canonicalize_ascii_identity(identity: &str) -> Result<String, RedirectError> {
    let trimmed = identity.strip_suffix('.').unwrap_or(identity);
    if trimmed.is_empty()
        || !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RedirectError::new(RedirectErrorCode::InvalidIdentity));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_nonempty_utf8_no_nul(value: &[u8]) -> Result<String, RedirectError> {
    let text = std::str::from_utf8(value)
        .map_err(|_| RedirectError::new(RedirectErrorCode::MalformedAvp))?;
    if text.is_empty() || text.as_bytes().contains(&0) {
        return Err(RedirectError::new(RedirectErrorCode::MalformedAvp));
    }
    Ok(text.to_owned())
}

fn validate_and_canonicalize_fqdn(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let all_valid = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    if !all_valid {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn parse_uri_port(port: &str) -> Option<u16> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u32;
    for b in port.bytes() {
        val = val * 10 + u32::from(b - b'0');
    }
    if val == 0 || val > u32::from(u16::MAX) {
        return None;
    }
    u16::try_from(val).ok()
}
