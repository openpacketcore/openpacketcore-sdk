//! JWT-SVID/NRF token validation and client token acquisition (RFC 007 §9.2–9.3).
//!
//! Server side: `SbiJwtValidator` implements `SbiAuth` by verifying RS256
//! JWT-SVIDs against a JWKS fetched through a `JwksResolver` and cached
//! fail-closed in a `JwksCache`. Peer identity (tenant, NF type, instance)
//! is derived from the SPIFFE subject for JWT-SVIDs; NRF UUID subjects must
//! match the authenticated transport peer, which supplies tenant and NF type.
//!
//! Client side: `ClientTokenCache` caches tokens obtained from a
//! `TokenProvider` per normalized scope set, refreshing shortly before
//! expiry.

use crate::auth::{SbiAuth, SbiAuthContext, SbiAuthError, SbiAuthRequest, SbiPeer};
use crate::headers::BearerToken;
use crate::lock_or_recover;
use crate::redact::sanitize_error_message;
use async_trait::async_trait;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use opc_types::{NfInstanceId, NfType, SpiffeId, TenantId};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Single JSON Web Key (RFC 7517) used for JWT-SVID signature verification.
///
/// Only the RSA subset needed for RS256 validation is modeled; keys with
/// other types or algorithms are skipped during lookup, never rejected
/// loudly.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    /// Key type (`kty`). Only `"RSA"` keys are usable for validation here.
    pub kty: String,
    /// Key ID (`kid`) matched against the JWT header's `kid`; keys without
    /// one can never be selected.
    pub kid: Option<String>,
    /// Declared algorithm (`alg`). If present it must be `"RS256"` for the
    /// key to be eligible; an absent `alg` is treated as RS256-compatible.
    pub alg: Option<String>,
    /// RSA public modulus (`n`), base64url-encoded per RFC 7518 §6.3.
    pub n: Option<String>, // RSA modulus
    /// RSA public exponent (`e`), base64url-encoded per RFC 7518 §6.3.
    pub e: Option<String>, // RSA exponent
}

/// JSON Web Key Set (RFC 7517 §5): the document fetched from the issuer's
/// JWKS endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwks {
    /// All published keys; lookup filters by `kid`, RSA key type, and RS256
    /// compatibility.
    pub keys: Vec<Jwk>,
}

/// Resolver trait for fetching JWKS dynamically.
#[async_trait]
pub trait JwksResolver: Send + Sync {
    /// Fetch the issuer's current key set (e.g. over HTTPS).
    ///
    /// Errors propagate into `JwksCache::get_decoding_key`, which reacts by
    /// invalidating its cache (fail-closed); the error string is sanitized
    /// before reaching any caller-visible surface, but implementations
    /// should still avoid embedding secrets or endpoints in it.
    async fn fetch_jwks(&self) -> Result<Jwks, String>;
}

/// In-memory cache for JWKS with TTL and fail-closed refresh behavior.
pub struct JwksCache {
    resolver: Arc<dyn JwksResolver>,
    ttl: Duration,
    cached: Mutex<Option<(Jwks, Instant)>>,
}

impl JwksCache {
    /// Create an empty cache that refreshes through `resolver` and serves a
    /// fetched key set for `ttl` before refetching. The first
    /// `get_decoding_key` call always hits the resolver.
    pub fn new(resolver: Arc<dyn JwksResolver>, ttl: Duration) -> Self {
        Self {
            resolver,
            ttl,
            cached: Mutex::new(None),
        }
    }

    /// Return the RS256 decoding key for the given JWT `kid`.
    ///
    /// Serves from the cached JWKS while it is within TTL; on miss or
    /// expiry the resolver is queried again. If the refresh fails the
    /// entire cache is dropped (fail-closed — no token can validate against
    /// a stale key set) and the `jwks_refresh_failure` outcome is counted
    /// in the `sbi_oauth_validation_total` metric. A successful refresh
    /// that still lacks the `kid` is also an error (covers rotated or
    /// unknown key IDs).
    pub async fn get_decoding_key(&self, kid: &str) -> Result<DecodingKey, String> {
        let now = Instant::now();
        // 1. Check if cached and still fresh
        {
            let lock = lock_or_recover(&self.cached);
            if let Some((ref jwks, expiry)) = *lock {
                if now < expiry {
                    if let Some(key) = find_key_in_jwks(jwks, kid) {
                        return Ok(key);
                    }
                }
            }
        }

        // 2. Fetch new JWKS on miss/expiry
        let jwks = match self.resolver.fetch_jwks().await {
            Ok(jwks) => jwks,
            Err(e) => {
                // Fail-closed refresh: invalidate completely if refresh fails
                let mut lock = lock_or_recover(&self.cached);
                *lock = None;
                // Increment refresh failure metric
                lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
                    .entry(("error".to_string(), "jwks_refresh_failure".to_string()))
                    .and_modify(|c| *c += 1)
                    .or_insert(1);
                return Err(format!(
                    "JWKS refresh failed: {}",
                    sanitize_error_message(e)
                ));
            }
        };

        let key = find_key_in_jwks(&jwks, kid)
            .ok_or_else(|| "signature key not found in refreshed JWKS".to_string())?;

        // Update cache
        let mut lock = lock_or_recover(&self.cached);
        *lock = Some((jwks, now + self.ttl));
        Ok(key)
    }
}

fn find_key_in_jwks(jwks: &Jwks, kid: &str) -> Option<DecodingKey> {
    for key in &jwks.keys {
        let algorithm_allowed = match key.alg.as_deref() {
            Some(alg) => alg == "RS256",
            None => true,
        };
        if key.kid.as_deref() == Some(kid) && key.kty == "RSA" && algorithm_allowed {
            if let (Some(n), Some(e)) = (&key.n, &key.e) {
                if let Ok(decoding_key) = DecodingKey::from_rsa_components(n, e) {
                    return Some(decoding_key);
                }
            }
        }
    }
    None
}

/// Claim set of a JWT-SVID as validated by `SbiJwtValidator` (RFC 7519
/// registered claims plus the OAuth2 `scope` claim).
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct SvidClaims {
    /// Issuer (`iss`); must equal the validator's expected issuer exactly.
    pub iss: String,
    /// Subject (`sub`): a SPIFFE ID in JWT-SVID mode or the consumer NF UUID
    /// in NRF mode. NRF tenant/type come only from the authenticated peer.
    pub sub: String,
    /// Audience (`aud`); either a single string or an array of strings per
    /// RFC 7519 §4.1.3 — the expected audience must match or be contained.
    pub aud: serde_json::Value,
    /// Expiry (`exp`) in **seconds** since the Unix epoch; mandatory, and
    /// tokens past it are denied.
    pub exp: u64,
    /// Not-before (`nbf`) in seconds since the Unix epoch. Optional in the
    /// struct; mandatory only in JWT-SVID mode. Both profiles reject early use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    /// OAuth2 scopes as a single **space-delimited** string (e.g.
    /// `"nnrf-disc nnrf-nfm"`); split into individual scopes after
    /// validation.
    pub scope: Option<String>,
}

/// Explicit token identity profile; token contents cannot select the policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SbiTokenProfile {
    /// SPIFFE subject and mandatory not-before claim (the existing SDK profile).
    #[default]
    JwtSvid,
    /// TS 29.510 6.3.5.2.4: NRF/consumer UUIDs and optional not-before.
    /// The consumer UUID must match the authenticated transport peer.
    NrfAccessToken,
}

/// RS256 SBI token validator with an explicit identity profile.
pub struct SbiJwtValidator {
    jwks_cache: JwksCache,
    expected_aud: String,
    expected_iss: String,
    production_mode: bool,
    bypass_verification_in_dev: bool,
    token_profile: SbiTokenProfile,
    nrf_audience: Option<(String, String)>,
}

impl SbiJwtValidator {
    /// Build a validator that verifies RS256 JWT-SVIDs against keys fetched
    /// through `resolver` (cached for `jwks_ttl`) and requires the given
    /// audience and issuer, plus mandatory `exp`/`nbf` claims.
    ///
    /// `bypass_verification_in_dev` enables a dev/test-only shortcut: tokens
    /// prefixed `mock-token-` (as issued by the testkit `MockNrf`) are
    /// accepted without signature verification and yield a fixed mock AMF
    /// peer. The bypass is **ignored in production and in NRF token mode**,
    /// so it cannot weaken a production deployment.
    pub fn new(
        resolver: Arc<dyn JwksResolver>,
        jwks_ttl: Duration,
        expected_aud: String,
        expected_iss: String,
        production_mode: bool,
        bypass_verification_in_dev: bool,
    ) -> Self {
        Self {
            jwks_cache: JwksCache::new(resolver, jwks_ttl),
            expected_aud,
            expected_iss,
            production_mode,
            bypass_verification_in_dev,
            token_profile: SbiTokenProfile::JwtSvid,
            nrf_audience: None,
        }
    }

    /// Select the accepted token profile. NRF tokens always require a bound
    /// transport NF instance/type, including outside production, because they
    /// do not carry a tenant or NF type from which to construct a peer.
    /// NRF mode also requires [`Self::with_nrf_audience`].
    pub fn with_token_profile(mut self, profile: SbiTokenProfile) -> Self {
        self.token_profile = profile;
        self
    }

    /// Configure this producer's trusted NF type and instance UUID. In NRF
    /// mode, TS 29.510 section 6.3.5.2.4 permits either the NF type as a
    /// string or an array of NF instance UUIDs containing this producer.
    /// JWT-SVID mode continues to use only `new`'s expected audience.
    pub fn with_nrf_audience(
        mut self,
        nf_type: NfType,
        nf_instance_id: NfInstanceId,
    ) -> Result<Self, String> {
        if nrf_uuid(nf_instance_id.as_str()).is_none() {
            return Err("NRF audience instance must be a hyphenated UUID".into());
        }
        self.nrf_audience = Some((
            nf_type.as_str().replace('-', "_").to_ascii_uppercase(),
            nf_instance_id.as_str().to_string(),
        ));
        Ok(self)
    }
}

#[async_trait]
impl SbiAuth for SbiJwtValidator {
    async fn authorize(&self, request: &SbiAuthRequest) -> Result<SbiAuthContext, SbiAuthError> {
        let token = request
            .bearer_token
            .as_ref()
            .ok_or(SbiAuthError::MissingBearerToken)?;

        // 1. Unsafe dev/test bypass (never in Production mode)
        if !self.production_mode
            && self.bypass_verification_in_dev
            && self.token_profile == SbiTokenProfile::JwtSvid
            && token.expose().starts_with("mock-token-")
        {
            // Return a mock context for testing
            let spiffe_str =
                "spiffe://example.test/tenant/default/ns/core/sa/amf/nf/amf/instance/mock-instance"
                    .to_string();
            let spiffe = SpiffeId::new(spiffe_str).ok();
            let peer = SbiPeer {
                spiffe,
                nf_instance_id: NfInstanceId::new("mock-instance").ok(),
                nf_type: NfType::new("amf").ok(),
                tenant: TenantId::new("default").unwrap(),
                plmn: None,
                snssai: None,
            };
            // Increment allow metric
            lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
                .entry(("allow".to_string(), "bypass_dev".to_string()))
                .and_modify(|c| *c += 1)
                .or_insert(1);
            return Ok(SbiAuthContext {
                peer,
                scopes: vec!["nnrf-disc".into()],
                access_token: Some(token.clone()),
            });
        }

        // 2. Decode header to check algorithm and extract kid
        let header = decode_header(token.expose()).map_err(|_| SbiAuthError::Denied {
            reason: "invalid token header".to_string(),
        })?;

        if header.alg != Algorithm::RS256 {
            lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
                .entry(("deny".to_string(), "unsupported_algorithm".to_string()))
                .and_modify(|c| *c += 1)
                .or_insert(1);
            return Err(SbiAuthError::Denied {
                reason: "unsupported token algorithm".to_string(),
            });
        }

        let kid = header.kid.ok_or_else(|| SbiAuthError::Denied {
            reason: "missing kid in token header".into(),
        })?;

        // 3. Retrieve signature decoding key (fails closed)
        let decoding_key =
            self.jwks_cache
                .get_decoding_key(&kid)
                .await
                .map_err(|e| SbiAuthError::Internal {
                    reason: sanitize_error_message(format!("failed to get signature key: {e}")),
                })?;

        // 4. Validate signature, issuer, and expiry
        let mut validation = Validation::new(Algorithm::RS256);
        match self.token_profile {
            SbiTokenProfile::JwtSvid => validation.set_audience(&[&self.expected_aud]),
            SbiTokenProfile::NrfAccessToken => {
                let (nf_type, instance) =
                    self.nrf_audience
                        .as_ref()
                        .ok_or_else(|| SbiAuthError::Internal {
                            reason: "NRF token audience is not configured".into(),
                        })?;
                validation.set_audience(&[nf_type, instance]);
            }
        }
        validation.set_issuer(&[&self.expected_iss]);
        validation.validate_nbf = true;
        validation.required_spec_claims.insert("exp".to_string());
        if self.token_profile == SbiTokenProfile::JwtSvid {
            validation.required_spec_claims.insert("nbf".to_string());
        }

        let token_data =
            decode::<SvidClaims>(token.expose(), &decoding_key, &validation).map_err(|_| {
                // Increment deny metric
                lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
                    .entry(("deny".to_string(), "validation_failed".to_string()))
                    .and_modify(|c| *c += 1)
                    .or_insert(1);
                SbiAuthError::Denied {
                    reason: "token validation failed".to_string(),
                }
            })?;

        let claims = token_data.claims;

        // 5. Verify Audience
        let audience_matches = match self.token_profile {
            SbiTokenProfile::JwtSvid => validate_audience(&claims.aud, &self.expected_aud),
            SbiTokenProfile::NrfAccessToken => {
                self.nrf_audience
                    .as_ref()
                    .is_some_and(|(nf_type, instance)| match &claims.aud {
                        serde_json::Value::String(value) => value == nf_type,
                        serde_json::Value::Array(values) => {
                            !values.is_empty()
                                && values
                                    .iter()
                                    .all(|value| value.as_str().and_then(nrf_uuid).is_some())
                                && values
                                    .iter()
                                    .any(|value| value.as_str() == Some(instance.as_str()))
                        }
                        _ => false,
                    })
            }
        };
        if !audience_matches {
            return Err(SbiAuthError::Denied {
                reason: "audience mismatch".into(),
            });
        }

        let peer = match self.token_profile {
            SbiTokenProfile::NrfAccessToken => {
                let subject = nrf_uuid(&claims.sub).ok_or_else(|| SbiAuthError::Denied {
                    reason: "invalid NRF token subject".into(),
                })?;
                if nrf_uuid(&claims.iss).is_none() {
                    return Err(SbiAuthError::Denied {
                        reason: "invalid NRF token issuer".into(),
                    });
                }
                let scope = claims
                    .scope
                    .as_deref()
                    .ok_or_else(|| SbiAuthError::Denied {
                        reason: "missing NRF token scope".into(),
                    })?;
                if !scope.split(' ').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b':' | b'-'))
                }) {
                    return Err(SbiAuthError::Denied {
                        reason: "invalid NRF token scope".into(),
                    });
                }
                let bound_instance = request
                    .peer
                    .nf_instance_id
                    .as_ref()
                    .ok_or(SbiAuthError::MissingPeerBinding)?;
                if request.peer.nf_type.is_none() {
                    return Err(SbiAuthError::MissingPeerBinding);
                }
                if nrf_uuid(bound_instance.as_str()) != Some(subject) {
                    return Err(SbiAuthError::TokenBindingMismatch);
                }
                request.peer.clone()
            }
            SbiTokenProfile::JwtSvid => {
                // 6. Parse SPIFFE ID from Subject claim
                let spiffe = SpiffeId::new(&claims.sub).map_err(|_| SbiAuthError::Denied {
                    reason: "invalid spiffe id".to_string(),
                })?;

                let (tenant_str, nf_kind_str, instance_id_str) = parse_spiffe_id_segments(&spiffe)
                    .ok_or_else(|| SbiAuthError::Denied {
                        reason: "SPIFFE ID layout mismatch".into(),
                    })?;

                let tenant = TenantId::new(tenant_str).map_err(|_| SbiAuthError::Denied {
                    reason: "invalid tenant".to_string(),
                })?;
                let nf_type = NfType::new(nf_kind_str).map_err(|_| SbiAuthError::Denied {
                    reason: "invalid nf_type".to_string(),
                })?;
                let nf_instance_id =
                    NfInstanceId::new(instance_id_str).map_err(|_| SbiAuthError::Denied {
                        reason: "invalid nf_instance_id".to_string(),
                    })?;

                // 7. Bind the token's workload identity to the transport (mTLS) peer.
                //    A JWT-SVID is a bearer credential: without this check any NF that
                //    obtains a valid token minted for workload A could present it over
                //    its own mTLS channel and be authorized as A (the confused-deputy /
                //    token-replay case in RFC 007 §3.1). `request.peer` is the only
                //    identity we know came from this connection, so the token's claimed
                //    identity must match it.
                match request.peer.nf_instance_id.as_ref() {
                    Some(peer_instance) => {
                        let bound = request.peer.tenant.as_str() == tenant.as_str()
                            && request.peer.nf_type.as_ref().map(|t| t.as_str())
                                == Some(nf_type.as_str())
                            && peer_instance.as_str() == nf_instance_id.as_str();
                        if !bound {
                            lock_or_recover(
                                &opc_redaction::metrics::METRICS.sbi_oauth_validation_total,
                            )
                            .entry(("deny".to_string(), "token_binding_mismatch".to_string()))
                            .and_modify(|c| *c += 1)
                            .or_insert(1);
                            return Err(SbiAuthError::TokenBindingMismatch);
                        }
                    }
                    None => {
                        // No transport peer identity. In production the binding cannot
                        // be verified, so fail closed; in dev/test (no mTLS) allow it.
                        if self.production_mode {
                            lock_or_recover(
                                &opc_redaction::metrics::METRICS.sbi_oauth_validation_total,
                            )
                            .entry(("deny".to_string(), "missing_peer_binding".to_string()))
                            .and_modify(|c| *c += 1)
                            .or_insert(1);
                            return Err(SbiAuthError::MissingPeerBinding);
                        }
                    }
                }

                SbiPeer {
                    spiffe: Some(spiffe),
                    nf_instance_id: Some(nf_instance_id),
                    nf_type: Some(nf_type),
                    tenant,
                    plmn: None,
                    snssai: None,
                }
            }
        };

        let scopes: Vec<String> = claims
            .scope
            .unwrap_or_default()
            .split_whitespace()
            .map(String::from)
            .collect();

        // 8. Enforce OAuth2 scope against the requested service (least
        //    privilege). SBI request paths are `/{service}/v{N}/...` and the
        //    leading service-name segment is the OAuth2 scope (TS 29.510), so a
        //    token must carry the scope for the service it invokes — a token
        //    granted only `nnrf-disc` must not be accepted for an `nnrf-nfm`
        //    operation just because the signature is valid.
        if let Some(required) = required_scope_for_path(&request.path) {
            if !scopes.iter().any(|s| s == required) {
                lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
                    .entry(("deny".to_string(), "insufficient_scope".to_string()))
                    .and_modify(|c| *c += 1)
                    .or_insert(1);
                return Err(SbiAuthError::InsufficientScope);
            }
        }

        // Increment allow metric
        lock_or_recover(&opc_redaction::metrics::METRICS.sbi_oauth_validation_total)
            .entry(("allow".to_string(), "success".to_string()))
            .and_modify(|c| *c += 1)
            .or_insert(1);

        Ok(SbiAuthContext {
            peer,
            scopes,
            access_token: Some(token.clone()),
        })
    }
}

/// The OAuth2 scope required to invoke an SBI request `path`.
///
/// SBI paths are `/{service-name}/v{N}/...` and the leading service-name
/// segment is the OAuth2 scope (TS 29.510). Returns `None` when the path has no
/// leading segment, in which case scope is not enforced (non-service paths such
/// as health/admin endpoints are gated elsewhere, not by service scope).
fn required_scope_for_path(path: &str) -> Option<&str> {
    path.trim_start_matches('/')
        .split('/')
        .next()
        .filter(|segment| !segment.is_empty())
}

fn nrf_uuid(value: &str) -> Option<uuid::Uuid> {
    // The wire UUID format is hyphenated, not a UUID URN or compact hex string.
    uuid::Uuid::parse_str(value)
        .ok()
        .filter(|_| value.len() == 36)
}

fn validate_audience(aud_value: &serde_json::Value, expected_aud: &str) -> bool {
    match aud_value {
        serde_json::Value::String(s) => s == expected_aud,
        serde_json::Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
        _ => false,
    }
}

fn parse_spiffe_id_segments(spiffe_id: &SpiffeId) -> Option<(String, String, String)> {
    let path = spiffe_id.path();
    let mut seg = path.trim_start_matches('/').split('/');
    let mut first = seg.next();
    if first == Some("trust-domain") {
        first = seg.next();
    }
    if first != Some("tenant") {
        return None;
    }
    let tenant = seg.next()?.to_string();
    if seg.next() != Some("ns") {
        return None;
    }
    let _ns = seg.next()?;
    if seg.next() != Some("sa") {
        return None;
    }
    let _sa = seg.next()?;
    if seg.next() != Some("nf") {
        return None;
    }
    let nf_kind = seg.next()?.to_string();
    if seg.next() != Some("instance") {
        return None;
    }
    let instance_id = seg.next()?.to_string();
    if seg.next().is_some() {
        return None;
    }
    Some((tenant, nf_kind, instance_id))
}

/// Token Provider trait for client token acquisition
#[async_trait]
pub trait TokenProvider: Send + Sync {
    /// Obtain a fresh access token granting the requested scopes, e.g. via
    /// the NRF AccessToken service (TS 29.510) or another OAuth2 server.
    ///
    /// Implementations should return an error rather than a token with
    /// fewer scopes than requested; the error string must be free of
    /// credential material.
    async fn get_token(&self, scopes: &[String]) -> Result<BearerToken, String>;
}

#[derive(Debug, Deserialize)]
struct TokenExpiryClaims {
    exp: Option<u64>,
}

/// Bounded client credentials token cache
pub struct ClientTokenCache {
    provider: Arc<dyn TokenProvider>,
    cached: Mutex<HashMap<Vec<String>, (BearerToken, Instant)>>,
    max_entries: usize,
    max_token_ttl: Duration,
}

impl ClientTokenCache {
    /// Create a cache with the default bounds: at most 100 distinct scope
    /// sets, each token assumed valid for 300 seconds after acquisition.
    pub fn new(provider: Arc<dyn TokenProvider>) -> Self {
        Self::new_with_bounds(provider, 100, Duration::from_secs(300))
    }

    /// Create a cache with explicit bounds.
    ///
    /// `max_entries` caps how many distinct (sorted, deduplicated) scope
    /// sets are cached; `max_token_ttl` caps how long an acquired token is
    /// served even when the JWT `exp` claim is farther out. Values are
    /// clamped to at least 1 entry / 1 second.
    pub fn new_with_bounds(
        provider: Arc<dyn TokenProvider>,
        max_entries: usize,
        max_token_ttl: Duration,
    ) -> Self {
        Self {
            provider,
            cached: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
            max_token_ttl: max_token_ttl.max(Duration::from_secs(1)),
        }
    }

    /// Return a token granting `scopes`, from cache when possible.
    ///
    /// The scope set is validated (1–32 scopes, each non-empty, at most 128
    /// characters, no whitespace) then sorted and deduplicated so order
    /// does not fragment the cache. A cached token is reused only while
    /// more than 30 seconds of its TTL remain, refreshing proactively
    /// before expiry. If the acquired token has a JWT `exp` claim, the
    /// effective cache expiry is `min(now + max_token_ttl, exp)`. When the
    /// cache is full the earliest-expiring entry is evicted to admit the new
    /// one. Provider failures are returned as-is; nothing stale is served.
    pub async fn get_token(&self, scopes: &[String]) -> Result<BearerToken, String> {
        if scopes.is_empty() || scopes.len() > 32 {
            return Err("invalid token scope set".to_string());
        }
        if scopes.iter().any(|scope| {
            scope.trim().is_empty() || scope.len() > 128 || scope.contains(char::is_whitespace)
        }) {
            return Err("invalid token scope set".to_string());
        }

        let mut scopes_sorted = scopes.to_vec();
        scopes_sorted.sort();
        scopes_sorted.dedup();

        let now = Instant::now();
        // Check cache with a 30-second buffer
        {
            let lock = lock_or_recover(&self.cached);
            if let Some((token, expiry)) = lock.get(&scopes_sorted) {
                if now + Duration::from_secs(30) < *expiry {
                    return Ok(token.clone());
                }
            }
        }

        // Fetch new token
        let token = self.provider.get_token(scopes).await?;
        let expiry = token_cache_expiry(&token, now, self.max_token_ttl);

        let mut lock = lock_or_recover(&self.cached);
        if lock.len() >= self.max_entries {
            if let Some(oldest_key) = lock
                .iter()
                .min_by_key(|(_, (_, expiry))| *expiry)
                .map(|(key, _)| key.clone())
            {
                lock.remove(&oldest_key);
            }
        }
        lock.insert(scopes_sorted, (token.clone(), expiry));
        Ok(token)
    }
}

fn token_cache_expiry(token: &BearerToken, now: Instant, max_token_ttl: Duration) -> Instant {
    let max_expiry = now + max_token_ttl;
    let Ok(token_data) =
        jsonwebtoken::dangerous::insecure_decode::<TokenExpiryClaims>(token.expose())
    else {
        return max_expiry;
    };
    let Some(exp) = token_data.claims.exp else {
        return max_expiry;
    };
    let current = jsonwebtoken::get_current_timestamp();
    if exp <= current {
        return now;
    }
    now + Duration::from_secs(exp - current).min(max_token_ttl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers::BearerToken;
    use crate::testkit::fixtures::{
        generate_test_token_with_nbf_offset, test_private_key_pem, MockJwksResolver, TokenFixtures,
        TEST_KID, TEST_MODULUS_N,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    const AUD: &str = "amf-audience";
    const ISS: &str = "nrf-issuer";
    const SUB: &str =
        "spiffe://example.com/tenant/default/ns/core/sa/default/nf/amf/instance/amf-01";

    // The mTLS peer matching the SUB token identity (tenant=default,
    // nf_type=amf, instance=amf-01), so positive tests pass the token-binding
    // check. Use `auth_request_with_peer` to exercise mismatch/missing cases.
    fn matching_peer() -> SbiPeer {
        SbiPeer {
            spiffe: SpiffeId::new(SUB).ok(),
            nf_instance_id: NfInstanceId::new("amf-01").ok(),
            nf_type: NfType::new("amf").ok(),
            tenant: TenantId::new("default").unwrap(),
            plmn: None,
            snssai: None,
        }
    }

    fn auth_request(token: &str) -> SbiAuthRequest {
        auth_request_with_peer(token, matching_peer())
    }

    fn auth_request_with_peer(token: &str, peer: SbiPeer) -> SbiAuthRequest {
        SbiAuthRequest {
            method: http::Method::GET,
            path: "/nnrf-disc/v1/nf-instances".to_string(),
            headers: crate::headers::SbiHeaders::default(),
            bearer_token: Some(BearerToken::new(token).unwrap()),
            peer,
        }
    }

    fn production_validator() -> SbiJwtValidator {
        SbiJwtValidator::new(
            Arc::new(MockJwksResolver::new()),
            Duration::from_secs(60),
            AUD.to_string(),
            ISS.to_string(),
            true,
            false,
        )
    }

    struct CountingTokenProvider {
        calls: Arc<AtomicUsize>,
        expire_in_secs: i64,
    }

    #[async_trait::async_trait]
    impl TokenProvider for CountingTokenProvider {
        async fn get_token(&self, _scopes: &[String]) -> Result<BearerToken, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let token = generate_test_token_with_nbf_offset(
                SUB,
                AUD,
                ISS,
                Some("nnrf-nfm".to_string()),
                self.expire_in_secs,
                -10,
            );
            BearerToken::new(token).map_err(|error| error.to_string())
        }
    }

    #[tokio::test]
    async fn client_token_cache_uses_jwt_exp_refresh_window() {
        let calls = Arc::new(AtomicUsize::new(0));
        let provider = Arc::new(CountingTokenProvider {
            calls: calls.clone(),
            expire_in_secs: 20,
        });
        let cache = ClientTokenCache::new_with_bounds(provider, 8, Duration::from_secs(300));
        let scopes = vec!["nnrf-nfm".to_string()];

        let _ = cache.get_token(&scopes).await.unwrap();
        let _ = cache.get_token(&scopes).await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn token_presented_by_wrong_peer_is_denied() {
        // A valid token minted for amf-01, replayed over a different NF's mTLS
        // channel (amf-99). The token signature/claims are all valid; only the
        // transport binding differs. Must be denied (confused-deputy guard).
        let validator = production_validator();
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc");
        let wrong_peer = SbiPeer {
            spiffe: SpiffeId::new(
                "spiffe://example.com/tenant/default/ns/core/sa/default/nf/amf/instance/amf-99",
            )
            .ok(),
            nf_instance_id: NfInstanceId::new("amf-99").ok(),
            nf_type: NfType::new("amf").ok(),
            tenant: TenantId::new("default").unwrap(),
            plmn: None,
            snssai: None,
        };
        let err = validator
            .authorize(&auth_request_with_peer(&token, wrong_peer))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::TokenBindingMismatch));
    }

    #[tokio::test]
    async fn missing_peer_binding_in_production_is_denied() {
        // No transport peer identity in production: the token cannot be bound
        // to the connection, so it must fail closed.
        let validator = production_validator();
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc");
        let no_peer = SbiPeer {
            spiffe: None,
            nf_instance_id: None,
            nf_type: None,
            tenant: TenantId::new("default").unwrap(),
            plmn: None,
            snssai: None,
        };
        let err = validator
            .authorize(&auth_request_with_peer(&token, no_peer))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::MissingPeerBinding));
    }

    fn request_for_path(token: &str, path: &str) -> SbiAuthRequest {
        SbiAuthRequest {
            method: http::Method::POST,
            path: path.to_string(),
            headers: crate::headers::SbiHeaders::default(),
            bearer_token: Some(BearerToken::new(token).unwrap()),
            peer: matching_peer(),
        }
    }

    #[tokio::test]
    async fn insufficient_scope_for_service_is_denied() {
        // A token scoped only for nnrf-disc invoking an nnrf-nfm operation:
        // the signature/claims/binding are all valid, but the scope does not
        // cover the requested service.
        let validator = production_validator();
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc");
        let err = validator
            .authorize(&request_for_path(
                &token,
                "/nnrf-nfm/v1/nf-instances/amf-01",
            ))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::InsufficientScope));
    }

    #[tokio::test]
    async fn sufficient_scope_for_service_is_allowed() {
        let validator = production_validator();
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc nnrf-nfm");
        assert!(validator
            .authorize(&request_for_path(
                &token,
                "/nnrf-nfm/v1/nf-instances/amf-01"
            ))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn valid_token_returns_expected_peer_and_scopes() {
        let validator = production_validator();
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc nnrf-nfm");
        let ctx = validator.authorize(&auth_request(&token)).await.unwrap();

        assert_eq!(ctx.peer.tenant, TenantId::new("default").unwrap());
        assert_eq!(
            ctx.peer.nf_instance_id.as_ref().map(|id| id.as_str()),
            Some("amf-01")
        );
        assert_eq!(ctx.peer.nf_type.as_ref().map(|t| t.as_str()), Some("amf"));
        assert_eq!(
            ctx.scopes,
            vec!["nnrf-disc".to_string(), "nnrf-nfm".to_string()]
        );
    }

    #[tokio::test]
    async fn expired_token_is_denied() {
        let validator = production_validator();
        let token = TokenFixtures::expired(SUB, AUD, ISS);
        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn wrong_audience_is_denied() {
        let validator = production_validator();
        let token = TokenFixtures::bad_audience(SUB, ISS);
        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn wrong_issuer_is_denied() {
        let validator = production_validator();
        let token = generate_test_token_with_nbf_offset(SUB, AUD, "evil-issuer", None, 3600, -10);
        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn future_nbf_is_denied() {
        let validator = production_validator();
        let token = generate_test_token_with_nbf_offset(SUB, AUD, ISS, None, 3600, 3600);
        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn missing_kid_is_denied() {
        let validator = production_validator();
        let private_key = test_private_key_pem();
        let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(private_key.as_bytes()).unwrap();
        let now = jsonwebtoken::get_current_timestamp();
        let claims = SvidClaims {
            iss: ISS.to_string(),
            sub: SUB.to_string(),
            aud: serde_json::Value::String(AUD.to_string()),
            exp: now + 3600,
            nbf: Some(now - 10),
            scope: Some("nnrf-disc".to_string()),
        };
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        let token = jsonwebtoken::encode(&header, &claims, &encoding_key).unwrap();

        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn hs256_token_signed_with_public_key_material_is_denied() {
        // Key-confusion attack: an attacker who knows the RS256 public key
        // (it is published in the JWKS) signs a token with HS256 using that
        // public material as the HMAC secret. A validator that honours the
        // token's own alg header instead of pinning RS256 would verify the
        // HMAC against the same bytes and accept the forgery.
        let validator = production_validator();
        let now = jsonwebtoken::get_current_timestamp();
        let claims = SvidClaims {
            iss: ISS.to_string(),
            sub: SUB.to_string(),
            aud: serde_json::Value::String(AUD.to_string()),
            exp: now + 3600,
            nbf: Some(now - 10),
            scope: Some("nnrf-disc".to_string()),
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(TEST_KID.to_string());
        let forged_secret = jsonwebtoken::EncodingKey::from_secret(TEST_MODULUS_N.as_bytes());
        let token = jsonwebtoken::encode(&header, &claims, &forged_secret).unwrap();

        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Denied { .. }));
    }

    #[tokio::test]
    async fn unknown_kid_fails_closed_internal() {
        let empty_resolver = crate::auth::Jwks { keys: vec![] };
        struct EmptyResolver(crate::auth::Jwks);
        #[async_trait::async_trait]
        impl JwksResolver for EmptyResolver {
            async fn fetch_jwks(&self) -> Result<Jwks, String> {
                Ok(self.0.clone())
            }
        }
        let validator = SbiJwtValidator::new(
            Arc::new(EmptyResolver(empty_resolver)),
            Duration::from_secs(60),
            AUD.to_string(),
            ISS.to_string(),
            true,
            false,
        );
        let token = TokenFixtures::valid(SUB, AUD, ISS, "nnrf-disc");
        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(matches!(err, SbiAuthError::Internal { .. }));
    }

    #[tokio::test]
    async fn dev_bypass_allows_mock_token_when_not_production() {
        let validator = SbiJwtValidator::new(
            Arc::new(MockJwksResolver::new()),
            Duration::from_secs(60),
            AUD.to_string(),
            ISS.to_string(),
            false, // not production
            true,  // bypass enabled
        );
        let ctx = validator
            .authorize(&auth_request("mock-token-test"))
            .await
            .unwrap();
        assert_eq!(ctx.peer.tenant, TenantId::new("default").unwrap());
        assert_eq!(
            ctx.peer.nf_instance_id.as_ref().map(|id| id.as_str()),
            Some("mock-instance")
        );
        assert_eq!(ctx.peer.nf_type.as_ref().map(|t| t.as_str()), Some("amf"));
    }

    #[tokio::test]
    async fn non_rs256_algorithm_with_unknown_kid_is_denied_without_jwks_fetch() {
        struct CountingEmptyResolver(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl JwksResolver for CountingEmptyResolver {
            async fn fetch_jwks(&self) -> Result<Jwks, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Jwks { keys: vec![] })
            }
        }

        let fetches = Arc::new(AtomicUsize::new(0));
        let validator = SbiJwtValidator::new(
            Arc::new(CountingEmptyResolver(fetches.clone())),
            Duration::from_secs(60),
            AUD.to_string(),
            ISS.to_string(),
            true,
            false,
        );
        let now = jsonwebtoken::get_current_timestamp();
        let claims = SvidClaims {
            iss: ISS.to_string(),
            sub: SUB.to_string(),
            aud: serde_json::Value::String(AUD.to_string()),
            exp: now + 3600,
            nbf: Some(now - 10),
            scope: Some("nnrf-disc".to_string()),
        };
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some("untrusted-attacker-kid".to_string());
        let forged_secret = jsonwebtoken::EncodingKey::from_secret(b"attacker-secret");
        let token = jsonwebtoken::encode(&header, &claims, &forged_secret).unwrap();

        let err = validator
            .authorize(&auth_request(&token))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SbiAuthError::Denied { .. }),
            "non-RS256 token must be Denied (401 invalid_token), got {err:?}"
        );
        assert_eq!(
            fetches.load(Ordering::SeqCst),
            0,
            "non-RS256 header must not trigger JWKS fetch"
        );
    }
}
