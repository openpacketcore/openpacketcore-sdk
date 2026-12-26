//! RFC 8414 OAuth 2.0 Authorization Server Metadata discovery URL construction
//! and metadata validation helpers.
//!
//! Implements:
//! - **RFC 8414 §2**: issuer identifier validation (`"https"` scheme, non-empty
//!   host, no userinfo, and no query or fragment components) and endpoint/claim
//!   invariants (`jwks_uri` HTTPS requirement, prohibition of `"none"` signing
//!   algorithm).
//! - **RFC 8414 §§3, 3.1**: well-known URI path insertion between the authority
//!   (`host[:port]`) and the issuer path component, removing any terminating
//!   `"/"` from the issuer path prior to insertion.
//! - **RFC 8414 §3.2**: metadata response array non-emptiness rules.
//! - **RFC 8414 §§3.3, 4**: exact Unicode code-point-to-code-point `issuer`
//!   equality verification without normalization, case folding, port elision,
//!   or trailing-slash coalescing.

use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use thiserror::Error;

/// Default RFC 8414 §3 / §7.3.1 well-known URI suffix for OAuth 2.0
/// Authorization Server Metadata (`/.well-known/oauth-authorization-server`).
pub const WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER: &str = "oauth-authorization-server";

/// Validation or discovery error for RFC 8414 OAuth 2.0 Authorization Server
/// Metadata operations.
///
/// Error variants intentionally carry no raw untrusted URLs or response payload
/// bytes so they remain safe to log and surface without leaking sensitive paths
/// or tokens.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OAuthMetadataError {
    /// The issuer identifier is empty, contains whitespace/control characters,
    /// or is not a syntactically valid URL.
    #[error("invalid OAuth issuer identifier URL")]
    InvalidIssuerUrl,
    /// The issuer identifier does not use the mandatory `"https"` scheme
    /// (RFC 8414 §2).
    #[error("OAuth issuer identifier must use the https scheme")]
    NonHttpsScheme,
    /// The issuer identifier lacks a host component (RFC 8414 §2).
    #[error("OAuth issuer identifier must include a host component")]
    MissingHost,
    /// The issuer identifier authority contains userinfo (`user@...`), which is
    /// disallowed on trusted OAuth issuer and endpoint URLs.
    #[error("OAuth URL authority must not contain userinfo credentials")]
    UserinfoNotAllowed,
    /// The issuer identifier contains a query component (`?...`), violating
    /// RFC 8414 §2.
    #[error("OAuth issuer identifier must not contain a query component")]
    IssuerHasQuery,
    /// The issuer identifier contains a fragment component (`#...`), violating
    /// RFC 8414 §2.
    #[error("OAuth issuer identifier must not contain a fragment component")]
    IssuerHasFragment,
    /// The issuer path contains `.` or `..` dot-segments that could traverse
    /// outside the `/.well-known/` prefix.
    #[error("OAuth issuer identifier path must not contain dot-segments")]
    PathTraversalNotAllowed,
    /// The supplied RFC 5785 well-known URI suffix is empty or contains invalid
    /// path characters.
    #[error("invalid RFC 8414 well-known URI suffix")]
    InvalidWellKnownSuffix,
    /// The metadata response payload is not valid JSON matching the RFC 8414 §2
    /// object structure.
    #[error("invalid OAuth authorization server metadata JSON")]
    MalformedMetadataJson,
    /// The metadata document's `issuer` value is not identical code-point for
    /// code-point to the expected issuer identifier (RFC 8414 §§3.3, 4).
    #[error("OAuth metadata issuer does not match expected issuer identifier")]
    IssuerMismatch,
    /// An advertised metadata endpoint URL (such as `jwks_uri` or
    /// `token_endpoint`) violates HTTPS or URL safety requirements
    /// (RFC 8414 §2, RFC 6749 §§3.1–3.2).
    #[error("OAuth metadata endpoint URL is invalid or non-HTTPS")]
    InvalidEndpointUrl {
        /// Static metadata field name that failed validation.
        field: &'static str,
    },
    /// A metadata signing-algorithm list contains `"none"`, which RFC 8414 §2
    /// explicitly forbids.
    #[error("OAuth metadata signing algorithms must not include 'none'")]
    ForbiddenNoneAlgorithm,
    /// A metadata array claim was present with zero elements, violating
    /// RFC 8414 §3.2 ("Claims with zero elements MUST be omitted").
    #[error("OAuth metadata array claim '{field}' must be omitted when empty")]
    EmptyMetadataArray {
        /// Static metadata field name that contained zero elements.
        field: &'static str,
    },
}

/// Subset of RFC 8414 §2 (and RFC 8628 §4) OAuth 2.0 Authorization Server
/// Metadata fields used by SBI and operational console OAuth discovery.
///
/// Unknown additional metadata parameters permitted by RFC 8414 §2 are ignored
/// during deserialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthAuthorizationServerMetadata {
    /// Authorization server's issuer identifier URL (REQUIRED, RFC 8414 §2).
    pub issuer: String,
    /// URL of the authorization server's OAuth 2.0 authorization endpoint
    /// (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// URL of the authorization server's OAuth 2.0 token endpoint
    /// (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// URL of the authorization server's JWK Set document; MUST use `"https"`
    /// when present (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// URL of the authorization server's OAuth 2.0 Dynamic Client Registration
    /// endpoint (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// List of OAuth 2.0 `scope` values supported (RECOMMENDED, RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    /// List of OAuth 2.0 `response_type` values supported (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_types_supported: Option<Vec<String>>,
    /// List of OAuth 2.0 `response_mode` values supported (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_modes_supported: Option<Vec<String>>,
    /// List of OAuth 2.0 grant type values supported (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_types_supported: Option<Vec<String>>,
    /// List of client authentication methods supported at the token endpoint
    /// (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// List of JWS signing algorithms supported at the token endpoint; `"none"`
    /// MUST NOT be used (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_signing_alg_values_supported: Option<Vec<String>>,
    /// URL of the authorization server's OAuth 2.0 revocation endpoint
    /// (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// URL of the authorization server's OAuth 2.0 introspection endpoint
    /// (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,
    /// List of PKCE code challenge methods supported (RFC 8414 §2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    /// URL of the authorization server's OAuth 2.0 device authorization
    /// endpoint (RFC 8628 §4).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
}

impl OAuthAuthorizationServerMetadata {
    /// Parse an RFC 8414 §3.2 JSON metadata response body and validate it
    /// against `expected_issuer` per RFC 8414 §§2, 3.2, 3.3, and 4.
    pub fn parse_and_validate(
        json_bytes: &[u8],
        expected_issuer: &str,
    ) -> Result<Self, OAuthMetadataError> {
        validate_oauth_issuer_url(expected_issuer)?;
        let metadata: Self = serde_json::from_slice(json_bytes)
            .map_err(|_| OAuthMetadataError::MalformedMetadataJson)?;
        metadata.validate(expected_issuer)?;
        Ok(metadata)
    }

    /// Validate a parsed metadata document against `expected_issuer` per
    /// RFC 8414 §§2, 3.2, 3.3, and 4.
    pub fn validate(&self, expected_issuer: &str) -> Result<(), OAuthMetadataError> {
        verify_oauth_metadata_issuer(expected_issuer, &self.issuer)?;

        for (field, endpoint) in [
            ("authorization_endpoint", &self.authorization_endpoint),
            ("token_endpoint", &self.token_endpoint),
            ("jwks_uri", &self.jwks_uri),
            ("registration_endpoint", &self.registration_endpoint),
            ("revocation_endpoint", &self.revocation_endpoint),
            ("introspection_endpoint", &self.introspection_endpoint),
            (
                "device_authorization_endpoint",
                &self.device_authorization_endpoint,
            ),
        ] {
            if let Some(url) = endpoint {
                validate_https_endpoint_url(url, field)?;
            }
        }

        for (field, list) in [
            ("scopes_supported", &self.scopes_supported),
            ("response_types_supported", &self.response_types_supported),
            ("response_modes_supported", &self.response_modes_supported),
            ("grant_types_supported", &self.grant_types_supported),
            (
                "token_endpoint_auth_methods_supported",
                &self.token_endpoint_auth_methods_supported,
            ),
            (
                "token_endpoint_auth_signing_alg_values_supported",
                &self.token_endpoint_auth_signing_alg_values_supported,
            ),
            (
                "code_challenge_methods_supported",
                &self.code_challenge_methods_supported,
            ),
        ] {
            if let Some(items) = list {
                if items.is_empty() {
                    return Err(OAuthMetadataError::EmptyMetadataArray { field });
                }
            }
        }

        if let Some(algs) = &self.token_endpoint_auth_signing_alg_values_supported {
            if algs.iter().any(|alg| alg.eq_ignore_ascii_case("none")) {
                return Err(OAuthMetadataError::ForbiddenNoneAlgorithm);
            }
        }

        Ok(())
    }
}

/// Validate an OAuth 2.0 issuer identifier URL per RFC 8414 §2.
///
/// The issuer identifier MUST use the `"https"` scheme, have a non-empty host
/// component (without userinfo credentials), and MUST NOT contain query (`?`)
/// or fragment (`#`) components or `.`/`..` path-traversal segments.
pub fn validate_oauth_issuer_url(issuer: &str) -> Result<(), OAuthMetadataError> {
    let _ = parse_issuer_parts(issuer)?;
    Ok(())
}

/// Build the RFC 8414 §3 / §3.1 OAuth 2.0 Authorization Server Metadata
/// discovery URL using the default `oauth-authorization-server` well-known
/// suffix.
///
/// Per RFC 8414 §3.1:
/// - `https://example.com` -> `https://example.com/.well-known/oauth-authorization-server`
/// - `https://example.com/` -> `https://example.com/.well-known/oauth-authorization-server`
/// - `https://example.com/issuer1` -> `https://example.com/.well-known/oauth-authorization-server/issuer1`
/// - `https://example.com/issuer1/` -> `https://example.com/.well-known/oauth-authorization-server/issuer1`
pub fn oauth_authorization_server_metadata_url(issuer: &str) -> Result<String, OAuthMetadataError> {
    oauth_metadata_url_with_suffix(issuer, WELL_KNOWN_OAUTH_AUTHORIZATION_SERVER)
}

/// Build an RFC 8414 §3 / §3.1 well-known metadata URL for `issuer` using a
/// caller-specified RFC 5785 well-known URI suffix (e.g.
/// `"oauth-authorization-server"` or `"openid-configuration"`).
///
/// Inserts `"/.well-known/<well_known_suffix>"` between the authority
/// (`host[:port]`) and the issuer path component after removing any terminating
/// `"/"` from the issuer path (RFC 8414 §3.1).
pub fn oauth_metadata_url_with_suffix(
    issuer: &str,
    well_known_suffix: &str,
) -> Result<String, OAuthMetadataError> {
    validate_well_known_suffix(well_known_suffix)?;
    let (authority, normalized_path) = parse_issuer_parts(issuer)?;
    let metadata_url =
        format!("https://{authority}/.well-known/{well_known_suffix}{normalized_path}");
    metadata_url
        .parse::<http::Uri>()
        .map_err(|_| OAuthMetadataError::InvalidIssuerUrl)?;
    Ok(metadata_url)
}

/// Verify that the `issuer` member returned in an authorization server metadata
/// document is identical to the expected issuer identifier per RFC 8414 §§3.3
/// and 4.
///
/// Performs first an RFC 8414 §2 check on `expected_issuer` and then an exact
/// Unicode code-point-to-code-point comparison (`expected_issuer == metadata_issuer`)
/// without Unicode normalization, case folding, default-port elision, or
/// trailing-slash equivalence.
pub fn verify_oauth_metadata_issuer(
    expected_issuer: &str,
    metadata_issuer: &str,
) -> Result<(), OAuthMetadataError> {
    validate_oauth_issuer_url(expected_issuer)?;
    if expected_issuer != metadata_issuer {
        return Err(OAuthMetadataError::IssuerMismatch);
    }
    Ok(())
}

fn parse_issuer_parts(issuer: &str) -> Result<(&str, &str), OAuthMetadataError> {
    if issuer.is_empty()
        || issuer.trim() != issuer
        || issuer
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
    {
        return Err(OAuthMetadataError::InvalidIssuerUrl);
    }

    // Check fragment and query delimiters explicitly on the raw string so even
    // empty trailing `?` or `#` components are rejected per RFC 8414 §2.
    if issuer.contains('#') {
        return Err(OAuthMetadataError::IssuerHasFragment);
    }
    if issuer.contains('?') {
        return Err(OAuthMetadataError::IssuerHasQuery);
    }

    let rest = match issuer.strip_prefix("https://") {
        Some(rest) => rest,
        None => {
            if let Some((scheme, _)) = issuer.split_once("://") {
                if !scheme.is_empty()
                    && scheme
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_alphabetic())
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                {
                    return Err(OAuthMetadataError::NonHttpsScheme);
                }
            }
            return Err(OAuthMetadataError::InvalidIssuerUrl);
        }
    };

    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    validate_authority(authority)?;

    // RFC 8414 §3.1: "If the issuer identifier value contains a path component,
    // any terminating "/" MUST be removed before inserting "/.well-known/" and
    // the well-known URI suffix between the host component and the path component."
    let normalized_path = raw_path.strip_suffix('/').unwrap_or(raw_path);
    if !normalized_path.is_empty() {
        for segment in normalized_path[1..].split('/') {
            if segment.is_empty() {
                return Err(OAuthMetadataError::InvalidIssuerUrl);
            }
            if segment == "." || segment == ".." {
                return Err(OAuthMetadataError::PathTraversalNotAllowed);
            }
        }
    }

    issuer
        .parse::<http::Uri>()
        .map_err(|_| OAuthMetadataError::InvalidIssuerUrl)?;

    Ok((authority, normalized_path))
}

fn validate_authority(authority: &str) -> Result<(), OAuthMetadataError> {
    if authority.is_empty() {
        return Err(OAuthMetadataError::MissingHost);
    }
    if authority.contains('@') {
        return Err(OAuthMetadataError::UserinfoNotAllowed);
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_literal, remainder)) = after_open.split_once(']') else {
            return Err(OAuthMetadataError::InvalidIssuerUrl);
        };
        if ipv6_literal.is_empty() || ipv6_literal.parse::<Ipv6Addr>().is_err() {
            return Err(OAuthMetadataError::InvalidIssuerUrl);
        }
        if let Some(port_str) = remainder.strip_prefix(':') {
            validate_port(port_str)?;
        } else if !remainder.is_empty() {
            return Err(OAuthMetadataError::InvalidIssuerUrl);
        }
        return Ok(());
    }

    if authority.contains(']') {
        return Err(OAuthMetadataError::InvalidIssuerUrl);
    }

    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                // Unbracketed IPv6 literal or duplicate port separator.
                return Err(OAuthMetadataError::InvalidIssuerUrl);
            }
            (h, Some(p))
        }
        None => (authority, None),
    };

    if host.is_empty() {
        return Err(OAuthMetadataError::MissingHost);
    }
    if !host.bytes().all(is_reg_name_char) {
        return Err(OAuthMetadataError::InvalidIssuerUrl);
    }
    if let Some(port_str) = port_opt {
        validate_port(port_str)?;
    }

    Ok(())
}

fn validate_port(port_str: &str) -> Result<(), OAuthMetadataError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OAuthMetadataError::InvalidIssuerUrl);
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| OAuthMetadataError::InvalidIssuerUrl)?;
    if port == 0 {
        return Err(OAuthMetadataError::InvalidIssuerUrl);
    }
    Ok(())
}

fn is_reg_name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
}

fn validate_well_known_suffix(suffix: &str) -> Result<(), OAuthMetadataError> {
    if suffix.is_empty()
        || suffix == "."
        || suffix == ".."
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(OAuthMetadataError::InvalidWellKnownSuffix);
    }
    Ok(())
}

fn validate_https_endpoint_url(url: &str, field: &'static str) -> Result<(), OAuthMetadataError> {
    let err = || OAuthMetadataError::InvalidEndpointUrl { field };
    if url.is_empty()
        || url.trim() != url
        || url.contains('#')
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\')
    {
        return Err(err());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(err());
    };
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    validate_authority(&rest[..authority_end]).map_err(|_| err())?;
    url.parse::<http::Uri>().map_err(|_| err())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc8414_well_known_path_insertion_handles_root_ports_paths_and_trailing_slashes() {
        let cases = [
            // RFC 8414 §3.1 root issuer without path
            (
                "https://example.com",
                "https://example.com/.well-known/oauth-authorization-server",
            ),
            // Root issuer with terminating "/"
            (
                "https://example.com/",
                "https://example.com/.well-known/oauth-authorization-server",
            ),
            // RFC 8414 §3.1 single-segment path example
            (
                "https://example.com/issuer1",
                "https://example.com/.well-known/oauth-authorization-server/issuer1",
            ),
            // RFC 8414 §3.1 single-segment path with terminating "/" removed before insertion
            (
                "https://example.com/issuer1/",
                "https://example.com/.well-known/oauth-authorization-server/issuer1",
            ),
            // RFC 014 §10.3 multi-segment tenant issuer example
            (
                "https://auth.example/tenant/a",
                "https://auth.example/.well-known/oauth-authorization-server/tenant/a",
            ),
            // Custom port with root, single-segment, and trailing-slash multi-segment path
            (
                "https://example.com:8443",
                "https://example.com:8443/.well-known/oauth-authorization-server",
            ),
            (
                "https://example.com:8443/",
                "https://example.com:8443/.well-known/oauth-authorization-server",
            ),
            (
                "https://example.com:8443/a/b/",
                "https://example.com:8443/.well-known/oauth-authorization-server/a/b",
            ),
            // Bracketed IPv6 literal with custom port and path
            (
                "https://[2001:db8::1]:8443/nrf/oauth",
                "https://[2001:db8::1]:8443/.well-known/oauth-authorization-server/nrf/oauth",
            ),
        ];

        for (issuer, expected) in cases {
            assert_eq!(
                oauth_authorization_server_metadata_url(issuer).as_deref(),
                Ok(expected),
                "issuer: {issuer}"
            );
        }

        // RFC 8414 §3 / §5 explicit well-known suffix selection (`openid-configuration`)
        assert_eq!(
            oauth_metadata_url_with_suffix("https://example.com/issuer1", "openid-configuration")
                .as_deref(),
            Ok("https://example.com/.well-known/openid-configuration/issuer1")
        );
    }

    #[test]
    fn rfc8414_rejects_http_query_fragment_userinfo_traversal_and_malformed_issuers() {
        let invalid_cases = [
            ("http://example.com", OAuthMetadataError::NonHttpsScheme),
            (
                "http://example.com/issuer1",
                OAuthMetadataError::NonHttpsScheme,
            ),
            ("ftp://example.com", OAuthMetadataError::NonHttpsScheme),
            ("HTTPS://example.com", OAuthMetadataError::NonHttpsScheme),
            (
                "https://example.com?a=1",
                OAuthMetadataError::IssuerHasQuery,
            ),
            (
                "https://example.com/issuer1?tenant=a",
                OAuthMetadataError::IssuerHasQuery,
            ),
            ("https://example.com?", OAuthMetadataError::IssuerHasQuery),
            (
                "https://example.com#frag",
                OAuthMetadataError::IssuerHasFragment,
            ),
            (
                "https://example.com/issuer1#section",
                OAuthMetadataError::IssuerHasFragment,
            ),
            (
                "https://example.com#",
                OAuthMetadataError::IssuerHasFragment,
            ),
            (
                "https://user@example.com/issuer1",
                OAuthMetadataError::UserinfoNotAllowed,
            ),
            (
                "https://user:secret@example.com",
                OAuthMetadataError::UserinfoNotAllowed,
            ),
            ("https://", OAuthMetadataError::MissingHost),
            ("https:///issuer1", OAuthMetadataError::MissingHost),
            ("https://:8443/issuer1", OAuthMetadataError::MissingHost),
            (
                "https://example.com/../admin",
                OAuthMetadataError::PathTraversalNotAllowed,
            ),
            (
                "https://example.com/./issuer1",
                OAuthMetadataError::PathTraversalNotAllowed,
            ),
            (
                "https://example.com//issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            (
                "https://example.com:/issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            (
                "https://example.com:0/issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            (
                "https://example.com:99999/issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            (
                "https://[not-ipv6]/issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            (
                "https://2001:db8::1/issuer1",
                OAuthMetadataError::InvalidIssuerUrl,
            ),
            ("/relative/issuer", OAuthMetadataError::InvalidIssuerUrl),
            ("example.com/issuer1", OAuthMetadataError::InvalidIssuerUrl),
            (" https://example.com", OAuthMetadataError::InvalidIssuerUrl),
            ("", OAuthMetadataError::InvalidIssuerUrl),
        ];

        for (issuer, expected_err) in invalid_cases {
            let err = oauth_authorization_server_metadata_url(issuer).unwrap_err();
            assert_eq!(err, expected_err, "issuer: {issuer}");
            // Ensure no raw credential or untrusted input leaks in Display/Debug.
            assert!(!err.to_string().contains("secret"));
            assert!(!format!("{err:?}").contains("secret"));
        }

        for bad_suffix in [
            "",
            "a/b",
            "..",
            ".",
            "oauth?x=1",
            "oauth#frag",
            "oauth server",
        ] {
            assert_eq!(
                oauth_metadata_url_with_suffix("https://example.com", bad_suffix),
                Err(OAuthMetadataError::InvalidWellKnownSuffix),
                "suffix: {bad_suffix}"
            );
        }
    }

    #[test]
    fn rfc8414_section_3_3_enforces_exact_code_point_issuer_equality_and_endpoint_rules() {
        let expected = "https://auth.example/tenant/a";
        let valid_doc = json!({
            "issuer": "https://auth.example/tenant/a",
            "authorization_endpoint": "https://auth.example/tenant/a/authorize",
            "token_endpoint": "https://auth.example/tenant/a/token",
            "jwks_uri": "https://auth.example/tenant/a/jwks.json",
            "scopes_supported": ["nnrf-disc", "nnrf-nfm"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "client_credentials"],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
            "code_challenge_methods_supported": ["S256"],
            "device_authorization_endpoint": "https://auth.example/tenant/a/device"
        });

        let parsed = OAuthAuthorizationServerMetadata::parse_and_validate(
            valid_doc.to_string().as_bytes(),
            expected,
        )
        .expect("valid RFC 8414 metadata");
        assert_eq!(parsed.issuer, expected);
        assert_eq!(
            parsed.jwks_uri.as_deref(),
            Some("https://auth.example/tenant/a/jwks.json")
        );

        // RFC 8414 §§3.3, 4: trailing slash, uppercase host, explicit :443 port,
        // or different tenant/host MUST all be rejected as IssuerMismatch.
        for mismatched in [
            "https://auth.example/tenant/a/",
            "https://AUTH.EXAMPLE/tenant/a",
            "https://auth.example:443/tenant/a",
            "https://auth.example/tenant/b",
            "https://evil.example/tenant/a",
        ] {
            assert_eq!(
                verify_oauth_metadata_issuer(expected, mismatched),
                Err(OAuthMetadataError::IssuerMismatch),
                "must reject mismatched returned issuer: {mismatched}"
            );
            let mut bad_doc = valid_doc.clone();
            bad_doc["issuer"] = json!(mismatched);
            assert_eq!(
                OAuthAuthorizationServerMetadata::parse_and_validate(
                    bad_doc.to_string().as_bytes(),
                    expected,
                ),
                Err(OAuthMetadataError::IssuerMismatch)
            );
        }

        // RFC 8414 §2: jwks_uri and protocol endpoints MUST use https without userinfo/fragment.
        let mut insecure_jwks = valid_doc.clone();
        insecure_jwks["jwks_uri"] = json!("http://auth.example/tenant/a/jwks.json");
        assert_eq!(
            OAuthAuthorizationServerMetadata::parse_and_validate(
                insecure_jwks.to_string().as_bytes(),
                expected,
            ),
            Err(OAuthMetadataError::InvalidEndpointUrl { field: "jwks_uri" })
        );

        // RFC 8414 §2: "none" signing algorithm MUST NOT be used.
        let mut none_alg = valid_doc.clone();
        none_alg["token_endpoint_auth_signing_alg_values_supported"] = json!(["RS256", "none"]);
        assert_eq!(
            OAuthAuthorizationServerMetadata::parse_and_validate(
                none_alg.to_string().as_bytes(),
                expected,
            ),
            Err(OAuthMetadataError::ForbiddenNoneAlgorithm)
        );

        // RFC 8414 §3.2: claims with zero elements MUST be omitted from the response.
        let mut empty_scopes = valid_doc;
        empty_scopes["scopes_supported"] = json!([]);
        assert_eq!(
            OAuthAuthorizationServerMetadata::parse_and_validate(
                empty_scopes.to_string().as_bytes(),
                expected,
            ),
            Err(OAuthMetadataError::EmptyMetadataArray {
                field: "scopes_supported"
            })
        );
    }
}
