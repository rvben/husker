//! Digest-pinned boot-bundle reference parsing and local signature checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine as _;
use reqwest::Url;
use ring::signature;

use super::config::{KeyAlgorithm, ParsedTrustKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleTransport {
    Oci {
        registry: String,
        repository: String,
        /// Registry distribution base URL (`https://...` or loopback HTTP).
        registry_base: String,
        /// Token endpoint for anonymous/private pull tokens.
        token_url: String,
        service: String,
        /// Manifest digest the artifact must hash to.
        manifest_digest: String,
    },
    Https {
        url: String,
        origin: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBundleReference {
    /// Identity digest (`sha256:<64hex>`): OCI manifest digest for `oci://`,
    /// archive-bytes digest for `https://`.
    pub digest: String,
    pub transport: BundleTransport,
}

fn valid_repository_path(path: &str, allow_colon_in_host: bool) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('@')
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.bytes().any(|b| b.is_ascii_uppercase())
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:".contains(&b))
    {
        return false;
    }
    let mut parts = path.split('/');
    let Some(host) = parts.next() else {
        return false;
    };
    if host.is_empty() || host.contains('@') {
        return false;
    }
    if host.contains(':') {
        if !allow_colon_in_host {
            return false;
        }
        let Some((name, port)) = host.rsplit_once(':') else {
            return false;
        };
        if name.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let mut has_path = false;
    for segment in parts {
        has_path = true;
        if segment.is_empty()
            || segment.contains(':')
            || !segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
            || !segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !segment
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return false;
        }
    }
    has_path
}

fn strip_host_port(host: &str) -> &str {
    let host = host.trim_matches(['[', ']']);
    if let Some((name, port)) = host.rsplit_once(':')
        && !name.contains(':')
        && !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return name;
    }
    host
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let host = strip_host_port(host);
    host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]"
}

pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn embedded_ipv4(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    if octets[0] == 0
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
        || (octets[0] & 0xf0) == 240
    {
        return false;
    }
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_documentation()
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    // Unique-local fc00::/7, link-local fe80::/10, deprecated site-local fec0::/10,
    // and Teredo 2001:0::/32.
    if (segments[0] & 0xfe00) == 0xfc00
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        || (segments[0] == 0x2001 && segments[1] == 0)
    {
        return false;
    }
    // IPv4-mapped ::ffff:0:0/96.
    if segments[0..5] == [0, 0, 0, 0, 0] && segments[5] == 0xffff {
        return is_public_ipv4(embedded_ipv4(segments[6], segments[7]));
    }
    // IPv4-compatible ::/96.
    if segments[0..6] == [0, 0, 0, 0, 0, 0] {
        return is_public_ipv4(embedded_ipv4(segments[6], segments[7]));
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48.
    if segments[0] == 0x0064 && segments[1] == 0xff9b {
        if segments[2..6] == [0, 0, 0, 0] || segments[2] == 0x0001 {
            return is_public_ipv4(embedded_ipv4(segments[6], segments[7]));
        }
        return false;
    }
    // 6to4 2002::/16 embeds IPv4 in segments 1 and 2.
    if segments[0] == 0x2002 {
        return is_public_ipv4(embedded_ipv4(segments[1], segments[2]));
    }
    true
}
fn parse_numeric_ipv4(host: &str) -> Option<Ipv4Addr> {
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|part| part.is_empty()) {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in &parts {
        let value = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part[1..].bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u64::from_str_radix(&part[1..], 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()?
        };
        numbers.push(value);
    }
    let (last, rest) = numbers.split_last()?;
    if rest.iter().any(|value| *value > 255) {
        return None;
    }
    let last_bits = 8 * (5 - numbers.len() as u32);
    if *last >= (1u64 << last_bits) {
        return None;
    }
    let prefix = rest.iter().fold(0u64, |acc, value| (acc << 8) | value);
    let full = (prefix << last_bits) | *last;
    Some(Ipv4Addr::from(full as u32))
}

fn canonical_host(host: &str) -> Option<String> {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    if let Some(ip) = parse_numeric_ipv4(host) {
        return Some(ip.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    Some(host.to_ascii_lowercase())
}

/// Whether a host is a public internet destination (not localhost, a
/// private/link-local IP, or a local-only hostname). Used to keep
/// `allow_public_pulls` from turning into an internal-network fetch primitive.
pub(crate) fn is_public_host(host: &str) -> bool {
    // Canonicalize through the URL parser so alternate IPv4 spellings
    // (`2130706433`, `0x7f000001`, `10.1`, ...) become their dotted-quad form
    // before classification, matching what reqwest will actually connect to.
    let parsed = Url::parse(&format!("https://{host}"));
    let canonical = match parsed {
        Ok(url) => match url.host_str() {
            Some(host) => host.to_string(),
            None => return false,
        },
        Err(_) => return false,
    };
    let Some(host) = canonical_host(&canonical) else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || is_loopback_host(&host)
    {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => is_public_ip(ip),
        Err(_) => true,
    }
}

pub(crate) fn canonical_registry(host: &str) -> &str {
    match host {
        "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io",
        other => other,
    }
}

/// Parse `oci://<registry>/<repo>@sha256:<64hex>` or
/// `https://<origin>/<path>@sha256:<64hex>`.
///
/// A reference without an explicit digest, with a tag, with uppercase or with
/// an unsupported scheme is rejected as `invalid_reference`.
pub fn parse_pinned_reference(input: &str) -> Result<ParsedBundleReference, String> {
    let rest = if let Some(rest) = input.strip_prefix("oci://") {
        rest
    } else if let Some(rest) = input.strip_prefix("https://") {
        rest
    } else {
        return Err("reference must start with oci:// or https://".into());
    };
    let Some((location, digest)) = rest.rsplit_once('@') else {
        return Err("reference must be digest-pinned with @sha256:<64hex>".into());
    };
    if location.contains('@') {
        return Err("reference contains more than one @".into());
    }
    if digest.len() != 71
        || !digest.starts_with("sha256:")
        || !digest[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("digest must be lowercase sha256:<64hex>".into());
    }
    if !valid_repository_path(location, true) || !location.contains('/') {
        return Err("reference must name a lowercase registry/repository or origin/path".into());
    }

    if input.starts_with("oci://") {
        let (registry, repository) = location
            .split_once('/')
            .ok_or_else(|| "reference must include a repository".to_string())?;
        if registry.is_empty() || repository.is_empty() {
            return Err("reference must include a registry and repository".into());
        }
        let (host_part, port) = match registry.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host, Some(port))
            }
            _ => (registry, None),
        };
        let canonical = canonical_host(host_part)
            .ok_or_else(|| "reference has an invalid registry host".to_string())?;
        let canonical_host = canonical_registry(&canonical).to_string();
        let registered = match port {
            Some(port) => format!("{canonical_host}:{port}"),
            None => canonical_host,
        };
        let path = if registered == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository.to_string()
        };
        let (registry_base, token_url, service) = if registered == "docker.io" {
            (
                "https://registry-1.docker.io".to_string(),
                "https://auth.docker.io/token".to_string(),
                "registry.docker.io".to_string(),
            )
        } else if is_loopback_host(&registered) {
            (
                format!("http://{registered}"),
                format!("http://{registered}/token"),
                registered.clone(),
            )
        } else {
            (
                format!("https://{registered}"),
                format!("https://{registered}/token"),
                registered.clone(),
            )
        };
        Ok(ParsedBundleReference {
            digest: digest.to_string(),
            transport: BundleTransport::Oci {
                registry: registered,
                repository: path,
                registry_base,
                token_url,
                service,
                manifest_digest: digest.to_string(),
            },
        })
    } else {
        let url = format!("https://{location}");
        let parsed =
            reqwest::Url::parse(&url).map_err(|e| format!("invalid https reference URL: {e}"))?;
        if parsed.scheme() != "https"
            || parsed.username() != ""
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err("unsupported https reference URL".into());
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| "https reference is missing a host".to_string())?;
        let origin = match parsed.port() {
            Some(port) => format!("https://{host}:{port}"),
            None => format!("https://{host}"),
        };
        Ok(ParsedBundleReference {
            digest: digest.to_string(),
            transport: BundleTransport::Https { url, origin },
        })
    }
}

/// Whether the parsed transport is permitted by the local allowlist.
pub fn transport_allowed(
    reference: &ParsedBundleReference,
    config: &super::config::ImageStoreConfig,
) -> bool {
    match &reference.transport {
        BundleTransport::Oci { registry, .. } => {
            if !config.allowed_registries.is_empty() {
                config.allowed_registries.iter().any(|allowed| {
                    canonical_registry(allowed.trim().trim_end_matches('/'))
                        .eq_ignore_ascii_case(canonical_registry(registry))
                })
            } else if is_loopback_host(registry) {
                config.allow_loopback_pulls
            } else {
                config.allow_public_pulls && is_public_host(registry)
            }
        }
        BundleTransport::Https { origin, .. } => {
            let host = origin.trim_start_matches("https://");
            if !config.allowed_https_origins.is_empty() {
                config.allowed_https_origins.iter().any(|allowed| {
                    let allowed = allowed.trim_end_matches('/');
                    allowed.eq_ignore_ascii_case(origin) || allowed.eq_ignore_ascii_case(host)
                })
            } else if is_loopback_host(host) {
                config.allow_loopback_pulls
            } else {
                config.allow_public_pulls && is_public_host(host)
            }
        }
    }
}

/// Verify a cosign simple-signing signature over `payload`.
pub(crate) fn verify_signature(
    algorithm: KeyAlgorithm,
    public_key: &[u8],
    payload: &[u8],
    signature_base64: &str,
) -> bool {
    let Ok(signature) =
        base64::engine::general_purpose::STANDARD.decode(signature_base64.trim().as_bytes())
    else {
        return false;
    };
    match algorithm {
        KeyAlgorithm::Ed25519 => signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(payload, &signature)
            .is_ok(),
        KeyAlgorithm::EcdsaP256Sha256 => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
                .verify(payload, &signature)
                .is_ok()
        }
    }
}

/// Return the first configured key that verifies `payload`, preserving its
/// configured identity labels.
pub(crate) fn matching_key(
    keys: &[ParsedTrustKey],
    payload: &[u8],
    signature_base64: &str,
) -> Option<(String, String)> {
    keys.iter().find_map(|key| {
        verify_signature(key.algorithm, &key.public_key, payload, signature_base64)
            .then(|| (key.subject.clone(), key.issuer.clone()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_digest_pinned_references_only() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let oci = parse_pinned_reference(&format!("oci://ghcr.io/rvben/fleet@{}", digest)).unwrap();
        assert_eq!(oci.digest, digest);
        match oci.transport {
            BundleTransport::Oci {
                registry,
                repository,
                manifest_digest,
                ..
            } => {
                assert_eq!(registry, "ghcr.io");
                assert_eq!(repository, "rvben/fleet");
                assert_eq!(manifest_digest, digest);
            }
            _ => panic!("expected oci"),
        }
        let https =
            parse_pinned_reference(&format!("https://example.com/bundles/fleet.tar@{}", digest))
                .unwrap();
        assert_eq!(https.digest, digest);
        assert!(parse_pinned_reference("oci://ghcr.io/rvben/fleet:latest@sha256:abc").is_err());
        assert!(parse_pinned_reference("oci://ghcr.io/rvben/fleet@sha256:abcd").is_err());
        assert!(parse_pinned_reference(&format!("http://example.com/a@{}", digest)).is_err());
        assert!(
            parse_pinned_reference(&format!(
                "oci://ghcr.io/rvben/fleet@{}",
                digest.to_uppercase()
            ))
            .is_err()
        );
    }

    #[test]
    fn public_mode_refuses_private_hosts_but_allows_explicit_loopback() {
        let digest = format!("sha256:{}", "ef".repeat(32));
        let mut config = crate::ImageStoreConfig {
            allow_public_pulls: true,
            ..crate::ImageStoreConfig::default()
        };
        let private_oci =
            parse_pinned_reference(&format!("oci://10.0.0.5/fleet/bundle@{}", digest)).unwrap();
        assert!(!transport_allowed(&private_oci, &config));
        let link_local =
            parse_pinned_reference(&format!("https://169.254.169.254/bundle@{}", digest)).unwrap();
        assert!(!transport_allowed(&link_local, &config));
        let public =
            parse_pinned_reference(&format!("oci://ghcr.io/fleet/bundle@{}", digest)).unwrap();
        assert!(transport_allowed(&public, &config));
        for private_host in [
            "0.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "240.0.0.1",
            "255.255.255.255",
            "2130706433",
            "0x7f000001",
            "10.1",
            "0xa9fea9fe",
        ] {
            let parsed =
                parse_pinned_reference(&format!("https://{private_host}/bundle@{}", digest))
                    .unwrap();
            assert!(
                !transport_allowed(&parsed, &config),
                "{private_host} must not be treated as public"
            );
        }
        for public_host in ["100.128.0.1", "198.20.0.1", "8.8.8.8"] {
            let parsed =
                parse_pinned_reference(&format!("https://{public_host}/bundle@{}", digest))
                    .unwrap();
            assert!(transport_allowed(&parsed, &config), "{public_host}");
        }
        for (addr, public) in [
            ("10.0.0.5", false),
            ("100.64.0.1", false),
            ("192.0.0.1", false),
            ("198.18.0.1", false),
            ("240.0.0.1", false),
            ("0.0.0.1", false),
            ("64:ff9b::a00:5", false),
            ("2002:0a00:0005::1", false),
            ("fec0::1", false),
            ("::ffff:10.0.0.1", false),
            ("2606:4700:4700::1111", true),
        ] {
            let ip: IpAddr = addr.parse().unwrap();
            assert_eq!(is_public_ip(ip), public, "{addr}");
        }
        let loopback =
            parse_pinned_reference(&format!("oci://127.0.0.1:5000/fleet/bundle@{}", digest))
                .unwrap();
        assert!(!transport_allowed(&loopback, &config));
        config.allow_loopback_pulls = true;
        assert!(transport_allowed(&loopback, &config));
        config.allow_loopback_pulls = false;
        config.allow_public_pulls = false;
        assert!(!transport_allowed(&public, &config));
        assert!(
            !transport_allowed(&loopback, &config),
            "default config denies loopback unless allowlisted or public mode opted in"
        );
        let mut loopback_allowlist = crate::ImageStoreConfig::default();
        loopback_allowlist
            .allowed_registries
            .push("127.0.0.1:5000".into());
        assert!(transport_allowed(&loopback, &loopback_allowlist));
        for alias in ["docker.io", "index.docker.io", "registry-1.docker.io"] {
            let mut config = crate::ImageStoreConfig::default();
            config.allowed_registries.push(alias.into());
            let allowed =
                parse_pinned_reference(&format!("oci://docker.io/fleet/bundle@{}", digest))
                    .unwrap();
            assert!(
                transport_allowed(&allowed, &config),
                "allowlist alias {alias} must match docker.io"
            );
        }
    }

    #[test]
    fn loopback_registries_use_http_and_localhost_allowlist() {
        let digest = format!("sha256:{}", "cd".repeat(32));
        let r = parse_pinned_reference(&format!("oci://127.0.0.1:5000/fleet/bundle@{}", digest))
            .unwrap();
        match r.transport {
            BundleTransport::Oci {
                registry_base,
                token_url,
                ..
            } => {
                assert_eq!(registry_base, "http://127.0.0.1:5000");
                assert_eq!(token_url, "http://127.0.0.1:5000/token");
            }
            _ => panic!("expected oci"),
        }
    }
}
