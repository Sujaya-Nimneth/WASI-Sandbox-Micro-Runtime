use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::PolicyError;
use crate::spec::{HttpEgressPolicy, HttpScheme};

/// Structured decision returned by the egress/SSRF policy evaluator for audit tracing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDecision {
    /// Whether the target passed policy inspection.
    pub allowed: bool,
    /// Policy rule identifier responsible for the verdict.
    pub matched_rule: String,
    /// Optional human-readable denial reason.
    pub reason: Option<String>,
}

impl EgressDecision {
    fn allow(rule: impl Into<String>) -> Self {
        Self {
            allowed: true,
            matched_rule: rule.into(),
            reason: None,
        }
    }

    fn deny(rule: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            matched_rule: rule.into(),
            reason: Some(reason.into()),
        }
    }
}

/// Validates a domain allowlist entry (`example.com` or strict left-label `*.example.com`).
pub(crate) fn validate_domain_pattern(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("domain pattern cannot be empty".into());
    }
    if trimmed == "*" || trimmed == "*.*" {
        return Err("global wildcard `*` is forbidden by zero-trust policy".into());
    }
    if trimmed.contains('/') || trimmed.contains(':') || trimmed.contains('@') {
        return Err(
            "domain pattern must contain only hostname labels (no scheme/port/userinfo)".into(),
        );
    }
    let body = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if body.contains('*') {
        return Err("wildcards are only permitted as a single leftmost `*.` label".into());
    }
    let normalized = body.trim_end_matches('.');
    if normalized.is_empty() || !normalized.contains('.') && normalized != "localhost" {
        return Err(format!("invalid domain pattern `{raw}`"));
    }
    if normalized
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63 || !is_valid_host_label(label))
    {
        return Err(format!("malformed DNS label in `{raw}`"));
    }
    Ok(())
}

fn is_valid_host_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Normalizes a hostname for allowlist comparison (lowercased, trailing dot stripped).
#[must_use]
pub fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Matches hostnames against normalized exact or strict left-label wildcard patterns.
#[derive(Debug, Clone)]
pub struct DomainMatcher {
    patterns: Vec<DomainPattern>,
}

#[derive(Debug, Clone)]
enum DomainPattern {
    Exact(String),
    WildcardSuffix(String),
}

impl DomainMatcher {
    /// Builds a matcher from policy `allowed_domains`.
    pub fn from_patterns(patterns: &[String]) -> Result<Self, PolicyError> {
        let mut parsed = Vec::with_capacity(patterns.len());
        for (idx, raw) in patterns.iter().enumerate() {
            validate_domain_pattern(raw).map_err(|msg| PolicyError::Validation {
                field: format!("http.allowed_domains[{idx}]"),
                message: msg,
            })?;
            let norm = raw.trim().trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = norm.strip_prefix("*.") {
                parsed.push(DomainPattern::WildcardSuffix(suffix.to_string()));
            } else {
                parsed.push(DomainPattern::Exact(norm));
            }
        }
        Ok(Self { patterns: parsed })
    }

    /// Evaluates whether a hostname matches at least one allowlisted rule.
    #[must_use]
    pub fn matches(&self, host: &str) -> Option<&str> {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return None;
        }
        for pat in &self.patterns {
            match pat {
                DomainPattern::Exact(exact) if normalized == *exact => {
                    return Some(exact.as_str());
                }
                DomainPattern::WildcardSuffix(suffix) => {
                    // `*.example.com` matches `sub.example.com` and `a.b.example.com`,
                    // never `example.com` or `evil-example.com`.
                    if let Some(prefix) = normalized.strip_suffix(suffix.as_str())
                        && prefix.ends_with('.')
                        && prefix.len() > 1
                    {
                        return Some(suffix.as_str());
                    }
                }
                DomainPattern::Exact(_) => {}
            }
        }
        None
    }
}

/// Normalized target extracted from a candidate guest HTTP URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttpTarget {
    /// Lowercased normalized host (without brackets or trailing dot).
    pub host: String,
    /// Explicit or scheme-default TCP port.
    pub port: u16,
    /// Parsed URL scheme.
    pub scheme: HttpScheme,
    /// Optional literal IP if the URL host was already an IP address.
    pub literal_ip: Option<IpAddr>,
    /// Matched allowlist rule name.
    pub matched_rule: String,
}

/// Evaluates scheme, port, credentials, domain allowlist, and literal IP rules for a URL.
pub fn evaluate_http_url(
    raw_url: &str,
    policy: &HttpEgressPolicy,
) -> Result<ValidatedHttpTarget, EgressDecision> {
    if !policy.enabled {
        return Err(EgressDecision::deny(
            "http.enabled=false",
            "HTTP egress is disabled by sandbox policy",
        ));
    }

    let parsed = Url::parse(raw_url).map_err(|err| {
        EgressDecision::deny(
            "http.url_parse",
            format!("malformed URL `{raw_url}`: {err}"),
        )
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(EgressDecision::deny(
            "http.userinfo_forbidden",
            "embedded userinfo (`user:pass@`) is forbidden in egress URLs",
        ));
    }

    let scheme = match parsed.scheme() {
        "https" => HttpScheme::Https,
        "http" => HttpScheme::Http,
        other => {
            return Err(EgressDecision::deny(
                "http.allowed_schemes",
                format!("unsupported URI scheme `{other}`"),
            ));
        }
    };

    if !policy.allowed_schemes.contains(&scheme) {
        return Err(EgressDecision::deny(
            "http.allowed_schemes",
            format!(
                "URI scheme `{}` is not permitted by policy",
                parsed.scheme()
            ),
        ));
    }

    let port = parsed.port_or_known_default().ok_or_else(|| {
        EgressDecision::deny("http.allowed_ports", "cannot determine destination port")
    })?;

    if !policy.allowed_ports.contains(&port) {
        return Err(EgressDecision::deny(
            "http.allowed_ports",
            format!("destination port {port} is not in allowed_ports"),
        ));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| EgressDecision::deny("http.url_parse", "URL is missing a host"))?;
    let host = normalize_host(raw_host);
    if host.is_empty() {
        return Err(EgressDecision::deny("http.url_parse", "URL host is empty"));
    }

    let literal_ip = host.parse::<IpAddr>().ok();
    if let Some(ip) = literal_ip
        && policy.block_private_ips
    {
        let ip_decision = IpGuard::check_ip(ip);
        if !ip_decision.allowed {
            return Err(ip_decision);
        }
    }

    let matcher = DomainMatcher::from_patterns(&policy.allowed_domains)
        .map_err(|err| EgressDecision::deny("http.allowed_domains", err.to_string()))?;

    let Some(rule) = matcher.matches(&host) else {
        return Err(EgressDecision::deny(
            "http.allowed_domains",
            format!("host `{host}` is not in http.allowed_domains"),
        ));
    };

    Ok(ValidatedHttpTarget {
        host,
        port,
        scheme,
        literal_ip,
        matched_rule: format!("http.allowed_domains:{rule}"),
    })
}

static BLOCKED_IPV4_RANGES: LazyLock<Vec<(&'static str, Ipv4Net)>> = LazyLock::new(|| {
    [
        ("ipv4_unspecified", "0.0.0.0/8"),
        ("ipv4_rfc1918_10", "10.0.0.0/8"),
        ("ipv4_cgnat_100_64", "100.64.0.0/10"),
        ("ipv4_loopback_127", "127.0.0.0/8"),
        ("ipv4_link_local_imds", "169.254.0.0/16"),
        ("ipv4_rfc1918_172_16", "172.16.0.0/12"),
        ("ipv4_ietf_protocol", "192.0.0.0/24"),
        ("ipv4_test_net_1", "192.0.2.0/24"),
        ("ipv4_rfc1918_192_168", "192.168.0.0/16"),
        ("ipv4_benchmark", "198.18.0.0/15"),
        ("ipv4_test_net_2", "198.51.100.0/24"),
        ("ipv4_test_net_3", "203.0.113.0/24"),
        ("ipv4_multicast", "224.0.0.0/4"),
        ("ipv4_reserved", "240.0.0.0/4"),
    ]
    .into_iter()
    .filter_map(|(name, cidr)| cidr.parse::<Ipv4Net>().ok().map(|net| (name, net)))
    .collect()
});

static BLOCKED_IPV6_RANGES: LazyLock<Vec<(&'static str, Ipv6Net)>> = LazyLock::new(|| {
    [
        ("ipv6_unspecified", "::/128"),
        ("ipv6_loopback", "::1/128"),
        ("ipv6_discard", "100::/64"),
        ("ipv6_unique_local", "fc00::/7"),
        ("ipv6_link_local", "fe80::/10"),
        ("ipv6_multicast", "ff00::/8"),
        ("ipv6_aws_imds", "fd00:ec2::254/128"),
    ]
    .into_iter()
    .filter_map(|(name, cidr)| cidr.parse::<Ipv6Net>().ok().map(|net| (name, net)))
    .collect()
});

/// SSRF guard rejecting loopback, private RFC 1918, link-local, IMDS, and mapped IPv6 addresses.
pub struct IpGuard;

impl IpGuard {
    /// Checks whether an IP address is safe for public internet egress.
    #[must_use]
    pub fn check_ip(ip: IpAddr) -> EgressDecision {
        match ip {
            IpAddr::V4(v4) => Self::check_ipv4(v4),
            IpAddr::V6(v6) => Self::check_ipv6(v6),
        }
    }

    fn check_ipv4(v4: Ipv4Addr) -> EgressDecision {
        for (rule, net) in BLOCKED_IPV4_RANGES.iter() {
            if net.contains(&v4) {
                return EgressDecision::deny(
                    format!("http.ssrf_guard:{rule}"),
                    format!("blocked non-public IPv4 address {v4} ({net})"),
                );
            }
        }
        EgressDecision::allow("http.ssrf_guard:public_ipv4")
    }

    fn check_ipv6(v6: Ipv6Addr) -> EgressDecision {
        // Unwrap IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible (`::a.b.c.d`) addresses
        // so attackers cannot bypass IPv4 SSRF blocks via IPv6 notation.
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return Self::check_ipv4(mapped);
        }
        if let Some(compat) = unwrap_ipv4_compatible(v6) {
            return Self::check_ipv4(compat);
        }

        for (rule, net) in BLOCKED_IPV6_RANGES.iter() {
            if net.contains(&v6) {
                return EgressDecision::deny(
                    format!("http.ssrf_guard:{rule}"),
                    format!("blocked non-public IPv6 address {v6} ({net})"),
                );
            }
        }

        EgressDecision::allow("http.ssrf_guard:public_ipv6")
    }
}

fn unwrap_ipv4_compatible(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
        Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}
