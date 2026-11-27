#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

//! Zero-trust declarative policy schema, validation, and SSRF/domain egress guard.

pub mod egress;
pub mod error;
pub mod spec;
pub mod validate;

pub use egress::{
    DomainMatcher, EgressDecision, IpGuard, ValidatedHttpTarget, evaluate_http_url, normalize_host,
};
pub use error::PolicyError;
pub use spec::{
    CpuPolicy, EnvPolicy, HARD_MAX_LINEAR_MEMORY_BYTES, HARD_MAX_TABLE_ELEMENTS,
    HARD_MAX_VFS_QUOTA_BYTES, HARD_MAX_WALL_TIMEOUT_MS, HttpEgressPolicy, HttpScheme, MemoryPolicy,
    PolicySpec, ReplayPolicy, ServerPolicyLimits, TracePolicy, VfsMode, VfsPolicy,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn at_1_1_zero_trust_defaults_pass_validation() {
        let policy = PolicySpec::default();
        assert_eq!(policy.vfs.mode, VfsMode::Disabled);
        assert!(!policy.http.enabled);
        assert_eq!(policy.http.allowed_domains, Vec::<String>::new());
        assert!(policy.http.block_private_ips);
        assert!(policy.env.allowlist.is_empty());
        assert!(!policy.replay.deterministic);
        assert!(policy.validate().is_ok());

        let schema = PolicySpec::json_schema();
        let schema_json = serde_json::to_value(&schema).unwrap();
        assert!(schema_json.get("properties").is_some());
    }

    #[test]
    fn at_1_2_strict_rejection_of_unknown_fields_and_invalid_values() {
        let unknown_json = r#"{"cpu": {"fuel_limit": 1000, "typo_field": true}}"#;
        assert!(matches!(
            PolicySpec::from_json(unknown_json),
            Err(PolicyError::JsonParse(_))
        ));

        let unknown_toml = "[http]\nallow_all = true\n";
        assert!(matches!(
            PolicySpec::from_toml(unknown_toml),
            Err(PolicyError::TomlParse(_))
        ));

        let zero_fuel = r#"{"cpu": {"fuel_limit": 0}}"#;
        assert!(matches!(
            PolicySpec::from_json(zero_fuel),
            Err(PolicyError::Validation { field, .. }) if field == "cpu.fuel_limit"
        ));

        let zero_mem = r#"{"memory": {"max_linear_memory_bytes": 0}}"#;
        assert!(matches!(
            PolicySpec::from_json(zero_mem),
            Err(PolicyError::Validation { field, .. }) if field == "memory.max_linear_memory_bytes"
        ));

        let huge_mem = format!(
            r#"{{"memory": {{"max_linear_memory_bytes": {}}}}}"#,
            HARD_MAX_LINEAR_MEMORY_BYTES + 1
        );
        assert!(matches!(
            PolicySpec::from_json(&huge_mem),
            Err(PolicyError::Validation { field, .. }) if field == "memory.max_linear_memory_bytes"
        ));

        let wildcard_star = r#"{"http": {"enabled": true, "allowed_domains": ["*"]}}"#;
        assert!(matches!(
            PolicySpec::from_json(wildcard_star),
            Err(PolicyError::Validation { field, .. }) if field == "http.allowed_domains[0]"
        ));

        // Server limit clamping
        let mut policy = PolicySpec::default();
        policy.http.block_private_ips = false;
        assert!(matches!(
            policy.validate_against_limits(&ServerPolicyLimits::default()),
            Err(PolicyError::ExceedsServerLimit { field, .. }) if field == "http.block_private_ips"
        ));
    }

    #[test]
    fn at_1_3_ssrf_ip_guard_blocks_all_private_and_mapped_ranges() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:192.168.0.1",
        ];

        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            let decision = IpGuard::check_ip(ip);
            assert!(
                !decision.allowed,
                "expected IP `{raw}` to be blocked, got: {decision:?}"
            );
        }

        let allowed = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ];
        for raw in allowed {
            let ip: IpAddr = raw.parse().unwrap();
            let decision = IpGuard::check_ip(ip);
            assert!(
                decision.allowed,
                "expected public IP `{raw}` to be allowed, got: {decision:?}"
            );
        }
    }

    #[test]
    fn at_1_4_domain_normalization_and_url_bypass_defense() {
        let policy = HttpEgressPolicy {
            enabled: true,
            allowed_domains: vec!["allowed.com".into(), "*.api.example.org".into()],
            allowed_schemes: vec![HttpScheme::Https],
            allowed_ports: vec![443],
            block_private_ips: true,
            ..HttpEgressPolicy::default()
        };

        assert!(evaluate_http_url("https://ALLOWED.COM./v1/data", &policy).is_ok());
        assert!(evaluate_http_url("https://v1.api.example.org/items", &policy).is_ok());

        // Bypass attempts
        assert!(evaluate_http_url("https://user:pass@allowed.com/", &policy).is_err());
        assert!(evaluate_http_url("https://user@allowed.com/", &policy).is_err());
        assert!(evaluate_http_url("https://allowed.com.evil.com/", &policy).is_err());
        assert!(evaluate_http_url("https://evil-allowed.com/", &policy).is_err());
        assert!(evaluate_http_url("https://api.example.org/", &policy).is_err());
        assert!(evaluate_http_url("https://allowed.com:8443/", &policy).is_err());
        assert!(evaluate_http_url("http://allowed.com/", &policy).is_err());
    }

    proptest! {
        #[test]
        fn at_1_5_json_toml_roundtrip_preserves_policy(
            fuel in 1u64..100_000_000,
            timeout in 10u64..60_000,
            mem_pages in 1usize..1024,
            seed in any::<u64>(),
            deterministic in any::<bool>(),
        ) {
            let mut spec = PolicySpec::default();
            spec.cpu.fuel_limit = fuel;
            spec.cpu.wall_timeout_ms = timeout;
            spec.memory.max_linear_memory_bytes = mem_pages * 65536;
            spec.replay.seed = seed;
            spec.replay.deterministic = deterministic;
            spec.validate().unwrap();

            let json = serde_json::to_string(&spec).unwrap();
            let from_json = PolicySpec::from_json(&json).unwrap();
            let toml_str = toml::to_string(&from_json).unwrap();
            let from_toml = PolicySpec::from_toml(&toml_str).unwrap();
            prop_assert_eq!(spec, from_toml);
        }

        #[test]
        fn at_1_5_private_ipv4_and_mapped_ipv6_never_allowed(
            b in any::<u8>(),
            c in any::<u8>(),
            d in any::<u8>(),
        ) {
            let loopback = Ipv4Addr::new(127, b, c, d);
            prop_assert!(!IpGuard::check_ip(IpAddr::V4(loopback)).allowed);
            prop_assert!(!IpGuard::check_ip(IpAddr::V6(loopback.to_ipv6_mapped())).allowed);

            let rfc1918_10 = Ipv4Addr::new(10, b, c, d);
            prop_assert!(!IpGuard::check_ip(IpAddr::V4(rfc1918_10)).allowed);
            prop_assert!(!IpGuard::check_ip(IpAddr::V6(rfc1918_10.to_ipv6_mapped())).allowed);

            let imds = Ipv4Addr::new(169, 254, c, d);
            prop_assert!(!IpGuard::check_ip(IpAddr::V4(imds)).allowed);
            prop_assert!(!IpGuard::check_ip(IpAddr::V6(imds.to_ipv6_mapped())).allowed);

            let ula = Ipv6Addr::new(0xfd00, u16::from(b), u16::from(c), u16::from(d), 0, 0, 0, 1);
            prop_assert!(!IpGuard::check_ip(IpAddr::V6(ula)).allowed);
        }
    }
}
