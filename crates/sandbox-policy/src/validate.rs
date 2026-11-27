use globset::Glob;
use schemars::Schema;

use crate::egress::validate_domain_pattern;
use crate::error::PolicyError;
use crate::spec::{
    HARD_MAX_LINEAR_MEMORY_BYTES, HARD_MAX_TABLE_ELEMENTS, HARD_MAX_VFS_QUOTA_BYTES,
    HARD_MAX_WALL_TIMEOUT_MS, PolicySpec, ServerPolicyLimits,
};

impl PolicySpec {
    /// Parses a [`PolicySpec`] from JSON, rejecting unknown fields.
    pub fn from_json(input: &str) -> Result<Self, PolicyError> {
        let spec: Self =
            serde_json::from_str(input).map_err(|err| PolicyError::JsonParse(err.to_string()))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Parses a [`PolicySpec`] from TOML, rejecting unknown fields.
    pub fn from_toml(input: &str) -> Result<Self, PolicyError> {
        let spec: Self =
            toml::from_str(input).map_err(|err| PolicyError::TomlParse(err.to_string()))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Generates the JSON Schema for [`PolicySpec`].
    #[must_use]
    pub fn json_schema() -> Schema {
        schemars::schema_for!(Self)
    }

    /// Validates all structural and security invariants prior to instantiation.
    pub fn validate(&self) -> Result<(), PolicyError> {
        self.validate_cpu()?;
        self.validate_memory()?;
        self.validate_vfs()?;
        self.validate_http()?;
        self.validate_env()?;
        self.validate_trace()?;
        Ok(())
    }

    /// Validates that a caller-supplied policy does not exceed server-side hard limits.
    pub fn validate_against_limits(&self, limits: &ServerPolicyLimits) -> Result<(), PolicyError> {
        self.validate()?;

        if self.cpu.fuel_limit > limits.max_fuel_limit {
            return Err(PolicyError::ExceedsServerLimit {
                field: "cpu.fuel_limit".into(),
                message: format!(
                    "{} exceeds server ceiling {}",
                    self.cpu.fuel_limit, limits.max_fuel_limit
                ),
            });
        }
        if self.cpu.wall_timeout_ms > limits.max_wall_timeout_ms {
            return Err(PolicyError::ExceedsServerLimit {
                field: "cpu.wall_timeout_ms".into(),
                message: format!(
                    "{} ms exceeds server ceiling {} ms",
                    self.cpu.wall_timeout_ms, limits.max_wall_timeout_ms
                ),
            });
        }
        if self.memory.max_linear_memory_bytes > limits.max_linear_memory_bytes {
            return Err(PolicyError::ExceedsServerLimit {
                field: "memory.max_linear_memory_bytes".into(),
                message: format!(
                    "{} bytes exceeds server ceiling {} bytes",
                    self.memory.max_linear_memory_bytes, limits.max_linear_memory_bytes
                ),
            });
        }
        if self.vfs.quota_bytes > limits.max_vfs_quota_bytes {
            return Err(PolicyError::ExceedsServerLimit {
                field: "vfs.quota_bytes".into(),
                message: format!(
                    "{} bytes exceeds server ceiling {} bytes",
                    self.vfs.quota_bytes, limits.max_vfs_quota_bytes
                ),
            });
        }
        if limits.require_private_ip_blocking && !self.http.block_private_ips {
            return Err(PolicyError::ExceedsServerLimit {
                field: "http.block_private_ips".into(),
                message: "private/SSRF IP blocking cannot be disabled on public server".into(),
            });
        }
        if self.http.max_requests > limits.max_http_requests {
            return Err(PolicyError::ExceedsServerLimit {
                field: "http.max_requests".into(),
                message: format!(
                    "{} exceeds server ceiling {}",
                    self.http.max_requests, limits.max_http_requests
                ),
            });
        }

        Ok(())
    }

    fn validate_cpu(&self) -> Result<(), PolicyError> {
        if self.cpu.fuel_limit == 0 {
            return Err(validation("cpu.fuel_limit", "must be greater than 0"));
        }
        if self.cpu.epoch_tick_ms == 0 {
            return Err(validation("cpu.epoch_tick_ms", "must be greater than 0"));
        }
        if self.cpu.wall_timeout_ms < self.cpu.epoch_tick_ms {
            return Err(validation(
                "cpu.wall_timeout_ms",
                "must be greater than or equal to cpu.epoch_tick_ms",
            ));
        }
        if self.cpu.wall_timeout_ms > HARD_MAX_WALL_TIMEOUT_MS {
            return Err(validation(
                "cpu.wall_timeout_ms",
                format!("must not exceed {HARD_MAX_WALL_TIMEOUT_MS} ms"),
            ));
        }
        Ok(())
    }

    fn validate_memory(&self) -> Result<(), PolicyError> {
        if self.memory.max_linear_memory_bytes == 0 {
            return Err(validation(
                "memory.max_linear_memory_bytes",
                "must be greater than 0",
            ));
        }
        if self.memory.max_linear_memory_bytes > HARD_MAX_LINEAR_MEMORY_BYTES {
            return Err(validation(
                "memory.max_linear_memory_bytes",
                format!("must not exceed {HARD_MAX_LINEAR_MEMORY_BYTES} bytes"),
            ));
        }
        if self.memory.max_table_elements > HARD_MAX_TABLE_ELEMENTS {
            return Err(validation(
                "memory.max_table_elements",
                format!("must not exceed {HARD_MAX_TABLE_ELEMENTS}"),
            ));
        }
        if self.memory.max_instances == 0 {
            return Err(validation("memory.max_instances", "must be greater than 0"));
        }
        if self.memory.max_active_fibers == 0 {
            return Err(validation(
                "memory.max_active_fibers",
                "must be greater than 0",
            ));
        }
        Ok(())
    }

    fn validate_vfs(&self) -> Result<(), PolicyError> {
        if self.vfs.quota_bytes > HARD_MAX_VFS_QUOTA_BYTES {
            return Err(validation(
                "vfs.quota_bytes",
                format!("must not exceed {HARD_MAX_VFS_QUOTA_BYTES} bytes"),
            ));
        }
        if self.vfs.max_inodes == 0 {
            return Err(validation("vfs.max_inodes", "must be greater than 0"));
        }
        if self.vfs.max_open_fds == 0 {
            return Err(validation("vfs.max_open_fds", "must be greater than 0"));
        }
        if self.vfs.max_path_len == 0 || self.vfs.max_path_len > 4096 {
            return Err(validation(
                "vfs.max_path_len",
                "must be between 1 and 4096 bytes",
            ));
        }
        if self.vfs.max_symlink_hops == 0 || self.vfs.max_symlink_hops > 64 {
            return Err(validation(
                "vfs.max_symlink_hops",
                "must be between 1 and 64",
            ));
        }
        if let Some(fixture) = &self.vfs.base_fixture
            && (fixture.is_empty()
                || fixture.contains("..")
                || fixture.contains('/')
                || fixture.contains('\\'))
        {
            return Err(validation(
                "vfs.base_fixture",
                "fixture name must be a simple identifier without path separators",
            ));
        }
        for (idx, pattern) in self.vfs.denied_globs.iter().enumerate() {
            Glob::new(pattern).map_err(|err| {
                validation(
                    format!("vfs.denied_globs[{idx}]"),
                    format!("invalid glob pattern: {err}"),
                )
            })?;
        }
        Ok(())
    }

    fn validate_http(&self) -> Result<(), PolicyError> {
        if self.http.enabled && self.http.allowed_schemes.is_empty() {
            return Err(validation(
                "http.allowed_schemes",
                "must list at least one scheme when http.enabled is true",
            ));
        }
        if self.http.enabled && self.http.allowed_ports.is_empty() {
            return Err(validation(
                "http.allowed_ports",
                "must list at least one port when http.enabled is true",
            ));
        }
        for (idx, domain) in self.http.allowed_domains.iter().enumerate() {
            validate_domain_pattern(domain)
                .map_err(|msg| validation(format!("http.allowed_domains[{idx}]"), msg))?;
        }
        if self.http.enabled && self.http.requests_per_second == 0 {
            return Err(validation(
                "http.requests_per_second",
                "must be greater than 0 when http.enabled is true",
            ));
        }
        if self.http.connect_timeout_ms == 0 || self.http.request_timeout_ms == 0 {
            return Err(validation(
                "http.request_timeout_ms",
                "connect and request timeouts must be greater than 0",
            ));
        }
        if self.http.max_redirects > 10 {
            return Err(validation("http.max_redirects", "must not exceed 10"));
        }
        Ok(())
    }

    fn validate_env(&self) -> Result<(), PolicyError> {
        for key in self.env.allowlist.keys() {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(validation(
                    "env.allowlist",
                    format!("invalid environment variable key `{key}`"),
                ));
            }
        }
        Ok(())
    }

    fn validate_trace(&self) -> Result<(), PolicyError> {
        if self.trace.max_events == 0 || self.trace.max_events > 100_000 {
            return Err(validation(
                "trace.max_events",
                "must be between 1 and 100000",
            ));
        }
        if self.trace.max_stdout_bytes > 16 * 1024 * 1024 {
            return Err(validation(
                "trace.max_stdout_bytes",
                "must not exceed 16 MiB",
            ));
        }
        if self.trace.max_stderr_bytes > 16 * 1024 * 1024 {
            return Err(validation(
                "trace.max_stderr_bytes",
                "must not exceed 16 MiB",
            ));
        }
        Ok(())
    }
}

fn validation(field: impl Into<String>, message: impl Into<String>) -> PolicyError {
    PolicyError::Validation {
        field: field.into(),
        message: message.into(),
    }
}
