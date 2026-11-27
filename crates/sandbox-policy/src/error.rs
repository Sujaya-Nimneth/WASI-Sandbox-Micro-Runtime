use thiserror::Error;

/// Errors returned when parsing, validating, or enforcing a [`crate::PolicySpec`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Failed to parse policy JSON.
    #[error("invalid policy JSON: {0}")]
    JsonParse(String),

    /// Failed to parse policy TOML.
    #[error("invalid policy TOML: {0}")]
    TomlParse(String),

    /// A policy field violates hard structural or security invariants.
    #[error("policy validation failed on `{field}`: {message}")]
    Validation {
        /// Dotted path of the invalid policy field.
        field: String,
        /// Human-readable reason for rejection.
        message: String,
    },

    /// A policy exceeds server-enforced ceiling limits.
    #[error("policy exceeds server limit on `{field}`: {message}")]
    ExceedsServerLimit {
        /// Dotted path of the field exceeding limits.
        field: String,
        /// Human-readable explanation of the server ceiling.
        message: String,
    },

    /// An HTTP egress target URL failed syntax or policy validation.
    #[error("invalid egress URL: {0}")]
    InvalidUrl(String),
}
