use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sandbox_core::{SandboxError, validate_wasm_bytes};
use sandbox_policy::{PolicyError, PolicySpec, ServerPolicyLimits};
use serde::Serialize;

/// Structured API error response returned by `sandbox-server`.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Machine-readable error category code.
    pub code: &'static str,
    /// Human-readable error detail.
    pub message: String,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
}

impl ApiError {
    #[must_use]
    pub fn bad_request(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn payload_too_large(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::PAYLOAD_TOO_LARGE,
            code: "payload_too_large",
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn unprocessable(code: &'static str, msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            code,
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: msg.into(),
        }
    }

    #[must_use]
    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "pool_saturated",
            message: msg.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(ErrorEnvelope {
            error: ErrorBody {
                code: self.code,
                message: &self.message,
            },
        });
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            (self.status, [("Retry-After", "1")], body).into_response()
        } else {
            (self.status, body).into_response()
        }
    }
}

impl From<PolicyError> for ApiError {
    fn from(err: PolicyError) -> Self {
        match err {
            PolicyError::JsonParse(_) | PolicyError::TomlParse(_) => {
                Self::bad_request("invalid_policy_syntax", err.to_string())
            }
            PolicyError::Validation { .. }
            | PolicyError::ExceedsServerLimit { .. }
            | PolicyError::InvalidUrl(_) => {
                Self::unprocessable("policy_limit_violation", err.to_string())
            }
        }
    }
}

impl From<SandboxError> for ApiError {
    fn from(err: SandboxError) -> Self {
        match err {
            SandboxError::InvalidWasm(msg) => Self::bad_request("invalid_wasm", msg),
            SandboxError::Policy(p) => p.into(),
            SandboxError::InstantiationFailed(msg) | SandboxError::CompilationFailed(msg) => {
                Self::bad_request("wasm_instantiation_failed", msg)
            }
            SandboxError::PoolSaturated(msg) => Self::service_unavailable(msg),
            SandboxError::Vfs(msg) => Self::bad_request("vfs_error", msg.to_string()),
            SandboxError::Internal(msg) => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "internal_error",
                message: msg,
            },
        }
    }
}

/// Validates uploaded WebAssembly bytes (size <= `max_upload_bytes` and `wasmparser` check)
/// and enforces server-side `PolicySpec` ceilings prior to execution.
pub fn validate_upload_and_policy(
    wasm_bytes: &[u8],
    max_upload_bytes: usize,
    policy: &PolicySpec,
    limits: &ServerPolicyLimits,
) -> Result<(), ApiError> {
    if wasm_bytes.len() > max_upload_bytes {
        return Err(ApiError::payload_too_large(format!(
            "uploaded .wasm size {} bytes exceeds maximum {} bytes",
            wasm_bytes.len(),
            max_upload_bytes
        )));
    }
    validate_wasm_bytes(wasm_bytes, max_upload_bytes)?;
    policy.validate_against_limits(limits)?;
    Ok(())
}
