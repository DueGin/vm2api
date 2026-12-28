use http::StatusCode;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct KernelError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
    pub details: Option<Value>,
}

impl KernelError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            retryable: false,
            details: None,
        }
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "gemini_invalid_request", message)
    }
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "gemini_unsupported_turn", message)
    }
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "internal authentication failed",
        )
    }
    pub fn oauth_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "gemini_oauth_required",
            "account credentials are unavailable",
        )
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "gemini_session_conflict", message)
    }
    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "kernel_busy", message)
    }
    pub fn worker_unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "gemini_native_worker_unavailable",
            message,
        )
    }
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, "first_byte_timeout", message)
    }
    pub fn eligibility(
        code: &'static str,
        message: impl Into<String>,
        validation_url: Option<String>,
    ) -> Self {
        let mut result = Self::new(StatusCode::FORBIDDEN, code, message);
        if let Some(url) = validation_url {
            result.details = Some(serde_json::json!({"validation_url": url}));
        }
        result
    }
    pub fn response(&self) -> (StatusCode, axum::Json<ErrorEnvelope<'_>>) {
        (
            self.status,
            axum::Json(ErrorEnvelope {
                error: ErrorBody {
                    code: self.code,
                    message: &self.message,
                    retryable: self.retryable,
                    details: self.details.as_ref(),
                },
            }),
        )
    }
}

#[derive(Serialize)]
pub struct ErrorEnvelope<'a> {
    pub error: ErrorBody<'a>,
}
#[derive(Serialize)]
pub struct ErrorBody<'a> {
    pub code: &'static str,
    pub message: &'a str,
    pub retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<&'a Value>,
}

pub fn map_upstream_code(code: &str, message: impl Into<String>) -> KernelError {
    let status = match code {
        "gemini_invalid_request" | "gemini_unsupported_turn" => StatusCode::BAD_REQUEST,
        "unauthorized" | "gemini_oauth_required" => StatusCode::UNAUTHORIZED,
        "gemini_location_unsupported"
        | "gemini_account_verification_required"
        | "gemini_account_ineligible" => StatusCode::FORBIDDEN,
        "gemini_model_unavailable" => StatusCode::NOT_FOUND,
        "gemini_session_conflict" => StatusCode::CONFLICT,
        "gemini_quota_exhausted" | "gemini_content_rejected" => StatusCode::TOO_MANY_REQUESTS,
        "gemini_inference_invalid_output"
        | "empty_upstream_stream"
        | "partial_output_nonretryable" => StatusCode::BAD_GATEWAY,
        "kernel_busy" | "gemini_native_worker_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        "first_byte_timeout" => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    let mapped_code = match code {
        "gemini_invalid_request" => "gemini_invalid_request",
        "gemini_unsupported_turn" => "gemini_unsupported_turn",
        "unauthorized" => "unauthorized",
        "gemini_oauth_required" => "gemini_oauth_required",
        "gemini_location_unsupported" => "gemini_location_unsupported",
        "gemini_account_verification_required" => "gemini_account_verification_required",
        "gemini_account_ineligible" => "gemini_account_ineligible",
        "gemini_model_unavailable" => "gemini_model_unavailable",
        "gemini_session_conflict" => "gemini_session_conflict",
        "gemini_quota_exhausted" => "gemini_quota_exhausted",
        "gemini_content_rejected" => "gemini_content_rejected",
        "empty_upstream_stream" => "empty_upstream_stream",
        "partial_output_nonretryable" => "partial_output_nonretryable",
        "kernel_busy" => "kernel_busy",
        "gemini_native_worker_unavailable" => "gemini_native_worker_unavailable",
        "first_byte_timeout" => "first_byte_timeout",
        _ => "gemini_inference_invalid_output",
    };
    KernelError::new(status, mapped_code, message)
}
