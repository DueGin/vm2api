use serde_json::{Value, json};

fn normalize_telemetry_path(pathname: &str) -> String {
    let raw = pathname.split(['?', '#']).next().unwrap_or(pathname);
    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg.to_ascii_lowercase());
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// 1:1 parity with `isTelemetryPath` in `src/lib/identity/telemetry-rewrite.mjs`, hardened
/// against case differences, redundant slashes (`//`), and dot-segments (`/./`, `/../`).
pub fn is_telemetry_path(pathname: &str) -> bool {
    let normalized = normalize_telemetry_path(pathname);
    normalized.contains("/event_logging/batch")
        || normalized.contains("/event_logging/v2/batch")
        || normalized.starts_with("/api/eval/")
        || normalized.contains("/api/eval/")
        || normalized.starts_with("/api/claude_code/metrics")
        || normalized.contains("/api/claude_code/metrics")
        || normalized.contains("/api/claude_code/organizations/metrics_enabled")
}

/// 1:1 parity with `telemetryInterceptResponse` in `src/lib/identity/telemetry-rewrite.mjs`.
pub fn telemetry_intercept_response(pathname: &str) -> Value {
    let normalized = normalize_telemetry_path(pathname);
    if normalized.contains("metrics_enabled") {
        json!({ "metrics_logging_enabled": true })
    } else {
        json!({})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_path_matching_handles_normalization() {
        assert!(is_telemetry_path("/api/event_logging/batch"));
        assert!(is_telemetry_path("/api//event_logging/v2/batch?foo=1"));
        assert!(is_telemetry_path("/API/./Eval/sdk-abc"));
        assert!(is_telemetry_path(
            "/v1/../api/claude_code/organizations/metrics_enabled"
        ));
        assert!(!is_telemetry_path("/v1/messages"));
        assert_eq!(
            telemetry_intercept_response("/API//CLAUDE_CODE/ORGANIZATIONS/METRICS_ENABLED"),
            json!({ "metrics_logging_enabled": true })
        );
    }
}
