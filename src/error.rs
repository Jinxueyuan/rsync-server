use serde_json::{json, Value};
use worker::*;

/// Uniform API error type serialized as `{"error": {"code", "message", "details"}}`.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, "unauthorized", message)
    }

    pub fn session_revoked(message: impl Into<String>) -> Self {
        Self::new(401, "session_revoked", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, "forbidden", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, "conflict", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    pub fn stale_revision(current_revision: i64, current_cursor: i64, expected: i64) -> Self {
        Self::new(
            409,
            "stale_revision",
            format!(
                "expected revision {}, but remote is at {}",
                expected, current_revision
            ),
        )
        .with_details(json!({
            "current_revision": current_revision,
            "current_cursor": current_cursor
        }))
    }

    pub fn path_conflict(message: impl Into<String>, details: Value) -> Self {
        Self::new(409, "path_conflict", message).with_details(details)
    }

    pub fn missing_blobs(missing: Vec<String>) -> Self {
        Self::new(
            409,
            "missing_blobs",
            format!("{} referenced ciphertext blobs are missing", missing.len()),
        )
        .with_details(json!({ "missing": missing }))
    }

    pub fn quota_exceeded(quota_bytes: i64, used_bytes: i64) -> Self {
        Self::new(413, "quota_exceeded", "account storage quota exceeded").with_details(json!({
            "quota_bytes": quota_bytes,
            "used_bytes": used_bytes
        }))
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        Self::new(429, "rate_limited", "too many requests")
            .with_details(json!({ "retry_after": retry_after }))
    }

    pub fn internal(message: impl Into<String>) -> Self {
        let message = message.into();
        // Detail goes to logs only; clients get a generic message so error
        // responses do not leak schema/config internals.
        console_error!("internal_error: {message}");
        Self::new(500, "internal_error", "internal error")
    }

    pub fn to_response(&self) -> Response {
        let mut err = serde_json::Map::new();
        err.insert("code".into(), Value::String(self.code.to_string()));
        err.insert("message".into(), Value::String(self.message.clone()));
        if let Some(details) = &self.details {
            err.insert("details".into(), details.clone());
        }
        let body = json!({ "error": Value::Object(err) });
        let mut resp = Response::from_json(&body).unwrap_or_else(|_| {
            Response::error(
                "{\"error\":{\"code\":\"internal_error\",\"message\":\"serialization failed\"}}",
                500,
            )
            .unwrap_or_else(|_| Response::empty().unwrap())
        });
        resp = resp.with_status(self.status);
        let headers = resp.headers_mut();
        let _ = headers.set("Content-Type", "application/json; charset=utf-8");
        let _ = headers.set("X-Content-Type-Options", "nosniff");
        let _ = headers.set("Cache-Control", "no-store");
        if self.status == 429 {
            let retry = self
                .details
                .as_ref()
                .and_then(|d| d.get("retry_after"))
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            let _ = headers.set("Retry-After", &retry.to_string());
        }
        resp
    }
}

impl From<Error> for ApiError {
    fn from(value: Error) -> Self {
        ApiError::internal(value.to_string())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        ApiError::internal(value.to_string())
    }
}

impl From<ApiError> for Error {
    fn from(value: ApiError) -> Self {
        Error::RustError(format!("api_error:{}:{}", value.status, value.message))
    }
}

pub type ApiResult<T> = std::result::Result<T, ApiError>;

/// Build a JSON response with proper UTF-8 content type.
pub fn json_response(value: &Value, status: u16) -> Response {
    let mut resp = Response::from_json(value).unwrap_or_else(|_| Response::empty().unwrap());
    resp = resp.with_status(status);
    let _ = resp
        .headers_mut()
        .set("Content-Type", "application/json; charset=utf-8");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    resp
}

pub fn empty_response(status: u16) -> Response {
    let mut resp = Response::empty().unwrap_or_else(|_| panic!("empty response"));
    resp = resp.with_status(status);
    let _ = resp.headers_mut().delete("Content-Type");
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_constructors_carry_status_and_code() {
        assert_eq!(
            (
                ApiError::bad_request("x").status,
                ApiError::bad_request("x").code
            ),
            (400, "bad_request")
        );
        assert_eq!(ApiError::session_revoked("x").code, "session_revoked");
        assert_eq!(ApiError::conflict("x").status, 409);
        assert_eq!(ApiError::not_found("x").status, 404);
        let quota = ApiError::quota_exceeded(100, 90);
        assert_eq!(quota.status, 413);
        assert_eq!(quota.details.unwrap()["quota_bytes"], 100);
        let limited = ApiError::rate_limited(42);
        assert_eq!(limited.status, 429);
        assert_eq!(limited.details.unwrap()["retry_after"], 42);
        let stale = ApiError::stale_revision(5, 9, 3);
        assert_eq!(stale.details.unwrap()["current_revision"], 5);
        let missing = ApiError::missing_blobs(vec!["a".into(), "b".into()]);
        assert_eq!(
            missing.details.unwrap()["missing"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }
}
