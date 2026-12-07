//! Client-visible service error.
//!
//! Mirrors the Python `OpError` class: a message that is safe to return to an
//! HTTP client or CLI user.

/// An operation failure whose message reaches the caller.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct OpError {
    /// The message returned to the caller.
    pub message: String,
    /// Whether the operation may have taken effect in the guest although it
    /// failed (`docs/arch/guest-session.md`, GS-5). The daemon reports it as
    /// `"outcome": "uncertain"`.
    pub uncertain: bool,
    /// Optional structured fields merged into the HTTP JSON error body (`IA-4`).
    pub details: Option<serde_json::Map<String, serde_json::Value>>,
}

impl OpError {
    /// Construct an error from any displayable message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            uncertain: false,
            details: None,
        }
    }

    /// Construct an error for an operation whose effect in the guest is
    /// unknown.
    pub fn uncertain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            uncertain: true,
            details: None,
        }
    }

    /// Construct a structured HTTP 409 capacity/contention refusal (`IA-4`).
    pub fn capacity(
        message: impl Into<String>,
        code: &str,
        mut extra: serde_json::Map<String, serde_json::Value>,
    ) -> Self {
        extra.insert(
            "code".to_string(),
            serde_json::Value::String(code.to_string()),
        );
        extra.insert("retryable".to_string(), serde_json::Value::Bool(true));
        Self {
            message: message.into(),
            uncertain: false,
            details: Some(extra),
        }
    }
}

impl From<std::io::Error> for OpError {
    fn from(error: std::io::Error) -> Self {
        Self::new(error.to_string())
    }
}

/// Convenience result alias for service operations.
pub type OpResult<T> = Result<T, OpError>;
