use thiserror::Error;

/// Structured protocol error matching `@passgrant/core`'s `PassgrantError`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message} (code={code}, status={status})")]
pub struct PassgrantError {
    pub code: String,
    pub message: String,
    pub status: u16,
}

impl PassgrantError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, status: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status,
        }
    }

    pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 400)
    }

    pub fn unauthorized(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 401)
    }

    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 403)
    }

    pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 404)
    }

    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 409)
    }

    pub fn gone(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message, 410)
    }
}

pub type Result<T> = std::result::Result<T, PassgrantError>;
