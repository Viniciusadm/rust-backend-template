use {{crate_name}}_domain as domain;

mod response;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    Configuration(String),
    Unavailable(String),
    PayloadTooLarge,
    RequestTimeout,
    UnsupportedMediaType,
    Conflict(String),
    Forbidden(String),
    Internal(String),
    NotFound(String),
    Persistence(String),
    TooManyRequests(String),
    Unauthorized(String),
    Validation(String),
    /// A client-facing error carrying a stable machine `code` the frontend maps
    /// to user copy. `message` is the technical/fallback text (logs + clients
    /// that don't know the code).
    Coded {
        kind: CodedKind,
        code: &'static str,
        message: String,
    },
}

/// The HTTP semantics of a [`AppError::Coded`] error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodedKind {
    Conflict,
    Forbidden,
    NotFound,
    Validation,
}

impl AppError {
    pub fn conflict_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            kind: CodedKind::Conflict,
            code,
            message: message.into(),
        }
    }

    pub fn forbidden_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            kind: CodedKind::Forbidden,
            code,
            message: message.into(),
        }
    }

    pub fn not_found_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            kind: CodedKind::NotFound,
            code,
            message: message.into(),
        }
    }

    /// The user-facing message without the technical type prefix, suitable for
    /// the HTTP response body. `Display` keeps the prefixed form for logs.
    pub fn client_message(&self) -> &str {
        match self {
            Self::PayloadTooLarge => "request body too large",
            Self::RequestTimeout => "request timed out",
            Self::UnsupportedMediaType => "application/json required",
            Self::Unavailable(message)
            | Self::Configuration(message)
            | Self::Conflict(message)
            | Self::Forbidden(message)
            | Self::Internal(message)
            | Self::NotFound(message)
            | Self::Persistence(message)
            | Self::TooManyRequests(message)
            | Self::Unauthorized(message)
            | Self::Validation(message)
            | Self::Coded { message, .. } => message,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "request body too large"),
            Self::RequestTimeout => write!(f, "request timed out"),
            Self::UnsupportedMediaType => write!(f, "unsupported media type"),
            Self::Unavailable(_) => write!(f, "service unavailable"),
            Self::Configuration(message) => write!(f, "configuration error: {message}"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::Forbidden(message) => write!(f, "forbidden: {message}"),
            Self::Internal(message) => write!(f, "internal error: {message}"),
            Self::NotFound(message) => write!(f, "not found: {message}"),
            Self::Persistence(message) => write!(f, "persistence error: {message}"),
            Self::TooManyRequests(message) => write!(f, "too many requests: {message}"),
            Self::Unauthorized(message) => write!(f, "unauthorized: {message}"),
            Self::Validation(message) => write!(f, "validation error: {message}"),
            Self::Coded { code, message, .. } => write!(f, "{code}: {message}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<sqlx::Error> for AppError {
    fn from(value: sqlx::Error) -> Self {
        tracing::error!(event = "database.error", code = ?value.as_database_error().and_then(|e| e.code()));
        match value {
            sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::Io(_)
            | sqlx::Error::Tls(_) => Self::Unavailable("database unavailable".into()),
            _ => Self::Persistence("database operation failed".to_owned()),
        }
    }
}

impl From<sea_orm::DbErr> for AppError {
    fn from(value: sea_orm::DbErr) -> Self {
        use sea_orm::{DbErr, RuntimeErr};
        let sqlx_error = match &value {
            DbErr::Conn(RuntimeErr::SqlxError(error))
            | DbErr::Exec(RuntimeErr::SqlxError(error))
            | DbErr::Query(RuntimeErr::SqlxError(error)) => Some(error.as_ref()),
            _ => None,
        };
        tracing::error!(
            event = "database.error",
            code = ?sqlx_error.and_then(|e| e.as_database_error()).and_then(|e| e.code())
        );
        let unavailable = matches!(value, DbErr::ConnectionAcquire(_) | DbErr::Conn(_))
            || matches!(
                sqlx_error,
                Some(
                    sqlx::Error::PoolTimedOut
                        | sqlx::Error::PoolClosed
                        | sqlx::Error::Io(_)
                        | sqlx::Error::Tls(_)
                )
            );
        if unavailable {
            Self::Unavailable("database unavailable".into())
        } else {
            Self::Persistence("database operation failed".into())
        }
    }
}

impl From<crate::domain::DomainValidationError> for AppError {
    fn from(value: crate::domain::DomainValidationError) -> Self {
        Self::Validation(value.to_string())
    }
}
