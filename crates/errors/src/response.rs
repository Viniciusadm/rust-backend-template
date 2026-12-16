use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::{AppError, CodedKind};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub code: String,
    pub message: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match &self {
            AppError::Forbidden(_) => tracing::warn!(event = "authorization.denied"),
            AppError::Unauthorized(_) => tracing::info!(event = "authentication.denied"),
            AppError::TooManyRequests(_) => tracing::warn!(event = "request.rate_limited"),
            AppError::Unavailable(_) => tracing::warn!(event = "service.unavailable"),
            _ => {}
        }
        let (status, code) = match &self {
            AppError::Unavailable(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            AppError::RequestTimeout => (StatusCode::REQUEST_TIMEOUT, "request_timeout"),
            AppError::PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
            AppError::UnsupportedMediaType => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type")
            }
            AppError::Configuration(_) => (StatusCode::SERVICE_UNAVAILABLE, "configuration_error"),
            AppError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            AppError::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            AppError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            AppError::TooManyRequests(_) => (StatusCode::TOO_MANY_REQUESTS, "too_many_requests"),
            AppError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            AppError::Validation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error"),
            AppError::Persistence(_) | AppError::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
            AppError::Coded { kind, code, .. } => {
                let status = match kind {
                    CodedKind::Conflict => StatusCode::CONFLICT,
                    CodedKind::Forbidden => StatusCode::FORBIDDEN,
                    CodedKind::NotFound => StatusCode::NOT_FOUND,
                    CodedKind::Validation => StatusCode::UNPROCESSABLE_ENTITY,
                };
                (status, *code)
            }
        };
        let message = match &self {
            AppError::Persistence(_) | AppError::Internal(_) => {
                tracing::error!(error = %self, "request failed with an internal error");
                "internal server error".to_owned()
            }
            AppError::Configuration(_) | AppError::Unavailable(_) => {
                "service unavailable".to_owned()
            }
            _ => self.client_message().to_owned(),
        };
        let retry = matches!(
            self,
            AppError::TooManyRequests(_) | AppError::Unavailable(_)
        );
        let mut response = (
            status,
            Json(ErrorResponse {
                code: code.to_owned(),
                message,
            }),
        )
            .into_response();
        if retry {
            response
                .headers_mut()
                .insert("retry-after", axum::http::HeaderValue::from_static("60"));
        }
        response
    }
}
