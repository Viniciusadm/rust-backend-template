use crate as api;

use {{crate_name}}_application as application;
use {{crate_name}}_config as config;
use {{crate_name}}_database as database;
use {{crate_name}}_domain as domain;
use {{crate_name}}_errors as errors;
use {{crate_name}}_infrastructure as infrastructure;
use {{crate_name}}_infrastructure::cache;
use {{crate_name}}_infrastructure::mail;

pub mod dto;
pub mod extractors;
pub mod rate_limit;
pub mod routes;
pub mod state;
use crate::errors::AppError;
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use state::AppState;
use std::time::Duration;
use tower_http::{
    cors::CorsLayer, limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer,
};
use tracing::Instrument;
pub fn router(state: AppState, cors_origins: &[String]) -> Router {
    let allowed = cors_origins
        .iter()
        .filter_map(|o| o.parse::<HeaderValue>().ok())
        .collect::<Vec<_>>();
    let cors = CorsLayer::new()
        .allow_origin(allowed)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]);
    Router::<AppState>::new().merge(routes::health::router()).nest("/api/v1",routes::v1::router(&state))
        .layer(DefaultBodyLimit::max(16*1024)).layer(RequestBodyLimitLayer::new(16*1024))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT,Duration::from_secs(10)))
        .layer(cors)
        .layer(TraceLayer::new_for_http().make_span_with(|r:&Request|tracing::info_span!("http.request",method=%r.method(),route=r.extensions().get::<axum::extract::MatchedPath>().map(axum::extract::MatchedPath::as_str).unwrap_or("unmatched"))))
        .layer(middleware::from_fn_with_state(state.clone(),security_headers))
        .with_state(state)
}
async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let permit = match state.requests.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return secured(
                AppError::Unavailable("request capacity reached".into()).into_response(),
                state.config.production,
            );
        }
    };
    // Only explicitly configured browser origins may call the API. CORS alone
    // controls response visibility; this also rejects disallowed Origin requests.
    let origin = request.headers().get(header::ORIGIN);
    let allowed = origin.is_none_or(|o| {
        o.to_str()
            .is_ok_and(|s| state.config.cors_origins.iter().any(|a| a == s))
    });
    let id = uuid::Uuid::new_v4().to_string();
    let mut response = if !allowed || request.headers().get_all(header::ORIGIN).iter().count() > 1 {
        AppError::Forbidden("origin not permitted".into()).into_response()
    } else {
        next.run(request)
            .instrument(tracing::info_span!("request",request_id=%id))
            .await
    };
    drop(permit);
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        response = AppError::PayloadTooLarge.into_response();
    }
    if response.status() == StatusCode::REQUEST_TIMEOUT {
        response = AppError::RequestTimeout.into_response();
    }
    response.headers_mut().insert(
        "x-request-id",
        HeaderValue::from_str(&id).expect("UUID header"),
    );
    secured(response, state.config.production)
}
fn secured(mut response: Response, production: bool) -> Response {
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    if production {
        h.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}
