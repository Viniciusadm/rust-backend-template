use {{crate_name}}::api::rate_limit::RateLimiter;
use {{crate_name}}::api::{self, state::AppState};
use {{crate_name}}::application::auth::TokenIssuer;
use {{crate_name}}::infrastructure::auth::JwtTokenService;

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};

use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const SECRET: &str = "test-secret-at-least-thirty-two-random-bytes";

fn test_state() -> AppState {
    AppState::configured(
        None,
        {{crate_name}}::config::AppConfig {
            jwt_secret: SECRET.into(),
            encryption_key: [7; 32],
            ..Default::default()
        },
    )
    .unwrap()
}

fn app_without_database() -> Router {
    api::router(test_state(), &[])
}

fn json_post(path: &str, body: &str) -> Request<Body> {
    peer(
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap(),
    )
}

fn peer(mut request: Request<Body>) -> Request<Body> {
    request
        .extensions_mut()
        .insert(ConnectInfo("127.0.0.1:5000".parse::<SocketAddr>().unwrap()));
    request
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_answers_ok() {
    let response = app_without_database()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_json_uses_the_error_format() {
    let response = app_without_database()
        .oneshot(json_post("/api/v1/auth/login", "{not json"))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body_json(response).await["code"], "validation_error");
}

#[tokio::test]
async fn register_without_database_is_a_configuration_error() {
    let response = app_without_database()
        .oneshot(json_post(
            "/api/v1/auth/register",
            r#"{"display_name":"A","email":"a@example.com","password":"long-enough-password"}"#,
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await["code"], "configuration_error");
}

#[tokio::test]
async fn me_requires_a_bearer_token() {
    let response = app_without_database()
        .oneshot(peer(
            Request::get("/api/v1/auth/me").body(Body::empty()).unwrap(),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["code"], "unauthorized");
}

#[tokio::test]
async fn me_rejects_an_invalid_token() {
    let response = app_without_database()
        .oneshot(peer(
            Request::get("/api/v1/auth/me")
                .header(header::AUTHORIZATION, "Bearer not-a-token")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn me_with_valid_token_reaches_the_database_check() {
    let token = JwtTokenService::new(SECRET)
        .issue_access_token(
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
        )
        .unwrap();

    let response = app_without_database()
        .oneshot(peer(
            Request::get("/api/v1/auth/me")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn login_is_rate_limited_per_client() {
    let state = test_state().with_rate_limiter(RateLimiter::new(2, Duration::from_secs(60)));
    let app = api::router(state, &[]);
    let client: SocketAddr = "10.0.0.1:5000".parse().unwrap();

    let mut statuses = Vec::new();
    for _ in 0..3 {
        let mut request = json_post("/api/v1/auth/login", r#"{"email":"a@b.c","password":"x"}"#);
        request.extensions_mut().insert(ConnectInfo(client));
        statuses.push(app.clone().oneshot(request).await.unwrap().status());
    }

    assert_eq!(
        statuses,
        vec![
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
}

#[tokio::test]
async fn rejects_mass_assignment_and_oversized_json() {
    let response=app_without_database().oneshot(json_post("/api/v1/auth/register",r#"{"display_name":"A","email":"a@example.com","password":"unique-long-password","is_admin":true}"#)).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = app_without_database()
        .oneshot(json_post("/api/v1/auth/login", &"x".repeat(17000)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.headers()["cache-control"], "no-store");
}
#[tokio::test]
async fn rejects_untrusted_browser_origins_and_cookie_only_authentication() {
    let request = Request::get("/api/v1/auth/me")
        .header("origin", "https://evil.example")
        .body(Body::empty())
        .unwrap();
    let response = app_without_database().oneshot(peer(request)).await.unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let request = Request::get("/api/v1/auth/me")
        .header("cookie", "access_token=fake")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app_without_database()
            .oneshot(peer(request))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
async fn errors_hide_configuration_and_requests_require_peer_identity() {
    let response = app_without_database()
        .oneshot(json_post(
            "/api/v1/auth/login",
            r#"{"email":"a@example.com","password":"x"}"#,
        ))
        .await
        .unwrap();
    let body = body_json(response).await;
    assert_eq!(body["message"], "service unavailable");
    let response = app_without_database()
        .oneshot(Request::get("/api/v1/auth/me").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn excess_inflight_requests_are_rejected_without_a_queue() {
    let state = test_state();
    let _permit = state
        .requests
        .clone()
        .acquire_many_owned(128)
        .await
        .unwrap();
    let response = api::router(state, &[])
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "60");
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[tokio::test]
async fn every_sensitive_route_requires_a_live_session() {
    let app = api::router(
        test_state().with_rate_limiter(RateLimiter::new(100, Duration::from_secs(60))),
        &[],
    );
    for path in [
        "/auth/logout",
        "/auth/logout-all",
        "/auth/password/change",
        "/auth/email/change",
        "/auth/mfa/setup",
        "/auth/mfa/confirm",
        "/auth/mfa/disable",
        "/auth/sessions/00000000-0000-4000-8000-000000000001/revoke",
    ] {
        let response = app
            .clone()
            .oneshot(peer(
                Request::post(format!("/api/v1{path}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "unprotected {path}"
        );
    }
    for path in ["/auth/me", "/auth/sessions"] {
        let response = app
            .clone()
            .oneshot(peer(
                Request::get(format!("/api/v1{path}"))
                    .body(Body::empty())
                    .unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "unprotected {path}"
        );
    }
}

#[tokio::test]
async fn registration_reports_every_invalid_field() {
    let response = app_without_database()
        .oneshot(json_post(
            "/api/v1/auth/register",
            r#"{"display_name":" ","email":"a@@example.com","password":"short"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = body_json(response).await;
    assert_eq!(body["code"], "validation_error");
    assert_eq!(body["errors"]["display_name"][0]["code"], "invalid");
    assert_eq!(body["errors"]["email"][0]["code"], "email");
    assert_eq!(body["errors"]["password"][0]["code"], "length");
    assert!(!body.to_string().contains("short"));
}
#[tokio::test]
async fn shape_errors_name_the_field() {
    let response = app_without_database()
        .oneshot(json_post(
            "/api/v1/auth/login",
            r#"{"email":"a@example.com"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        body_json(response).await["errors"]["password"][0]["code"],
        "required"
    );
}
#[tokio::test]
async fn account_changes_require_a_session_before_validation() {
    for path in ["/auth/password/change", "/auth/email/change"] {
        let response = app_without_database()
            .oneshot(json_post(&format!("/api/v1{path}"), "{}"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}
