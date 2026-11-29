use crate::api::state::AppState;
use axum::{Router, extract::State, http::StatusCode, routing::get};
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/ready", get(ready))
}
async fn ready(State(s): State<AppState>) -> StatusCode {
    match s.db {
        Some(db) if sqlx::query("SELECT 1").execute(&db).await.is_ok() => StatusCode::OK,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
