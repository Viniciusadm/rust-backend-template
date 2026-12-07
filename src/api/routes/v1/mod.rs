pub mod auth;
pub mod realtime;

use axum::Router;

use crate::api::state::AppState;

pub fn router(state: &AppState) -> Router<AppState> {
    Router::new()
        .merge(auth::router(state))
        .merge(realtime::router(state))
}
