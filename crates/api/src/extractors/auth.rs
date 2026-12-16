use crate::{
    api::state::AppState,
    application::auth::{Principal, SecurityRepository, TokenVerifier},
    errors::AppError,
};
use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
#[derive(Clone, Debug)]
pub struct AuthenticatedUser(pub Principal);
impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = AppError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, AppError> {
        if parts.headers.get_all(AUTHORIZATION).iter().count() != 1 {
            return Err(invalid());
        }
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Bearer"))
            .map(|(_, token)| token)
            .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
            .ok_or_else(invalid)?;
        let identity = state.tokens.verify_access_token(token)?;
        let principal = state
            .user_repository()?
            .authenticate_session(&identity.user_id, &identity.session_id)
            .await?
            .ok_or_else(invalid)?;
        Ok(Self(principal))
    }
}
fn invalid() -> AppError {
    AppError::Unauthorized("invalid credentials".into())
}
