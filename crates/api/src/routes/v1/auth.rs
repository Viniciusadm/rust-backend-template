use crate::{
    api::{
        dto::auth::*,
        extractors::{ApiJson, AuthenticatedUser, ValidJson},
        rate_limit::limit_requests,
        state::AppState,
    },
    application::auth::{SecurityRepository, SessionSummary, UserRepository},
    errors::AppError,
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    middleware::from_fn_with_state,
    routing::{get, post},
};
pub fn router(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/auth/verification/request", post(request_verify))
        .route("/auth/verification/confirm", post(confirm_verify))
        .route("/auth/password/request", post(request_reset))
        .route("/auth/password/reset", post(confirm_reset))
        .route("/auth/password/change", post(change_password))
        .route("/auth/email/change", post(change_email))
        .route("/auth/email/confirm", post(confirm_email))
        .route("/auth/mfa/setup", post(setup_mfa))
        .route("/auth/mfa/confirm", post(confirm_mfa))
        .route("/auth/mfa/disable", post(disable_mfa))
        .route("/auth/sessions", get(sessions))
        .route("/auth/sessions/{session_id}/revoke", post(revoke_session))
        .route("/auth/logout", post(logout))
        .route("/auth/logout-all", post(logout_all))
        .route("/auth/me", get(me))
        .route_layer(from_fn_with_state(state.clone(), limit_requests))
}
async fn me(
    State(s): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<Json<MeResponse>, AppError> {
    let user = s
        .user_repository()?
        .find_by_id(&auth.0.user_id)
        .await?
        .filter(|u| u.is_active)
        .ok_or_else(|| AppError::Unauthorized("invalid credentials".into()))?;
    auth.0.require_owner(user.id.as_str())?;
    Ok(Json(MeResponse {
        user: MeUser {
            id: user.id.as_str().into(),
            display_name: user.display_name.as_str().into(),
            email: user.email.as_str().into(),
        },
    }))
}
async fn login(
    State(s): State<AppState>,
    ApiJson(r): ApiJson<LoginRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    s.limit_account(&r.email).await?;
    Ok(Json(s.auth_use_cases()?.login(r.into()).await?.into()))
}
async fn register(
    State(s): State<AppState>,
    ValidJson(r): ValidJson<RegisterRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.email).await?;
    s.auth_use_cases()?.register(r.into()).await?;
    Ok(StatusCode::ACCEPTED)
}
async fn refresh(
    State(s): State<AppState>,
    ApiJson(r): ApiJson<RefreshRequest>,
) -> Result<Json<LoginResponse>, AppError> {
    s.limit_account(&r.refresh_token).await?;
    Ok(Json(
        s.auth_use_cases()?.refresh(&r.refresh_token).await?.into(),
    ))
}
async fn logout(
    State(s): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<StatusCode, AppError> {
    s.auth_use_cases()?.logout(&auth.0, false).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn logout_all(
    State(s): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<StatusCode, AppError> {
    s.auth_use_cases()?.logout(&auth.0, true).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn request_verify(
    State(s): State<AppState>,
    ValidJson(r): ValidJson<EmailRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.email).await?;
    s.auth_use_cases()?
        .request_action(r.email, "verify")
        .await?;
    Ok(StatusCode::ACCEPTED)
}
async fn request_reset(
    State(s): State<AppState>,
    ValidJson(r): ValidJson<EmailRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.email).await?;
    s.auth_use_cases()?.request_action(r.email, "reset").await?;
    Ok(StatusCode::ACCEPTED)
}
async fn confirm_verify(
    State(s): State<AppState>,
    ApiJson(r): ApiJson<ActionRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.token).await?;
    s.auth_use_cases()?
        .consume_action(&r.token, "verify", None, None)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn confirm_reset(
    State(s): State<AppState>,
    ApiJson(r): ApiJson<ActionRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.token).await?;
    s.auth_use_cases()?
        .consume_action(
            &r.token,
            "reset",
            r.password.as_deref(),
            r.mfa_code.as_deref(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn confirm_email(
    State(s): State<AppState>,
    ApiJson(r): ApiJson<ActionRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&r.token).await?;
    s.auth_use_cases()?
        .consume_action(&r.token, "change", None, r.mfa_code.as_deref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn change_password(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    ValidJson(r): ValidJson<PasswordRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&a.0.user_id).await?;
    s.auth_use_cases()?
        .change_password(
            &a.0,
            &r.current_password,
            &r.new_password,
            r.mfa_code.as_deref(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn change_email(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    ValidJson(r): ValidJson<ChangeEmailRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&a.0.user_id).await?;
    s.auth_use_cases()?
        .change_email(&a.0, &r.password, r.email, r.mfa_code.as_deref())
        .await?;
    Ok(StatusCode::ACCEPTED)
}
async fn setup_mfa(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    ApiJson(r): ApiJson<ReauthRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    s.limit_account(&a.0.user_id).await?;
    Ok(Json(
        serde_json::json!({"otpauth_url":s.auth_use_cases()?.begin_mfa(&a.0,&r.password).await?}),
    ))
}
async fn confirm_mfa(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    ApiJson(r): ApiJson<ReauthRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    s.limit_account(&a.0.user_id).await?;
    Ok(Json(
        serde_json::json!({"recovery_codes":s.auth_use_cases()?.confirm_mfa(&a.0,&r.password,r.code.as_deref().unwrap_or("")).await?}),
    ))
}
async fn disable_mfa(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    ApiJson(r): ApiJson<ReauthRequest>,
) -> Result<StatusCode, AppError> {
    s.limit_account(&a.0.user_id).await?;
    s.auth_use_cases()?
        .disable_mfa(&a.0, &r.password, r.code.as_deref().unwrap_or(""))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn sessions(
    State(s): State<AppState>,
    a: AuthenticatedUser,
) -> Result<Json<Vec<SessionSummary>>, AppError> {
    Ok(Json(
        s.user_repository()?.list_sessions(&a.0.user_id).await?,
    ))
}
async fn revoke_session(
    State(s): State<AppState>,
    a: AuthenticatedUser,
    Path(id): Path<String>,
) -> Result<StatusCode, AppError> {
    crate::domain::DomainId::new(id.clone())?;
    s.user_repository()?
        .revoke_sessions(&a.0.user_id, Some(&id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
