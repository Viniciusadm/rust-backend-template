use crate::application::auth::{AuthenticatedSession, LoginCommand, RegisterCommand};
use serde::{Deserialize, Serialize};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    pub mfa_code: Option<String>,
}
impl From<LoginRequest> for LoginCommand {
    fn from(v: LoginRequest) -> Self {
        Self {
            email: v.email,
            password: v.password,
            mfa_code: v.mfa_code,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    pub display_name: String,
    pub email: String,
    pub password: String,
}
impl From<RegisterRequest> for RegisterCommand {
    fn from(v: RegisterRequest) -> Self {
        Self {
            display_name: v.display_name,
            email: v.email,
            password: v.password,
        }
    }
}
#[derive(Serialize)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub token_type: &'static str,
    pub user_id: String,
    pub display_name: String,
}
impl From<AuthenticatedSession> for LoginResponse {
    fn from(s: AuthenticatedSession) -> Self {
        Self {
            access_token: s.access_token,
            refresh_token: s.refresh_token,
            expires_in: s.expires_in,
            token_type: "Bearer",
            user_id: s.user_id,
            display_name: s.display_name,
        }
    }
}
#[derive(Serialize)]
pub struct MeResponse {
    pub user: MeUser,
}
#[derive(Serialize)]
pub struct MeUser {
    pub id: String,
    pub display_name: String,
    pub email: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshRequest {
    pub refresh_token: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailRequest {
    pub email: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub token: String,
    pub password: Option<String>,
    pub mfa_code: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRequest {
    pub current_password: String,
    pub new_password: String,
    pub mfa_code: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthRequest {
    pub password: String,
    pub code: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeEmailRequest {
    pub password: String,
    pub email: String,
    pub mfa_code: Option<String>,
}
