use crate::{
    application::auth::{AuthenticatedSession, LoginCommand, PasswordPolicy, RegisterCommand},
    domain::{Email, NonEmptyString},
};
use serde::{Deserialize, Serialize};
use validator::{Validate, ValidationError};

fn email(value: &str) -> Result<(), ValidationError> {
    Email::new(value)
        .map(|_| ())
        .map_err(|_| ValidationError::new("email"))
}
fn display_name(value: &str) -> Result<(), ValidationError> {
    NonEmptyString::new(value, "display_name")
        .map(|_| ())
        .map_err(|_| ValidationError::new("invalid"))
}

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
#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    #[validate(custom(function = "display_name"))]
    pub display_name: String,
    #[validate(custom(function = "email"))]
    pub email: String,
    #[validate(length(min = "PasswordPolicy::MIN_LENGTH", max = "PasswordPolicy::MAX_LENGTH"))]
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
#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct EmailRequest {
    #[validate(custom(function = "email"))]
    pub email: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub token: String,
    pub password: Option<String>,
    pub mfa_code: Option<String>,
}
#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct PasswordRequest {
    pub current_password: String,
    #[validate(length(min = "PasswordPolicy::MIN_LENGTH", max = "PasswordPolicy::MAX_LENGTH"))]
    pub new_password: String,
    pub mfa_code: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthRequest {
    pub password: String,
    pub code: Option<String>,
}
#[derive(Deserialize, Validate)]
#[serde(deny_unknown_fields)]
pub struct ChangeEmailRequest {
    pub password: String,
    #[validate(custom(function = "email"))]
    pub email: String,
    pub mfa_code: Option<String>,
}
