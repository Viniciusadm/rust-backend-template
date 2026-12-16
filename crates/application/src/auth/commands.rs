#[derive(Clone)]
pub struct LoginCommand {
    pub email: String,
    pub password: String,
    pub mfa_code: Option<String>,
}
#[derive(Clone)]
pub struct RegisterCommand {
    pub display_name: String,
    pub email: String,
    pub password: String,
}
// Deliberately no Debug: this value contains credentials.
pub struct AuthenticatedSession {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub user_id: String,
    pub display_name: String,
}
