use crate::errors::AppError;
use async_trait::async_trait;

/// Authorization context comes exclusively from validated server-side state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub user_id: String,
    pub session_id: String,
    pub is_admin: bool,
    pub mfa_verified: bool,
}
impl Principal {
    pub fn require_owner(&self, owner_id: &str) -> Result<(), AppError> {
        if self.user_id != owner_id {
            return Err(AppError::Forbidden("operation not permitted".into()));
        }
        Ok(())
    }
    pub fn require_admin(&self) -> Result<(), AppError> {
        if !self.is_admin || !self.mfa_verified {
            return Err(AppError::Forbidden("operation not permitted".into()));
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct NewSession {
    pub id: String,
    pub user_id: String,
    pub refresh_hash: String,
    pub security_version: i64,
    pub password_hash: String,
    pub mfa_verified: bool,
}
#[derive(Clone)]
pub struct SessionIdentity {
    pub session_id: String,
    pub user_id: String,
    pub display_name: String,
}
#[derive(Clone)]
pub struct MfaState {
    pub secret: Option<Vec<u8>>,
    pub pending: Option<Vec<u8>>,
}
#[derive(serde::Serialize)]
pub struct SessionSummary {
    pub id: String,
    pub created_at: String,
    pub last_used_at: String,
    pub expires_at: String,
    pub mfa_verified: bool,
}
#[async_trait]
pub trait SecurityRepository: Send + Sync {
    async fn list_sessions(&self, user_id: &str) -> Result<Vec<SessionSummary>, AppError>;
    async fn create_session(&self, session: NewSession) -> Result<(), AppError>;
    async fn authenticate_session(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<Option<Principal>, AppError>;
    async fn rotate_refresh(
        &self,
        old_hash: &str,
        new_hash: &str,
    ) -> Result<Option<SessionIdentity>, AppError>;
    async fn revoke_sessions(
        &self,
        user_id: &str,
        session_id: Option<&str>,
    ) -> Result<(), AppError>;
    async fn replace_password(
        &self,
        user_id: &str,
        expected_hash: &str,
        new_hash: &str,
        version: i64,
    ) -> Result<bool, AppError>;
    async fn queue_action(&self, payload: Vec<u8>) -> Result<(), AppError>;
    async fn action_user(
        &self,
        hash: &str,
        purpose: &str,
    ) -> Result<Option<crate::domain::users::User>, AppError>;
    async fn consume_action(
        &self,
        hash: &str,
        purpose: &str,
        password_hash: Option<&str>,
        mfa_verified: bool,
        security_version: i64,
    ) -> Result<bool, AppError>;
    async fn mfa_state(&self, user_id: &str) -> Result<MfaState, AppError>;
    async fn mfa_begin(
        &self,
        user_id: &str,
        secret: Vec<u8>,
        version: i64,
    ) -> Result<bool, AppError>;
    async fn mfa_enable(
        &self,
        user_id: &str,
        expected: &[u8],
        step: i64,
        recovery_hashes: &[String],
        version: i64,
    ) -> Result<bool, AppError>;
    async fn mfa_consume(
        &self,
        user_id: &str,
        expected: &[u8],
        step: Option<i64>,
        recovery_hash: Option<&str>,
    ) -> Result<bool, AppError>;
    async fn mfa_disable(&self, user_id: &str, version: i64) -> Result<(), AppError>;
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ownership_and_admin_are_denied_by_default() {
        let p = Principal {
            user_id: "a".into(),
            session_id: "s".into(),
            is_admin: false,
            mfa_verified: false,
        };
        assert!(p.require_owner("a").is_ok());
        assert!(p.require_owner("b").is_err());
        assert!(p.require_admin().is_err());
        let p = Principal {
            is_admin: true,
            ..p
        };
        assert!(p.require_admin().is_err());
        assert!(
            Principal {
                mfa_verified: true,
                ..p
            }
            .require_admin()
            .is_ok()
        );
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct MailJob {
    pub email: String,
    pub purpose: String,
    pub user_id: Option<String>,
    pub security_version: Option<i64>,
}
