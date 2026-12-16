use async_trait::async_trait;

use crate::domain::users::User;
use crate::errors::AppError;

#[derive(Clone)]
pub struct RegisterUserRecord {
    pub user_id: String,
    pub email: String,
    pub password_hash: String,
    pub display_name: String,
    pub verification_message: Vec<u8>,
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_id(&self, id: &str) -> Result<Option<User>, AppError>;
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AppError>;
    async fn register_user(&self, record: RegisterUserRecord) -> Result<(), AppError>;
    async fn record_login(&self, id: &str) -> Result<(), AppError>;
    async fn upgrade_password(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> Result<(), AppError>;
}

#[async_trait]
pub trait PasswordHasher: Send + Sync {
    async fn hash_password(&self, password: &str) -> Result<String, AppError>;
    async fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, AppError>;

    fn needs_rehash(&self, _hash: &str) -> bool {
        false
    }

    async fn verify_against_placeholder(&self, password: &str) -> Result<(), AppError>;
}

pub trait TokenIssuer: Send + Sync {
    fn issue_access_token(&self, user_id: &str, session_id: &str) -> Result<String, AppError>;
}

pub trait TokenVerifier: Send + Sync {
    fn verify_access_token(&self, token: &str) -> Result<AccessIdentity, AppError>;
}

#[derive(Debug, Clone)]
pub struct AccessIdentity {
    pub user_id: String,
    pub session_id: String,
}
pub trait SecretVault: Send + Sync {
    fn seal(&self, context: &str, data: &[u8]) -> Result<Vec<u8>, AppError>;
    fn open(&self, context: &str, data: &[u8]) -> Result<Vec<u8>, AppError>;
}
