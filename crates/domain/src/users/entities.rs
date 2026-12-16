use crate::domain::{DomainId, Email, NonEmptyString, UtcDateTime};

#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub id: DomainId,
    pub email: Email,
    pub password_hash: NonEmptyString,
    pub display_name: NonEmptyString,
    pub is_active: bool,
    pub email_verified: bool,
    pub security_version: i64,
    pub is_admin: bool,
    pub last_login_at: Option<UtcDateTime>,
    pub created_at: UtcDateTime,
    pub updated_at: UtcDateTime,
}
