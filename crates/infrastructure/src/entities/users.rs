use sea_orm::entity::prelude::*;
use time::PrimitiveDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "users")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    #[sea_orm(unique)]
    pub email: String,
    pub password_hash: String,
    pub display_name: String,
    pub is_active: bool,
    pub last_login_at: Option<PrimitiveDateTime>,
    pub created_at: PrimitiveDateTime,
    pub updated_at: PrimitiveDateTime,
    pub email_verified_at: Option<PrimitiveDateTime>,
    pub security_version: i64,
    pub is_admin: bool,
    pub mfa_secret: Option<Vec<u8>>,
    pub mfa_pending: Option<Vec<u8>>,
    pub mfa_pending_expires_at: Option<PrimitiveDateTime>,
    pub mfa_last_step: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::auth_sessions::Entity")]
    AuthSessions,
    #[sea_orm(has_many = "super::account_tokens::Entity")]
    AccountTokens,
    #[sea_orm(has_many = "super::mfa_recovery_codes::Entity")]
    MfaRecoveryCodes,
}

impl Related<super::auth_sessions::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::AuthSessions.def()
    }
}

impl Related<super::account_tokens::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::AccountTokens.def()
    }
}

impl Related<super::mfa_recovery_codes::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::MfaRecoveryCodes.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
