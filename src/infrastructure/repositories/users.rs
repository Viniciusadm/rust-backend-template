use super::mapper;
use crate::{
    application::auth::{RegisterUserRecord, UserRepository},
    database::now,
    domain::users::User,
    errors::AppError,
    infrastructure::{
        crypto::Vault,
        entities::{mail_outbox, users},
    },
};
use async_trait::async_trait;
use sea_orm::{
    ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection, DbErr, EntityTrait,
    QueryFilter, QuerySelect, SqlErr, TransactionTrait, UpdateMany, sea_query::Expr,
};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct SqlUserRepository {
    pub(super) db: DatabaseConnection,
    pub(super) vault: Vault,
}

impl SqlUserRepository {
    pub fn new(db: DatabaseConnection, vault: Vault) -> Self {
        Self { db, vault }
    }
}

pub(super) fn map_user(model: users::Model) -> Result<User, AppError> {
    Ok(User {
        id: mapper::id(model.id)?,
        email: mapper::email(model.email)?,
        password_hash: mapper::non_empty(model.password_hash, "password_hash")?,
        display_name: mapper::non_empty(model.display_name, "display_name")?,
        is_active: model.is_active,
        email_verified: model.email_verified_at.is_some(),
        security_version: model.security_version,
        is_admin: model.is_admin,
        last_login_at: mapper::opt_datetime(model.last_login_at)?,
        created_at: mapper::datetime(model.created_at)?,
        updated_at: mapper::datetime(model.updated_at)?,
    })
}

pub(super) fn is_unique_violation(error: &DbErr) -> bool {
    matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_)))
}

pub(super) fn same_hash(stored: &str, expected: &str) -> bool {
    stored.as_bytes().ct_eq(expected.as_bytes()).into()
}

pub(super) fn update_user(id: &str) -> UpdateMany<users::Entity> {
    users::Entity::update_many()
        .col_expr(users::Column::UpdatedAt, Expr::value(now()))
        .filter(users::Column::Id.eq(id))
}

pub(super) async fn lock_user<C: ConnectionTrait>(
    db: &C,
    id: &str,
) -> Result<Option<users::Model>, AppError> {
    Ok(users::Entity::find_by_id(id)
        .lock_exclusive()
        .one(db)
        .await?)
}

pub(super) async fn queue_mail<C: ConnectionTrait>(
    db: &C,
    payload: Vec<u8>,
) -> Result<(), AppError> {
    let now = now();
    mail_outbox::Entity::insert(mail_outbox::ActiveModel {
        id: Set(uuid::Uuid::new_v4().to_string()),
        payload: Set(payload),
        attempts: Set(0),
        available_at: Set(now),
        created_at: Set(now),
    })
    .exec_without_returning(db)
    .await?;
    Ok(())
}

#[async_trait]
impl UserRepository for SqlUserRepository {
    async fn find_by_id(&self, id: &str) -> Result<Option<User>, AppError> {
        users::Entity::find_by_id(id)
            .one(&self.db)
            .await?
            .map(map_user)
            .transpose()
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        users::Entity::find()
            .filter(users::Column::Email.eq(email))
            .one(&self.db)
            .await?
            .map(map_user)
            .transpose()
    }

    async fn register_user(&self, r: RegisterUserRecord) -> Result<(), AppError> {
        let tx = self.db.begin().await?;
        let now = now();
        let result = users::Entity::insert(users::ActiveModel {
            id: Set(r.user_id),
            email: Set(r.email),
            password_hash: Set(r.password_hash),
            display_name: Set(r.display_name),
            is_active: Set(true),
            last_login_at: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
            email_verified_at: Set(None),
            security_version: Set(0),
            is_admin: Set(false),
            mfa_secret: Set(None),
            mfa_pending: Set(None),
            mfa_pending_expires_at: Set(None),
            mfa_last_step: Set(-1),
        })
        .exec_without_returning(&tx)
        .await;
        if let Err(error) = result {
            if is_unique_violation(&error) {
                return Err(AppError::Conflict("registration accepted".into()));
            }
            return Err(error.into());
        }
        queue_mail(&tx, r.verification_message).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn upgrade_password(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> Result<(), AppError> {
        let tx = self.db.begin().await?;
        let Some(user) = lock_user(&tx, id).await? else {
            return Ok(());
        };
        if !same_hash(&user.password_hash, expected) {
            return Ok(());
        }
        update_user(id)
            .col_expr(users::Column::PasswordHash, Expr::value(replacement))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn record_login(&self, id: &str) -> Result<(), AppError> {
        update_user(id)
            .col_expr(users::Column::LastLoginAt, Expr::value(now()))
            .exec(&self.db)
            .await?;
        Ok(())
    }
}
