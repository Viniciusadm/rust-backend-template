use super::mapper;
use crate::{
    application::auth::{RegisterUserRecord, UserRepository},
    domain::users::User,
    errors::AppError,
};
use async_trait::async_trait;
use sqlx::{MySqlPool, Row};
#[derive(Clone)]
pub struct MySqlUserRepository {
    pub(super) pool: MySqlPool,
    pub(super) vault: crate::infrastructure::crypto::Vault,
}
impl MySqlUserRepository {
    pub fn new(pool: MySqlPool, vault: crate::infrastructure::crypto::Vault) -> Self {
        Self { pool, vault }
    }
}
fn map_user(row: sqlx::mysql::MySqlRow) -> Result<User, AppError> {
    Ok(User {
        id: mapper::id(row.try_get("id")?)?,
        email: mapper::email(row.try_get("email")?)?,
        password_hash: mapper::non_empty(row.try_get("password_hash")?, "password_hash")?,
        display_name: mapper::non_empty(row.try_get("display_name")?, "display_name")?,
        is_active: row.try_get("is_active")?,
        email_verified: row
            .try_get::<Option<time::PrimitiveDateTime>, _>("email_verified_at")?
            .is_some(),
        security_version: row.try_get("security_version")?,
        is_admin: row.try_get("is_admin")?,
        last_login_at: mapper::opt_datetime(row.try_get("last_login_at")?)?,
        created_at: mapper::datetime(row.try_get("created_at")?)?,
        updated_at: mapper::datetime(row.try_get("updated_at")?)?,
    })
}
#[async_trait]
impl UserRepository for MySqlUserRepository {
    async fn find_by_id(&self, id: &str) -> Result<Option<User>, AppError> {
        sqlx::query("SELECT * FROM users WHERE id=?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .map(map_user)
            .transpose()
    }
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, AppError> {
        sqlx::query("SELECT * FROM users WHERE email=?")
            .bind(email)
            .fetch_optional(&self.pool)
            .await?
            .map(map_user)
            .transpose()
    }
    async fn register_user(&self, r: RegisterUserRecord) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        let result =
            sqlx::query("INSERT INTO users(id,email,password_hash,display_name) VALUES(?,?,?,?)")
                .bind(&r.user_id)
                .bind(&r.email)
                .bind(&r.password_hash)
                .bind(&r.display_name)
                .execute(&mut *tx)
                .await;
        if let Err(e) = result {
            if matches!(&e,sqlx::Error::Database(db) if db.is_unique_violation()) {
                return Err(AppError::Conflict("registration accepted".into()));
            }
            return Err(e.into());
        }
        sqlx::query("INSERT INTO mail_outbox(id,payload) VALUES(?,?)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(r.verification_message)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    async fn upgrade_password(
        &self,
        id: &str,
        expected: &str,
        replacement: &str,
    ) -> Result<(), AppError> {
        sqlx::query("UPDATE users SET password_hash=? WHERE id=? AND BINARY password_hash=?")
            .bind(replacement)
            .bind(id)
            .bind(expected)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    async fn record_login(&self, id: &str) -> Result<(), AppError> {
        sqlx::query("UPDATE users SET last_login_at=UTC_TIMESTAMP(6) WHERE id=?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
