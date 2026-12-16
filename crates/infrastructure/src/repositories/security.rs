use super::users::{
    SqlUserRepository, is_unique_violation, lock_user, queue_mail, same_hash, update_user,
};
use crate::{
    application::auth::{
        MfaState, NewSession, Principal, SecurityRepository, SessionIdentity, SessionSummary,
        UserRepository,
    },
    database::now,
    errors::AppError,
    infrastructure::{
        crypto::Vault,
        entities::{account_tokens, auth_sessions, mfa_recovery_codes, refresh_tokens, users},
    },
};
use async_trait::async_trait;
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait,
    sea_query::{Expr, ExprTrait},
};
use time::{Duration, PrimitiveDateTime};

const SESSION_LIFETIME: Duration = Duration::days(30);
const SESSION_IDLE: Duration = Duration::days(7);
const MFA_ENROLLMENT: Duration = Duration::minutes(10);

async fn revoke_all<C: ConnectionTrait>(db: &C, user: &str) -> Result<(), AppError> {
    update_user(user)
        .col_expr(
            users::Column::SecurityVersion,
            Expr::col(users::Column::SecurityVersion).add(1),
        )
        .exec(db)
        .await?;
    auth_sessions::Entity::update_many()
        .col_expr(auth_sessions::Column::RevokedAt, Expr::value(now()))
        .filter(auth_sessions::Column::UserId.eq(user))
        .filter(auth_sessions::Column::RevokedAt.is_null())
        .exec(db)
        .await?;
    Ok(())
}

async fn notify<C: ConnectionTrait>(db: &C, uid: &str, vault: &Vault) -> Result<(), AppError> {
    let user = users::Entity::find_by_id(uid)
        .one(db)
        .await?
        .ok_or_else(|| AppError::Persistence("database operation failed".into()))?;
    let bytes = serde_json::to_vec(&crate::infrastructure::outbox::MailJob {
        email: user.email,
        purpose: "notice".into(),
        user_id: None,
        security_version: None,
    })
    .map_err(|_| AppError::Internal("notification serialization failed".into()))?;
    queue_mail(db, vault.seal("mail-outbox", &bytes)?).await
}

fn session_is_valid(
    session: &auth_sessions::Model,
    user: &users::Model,
    now: PrimitiveDateTime,
) -> bool {
    session.revoked_at.is_none()
        && session.expires_at > now
        && session.last_used_at > now - SESSION_IDLE
        && user.is_active
        && user.email_verified_at.is_some()
        && user.security_version == session.security_version
        && (!user.is_admin || session.mfa_verified)
}

#[async_trait]
impl SecurityRepository for SqlUserRepository {
    async fn list_sessions(&self, user_id: &str) -> Result<Vec<SessionSummary>, AppError> {
        let sessions = auth_sessions::Entity::find()
            .filter(auth_sessions::Column::UserId.eq(user_id))
            .filter(auth_sessions::Column::RevokedAt.is_null())
            .filter(auth_sessions::Column::ExpiresAt.gt(now()))
            .order_by_desc(auth_sessions::Column::CreatedAt)
            .limit(100)
            .all(&self.db)
            .await?;
        Ok(sessions
            .into_iter()
            .map(|s| SessionSummary {
                id: s.id,
                created_at: s.created_at.to_string(),
                last_used_at: s.last_used_at.to_string(),
                expires_at: s.expires_at.to_string(),
                mfa_verified: s.mfa_verified,
            })
            .collect())
    }

    async fn create_session(&self, s: NewSession) -> Result<(), AppError> {
        let tx = self.db.begin().await?;
        let allowed = lock_user(&tx, &s.user_id).await?.is_some_and(|u| {
            same_hash(&u.password_hash, &s.password_hash)
                && u.security_version == s.security_version
                && u.is_active
                && u.email_verified_at.is_some()
                && (u.mfa_secret.is_none() || s.mfa_verified)
                && (!u.is_admin || s.mfa_verified)
        });
        if !allowed {
            return Err(AppError::Unauthorized("invalid credentials".into()));
        }
        let now = now();
        auth_sessions::Entity::insert(auth_sessions::ActiveModel {
            id: Set(s.id.clone()),
            user_id: Set(s.user_id.clone()),
            security_version: Set(s.security_version),
            mfa_verified: Set(s.mfa_verified),
            created_at: Set(now),
            expires_at: Set(now + SESSION_LIFETIME),
            last_used_at: Set(now),
            revoked_at: Set(None),
        })
        .exec_without_returning(&tx)
        .await?;
        refresh_tokens::Entity::insert(refresh_tokens::ActiveModel {
            token_hash: Set(s.refresh_hash),
            session_id: Set(s.id.clone()),
            consumed_at: Set(None),
        })
        .exec_without_returning(&tx)
        .await?;
        tx.commit().await?;
        tracing::info!(event="session.created",user_id=%s.user_id,session_id=%s.id);
        Ok(())
    }

    async fn authenticate_session(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<Option<Principal>, AppError> {
        let found = auth_sessions::Entity::find_by_id(session_id)
            .filter(auth_sessions::Column::UserId.eq(user_id))
            .find_also_related(users::Entity)
            .one(&self.db)
            .await?;
        let Some((session, Some(user))) = found else {
            return Ok(None);
        };
        if !session_is_valid(&session, &user, now()) {
            return Ok(None);
        }
        auth_sessions::Entity::update_many()
            .col_expr(auth_sessions::Column::LastUsedAt, Expr::value(now()))
            .filter(auth_sessions::Column::Id.eq(session_id))
            .filter(auth_sessions::Column::RevokedAt.is_null())
            .exec(&self.db)
            .await?;
        Ok(Some(Principal {
            user_id: user_id.into(),
            session_id: session_id.into(),
            is_admin: user.is_admin,
            mfa_verified: session.mfa_verified,
        }))
    }

    async fn rotate_refresh(
        &self,
        old_hash: &str,
        new_hash: &str,
    ) -> Result<Option<SessionIdentity>, AppError> {
        let identity = refresh_tokens::Entity::find_by_id(old_hash)
            .find_also_related(auth_sessions::Entity)
            .one(&self.db)
            .await?;
        let Some((_, Some(session))) = identity else {
            return Ok(None);
        };
        let (sid, uid) = (session.id, session.user_id);
        let tx = self.db.begin().await?;
        let Some(user) = lock_user(&tx, &uid).await? else {
            return Ok(None);
        };
        let Some(token) = refresh_tokens::Entity::find_by_id(old_hash)
            .lock_exclusive()
            .one(&tx)
            .await?
        else {
            return Ok(None);
        };
        let Some(session) = auth_sessions::Entity::find_by_id(&sid)
            .lock_exclusive()
            .one(&tx)
            .await?
        else {
            return Ok(None);
        };
        let now = now();
        let consumed = token.consumed_at.is_some();
        if consumed || !session_is_valid(&session, &user, now) {
            if session.revoked_at.is_none() {
                auth_sessions::Entity::update_many()
                    .col_expr(auth_sessions::Column::RevokedAt, Expr::value(now))
                    .filter(auth_sessions::Column::Id.eq(&sid))
                    .exec(&tx)
                    .await?;
            }
            tx.commit().await?;
            tracing::warn!(event="session.refresh_rejected",user_id=%uid,session_id=%sid,reuse=consumed);
            return Ok(None);
        }
        refresh_tokens::Entity::update_many()
            .col_expr(refresh_tokens::Column::ConsumedAt, Expr::value(now))
            .filter(refresh_tokens::Column::TokenHash.eq(old_hash))
            .exec(&tx)
            .await?;
        refresh_tokens::Entity::insert(refresh_tokens::ActiveModel {
            token_hash: Set(new_hash.into()),
            session_id: Set(sid.clone()),
            consumed_at: Set(None),
        })
        .exec_without_returning(&tx)
        .await?;
        auth_sessions::Entity::update_many()
            .col_expr(auth_sessions::Column::LastUsedAt, Expr::value(now))
            .filter(auth_sessions::Column::Id.eq(&sid))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        Ok(Some(SessionIdentity {
            session_id: sid,
            user_id: uid,
            display_name: user.display_name,
        }))
    }

    async fn revoke_sessions(
        &self,
        user_id: &str,
        session_id: Option<&str>,
    ) -> Result<(), AppError> {
        let tx = self.db.begin().await?;
        lock_user(&tx, user_id).await?;
        if let Some(sid) = session_id {
            auth_sessions::Entity::update_many()
                .col_expr(auth_sessions::Column::RevokedAt, Expr::value(now()))
                .filter(auth_sessions::Column::Id.eq(sid))
                .filter(auth_sessions::Column::UserId.eq(user_id))
                .exec(&tx)
                .await?;
        } else {
            revoke_all(&tx, user_id).await?;
        }
        tx.commit().await?;
        tracing::info!(
            event = "session.revoked",
            user_id,
            all = session_id.is_none()
        );
        Ok(())
    }

    async fn replace_password(
        &self,
        user_id: &str,
        expected_hash: &str,
        new_hash: &str,
        version: i64,
    ) -> Result<bool, AppError> {
        let tx = self.db.begin().await?;
        let allowed = lock_user(&tx, user_id).await?.is_some_and(|u| {
            same_hash(&u.password_hash, expected_hash)
                && u.is_active
                && u.security_version == version
        });
        if !allowed {
            return Ok(false);
        }
        update_user(user_id)
            .col_expr(users::Column::PasswordHash, Expr::value(new_hash))
            .exec(&tx)
            .await?;
        revoke_all(&tx, user_id).await?;
        notify(&tx, user_id, &self.vault).await?;
        tx.commit().await?;
        tracing::info!(event = "account.password_changed", user_id);
        Ok(true)
    }

    async fn queue_action(&self, payload: Vec<u8>) -> Result<(), AppError> {
        queue_mail(&self.db, payload).await
    }

    async fn action_user(
        &self,
        hash: &str,
        purpose: &str,
    ) -> Result<Option<crate::domain::users::User>, AppError> {
        let token = account_tokens::Entity::find_by_id(hash)
            .filter(account_tokens::Column::Purpose.eq(purpose))
            .filter(account_tokens::Column::ExpiresAt.gt(now()))
            .one(&self.db)
            .await?;
        match token {
            Some(token) => self.find_by_id(&token.user_id).await,
            None => Ok(None),
        }
    }

    async fn consume_action(
        &self,
        hash: &str,
        purpose: &str,
        password_hash: Option<&str>,
        mfa_verified: bool,
        security_version: i64,
    ) -> Result<bool, AppError> {
        let token = account_tokens::Entity::find_by_id(hash)
            .filter(account_tokens::Column::Purpose.eq(purpose))
            .one(&self.db)
            .await?;
        let Some(token) = token else {
            return Ok(false);
        };
        let uid = token.user_id;
        let tx = self.db.begin().await?;
        let Some(user) = lock_user(&tx, &uid).await? else {
            return Ok(false);
        };
        let token = account_tokens::Entity::find_by_id(hash)
            .filter(account_tokens::Column::Purpose.eq(purpose))
            .lock_exclusive()
            .one(&tx)
            .await?;
        let Some(token) = token else {
            return Ok(false);
        };
        let now = now();
        let valid = token.user_id == uid
            && token.expires_at > now
            && user.is_active
            && token.security_version == user.security_version
            && user.security_version == security_version
            && (purpose == "verify" || user.mfa_secret.is_none() || mfa_verified);
        if !valid {
            return Ok(false);
        }
        if purpose != "verify" {
            notify(&tx, &uid, &self.vault).await?;
        }
        match purpose {
            "verify" => {
                update_user(&uid)
                    .col_expr(users::Column::EmailVerifiedAt, Expr::value(now))
                    .exec(&tx)
                    .await?;
            }
            "reset" => {
                let Some(password) = password_hash else {
                    return Ok(false);
                };
                update_user(&uid)
                    .col_expr(users::Column::PasswordHash, Expr::value(password))
                    .exec(&tx)
                    .await?;
                revoke_all(&tx, &uid).await?;
            }
            "change" => {
                let target = token
                    .target_email
                    .ok_or_else(|| AppError::Persistence("database operation failed".into()))?;
                let result = update_user(&uid)
                    .col_expr(users::Column::Email, Expr::value(target))
                    .col_expr(users::Column::EmailVerifiedAt, Expr::value(now))
                    .exec(&tx)
                    .await;
                if let Err(error) = result {
                    if is_unique_violation(&error) {
                        return Ok(false);
                    }
                    return Err(error.into());
                }
                revoke_all(&tx, &uid).await?;
            }
            _ => return Ok(false),
        }
        account_tokens::Entity::delete_many()
            .filter(account_tokens::Column::UserId.eq(&uid))
            .filter(account_tokens::Column::Purpose.eq(purpose))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        tracing::info!(event="account.action_consumed",user_id=%uid,purpose);
        Ok(true)
    }

    async fn mfa_state(&self, user_id: &str) -> Result<MfaState, AppError> {
        let user = users::Entity::find_by_id(user_id)
            .filter(users::Column::IsActive.eq(true))
            .one(&self.db)
            .await?
            .ok_or_else(|| AppError::Persistence("database operation failed".into()))?;
        let pending_valid = user.mfa_pending_expires_at.is_some_and(|at| at > now());
        Ok(MfaState {
            secret: user.mfa_secret,
            pending: user.mfa_pending.filter(|_| pending_valid),
        })
    }

    async fn mfa_begin(
        &self,
        user_id: &str,
        secret: Vec<u8>,
        version: i64,
    ) -> Result<bool, AppError> {
        let result = update_user(user_id)
            .col_expr(users::Column::MfaPending, Expr::value(secret))
            .col_expr(
                users::Column::MfaPendingExpiresAt,
                Expr::value(now() + MFA_ENROLLMENT),
            )
            .filter(users::Column::IsActive.eq(true))
            .filter(users::Column::MfaSecret.is_null())
            .filter(users::Column::SecurityVersion.eq(version))
            .exec(&self.db)
            .await?;
        Ok(result.rows_affected == 1)
    }

    async fn mfa_enable(
        &self,
        user_id: &str,
        expected: &[u8],
        step: i64,
        recovery_hashes: &[String],
        version: i64,
    ) -> Result<bool, AppError> {
        let tx = self.db.begin().await?;
        let now = now();
        let allowed = lock_user(&tx, user_id).await?.is_some_and(|u| {
            u.mfa_secret.is_none()
                && u.mfa_pending.as_deref() == Some(expected)
                && u.mfa_pending_expires_at.is_some_and(|at| at > now)
                && u.is_active
                && u.security_version == version
        });
        if !allowed {
            return Ok(false);
        }
        update_user(user_id)
            .col_expr(users::Column::MfaSecret, Expr::value(expected.to_vec()))
            .col_expr(
                users::Column::MfaPending,
                Expr::value(Option::<Vec<u8>>::None),
            )
            .col_expr(
                users::Column::MfaPendingExpiresAt,
                Expr::value(Option::<PrimitiveDateTime>::None),
            )
            .col_expr(users::Column::MfaLastStep, Expr::value(step))
            .exec(&tx)
            .await?;
        if !recovery_hashes.is_empty() {
            mfa_recovery_codes::Entity::insert_many(recovery_hashes.iter().map(|hash| {
                mfa_recovery_codes::ActiveModel {
                    user_id: Set(user_id.into()),
                    code_hash: Set(hash.clone()),
                }
            }))
            .exec_without_returning(&tx)
            .await?;
        }
        revoke_all(&tx, user_id).await?;
        notify(&tx, user_id, &self.vault).await?;
        tx.commit().await?;
        tracing::info!(event = "account.mfa_enabled", user_id);
        Ok(true)
    }

    async fn mfa_consume(
        &self,
        user_id: &str,
        expected: &[u8],
        step: Option<i64>,
        recovery_hash: Option<&str>,
    ) -> Result<bool, AppError> {
        let tx = self.db.begin().await?;
        let Some(user) = lock_user(&tx, user_id).await? else {
            return Ok(false);
        };
        if !user.is_active || user.mfa_secret.as_deref() != Some(expected) {
            return Ok(false);
        }
        let valid = if let Some(step) = step {
            if user.mfa_last_step < step {
                update_user(user_id)
                    .col_expr(users::Column::MfaLastStep, Expr::value(step))
                    .exec(&tx)
                    .await?;
                true
            } else {
                false
            }
        } else if let Some(hash) = recovery_hash {
            mfa_recovery_codes::Entity::delete_many()
                .filter(mfa_recovery_codes::Column::UserId.eq(user_id))
                .filter(mfa_recovery_codes::Column::CodeHash.eq(hash))
                .exec(&tx)
                .await?
                .rows_affected
                == 1
        } else {
            false
        };
        tx.commit().await?;
        Ok(valid)
    }

    async fn mfa_disable(&self, user_id: &str, version: i64) -> Result<(), AppError> {
        let tx = self.db.begin().await?;
        let allowed = lock_user(&tx, user_id)
            .await?
            .is_some_and(|u| !u.is_admin && u.security_version == version);
        if !allowed {
            return Err(AppError::Forbidden("administrators must retain MFA".into()));
        }
        update_user(user_id)
            .col_expr(
                users::Column::MfaSecret,
                Expr::value(Option::<Vec<u8>>::None),
            )
            .col_expr(
                users::Column::MfaPending,
                Expr::value(Option::<Vec<u8>>::None),
            )
            .col_expr(
                users::Column::MfaPendingExpiresAt,
                Expr::value(Option::<PrimitiveDateTime>::None),
            )
            .col_expr(users::Column::MfaLastStep, Expr::value(-1i64))
            .exec(&tx)
            .await?;
        mfa_recovery_codes::Entity::delete_many()
            .filter(mfa_recovery_codes::Column::UserId.eq(user_id))
            .exec(&tx)
            .await?;
        revoke_all(&tx, user_id).await?;
        notify(&tx, user_id, &self.vault).await?;
        tx.commit().await?;
        tracing::info!(event = "account.mfa_disabled", user_id);
        Ok(())
    }
}
