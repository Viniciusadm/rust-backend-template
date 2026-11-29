use super::mysql_users::MySqlUserRepository;
use crate::{
    application::auth::{
        MfaState, NewSession, Principal, SecurityRepository, SessionIdentity, SessionSummary,
        UserRepository,
    },
    errors::AppError,
};
use async_trait::async_trait;
use sqlx::{MySql, Row, Transaction};
async fn lock_user(tx: &mut Transaction<'_, MySql>, user: &str) -> Result<(), AppError> {
    sqlx::query("SELECT id FROM users WHERE id=? FOR UPDATE")
        .bind(user)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(())
}
async fn revoke_all(tx: &mut Transaction<'_, MySql>, user: &str) -> Result<(), AppError> {
    sqlx::query("UPDATE users SET security_version=security_version+1 WHERE id=?")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE user_id=? AND revoked_at IS NULL").bind(user).execute(&mut **tx).await?;
    Ok(())
}
async fn notify(
    tx: &mut Transaction<'_, MySql>,
    uid: &str,
    vault: &crate::infrastructure::crypto::Vault,
) -> Result<(), AppError> {
    let email: String = sqlx::query("SELECT email FROM users WHERE id=?")
        .bind(uid)
        .fetch_one(&mut **tx)
        .await?
        .try_get("email")?;
    let bytes = serde_json::to_vec(&crate::infrastructure::mail::MailJob {
        email,
        purpose: "notice".into(),
        user_id: None,
        security_version: None,
    })
    .map_err(|_| AppError::Internal("notification serialization failed".into()))?;
    let payload = vault.seal("mail-outbox", &bytes)?;
    sqlx::query("INSERT INTO mail_outbox(id,payload) VALUES(?,?)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(payload)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
#[async_trait]
impl SecurityRepository for MySqlUserRepository {
    async fn list_sessions(&self, user_id: &str) -> Result<Vec<SessionSummary>, AppError> {
        let rows=sqlx::query("SELECT id,created_at,last_used_at,expires_at,mfa_verified FROM auth_sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at>UTC_TIMESTAMP(6) ORDER BY created_at DESC LIMIT 100").bind(user_id).fetch_all(&self.pool).await?;
        rows.into_iter()
            .map(|r| {
                Ok(SessionSummary {
                    id: r.try_get("id")?,
                    created_at: r
                        .try_get::<time::PrimitiveDateTime, _>("created_at")?
                        .to_string(),
                    last_used_at: r
                        .try_get::<time::PrimitiveDateTime, _>("last_used_at")?
                        .to_string(),
                    expires_at: r
                        .try_get::<time::PrimitiveDateTime, _>("expires_at")?
                        .to_string(),
                    mfa_verified: r.try_get("mfa_verified")?,
                })
            })
            .collect()
    }
    async fn create_session(&self, s: NewSession) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        let user=sqlx::query("SELECT id FROM users WHERE id=? AND BINARY password_hash=? AND security_version=? AND is_active=TRUE AND email_verified_at IS NOT NULL AND (mfa_secret IS NULL OR ?=TRUE) AND (is_admin=FALSE OR ?=TRUE) FOR UPDATE").bind(&s.user_id).bind(&s.password_hash).bind(s.security_version).bind(s.mfa_verified).bind(s.mfa_verified).fetch_optional(&mut *tx).await?;
        if user.is_none() {
            return Err(AppError::Unauthorized("invalid credentials".into()));
        }
        sqlx::query("INSERT INTO auth_sessions(id,user_id,security_version,mfa_verified,expires_at) VALUES(?,?,?,?,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 30 DAY))").bind(&s.id).bind(&s.user_id).bind(s.security_version).bind(s.mfa_verified).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO refresh_tokens(token_hash,session_id) VALUES(?,?)")
            .bind(s.refresh_hash)
            .bind(&s.id)
            .execute(&mut *tx)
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
        let row=sqlx::query("SELECT u.is_admin,s.mfa_verified FROM auth_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=? AND s.user_id=? AND s.revoked_at IS NULL AND s.expires_at>UTC_TIMESTAMP(6) AND s.last_used_at>DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 7 DAY) AND u.is_active=TRUE AND u.email_verified_at IS NOT NULL AND u.security_version=s.security_version AND (u.is_admin=FALSE OR s.mfa_verified=TRUE)").bind(session_id).bind(user_id).fetch_optional(&self.pool).await?;
        let Some(row) = row else { return Ok(None) };
        sqlx::query("UPDATE auth_sessions SET last_used_at=UTC_TIMESTAMP(6) WHERE id=? AND revoked_at IS NULL").bind(session_id).execute(&self.pool).await?;
        Ok(Some(Principal {
            user_id: user_id.into(),
            session_id: session_id.into(),
            is_admin: row.try_get("is_admin")?,
            mfa_verified: row.try_get("mfa_verified")?,
        }))
    }
    async fn rotate_refresh(
        &self,
        old_hash: &str,
        new_hash: &str,
    ) -> Result<Option<SessionIdentity>, AppError> {
        let identity=sqlx::query("SELECT s.id,s.user_id FROM refresh_tokens r JOIN auth_sessions s ON s.id=r.session_id WHERE r.token_hash=?").bind(old_hash).fetch_optional(&self.pool).await?;
        let Some(identity) = identity else {
            return Ok(None);
        };
        let sid: String = identity.try_get("id")?;
        let uid: String = identity.try_get("user_id")?;
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, &uid).await?;
        let row=sqlx::query("SELECT r.consumed_at,s.revoked_at,s.expires_at>UTC_TIMESTAMP(6) AND s.last_used_at>DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 7 DAY) AND s.security_version=u.security_version AND u.is_active=TRUE AND u.email_verified_at IS NOT NULL AND (u.is_admin=FALSE OR s.mfa_verified=TRUE) AS valid,u.display_name FROM refresh_tokens r JOIN auth_sessions s ON s.id=r.session_id JOIN users u ON u.id=s.user_id WHERE r.token_hash=? FOR UPDATE").bind(old_hash).fetch_optional(&mut *tx).await?;
        let Some(row) = row else { return Ok(None) };
        let consumed: Option<time::PrimitiveDateTime> = row.try_get("consumed_at")?;
        if consumed.is_some()
            || row
                .try_get::<Option<time::PrimitiveDateTime>, _>("revoked_at")?
                .is_some()
            || !row.try_get::<bool, _>("valid")?
        {
            sqlx::query("UPDATE auth_sessions SET revoked_at=COALESCE(revoked_at,UTC_TIMESTAMP(6)) WHERE id=?").bind(&sid).execute(&mut *tx).await?;
            tx.commit().await?;
            tracing::warn!(event="session.refresh_rejected",user_id=%uid,session_id=%sid,reuse=consumed.is_some());
            return Ok(None);
        }
        sqlx::query("UPDATE refresh_tokens SET consumed_at=UTC_TIMESTAMP(6) WHERE token_hash=?")
            .bind(old_hash)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO refresh_tokens(token_hash,session_id) VALUES(?,?)")
            .bind(new_hash)
            .bind(&sid)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE auth_sessions SET last_used_at=UTC_TIMESTAMP(6) WHERE id=?")
            .bind(&sid)
            .execute(&mut *tx)
            .await?;
        let display_name = row.try_get("display_name")?;
        tx.commit().await?;
        Ok(Some(SessionIdentity {
            session_id: sid,
            user_id: uid,
            display_name,
        }))
    }
    async fn revoke_sessions(
        &self,
        user_id: &str,
        session_id: Option<&str>,
    ) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        if let Some(sid) = session_id {
            sqlx::query(
                "UPDATE auth_sessions SET revoked_at=UTC_TIMESTAMP(6) WHERE id=? AND user_id=?",
            )
            .bind(sid)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        } else {
            revoke_all(&mut tx, user_id).await?;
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
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        if sqlx::query("UPDATE users SET password_hash=? WHERE id=? AND BINARY password_hash=? AND is_active=TRUE AND security_version=?").bind(new_hash).bind(user_id).bind(expected_hash).bind(version).execute(&mut *tx).await?.rows_affected()!=1{return Ok(false);}
        revoke_all(&mut tx, user_id).await?;
        notify(&mut tx, user_id, &self.vault).await?;
        tx.commit().await?;
        tracing::info!(event = "account.password_changed", user_id);
        Ok(true)
    }
    async fn queue_action(&self, payload: Vec<u8>) -> Result<(), AppError> {
        sqlx::query("INSERT INTO mail_outbox(id,payload) VALUES(?,?)")
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(payload)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    async fn action_user(
        &self,
        hash: &str,
        purpose: &str,
    ) -> Result<Option<crate::domain::users::User>, AppError> {
        let row=sqlx::query("SELECT user_id FROM account_tokens WHERE token_hash=? AND purpose=? AND expires_at>UTC_TIMESTAMP(6)").bind(hash).bind(purpose).fetch_optional(&self.pool).await?;
        match row {
            Some(r) => self.find_by_id(&r.try_get::<String, _>("user_id")?).await,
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
        let row =
            sqlx::query("SELECT user_id FROM account_tokens WHERE token_hash=? AND purpose=?")
                .bind(hash)
                .bind(purpose)
                .fetch_optional(&self.pool)
                .await?;
        let Some(row) = row else { return Ok(false) };
        let uid: String = row.try_get("user_id")?;
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, &uid).await?;
        let row=sqlx::query("SELECT t.user_id,t.target_email FROM account_tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.purpose=? AND t.expires_at>UTC_TIMESTAMP(6) AND u.is_active=TRUE AND t.security_version=u.security_version AND u.security_version=? AND (t.purpose='verify' OR u.mfa_secret IS NULL OR ?=TRUE) FOR UPDATE").bind(hash).bind(purpose).bind(security_version).bind(mfa_verified).fetch_optional(&mut *tx).await?;
        let Some(row) = row else { return Ok(false) };
        if purpose != "verify" {
            notify(&mut tx, &uid, &self.vault).await?;
        }
        match purpose {
            "verify" => {
                sqlx::query("UPDATE users SET email_verified_at=UTC_TIMESTAMP(6) WHERE id=?")
                    .bind(&uid)
                    .execute(&mut *tx)
                    .await?;
            }
            "reset" => {
                let Some(password) = password_hash else {
                    return Ok(false);
                };
                sqlx::query("UPDATE users SET password_hash=? WHERE id=?")
                    .bind(password)
                    .bind(&uid)
                    .execute(&mut *tx)
                    .await?;
                revoke_all(&mut tx, &uid).await?;
            }
            "change" => {
                let target: String = row.try_get("target_email")?;
                let result = sqlx::query(
                    "UPDATE users SET email=?,email_verified_at=UTC_TIMESTAMP(6) WHERE id=?",
                )
                .bind(target)
                .bind(&uid)
                .execute(&mut *tx)
                .await;
                if matches!(&result,Err(sqlx::Error::Database(db)) if db.is_unique_violation()) {
                    return Ok(false);
                }
                result?;
                revoke_all(&mut tx, &uid).await?;
            }
            _ => return Ok(false),
        }
        sqlx::query("DELETE FROM account_tokens WHERE user_id=? AND purpose=?")
            .bind(&uid)
            .bind(purpose)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        tracing::info!(event="account.action_consumed",user_id=%uid,purpose);
        Ok(true)
    }
    async fn mfa_state(&self, user_id: &str) -> Result<MfaState, AppError> {
        let row=sqlx::query("SELECT mfa_secret,IF(mfa_pending_expires_at>UTC_TIMESTAMP(6),mfa_pending,NULL) AS pending FROM users WHERE id=? AND is_active=TRUE").bind(user_id).fetch_one(&self.pool).await?;
        Ok(MfaState {
            secret: row.try_get("mfa_secret")?,
            pending: row.try_get("pending")?,
        })
    }
    async fn mfa_begin(
        &self,
        user_id: &str,
        secret: Vec<u8>,
        version: i64,
    ) -> Result<bool, AppError> {
        Ok(sqlx::query("UPDATE users SET mfa_pending=?,mfa_pending_expires_at=DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 10 MINUTE) WHERE id=? AND is_active=TRUE AND mfa_secret IS NULL AND security_version=?").bind(secret).bind(user_id).bind(version).execute(&self.pool).await?.rows_affected()==1)
    }
    async fn mfa_enable(
        &self,
        user_id: &str,
        expected: &[u8],
        step: i64,
        recovery_hashes: &[String],
        version: i64,
    ) -> Result<bool, AppError> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        if sqlx::query("UPDATE users SET mfa_secret=mfa_pending,mfa_pending=NULL,mfa_pending_expires_at=NULL,mfa_last_step=? WHERE id=? AND mfa_secret IS NULL AND mfa_pending=? AND mfa_pending_expires_at>UTC_TIMESTAMP(6) AND is_active=TRUE AND security_version=?").bind(step).bind(user_id).bind(expected).bind(version).execute(&mut *tx).await?.rows_affected()!=1{return Ok(false);}
        for hash in recovery_hashes {
            sqlx::query("INSERT INTO mfa_recovery_codes(user_id,code_hash) VALUES(?,?)")
                .bind(user_id)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        revoke_all(&mut tx, user_id).await?;
        notify(&mut tx, user_id, &self.vault).await?;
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
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        if sqlx::query("SELECT id FROM users WHERE id=? AND mfa_secret=? AND is_active=TRUE")
            .bind(user_id)
            .bind(expected)
            .fetch_optional(&mut *tx)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        let valid = if let Some(step) = step {
            sqlx::query("UPDATE users SET mfa_last_step=? WHERE id=? AND mfa_secret IS NOT NULL AND mfa_last_step<? AND is_active=TRUE").bind(step).bind(user_id).bind(step).execute(&mut *tx).await?.rows_affected()==1
        } else if let Some(hash) = recovery_hash {
            sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id=? AND code_hash=?")
                .bind(user_id)
                .bind(hash)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1
        } else {
            false
        };
        tx.commit().await?;
        Ok(valid)
    }
    async fn mfa_disable(&self, user_id: &str, version: i64) -> Result<(), AppError> {
        let mut tx = self.pool.begin().await?;
        lock_user(&mut tx, user_id).await?;
        let result=sqlx::query("UPDATE users SET mfa_secret=NULL,mfa_pending=NULL,mfa_pending_expires_at=NULL,mfa_last_step=-1 WHERE id=? AND is_admin=FALSE AND security_version=?").bind(user_id).bind(version).execute(&mut *tx).await?;
        if result.rows_affected() != 1 {
            return Err(AppError::Forbidden("administrators must retain MFA".into()));
        }
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id=?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        revoke_all(&mut tx, user_id).await?;
        notify(&mut tx, user_id, &self.vault).await?;
        tx.commit().await?;
        tracing::info!(event = "account.mfa_disabled", user_id);
        Ok(())
    }
}
