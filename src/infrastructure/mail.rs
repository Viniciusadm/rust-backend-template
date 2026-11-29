//! Durable encrypted mail intents. Account lookup happens off the HTTP request path.
use super::crypto::{Vault, random_token, token_hash};
pub use crate::application::auth::MailJob;
use crate::{config::SmtpConfig, errors::AppError};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use sqlx::{MySqlPool, Row};
#[derive(Clone)]
pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: lettre::message::Mailbox,
}
impl Mailer {
    pub fn new(c: &SmtpConfig) -> Result<Self, AppError> {
        let builder = if c.tls {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&c.host)
                .map_err(|_| AppError::Configuration("invalid SMTP relay".into()))?
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&c.host)
        };
        let mut builder = builder
            .port(c.port)
            .timeout(Some(std::time::Duration::from_secs(5)));
        if !c.username.is_empty() {
            builder = builder.credentials(Credentials::new(c.username.clone(), c.password.clone()));
        }
        let transport = builder.build();
        let from = c
            .from
            .parse()
            .map_err(|_| AppError::Configuration("invalid SMTP_FROM".into()))?;
        Ok(Self { transport, from })
    }
    async fn send(&self, email: &str, body: String) -> Result<(), AppError> {
        let mail = Message::builder()
            .from(self.from.clone())
            .to(email
                .parse()
                .map_err(|_| AppError::Internal("invalid mail destination".into()))?)
            .subject("Account security")
            .body(body)
            .map_err(|_| AppError::Internal("mail construction failed".into()))?;
        self.transport
            .send(mail)
            .await
            .map_err(|_| AppError::Unavailable("mail delivery unavailable".into()))?;
        Ok(())
    }
}
/// Process one intent under a DB lock. At-least-once delivery; retries may invalidate
/// a previous link. No plaintext bearer credential is persisted in the outbox.
pub async fn deliver_one(
    pool: &MySqlPool,
    vault: &Vault,
    mailer: &Mailer,
    public_url: &str,
) -> Result<bool, AppError> {
    let mut tx = pool.begin().await?;
    let row=sqlx::query("SELECT id,payload,attempts FROM mail_outbox WHERE available_at<=UTC_TIMESTAMP(6) AND attempts<8 ORDER BY available_at LIMIT 1 FOR UPDATE SKIP LOCKED").fetch_optional(&mut *tx).await?;
    let Some(row) = row else { return Ok(false) };
    let id: String = row.try_get("id")?;
    let payload: Vec<u8> = row.try_get("payload")?;
    let decoded = vault.open("mail-outbox", &payload).and_then(|bytes| {
        serde_json::from_slice::<MailJob>(&bytes)
            .map_err(|_| AppError::Internal("invalid mail job".into()))
    });
    let job = match decoded {
        Ok(job)
            if matches!(
                job.purpose.as_str(),
                "verify" | "reset" | "change" | "notice"
            ) =>
        {
            job
        }
        _ => {
            sqlx::query("UPDATE mail_outbox SET attempts=8 WHERE id=?")
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            tracing::error!(event="mail.invalid_intent",intent_id=%id);
            return Err(AppError::Internal("invalid mail job".into()));
        }
    };
    let mut token_record = None;
    let body = if matches!(job.purpose.as_str(), "verify" | "reset" | "change") {
        let user = if job.purpose == "change" {
            sqlx::query("SELECT id,security_version,email,email_verified_at FROM users WHERE id=? AND is_active=TRUE FOR UPDATE").bind(&job.user_id).fetch_optional(&mut *tx).await?
        } else {
            sqlx::query("SELECT id,security_version,email,email_verified_at FROM users WHERE email=? AND is_active=TRUE FOR UPDATE").bind(&job.email).fetch_optional(&mut *tx).await?
        };
        let Some(user) = user else {
            sqlx::query("DELETE FROM mail_outbox WHERE id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(true);
        };
        if job.purpose == "verify"
            && user
                .try_get::<Option<time::PrimitiveDateTime>, _>("email_verified_at")?
                .is_some()
        {
            sqlx::query("DELETE FROM mail_outbox WHERE id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(true);
        }
        let uid: String = user.try_get("id")?;
        let version: i64 = user.try_get("security_version")?;
        if job.security_version.is_some_and(|v| v != version) {
            sqlx::query("DELETE FROM mail_outbox WHERE id=?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok(true);
        }
        let token = random_token()?;
        let hash = token_hash(&token);
        // A fragment is not transmitted in HTTP access logs or Referer headers.
        let body = format!(
            "Open {}/account/{}#token={}\nThis link expires in 15 minutes. Ignore this message if you did not request it.",
            public_url.trim_end_matches('/'),
            job.purpose,
            token
        );
        token_record = Some((uid, version, hash));
        body
    } else if job.purpose == "notice" {
        "Your account security settings changed. If this was not you, contact support and secure your account immediately.".into()
    } else {
        return Err(AppError::Internal("unknown mail intent".into()));
    };
    if let Err(error) = mailer.send(&job.email, body).await {
        let attempts: i32 = row.try_get("attempts")?;
        sqlx::query("UPDATE mail_outbox SET attempts=attempts+1,available_at=DATE_ADD(UTC_TIMESTAMP(6),INTERVAL ? SECOND) WHERE id=?").bind(30*(1i32<<attempts.min(7))).bind(&id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Err(error);
    }
    if let Some((uid, version, hash)) = token_record {
        sqlx::query("DELETE FROM account_tokens WHERE user_id=? AND purpose=?")
            .bind(&uid)
            .bind(&job.purpose)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO account_tokens(token_hash,user_id,purpose,target_email,security_version,expires_at) VALUES(?,?,?,?,?,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 15 MINUTE))").bind(hash).bind(uid).bind(&job.purpose).bind(&job.email).bind(version).execute(&mut *tx).await?;
    }
    sqlx::query("DELETE FROM mail_outbox WHERE id=?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}
pub async fn maintenance(pool: &MySqlPool) -> Result<(), AppError> {
    for query in [
        "DELETE FROM auth_rate_limits WHERE expires_at<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 HOUR) LIMIT 1000",
        "DELETE FROM account_tokens WHERE expires_at<UTC_TIMESTAMP(6) LIMIT 1000",
        "DELETE FROM auth_sessions WHERE expires_at<UTC_TIMESTAMP(6) OR revoked_at<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 7 DAY) LIMIT 1000",
        "DELETE FROM mail_outbox WHERE created_at<DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 7 DAY) LIMIT 1000",
    ] {
        sqlx::query(query).execute(pool).await?;
    }
    Ok(())
}
