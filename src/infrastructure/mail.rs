//! Durable encrypted mail intents. Account lookup happens off the HTTP request path.
use super::crypto::{Vault, random_token, token_hash};
use super::entities::{
    account_tokens, auth_rate_limits, auth_sessions, cache_entries, mail_outbox, users,
};
pub use crate::application::auth::MailJob;
use crate::database::now;
use crate::{config::SmtpConfig, errors::AppError};
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    transport::smtp::authentication::Credentials,
};
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait,
    sea_query::{Expr, ExprTrait, LockBehavior, LockType},
};
use time::Duration;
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
    db: &DatabaseConnection,
    vault: &Vault,
    mailer: &Mailer,
    public_url: &str,
) -> Result<bool, AppError> {
    let tx = db.begin().await?;
    let intent = mail_outbox::Entity::find()
        .filter(mail_outbox::Column::AvailableAt.lte(now()))
        .filter(mail_outbox::Column::Attempts.lt(8))
        .order_by_asc(mail_outbox::Column::AvailableAt)
        .limit(1)
        .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
        .one(&tx)
        .await?;
    let Some(intent) = intent else {
        return Ok(false);
    };
    let id = intent.id.clone();
    let delete_intent = mail_outbox::Entity::delete_by_id(id.clone());
    let decoded = vault
        .open("mail-outbox", &intent.payload)
        .and_then(|bytes| {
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
            mail_outbox::Entity::update_many()
                .col_expr(mail_outbox::Column::Attempts, Expr::value(8))
                .filter(mail_outbox::Column::Id.eq(&id))
                .exec(&tx)
                .await?;
            tx.commit().await?;
            tracing::error!(event="mail.invalid_intent",intent_id=%id);
            return Err(AppError::Internal("invalid mail job".into()));
        }
    };
    let mut token_record = None;
    let body = if matches!(job.purpose.as_str(), "verify" | "reset" | "change") {
        let lookup = users::Entity::find().filter(users::Column::IsActive.eq(true));
        let lookup = if job.purpose == "change" {
            lookup.filter(users::Column::Id.eq(job.user_id.clone().unwrap_or_default()))
        } else {
            lookup.filter(users::Column::Email.eq(&job.email))
        };
        let Some(user) = lookup.lock_exclusive().one(&tx).await? else {
            delete_intent.exec(&tx).await?;
            tx.commit().await?;
            return Ok(true);
        };
        if (job.purpose == "verify" && user.email_verified_at.is_some())
            || job
                .security_version
                .is_some_and(|v| v != user.security_version)
        {
            delete_intent.exec(&tx).await?;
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
        token_record = Some((user.id, user.security_version, hash));
        body
    } else if job.purpose == "notice" {
        "Your account security settings changed. If this was not you, contact support and secure your account immediately.".into()
    } else {
        return Err(AppError::Internal("unknown mail intent".into()));
    };
    if let Err(error) = mailer.send(&job.email, body).await {
        let delay = 30 * (1i64 << intent.attempts.clamp(0, 7));
        mail_outbox::Entity::update_many()
            .col_expr(
                mail_outbox::Column::Attempts,
                Expr::col(mail_outbox::Column::Attempts).add(1),
            )
            .col_expr(
                mail_outbox::Column::AvailableAt,
                Expr::value(now() + Duration::seconds(delay)),
            )
            .filter(mail_outbox::Column::Id.eq(&id))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        return Err(error);
    }
    if let Some((uid, version, hash)) = token_record {
        account_tokens::Entity::delete_many()
            .filter(account_tokens::Column::UserId.eq(&uid))
            .filter(account_tokens::Column::Purpose.eq(&job.purpose))
            .exec(&tx)
            .await?;
        account_tokens::Entity::insert(account_tokens::ActiveModel {
            token_hash: Set(hash),
            user_id: Set(uid),
            purpose: Set(job.purpose.clone()),
            target_email: Set(Some(job.email.clone())),
            security_version: Set(version),
            expires_at: Set(now() + Duration::minutes(15)),
        })
        .exec_without_returning(&tx)
        .await?;
    }
    delete_intent.exec(&tx).await?;
    tx.commit().await?;
    Ok(true)
}

const MAINTENANCE_BATCH: u64 = 1000;

pub async fn maintenance(db: &DatabaseConnection) -> Result<(), AppError> {
    let now = now();
    purge::<auth_rate_limits::Entity, _>(
        db,
        auth_rate_limits::Column::Bucket,
        Condition::all().add(auth_rate_limits::Column::ExpiresAt.lt(now - Duration::hours(1))),
    )
    .await?;
    purge::<account_tokens::Entity, _>(
        db,
        account_tokens::Column::TokenHash,
        Condition::all().add(account_tokens::Column::ExpiresAt.lt(now)),
    )
    .await?;
    purge::<auth_sessions::Entity, _>(
        db,
        auth_sessions::Column::Id,
        Condition::any()
            .add(auth_sessions::Column::ExpiresAt.lt(now))
            .add(auth_sessions::Column::RevokedAt.lt(now - Duration::days(7))),
    )
    .await?;
    purge::<mail_outbox::Entity, _>(
        db,
        mail_outbox::Column::Id,
        Condition::all().add(mail_outbox::Column::CreatedAt.lt(now - Duration::days(7))),
    )
    .await?;
    purge::<cache_entries::Entity, _>(
        db,
        cache_entries::Column::CacheKey,
        Condition::all().add(cache_entries::Column::ExpiresAt.lt(now)),
    )
    .await?;
    Ok(())
}

async fn purge<E, C>(db: &DatabaseConnection, key: C, condition: Condition) -> Result<(), AppError>
where
    E: EntityTrait,
    C: ColumnTrait,
{
    let keys: Vec<String> = E::find()
        .select_only()
        .column(key)
        .filter(condition)
        .limit(MAINTENANCE_BATCH)
        .into_tuple()
        .all(db)
        .await?;
    if !keys.is_empty() {
        E::delete_many().filter(key.is_in(keys)).exec(db).await?;
    }
    Ok(())
}
