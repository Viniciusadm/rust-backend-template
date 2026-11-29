//! Run while the old and new keys are deployed together. Each row is locked to
//! avoid overwriting a concurrent MFA enrollment or mail intent.
use super::crypto::Vault;
use crate::errors::AppError;
use sqlx::{MySqlPool, Row};
pub async fn rewrap(pool: &MySqlPool, vault: &Vault) -> Result<(), AppError> {
    let mut last = String::new();
    loop {
        let mut tx = pool.begin().await?;
        let rows=sqlx::query("SELECT id,mfa_secret,mfa_pending FROM users WHERE id>? ORDER BY id LIMIT 100 FOR UPDATE").bind(&last).fetch_all(&mut *tx).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let uid: String = row.try_get("id")?;
            let context = format!("mfa:{uid}");
            let secret = row
                .try_get::<Option<Vec<u8>>, _>("mfa_secret")?
                .map(|s| {
                    vault
                        .open(&context, &s)
                        .and_then(|p| vault.seal(&context, &p))
                })
                .transpose()?;
            let pending = row
                .try_get::<Option<Vec<u8>>, _>("mfa_pending")?
                .map(|s| {
                    vault
                        .open(&context, &s)
                        .and_then(|p| vault.seal(&context, &p))
                })
                .transpose()?;
            sqlx::query("UPDATE users SET mfa_secret=?,mfa_pending=? WHERE id=?")
                .bind(secret)
                .bind(pending)
                .bind(&uid)
                .execute(&mut *tx)
                .await?;
            last = uid;
        }
        tx.commit().await?;
    }
    last.clear();
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id,payload FROM mail_outbox WHERE id>? ORDER BY id LIMIT 100 FOR UPDATE",
        )
        .bind(&last)
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let id: String = row.try_get("id")?;
            let bytes: Vec<u8> = row.try_get("payload")?;
            let replacement = vault.seal("mail-outbox", &vault.open("mail-outbox", &bytes)?)?;
            sqlx::query("UPDATE mail_outbox SET payload=? WHERE id=?")
                .bind(replacement)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
            last = id;
        }
        tx.commit().await?;
    }
    tracing::info!(event = "encryption_key.rewrapped");
    Ok(())
}
