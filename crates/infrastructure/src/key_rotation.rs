//! Run while the old and new keys are deployed together. Each row is locked to
//! avoid overwriting a concurrent MFA enrollment or mail intent.
use super::{
    crypto::Vault,
    entities::{mail_outbox, users},
};
use crate::errors::AppError;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait, sea_query::Expr,
};

fn rewrap_optional(
    vault: &Vault,
    context: &str,
    value: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>, AppError> {
    value
        .map(|s| {
            vault
                .open(context, &s)
                .and_then(|p| vault.seal(context, &p))
        })
        .transpose()
}

pub async fn rewrap(db: &DatabaseConnection, vault: &Vault) -> Result<(), AppError> {
    let mut last = String::new();
    loop {
        let tx = db.begin().await?;
        let rows = users::Entity::find()
            .filter(users::Column::Id.gt(&last))
            .order_by_asc(users::Column::Id)
            .limit(100)
            .lock_exclusive()
            .all(&tx)
            .await?;
        if rows.is_empty() {
            break;
        }
        for user in rows {
            let context = format!("mfa:{}", user.id);
            let secret = rewrap_optional(vault, &context, user.mfa_secret)?;
            let pending = rewrap_optional(vault, &context, user.mfa_pending)?;
            users::Entity::update_many()
                .col_expr(users::Column::MfaSecret, Expr::value(secret))
                .col_expr(users::Column::MfaPending, Expr::value(pending))
                .filter(users::Column::Id.eq(&user.id))
                .exec(&tx)
                .await?;
            last = user.id;
        }
        tx.commit().await?;
    }
    last.clear();
    loop {
        let tx = db.begin().await?;
        let rows = mail_outbox::Entity::find()
            .filter(mail_outbox::Column::Id.gt(&last))
            .order_by_asc(mail_outbox::Column::Id)
            .limit(100)
            .lock_exclusive()
            .all(&tx)
            .await?;
        if rows.is_empty() {
            break;
        }
        for intent in rows {
            let replacement =
                vault.seal("mail-outbox", &vault.open("mail-outbox", &intent.payload)?)?;
            mail_outbox::Entity::update_many()
                .col_expr(mail_outbox::Column::Payload, Expr::value(replacement))
                .filter(mail_outbox::Column::Id.eq(&intent.id))
                .exec(&tx)
                .await?;
            last = intent.id;
        }
        tx.commit().await?;
    }
    tracing::info!(event = "encryption_key.rewrapped");
    Ok(())
}
