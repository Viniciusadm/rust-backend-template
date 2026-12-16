use crate::{
    application::auth::tokens::{random_token, token_hash, valid_token},
    cache::Cache,
    errors::AppError,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const TICKET_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketClaims {
    pub user_id: String,
    pub session_id: String,
}

pub async fn issue(cache: &Cache, claims: &TicketClaims) -> Result<String, AppError> {
    let ticket = random_token()?;
    cache.put(&key(&ticket), claims, TICKET_TTL).await?;
    Ok(ticket)
}

pub async fn redeem(cache: &Cache, ticket: &str) -> Result<TicketClaims, AppError> {
    if !valid_token(ticket) {
        return Err(invalid());
    }
    let key = key(ticket);
    let claims = cache.get::<TicketClaims>(&key).await?.ok_or_else(invalid)?;
    if !cache.forget(&key).await? {
        return Err(invalid());
    }
    Ok(claims)
}

fn key(ticket: &str) -> String {
    format!("realtime:ticket:{}", token_hash(ticket))
}

fn invalid() -> AppError {
    AppError::Unauthorized("invalid credentials".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> TicketClaims {
        TicketClaims {
            user_id: "user".into(),
            session_id: "session".into(),
        }
    }

    #[tokio::test]
    async fn tickets_are_single_use() {
        let cache = Cache::memory();
        let ticket = issue(&cache, &claims()).await.unwrap();
        assert_eq!(redeem(&cache, &ticket).await.unwrap(), claims());
        assert!(redeem(&cache, &ticket).await.is_err());
    }

    #[tokio::test]
    async fn rejects_malformed_and_unknown_tickets() {
        let cache = Cache::memory();
        assert!(redeem(&cache, "").await.is_err());
        assert!(redeem(&cache, "not a ticket").await.is_err());
        assert!(redeem(&cache, &random_token().unwrap()).await.is_err());
    }
}
