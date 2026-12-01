use super::state::AppState;
use crate::{database::now, infrastructure::entities::auth_rate_limits};
use crate::{errors::AppError, infrastructure::crypto::token_hash};
use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ipnet::IpNet;
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect, TransactionTrait,
    sea_query::{Expr, OnConflict},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const CAPACITY: usize = 10_000;
const MAX_HITS: i32 = 1_000_000;
#[derive(Clone)]
pub struct RateLimiter {
    max_requests: u32,
    window: Duration,
    hits: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}
impl RateLimiter {
    pub fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window: window.max(Duration::from_secs(1)),
            hits: Arc::default(),
        }
    }
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.local(&ip.to_string()).is_ok()
    }
    fn local(&self, key: &str) -> Result<(), AppError> {
        let now = Instant::now();
        let mut hits = self
            .hits
            .lock()
            .map_err(|_| AppError::Unavailable("limiter unavailable".into()))?;
        if hits.len() >= CAPACITY {
            hits.retain(|_, (start, _)| now.duration_since(*start) < self.window);
            if hits.len() >= CAPACITY && !hits.contains_key(key) {
                return Err(AppError::Unavailable("limiter capacity reached".into()));
            }
        }
        let entry = hits.entry(key.into()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        if entry.1 > self.max_requests {
            return Err(too_many());
        }
        Ok(())
    }
    pub async fn check(&self, db: Option<&DatabaseConnection>, key: &str) -> Result<(), AppError> {
        let key = token_hash(key);
        let Some(db) = db else {
            return self.local(&key);
        };
        let window = time::Duration::try_from(self.window)
            .map_err(|_| AppError::Internal("invalid rate limit window".into()))?;
        let now = now();
        let tx = db.begin().await?;
        auth_rate_limits::Entity::insert(auth_rate_limits::ActiveModel {
            bucket: Set(key.clone()),
            hits: Set(0),
            expires_at: Set(now + window),
        })
        .on_conflict(
            OnConflict::column(auth_rate_limits::Column::Bucket)
                .do_nothing_on([auth_rate_limits::Column::Bucket])
                .to_owned(),
        )
        .exec_without_returning(&tx)
        .await?;
        let bucket = auth_rate_limits::Entity::find_by_id(key.clone())
            .lock_exclusive()
            .one(&tx)
            .await?
            .ok_or_else(|| AppError::Persistence("database operation failed".into()))?;
        let (hits, expires_at) = if bucket.expires_at <= now {
            (1, now + window)
        } else {
            (
                bucket.hits.saturating_add(1).min(MAX_HITS),
                bucket.expires_at,
            )
        };
        auth_rate_limits::Entity::update_many()
            .col_expr(auth_rate_limits::Column::Hits, Expr::value(hits))
            .col_expr(auth_rate_limits::Column::ExpiresAt, Expr::value(expires_at))
            .filter(auth_rate_limits::Column::Bucket.eq(key))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        if u32::try_from(hits).unwrap_or(u32::MAX) > self.max_requests {
            return Err(too_many());
        }
        Ok(())
    }
}
fn too_many() -> AppError {
    AppError::TooManyRequests("too many requests, try again later".into())
}
pub fn client_ip(
    peer: IpAddr,
    forwarded: Option<&str>,
    trusted: &[IpNet],
) -> Result<IpAddr, AppError> {
    if !trusted.iter().any(|n| n.contains(&peer)) {
        return Ok(peer);
    }
    let Some(raw) = forwarded else {
        return Ok(peer);
    };
    if raw.len() > 1024 {
        return Err(AppError::Validation(
            "invalid forwarded client address".into(),
        ));
    }
    let chain = raw
        .split(',')
        .map(|s| {
            s.trim()
                .parse::<IpAddr>()
                .map_err(|_| AppError::Validation("invalid forwarded client address".into()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if chain.len() > 10 {
        return Err(AppError::Validation("too many proxy hops".into()));
    }
    let mut current = peer;
    for hop in chain.into_iter().rev() {
        if !trusted.iter().any(|n| n.contains(&current)) {
            break;
        }
        current = hop;
    }
    Ok(current)
}
pub async fn limit_requests(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let client = (|| {
        let peer = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .ok_or_else(|| AppError::Unavailable("client address unavailable".into()))?
            .0
            .ip();
        let values = request.headers().get_all("x-forwarded-for");
        let trusted = state
            .config
            .trusted_proxies
            .iter()
            .any(|n| n.contains(&peer));
        if values.iter().count() > 1 && trusted {
            return Err(AppError::Validation("ambiguous forwarded address".into()));
        }
        let forwarded = if trusted {
            values
                .iter()
                .next()
                .map(|h| {
                    h.to_str()
                        .map_err(|_| AppError::Validation("invalid forwarded address".into()))
                })
                .transpose()?
        } else {
            None
        };
        client_ip(peer, forwarded, &state.config.trusted_proxies)
    })();
    let limiter = if request.method() == axum::http::Method::GET {
        &state.read_limiter
    } else {
        &state.rate_limiter
    };
    if let Err(error) = state
        .global_limiter
        .check(
            state.db.as_ref(),
            &format!("{}:global", state.config.jwt_secret),
        )
        .await
    {
        return error.into_response();
    }
    let result = match client {
        Ok(ip) => {
            limiter
                .check(
                    state.db.as_ref(),
                    &format!(
                        "{}:ip:{}:{ip}",
                        state.config.jwt_secret,
                        if request.method() == axum::http::Method::GET {
                            "read"
                        } else {
                            "auth"
                        }
                    ),
                )
                .await
        }
        Err(e) => Err(e),
    };
    if let Err(error) = result {
        return error.into_response();
    }
    next.run(request).await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_headers_are_trusted_only_from_known_peers() {
        let trusted = vec!["10.0.0.0/24".parse().unwrap()];
        let remote = "198.51.100.2".parse().unwrap();
        assert_eq!(
            client_ip(remote, Some("1.2.3.4"), &trusted).unwrap(),
            remote
        );
        assert_eq!(
            client_ip(
                "10.0.0.1".parse().unwrap(),
                Some("1.2.3.4, 198.51.100.2"),
                &trusted
            )
            .unwrap(),
            remote
        );
        assert!(client_ip("10.0.0.1".parse().unwrap(), Some("bad"), &trusted).is_err());
    }
    #[test]
    fn limiter_is_bounded_and_isolates_clients() {
        let l = RateLimiter::new(2, Duration::from_secs(60));
        let ip = "10.0.0.1".parse().unwrap();
        assert!(l.allow(ip));
        assert!(l.allow(ip));
        assert!(!l.allow(ip));
        assert!(l.allow("10.0.0.2".parse().unwrap()));
    }
}
