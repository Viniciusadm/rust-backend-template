use super::state::AppState;
use crate::{errors::AppError, infrastructure::crypto::token_hash};
use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ipnet::IpNet;
use sqlx::{MySqlPool, Row};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const CAPACITY: usize = 10_000;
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
    pub async fn check(&self, pool: Option<&MySqlPool>, key: &str) -> Result<(), AppError> {
        let key = token_hash(key);
        if let Some(pool) = pool {
            let mut tx = pool.begin().await?;
            sqlx::query("INSERT INTO auth_rate_limits(bucket,hits,expires_at) VALUES(?,1,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL ? SECOND)) ON DUPLICATE KEY UPDATE hits=IF(expires_at<=UTC_TIMESTAMP(6),1,LEAST(hits+1,1000000)),expires_at=IF(expires_at<=UTC_TIMESTAMP(6),VALUES(expires_at),expires_at)").bind(&key).bind(self.window.as_secs()).execute(&mut *tx).await?;
            let count: u32 = sqlx::query("SELECT hits FROM auth_rate_limits WHERE bucket=?")
                .bind(&key)
                .fetch_one(&mut *tx)
                .await?
                .try_get("hits")?;
            tx.commit().await?;
            if count > self.max_requests {
                return Err(too_many());
            }
            Ok(())
        } else {
            self.local(&key)
        }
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
