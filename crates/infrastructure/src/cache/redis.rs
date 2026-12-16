use super::{CacheStore, unavailable};
use crate::{config::RedisConfig, errors::AppError};
use async_trait::async_trait;
use redis::{
    AsyncCommands, ConnectionAddr, ConnectionInfo, ExistenceCheck, IntoConnectionInfo,
    ProtocolVersion, RedisConnectionInfo, SetExpiry, SetOptions, aio::ConnectionManager,
};
use std::time::Duration;

pub struct RedisStore {
    connection: ConnectionManager,
}

impl RedisStore {
    pub async fn connect(config: &RedisConfig) -> Result<Self, AppError> {
        let client = client(config)?;
        let connection = ConnectionManager::new(client).await.map_err(unavailable)?;
        Ok(Self { connection })
    }
}

pub fn client(config: &RedisConfig) -> Result<redis::Client, AppError> {
    let addr = if config.tls {
        ConnectionAddr::TcpTls {
            host: config.host.clone(),
            port: config.port,
            insecure: false,
            tls_params: None,
        }
    } else {
        ConnectionAddr::Tcp(config.host.clone(), config.port)
    };
    let mut redis = RedisConnectionInfo::default()
        .set_db(config.database)
        .set_protocol(ProtocolVersion::RESP2);
    if !config.username.is_empty() {
        redis = redis.set_username(config.username.clone());
    }
    if !config.password.is_empty() {
        redis = redis.set_password(config.password.clone());
    }
    let info: ConnectionInfo = addr
        .into_connection_info()
        .map_err(unavailable)?
        .set_redis_settings(redis);
    redis::Client::open(info).map_err(unavailable)
}

fn expiry(ttl: Option<Duration>) -> Option<SetExpiry> {
    ttl.map(|ttl| SetExpiry::PX(u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX).max(1)))
}

fn escape_glob(prefix: &str) -> String {
    let mut escaped = String::with_capacity(prefix.len());
    for c in prefix.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '\\') {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

#[async_trait]
impl CacheStore for RedisStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        self.connection.clone().get(key).await.map_err(unavailable)
    }

    async fn put(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<(), AppError> {
        let mut options = SetOptions::default();
        if let Some(expiry) = expiry(ttl) {
            options = options.with_expiration(expiry);
        }
        let _: () = self
            .connection
            .clone()
            .set_options(key, value, options)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    async fn add(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<Duration>,
    ) -> Result<bool, AppError> {
        let mut options = SetOptions::default().conditional_set(ExistenceCheck::NX);
        if let Some(expiry) = expiry(ttl) {
            options = options.with_expiration(expiry);
        }
        let result: Option<String> = self
            .connection
            .clone()
            .set_options(key, value, options)
            .await
            .map_err(unavailable)?;
        Ok(result.is_some())
    }

    async fn forget(&self, key: &str) -> Result<bool, AppError> {
        let removed: i64 = self
            .connection
            .clone()
            .del(key)
            .await
            .map_err(unavailable)?;
        Ok(removed > 0)
    }

    async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError> {
        self.connection
            .clone()
            .incr(key, by)
            .await
            .map_err(unavailable)
    }

    async fn flush(&self, prefix: &str) -> Result<(), AppError> {
        let mut connection = self.connection.clone();
        let pattern = format!("{}*", escape_glob(prefix));
        let mut cursor: u64 = 0;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(500)
                .query_async(&mut connection)
                .await
                .map_err(unavailable)?;
            if !keys.is_empty() {
                let _: i64 = connection.del(&keys).await.map_err(unavailable)?;
            }
            if next == 0 {
                return Ok(());
            }
            cursor = next;
        }
    }
}
