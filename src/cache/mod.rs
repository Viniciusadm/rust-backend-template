mod database;
mod file;
mod memory;
mod redis;

pub use database::DatabaseStore;
pub use file::FileStore;
pub use memory::ArrayStore;
pub use redis::{RedisStore, client as redis_client};

use crate::{
    config::{CacheConfig, CacheStoreKind},
    errors::AppError,
};
use async_trait::async_trait;
use sea_orm::DatabaseConnection;
use serde::{Serialize, de::DeserializeOwned};
use std::{future::Future, sync::Arc, time::Duration};

const MAX_KEY_LENGTH: usize = 250;

#[async_trait]
pub trait CacheStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError>;
    async fn put(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<(), AppError>;
    async fn add(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>)
    -> Result<bool, AppError>;
    async fn forget(&self, key: &str) -> Result<bool, AppError>;
    async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError>;
    async fn flush(&self, prefix: &str) -> Result<(), AppError>;
}

#[derive(Clone)]
pub struct Cache {
    store: Arc<dyn CacheStore>,
    prefix: String,
}

impl Cache {
    pub fn new(store: Arc<dyn CacheStore>, prefix: impl Into<String>) -> Self {
        Self {
            store,
            prefix: prefix.into(),
        }
    }

    pub fn memory() -> Self {
        Self::new(Arc::new(ArrayStore::default()), "")
    }

    pub async fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, AppError> {
        let key = self.key(key)?;
        self.store
            .get(&key)
            .await?
            .map(|bytes| decode(&bytes))
            .transpose()
    }

    pub async fn get_or<T: DeserializeOwned>(&self, key: &str, default: T) -> Result<T, AppError> {
        Ok(self.get(key).await?.unwrap_or(default))
    }

    pub async fn has(&self, key: &str) -> Result<bool, AppError> {
        let key = self.key(key)?;
        Ok(self.store.get(&key).await?.is_some())
    }

    pub async fn put<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
        ttl: Duration,
    ) -> Result<(), AppError> {
        let key = self.key(key)?;
        if ttl.is_zero() {
            self.store.forget(&key).await?;
            return Ok(());
        }
        self.store.put(&key, encode(value)?, Some(ttl)).await
    }

    pub async fn forever<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<(), AppError> {
        let key = self.key(key)?;
        self.store.put(&key, encode(value)?, None).await
    }

    pub async fn add<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
        ttl: Duration,
    ) -> Result<bool, AppError> {
        if ttl.is_zero() {
            return Ok(false);
        }
        let key = self.key(key)?;
        self.store.add(&key, encode(value)?, Some(ttl)).await
    }

    pub async fn forget(&self, key: &str) -> Result<bool, AppError> {
        let key = self.key(key)?;
        self.store.forget(&key).await
    }

    pub async fn pull<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, AppError> {
        let value = self.get(key).await?;
        self.forget(key).await?;
        Ok(value)
    }

    pub async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError> {
        let key = self.key(key)?;
        self.store.increment(&key, by).await
    }

    pub async fn decrement(&self, key: &str, by: i64) -> Result<i64, AppError> {
        let by = by
            .checked_neg()
            .ok_or_else(|| AppError::Validation("invalid cache decrement".into()))?;
        self.increment(key, by).await
    }

    pub async fn remember<T, F, Fut>(&self, key: &str, ttl: Duration, f: F) -> Result<T, AppError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        if let Some(value) = self.get(key).await? {
            return Ok(value);
        }
        let value = f().await?;
        self.put(key, &value, ttl).await?;
        Ok(value)
    }

    pub async fn remember_forever<T, F, Fut>(&self, key: &str, f: F) -> Result<T, AppError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, AppError>>,
    {
        if let Some(value) = self.get(key).await? {
            return Ok(value);
        }
        let value = f().await?;
        self.forever(key, &value).await?;
        Ok(value)
    }

    pub async fn flush(&self) -> Result<(), AppError> {
        self.store.flush(&self.prefix).await
    }

    fn key(&self, key: &str) -> Result<String, AppError> {
        if key.is_empty()
            || self.prefix.len() + key.len() > MAX_KEY_LENGTH
            || key.chars().any(char::is_control)
        {
            return Err(AppError::Validation("invalid cache key".into()));
        }
        Ok(format!("{}{key}", self.prefix))
    }
}

pub async fn connect(
    config: &CacheConfig,
    db: Option<&DatabaseConnection>,
) -> Result<Cache, AppError> {
    let store: Arc<dyn CacheStore> = match config.store {
        CacheStoreKind::Array => Arc::new(ArrayStore::default()),
        CacheStoreKind::File => Arc::new(FileStore::new(&config.path).await?),
        CacheStoreKind::Database => Arc::new(DatabaseStore::new(db.cloned().ok_or_else(|| {
            AppError::Configuration("database cache requires a database".into())
        })?)),
        CacheStoreKind::Redis => Arc::new(
            RedisStore::connect(config.redis.as_ref().ok_or_else(|| {
                AppError::Configuration("redis cache requires redis settings".into())
            })?)
            .await?,
        ),
    };
    Ok(Cache::new(store, config.prefix.clone()))
}

fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec(value).map_err(|_| AppError::Internal("cache serialization failed".into()))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, AppError> {
    serde_json::from_slice(bytes)
        .map_err(|_| AppError::Internal("cache deserialization failed".into()))
}

fn parse_counter(bytes: Option<&[u8]>) -> Result<i64, AppError> {
    match bytes {
        None => Ok(0),
        Some(bytes) => decode(bytes),
    }
}

fn add_counter(current: i64, by: i64) -> Result<i64, AppError> {
    current
        .checked_add(by)
        .ok_or_else(|| AppError::Validation("cache counter overflow".into()))
}

fn unavailable(error: impl std::fmt::Display) -> AppError {
    tracing::error!(event = "cache.error", error = %error);
    AppError::Unavailable("cache unavailable".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Profile {
        id: u32,
        name: String,
    }

    pub(super) async fn contract(cache: Cache) {
        let profile = Profile {
            id: 1,
            name: "Ana".into(),
        };
        assert_eq!(cache.get::<Profile>("missing").await.unwrap(), None);
        assert_eq!(cache.get_or("missing", 7).await.unwrap(), 7);
        cache
            .put("profile", &profile, Duration::from_secs(60))
            .await
            .unwrap();
        assert!(cache.has("profile").await.unwrap());
        assert_eq!(
            cache.get::<Profile>("profile").await.unwrap(),
            Some(profile)
        );

        assert!(
            !cache
                .add("profile", &1, Duration::from_secs(60))
                .await
                .unwrap()
        );
        assert!(
            cache
                .add("fresh", &1, Duration::from_secs(60))
                .await
                .unwrap()
        );

        cache
            .put("short", &"x", Duration::from_millis(1100))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(2100)).await;
        assert_eq!(cache.get::<String>("short").await.unwrap(), None);
        assert!(
            cache
                .add("short", &"y", Duration::from_secs(60))
                .await
                .unwrap()
        );

        assert_eq!(cache.increment("hits", 1).await.unwrap(), 1);
        assert_eq!(cache.increment("hits", 5).await.unwrap(), 6);
        assert_eq!(cache.decrement("hits", 2).await.unwrap(), 4);
        assert_eq!(cache.get::<i64>("hits").await.unwrap(), Some(4));

        let mut calls = 0;
        for _ in 0..2 {
            let value = cache
                .remember("computed", Duration::from_secs(60), || {
                    calls += 1;
                    async { Ok(vec![1, 2, 3]) }
                })
                .await
                .unwrap();
            assert_eq!(value, vec![1, 2, 3]);
        }
        assert_eq!(calls, 1);

        cache.forever("kept", &true).await.unwrap();
        assert_eq!(cache.pull::<bool>("kept").await.unwrap(), Some(true));
        assert!(!cache.has("kept").await.unwrap());
        assert!(cache.forget("fresh").await.unwrap());
        assert!(!cache.forget("fresh").await.unwrap());

        cache.flush().await.unwrap();
        assert!(!cache.has("profile").await.unwrap());
        assert!(!cache.has("hits").await.unwrap());
    }

    #[tokio::test]
    async fn array_store_honours_contract() {
        contract(Cache::memory()).await;
    }

    #[tokio::test]
    async fn file_store_honours_contract() {
        let dir = std::env::temp_dir().join(format!("cache-test-{}", uuid::Uuid::new_v4()));
        let store = FileStore::new(dir.to_str().unwrap()).await.unwrap();
        contract(Cache::new(Arc::new(store), "test_")).await;
        let _ = tokio::fs::remove_dir_all(dir).await;
    }

    #[tokio::test]
    async fn rejects_invalid_keys() {
        let cache = Cache::memory();
        assert!(cache.get::<i32>("").await.is_err());
        assert!(cache.get::<i32>("a\nb").await.is_err());
        assert!(cache.get::<i32>(&"k".repeat(251)).await.is_err());
    }
}
