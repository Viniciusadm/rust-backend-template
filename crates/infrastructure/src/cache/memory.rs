use super::{CacheStore, add_counter, encode, parse_counter};
use crate::errors::AppError;
use async_trait::async_trait;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

type Entry = (Vec<u8>, Option<Instant>);

#[derive(Default)]
pub struct ArrayStore {
    entries: Mutex<HashMap<String, Entry>>,
}

impl ArrayStore {
    fn lock(&self) -> Result<MutexGuard<'_, HashMap<String, Entry>>, AppError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| AppError::Unavailable("cache unavailable".into()))?;
        let now = Instant::now();
        entries.retain(|_, (_, expires)| expires.is_none_or(|at| at > now));
        Ok(entries)
    }
}

fn deadline(ttl: Option<Duration>) -> Option<Instant> {
    ttl.map(|ttl| Instant::now() + ttl)
}

#[async_trait]
impl CacheStore for ArrayStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self.lock()?.get(key).map(|(value, _)| value.clone()))
    }

    async fn put(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<(), AppError> {
        self.lock()?.insert(key.into(), (value, deadline(ttl)));
        Ok(())
    }

    async fn add(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<Duration>,
    ) -> Result<bool, AppError> {
        let mut entries = self.lock()?;
        if entries.contains_key(key) {
            return Ok(false);
        }
        entries.insert(key.into(), (value, deadline(ttl)));
        Ok(true)
    }

    async fn forget(&self, key: &str) -> Result<bool, AppError> {
        Ok(self.lock()?.remove(key).is_some())
    }

    async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError> {
        let mut entries = self.lock()?;
        let (current, expires) = match entries.get(key) {
            Some((value, expires)) => (parse_counter(Some(value))?, *expires),
            None => (0, None),
        };
        let next = add_counter(current, by)?;
        entries.insert(key.into(), (encode(&next)?, expires));
        Ok(next)
    }

    async fn flush(&self, prefix: &str) -> Result<(), AppError> {
        self.lock()?.retain(|key, _| !key.starts_with(prefix));
        Ok(())
    }
}
