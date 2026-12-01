use super::{CacheStore, add_counter, encode, parse_counter, unavailable};
use crate::errors::AppError;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::{
    io::ErrorKind,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

pub struct FileStore {
    root: PathBuf,
    lock: Mutex<()>,
}

impl FileStore {
    pub async fn new(path: &str) -> Result<Self, AppError> {
        let root = PathBuf::from(path);
        tokio::fs::create_dir_all(&root)
            .await
            .map_err(unavailable)?;
        Ok(Self {
            root,
            lock: Mutex::new(()),
        })
    }

    fn path(&self, key: &str) -> PathBuf {
        let digest = format!("{:x}", Sha256::digest(key.as_bytes()));
        self.root.join(&digest[..2]).join(&digest)
    }

    async fn read(&self, key: &str) -> Result<Option<(Vec<u8>, u64)>, AppError> {
        let path = self.path(key);
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(unavailable(error)),
        };
        let Some((header, payload)) = bytes.split_first_chunk::<8>() else {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(None);
        };
        let expires = u64::from_be_bytes(*header);
        if expires != 0 && expires <= now_millis() {
            let _ = tokio::fs::remove_file(&path).await;
            return Ok(None);
        }
        Ok(Some((payload.to_vec(), expires)))
    }

    async fn write(&self, key: &str, value: &[u8], expires: u64) -> Result<(), AppError> {
        let path = self.path(key);
        let dir = path
            .parent()
            .ok_or_else(|| AppError::Internal("invalid cache path".into()))?;
        tokio::fs::create_dir_all(dir).await.map_err(unavailable)?;
        let mut bytes = Vec::with_capacity(8 + value.len());
        bytes.extend_from_slice(&expires.to_be_bytes());
        bytes.extend_from_slice(value);
        let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        tokio::fs::write(&tmp, bytes).await.map_err(unavailable)?;
        if let Err(error) = tokio::fs::rename(&tmp, &path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(unavailable(error));
        }
        Ok(())
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn expires_at(ttl: Option<Duration>) -> u64 {
    ttl.map_or(0, |ttl| {
        now_millis()
            .saturating_add(u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX))
            .max(1)
    })
}

#[async_trait]
impl CacheStore for FileStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        Ok(self.read(key).await?.map(|(value, _)| value))
    }

    async fn put(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<(), AppError> {
        let _guard = self.lock.lock().await;
        self.write(key, &value, expires_at(ttl)).await
    }

    async fn add(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<Duration>,
    ) -> Result<bool, AppError> {
        let _guard = self.lock.lock().await;
        if self.read(key).await?.is_some() {
            return Ok(false);
        }
        self.write(key, &value, expires_at(ttl)).await?;
        Ok(true)
    }

    async fn forget(&self, key: &str) -> Result<bool, AppError> {
        let _guard = self.lock.lock().await;
        let existed = self.read(key).await?.is_some();
        match tokio::fs::remove_file(self.path(key)).await {
            Ok(()) => Ok(existed),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError> {
        let _guard = self.lock.lock().await;
        let current = self.read(key).await?;
        let (value, expires) = match &current {
            Some((value, expires)) => (parse_counter(Some(value))?, *expires),
            None => (0, 0),
        };
        let next = add_counter(value, by)?;
        self.write(key, &encode(&next)?, expires).await?;
        Ok(next)
    }

    async fn flush(&self, _prefix: &str) -> Result<(), AppError> {
        let _guard = self.lock.lock().await;
        let mut entries = match tokio::fs::read_dir(&self.root).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(unavailable(error)),
        };
        while let Some(entry) = entries.next_entry().await.map_err(unavailable)? {
            let name = entry.file_name();
            let is_shard = name.len() == 2
                && name
                    .to_str()
                    .is_some_and(|n| n.chars().all(|c| c.is_ascii_hexdigit()));
            if is_shard && entry.file_type().await.map_err(unavailable)?.is_dir() {
                tokio::fs::remove_dir_all(entry.path())
                    .await
                    .map_err(unavailable)?;
            }
        }
        Ok(())
    }
}
