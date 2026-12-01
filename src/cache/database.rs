use super::{CacheStore, add_counter, encode, parse_counter};
use crate::{database::now, errors::AppError, infrastructure::entities::cache_entries};
use async_trait::async_trait;
use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect, SqlErr,
    TransactionTrait,
    sea_query::{Expr, ExprTrait, LikeExpr, OnConflict},
};
use std::time::Duration;
use time::PrimitiveDateTime;

pub struct DatabaseStore {
    db: DatabaseConnection,
}

impl DatabaseStore {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

fn deadline(ttl: Option<Duration>) -> Result<Option<PrimitiveDateTime>, AppError> {
    ttl.map(|ttl| {
        time::Duration::try_from(ttl)
            .ok()
            .and_then(|ttl| now().checked_add(ttl))
            .ok_or_else(|| AppError::Validation("invalid cache ttl".into()))
    })
    .transpose()
}

fn live() -> Condition {
    Condition::any()
        .add(cache_entries::Column::ExpiresAt.is_null())
        .add(cache_entries::Column::ExpiresAt.gt(now()))
}

fn entry(
    key: &str,
    value: Vec<u8>,
    expires_at: Option<PrimitiveDateTime>,
) -> cache_entries::ActiveModel {
    cache_entries::ActiveModel {
        cache_key: Set(key.into()),
        cache_value: Set(value),
        expires_at: Set(expires_at),
    }
}

fn escape_like(prefix: &str) -> String {
    prefix
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[async_trait]
impl CacheStore for DatabaseStore {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, AppError> {
        Ok(cache_entries::Entity::find_by_id(key)
            .filter(live())
            .one(&self.db)
            .await?
            .map(|entry| entry.cache_value))
    }

    async fn put(&self, key: &str, value: Vec<u8>, ttl: Option<Duration>) -> Result<(), AppError> {
        cache_entries::Entity::insert(entry(key, value, deadline(ttl)?))
            .on_conflict(
                OnConflict::column(cache_entries::Column::CacheKey)
                    .update_columns([
                        cache_entries::Column::CacheValue,
                        cache_entries::Column::ExpiresAt,
                    ])
                    .to_owned(),
            )
            .exec_without_returning(&self.db)
            .await?;
        Ok(())
    }

    async fn add(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<Duration>,
    ) -> Result<bool, AppError> {
        let tx = self.db.begin().await?;
        cache_entries::Entity::delete_many()
            .filter(cache_entries::Column::CacheKey.eq(key))
            .filter(cache_entries::Column::ExpiresAt.lte(now()))
            .exec(&tx)
            .await?;
        let inserted = cache_entries::Entity::insert(entry(key, value, deadline(ttl)?))
            .exec_without_returning(&tx)
            .await;
        match inserted {
            Ok(_) => {
                tx.commit().await?;
                Ok(true)
            }
            Err(error) if matches!(error.sql_err(), Some(SqlErr::UniqueConstraintViolation(_))) => {
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn forget(&self, key: &str) -> Result<bool, AppError> {
        let tx = self.db.begin().await?;
        let live = cache_entries::Entity::find_by_id(key)
            .filter(live())
            .lock_exclusive()
            .one(&tx)
            .await?
            .is_some();
        cache_entries::Entity::delete_by_id(key).exec(&tx).await?;
        tx.commit().await?;
        Ok(live)
    }

    async fn increment(&self, key: &str, by: i64) -> Result<i64, AppError> {
        let tx = self.db.begin().await?;
        cache_entries::Entity::insert(entry(key, encode(&0i64)?, None))
            .on_conflict(
                OnConflict::column(cache_entries::Column::CacheKey)
                    .do_nothing_on([cache_entries::Column::CacheKey])
                    .to_owned(),
            )
            .exec_without_returning(&tx)
            .await?;
        let current = cache_entries::Entity::find_by_id(key)
            .lock_exclusive()
            .one(&tx)
            .await?
            .ok_or_else(|| AppError::Persistence("database operation failed".into()))?;
        let expired = current.expires_at.is_some_and(|at| at <= now());
        let (value, expires_at) = if expired {
            (0, None)
        } else {
            (
                parse_counter(Some(&current.cache_value))?,
                current.expires_at,
            )
        };
        let next = add_counter(value, by)?;
        cache_entries::Entity::update_many()
            .col_expr(
                cache_entries::Column::CacheValue,
                Expr::value(encode(&next)?),
            )
            .col_expr(cache_entries::Column::ExpiresAt, Expr::value(expires_at))
            .filter(cache_entries::Column::CacheKey.eq(key))
            .exec(&tx)
            .await?;
        tx.commit().await?;
        Ok(next)
    }

    async fn flush(&self, prefix: &str) -> Result<(), AppError> {
        cache_entries::Entity::delete_many()
            .filter(
                Expr::col(cache_entries::Column::CacheKey)
                    .like(LikeExpr::new(format!("{}%", escape_like(prefix))).escape('\\')),
            )
            .exec(&self.db)
            .await?;
        Ok(())
    }
}
