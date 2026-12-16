mod m0001_create_users;
mod m0002_security;
mod m0003_cache;
mod m0004_mail_outbox_payload;

use sea_orm_migration::{
    prelude::*,
    sea_orm::{
        DatabaseBackend, DatabaseConnection, RuntimeErr, sea_query::extension::mysql::MySqlType,
    },
};
use std::time::Duration;

const LOCK_NAME: &str = "schema_migrations";
const LOCK_KEY: i64 = 0x7363_6865_6d61;
const LOCK_ATTEMPTS: u32 = 600;
const LOCK_RETRY: Duration = Duration::from_millis(100);

pub struct Migrator;

pub async fn migrate(db: &DatabaseConnection) -> Result<(), DbErr> {
    match db.get_database_backend() {
        DatabaseBackend::MySql => {
            let mut conn = db
                .get_mysql_connection_pool()
                .acquire()
                .await
                .map_err(sqlx_error)?;
            let mut locked = false;
            for _ in 0..LOCK_ATTEMPTS {
                let acquired: Option<i64> = sqlx::query_scalar("SELECT GET_LOCK(?, 0)")
                    .bind(LOCK_NAME)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(sqlx_error)?;
                if acquired == Some(1) {
                    locked = true;
                    break;
                }
                tokio::time::sleep(LOCK_RETRY).await;
            }
            if !locked {
                return Err(DbErr::Migration(
                    "timed out waiting for the migration lock".into(),
                ));
            }
            let result = Migrator::up(db, None).await;
            let released = sqlx::query("SELECT RELEASE_LOCK(?)")
                .bind(LOCK_NAME)
                .execute(&mut *conn)
                .await
                .map_err(sqlx_error);
            result.and(released.map(|_| ()))
        }
        DatabaseBackend::Postgres => {
            let mut conn = db
                .get_postgres_connection_pool()
                .acquire()
                .await
                .map_err(sqlx_error)?;
            let mut locked = false;
            for _ in 0..LOCK_ATTEMPTS {
                let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
                    .bind(LOCK_KEY)
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(sqlx_error)?;
                if acquired {
                    locked = true;
                    break;
                }
                tokio::time::sleep(LOCK_RETRY).await;
            }
            if !locked {
                return Err(DbErr::Migration(
                    "timed out waiting for the migration lock".into(),
                ));
            }
            let result = Migrator::up(db, None).await;
            let released = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(LOCK_KEY)
                .execute(&mut *conn)
                .await
                .map_err(sqlx_error);
            result.and(released.map(|_| ()))
        }
        _ => Migrator::up(db, None).await,
    }
}

fn sqlx_error(error: sqlx::Error) -> DbErr {
    DbErr::Exec(RuntimeErr::SqlxError(error.into()))
}

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m0001_create_users::Migration),
            Box::new(m0002_security::Migration),
            Box::new(m0003_cache::Migration),
            Box::new(m0004_mail_outbox_payload::Migration),
        ]
    }
}

fn mysql(manager: &SchemaManager) -> bool {
    manager.get_database_backend() == DatabaseBackend::MySql
}

fn datetime<T: IntoIden>(manager: &SchemaManager, name: T) -> ColumnDef {
    let mut column = ColumnDef::new(name);
    if mysql(manager) {
        column.custom(Alias::new("DATETIME(6)"));
    } else {
        column.date_time();
    }
    column
}

fn medium_blob<T: IntoIden>(manager: &SchemaManager, name: T) -> ColumnDef {
    let mut column = ColumnDef::new(name);
    if mysql(manager) {
        column.custom(MySqlType::MediumBlob);
    } else {
        column.blob();
    }
    column
}

fn table(manager: &SchemaManager, name: impl IntoIden) -> TableCreateStatement {
    let mut table = Table::create();
    table.table(name);
    if mysql(manager) {
        table
            .engine("InnoDB")
            .character_set("utf8mb4")
            .collate("utf8mb4_unicode_ci");
    }
    table
}

fn binary_keys(manager: &SchemaManager, mut table: TableCreateStatement) -> TableCreateStatement {
    if mysql(manager) {
        table.collate("utf8mb4_bin");
    }
    table
}
