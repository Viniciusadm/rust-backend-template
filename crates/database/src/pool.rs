use crate::config::{DatabaseConfig, DatabaseDriver};
use sea_orm::{DatabaseConnection, SqlxMySqlConnector, SqlxPostgresConnector};
use sqlx::{
    mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode},
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use std::time::Duration;

pub async fn connect(config: &DatabaseConfig) -> Result<DatabaseConnection, sqlx::Error> {
    match config.driver {
        DatabaseDriver::MySql => mysql(config)
            .await
            .map(SqlxMySqlConnector::from_sqlx_mysql_pool),
        DatabaseDriver::Postgres => postgres(config)
            .await
            .map(SqlxPostgresConnector::from_sqlx_postgres_pool),
    }
}

async fn mysql(config: &DatabaseConfig) -> Result<sqlx::MySqlPool, sqlx::Error> {
    let mut options = MySqlConnectOptions::new()
        .host(&config.host)
        .port(config.port)
        .database(&config.database)
        .username(&config.username)
        .password(&config.password)
        .ssl_mode(if config.tls {
            MySqlSslMode::VerifyIdentity
        } else {
            MySqlSslMode::Disabled
        });
    if let Some(ca) = &config.ca {
        options = options.ssl_ca(ca);
    }
    MySqlPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(3))
        .idle_timeout(Duration::from_secs(300))
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION MAX_EXECUTION_TIME=5000, innodb_lock_wait_timeout=5, time_zone='+00:00'")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
}

async fn postgres(config: &DatabaseConfig) -> Result<sqlx::PgPool, sqlx::Error> {
    let mut options = PgConnectOptions::new()
        .host(&config.host)
        .port(config.port)
        .database(&config.database)
        .username(&config.username)
        .password(&config.password)
        .ssl_mode(if config.tls {
            PgSslMode::VerifyFull
        } else {
            PgSslMode::Disable
        })
        .options([
            ("statement_timeout", "5000"),
            ("lock_timeout", "5000"),
            ("TimeZone", "UTC"),
        ]);
    if let Some(ca) = &config.ca {
        options = options.ssl_root_cert(ca);
    }
    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(3))
        .idle_timeout(Duration::from_secs(300))
        .connect_with(options)
        .await
}
