use crate::config::DatabaseConfig;
use sqlx::{
    MySqlPool,
    mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode},
};
use std::time::Duration;
pub async fn connect(config: &DatabaseConfig) -> Result<MySqlPool, sqlx::Error> {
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
    MySqlPoolOptions::new().max_connections(config.max_connections).acquire_timeout(Duration::from_secs(3)).idle_timeout(Duration::from_secs(300)).after_connect(|conn,_|Box::pin(async move { sqlx::query("SET SESSION MAX_EXECUTION_TIME=5000, innodb_lock_wait_timeout=5, time_zone='+00:00'").execute(conn).await?;Ok(()) })).connect_with(options).await
}
