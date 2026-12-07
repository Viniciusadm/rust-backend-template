use {{crate_name}}::{
    api, cache,
    config::AppConfig,
    database,
    infrastructure::{
        crypto::{Vault, random_token},
        mail::{Mailer, deliver_one, maintenance},
        realtime::{self, RealtimeHub},
    },
};

use base64::{Engine, engine::general_purpose::STANDARD};

use std::{net::SocketAddr, time::Duration};
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if std::env::args().len() > 2 {
        return Err("unexpected command arguments".into());
    }
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".into());
    if command == "generate-secrets" {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)?;
        println!(
            "JWT_SECRET={}\nDATA_ENCRYPTION_KEY={}",
            random_token()?,
            STANDARD.encode(key)
        );
        return Ok(());
    }
    if !matches!(
        command.as_str(),
        "serve" | "serve-production" | "migrate" | "worker" | "rotate-data-key"
    ) {
        return Err("expected serve, serve-production, migrate, worker, rotate-data-key or generate-secrets".into());
    }
    // Production never loads a working-directory .env file.
    if std::env::var("APP_ENV").as_deref() != Ok("production") && command != "serve-production" {
        let _ = dotenvy::dotenv();
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn,lettre=warn".into()),
        )
        .init();
    let config = AppConfig::from_env()?;
    if command == "serve-production" && !config.production {
        return Err("serve-production requires APP_ENV=production".into());
    }
    let db = match &config.database {
        Some(c) => Some(database::pool::connect(c).await?),
        None => None,
    };
    if command == "rotate-data-key" {
        if config.previous_encryption_key.is_none() {
            return Err("DATA_PREVIOUS_ENCRYPTION_KEY is required".into());
        }
        {{crate_name}}::infrastructure::key_rotation::rewrap(
            &db.ok_or("database required")?,
            &Vault::with_previous(
                &config.encryption_key,
                config.previous_encryption_key.as_ref(),
            ),
        )
        .await?;
        return Ok(());
    }
    if command == "migrate" {
        let pool = db.ok_or("database required")?;
        database::migrations::migrate(&pool).await?;
        return Ok(());
    }
    if config.run_migrations
        && let Some(pool) = &db
    {
        database::migrations::migrate(pool).await?;
    }
    let mailer = config.smtp.as_ref().map(Mailer::new).transpose()?;
    if command == "worker" {
        mail_loop(
            db.ok_or("database required")?,
            Vault::with_previous(
                &config.encryption_key,
                config.previous_encryption_key.as_ref(),
            ),
            mailer.ok_or("SMTP configuration required")?,
            config.public_url,
        )
        .await;
        return Ok(());
    }
    if !config.production && mailer.is_none() {
        tracing::warn!(
            event = "mail.worker_disabled",
            message = "verification and recovery mail require SMTP; no credentials are logged"
        );
    }
    let cache = cache::connect(&config.cache, db.as_ref()).await?;
    let hub = RealtimeHub::new(
        config.realtime.max_connections,
        config.realtime.max_connections_per_user,
    );
    let publisher = realtime::connect(&config, hub.clone()).await?;
    let state = api::state::AppState::configured(db, config.clone())?
        .with_cache(cache)
        .with_realtime(hub.clone(), publisher);
    let app = api::router(state, &config.cors_origins);
    let listener = tokio::net::TcpListener::bind(config.http_addr()).await?;
    tracing::info!(event="server.started",address=%config.http_addr());
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown({
        let hub = hub.clone();
        async move {
            shutdown().await;
            hub.shutdown();
        }
    })
    .await?;
    hub.shutdown();
    hub.drain(Duration::from_secs(5)).await;
    Ok(())
}
async fn mail_loop(pool: sea_orm::DatabaseConnection, vault: Vault, mailer: Mailer, url: String) {
    let mut ticks = 0u32;
    loop {
        tokio::select! {_ = shutdown()=>break,_=async{match deliver_one(&pool,&vault,&mailer,&url).await{Ok(true)=>{},Ok(false)=>tokio::time::sleep(Duration::from_secs(1)).await,Err(_)=>{tracing::error!(event="mail.delivery_failed");tokio::time::sleep(Duration::from_secs(5)).await;}}}=>{}}
        ticks = ticks.wrapping_add(1);
        if ticks.is_multiple_of(60) && maintenance(&pool).await.is_err() {
            tracing::error!(event = "maintenance.failed");
        }
    }
}
async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {_=ctrl_c=>{},_=term=>{}}
}
