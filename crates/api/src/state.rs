use crate::{
    api::rate_limit::RateLimiter,
    application::{auth::AuthUseCases, realtime::RealtimePublisher},
    cache::Cache,
    config::AppConfig,
    errors::AppError,
    infrastructure::{
        auth::{Argon2PasswordHasher, JwtTokenService, PasswordPolicy, load_password_policy},
        crypto::Vault,
        realtime::{LocalPublisher, RealtimeHub},
        repositories::users::SqlUserRepository,
    },
    mail::Mailer,
};
use sea_orm::DatabaseConnection;
use std::sync::Arc;
pub type DefaultAuthUseCases =
    AuthUseCases<SqlUserRepository, Argon2PasswordHasher, JwtTokenService>;
#[derive(Clone)]
pub struct AppState {
    pub db: Option<DatabaseConnection>,
    pub config: Arc<AppConfig>,
    pub rate_limiter: RateLimiter,
    pub read_limiter: RateLimiter,
    pub global_limiter: RateLimiter,
    pub passwords: Argon2PasswordHasher,
    pub tokens: JwtTokenService,
    pub vault: Vault,
    pub policy: PasswordPolicy,
    pub requests: Arc<tokio::sync::Semaphore>,
    pub cache: Cache,
    pub mail: Mailer,
    pub realtime: RealtimeHub,
    pub publisher: Arc<dyn RealtimePublisher>,
}
impl AppState {
    pub fn configured(db: Option<DatabaseConnection>, config: AppConfig) -> Result<Self, AppError> {
        if config.jwt_secret.len() < 32 || config.encryption_key == [0; 32] {
            return Err(AppError::Configuration(
                "load non-default secrets before creating application state".into(),
            ));
        }
        let tokens = JwtTokenService::configured(
            config.jwt_secret.clone(),
            config.jwt_previous_secret.clone(),
            config.jwt_issuer.clone(),
            config.jwt_audience.clone(),
        );
        let vault = Vault::with_previous(
            &config.encryption_key,
            config.previous_encryption_key.as_ref(),
        );
        let policy = load_password_policy(config.password_blocklist.as_deref())?;
        let passwords = Argon2PasswordHasher::new(config.hash_concurrency)?;
        let realtime = RealtimeHub::new(
            config.realtime.max_connections,
            config.realtime.max_connections_per_user,
        );
        let publisher: Arc<dyn RealtimePublisher> = Arc::new(LocalPublisher::new(realtime.clone()));
        Ok(Self {
            db,
            global_limiter: RateLimiter::new(
                config.global_rate_limit_max,
                std::time::Duration::from_secs(60),
            ),
            read_limiter: RateLimiter::new(120, std::time::Duration::from_secs(60)),
            rate_limiter: RateLimiter::new(
                config.auth_rate_limit_max,
                std::time::Duration::from_secs(config.auth_rate_limit_window_seconds),
            ),
            config: Arc::new(config),
            passwords,
            tokens,
            vault,
            policy,
            requests: Arc::new(tokio::sync::Semaphore::new(128)),
            cache: Cache::memory(),
            mail: Mailer::fake(),
            realtime,
            publisher,
        })
    }
    pub fn with_rate_limiter(mut self, rate_limiter: RateLimiter) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }
    pub fn with_cache(mut self, cache: Cache) -> Self {
        self.cache = cache;
        self
    }
    pub fn with_mail(mut self, mail: Mailer) -> Self {
        self.mail = mail;
        self
    }
    pub fn with_realtime(
        mut self,
        realtime: RealtimeHub,
        publisher: Arc<dyn RealtimePublisher>,
    ) -> Self {
        self.realtime = realtime;
        self.publisher = publisher;
        self
    }
    pub fn db(&self) -> Result<DatabaseConnection, AppError> {
        self.db
            .clone()
            .ok_or_else(|| AppError::Configuration("database unavailable".into()))
    }
    pub fn user_repository(&self) -> Result<SqlUserRepository, AppError> {
        Ok(SqlUserRepository::new(self.db()?, self.vault.clone()))
    }
    pub fn auth_use_cases(&self) -> Result<DefaultAuthUseCases, AppError> {
        Ok(AuthUseCases::new(
            self.user_repository()?,
            self.passwords.clone(),
            self.tokens.clone(),
            self.vault.clone(),
            self.policy.clone(),
            self.config.jwt_issuer.clone(),
        ))
    }
    pub async fn limit_account(&self, account: &str) -> Result<(), AppError> {
        let canonical = account.trim().to_ascii_lowercase();
        self.rate_limiter
            .check(
                self.db.as_ref(),
                &format!("{}:account:{canonical}", self.config.jwt_secret),
            )
            .await
    }
}
