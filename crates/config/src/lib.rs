//! Environment parsing is strict. Secrets deliberately do not implement Debug.
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnet::IpNet;
use std::{
    collections::HashMap,
    env, fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseDriver {
    MySql,
    Postgres,
}
#[derive(Clone)]
pub struct DatabaseConfig {
    pub driver: DatabaseDriver,
    pub host: String,
    pub port: u16,
    pub database: String,
    pub username: String,
    pub password: String,
    pub max_connections: u32,
    pub tls: bool,
    pub ca: Option<String>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailDriver {
    Smtp,
    Log,
    Array,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailEncryption {
    Tls,
    Ssl,
    None,
}
#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub encryption: MailEncryption,
}
#[derive(Clone)]
pub struct MailConfig {
    pub driver: MailDriver,
    pub smtp: Option<SmtpConfig>,
    pub from_address: String,
    pub from_name: String,
    pub views_path: String,
}
impl MailConfig {
    pub fn from(&self) -> String {
        if self.from_name.is_empty() {
            self.from_address.clone()
        } else {
            format!(
                "\"{}\" <{}>",
                self.from_name.replace(['\\', '"'], ""),
                self.from_address
            )
        }
    }
}
impl Default for MailConfig {
    fn default() -> Self {
        Self {
            driver: MailDriver::Array,
            smtp: None,
            from_address: "hello@example.test".into(),
            from_name: String::new(),
            views_path: "resources/views".into(),
        }
    }
}
#[derive(Clone)]
pub struct RedisConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub database: i64,
    pub tls: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStoreKind {
    Array,
    File,
    Database,
    Redis,
}
#[derive(Clone)]
pub struct CacheConfig {
    pub store: CacheStoreKind,
    pub prefix: String,
    pub path: String,
    pub redis: Option<RedisConfig>,
}
impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            store: CacheStoreKind::Array,
            prefix: String::new(),
            path: "storage/cache".into(),
            redis: None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealtimeDriver {
    Memory,
    Redis,
}
#[derive(Debug, Clone)]
pub struct RealtimeConfig {
    pub driver: RealtimeDriver,
    pub max_connections: usize,
    pub max_connections_per_user: usize,
    pub max_message_bytes: usize,
    pub session_recheck_seconds: u64,
    pub idle_timeout_seconds: u64,
}
impl Default for RealtimeConfig {
    fn default() -> Self {
        Self {
            driver: RealtimeDriver::Memory,
            max_connections: 1000,
            max_connections_per_user: 5,
            max_message_bytes: 16 * 1024,
            session_recheck_seconds: 60,
            idle_timeout_seconds: 120,
        }
    }
}
#[derive(Clone)]
pub struct AppConfig {
    pub production: bool,
    pub host: IpAddr,
    pub port: u16,
    pub database: Option<DatabaseConfig>,
    pub jwt_secret: String,
    pub jwt_previous_secret: Option<String>,
    pub jwt_issuer: String,
    pub jwt_audience: String,
    pub encryption_key: [u8; 32],
    pub previous_encryption_key: Option<[u8; 32]>,
    pub cors_origins: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub auth_rate_limit_max: u32,
    pub auth_rate_limit_window_seconds: u64,
    pub run_migrations: bool,
    pub mail: MailConfig,
    pub public_url: String,
    pub password_blocklist: Option<String>,
    pub hash_concurrency: usize,
    pub global_rate_limit_max: u32,
    pub cache: CacheConfig,
    pub realtime: RealtimeConfig,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);
impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.0)
    }
}
impl std::error::Error for ConfigError {}
impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::parse(&env::vars().collect())
    }
    pub fn parse(v: &HashMap<String, String>) -> Result<Self, ConfigError> {
        let get = |k: &str, d: &str| v.get(k).cloned().unwrap_or_else(|| d.to_owned());
        let production = match v.get("APP_ENV").map(String::as_str) {
            Some("production") => true,
            Some("local" | "test") => false,
            _ => {
                return Err(err(
                    "APP_ENV must be explicitly set to local, test or production",
                ));
            }
        };
        let secret = get("JWT_SECRET", "");
        if secret.len() < 32
            || secret.chars().all(|c| secret.starts_with(c))
            || secret.contains("development")
        {
            return Err(err(
                "JWT_SECRET must be a random secret of at least 32 bytes",
            ));
        }
        let previous = v.get("JWT_PREVIOUS_SECRET").cloned();
        if previous
            .as_ref()
            .is_some_and(|s| s.len() < 32 || s == &secret)
        {
            return Err(err("invalid JWT_PREVIOUS_SECRET"));
        }
        let key = STANDARD
            .decode(get("DATA_ENCRYPTION_KEY", ""))
            .map_err(|_| err("DATA_ENCRYPTION_KEY must be base64"))?;
        let encryption_key: [u8; 32] = key
            .try_into()
            .map_err(|_| err("DATA_ENCRYPTION_KEY must decode to 32 bytes"))?;
        if encryption_key.iter().all(|b| *b == encryption_key[0]) {
            return Err(err("DATA_ENCRYPTION_KEY must be randomly generated"));
        }
        let previous_encryption_key = v
            .get("DATA_PREVIOUS_ENCRYPTION_KEY")
            .map(|s| {
                let b = STANDARD
                    .decode(s)
                    .map_err(|_| err("invalid DATA_PREVIOUS_ENCRYPTION_KEY"))?;
                let k: [u8; 32] = b
                    .try_into()
                    .map_err(|_| err("invalid previous encryption key length"))?;
                if k == encryption_key {
                    return Err(err("previous and current encryption keys must differ"));
                }
                Ok(k)
            })
            .transpose()?;
        let public_url = get("PUBLIC_URL", "http://localhost:3000");
        validate_url(&public_url, production)?;
        let cors_origins = get("CORS_ORIGINS", "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        for origin in &cors_origins {
            let url = validate_url(origin, production)?;
            if url.origin().ascii_serialization() != *origin {
                return Err(err(
                    "CORS_ORIGINS must contain exact origins without paths or trailing slashes",
                ));
            }
        }
        let trusted_proxies = get("TRUSTED_PROXIES", "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().map_err(|_| err("invalid TRUSTED_PROXIES CIDR")))
            .collect::<Result<Vec<IpNet>, _>>()?;
        if trusted_proxies
            .iter()
            .any(|network| network.prefix_len() == 0)
        {
            return Err(err("TRUSTED_PROXIES cannot trust every address"));
        }
        for key in ["JWT_ISSUER", "JWT_AUDIENCE"] {
            if v.get(key).is_some_and(|s| {
                s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) || s.contains(':')
            }) {
                return Err(err("invalid JWT issuer/audience label"));
            }
        }
        let run_migrations = boolean(v, "RUN_MIGRATIONS", !production)?;
        if production && run_migrations {
            return Err(err("production migrations must run separately"));
        }
        let database = match v.get("DB_DATABASE").filter(|s| !s.is_empty()) {
            Some(name) => {
                let (driver, default_port, superuser) =
                    match v.get("DB_CONNECTION").map(String::as_str) {
                        None | Some("mysql") => (DatabaseDriver::MySql, 3306, "root"),
                        Some("pgsql") => (DatabaseDriver::Postgres, 5432, "postgres"),
                        Some(_) => return Err(err("DB_CONNECTION must be mysql or pgsql")),
                    };
                let username = get("DB_USERNAME", "app");
                let password = get("DB_PASSWORD", "");
                let tls = boolean(v, "DB_TLS", production)?;
                if production && (username == superuser || password.is_empty() || !tls) {
                    return Err(err(
                        "production requires a non-superuser database user, password and verified TLS",
                    ));
                }
                Some(DatabaseConfig {
                    driver,
                    host: get("DB_HOST", "127.0.0.1"),
                    port: number(v, "DB_PORT", default_port, 1, 65535)?,
                    database: name.clone(),
                    username,
                    password,
                    max_connections: number(v, "DB_MAX_CONNECTIONS", 10, 1, 100)?,
                    tls,
                    ca: v.get("DB_TLS_CA").cloned(),
                })
            }
            None if production => return Err(err("DB_DATABASE is required in production")),
            None => None,
        };
        let mail = mail_config(v, production)?;
        let cache = cache_config(v, production, database.is_some())?;
        let realtime = realtime_config(v, &cache)?;
        let password_blocklist = v.get("PASSWORD_BLOCKLIST_FILE").cloned();
        if production && password_blocklist.is_none() {
            return Err(err("PASSWORD_BLOCKLIST_FILE is required in production"));
        }
        Ok(Self {
            production,
            host: get("HTTP_HOST", "127.0.0.1")
                .parse()
                .map_err(|_| err("invalid HTTP_HOST"))?,
            port: number(v, "HTTP_PORT", 3001, 1, 65535)?,
            database,
            jwt_secret: secret,
            jwt_previous_secret: previous,
            jwt_issuer: get("JWT_ISSUER", "backend"),
            jwt_audience: get("JWT_AUDIENCE", "backend-api"),
            encryption_key,
            previous_encryption_key,
            cors_origins,
            trusted_proxies,
            auth_rate_limit_max: number(v, "AUTH_RATE_LIMIT_MAX", 10, 1, 100)?,
            auth_rate_limit_window_seconds: number(
                v,
                "AUTH_RATE_LIMIT_WINDOW_SECONDS",
                60,
                10,
                3600,
            )?,
            run_migrations,
            mail,
            public_url,
            password_blocklist,
            hash_concurrency: number(v, "HASH_CONCURRENCY", 2, 1, 8)?,
            global_rate_limit_max: number(v, "GLOBAL_RATE_LIMIT_MAX", 600, 60, 60000)?,
            cache,
            realtime,
        })
    }
    pub fn http_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}
fn cache_config(
    v: &HashMap<String, String>,
    production: bool,
    has_database: bool,
) -> Result<CacheConfig, ConfigError> {
    let store = match v.get("CACHE_STORE").map(String::as_str) {
        Some("array") if !production => CacheStoreKind::Array,
        Some("array") => return Err(err("CACHE_STORE=array is not allowed in production")),
        Some("file") => CacheStoreKind::File,
        Some("database") => CacheStoreKind::Database,
        Some("redis") => CacheStoreKind::Redis,
        None if production => return Err(err("CACHE_STORE is required in production")),
        None => CacheStoreKind::File,
        Some(_) => return Err(err("CACHE_STORE must be array, file, database or redis")),
    };
    if store == CacheStoreKind::Database && !has_database {
        return Err(err("CACHE_STORE=database requires DB_DATABASE"));
    }
    let prefix = v.get("CACHE_PREFIX").cloned().unwrap_or_default();
    if prefix.len() > 64 || prefix.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(err("invalid CACHE_PREFIX"));
    }
    let path = v
        .get("CACHE_PATH")
        .cloned()
        .unwrap_or_else(|| "storage/cache".into());
    if store == CacheStoreKind::File && path.trim().is_empty() {
        return Err(err("CACHE_PATH must not be empty"));
    }
    let redis = if store == CacheStoreKind::Redis {
        let config = RedisConfig {
            host: v
                .get("REDIS_HOST")
                .cloned()
                .unwrap_or_else(|| "127.0.0.1".into()),
            port: number(v, "REDIS_PORT", 6379, 1, 65535)?,
            username: v.get("REDIS_USERNAME").cloned().unwrap_or_default(),
            password: v.get("REDIS_PASSWORD").cloned().unwrap_or_default(),
            database: number(v, "REDIS_DB", 0, 0, 15)?,
            tls: boolean(v, "REDIS_TLS", production)?,
        };
        if config.host.is_empty() {
            return Err(err("REDIS_HOST must not be empty"));
        }
        if production && (config.password.is_empty() || !config.tls) {
            return Err(err("production Redis requires a password and TLS"));
        }
        Some(config)
    } else {
        None
    };
    Ok(CacheConfig {
        store,
        prefix,
        path,
        redis,
    })
}
fn mail_config(v: &HashMap<String, String>, production: bool) -> Result<MailConfig, ConfigError> {
    if let Some(key) = [
        "SMTP_HOST",
        "SMTP_PORT",
        "SMTP_TLS",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_FROM",
    ]
    .into_iter()
    .find(|key| v.contains_key(*key))
    {
        return Err(err(&format!(
            "{key} was replaced by MAIL_* settings (MAIL_MAILER, MAIL_HOST, MAIL_PORT, MAIL_USERNAME, MAIL_PASSWORD, MAIL_ENCRYPTION, MAIL_FROM_ADDRESS)"
        )));
    }
    let driver = match v.get("MAIL_MAILER").map(String::as_str) {
        Some("smtp") => MailDriver::Smtp,
        Some("log" | "array") if production => {
            return Err(err("production requires MAIL_MAILER=smtp"));
        }
        Some("log") => MailDriver::Log,
        Some("array") => MailDriver::Array,
        None if production => return Err(err("MAIL_MAILER is required in production")),
        None => MailDriver::Log,
        Some(_) => return Err(err("MAIL_MAILER must be smtp, log or array")),
    };
    let get = |k: &str| v.get(k).cloned().unwrap_or_default();
    let smtp = if driver == MailDriver::Smtp {
        let encryption = match v.get("MAIL_ENCRYPTION").map(String::as_str) {
            None | Some("tls") => MailEncryption::Tls,
            Some("ssl") => MailEncryption::Ssl,
            Some("none") => MailEncryption::None,
            Some(_) => return Err(err("MAIL_ENCRYPTION must be tls, ssl or none")),
        };
        let default_port = match encryption {
            MailEncryption::Tls => 587,
            MailEncryption::Ssl => 465,
            MailEncryption::None => 25,
        };
        let config = SmtpConfig {
            host: get("MAIL_HOST"),
            port: number(v, "MAIL_PORT", default_port, 1, 65535)?,
            username: get("MAIL_USERNAME"),
            password: get("MAIL_PASSWORD"),
            encryption,
        };
        if config.host.is_empty() {
            return Err(err("MAIL_MAILER=smtp requires MAIL_HOST"));
        }
        if production
            && (config.encryption == MailEncryption::None
                || config.username.is_empty()
                || config.password.is_empty())
        {
            return Err(err(
                "production SMTP requires MAIL_ENCRYPTION=tls or ssl and credentials",
            ));
        }
        Some(config)
    } else {
        None
    };
    let from_address = match v.get("MAIL_FROM_ADDRESS").filter(|s| !s.is_empty()) {
        Some(address) => address.clone(),
        None if production => return Err(err("MAIL_FROM_ADDRESS is required in production")),
        None => "hello@example.test".into(),
    };
    if from_address.parse::<lettre::Address>().is_err() {
        return Err(err("invalid MAIL_FROM_ADDRESS"));
    }
    let from_name = get("MAIL_FROM_NAME");
    if from_name.len() > 128 || from_name.chars().any(char::is_control) {
        return Err(err("invalid MAIL_FROM_NAME"));
    }
    let views_path = v
        .get("MAIL_VIEWS_PATH")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "resources/views".into());
    Ok(MailConfig {
        driver,
        smtp,
        from_address,
        from_name,
        views_path,
    })
}
fn realtime_config(
    v: &HashMap<String, String>,
    cache: &CacheConfig,
) -> Result<RealtimeConfig, ConfigError> {
    let driver = match v.get("REALTIME_DRIVER").map(String::as_str) {
        None | Some("memory") => RealtimeDriver::Memory,
        Some("redis") => RealtimeDriver::Redis,
        Some(_) => return Err(err("REALTIME_DRIVER must be memory or redis")),
    };
    if driver == RealtimeDriver::Redis && cache.redis.is_none() {
        return Err(err("REALTIME_DRIVER=redis requires CACHE_STORE=redis"));
    }
    let max_connections = number(v, "WS_MAX_CONNECTIONS", 1000, 1, 100_000)?;
    let max_connections_per_user = number(v, "WS_MAX_CONNECTIONS_PER_USER", 5, 1, 100)?;
    if max_connections_per_user > max_connections {
        return Err(err(
            "WS_MAX_CONNECTIONS_PER_USER must not exceed WS_MAX_CONNECTIONS",
        ));
    }
    Ok(RealtimeConfig {
        driver,
        max_connections,
        max_connections_per_user,
        max_message_bytes: number(v, "WS_MAX_MESSAGE_BYTES", 16 * 1024, 128, 1024 * 1024)?,
        session_recheck_seconds: number(v, "WS_SESSION_RECHECK_SECONDS", 60, 5, 600)?,
        idle_timeout_seconds: number(v, "WS_IDLE_TIMEOUT_SECONDS", 120, 10, 3600)?,
    })
}
fn err(s: &str) -> ConfigError {
    ConfigError(s.to_owned())
}
fn number<T>(
    v: &HashMap<String, String>,
    key: &str,
    default: T,
    min: T,
    max: T,
) -> Result<T, ConfigError>
where
    T: FromStr + PartialOrd + Copy,
{
    let n = match v.get(key) {
        Some(s) => s.parse().map_err(|_| err(&format!("invalid {key}")))?,
        None => default,
    };
    if n < min || n > max {
        return Err(err(&format!("out of range {key}")));
    }
    Ok(n)
}
fn boolean(v: &HashMap<String, String>, key: &str, default: bool) -> Result<bool, ConfigError> {
    match v.get(key).map(String::as_str) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(err(&format!("{key} must be true or false"))),
    }
}
fn validate_url(s: &str, production: bool) -> Result<Url, ConfigError> {
    let u = Url::parse(s).map_err(|_| err("invalid URL"))?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || (production && u.scheme() != "https")
    {
        return Err(err(
            "URL must be an absolute HTTP(S) URL without credentials, query or fragment; production requires HTTPS",
        ));
    }
    Ok(u)
}
impl Default for AppConfig {
    fn default() -> Self {
        Self {
            production: false,
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 3001,
            database: None,
            jwt_secret: String::new(),
            jwt_previous_secret: None,
            jwt_issuer: "backend".into(),
            jwt_audience: "backend-api".into(),
            encryption_key: [0; 32],
            previous_encryption_key: None,
            cors_origins: vec![],
            trusted_proxies: vec![],
            auth_rate_limit_max: 10,
            auth_rate_limit_window_seconds: 60,
            run_migrations: false,
            mail: MailConfig::default(),
            public_url: "http://localhost:3000".into(),
            password_blocklist: None,
            hash_concurrency: 2,
            global_rate_limit_max: 600,
            cache: CacheConfig::default(),
            realtime: RealtimeConfig::default(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn values() -> HashMap<String, String> {
        HashMap::from([
            ("APP_ENV".into(), "local".into()),
            (
                "JWT_SECRET".into(),
                "test-key-with-at-least-thirty-two-random-bytes".into(),
            ),
            (
                "DATA_ENCRYPTION_KEY".into(),
                STANDARD.encode((0u8..32).collect::<Vec<_>>()),
            ),
        ])
    }
    #[test]
    fn rejects_missing_environment_and_secrets() {
        assert!(AppConfig::parse(&HashMap::new()).is_err());
        let mut v = values();
        v.insert("APP_ENV".into(), "prod".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn rejects_bad_numbers_and_origins() {
        let mut v = values();
        v.insert("HTTP_PORT".into(), "oops".into());
        assert!(AppConfig::parse(&v).is_err());
        v.remove("HTTP_PORT");
        v.insert("CORS_ORIGINS".into(), "https://example.com/path".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn local_configuration_is_valid() {
        assert!(AppConfig::parse(&values()).is_ok());
    }
    #[test]
    fn production_rejects_local_defaults() {
        let mut v = values();
        v.insert("APP_ENV".into(), "production".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn production_requires_each_transport_secret_and_migration_control() {
        let mut v = values();
        for (k, value) in [
            ("APP_ENV", "production"),
            ("PUBLIC_URL", "https://frontend.example"),
            ("DB_DATABASE", "app"),
            ("DB_USERNAME", "app_runtime"),
            ("DB_PASSWORD", "test-only-db-password"),
            ("MAIL_MAILER", "smtp"),
            ("MAIL_HOST", "smtp.example.com"),
            ("MAIL_USERNAME", "smtp-user"),
            ("MAIL_PASSWORD", "smtp-test-only-password"),
            ("MAIL_FROM_ADDRESS", "security@example.com"),
            ("PASSWORD_BLOCKLIST_FILE", "/run/security/passwords.sha256"),
            ("CACHE_STORE", "database"),
        ] {
            v.insert(k.into(), value.into());
        }
        assert!(AppConfig::parse(&v).is_ok());
        for (k, value) in [
            ("DB_USERNAME", "root"),
            ("DB_PASSWORD", ""),
            ("DB_TLS", "false"),
            ("MAIL_ENCRYPTION", "none"),
            ("MAIL_PASSWORD", ""),
            ("MAIL_MAILER", "log"),
            ("MAIL_FROM_ADDRESS", ""),
            ("RUN_MIGRATIONS", "true"),
            ("PUBLIC_URL", "http://frontend.example"),
            ("TRUSTED_PROXIES", "0.0.0.0/0"),
            ("AUTH_RATE_LIMIT_MAX", "0"),
            ("CACHE_STORE", "array"),
            ("CACHE_STORE", "redis"),
        ] {
            let mut invalid = v.clone();
            invalid.insert(k.into(), value.into());
            assert!(AppConfig::parse(&invalid).is_err(), "accepted unsafe {k}");
        }
    }
    #[test]
    fn realtime_defaults_to_memory_and_validates_limits() {
        let config = AppConfig::parse(&values()).unwrap();
        assert_eq!(config.realtime.driver, RealtimeDriver::Memory);
        assert_eq!(config.realtime.max_connections, 1000);
        for (k, value) in [
            ("REALTIME_DRIVER", "kafka"),
            ("REALTIME_DRIVER", "redis"),
            ("WS_MAX_CONNECTIONS", "0"),
            ("WS_MAX_MESSAGE_BYTES", "1"),
            ("WS_SESSION_RECHECK_SECONDS", "1"),
            ("WS_IDLE_TIMEOUT_SECONDS", "oops"),
        ] {
            let mut invalid = values();
            invalid.insert(k.into(), value.into());
            assert!(AppConfig::parse(&invalid).is_err(), "accepted {k}={value}");
        }
        let mut invalid = values();
        invalid.insert("WS_MAX_CONNECTIONS".into(), "2".into());
        invalid.insert("WS_MAX_CONNECTIONS_PER_USER".into(), "3".into());
        assert!(AppConfig::parse(&invalid).is_err());
        let mut redis = values();
        redis.insert("CACHE_STORE".into(), "redis".into());
        redis.insert("REALTIME_DRIVER".into(), "redis".into());
        assert_eq!(
            AppConfig::parse(&redis).unwrap().realtime.driver,
            RealtimeDriver::Redis
        );
    }
    #[test]
    fn cache_defaults_to_file_locally() {
        let config = AppConfig::parse(&values()).unwrap();
        assert_eq!(config.cache.store, CacheStoreKind::File);
        assert_eq!(config.cache.path, "storage/cache");
    }
    #[test]
    fn cache_rejects_unknown_driver_and_missing_database() {
        let mut v = values();
        v.insert("CACHE_STORE".into(), "memcached".into());
        assert!(AppConfig::parse(&v).is_err());
        v.insert("CACHE_STORE".into(), "database".into());
        assert!(AppConfig::parse(&v).is_err());
        v.insert("DB_DATABASE".into(), "app".into());
        assert!(AppConfig::parse(&v).is_ok());
    }
    #[test]
    fn cache_redis_reads_connection_settings() {
        let mut v = values();
        v.insert("CACHE_STORE".into(), "redis".into());
        v.insert("REDIS_PORT".into(), "6380".into());
        v.insert("REDIS_DB".into(), "2".into());
        let config = AppConfig::parse(&v).unwrap();
        let redis = config.cache.redis.unwrap();
        assert_eq!((redis.port, redis.database, redis.tls), (6380, 2, false));
        v.insert("REDIS_DB".into(), "99".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn database_driver_defaults_to_mysql_and_accepts_pgsql() {
        let mut v = values();
        v.insert("DB_DATABASE".into(), "app".into());
        let config = AppConfig::parse(&v).unwrap().database.unwrap();
        assert_eq!((config.driver, config.port), (DatabaseDriver::MySql, 3306));
        v.insert("DB_CONNECTION".into(), "pgsql".into());
        let config = AppConfig::parse(&v).unwrap().database.unwrap();
        assert_eq!(
            (config.driver, config.port),
            (DatabaseDriver::Postgres, 5432)
        );
        v.insert("DB_CONNECTION".into(), "sqlite".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn production_rejects_the_postgres_superuser() {
        let mut v = values();
        for (k, value) in [
            ("APP_ENV", "production"),
            ("PUBLIC_URL", "https://frontend.example"),
            ("DB_CONNECTION", "pgsql"),
            ("DB_DATABASE", "app"),
            ("DB_USERNAME", "app_runtime"),
            ("DB_PASSWORD", "test-only-db-password"),
            ("MAIL_MAILER", "smtp"),
            ("MAIL_HOST", "smtp.example.com"),
            ("MAIL_USERNAME", "smtp-user"),
            ("MAIL_PASSWORD", "smtp-test-only-password"),
            ("MAIL_FROM_ADDRESS", "security@example.com"),
            ("PASSWORD_BLOCKLIST_FILE", "/run/security/passwords.sha256"),
            ("CACHE_STORE", "database"),
        ] {
            v.insert(k.into(), value.into());
        }
        assert!(AppConfig::parse(&v).is_ok());
        v.insert("DB_USERNAME".into(), "postgres".into());
        assert!(AppConfig::parse(&v).is_err());
    }
    #[test]
    fn mail_defaults_to_log_locally() {
        let config = AppConfig::parse(&values()).unwrap();
        assert_eq!(config.mail.driver, MailDriver::Log);
        assert!(config.mail.smtp.is_none());
        assert_eq!(config.mail.from(), "hello@example.test");
        assert_eq!(config.mail.views_path, "resources/views");
    }
    #[test]
    fn mail_smtp_reads_laravel_style_settings() {
        let mut v = values();
        for (k, value) in [
            ("MAIL_MAILER", "smtp"),
            ("MAIL_HOST", "mailpit"),
            ("MAIL_ENCRYPTION", "ssl"),
            ("MAIL_FROM_ADDRESS", "no-reply@example.com"),
            ("MAIL_FROM_NAME", "Example App"),
        ] {
            v.insert(k.into(), value.into());
        }
        let config = AppConfig::parse(&v).unwrap().mail;
        let smtp = config.smtp.clone().unwrap();
        assert_eq!((smtp.port, smtp.encryption), (465, MailEncryption::Ssl));
        assert_eq!(config.from(), "\"Example App\" <no-reply@example.com>");
        v.insert("MAIL_ENCRYPTION".into(), "none".into());
        v.insert("MAIL_PORT".into(), "1025".into());
        let smtp = AppConfig::parse(&v).unwrap().mail.smtp.unwrap();
        assert_eq!((smtp.port, smtp.encryption), (1025, MailEncryption::None));
    }
    #[test]
    fn mail_rejects_invalid_settings_and_legacy_names() {
        for (k, value) in [
            ("MAIL_MAILER", "sendgrid"),
            ("MAIL_ENCRYPTION", "starttls"),
            ("MAIL_FROM_ADDRESS", "not-an-address"),
            ("MAIL_FROM_NAME", "line\nbreak"),
            ("SMTP_HOST", "mailpit"),
        ] {
            let mut invalid = values();
            invalid.insert("MAIL_MAILER".into(), "smtp".into());
            invalid.insert("MAIL_HOST".into(), "mailpit".into());
            invalid.insert(k.into(), value.into());
            assert!(AppConfig::parse(&invalid).is_err(), "accepted {k}={value}");
        }
        let mut missing_host = values();
        missing_host.insert("MAIL_MAILER".into(), "smtp".into());
        assert!(AppConfig::parse(&missing_host).is_err());
    }
}
