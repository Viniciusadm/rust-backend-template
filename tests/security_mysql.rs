//! Run only against a disposable MySQL 8 database: TEST_DATABASE_URL=... cargo test --test security_mysql -- --ignored
use {{crate_name}}::{
    api::{self, rate_limit::RateLimiter, state::AppState},
    application::auth::*,
    errors::AppError,
    infrastructure::{
        auth::{Argon2PasswordHasher, JwtTokenService, PasswordPolicy},
        crypto::{Vault, random_token, token_hash},
        repositories::mysql_users::MySqlUserRepository,
    },
};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};

use sqlx::{MySqlPool, Row};
use std::time::Duration;
use tower::ServiceExt;
const SECRET: &str = "mysql-test-secret-at-least-thirty-two-bytes";
const PASSWORD: &str = "a unique strong testing password 72!";
async fn fixture() -> (
    MySqlPool,
    MySqlUserRepository,
    AuthUseCases<MySqlUserRepository, Argon2PasswordHasher, JwtTokenService>,
) {
    let url =
        std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL to a disposable database");
    let pool = MySqlPool::connect(&url).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let vault = Vault::new(&[7; 32]);
    let repo = MySqlUserRepository::new(pool.clone(), vault.clone());
    let auth = AuthUseCases::new(
        repo.clone(),
        Argon2PasswordHasher::new(2).unwrap(),
        JwtTokenService::new(SECRET),
        vault,
        PasswordPolicy::load(None).unwrap(),
        "backend".into(),
    );
    (pool, repo, auth)
}
async fn isolated_fixture() -> (
    MySqlPool,
    MySqlPool,
    MySqlUserRepository,
    AuthUseCases<MySqlUserRepository, Argon2PasswordHasher, JwtTokenService>,
    String,
) {
    use std::str::FromStr;
    let (root, _, _) = fixture().await;
    let schema = format!("security_mail_{}", uuid::Uuid::new_v4().simple());
    // Audited test-only identifier: fixed prefix plus a generated hexadecimal UUID.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE `{schema}`")))
        .execute(&root)
        .await
        .unwrap();
    let options =
        sqlx::mysql::MySqlConnectOptions::from_str(&std::env::var("TEST_DATABASE_URL").unwrap())
            .unwrap()
            .database(&schema);
    let pool = MySqlPool::connect_with(options).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let vault = Vault::new(&[7; 32]);
    let repo = MySqlUserRepository::new(pool.clone(), vault.clone());
    let auth = AuthUseCases::new(
        repo.clone(),
        Argon2PasswordHasher::new(2).unwrap(),
        JwtTokenService::new(SECRET),
        vault,
        PasswordPolicy::load(None).unwrap(),
        "backend".into(),
    );
    (root, pool, repo, auth, schema)
}
async fn register(
    auth: &AuthUseCases<MySqlUserRepository, Argon2PasswordHasher, JwtTokenService>,
    pool: &MySqlPool,
) -> (String, String) {
    let email = format!("{}@example.com", uuid::Uuid::new_v4());
    auth.register(RegisterCommand {
        display_name: "Test User".into(),
        email: email.clone(),
        password: PASSWORD.into(),
    })
    .await
    .unwrap();
    let uid: String = sqlx::query("SELECT id FROM users WHERE email=?")
        .bind(&email)
        .fetch_one(pool)
        .await
        .unwrap()
        .get("id");
    (uid, email)
}
fn login(email: &str) -> LoginCommand {
    LoginCommand {
        email: email.into(),
        password: PASSWORD.into(),
        mfa_code: None,
    }
}
async fn verify(pool: &MySqlPool, uid: &str) {
    sqlx::query("UPDATE users SET email_verified_at=UTC_TIMESTAMP(6) WHERE id=?")
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
}
#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn sessions_revoke_rotate_and_reject_inactive_accounts() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    assert!(matches!(
        auth.login(login(&email)).await,
        Err(AppError::Unauthorized(_))
    ));
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let identity = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    assert!(
        repo.authenticate_session(&uid, &identity.session_id)
            .await
            .unwrap()
            .is_some()
    );
    // Persisted credentials are hashes; no bearer token is stored.
    let hash: String = sqlx::query("SELECT token_hash FROM refresh_tokens WHERE session_id=?")
        .bind(&identity.session_id)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("token_hash");
    assert_eq!(hash, token_hash(&session.refresh_token));
    assert_ne!(hash, session.refresh_token);
    let refreshed = auth.refresh(&session.refresh_token).await.unwrap();
    assert!(auth.refresh(&session.refresh_token).await.is_err());
    assert!(auth.refresh(&refreshed.refresh_token).await.is_err());
    assert!(
        repo.authenticate_session(&uid, &identity.session_id)
            .await
            .unwrap()
            .is_none()
    );
    let a = auth.login(login(&email)).await.unwrap();
    let b = auth.login(login(&email)).await.unwrap();
    let a_id = JwtTokenService::new(SECRET)
        .verify_access_token(&a.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &a_id.session_id)
        .await
        .unwrap()
        .unwrap();
    auth.logout(&p, true).await.unwrap();
    assert!(auth.refresh(&b.refresh_token).await.is_err());
    let session = auth.login(login(&email)).await.unwrap();
    sqlx::query("UPDATE users SET is_active=FALSE WHERE id=?")
        .bind(&uid)
        .execute(&pool)
        .await
        .unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(auth.refresh(&session.refresh_token).await.is_err());
}
#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn concurrent_refresh_reuse_revokes_the_entire_session() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let (a, b) = tokio::join!(
        auth.refresh(&session.refresh_token),
        auth.refresh(&session.refresh_token)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let winner = a.or(b).ok().unwrap();
    assert!(auth.refresh(&winner.refresh_token).await.is_err());
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
}
#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn account_tokens_are_single_use_and_password_changes_revoke_sessions() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    let token = random_token().unwrap();
    sqlx::query("INSERT INTO account_tokens(token_hash,user_id,purpose,security_version,expires_at) VALUES(?,?,'verify',0,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 5 MINUTE))").bind(token_hash(&token)).bind(&uid).execute(&pool).await.unwrap();
    let (a, b) = tokio::join!(
        auth.consume_action(&token, "verify", None, None),
        auth.consume_action(&token, "verify", None, None)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &id.session_id)
        .await
        .unwrap()
        .unwrap();
    auth.change_password(&p, PASSWORD, "a different strong password 1983!", None)
        .await
        .unwrap();
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(auth.login(login(&email)).await.is_err());
    assert!(repo.find_by_email("' OR 1=1 --").await.unwrap().is_none());
}
#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn shared_limits_and_http_revocation_work_across_instances() {
    let (pool, repo, auth) = fixture().await;
    let key = random_token().unwrap();
    let l = RateLimiter::new(1, Duration::from_secs(60));
    l.check(Some(&pool), &key).await.unwrap();
    assert!(
        RateLimiter::new(1, Duration::from_secs(60))
            .check(Some(&pool), &key)
            .await
            .is_err()
    );
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let mut config = {{crate_name}}::config::AppConfig {
        jwt_secret: SECRET.into(),
        encryption_key: [7; 32],
        ..Default::default()
    };
    config.auth_rate_limit_max = 100;
    let state = AppState::configured(Some(pool), config).unwrap();
    let app = api::router(state, &[]);
    let request = || {
        let mut r = Request::get("/api/v1/auth/me")
            .header("authorization", format!("Bearer {}", session.access_token))
            .body(Body::empty())
            .unwrap();
        r.extensions_mut().insert(ConnectInfo(
            "192.0.2.51:1234".parse::<std::net::SocketAddr>().unwrap(),
        ));
        r
    };
    assert_eq!(
        app.clone().oneshot(request()).await.unwrap().status(),
        StatusCode::OK
    );
    repo.revoke_sessions(&uid, None).await.unwrap();
    assert_eq!(
        app.oneshot(request()).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}
#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn mfa_requires_confirmation_and_prevents_code_replay() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &id.session_id)
        .await
        .unwrap()
        .unwrap();
    let url = auth.begin_mfa(&p, PASSWORD).await.unwrap();
    let totp = totp_rs::TOTP::from_url(url).unwrap();
    let code = totp.generate_current().unwrap();
    let recovery = auth.confirm_mfa(&p, PASSWORD, &code).await.unwrap();
    assert_eq!(recovery.len(), 10);
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(auth.login(login(&email)).await.is_err());
    let mut command = login(&email);
    command.mfa_code = Some(code);
    assert!(auth.login(command).await.is_err());
    let mut command = login(&email);
    command.mfa_code = Some(recovery[0].clone());
    assert!(auth.login(command.clone()).await.is_ok());
    assert!(auth.login(command).await.is_err());
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn reset_tokens_expire_bind_purpose_and_require_existing_mfa() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let token = random_token().unwrap();
    sqlx::query("INSERT INTO account_tokens(token_hash,user_id,purpose,security_version,expires_at) VALUES(?,?,'reset',0,DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 1 SECOND))").bind(token_hash(&token)).bind(&uid).execute(&pool).await.unwrap();
    assert!(
        auth.consume_action(
            &token,
            "reset",
            Some("another unique long password 99!"),
            None
        )
        .await
        .is_err()
    );
    sqlx::query("UPDATE account_tokens SET expires_at=DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 5 MINUTE) WHERE token_hash=?").bind(token_hash(&token)).execute(&pool).await.unwrap();
    assert!(
        auth.consume_action(&token, "verify", None, None)
            .await
            .is_err()
    );
    auth.consume_action(
        &token,
        "reset",
        Some("another unique long password 99!"),
        None,
    )
    .await
    .unwrap();
    assert!(
        auth.consume_action(&token, "reset", Some(PASSWORD), None)
            .await
            .is_err()
    );
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
    let replacement = LoginCommand {
        email: email.clone(),
        password: "another unique long password 99!".into(),
        mfa_code: None,
    };
    let session = auth.login(replacement).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &id.session_id)
        .await
        .unwrap()
        .unwrap();
    let url = auth
        .begin_mfa(&p, "another unique long password 99!")
        .await
        .unwrap();
    let code = totp_rs::TOTP::from_url(url)
        .unwrap()
        .generate_current()
        .unwrap();
    let codes = auth
        .confirm_mfa(&p, "another unique long password 99!", &code)
        .await
        .unwrap();
    let version: i64 = sqlx::query("SELECT security_version FROM users WHERE id=?")
        .bind(&uid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("security_version");
    let token = random_token().unwrap();
    sqlx::query("INSERT INTO account_tokens(token_hash,user_id,purpose,security_version,expires_at) VALUES(?,?,'reset',?,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 5 MINUTE))").bind(token_hash(&token)).bind(&uid).bind(version).execute(&pool).await.unwrap();
    assert!(
        auth.consume_action(&token, "reset", Some(PASSWORD), None)
            .await
            .is_err()
    );
    auth.consume_action(&token, "reset", Some(PASSWORD), Some(&codes[0]))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn foreign_session_revocation_and_stale_security_versions_are_rejected() {
    let (pool, repo, auth) = fixture().await;
    let (a, email_a) = register(&auth, &pool).await;
    let (b, email_b) = register(&auth, &pool).await;
    verify(&pool, &a).await;
    verify(&pool, &b).await;
    let sa = auth.login(login(&email_a)).await.unwrap();
    let sb = auth.login(login(&email_b)).await.unwrap();
    let ia = JwtTokenService::new(SECRET)
        .verify_access_token(&sa.access_token)
        .unwrap();
    let ib = JwtTokenService::new(SECRET)
        .verify_access_token(&sb.access_token)
        .unwrap();
    repo.revoke_sessions(&a, Some(&ib.session_id))
        .await
        .unwrap();
    assert!(
        repo.authenticate_session(&b, &ib.session_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        repo.authenticate_session(&b, &ia.session_id)
            .await
            .unwrap()
            .is_none()
    );
    sqlx::query("UPDATE users SET security_version=security_version+1 WHERE id=?")
        .bind(&a)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        repo.authenticate_session(&a, &ia.session_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(auth.refresh(&sa.refresh_token).await.is_err());
    sqlx::query("UPDATE auth_sessions SET last_used_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 8 DAY) WHERE id=?").bind(&ib.session_id).execute(&pool).await.unwrap();
    assert!(auth.refresh(&sb.refresh_token).await.is_err());
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8"]
async fn email_change_requires_a_purpose_bound_link_and_revokes_sessions() {
    let (pool, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &id.session_id)
        .await
        .unwrap()
        .unwrap();
    let new_email = format!("{}@example.com", uuid::Uuid::new_v4());
    assert!(
        auth.change_email(&p, "incorrect", new_email.clone(), None)
            .await
            .is_err()
    );
    auth.change_email(&p, PASSWORD, new_email.clone(), None)
        .await
        .unwrap();
    let token = random_token().unwrap();
    sqlx::query("INSERT INTO account_tokens(token_hash,user_id,purpose,target_email,security_version,expires_at) VALUES(?,?,'change',?,0,DATE_ADD(UTC_TIMESTAMP(6),INTERVAL 5 MINUTE))").bind(token_hash(&token)).bind(&uid).bind(&new_email).execute(&pool).await.unwrap();
    auth.consume_action(&token, "change", None, None)
        .await
        .unwrap();
    assert!(repo.find_by_email(&email).await.unwrap().is_none());
    assert!(repo.find_by_email(&new_email).await.unwrap().is_some());
    assert!(
        repo.authenticate_session(&uid, &id.session_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8 and TEST_SMTP_PORT/TEST_MAILPIT_PORT"]
async fn mail_delivery_uses_encrypted_intents_and_real_smtp() {
    use {{crate_name}}::{
        config::SmtpConfig,
        infrastructure::mail::{Mailer, deliver_one},
    };
    let (root, pool, _repo, auth, schema) = isolated_fixture().await;
    let (uid, email) = register(&auth, &pool).await;
    let smtp_port = std::env::var("TEST_SMTP_PORT")
        .expect("TEST_SMTP_PORT")
        .parse()
        .unwrap();
    let http_port: u16 = std::env::var("TEST_MAILPIT_PORT")
        .expect("TEST_MAILPIT_PORT")
        .parse()
        .unwrap();
    let mailer = Mailer::new(&SmtpConfig {
        host: "127.0.0.1".into(),
        port: smtp_port,
        username: String::new(),
        password: String::new(),
        from: "security@example.test".into(),
        tls: false,
    })
    .unwrap();
    let vault = Vault::new(&[7; 32]);
    for _ in 0..300 {
        let count: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM account_tokens WHERE user_id=? AND purpose='verify'",
        )
        .bind(&uid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
        if count > 0 {
            break;
        }
        deliver_one(&pool, &vault, &mailer, "https://frontend.example")
            .await
            .unwrap();
    }
    assert!(repo_unverified(&pool, &uid).await);
    let email_for_http = email.clone();
    let message = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        fn get(port: u16, path: &str) -> serde_json::Value {
            let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            write!(
                socket,
                "GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).unwrap();
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
        }
        let results = get(
            http_port,
            &format!("/api/v1/search?query=to:{email_for_http}"),
        );
        let id = results["messages"][0]["ID"].as_str().unwrap();
        get(http_port, &format!("/api/v1/message/{id}"))
    })
    .await
    .unwrap();
    let text = message["Text"].as_str().unwrap();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(
        sqlx::query("SELECT token_hash FROM account_tokens WHERE user_id=? AND purpose='verify'")
            .bind(&uid)
            .fetch_one(&pool)
            .await
            .unwrap()
            .get::<String, _>("token_hash"),
        token_hash(token)
    );
    auth.consume_action(token, "verify", None, None)
        .await
        .unwrap();
    assert!(auth.login(login(&email)).await.is_ok());
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE `{schema}`")))
        .execute(&root)
        .await
        .unwrap();
}
async fn repo_unverified(pool: &MySqlPool, uid: &str) -> bool {
    sqlx::query("SELECT email_verified_at IS NULL AS unverified FROM users WHERE id=?")
        .bind(uid)
        .fetch_one(pool)
        .await
        .unwrap()
        .get("unverified")
}

#[tokio::test]
#[ignore = "requires disposable MySQL 8 with permission to create an isolated test schema"]
async fn data_key_rotation_rewraps_persisted_mfa_and_mail() {
    use std::str::FromStr;
    let (root, _, _) = fixture().await;
    let schema = format!("security_rotation_{}", uuid::Uuid::new_v4().simple());
    // Audited test-only identifier: fixed prefix followed by a generated hexadecimal UUID.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE `{schema}`")))
        .execute(&root)
        .await
        .unwrap();
    let options =
        sqlx::mysql::MySqlConnectOptions::from_str(&std::env::var("TEST_DATABASE_URL").unwrap())
            .unwrap()
            .database(&schema);
    let pool = MySqlPool::connect_with(options).await.unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let vault = Vault::new(&[7; 32]);
    let repo = MySqlUserRepository::new(pool.clone(), vault.clone());
    let auth = AuthUseCases::new(
        repo.clone(),
        Argon2PasswordHasher::new(2).unwrap(),
        JwtTokenService::new(SECRET),
        vault.clone(),
        PasswordPolicy::load(None).unwrap(),
        "backend".into(),
    );
    let (uid, email) = register(&auth, &pool).await;
    verify(&pool, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let p = repo
        .authenticate_session(&uid, &id.session_id)
        .await
        .unwrap()
        .unwrap();
    let url = auth.begin_mfa(&p, PASSWORD).await.unwrap();
    let code = totp_rs::TOTP::from_url(url)
        .unwrap()
        .generate_current()
        .unwrap();
    auth.confirm_mfa(&p, PASSWORD, &code).await.unwrap();
    let before: Vec<u8> = sqlx::query("SELECT mfa_secret FROM users WHERE id=?")
        .bind(&uid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("mfa_secret");
    let new = Vault::with_previous(&[8; 32], Some(&[7; 32]));
    {{crate_name}}::infrastructure::key_rotation::rewrap(&pool, &new)
        .await
        .unwrap();
    let after: Vec<u8> = sqlx::query("SELECT mfa_secret FROM users WHERE id=?")
        .bind(&uid)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("mfa_secret");
    let context = format!("mfa:{uid}");
    assert!(vault.open(&context, &after).is_err());
    assert_eq!(
        Vault::new(&[8; 32]).open(&context, &after).unwrap(),
        vault.open(&context, &before).unwrap()
    );
    let payload: Vec<u8> = sqlx::query("SELECT payload FROM mail_outbox LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("payload");
    assert!(vault.open("mail-outbox", &payload).is_err());
    assert!(Vault::new(&[8; 32]).open("mail-outbox", &payload).is_ok());
    // Re-running is safe, including records already encrypted with the new key.
    {{crate_name}}::infrastructure::key_rotation::rewrap(&pool, &new)
        .await
        .unwrap();
    pool.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE `{schema}`")))
        .execute(&root)
        .await
        .unwrap();
}
