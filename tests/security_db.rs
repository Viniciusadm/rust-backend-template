//! Run only against a disposable MySQL 8 or PostgreSQL database: TEST_DATABASE_URL=mysql://... or postgres://... cargo test --test security_db -- --ignored
use {{crate_name}}::{
    api::{self, rate_limit::RateLimiter, state::AppState},
    application::auth::*,
    database::{migrations::migrate, now},
    errors::AppError,
    infrastructure::{
        auth::{Argon2PasswordHasher, JwtTokenService, load_password_policy},
        crypto::{Vault, random_token, token_hash},
        entities::{account_tokens, auth_sessions, mail_outbox, refresh_tokens, users},
        repositories::users::SqlUserRepository,
    },
};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
};

use sea_orm::{
    ActiveValue::Set,
    ColumnTrait, ConnectionTrait, Database, DatabaseConnection, EntityTrait, PaginatorTrait,
    QueryFilter,
    sea_query::{Expr, ExprTrait},
};
use std::time::Duration;
use tower::ServiceExt;
const SECRET: &str = "mysql-test-secret-at-least-thirty-two-bytes";
const PASSWORD: &str = "a unique strong testing password 72!";
type Auth = AuthUseCases<SqlUserRepository, Argon2PasswordHasher, JwtTokenService>;
fn database_url() -> String {
    std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL to a disposable database")
}
fn use_cases(db: &DatabaseConnection, vault: Vault) -> (SqlUserRepository, Auth) {
    let repo = SqlUserRepository::new(db.clone(), vault.clone());
    let auth = AuthUseCases::new(
        repo.clone(),
        Argon2PasswordHasher::new(2).unwrap(),
        JwtTokenService::new(SECRET),
        vault,
        load_password_policy(None).unwrap(),
        "backend".into(),
    );
    (repo, auth)
}
async fn fixture() -> (DatabaseConnection, SqlUserRepository, Auth) {
    let db = Database::connect(database_url()).await.unwrap();
    migrate(&db).await.unwrap();
    let (repo, auth) = use_cases(&db, Vault::new(&[7; 32]));
    (db, repo, auth)
}
async fn create_schema(prefix: &str) -> (DatabaseConnection, DatabaseConnection, String) {
    let (root, _, _) = fixture().await;
    let schema = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
    // Audited test-only identifier: fixed prefix plus a generated hexadecimal UUID.
    root.execute_unprepared(&format!("CREATE DATABASE {schema}"))
        .await
        .unwrap();
    let mut url = url::Url::parse(&database_url()).unwrap();
    url.set_path(&schema);
    let db = Database::connect(url.as_str()).await.unwrap();
    migrate(&db).await.unwrap();
    (root, db, schema)
}
async fn drop_schema(root: DatabaseConnection, db: DatabaseConnection, schema: &str) {
    db.close().await.unwrap();
    root.execute_unprepared(&format!("DROP DATABASE {schema}"))
        .await
        .unwrap();
}
async fn isolated_fixture() -> (
    DatabaseConnection,
    DatabaseConnection,
    SqlUserRepository,
    Auth,
    String,
) {
    let (root, db, schema) = create_schema("security_mail").await;
    let (repo, auth) = use_cases(&db, Vault::new(&[7; 32]));
    (root, db, repo, auth, schema)
}
async fn register(auth: &Auth, db: &DatabaseConnection) -> (String, String) {
    let email = format!("{}@example.com", uuid::Uuid::new_v4());
    auth.register(RegisterCommand {
        display_name: "Test User".into(),
        email: email.clone(),
        password: PASSWORD.into(),
    })
    .await
    .unwrap();
    (user_by_email(db, &email).await.id, email)
}
async fn user(db: &DatabaseConnection, uid: &str) -> users::Model {
    users::Entity::find_by_id(uid)
        .one(db)
        .await
        .unwrap()
        .unwrap()
}
async fn user_by_email(db: &DatabaseConnection, email: &str) -> users::Model {
    users::Entity::find()
        .filter(users::Column::Email.eq(email))
        .one(db)
        .await
        .unwrap()
        .unwrap()
}
fn login(email: &str) -> LoginCommand {
    LoginCommand {
        email: email.into(),
        password: PASSWORD.into(),
        mfa_code: None,
    }
}
async fn verify(db: &DatabaseConnection, uid: &str) {
    users::Entity::update_many()
        .col_expr(users::Column::EmailVerifiedAt, Expr::value(now()))
        .filter(users::Column::Id.eq(uid))
        .exec(db)
        .await
        .unwrap();
}
async fn insert_token(
    db: &DatabaseConnection,
    token: &str,
    uid: &str,
    purpose: &str,
    target_email: Option<&str>,
    security_version: i64,
    expires_in: time::Duration,
) {
    account_tokens::Entity::insert(account_tokens::ActiveModel {
        token_hash: Set(token_hash(token)),
        user_id: Set(uid.into()),
        purpose: Set(purpose.into()),
        target_email: Set(target_email.map(Into::into)),
        security_version: Set(security_version),
        expires_at: Set(now() + expires_in),
    })
    .exec_without_returning(db)
    .await
    .unwrap();
}
#[tokio::test]
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn sessions_revoke_rotate_and_reject_inactive_accounts() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    assert!(matches!(
        auth.login(login(&email)).await,
        Err(AppError::Unauthorized(_))
    ));
    verify(&db, &uid).await;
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
    let hash = refresh_tokens::Entity::find()
        .filter(refresh_tokens::Column::SessionId.eq(&identity.session_id))
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .token_hash;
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
    users::Entity::update_many()
        .col_expr(users::Column::IsActive, Expr::value(false))
        .filter(users::Column::Id.eq(&uid))
        .exec(&db)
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn concurrent_refresh_reuse_revokes_the_entire_session() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn account_tokens_are_single_use_and_password_changes_revoke_sessions() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    let token = random_token().unwrap();
    insert_token(
        &db,
        &token,
        &uid,
        "verify",
        None,
        0,
        time::Duration::minutes(5),
    )
    .await;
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn shared_limits_and_http_revocation_work_across_instances() {
    let (db, repo, auth) = fixture().await;
    let key = random_token().unwrap();
    let l = RateLimiter::new(1, Duration::from_secs(60));
    l.check(Some(&db), &key).await.unwrap();
    assert!(
        RateLimiter::new(1, Duration::from_secs(60))
            .check(Some(&db), &key)
            .await
            .is_err()
    );
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let mut config = {{crate_name}}::config::AppConfig {
        jwt_secret: SECRET.into(),
        encryption_key: [7; 32],
        ..Default::default()
    };
    config.auth_rate_limit_max = 100;
    let state = AppState::configured(Some(db), config).unwrap();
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn mfa_requires_confirmation_and_prevents_code_replay() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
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
    let totp = totp_rs::Totp::from_url(url).unwrap();
    let code = totp.generate_current().to_string();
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn reset_tokens_expire_bind_purpose_and_require_existing_mfa() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
    let session = auth.login(login(&email)).await.unwrap();
    let id = JwtTokenService::new(SECRET)
        .verify_access_token(&session.access_token)
        .unwrap();
    let token = random_token().unwrap();
    insert_token(
        &db,
        &token,
        &uid,
        "reset",
        None,
        0,
        time::Duration::seconds(-1),
    )
    .await;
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
    account_tokens::Entity::update_many()
        .col_expr(
            account_tokens::Column::ExpiresAt,
            Expr::value(now() + time::Duration::minutes(5)),
        )
        .filter(account_tokens::Column::TokenHash.eq(token_hash(&token)))
        .exec(&db)
        .await
        .unwrap();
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
    let code = totp_rs::Totp::from_url(url)
        .unwrap()
        .generate_current()
        .to_string();
    let codes = auth
        .confirm_mfa(&p, "another unique long password 99!", &code)
        .await
        .unwrap();
    let version = user(&db, &uid).await.security_version;
    let token = random_token().unwrap();
    insert_token(
        &db,
        &token,
        &uid,
        "reset",
        None,
        version,
        time::Duration::minutes(5),
    )
    .await;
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn foreign_session_revocation_and_stale_security_versions_are_rejected() {
    let (db, repo, auth) = fixture().await;
    let (a, email_a) = register(&auth, &db).await;
    let (b, email_b) = register(&auth, &db).await;
    verify(&db, &a).await;
    verify(&db, &b).await;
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
    users::Entity::update_many()
        .col_expr(
            users::Column::SecurityVersion,
            Expr::col(users::Column::SecurityVersion).add(1),
        )
        .filter(users::Column::Id.eq(&a))
        .exec(&db)
        .await
        .unwrap();
    assert!(
        repo.authenticate_session(&a, &ia.session_id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(auth.refresh(&sa.refresh_token).await.is_err());
    auth_sessions::Entity::update_many()
        .col_expr(
            auth_sessions::Column::LastUsedAt,
            Expr::value(now() - time::Duration::days(8)),
        )
        .filter(auth_sessions::Column::Id.eq(&ib.session_id))
        .exec(&db)
        .await
        .unwrap();
    assert!(auth.refresh(&sb.refresh_token).await.is_err());
}

#[tokio::test]
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn email_change_requires_a_purpose_bound_link_and_revokes_sessions() {
    let (db, repo, auth) = fixture().await;
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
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
    insert_token(
        &db,
        &token,
        &uid,
        "change",
        Some(&new_email),
        0,
        time::Duration::minutes(5),
    )
    .await;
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
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database and TEST_SMTP_PORT/TEST_MAILPIT_PORT"]
async fn mail_delivery_uses_encrypted_intents_and_real_smtp() {
    use {{crate_name}}::{
        config::{MailConfig, MailDriver, MailEncryption, SmtpConfig},
        infrastructure::outbox::deliver_one,
        mail,
    };
    let (root, db, _repo, auth, schema) = isolated_fixture().await;
    let (uid, email) = register(&auth, &db).await;
    let smtp_port = std::env::var("TEST_SMTP_PORT")
        .expect("TEST_SMTP_PORT")
        .parse()
        .unwrap();
    let http_port: u16 = std::env::var("TEST_MAILPIT_PORT")
        .expect("TEST_MAILPIT_PORT")
        .parse()
        .unwrap();
    let mailer = mail::connect(
        &MailConfig {
            driver: MailDriver::Smtp,
            smtp: Some(SmtpConfig {
                host: "127.0.0.1".into(),
                port: smtp_port,
                username: String::new(),
                password: String::new(),
                encryption: MailEncryption::None,
            }),
            from_address: "security@example.test".into(),
            ..MailConfig::default()
        },
        Some((db.clone(), Vault::new(&[7; 32]))),
    )
    .unwrap();
    let vault = Vault::new(&[7; 32]);
    for _ in 0..300 {
        let count = account_tokens::Entity::find()
            .filter(account_tokens::Column::UserId.eq(&uid))
            .filter(account_tokens::Column::Purpose.eq("verify"))
            .count(&db)
            .await
            .unwrap();
        if count > 0 {
            break;
        }
        deliver_one(&db, &vault, &mailer, "https://frontend.example")
            .await
            .unwrap();
    }
    assert!(user(&db, &uid).await.email_verified_at.is_none());
    let message = mailpit_message(http_port, format!("to:{email}")).await;
    assert!(
        message["HTML"]
            .as_str()
            .unwrap()
            .contains("Verify your email address")
    );
    let text = message["Text"].as_str().unwrap();
    let token = text
        .split("#token=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(
        account_tokens::Entity::find()
            .filter(account_tokens::Column::UserId.eq(&uid))
            .filter(account_tokens::Column::Purpose.eq("verify"))
            .one(&db)
            .await
            .unwrap()
            .unwrap()
            .token_hash,
        token_hash(token)
    );
    auth.consume_action(token, "verify", None, None)
        .await
        .unwrap();
    assert!(auth.login(login(&email)).await.is_ok());
    #[derive(serde::Serialize)]
    struct WelcomeMail {
        name: String,
    }
    impl mail::Mailable for WelcomeMail {
        fn subject(&self) -> String {
            "Queued welcome".into()
        }
        fn view(&self) -> &str {
            "welcome"
        }
    }
    mailer
        .to(email.clone())
        .queue(&WelcomeMail { name: "Ada".into() })
        .await
        .unwrap();
    while deliver_one(&db, &vault, &mailer, "https://frontend.example")
        .await
        .unwrap()
    {}
    let queued = mailpit_message(http_port, format!("to:{email} subject:\"Queued welcome\"")).await;
    assert!(queued["HTML"].as_str().unwrap().contains("Welcome, Ada!"));
    assert!(queued["Text"].as_str().unwrap().contains("Welcome, Ada!"));
    drop_schema(root, db, &schema).await;
}

async fn mailpit_message(port: u16, query: String) -> serde_json::Value {
    tokio::task::spawn_blocking(move || {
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
        let query = url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>();
        let results = get(port, &format!("/api/v1/search?query={query}"));
        let id = results["messages"][0]["ID"].as_str().unwrap();
        get(port, &format!("/api/v1/message/{id}"))
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database with permission to create an isolated test schema"]
async fn data_key_rotation_rewraps_persisted_mfa_and_mail() {
    let (root, db, schema) = create_schema("security_rotation").await;
    let vault = Vault::new(&[7; 32]);
    let (repo, auth) = use_cases(&db, vault.clone());
    let (uid, email) = register(&auth, &db).await;
    verify(&db, &uid).await;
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
    let code = totp_rs::Totp::from_url(url)
        .unwrap()
        .generate_current()
        .to_string();
    auth.confirm_mfa(&p, PASSWORD, &code).await.unwrap();
    let before = user(&db, &uid).await.mfa_secret.unwrap();
    let new = Vault::with_previous(&[8; 32], Some(&[7; 32]));
    {{crate_name}}::infrastructure::key_rotation::rewrap(&db, &new)
        .await
        .unwrap();
    let after = user(&db, &uid).await.mfa_secret.unwrap();
    let context = format!("mfa:{uid}");
    assert!(vault.open(&context, &after).is_err());
    assert_eq!(
        Vault::new(&[8; 32]).open(&context, &after).unwrap(),
        vault.open(&context, &before).unwrap()
    );
    let payload = mail_outbox::Entity::find()
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .payload;
    assert!(vault.open("mail-outbox", &payload).is_err());
    assert!(Vault::new(&[8; 32]).open("mail-outbox", &payload).is_ok());
    // Re-running is safe, including records already encrypted with the new key.
    {{crate_name}}::infrastructure::key_rotation::rewrap(&db, &new)
        .await
        .unwrap();
    drop_schema(root, db, &schema).await;
}
