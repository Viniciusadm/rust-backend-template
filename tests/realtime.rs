use {{crate_name}}::{
    api::{self, state::AppState},
    application::{
        auth::{LoginCommand, RegisterCommand, SecurityRepository},
        realtime::RealtimeMessage,
    },
    config::{AppConfig, CacheStoreKind, RealtimeDriver, RedisConfig},
    database::{migrations::migrate, now},
    infrastructure::{
        auth::{Argon2PasswordHasher, JwtTokenService, load_password_policy},
        crypto::Vault,
        entities::users,
        realtime::{self, RealtimeHub},
        repositories::users::SqlUserRepository,
    },
};

use futures_util::{SinkExt, StreamExt};
use sea_orm::{ColumnTrait, Database, EntityTrait, QueryFilter, sea_query::Expr};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{
        self, Message,
        client::IntoClientRequest,
        http::{HeaderValue, StatusCode},
    },
};

const SECRET: &str = "realtime-test-secret-at-least-thirty-two-bytes";
const PASSWORD: &str = "a unique strong testing password 72!";
const ORIGIN: &str = "https://app.example";

fn config() -> AppConfig {
    AppConfig {
        jwt_secret: SECRET.into(),
        encryption_key: [7; 32],
        cors_origins: vec![ORIGIN.into()],
        auth_rate_limit_max: 100,
        ..Default::default()
    }
}

async fn spawn(state: AppState) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = api::router(state.clone(), &state.config.cors_origins);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

async fn handshake_status(addr: SocketAddr, query: &str, origin: &str) -> StatusCode {
    let mut request = format!("ws://{addr}/api/v1/ws{query}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", HeaderValue::from_str(origin).unwrap());
    match connect_async(request).await {
        Err(tungstenite::Error::Http(response)) => response.status(),
        Ok(_) => StatusCode::SWITCHING_PROTOCOLS,
        Err(error) => panic!("unexpected handshake error: {error}"),
    }
}

#[tokio::test]
async fn handshake_requires_a_valid_ticket_and_an_allowed_origin() {
    let addr = spawn(AppState::configured(None, config()).unwrap()).await;
    assert_eq!(
        handshake_status(addr, "", ORIGIN).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        handshake_status(addr, "?ticket=forged", ORIGIN).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        handshake_status(
            addr,
            "?ticket=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ORIGIN
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        handshake_status(addr, "", "https://evil.example").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn ticket_endpoint_requires_a_bearer_token() {
    let addr = spawn(AppState::configured(None, config()).unwrap()).await;
    let status = raw_post(addr, "/api/v1/ws/ticket", None).await;
    assert_eq!(status.0, 401);
}

async fn raw_post(addr: SocketAddr, path: &str, bearer: Option<&str>) -> (u16, Value) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let status = text[9..12].parse().unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default();
    let body = body
        .find('{')
        .and_then(|start| body.rfind('}').map(|end| &body[start..=end]))
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or(Value::Null);
    (status, body)
}

async fn next_json<S>(socket: &mut S) -> Value
where
    S: StreamExt<Item = Result<Message, tungstenite::Error>> + Unpin,
{
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("timed out waiting for a message")
            .expect("socket closed")
            .unwrap();
        match message {
            Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("unexpected message: {other:?}"),
        }
    }
}

#[tokio::test]
#[ignore = "requires a disposable MySQL 8 or PostgreSQL database"]
async fn authenticated_socket_exchanges_messages_and_closes_on_revocation() {
    let db = Database::connect(
        std::env::var("TEST_DATABASE_URL").expect("set TEST_DATABASE_URL to a disposable database"),
    )
    .await
    .unwrap();
    migrate(&db).await.unwrap();
    let vault = Vault::new(&[7; 32]);
    let repo = SqlUserRepository::new(db.clone(), vault.clone());
    let auth = {{crate_name}}::application::auth::AuthUseCases::new(
        repo.clone(),
        Argon2PasswordHasher::new(2).unwrap(),
        JwtTokenService::new(SECRET),
        vault,
        load_password_policy(None).unwrap(),
        "backend".into(),
    );
    let email = format!("{}@example.com", uuid::Uuid::new_v4());
    auth.register(RegisterCommand {
        display_name: "Realtime User".into(),
        email: email.clone(),
        password: PASSWORD.into(),
    })
    .await
    .unwrap();
    users::Entity::update_many()
        .col_expr(users::Column::EmailVerifiedAt, Expr::value(now()))
        .filter(users::Column::Email.eq(&email))
        .exec(&db)
        .await
        .unwrap();
    let session = auth
        .login(LoginCommand {
            email: email.clone(),
            password: PASSWORD.into(),
            mfa_code: None,
        })
        .await
        .unwrap();
    let mut config = config();
    config.realtime.session_recheck_seconds = 5;
    config.realtime.max_connections_per_user = 1;
    let state = AppState::configured(Some(db.clone()), config).unwrap();
    let publisher = state.publisher.clone();
    let addr = spawn(state).await;

    let (status, body) = raw_post(addr, "/api/v1/ws/ticket", Some(&session.access_token)).await;
    assert_eq!(status, 200);
    let ticket = body["ticket"].as_str().unwrap().to_owned();
    let query = format!("?ticket={ticket}");
    let mut request = format!("ws://{addr}/api/v1/ws{query}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", HeaderValue::from_static(ORIGIN));
    let (mut socket, _) = connect_async(request).await.unwrap();
    assert_eq!(
        handshake_status(addr, &query, ORIGIN).await,
        StatusCode::UNAUTHORIZED
    );

    let (_, body) = raw_post(addr, "/api/v1/ws/ticket", Some(&session.access_token)).await;
    let second = format!("?ticket={}", body["ticket"].as_str().unwrap());
    assert_eq!(
        handshake_status(addr, &second, ORIGIN).await,
        StatusCode::TOO_MANY_REQUESTS
    );

    socket
        .send(Message::text(r#"{"type":"ping"}"#))
        .await
        .unwrap();
    assert_eq!(
        next_json(&mut socket).await,
        json!({"type": "pong", "payload": null})
    );
    socket
        .send(Message::text(r#"{"type":"echo","payload":{"n":1}}"#))
        .await
        .unwrap();
    assert_eq!(
        next_json(&mut socket).await,
        json!({"type": "echo", "payload": {"n": 1}})
    );

    let user_id = users::Entity::find()
        .filter(users::Column::Email.eq(&email))
        .one(&db)
        .await
        .unwrap()
        .unwrap()
        .id;
    publisher
        .publish(
            &user_id,
            RealtimeMessage::new("notice", json!({"hello": "world"})),
        )
        .await
        .unwrap();
    assert_eq!(
        next_json(&mut socket).await,
        json!({"type": "notice", "payload": {"hello": "world"}})
    );

    repo.revoke_sessions(&user_id, None).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
                Some(Ok(_)) => continue,
                _ => return None,
            }
        }
    })
    .await
    .expect("socket was not closed after revocation");
    assert_eq!(closed, Some(1008));
}

#[tokio::test]
#[ignore = "requires TEST_REDIS_PORT pointing to a disposable Redis on 127.0.0.1"]
async fn redis_driver_fans_messages_out_across_instances() {
    let port = std::env::var("TEST_REDIS_PORT")
        .expect("set TEST_REDIS_PORT to a disposable Redis")
        .parse()
        .unwrap();
    let mut config = config();
    config.cache.store = CacheStoreKind::Redis;
    config.cache.prefix = format!("realtime_{}_", uuid::Uuid::new_v4().simple());
    config.cache.redis = Some(RedisConfig {
        host: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: String::new(),
        database: 0,
        tls: false,
    });
    config.realtime.driver = RealtimeDriver::Redis;
    let receiving = RealtimeHub::new(10, 2);
    let _receiver_publisher = realtime::connect(&config, receiving.clone()).await.unwrap();
    let sending = RealtimeHub::new(10, 2);
    let publisher = realtime::connect(&config, sending.clone()).await.unwrap();
    let (_guard, mut inbox) = receiving.register("user-a").unwrap();
    let message = RealtimeMessage::new("notice", json!({"from": "other instance"}));
    let received = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            publisher.publish("user-a", message.clone()).await.unwrap();
            if let Ok(Some(received)) =
                tokio::time::timeout(Duration::from_millis(200), inbox.recv()).await
            {
                return received;
            }
        }
    })
    .await
    .expect("message was not fanned out through Redis");
    assert_eq!(received, message);
    receiving.shutdown();
    sending.shutdown();
}
