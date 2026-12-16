use crate::{
    api::{
        dto::realtime::{ClientMessage, ConnectQuery, TicketResponse},
        extractors::AuthenticatedUser,
        rate_limit::limit_requests,
        state::AppState,
    },
    application::{
        auth::{Principal, SecurityRepository},
        realtime::RealtimeMessage,
    },
    errors::AppError,
    infrastructure::realtime::{
        ConnectionGuard, RealtimeHub,
        tickets::{self, TICKET_TTL, TicketClaims},
    },
};
use axum::{
    Json, Router,
    extract::{
        Query, State,
        ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade, close_code},
    },
    middleware::from_fn_with_state,
    response::Response,
    routing::{get, post},
};
use std::time::Duration;
use tokio::{
    sync::mpsc,
    time::{Instant, MissedTickBehavior, interval_at},
};
use tracing::Instrument;

const MESSAGE_WINDOW: Duration = Duration::from_secs(10);
const MESSAGES_PER_WINDOW: u32 = 50;

pub fn router(state: &AppState) -> Router<AppState> {
    Router::new()
        .route("/ws/ticket", post(ticket))
        .route("/ws", get(connect))
        .route_layer(from_fn_with_state(state.clone(), limit_requests))
}

async fn ticket(
    State(s): State<AppState>,
    auth: AuthenticatedUser,
) -> Result<Json<TicketResponse>, AppError> {
    let ticket = tickets::issue(
        &s.cache,
        &TicketClaims {
            user_id: auth.0.user_id,
            session_id: auth.0.session_id,
        },
    )
    .await?;
    Ok(Json(TicketResponse {
        ticket,
        expires_in: TICKET_TTL.as_secs(),
    }))
}

async fn connect(
    State(s): State<AppState>,
    Query(query): Query<ConnectQuery>,
    upgrade: WebSocketUpgrade,
) -> Result<Response, AppError> {
    let ticket = query
        .ticket
        .ok_or_else(|| AppError::Unauthorized("invalid credentials".into()))?;
    let claims = tickets::redeem(&s.cache, &ticket).await?;
    let principal = s
        .user_repository()?
        .authenticate_session(&claims.user_id, &claims.session_id)
        .await?
        .ok_or_else(|| AppError::Unauthorized("invalid credentials".into()))?;
    let (guard, outgoing) = s.realtime.register(&principal.user_id)?;
    let limit = s.config.realtime.max_message_bytes;
    Ok(upgrade
        .max_message_size(limit)
        .max_frame_size(limit)
        .on_upgrade(move |socket| {
            let span = tracing::info_span!(
                "ws.connection",
                user_id = %principal.user_id,
                connection = guard.id()
            );
            serve(s, principal, guard, outgoing, socket).instrument(span)
        }))
}

async fn serve(
    state: AppState,
    principal: Principal,
    guard: ConnectionGuard,
    mut outgoing: mpsc::Receiver<RealtimeMessage>,
    mut socket: WebSocket,
) {
    tracing::info!(event = "ws.opened");
    let config = &state.config.realtime;
    let idle = Duration::from_secs(config.idle_timeout_seconds);
    let recheck_every = Duration::from_secs(config.session_recheck_seconds);
    let heartbeat_every = idle / 3;
    let mut recheck = interval_at(Instant::now() + recheck_every, recheck_every);
    let mut heartbeat = interval_at(Instant::now() + heartbeat_every, heartbeat_every);
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut shutdown = state.realtime.subscribe_shutdown();
    let mut last_seen = Instant::now();
    let mut window_start = Instant::now();
    let mut window_count = 0u32;
    let close = loop {
        tokio::select! {
            _ = RealtimeHub::stopped(&mut shutdown) => {
                break Some((close_code::AWAY, "server shutting down"));
            }
            message = outgoing.recv() => {
                let Some(message) = message else {
                    break Some((close_code::AWAY, "connection replaced"));
                };
                if send(&mut socket, &message).await.is_err() {
                    break None;
                }
            }
            incoming = socket.recv() => {
                let Some(Ok(incoming)) = incoming else {
                    break None;
                };
                last_seen = Instant::now();
                if window_start.elapsed() >= MESSAGE_WINDOW {
                    window_start = Instant::now();
                    window_count = 0;
                }
                window_count += 1;
                if window_count > MESSAGES_PER_WINDOW {
                    break Some((close_code::POLICY, "message rate exceeded"));
                }
                match incoming {
                    Message::Text(text) => {
                        let Ok(request) = serde_json::from_str::<ClientMessage>(text.as_str()) else {
                            break Some((close_code::UNSUPPORTED, "unsupported message"));
                        };
                        if send(&mut socket, &reply(request)).await.is_err() {
                            break None;
                        }
                    }
                    Message::Binary(_) => {
                        break Some((close_code::UNSUPPORTED, "binary messages are not supported"));
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => break None,
                }
            }
            _ = recheck.tick() => {
                match state.user_repository() {
                    Ok(repository) => match repository
                        .authenticate_session(&principal.user_id, &principal.session_id)
                        .await
                    {
                        Ok(Some(_)) => {}
                        Ok(None) => break Some((close_code::POLICY, "session expired")),
                        Err(error) => {
                            tracing::warn!(event = "ws.session_check_failed", error = %error);
                        }
                    },
                    Err(_) => break Some((close_code::ERROR, "session check unavailable")),
                }
            }
            _ = heartbeat.tick() => {
                if last_seen.elapsed() >= idle {
                    break Some((close_code::AWAY, "idle timeout"));
                }
                if socket.send(Message::Ping(Default::default())).await.is_err() {
                    break None;
                }
            }
        }
    };
    if let Some((code, reason)) = close {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code,
                reason: Utf8Bytes::from_static(reason),
            })))
            .await;
    }
    drop(guard);
    tracing::info!(event = "ws.closed", code = close.map(|(code, _)| code));
}

fn reply(request: ClientMessage) -> RealtimeMessage {
    match request {
        ClientMessage::Ping => RealtimeMessage::new("pong", serde_json::Value::Null),
        ClientMessage::Echo { payload } => RealtimeMessage::new("echo", payload),
    }
}

async fn send(socket: &mut WebSocket, message: &RealtimeMessage) -> Result<(), axum::Error> {
    let text = serde_json::to_string(message).map_err(axum::Error::new)?;
    socket.send(Message::Text(text.into())).await
}
