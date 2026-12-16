use super::RealtimeHub;
use crate::{
    application::realtime::{RealtimeMessage, RealtimePublisher},
    errors::AppError,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use redis::{AsyncCommands, aio::ConnectionManager};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::task::JoinHandle;

const MAX_ENVELOPE_BYTES: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Envelope {
    user_id: String,
    message: RealtimeMessage,
}

#[derive(Clone)]
pub struct RedisPublisher {
    connection: ConnectionManager,
    channel: String,
}

impl RedisPublisher {
    pub async fn connect(client: redis::Client, channel: String) -> Result<Self, AppError> {
        let connection = ConnectionManager::new(client).await.map_err(unavailable)?;
        Ok(Self {
            connection,
            channel,
        })
    }
}

#[async_trait]
impl RealtimePublisher for RedisPublisher {
    async fn publish(&self, user_id: &str, message: RealtimeMessage) -> Result<(), AppError> {
        let payload = serde_json::to_vec(&Envelope {
            user_id: user_id.to_owned(),
            message,
        })
        .map_err(|_| AppError::Internal("realtime serialization failed".into()))?;
        if payload.len() > MAX_ENVELOPE_BYTES {
            return Err(AppError::Validation("realtime message too large".into()));
        }
        let mut connection = self.connection.clone();
        let _: i64 = connection
            .publish(&self.channel, payload)
            .await
            .map_err(unavailable)?;
        Ok(())
    }
}

pub fn spawn_subscriber(
    client: redis::Client,
    channel: String,
    hub: RealtimeHub,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut shutdown = hub.subscribe_shutdown();
        let mut backoff = Duration::from_millis(250);
        loop {
            tokio::select! {
                _ = RealtimeHub::stopped(&mut shutdown) => return,
                result = listen(&client, &channel, &hub, &mut backoff) => {
                    if let Err(error) = result {
                        tracing::error!(event = "realtime.subscriber_failed", error = %error);
                    }
                }
            }
            tokio::select! {
                _ = RealtimeHub::stopped(&mut shutdown) => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    })
}

async fn listen(
    client: &redis::Client,
    channel: &str,
    hub: &RealtimeHub,
    backoff: &mut Duration,
) -> redis::RedisResult<()> {
    let mut pubsub = client.get_async_pubsub().await?;
    pubsub.subscribe(channel).await?;
    *backoff = Duration::from_millis(250);
    tracing::info!(event = "realtime.subscribed");
    let mut messages = pubsub.on_message();
    while let Some(message) = messages.next().await {
        let payload = message.get_payload_bytes();
        if payload.len() > MAX_ENVELOPE_BYTES {
            continue;
        }
        match serde_json::from_slice::<Envelope>(payload) {
            Ok(envelope) => {
                hub.deliver_local(&envelope.user_id, &envelope.message);
            }
            Err(_) => tracing::warn!(event = "realtime.invalid_envelope"),
        }
    }
    Ok(())
}

fn unavailable(error: impl std::fmt::Display) -> AppError {
    tracing::error!(event = "realtime.error", error = %error);
    AppError::Unavailable("realtime unavailable".into())
}
