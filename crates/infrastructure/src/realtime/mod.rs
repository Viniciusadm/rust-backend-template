mod hub;
mod memory;
mod redis;
pub mod tickets;

pub use hub::{ConnectionGuard, RealtimeHub};
pub use memory::LocalPublisher;
pub use redis::{RedisPublisher, spawn_subscriber};

use crate::{
    application::realtime::RealtimePublisher,
    config::{AppConfig, RealtimeDriver},
    errors::AppError,
};
use std::sync::Arc;

pub async fn connect(
    config: &AppConfig,
    hub: RealtimeHub,
) -> Result<Arc<dyn RealtimePublisher>, AppError> {
    match config.realtime.driver {
        RealtimeDriver::Memory => Ok(Arc::new(LocalPublisher::new(hub))),
        RealtimeDriver::Redis => {
            let settings = config.cache.redis.as_ref().ok_or_else(|| {
                AppError::Configuration("redis realtime requires redis settings".into())
            })?;
            let client = crate::cache::redis_client(settings)?;
            let channel = format!("{}realtime", config.cache.prefix);
            let publisher = RedisPublisher::connect(client.clone(), channel.clone()).await?;
            spawn_subscriber(client, channel, hub);
            Ok(Arc::new(publisher))
        }
    }
}
