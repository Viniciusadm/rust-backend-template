use super::RealtimeHub;
use crate::{
    application::realtime::{RealtimeMessage, RealtimePublisher},
    errors::AppError,
};
use async_trait::async_trait;

#[derive(Clone)]
pub struct LocalPublisher {
    hub: RealtimeHub,
}

impl LocalPublisher {
    pub fn new(hub: RealtimeHub) -> Self {
        Self { hub }
    }
}

#[async_trait]
impl RealtimePublisher for LocalPublisher {
    async fn publish(&self, user_id: &str, message: RealtimeMessage) -> Result<(), AppError> {
        self.hub.deliver_local(user_id, &message);
        Ok(())
    }
}
