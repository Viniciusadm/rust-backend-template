use super::MailTransport;
use crate::{errors::AppError, mail::MailMessage};
use async_trait::async_trait;
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Clone, Default)]
pub struct ArrayTransport {
    messages: Arc<Mutex<Vec<MailMessage>>>,
}

impl ArrayTransport {
    pub fn messages(&self) -> Vec<MailMessage> {
        self.lock().clone()
    }

    pub fn clear(&self) {
        self.lock().clear();
    }

    fn lock(&self) -> MutexGuard<'_, Vec<MailMessage>> {
        self.messages
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[async_trait]
impl MailTransport for ArrayTransport {
    async fn send(&self, message: &MailMessage) -> Result<(), AppError> {
        self.lock().push(message.clone());
        Ok(())
    }
}
