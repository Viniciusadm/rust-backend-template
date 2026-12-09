mod array;
mod log;
mod smtp;

pub use array::ArrayTransport;
pub use log::LogTransport;
pub use smtp::SmtpTransport;

use super::MailMessage;
use crate::errors::AppError;
use async_trait::async_trait;

#[async_trait]
pub trait MailTransport: Send + Sync {
    async fn send(&self, message: &MailMessage) -> Result<(), AppError>;
}
