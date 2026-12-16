use super::MailTransport;
use crate::{errors::AppError, mail::MailMessage};
use async_trait::async_trait;

#[derive(Clone, Copy, Default)]
pub struct LogTransport;

#[async_trait]
impl MailTransport for LogTransport {
    async fn send(&self, message: &MailMessage) -> Result<(), AppError> {
        tracing::info!(
            event = "mail.sent",
            mailer = "log",
            from = %message.from,
            to = ?message.to,
            cc = ?message.cc,
            bcc = ?message.bcc,
            subject = %message.subject,
            text = message.text.as_deref().unwrap_or_default(),
            html = message.html.as_deref().unwrap_or_default(),
            attachments = ?message.attachments.iter().map(|a| a.filename.as_str()).collect::<Vec<_>>(),
        );
        Ok(())
    }
}
