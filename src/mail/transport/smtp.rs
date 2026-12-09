use super::MailTransport;
use crate::{
    config::{MailEncryption, SmtpConfig},
    errors::AppError,
    mail::MailMessage,
};
use async_trait::async_trait;
use lettre::{
    AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor,
    message::{
        Mailbox, MultiPart, SinglePart,
        header::{ContentType, ContentTypeErr},
    },
    transport::smtp::authentication::Credentials,
};
use std::time::Duration;

#[derive(Clone)]
pub struct SmtpTransport {
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl SmtpTransport {
    pub fn new(config: &SmtpConfig) -> Result<Self, AppError> {
        let invalid = |_| AppError::Configuration("invalid MAIL_HOST".into());
        let builder = match config.encryption {
            MailEncryption::Ssl => {
                AsyncSmtpTransport::<Tokio1Executor>::relay(&config.host).map_err(invalid)?
            }
            MailEncryption::Tls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)
                    .map_err(invalid)?
            }
            MailEncryption::None => {
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            }
        };
        let mut builder = builder
            .port(config.port)
            .timeout(Some(Duration::from_secs(5)));
        if !config.username.is_empty() {
            builder = builder.credentials(Credentials::new(
                config.username.clone(),
                config.password.clone(),
            ));
        }
        Ok(Self {
            transport: builder.build(),
        })
    }
}

#[async_trait]
impl MailTransport for SmtpTransport {
    async fn send(&self, message: &MailMessage) -> Result<(), AppError> {
        let mail = build(message)?;
        self.transport.send(mail).await.map_err(|error| {
            tracing::warn!(event = "mail.smtp_failed", permanent = error.is_permanent());
            AppError::Unavailable("mail delivery unavailable".into())
        })?;
        Ok(())
    }
}

pub(crate) fn build(message: &MailMessage) -> Result<Message, AppError> {
    let mut builder = Message::builder()
        .from(mailbox(&message.from)?)
        .subject(message.subject.clone());
    for address in &message.to {
        builder = builder.to(mailbox(address)?);
    }
    for address in &message.cc {
        builder = builder.cc(mailbox(address)?);
    }
    for address in &message.bcc {
        builder = builder.bcc(mailbox(address)?);
    }
    for address in &message.reply_to {
        builder = builder.reply_to(mailbox(address)?);
    }
    let body = match (&message.html, &message.text) {
        (Some(html), Some(text)) => MultiPart::alternative_plain_html(text.clone(), html.clone()),
        (Some(html), None) => MultiPart::mixed().singlepart(SinglePart::html(html.clone())),
        (None, Some(text)) => MultiPart::mixed().singlepart(SinglePart::plain(text.clone())),
        (None, None) => return Err(AppError::Internal("mail without body".into())),
    };
    let body = if message.attachments.is_empty() {
        body
    } else {
        let mut mixed = MultiPart::mixed().multipart(body);
        for attachment in &message.attachments {
            let content_type =
                ContentType::parse(&attachment.content_type).map_err(|_: ContentTypeErr| {
                    AppError::Internal("invalid attachment type".into())
                })?;
            mixed = mixed.singlepart(
                lettre::message::Attachment::new(attachment.filename.clone())
                    .body(attachment.data.clone(), content_type),
            );
        }
        mixed
    };
    builder
        .multipart(body)
        .map_err(|_| AppError::Internal("mail construction failed".into()))
}

fn mailbox(address: &str) -> Result<Mailbox, AppError> {
    address
        .parse()
        .map_err(|_| AppError::Validation("invalid mail address".into()))
}
