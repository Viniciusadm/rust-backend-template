mod message;
mod transport;
mod views;

pub use message::{Attachment, MailMessage};
pub use transport::{ArrayTransport, LogTransport, MailTransport, SmtpTransport};
pub use views::Views;

use crate::{
    config::{MailConfig, MailDriver},
    database::now,
    errors::AppError,
    infrastructure::{crypto::Vault, entities::mail_outbox},
};
use lettre::message::Mailbox;
use sea_orm::{ActiveValue::Set, DatabaseConnection, EntityTrait};
use serde::Serialize;
use std::sync::Arc;

pub const MAX_QUEUED_BYTES: usize = 10 * 1024 * 1024;
pub const OUTBOX_CONTEXT: &str = "mail-outbox";

pub trait Mailable: Serialize + Send + Sync {
    fn subject(&self) -> String;

    fn view(&self) -> &str;

    fn attachments(&self) -> Vec<Attachment> {
        Vec::new()
    }

    fn from(&self) -> Option<String> {
        None
    }
}

#[derive(Clone)]
pub struct Mailer {
    transport: Arc<dyn MailTransport>,
    from: String,
    views: Views,
    outbox: Option<(DatabaseConnection, Vault)>,
    fake: Option<ArrayTransport>,
}

impl Mailer {
    pub fn new(
        transport: Arc<dyn MailTransport>,
        from: impl Into<String>,
        views: Views,
    ) -> Result<Self, AppError> {
        let from = from.into();
        parse_mailbox(&from)
            .map_err(|_| AppError::Configuration("invalid MAIL_FROM_ADDRESS".into()))?;
        Ok(Self {
            transport,
            from,
            views,
            outbox: None,
            fake: None,
        })
    }

    pub fn fake() -> Self {
        Self::fake_with_views(Views::new("resources/views"))
    }

    pub fn fake_with_views(views: Views) -> Self {
        let array = ArrayTransport::default();
        Self {
            transport: Arc::new(array.clone()),
            from: "hello@example.test".into(),
            views,
            outbox: None,
            fake: Some(array),
        }
    }

    pub fn with_outbox(mut self, db: DatabaseConnection, vault: Vault) -> Self {
        self.outbox = Some((db, vault));
        self
    }

    pub fn to(&self, address: impl Into<String>) -> PendingMail<'_> {
        PendingMail {
            mailer: self,
            to: vec![address.into()],
            cc: Vec::new(),
            bcc: Vec::new(),
            reply_to: Vec::new(),
        }
    }

    pub async fn send_message(&self, message: &MailMessage) -> Result<(), AppError> {
        self.transport.send(message).await
    }

    pub fn sent(&self) -> Vec<MailMessage> {
        self.fake
            .as_ref()
            .map(ArrayTransport::messages)
            .unwrap_or_default()
    }

    pub fn sent_to(&self, address: &str) -> Vec<MailMessage> {
        self.sent()
            .into_iter()
            .filter(|message| message.has_recipient(address))
            .collect()
    }

    pub fn render<M: Mailable>(
        &self,
        mailable: &M,
    ) -> Result<(Option<String>, Option<String>), AppError> {
        let view = mailable.view();
        let html = self.views.render(&format!("mail/{view}.html"), mailable)?;
        let text = self.views.render(&format!("mail/{view}.txt"), mailable)?;
        if html.is_none() && text.is_none() {
            return Err(AppError::Internal(format!(
                "mail view {view} needs mail/{view}.html or mail/{view}.txt"
            )));
        }
        Ok((html, text))
    }
}

pub struct PendingMail<'a> {
    mailer: &'a Mailer,
    to: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
}

impl PendingMail<'_> {
    pub fn to(mut self, address: impl Into<String>) -> Self {
        self.to.push(address.into());
        self
    }

    pub fn cc(mut self, address: impl Into<String>) -> Self {
        self.cc.push(address.into());
        self
    }

    pub fn bcc(mut self, address: impl Into<String>) -> Self {
        self.bcc.push(address.into());
        self
    }

    pub fn reply_to(mut self, address: impl Into<String>) -> Self {
        self.reply_to.push(address.into());
        self
    }

    pub fn build<M: Mailable>(self, mailable: &M) -> Result<MailMessage, AppError> {
        let (html, text) = self.mailer.render(mailable)?;
        let message = MailMessage {
            from: mailable.from().unwrap_or_else(|| self.mailer.from.clone()),
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            reply_to: self.reply_to,
            subject: mailable.subject(),
            html,
            text,
            attachments: mailable.attachments(),
        };
        validate(&message)?;
        Ok(message)
    }

    pub async fn send<M: Mailable>(self, mailable: &M) -> Result<(), AppError> {
        let mailer = self.mailer;
        let message = self.build(mailable)?;
        mailer.send_message(&message).await
    }

    pub async fn queue<M: Mailable>(self, mailable: &M) -> Result<(), AppError> {
        let mailer = self.mailer;
        let Some((db, vault)) = &mailer.outbox else {
            return Err(AppError::Configuration(
                "queued mail requires a database".into(),
            ));
        };
        let message = self.build(mailable)?;
        let bytes = serde_json::to_vec(&message)
            .map_err(|_| AppError::Internal("mail serialization failed".into()))?;
        if bytes.len() > MAX_QUEUED_BYTES {
            return Err(AppError::Validation("queued mail is too large".into()));
        }
        enqueue(db, vault.seal(OUTBOX_CONTEXT, &bytes)?).await
    }
}

pub async fn enqueue<C: sea_orm::ConnectionTrait>(
    db: &C,
    payload: Vec<u8>,
) -> Result<(), AppError> {
    let now = now();
    mail_outbox::Entity::insert(mail_outbox::ActiveModel {
        id: Set(uuid::Uuid::new_v4().to_string()),
        payload: Set(payload),
        attempts: Set(0),
        available_at: Set(now),
        created_at: Set(now),
    })
    .exec_without_returning(db)
    .await?;
    Ok(())
}

pub fn connect(
    config: &MailConfig,
    outbox: Option<(DatabaseConnection, Vault)>,
) -> Result<Mailer, AppError> {
    let views = Views::open(&config.views_path)?;
    let transport: Arc<dyn MailTransport> = match config.driver {
        MailDriver::Smtp => Arc::new(SmtpTransport::new(config.smtp.as_ref().ok_or_else(
            || AppError::Configuration("MAIL_MAILER=smtp requires MAIL_HOST".into()),
        )?)?),
        MailDriver::Log => Arc::new(LogTransport),
        MailDriver::Array => Arc::new(ArrayTransport::default()),
    };
    let mut mailer = Mailer::new(transport, config.from(), views)?;
    if let Some((db, vault)) = outbox {
        mailer = mailer.with_outbox(db, vault);
    }
    Ok(mailer)
}

fn validate(message: &MailMessage) -> Result<(), AppError> {
    if message.to.is_empty() && message.cc.is_empty() && message.bcc.is_empty() {
        return Err(AppError::Validation("mail needs a recipient".into()));
    }
    if message.subject.chars().any(char::is_control) {
        return Err(AppError::Validation("invalid mail subject".into()));
    }
    parse_mailbox(&message.from)?;
    for address in message.recipients().chain(&message.reply_to) {
        parse_mailbox(address)?;
    }
    Ok(())
}

fn parse_mailbox(address: &str) -> Result<Mailbox, AppError> {
    address
        .parse()
        .map_err(|_| AppError::Validation("invalid mail address".into()))
}
