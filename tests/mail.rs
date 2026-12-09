use {{crate_name}}::{
    config::{MailConfig, MailDriver},
    errors::AppError,
    mail::{self, Attachment, LogTransport, Mailable, Mailer, Views},
};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize)]
struct WelcomeMail {
    name: String,
}

impl Mailable for WelcomeMail {
    fn subject(&self) -> String {
        format!("Welcome, {}", self.name)
    }

    fn view(&self) -> &str {
        "welcome"
    }
}

#[derive(Serialize)]
struct InvoiceMail;

impl Mailable for InvoiceMail {
    fn subject(&self) -> String {
        "Invoice".into()
    }

    fn view(&self) -> &str {
        "welcome"
    }

    fn attachments(&self) -> Vec<Attachment> {
        vec![Attachment::new(
            "invoice.pdf",
            "application/pdf",
            b"%PDF".to_vec(),
        )]
    }

    fn from(&self) -> Option<String> {
        Some("billing@example.test".into())
    }
}

#[derive(Serialize)]
struct MissingView;

impl Mailable for MissingView {
    fn subject(&self) -> String {
        "Missing".into()
    }

    fn view(&self) -> &str {
        "does-not-exist"
    }
}

fn welcome(name: &str) -> WelcomeMail {
    WelcomeMail { name: name.into() }
}

#[tokio::test]
async fn fake_mailer_records_rendered_html_and_text() {
    let mailer = Mailer::fake();
    mailer
        .to("ada@example.test")
        .cc("team@example.test")
        .bcc("audit@example.test")
        .reply_to("support@example.test")
        .send(&welcome("Ada"))
        .await
        .unwrap();
    let sent = mailer.sent_to("ada@example.test");
    assert_eq!(sent.len(), 1);
    let message = &sent[0];
    assert_eq!(message.subject, "Welcome, Ada");
    assert_eq!(message.from, "hello@example.test");
    assert_eq!(message.cc, ["team@example.test"]);
    assert_eq!(message.bcc, ["audit@example.test"]);
    assert_eq!(message.reply_to, ["support@example.test"]);
    assert!(message.html.as_deref().unwrap().contains("Welcome, Ada!"));
    assert!(message.text.as_deref().unwrap().contains("Welcome, Ada!"));
    assert_eq!(mailer.sent_to("audit@example.test").len(), 1);
    assert!(mailer.sent_to("nobody@example.test").is_empty());
}

#[tokio::test]
async fn html_views_escape_data_and_text_views_do_not() {
    let mailer = Mailer::fake();
    mailer
        .to("ada@example.test")
        .send(&welcome("<b>Ada</b>"))
        .await
        .unwrap();
    let message = mailer.sent().remove(0);
    assert!(
        message
            .html
            .unwrap()
            .contains("&lt;b&gt;Ada&lt;&#x2f;b&gt;")
    );
    assert!(message.text.unwrap().contains("<b>Ada</b>"));
}

#[tokio::test]
async fn mailables_can_override_sender_and_attach_files() {
    let mailer = Mailer::fake();
    mailer
        .to("ada@example.test")
        .send(&InvoiceMail)
        .await
        .unwrap();
    let message = mailer.sent().remove(0);
    assert_eq!(message.from, "billing@example.test");
    assert_eq!(message.attachments[0].filename, "invoice.pdf");
    let json = serde_json::to_string(&message).unwrap();
    assert!(json.contains("\"JVBERg==\""));
    assert_eq!(
        serde_json::from_str::<mail::MailMessage>(&json).unwrap(),
        message
    );
}

#[tokio::test]
async fn invalid_messages_are_rejected_before_sending() {
    let mailer = Mailer::fake();
    assert!(matches!(
        mailer.to("not an address").send(&welcome("Ada")).await,
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        mailer.to("ada@example.test").send(&MissingView).await,
        Err(AppError::Internal(_))
    ));
    assert!(mailer.sent().is_empty());
}

#[tokio::test]
async fn queueing_requires_a_database() {
    let mailer = Mailer::fake();
    assert!(matches!(
        mailer.to("ada@example.test").queue(&welcome("Ada")).await,
        Err(AppError::Configuration(_))
    ));
}

#[tokio::test]
async fn log_driver_sends_without_any_service() {
    let mailer = Mailer::new(
        Arc::new(LogTransport),
        "\"Example\" <hello@example.test>",
        Views::new("resources/views"),
    )
    .unwrap();
    mailer
        .to("ada@example.test")
        .send(&welcome("Ada"))
        .await
        .unwrap();
    assert!(mailer.sent().is_empty());
}

#[test]
fn connect_builds_each_driver_and_validates_views() {
    for driver in [MailDriver::Log, MailDriver::Array] {
        let config = MailConfig {
            driver,
            ..MailConfig::default()
        };
        assert!(mail::connect(&config, None).is_ok());
    }
    let missing = MailConfig {
        views_path: "does/not/exist".into(),
        ..MailConfig::default()
    };
    assert!(matches!(
        mail::connect(&missing, None),
        Err(AppError::Configuration(_))
    ));
    let smtp_without_host = MailConfig {
        driver: MailDriver::Smtp,
        ..MailConfig::default()
    };
    assert!(mail::connect(&smtp_without_host, None).is_err());
}
