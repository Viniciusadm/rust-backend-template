use crate::errors::AppError;
use minijinja::{Environment, ErrorKind, path_loader};
use serde::Serialize;
use std::{path::Path, sync::Arc};

#[derive(Clone)]
pub struct Views {
    env: Arc<Environment<'static>>,
}

impl Views {
    pub fn new(path: impl AsRef<Path>) -> Self {
        let mut env = Environment::new();
        env.set_loader(path_loader(path));
        Self { env: Arc::new(env) }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, AppError> {
        let path = path.as_ref();
        if !path.join("mail").is_dir() {
            return Err(AppError::Configuration(format!(
                "mail views not found under {}",
                path.display()
            )));
        }
        Ok(Self::new(path))
    }

    pub fn render<C: Serialize>(
        &self,
        name: &str,
        context: &C,
    ) -> Result<Option<String>, AppError> {
        let template = match self.env.get_template(name) {
            Ok(template) => template,
            Err(error) if error.kind() == ErrorKind::TemplateNotFound => return Ok(None),
            Err(error) => return Err(render_error(name, error)),
        };
        template
            .render(context)
            .map(Some)
            .map_err(|error| render_error(name, error))
    }
}

fn render_error(name: &str, error: minijinja::Error) -> AppError {
    tracing::error!(event = "mail.template_error", template = name, error = %error);
    AppError::Internal(format!("mail template {name} failed to render"))
}
