use super::tokens::token_hash;
use crate::errors::AppError;
use std::{collections::HashSet, sync::Arc};
#[derive(Clone)]
pub struct PasswordPolicy {
    blocked: Arc<HashSet<String>>,
}
impl PasswordPolicy {
    pub const MIN_LENGTH: u64 = 15;
    pub const MAX_LENGTH: u64 = 128;

    pub fn from_digests(data: Option<&str>) -> Result<Self, AppError> {
        let mut blocked = HashSet::new();
        for p in [
            "passwordpassword",
            "123456789012345",
            "correct horse battery staple",
            "thisisapassword",
            "password123456789",
        ] {
            blocked.insert(token_hash(p));
        }
        if let Some(data) = data {
            let mut count = 0;
            for line in data.lines() {
                let h = line.trim();
                if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(AppError::Configuration(
                        "blocklist must contain one SHA-256 hex digest per line".into(),
                    ));
                }
                blocked.insert(h.to_ascii_lowercase());
                count += 1;
            }
            if count == 0 {
                return Err(AppError::Configuration("empty password blocklist".into()));
            }
        }
        Ok(Self {
            blocked: Arc::new(blocked),
        })
    }
    pub fn validate(&self, password: &str) -> Result<(), AppError> {
        if !(Self::MIN_LENGTH..=Self::MAX_LENGTH).contains(&(password.chars().count() as u64))
            || password.len() > 512
            || self.blocked.contains(&token_hash(password))
        {
            return Err(AppError::Validation(
                "password must contain 15 to 128 characters and must not be compromised or common"
                    .into(),
            ));
        }
        Ok(())
    }
}
