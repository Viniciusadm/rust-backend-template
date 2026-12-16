//! High-entropy tokens are hashed; recoverable outbox/MFA data is AEAD encrypted.
pub use crate::application::auth::tokens::{random_token, token_hash, valid_token};
use crate::errors::AppError;
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
#[derive(Clone)]
pub struct Vault(Aes256Gcm, Option<Aes256Gcm>);
impl Vault {
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Aes256Gcm::new(key.into()), None)
    }
    pub fn with_previous(key: &[u8; 32], previous: Option<&[u8; 32]>) -> Self {
        Self(
            Aes256Gcm::new(key.into()),
            previous.map(|k| Aes256Gcm::new(k.into())),
        )
    }
    pub fn seal(&self, context: &str, plaintext: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|_| AppError::Internal("random source unavailable".into()))?;
        let mut out = nonce.to_vec();
        out.extend(
            self.0
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: plaintext,
                        aad: context.as_bytes(),
                    },
                )
                .map_err(|_| AppError::Internal("encryption failed".into()))?,
        );
        Ok(out)
    }
    pub fn open(&self, context: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        if data.len() < 28 {
            return Err(AppError::Internal("invalid encrypted data".into()));
        }
        let nonce: [u8; 12] = data[..12]
            .try_into()
            .map_err(|_| AppError::Internal("invalid nonce".into()))?;
        self.0
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &data[12..],
                    aad: context.as_bytes(),
                },
            )
            .or_else(|e| match &self.1 {
                Some(old) => old.decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &data[12..],
                        aad: context.as_bytes(),
                    },
                ),
                None => Err(e),
            })
            .map_err(|_| AppError::Internal("decryption failed".into()))
    }
}
impl crate::application::auth::SecretVault for Vault {
    fn seal(&self, context: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        Vault::seal(self, context, data)
    }
    fn open(&self, context: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        Vault::open(self, context, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encryption_is_authenticated_and_context_bound() {
        let v = Vault::new(&[3; 32]);
        let mut b = v.seal("mfa:user1", b"secret").unwrap();
        assert_eq!(v.open("mfa:user1", &b).unwrap(), b"secret");
        assert!(v.open("mfa:user2", &b).is_err());
        b[13] ^= 1;
        assert!(v.open("mfa:user1", &b).is_err());
    }
    #[test]
    fn tokens_are_unique_and_valid() {
        let a = random_token().unwrap();
        assert!(valid_token(&a));
        assert_ne!(a, random_token().unwrap());
        assert!(!valid_token("bad"));
    }
}
