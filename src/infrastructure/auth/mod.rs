use crate::{
    application::auth::{PasswordHasher, TokenIssuer, TokenVerifier},
    errors::AppError,
};
use argon2::{
    Algorithm as ArgonAlgorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher as _, PasswordVerifier as _, phc::PasswordHash},
};
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

fn argon() -> Argon2<'static> {
    Argon2::new(
        ArgonAlgorithm::Argon2id,
        Version::V0x13,
        Params::new(19456, 2, 1, None).expect("valid fixed Argon2 parameters"),
    )
}
fn hash(password: &str) -> Result<String, AppError> {
    argon()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| AppError::Internal("password hashing failed".into()))
}
#[derive(Clone)]
pub struct Argon2PasswordHasher {
    permits: Arc<Semaphore>,
    placeholder: Arc<str>,
}
impl Argon2PasswordHasher {
    pub fn new(concurrency: usize) -> Result<Self, AppError> {
        Ok(Self {
            permits: Arc::new(Semaphore::new(concurrency)),
            placeholder: hash("unmatchable-placeholder-password")?.into(),
        })
    }
    async fn run<T: Send + 'static>(
        &self,
        task: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, AppError> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| AppError::Unavailable("authentication busy".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            task()
        })
        .await
        .map_err(|_| AppError::Internal("password worker failed".into()))
    }
}
#[async_trait]
impl PasswordHasher for Argon2PasswordHasher {
    async fn hash_password(&self, password: &str) -> Result<String, AppError> {
        let password = Zeroizing::new(password.to_owned());
        self.run(move || hash(&password)).await?
    }
    async fn verify_password(&self, password: &str, password_hash: &str) -> Result<bool, AppError> {
        let password = Zeroizing::new(password.to_owned());
        let expected = password_hash.to_owned();
        self.run(move || {
            let parsed = PasswordHash::new(&expected)
                .map_err(|_| AppError::Internal("invalid stored password hash".into()))?;
            Ok(argon()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok())
        })
        .await?
    }
    async fn verify_against_placeholder(&self, password: &str) -> Result<(), AppError> {
        self.verify_password(password, &self.placeholder).await?;
        Ok(())
    }
    fn needs_rehash(&self, hash: &str) -> bool {
        !hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$")
    }
}
pub use crate::application::auth::PasswordPolicy;
#[derive(Clone)]
pub struct JwtTokenService {
    secret: Arc<str>,
    previous: Option<Arc<str>>,
    issuer: Arc<str>,
    audience: Arc<str>,
}
pub use crate::application::auth::AccessIdentity;
#[derive(Serialize, Deserialize)]
struct Claims {
    sub: String,
    sid: String,
    exp: u64,
    iat: u64,
    nbf: u64,
    iss: String,
    aud: String,
    token_use: String,
}
impl JwtTokenService {
    pub fn new(secret: impl Into<String>) -> Self {
        Self::configured(secret.into(), None, "backend".into(), "backend-api".into())
    }
    pub fn configured(
        secret: String,
        previous: Option<String>,
        issuer: String,
        audience: String,
    ) -> Self {
        Self {
            secret: secret.into(),
            previous: previous.map(Into::into),
            issuer: issuer.into(),
            audience: audience.into(),
        }
    }
    fn validation(&self) -> Validation {
        let mut v = Validation::new(Algorithm::HS256);
        v.set_issuer(&[self.issuer.as_ref()]);
        v.set_audience(&[self.audience.as_ref()]);
        v.set_required_spec_claims(&["exp", "sub", "iss", "aud", "nbf"]);
        v.validate_nbf = true;
        v.leeway = 5;
        v
    }
}
impl TokenIssuer for JwtTokenService {
    fn issue_access_token(&self, user_id: &str, session_id: &str) -> Result<String, AppError> {
        let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
        let c = Claims {
            sub: user_id.into(),
            sid: session_id.into(),
            exp: now + 600,
            iat: now,
            nbf: now,
            iss: self.issuer.to_string(),
            aud: self.audience.to_string(),
            token_use: "access".into(),
        };
        jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &c,
            &EncodingKey::from_secret(self.secret.as_bytes())
                .map_err(|_| AppError::Configuration("invalid signing key".into()))?,
        )
        .map_err(|_| AppError::Internal("token issuance failed".into()))
    }
}
impl TokenVerifier for JwtTokenService {
    fn verify_access_token(&self, token: &str) -> Result<AccessIdentity, AppError> {
        if token.len() > 4096 {
            return Err(invalid());
        }
        let validation = self.validation();
        let decoded = jsonwebtoken::decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()).map_err(|_| invalid())?,
            &validation,
        )
        .or_else(|e| match &self.previous {
            Some(key) => jsonwebtoken::decode::<Claims>(
                token,
                &DecodingKey::from_secret(key.as_bytes())?,
                &validation,
            ),
            None => Err(e),
        })
        .map_err(|_| invalid())?;
        let c = decoded.claims;
        if c.exp <= c.iat
            || c.token_use != "access"
            || uuid::Uuid::parse_str(&c.sub).is_err()
            || uuid::Uuid::parse_str(&c.sid).is_err()
            || c.iat > OffsetDateTime::now_utc().unix_timestamp() as u64 + 5
            || c.exp.saturating_sub(c.iat) > 600
        {
            return Err(invalid());
        }
        Ok(AccessIdentity {
            user_id: c.sub,
            session_id: c.sid,
        })
    }
}
fn invalid() -> AppError {
    AppError::Unauthorized("invalid credentials".into())
}
impl PasswordPolicy {
    pub fn load(path: Option<&str>) -> Result<Self, AppError> {
        let data = path
            .map(|p| {
                if std::fs::metadata(p)
                    .map_err(|_| AppError::Configuration("password blocklist unavailable".into()))?
                    .len()
                    > 32 * 1024 * 1024
                {
                    return Err(AppError::Configuration(
                        "blocklist exceeds 32 MiB; use a curated corpus".into(),
                    ));
                }
                std::fs::read_to_string(p)
                    .map_err(|_| AppError::Configuration("password blocklist unavailable".into()))
            })
            .transpose()?;
        Self::from_digests(data.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jwt_rejects_other_audiences_and_tampering() {
        let j = JwtTokenService::new("a sufficiently long test secret for jwt");
        let uid = uuid::Uuid::new_v4().to_string();
        let sid = uuid::Uuid::new_v4().to_string();
        let t = j.issue_access_token(&uid, &sid).unwrap();
        assert_eq!(j.verify_access_token(&t).unwrap().session_id, sid);
        let other = JwtTokenService::configured(
            "a sufficiently long test secret for jwt".into(),
            None,
            "backend".into(),
            "other".into(),
        );
        assert!(other.verify_access_token(&t).is_err());
        assert!(j.verify_access_token(&(t + "x")).is_err());
    }
    #[test]
    fn password_policy_preserves_unicode_and_rejects_common() {
        let p = PasswordPolicy::load(None).unwrap();
        assert!(p.validate("passwordpassword").is_err());
        assert!(p.validate("a unique long phrase with 🦀").is_ok());
        assert!(p.validate("short").is_err());
    }
    #[tokio::test]
    async fn hashes_are_salted_and_verified() {
        let h = Argon2PasswordHasher::new(1).unwrap();
        let a = h.hash_password("a unique long password").await.unwrap();
        let b = h.hash_password("a unique long password").await.unwrap();
        assert_ne!(a, b);
        assert!(
            h.verify_password("a unique long password", &a)
                .await
                .unwrap()
        );
        assert!(!h.verify_password("wrong", &a).await.unwrap());
        assert!(!h.needs_rehash(&a));
    }
}

#[cfg(test)]
mod additional_security_tests {
    use super::*;
    #[tokio::test]
    async fn hash_capacity_is_fail_fast_and_applies_to_placeholder_checks() {
        let hasher = Argon2PasswordHasher::new(1).unwrap();
        let _permit = hasher.permits.clone().acquire_owned().await.unwrap();
        assert!(matches!(
            hasher.hash_password("a long test password").await,
            Err(AppError::Unavailable(_))
        ));
        assert!(matches!(
            hasher.verify_against_placeholder("test").await,
            Err(AppError::Unavailable(_))
        ));
    }
    #[test]
    fn jwt_expiry_purpose_algorithm_and_key_rotation_are_enforced() {
        let secret = "a sufficiently long test secret for jwt";
        let service = JwtTokenService::new(secret);
        let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
        let claims = |exp, iat, purpose: &str| Claims {
            sub: uuid::Uuid::new_v4().to_string(),
            sid: uuid::Uuid::new_v4().to_string(),
            exp,
            iat,
            nbf: iat,
            iss: "backend".into(),
            aud: "backend-api".into(),
            token_use: purpose.into(),
        };
        let sign = |c: &Claims, algorithm| {
            jsonwebtoken::encode(
                &Header::new(algorithm),
                c,
                &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
            )
            .unwrap()
        };
        assert!(
            service
                .verify_access_token(&sign(
                    &claims(now - 30, now - 600, "access"),
                    Algorithm::HS256
                ))
                .is_err()
        );
        assert!(
            service
                .verify_access_token(&sign(&claims(now + 600, now, "refresh"), Algorithm::HS256))
                .is_err()
        );
        assert!(
            service
                .verify_access_token(&sign(&claims(now + 600, now, "access"), Algorithm::HS384))
                .is_err()
        );
        let token = sign(&claims(now + 600, now, "access"), Algorithm::HS256);
        let rotated = JwtTokenService::configured(
            "a new sufficiently long test secret for jwt".into(),
            Some(secret.into()),
            "backend".into(),
            "backend-api".into(),
        );
        assert!(rotated.verify_access_token(&token).is_ok());
        assert!(
            JwtTokenService::new("a new sufficiently long test secret for jwt")
                .verify_access_token(&token)
                .is_err()
        );
    }
}
