use super::tokens::{random_token, token_hash, valid_token};
use super::*;
use crate::{
    domain::{Email, NonEmptyString},
    errors::AppError,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Builder, Totp};

pub struct AuthUseCases<R, H, T> {
    users: R,
    password_hasher: H,
    token_issuer: T,
    vault: Arc<dyn SecretVault>,
    policy: PasswordPolicy,
    issuer: String,
}
impl<R, H, T> AuthUseCases<R, H, T>
where
    R: UserRepository + SecurityRepository,
    H: PasswordHasher,
    T: TokenIssuer,
{
    pub fn new(
        users: R,
        password_hasher: H,
        token_issuer: T,
        vault: impl SecretVault + 'static,
        policy: PasswordPolicy,
        issuer: String,
    ) -> Self {
        Self {
            users,
            password_hasher,
            token_issuer,
            vault: Arc::new(vault),
            policy,
            issuer,
        }
    }
    pub async fn login(&self, command: LoginCommand) -> Result<AuthenticatedSession, AppError> {
        validate_login_password(&command.password)?;
        let email = Email::new(command.email)?.as_str().to_owned();
        let Some(user) = self.users.find_by_email(&email).await? else {
            self.password_hasher
                .verify_against_placeholder(&command.password)
                .await?;
            tracing::info!(event = "login.failed");
            return Err(invalid());
        };
        let valid = self
            .password_hasher
            .verify_password(&command.password, user.password_hash.as_str())
            .await?;
        if !valid || !user.is_active || !user.email_verified {
            tracing::info!(event = "login.failed");
            return Err(invalid());
        }
        let mfa = self
            .check_mfa(user.id.as_str(), command.mfa_code.as_deref())
            .await?;
        if user.is_admin && !mfa {
            return Err(invalid());
        }
        let mut expected_hash = user.password_hash.as_str().to_owned();
        if self.password_hasher.needs_rehash(&expected_hash) {
            let upgraded = self
                .password_hasher
                .hash_password(&command.password)
                .await?;
            self.users
                .upgrade_password(user.id.as_str(), &expected_hash, &upgraded)
                .await?;
            expected_hash = upgraded;
        }
        let sid = uuid::Uuid::new_v4().to_string();
        let refresh = random_token()?;
        self.users
            .create_session(NewSession {
                id: sid.clone(),
                user_id: user.id.as_str().to_owned(),
                refresh_hash: token_hash(&refresh),
                security_version: user.security_version,
                password_hash: expected_hash,
                mfa_verified: mfa,
            })
            .await?;
        self.users.record_login(user.id.as_str()).await?;
        self.session(user.id.as_str(), &sid, user.display_name.as_str(), refresh)
    }
    pub async fn register(&self, command: RegisterCommand) -> Result<(), AppError> {
        let display_name = NonEmptyString::new(command.display_name, "display_name")?
            .as_str()
            .to_owned();
        let email = Email::new(command.email)?.as_str().to_owned();
        self.policy
            .validate(&command.password)
            .map_err(|e| e.on_field("password", "password"))?;
        // Hash even duplicate registrations: response and expensive work are the same.
        let password_hash = self
            .password_hasher
            .hash_password(&command.password)
            .await?;
        let payload = self.mail_payload(email.clone(), "verify", None, None)?;
        let result = self
            .users
            .register_user(RegisterUserRecord {
                user_id: uuid::Uuid::new_v4().to_string(),
                email,
                password_hash,
                display_name,
                verification_message: payload.clone(),
            })
            .await;
        match result {
            Ok(()) => Ok(()),
            Err(AppError::Conflict(_)) => {
                self.users.queue_action(payload).await?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
    fn session(
        &self,
        uid: &str,
        sid: &str,
        name: &str,
        refresh: String,
    ) -> Result<AuthenticatedSession, AppError> {
        Ok(AuthenticatedSession {
            access_token: self.token_issuer.issue_access_token(uid, sid)?,
            refresh_token: refresh,
            expires_in: 600,
            user_id: uid.into(),
            display_name: name.into(),
        })
    }
    pub async fn refresh(&self, token: &str) -> Result<AuthenticatedSession, AppError> {
        if !valid_token(token) {
            return Err(invalid());
        }
        let next = random_token()?;
        let identity = self
            .users
            .rotate_refresh(&token_hash(token), &token_hash(&next))
            .await?
            .ok_or_else(invalid)?;
        self.session(
            &identity.user_id,
            &identity.session_id,
            &identity.display_name,
            next,
        )
    }
    pub async fn logout(&self, p: &Principal, all: bool) -> Result<(), AppError> {
        self.users
            .revoke_sessions(&p.user_id, if all { None } else { Some(&p.session_id) })
            .await
    }
    pub async fn request_action(&self, email: String, purpose: &str) -> Result<(), AppError> {
        let email = Email::new(email)?.as_str().to_owned();
        if !matches!(purpose, "verify" | "reset") {
            return Err(invalid());
        }
        self.users
            .queue_action(self.mail_payload(email, purpose, None, None)?)
            .await
    }
    fn mail_payload(
        &self,
        email: String,
        purpose: &str,
        user_id: Option<String>,
        security_version: Option<i64>,
    ) -> Result<Vec<u8>, AppError> {
        let bytes = serde_json::to_vec(&MailJob {
            email,
            purpose: purpose.into(),
            user_id,
            security_version,
        })
        .map_err(|_| AppError::Internal("mail serialization failed".into()))?;
        self.vault.seal("mail-outbox", &bytes)
    }
    pub async fn consume_action(
        &self,
        token: &str,
        purpose: &str,
        password: Option<&str>,
        mfa_code: Option<&str>,
    ) -> Result<(), AppError> {
        if !valid_token(token) {
            return Err(invalid());
        }
        let hash = token_hash(token);
        let user = self
            .users
            .action_user(&hash, purpose)
            .await?
            .ok_or_else(invalid)?;
        let mfa = if purpose == "verify" {
            false
        } else {
            self.check_mfa(user.id.as_str(), mfa_code).await?
        };
        let replacement = if purpose == "reset" {
            let p = password.ok_or_else(invalid)?;
            self.policy
                .validate(p)
                .map_err(|e| e.on_field("password", "password"))?;
            Some(self.password_hasher.hash_password(p).await?)
        } else {
            None
        };
        if !self
            .users
            .consume_action(
                &hash,
                purpose,
                replacement.as_deref(),
                mfa,
                user.security_version,
            )
            .await?
        {
            return Err(invalid());
        }
        Ok(())
    }
    async fn reauthenticate(
        &self,
        p: &Principal,
        password: &str,
        mfa_code: Option<&str>,
    ) -> Result<crate::domain::users::User, AppError> {
        validate_login_password(password)?;
        let user = self
            .users
            .find_by_id(&p.user_id)
            .await?
            .ok_or_else(invalid)?;
        if !user.is_active
            || !self
                .password_hasher
                .verify_password(password, user.password_hash.as_str())
                .await?
        {
            return Err(invalid());
        }
        self.check_mfa(&p.user_id, mfa_code).await?;
        Ok(user)
    }
    pub async fn change_password(
        &self,
        p: &Principal,
        current: &str,
        replacement: &str,
        mfa_code: Option<&str>,
    ) -> Result<(), AppError> {
        self.policy
            .validate(replacement)
            .map_err(|e| e.on_field("new_password", "password"))?;
        let user = self.reauthenticate(p, current, mfa_code).await?;
        let hash = self.password_hasher.hash_password(replacement).await?;
        if !self
            .users
            .replace_password(
                &p.user_id,
                user.password_hash.as_str(),
                &hash,
                user.security_version,
            )
            .await?
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub async fn change_email(
        &self,
        p: &Principal,
        password: &str,
        email: String,
        mfa_code: Option<&str>,
    ) -> Result<(), AppError> {
        let user = self.reauthenticate(p, password, mfa_code).await?;
        let email = Email::new(email)?.as_str().to_owned();
        if email == user.email.as_str() {
            return Err(AppError::field(
                "email",
                "unchanged",
                "new email must differ",
            ));
        }
        self.users
            .queue_action(self.mail_payload(
                email,
                "change",
                Some(p.user_id.clone()),
                Some(user.security_version),
            )?)
            .await
    }
    fn totp(&self, uid: &str, secret: Vec<u8>) -> Result<Totp, AppError> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(secret)
            .with_issuer(Some(self.issuer.clone()))
            .with_account_name(uid)
            .build()
            .map_err(|_| AppError::Internal("invalid MFA configuration".into()))
    }
    fn totp_step(&self, uid: &str, secret: &[u8], code: &str) -> Result<Option<i64>, AppError> {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(None);
        }
        let totp = self.totp(uid, secret.to_vec())?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp() / 30;
        for step in [now, now - 1, now + 1] {
            if bool::from(
                totp.generate((step * 30) as u64)
                    .to_string()
                    .as_bytes()
                    .ct_eq(code.as_bytes()),
            ) {
                return Ok(Some(step));
            }
        }
        Ok(None)
    }
    async fn check_mfa(&self, uid: &str, code: Option<&str>) -> Result<bool, AppError> {
        let state = self.users.mfa_state(uid).await?;
        let Some(encrypted) = state.secret else {
            return Ok(false);
        };
        let code = code.ok_or_else(invalid)?;
        let secret = self.vault.open(&format!("mfa:{uid}"), &encrypted)?;
        let step = self.totp_step(uid, &secret, code)?;
        let recovery = if valid_token(code) {
            Some(token_hash(code))
        } else {
            None
        };
        if !self
            .users
            .mfa_consume(uid, &encrypted, step, recovery.as_deref())
            .await?
        {
            return Err(invalid());
        }
        Ok(true)
    }
    pub async fn begin_mfa(&self, p: &Principal, password: &str) -> Result<String, AppError> {
        let user = self.reauthenticate(p, password, None).await?;
        let token = random_token()?;
        let secret = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| AppError::Internal("MFA generation failed".into()))?;
        let encrypted = self.vault.seal(&format!("mfa:{}", p.user_id), &secret)?;
        if !self
            .users
            .mfa_begin(&p.user_id, encrypted, user.security_version)
            .await?
        {
            return Err(AppError::Conflict("MFA already enabled".into()));
        }
        self.totp(&p.user_id, secret)?
            .to_url()
            .map_err(|_| AppError::Internal("invalid MFA configuration".into()))
    }
    pub async fn confirm_mfa(
        &self,
        p: &Principal,
        password: &str,
        code: &str,
    ) -> Result<Vec<String>, AppError> {
        let user = self.reauthenticate(p, password, None).await?;
        let state = self.users.mfa_state(&p.user_id).await?;
        let encrypted = state.pending.ok_or_else(invalid)?;
        let secret = self.vault.open(&format!("mfa:{}", p.user_id), &encrypted)?;
        let step = self
            .totp_step(&p.user_id, &secret, code)?
            .ok_or_else(invalid)?;
        let codes = (0..10)
            .map(|_| random_token())
            .collect::<Result<Vec<_>, _>>()?;
        let hashes = codes.iter().map(|s| token_hash(s)).collect::<Vec<_>>();
        if !self
            .users
            .mfa_enable(&p.user_id, &encrypted, step, &hashes, user.security_version)
            .await?
        {
            return Err(invalid());
        }
        Ok(codes)
    }
    pub async fn disable_mfa(
        &self,
        p: &Principal,
        password: &str,
        code: &str,
    ) -> Result<(), AppError> {
        let user = self.reauthenticate(p, password, Some(code)).await?;
        self.users
            .mfa_disable(&p.user_id, user.security_version)
            .await
    }
}
fn invalid() -> AppError {
    AppError::Unauthorized("invalid credentials".into())
}
fn validate_login_password(p: &str) -> Result<(), AppError> {
    if p.is_empty() || p.len() > 512 {
        return Err(invalid());
    }
    Ok(())
}
