//! Security contracts that do not require infrastructure.
use {{crate_name}}::{
    application::auth::Principal,
    domain::{DomainId, Email, NonEmptyString},
    errors::AppError,
    infrastructure::auth::load_password_policy,
};

#[test]
fn input_boundaries_are_enforced() {
    assert!(DomainId::new("' OR 1=1 --").is_err());
    assert!(Email::new("a@@example.com").is_err());
    assert!(Email::new("a..b@example.com").is_err());
    assert!(Email::new("person@example.com\r\nBcc: x@y.com").is_err());
    assert!(Email::new(format!("{}@example.com", "a".repeat(65))).is_err());
    assert!(NonEmptyString::new("x".repeat(141), "name").is_err());
    assert!(NonEmptyString::new("a\nb", "name").is_err());
    assert_eq!(
        Email::new(" A@EXAMPLE.COM ").unwrap().as_str(),
        "a@example.com"
    );
}
#[test]
fn domain_errors_name_the_invalid_field() {
    let AppError::Fields(errors) = AppError::from(Email::new("a@@example.com").unwrap_err()) else {
        panic!("expected a field error");
    };
    assert_eq!(errors.get("email")[0].code, "invalid");
}
#[test]
fn passwords_are_never_truncated_or_trimmed() {
    let p = load_password_policy(None).unwrap();
    assert!(p.validate("short").is_err());
    assert!(p.validate(&"x".repeat(129)).is_err());
    assert!(p.validate("  a unique passphrase  ").is_ok());
    assert!(p.validate(&"🦀".repeat(128)).is_ok());
}
#[test]
fn a_user_cannot_access_another_users_resource() {
    let a = Principal {
        user_id: "user-a".into(),
        session_id: "session-a".into(),
        is_admin: false,
        mfa_verified: false,
    };
    assert!(a.require_owner("user-b").is_err());
    assert!(a.require_admin().is_err());
}
