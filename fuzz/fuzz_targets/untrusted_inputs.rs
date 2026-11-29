#![no_main]
use {{crate_name}}::{
    api::rate_limit::client_ip,
    application::auth::TokenVerifier,
    domain::{DomainId, Email, NonEmptyString},
    infrastructure::{auth::JwtTokenService, crypto::valid_token},
};
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &str| {
    if input.len() > 20000 {
        return;
    }
    let _ = DomainId::new(input);
    let _ = Email::new(input);
    let _ = NonEmptyString::new(input, "name");
    let _ = valid_token(input);
    let _ = JwtTokenService::new("fuzzing-only-key-with-at-least-thirty-two-bytes")
        .verify_access_token(input);
    let _ = client_ip(
        "127.0.0.1".parse().unwrap(),
        Some(input),
        &["127.0.0.0/8".parse().unwrap()],
    );
});
