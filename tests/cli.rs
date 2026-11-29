use base64::{Engine, engine::general_purpose::STANDARD};
use std::process::Command;

fn executable() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_{{project-name}}"));
    command.env_clear();
    command
}

#[test]
fn secret_generation_needs_no_environment_and_uses_fresh_randomness() {
    let generate = || {
        let result = executable().arg("generate-secrets").output().unwrap();
        assert!(result.status.success());
        let text = String::from_utf8(result.stdout).unwrap();
        let values = text
            .lines()
            .map(|line| line.split_once('=').unwrap())
            .collect::<Vec<_>>();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].0, "JWT_SECRET");
        assert!(values[0].1.len() >= 32);
        assert_eq!(values[1].0, "DATA_ENCRYPTION_KEY");
        assert_eq!(STANDARD.decode(values[1].1).unwrap().len(), 32);
        text
    };
    assert!(generate() != generate());
}

#[test]
fn production_entrypoint_cannot_run_with_local_configuration() {
    let result = executable()
        .arg("serve-production")
        .env("APP_ENV", "local")
        .env("JWT_SECRET", "local-test-signing-secret-not-for-production")
        .env(
            "DATA_ENCRYPTION_KEY",
            STANDARD.encode((0u8..32).collect::<Vec<_>>()),
        )
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("requires APP_ENV=production"));
    assert!(result.stdout.is_empty());
}

#[test]
fn unknown_and_extra_arguments_are_rejected() {
    for args in [vec!["unknown"], vec!["serve", "production"]] {
        assert!(!executable().args(args).output().unwrap().status.success());
    }
}
