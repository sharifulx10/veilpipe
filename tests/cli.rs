use assert_cmd::Command;
use predicates::prelude::*;
use pretty_assertions::assert_eq;
use std::fs;
use tempfile::TempDir;

fn veilpipe_cmd(vault_dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("veilpipe").expect("binary veilpipe should exist");
    cmd.env("VEILPIPE_VAULT_DIR", vault_dir.path());
    cmd.env("NO_COLOR", "1");
    cmd
}

#[test]
fn mask_and_restore_full_demo_log_roundtrip() {
    let vault_dir = TempDir::new().unwrap();
    let sample_log = fs::read_to_string("tests/inputs/sample_error.log").unwrap();

    // 1. Mask with --env and --words
    let mask_out = veilpipe_cmd(&vault_dir)
        .args([
            "mask",
            "tests/inputs/sample_error.log",
            "--env",
            "tests/inputs/sample.env",
            "--words",
            "AcmeCorp",
            "--session",
            "demo",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let masked = String::from_utf8(mask_out).unwrap();

    // Verify syntax-safe stunt doubles
    assert!(masked.contains("postgres://user01:DECOY_PW_01@db01.decoy.invalid:5432/prod_db"));
    assert!(masked.contains("user01@decoy.invalid"));
    assert!(masked.contains("sk-live-DECOY000001"));
    assert!(masked.contains("DE00DECOY0000000000001"));
    assert!(masked.contains("127.0.0.1:3000")); // localhost preserved!

    // Verify NO raw/encoded secrets leaked
    assert!(!masked.contains("S3cr3tPass"));
    assert!(!masked.contains("rahim@acme-corp.de"));
    assert!(!masked.contains("98a7f6e5d4c3b2a10099"));
    assert!(!masked.contains("banana_tiger!2026"));
    assert!(!masked.contains("banana_tiger%212026"));
    assert!(!masked.contains("YmFuYW5hX3RpZ2VyITIwMjY="));
    assert!(!masked.contains("AcmeCorp"));
    assert!(!masked.contains("3704 0044"));

    // Verify vault stays OUTSIDE the project directory
    assert!(vault_dir.path().join("demo.json").exists());
    assert!(!std::path::Path::new("mapping.json").exists());

    // 2. Restore from STDIN
    let restore_out = veilpipe_cmd(&vault_dir)
        .args(["restore", "--session", "demo"])
        .write_stdin(masked)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let restored = String::from_utf8(restore_out).unwrap();
    assert_eq!(restored, sample_log);
}

#[test]
fn json_output_never_leaks_original_secrets() {
    let vault_dir = TempDir::new().unwrap();

    let out = veilpipe_cmd(&vault_dir)
        .args(["mask", "--json", "--session", "agent"])
        .write_stdin("Contact alice@secret.de with key sk-test-abcdef1234567890")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8(out).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();

    assert_eq!(parsed["total_replacements"], 2);
    assert!(!text.contains("alice@secret.de"));
    assert!(!text.contains("abcdef1234567890"));
}

#[test]
fn dry_run_does_not_create_vault() {
    let vault_dir = TempDir::new().unwrap();

    veilpipe_cmd(&vault_dir)
        .args(["mask", "--dry-run", "--session", "nodry"])
        .write_stdin("email=bob@corp.de")
        .assert()
        .success()
        .stderr(predicate::str::contains("DRY RUN"))
        .stderr(predicate::str::contains("user01@decoy.invalid"));

    assert!(!vault_dir.path().join("nodry.json").exists());
}

#[test]
fn check_command_returns_exit_code_1_on_leak_and_0_when_clean() {
    let vault_dir = TempDir::new().unwrap();

    veilpipe_cmd(&vault_dir)
        .args(["check"])
        .write_stdin("clean log line on localhost 127.0.0.1:8080")
        .assert()
        .success();

    veilpipe_cmd(&vault_dir)
        .args(["check"])
        .write_stdin("leaked key sk-live-1234567890abcdef1234")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("LEAK DETECTED"));
}

#[test]
fn run_subcommand_masks_stdout_and_preserves_exit_code() {
    let vault_dir = TempDir::new().unwrap();

    // Run a cross-platform command: `sh -c` on Unix or `cmd /C` on Windows
    #[cfg(unix)]
    let args = [
        "run",
        "--session",
        "runtest",
        "--",
        "sh",
        "-c",
        "echo user=alice@corp.de; exit 3",
    ];
    #[cfg(windows)]
    let args = [
        "run",
        "--session",
        "runtest",
        "--",
        "cmd",
        "/C",
        "echo user=alice@corp.de & exit /B 3",
    ];

    veilpipe_cmd(&vault_dir)
        .args(args)
        .assert()
        .code(3)
        .stdout(predicate::str::contains("user01@decoy.invalid"))
        .stdout(predicate::str::contains("alice@corp.de").not());
}

#[test]
fn clear_and_sessions_work() {
    let vault_dir = TempDir::new().unwrap();

    veilpipe_cmd(&vault_dir)
        .args(["mask", "--session", "s1"])
        .write_stdin("alice@corp.de")
        .assert()
        .success();

    veilpipe_cmd(&vault_dir)
        .args(["sessions"])
        .assert()
        .success()
        .stdout(predicate::str::contains("s1"));

    veilpipe_cmd(&vault_dir)
        .args(["clear", "--session", "s1"])
        .assert()
        .success();

    assert!(!vault_dir.path().join("s1.json").exists());
}

#[test]
fn checksum_validators_mask_valid_iban_and_card_but_ignore_invalid() {
    let vault_dir = TempDir::new().unwrap();
    let input = concat!(
        "valid_iban=DE89 3704 0044 0532 0130 00\n",
        "bad_iban=DE89 3704 0044 0532 0130 99\n",
        "valid_card=4532-0151-1283-0366\n",
        "bad_card=4532-0151-1283-0367\n",
    );

    let out = veilpipe_cmd(&vault_dir)
        .args(["mask", "--session", "checksum"])
        .write_stdin(input)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let masked = String::from_utf8(out).unwrap();

    // Valid checksums are masked
    assert!(masked.contains("valid_iban=DE00DECOY0000000000001"));
    assert!(masked.contains("valid_card=4000-0000-0000-0001"));
    assert!(!masked.contains("0532 0130 00"));
    assert!(!masked.contains("1283-0366"));

    // Invalid checksums remain untouched (zero false positives)
    assert!(masked.contains("bad_iban=DE89 3704 0044 0532 0130 99"));
    assert!(masked.contains("bad_card=4532-0151-1283-0367"));

    // Lossless restore
    let restored_out = veilpipe_cmd(&vault_dir)
        .args(["restore", "--session", "checksum"])
        .write_stdin(masked)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(restored_out).unwrap(), input);
}

#[test]
fn env_hunting_skips_noise_and_masks_raw_url_base64() {
    let vault_dir = TempDir::new().unwrap();
    let input = "port=3000 debug=true raw=banana_tiger!2026 url=banana_tiger%212026 b64=YmFuYW5hX3RpZ2VyITIwMjY=";

    let out = veilpipe_cmd(&vault_dir)
        .args([
            "mask",
            "--env",
            "tests/inputs/sample.env",
            "--session",
            "envnoise",
        ])
        .write_stdin(input)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let masked = String::from_utf8(out).unwrap();

    assert!(masked.contains("port=3000 debug=true"));
    assert!(masked.contains("raw=DECOY_ENV_01"));
    assert!(masked.contains("url=DECOY_ENV_URL_01"));
    assert!(masked.contains("b64=DECOY_ENV_B64_01"));
}

#[test]
fn bracket_style_and_unix_vault_permissions() {
    let vault_dir = TempDir::new().unwrap();
    let input = "email=dev@corp.de ip=10.0.4.55 localhost=127.0.0.1";

    let out = veilpipe_cmd(&vault_dir)
        .args(["mask", "--style", "bracket", "--session", "br"])
        .write_stdin(input)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let masked = String::from_utf8(out).unwrap();

    assert!(masked.contains("email=<EMAIL_01>"));
    assert!(masked.contains("ip=<IP_ADDRESS_01>"));
    assert!(masked.contains("localhost=127.0.0.1"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(vault_dir.path().join("br.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let restored_out = veilpipe_cmd(&vault_dir)
        .args(["restore", "--session", "br"])
        .write_stdin(masked)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(String::from_utf8(restored_out).unwrap(), input);
}

#[test]
fn invalid_cli_usage_and_missing_session_return_exit_code_2() {
    let vault_dir = TempDir::new().unwrap();

    // Invalid flag -> clap exits with code 2
    veilpipe_cmd(&vault_dir)
        .args(["--not-a-real-flag"])
        .assert()
        .code(2);

    // Unknown subcommand -> clap exits with code 2
    veilpipe_cmd(&vault_dir)
        .args(["bogus-subcommand"])
        .assert()
        .code(2);

    // Restoring from a nonexistent session -> runtime error exits with code 2
    veilpipe_cmd(&vault_dir)
        .args(["restore", "--session", "does-not-exist"])
        .write_stdin("user01@decoy.invalid")
        .assert()
        .code(2);
}
