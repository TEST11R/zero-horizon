use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::{Command, Output, Stdio};

const HOST: &str = env!("CARGO_BIN_EXE_mini-horizon-host");
const VALID: &[u8] = b"mini-horizon-host/1\nstorage_bytes=65536\nmemory_bytes=16384\ncpu_slots=1\n";

fn run(args: &[&str], config: &[u8]) -> Output {
    let mut child = Command::new(HOST)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(config).unwrap();
    child.wait_with_output().unwrap()
}

fn check(config: &[u8]) -> Output {
    run(&["check-config"], config)
}

fn pin(config: &[u8]) -> String {
    format!("{:x}", Sha256::digest(config))
}

#[test]
fn executable_validates_exact_native_budgets_without_starting_service() {
    let output = check(VALID);
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        output.stdout,
        b"configuration-valid mode=native cpu_slots=1 memory_bytes=16384 storage_bytes=65536 service_started=false\n"
    );
    assert!(output.stderr.is_empty());
}

#[test]
fn executable_denies_invalid_input_without_starting_service_or_echoing_input() {
    for invalid in [
        b"".to_vec(),
        VALID.repeat(8),
        [VALID, b"authority=operator-secret-text\n"].concat(),
        [VALID, b"cpu_slots=2\n"].concat(),
        b"mini-horizon-host/1\ncpu_slots=0\nmemory_bytes=1\nstorage_bytes=1\n".to_vec(),
        b"mini-horizon-host/1\ncpu_slots=1\nmemory_bytes=18446744073709551616\nstorage_bytes=1\n"
            .to_vec(),
    ] {
        let output = check(&invalid);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("operator-secret-text"));
    }
    let denied = Command::new(HOST)
        .arg("serve")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(denied.status.code(), Some(2));
    assert!(denied.stdout.is_empty());
}

#[test]
fn pinned_native_preflight_checks_exact_bytes_and_local_capacity() {
    let output = run(&["check-native-pinned", &pin(VALID)], VALID);
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, check(VALID).stdout);
    assert!(output.stderr.is_empty());

    let config = format!(
        "mini-horizon-host/1\ncpu_slots={}\nmemory_bytes=1\nstorage_bytes=1\n",
        usize::MAX
    );
    let bytes = config.as_bytes();
    let digest = pin(bytes);
    assert!(
        run(&["check-config-pinned", &digest], bytes)
            .status
            .success()
    );
    let output = run(&["check-native-pinned", &digest], bytes);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"configured CPU slots are unavailable\n");
}

#[test]
fn pinned_native_preflight_refuses_changed_bytes_or_invalid_pin() {
    let changed = [VALID, b"\n"].concat();
    let output = run(&["check-native-pinned", &pin(VALID)], &changed);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"configuration digest mismatch\n");
    let output = Command::new(HOST)
        .args(["check-native-pinned", "not-a-pin"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"invalid configuration digest pin\n");
}
