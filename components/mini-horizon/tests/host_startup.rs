use std::io::Write;
use std::process::{Command, Output, Stdio};

const HOST: &str = env!("CARGO_BIN_EXE_mini-horizon-host");
const VALID: &[u8] = b"mini-horizon-host/1\nstorage_bytes=65536\nmemory_bytes=16384\ncpu_slots=1\n";

fn check(config: &[u8]) -> Output {
    let mut child = Command::new(HOST)
        .arg("check-config")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(config).unwrap();
    child.wait_with_output().unwrap()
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
