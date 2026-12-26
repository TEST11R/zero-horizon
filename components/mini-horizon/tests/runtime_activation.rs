//! Startup auto-detection, persistent seed and status-file behaviour of
//! `mini-horizon-runtime`.

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mh-activation-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn runtime_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mini-horizon-runtime"))
}

fn spawn_runtime(dir: &Path, extra: &[&str]) -> Child {
    let mut command = Command::new(runtime_bin());
    command
        .env_remove("ZERO_HORIZON_CP167_SOCKET")
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--socket")
        .arg(dir.join("runtime.sock"))
        .arg("--status-file")
        .arg(dir.join("status.json"))
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command.spawn().expect("spawn mini-horizon-runtime")
}

fn wait_for_status(dir: &Path) -> String {
    let status = dir.join("status.json");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&status) {
            if text.trim_end().ends_with('}') {
                return text;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("status file was not written");
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn auto_without_zero_os_runs_host_os_not_fully_activated() {
    let dir = temp_dir("auto-host");
    let missing = dir.join("no-zero.sock");
    let child = spawn_runtime(
        &dir,
        &[
            "--mode",
            "auto",
            "--cp167-socket",
            missing.to_str().unwrap(),
        ],
    );
    let status = wait_for_status(&dir);
    stop(child);
    assert!(status.contains("\"mode\": \"host-os\""), "{status}");
    assert!(
        status.contains("\"activation_state\": \"host_managed_not_fully_activated\""),
        "{status}"
    );
    assert!(status.contains("\"zero_os_detected\": false"), "{status}");
    assert!(status.contains("NOT fully Zero-activated"), "{status}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn default_mode_is_auto_and_reports_host_os_without_zero() {
    let dir = temp_dir("default-auto");
    let missing = dir.join("no-zero.sock");
    let child = spawn_runtime(&dir, &["--cp167-socket", missing.to_str().unwrap()]);
    let status = wait_for_status(&dir);
    stop(child);
    assert!(status.contains("\"requested_mode\": \"auto\""), "{status}");
    assert!(status.contains("\"mode\": \"host-os\""), "{status}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auto_with_live_raw_cp167_socket_stays_host_os_and_does_not_connect() {
    let dir = temp_dir("auto-zero");
    let socket = dir.join("supervisor.sock");
    let _listener = UnixListener::bind(&socket).unwrap();
    let child = spawn_runtime(
        &dir,
        &["--mode", "auto", "--cp167-socket", socket.to_str().unwrap()],
    );
    let status = wait_for_status(&dir);
    stop(child);
    assert!(status.contains("\"mode\": \"host-os\""), "{status}");
    assert!(
        status.contains("\"activation_state\": \"host_managed_not_fully_activated\""),
        "{status}"
    );
    assert!(status.contains("\"zero_os_detected\": false"), "{status}");
    assert!(
        status.contains("\"fully_zero_activated\": false"),
        "{status}"
    );
    assert!(
        status.contains("\"live_zero_os_kernel_qualified\": false"),
        "{status}"
    );
    assert!(
        status.contains("not an authenticated owner proxy"),
        "{status}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forced_zero_os_without_broker_fails_closed_without_fallback() {
    let dir = temp_dir("forced-zero");
    let missing = dir.join("no-zero.sock");
    let output = Command::new(runtime_bin())
        .env_remove("ZERO_HORIZON_CP167_SOCKET")
        .arg("--mode")
        .arg("zero-os")
        .arg("--cp167-socket")
        .arg(&missing)
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--socket")
        .arg(dir.join("runtime.sock"))
        .arg("--status-file")
        .arg(dir.join("status.json"))
        .output()
        .expect("run mini-horizon-runtime");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not falling back to Host OS"), "{stderr}");
    let status = std::fs::read_to_string(dir.join("status.json")).unwrap();
    assert!(
        status.contains("\"activation_state\": \"failed_closed_zero_os_unavailable\""),
        "{status}"
    );
    assert!(!dir.join("runtime.sock").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_mode_is_rejected() {
    let dir = temp_dir("bad-mode");
    let output = Command::new(runtime_bin())
        .arg("--mode")
        .arg("sometimes")
        .arg("--data-dir")
        .arg(dir.join("data"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn persistent_seed_file_is_created_0600_and_reloaded() {
    let dir = temp_dir("seed");
    let seed = dir.join("keys").join("runtime.seed");
    let missing = dir.join("no-zero.sock");
    let seed_arg = seed.to_str().unwrap().to_owned();
    let missing_arg = missing.to_str().unwrap().to_owned();

    let child = spawn_runtime(
        &dir,
        &["--seed-file", &seed_arg, "--cp167-socket", &missing_arg],
    );
    wait_for_status(&dir);
    stop(child);
    // The process is deliberately SIGKILLed by stop(); remove its stale test
    // socket before the restart because runtime startup now refuses occupied
    // IPC paths rather than unlinking them automatically.
    std::fs::remove_file(dir.join("runtime.sock")).unwrap();
    let first = std::fs::read(&seed).unwrap();
    assert_eq!(first.len(), 32);
    assert_eq!(mode_of(&seed), 0o600);
    assert_ne!(first, vec![7u8; 32]);

    std::fs::remove_file(dir.join("status.json")).unwrap();
    let child = spawn_runtime(
        &dir,
        &["--seed-file", &seed_arg, "--cp167-socket", &missing_arg],
    );
    wait_for_status(&dir);
    stop(child);
    let second = std::fs::read(&seed).unwrap();
    assert_eq!(first, second, "seed must persist across restarts");
    assert_eq!(mode_of(&seed), 0o600);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn status_json_records_exact_activation_state_and_paths() {
    let dir = temp_dir("status");
    let missing = dir.join("no-zero.sock");
    let child = spawn_runtime(
        &dir,
        &[
            "--mode=host-os",
            "--cp167-socket",
            missing.to_str().unwrap(),
        ],
    );
    let status = wait_for_status(&dir);
    stop(child);
    let value: serde_json::Value = serde_json::from_str(&status).expect("valid JSON");
    assert_eq!(value["requested_mode"], "host-os");
    assert_eq!(value["mode"], "host-os");
    assert_eq!(
        value["activation_state"],
        "host_managed_not_fully_activated"
    );
    assert_eq!(value["zero_os_detected"], false);
    assert_eq!(value["fully_zero_activated"], false);
    assert_eq!(value["cp167_socket"], missing.to_str().unwrap());
    assert_eq!(value["socket"], dir.join("runtime.sock").to_str().unwrap());
    assert_eq!(value["data_dir"], dir.join("data").to_str().unwrap());
    assert_eq!(value["operating_state"]["substrate"], "host_os");
    assert_eq!(
        value["operating_state"]["activation_label"],
        "host_managed_not_fully_activated"
    );
    assert_eq!(value["operating_state"]["local_role"], "standalone");
    assert_eq!(value["operating_state"]["arcum"], "not_installed");
    assert_eq!(
        value["operating_state"]["arcum_management_role"],
        serde_json::Value::Null
    );
    assert_eq!(
        value["operating_state"]["arcum_managed_master_controls_enabled"],
        false
    );
    assert_eq!(value["operating_state"]["arcum_menu_visibility"], "hidden");
    assert_eq!(
        value["operating_state"]["global_management_authorized"],
        false
    );
    assert!(value["pid"].as_u64().unwrap() > 0);
    assert!(
        value["message"]
            .as_str()
            .unwrap()
            .contains("NOT fully Zero-activated")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
