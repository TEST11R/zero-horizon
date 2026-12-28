//! Actual old-runtime -> new-runtime durable state compatibility.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Only opt-in pinned binaries and a new private Dir; no live service.
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn pinned(var: &str, sha: &str) -> PathBuf {
    let path = PathBuf::from(std::env::var_os(var).expect("explicit lab binary"));
    assert!(path.is_absolute() && path.is_file());
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&path).unwrap())),
        sha
    );
    path
}
fn boot(runtime: &Path, worker: &Path, data: &Path, socket: &Path, seed: bool) -> Running {
    let mut cmd = Command::new(runtime);
    cmd.args(["--mode", "host-os", "--data-dir"])
        .arg(data)
        .arg("--socket")
        .arg(socket)
        .arg("--worker")
        .arg(worker)
        .args(["--seed-byte", "9"]);
    if seed {
        cmd.arg("--fixture-setup");
    }
    let mut process = Running(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "disposable runtime exited before socket"
        );
        assert!(
            Instant::now() < until,
            "disposable runtime socket timed out"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    process
}
fn app(socket: &Path, name: &str, byte: u8) -> IpcClient {
    IpcClient::connect(
        socket,
        [byte; 32],
        "fixture.tenant",
        name,
        "fixture.publisher",
    )
    .unwrap()
}

#[test]
#[ignore = "requires exact old and new disposable release binaries"]
fn old_serde_runtime_state_reopens_with_current_serializer_and_receipts() {
    let old = pinned(
        "ZH_SERDE_OLD_RUNTIME",
        &std::env::var("ZH_SERDE_OLD_RUNTIME_SHA").unwrap(),
    );
    let old_worker = pinned(
        "ZH_SERDE_OLD_WORKER",
        &std::env::var("ZH_SERDE_OLD_WORKER_SHA").unwrap(),
    );
    let new = pinned(
        "ZH_SERDE_NEW_RUNTIME",
        &std::env::var("ZH_SERDE_NEW_RUNTIME_SHA").unwrap(),
    );
    let new_worker = pinned(
        "ZH_SERDE_NEW_WORKER",
        &std::env::var("ZH_SERDE_NEW_WORKER_SHA").unwrap(),
    );
    assert_ne!(old, new);
    let scratch_path = std::env::temp_dir().join(format!(
        "zh-serde-compat-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch_path)
        .unwrap();
    let scratch = Scratch(scratch_path);
    let data = scratch.0.join("data");
    let first = scratch.0.join("before.sock");
    let second = scratch.0.join("after.sock");
    let old_process = boot(&old, &old_worker, &data, &first, true);
    let mut before = app(&first, "app.terminal", 1);
    let actions = before.call(empty_request("list_actions")).unwrap();
    assert!(actions.ok);
    let items: serde_json::Value = serde_json::from_str(&actions.body).unwrap();
    assert!(!items.as_array().unwrap().is_empty());
    let mut grant = empty_request("issue_grant");
    grant.action = "sales.lead.qualify".into();
    grant.capability = "arcum.host.arithmetic".into();
    grant.operation = "checked-add".into();
    grant.module = "module.lead.enrich".into();
    assert!(before.call(grant).unwrap().ok);
    let mut invoke = empty_request("invoke");
    invoke.action = "sales.lead.qualify".into();
    invoke.capability = "arcum.host.arithmetic".into();
    invoke.operation = "checked-add".into();
    invoke.module = "module.lead.enrich".into();
    invoke.idempotency_key = 87654;
    invoke.input = "{}".into();
    let receipt = before.call(invoke.clone()).unwrap();
    assert!(receipt.ok, "old fixture invocation denied");
    assert!(receipt.task_id > 0 && receipt.result.is_some());
    drop(before);
    drop(old_process);
    let _new_process = boot(&new, &new_worker, &data, &second, false);
    let mut after = app(&second, "app.terminal", 1);
    let observed = after.call(empty_request("list_actions")).unwrap();
    assert!(observed.ok);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&observed.body).unwrap(),
        items
    );
    let mut query = empty_request("observe");
    query.task_id = receipt.task_id;
    let recovered = after.call(query.clone()).unwrap();
    assert!(recovered.ok);
    assert_eq!(recovered.task_id, receipt.task_id);
    assert_eq!(recovered.result, receipt.result);
    let replay = after.call(invoke).unwrap();
    assert!(replay.ok, "old idempotency record not preserved");
    assert_eq!(replay.task_id, receipt.task_id);
    assert_eq!(replay.result, receipt.result);
    let mut other = app(&second, "app.sellxbuy", 2);
    assert!(!other.call(query).unwrap().ok);
    println!(
        "SERDE-DURABLE-COMPATIBILITY-PASS: old receipt, idempotency and tenant/app boundary retained"
    );
}
