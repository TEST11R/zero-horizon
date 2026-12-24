#![allow(dead_code)]

use mini_horizon_v2::auth::LocalEd25519Authority;
use mini_horizon_v2::contracts::{ClientId, PublisherId, TenantId};
use mini_horizon_v2::host_runtime::HostRuntime;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use zero_workload::contract::OperatingMode;

pub const TENANT: &str = "fixture.tenant";
pub const PUBLISHER: &str = "fixture.publisher";
pub const CAPABILITY: &str = "arcum.host.arithmetic";
pub const OPERATION: &str = "checked-add";
pub const ACTION: &str = "sales.lead.qualify";
pub const MODULE: &str = "module.lead.enrich";
pub const AUTH_SEED: [u8; 32] = [9; 32];
pub const TERMINAL_SEED: [u8; 32] = [1; 32];
pub const SELLXBUY_SEED: [u8; 32] = [2; 32];

pub fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zh-runtime-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_zh-module-worker"))
}

pub fn open_runtime(dir: &Path, mode: OperatingMode) -> HostRuntime {
    HostRuntime::create(dir, worker_path(), AUTH_SEED, mode).unwrap()
}

pub fn enroll_app(runtime: &mut HostRuntime, app: &str, seed: [u8; 32]) {
    let auth_seed = AUTH_SEED;
    let signer = LocalEd25519Authority::from_seed(auth_seed);
    let public = { mini_horizon_v2::auth::public_from_seed(&seed) };
    let enrollment = signer.sign_enrollment(
        &TenantId::new(TENANT).unwrap(),
        &ClientId::new(app).unwrap(),
        &PublisherId::new(PUBLISHER).unwrap(),
        public,
    );
    runtime
        .enroll_signed(&enrollment, CAPABILITY, OPERATION)
        .unwrap();
}

pub fn sign_module(runtime: &HostRuntime, digest: [u8; 32]) -> [u8; 64] {
    runtime
        .auth()
        .sign_package(&PublisherId::new(PUBLISHER).unwrap(), &digest)
}

pub fn start_server(dir: &Path, socket: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_mini-horizon-runtime"))
        .args([
            "--data-dir",
            dir.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
            "--worker",
            worker_path().to_str().unwrap(),
            "--seed-byte",
            "9",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

pub fn wait_for_socket(socket: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socket.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("runtime socket did not appear");
}
