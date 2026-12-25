mod common;

use common::*;
use mini_horizon_v2::auth::hex_encode;
use mini_horizon_v2::contracts::TenantId;
use mini_horizon_v2::ipc::{IpcRequest, IpcResponse, read_frame, write_frame};
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn owner_connect(socket: &std::path::Path) -> UnixStream {
    let mut stream = UnixStream::connect(socket).unwrap();
    let challenge: IpcResponse = serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
    assert!(challenge.ok);
    assert_eq!(challenge.body, "challenge");
    stream
}

fn owner_call(stream: &mut UnixStream, request: IpcRequest) -> IpcResponse {
    write_frame(stream, &serde_json::to_vec(&request).unwrap()).unwrap();
    serde_json::from_slice(&read_frame(stream).unwrap()).unwrap()
}
use zero_workload::contract::OperatingMode;

#[test]
fn rust_sdk_registers_invokes_observes_and_denies_cross_app() {
    let dir = temp_dir("ipc");
    let socket = dir.join("runtime.sock");
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
        enroll_app(&mut runtime, "app.sellxbuy", SELLXBUY_SEED);
        runtime
            .register_capability_provider(
                &TenantId::new(TENANT).unwrap(),
                CAPABILITY,
                "arcum.host.native",
                OPERATION,
            )
            .unwrap();
    }
    let mut child = start_server(&dir, &socket);
    wait_for_socket(&socket);

    let mut terminal =
        IpcClient::connect(&socket, TERMINAL_SEED, TENANT, "app.terminal", PUBLISHER).unwrap();
    let mut sellxbuy =
        IpcClient::connect(&socket, SELLXBUY_SEED, TENANT, "app.sellxbuy", PUBLISHER).unwrap();

    let mut register = empty_request("register_action");
    register.action = ACTION.to_owned();
    register.capability = CAPABILITY.to_owned();
    register.module = MODULE.to_owned();
    assert!(terminal.call(register.clone()).unwrap().ok);
    assert!(sellxbuy.call(register).unwrap().ok);

    let digest = [5; 32];
    let runtime = open_runtime(&dir, OperatingMode::HostOs);
    let signature = sign_module(&runtime, digest);
    drop(runtime);

    let mut module = empty_request("register_module");
    module.module = MODULE.to_owned();
    module.action = ACTION.to_owned();
    module.capability = CAPABILITY.to_owned();
    module.patch = 0;
    module.digest = hex_encode(&digest);
    module.package_signature = hex_encode(&signature);
    assert!(terminal.call(module).unwrap().ok);

    let mut grant = empty_request("issue_grant");
    grant.action = ACTION.to_owned();
    grant.capability = CAPABILITY.to_owned();
    grant.operation = OPERATION.to_owned();
    grant.module = MODULE.to_owned();
    assert!(terminal.call(grant.clone()).unwrap().ok);
    assert!(sellxbuy.call(grant).unwrap().ok);

    let mut invoke = empty_request("invoke");
    invoke.action = ACTION.to_owned();
    invoke.capability = CAPABILITY.to_owned();
    invoke.operation = OPERATION.to_owned();
    invoke.module = MODULE.to_owned();
    invoke.idempotency_key = 21;
    invoke.input = "{}".to_owned();
    let terminal_task = terminal.call(invoke.clone()).unwrap();
    assert!(terminal_task.ok, "{terminal_task:?}");
    invoke.idempotency_key = 22;
    let sell_task = sellxbuy.call(invoke).unwrap();
    assert!(sell_task.ok, "{sell_task:?}");
    assert_ne!(terminal_task.task_id, sell_task.task_id);

    let mut observe = empty_request("observe");
    observe.task_id = terminal_task.task_id;
    assert!(terminal.call(observe.clone()).unwrap().ok);
    let denied = sellxbuy.call(observe).unwrap();
    assert!(!denied.ok);
    assert!(denied.error.contains("cross-app") || denied.error.contains("denied"));

    let mut cancel = empty_request("cancel");
    cancel.task_id = terminal_task.task_id;
    let cancel_denied = sellxbuy.call(cancel).unwrap();
    assert!(!cancel_denied.ok);

    let _ = child.kill();
    let _ = child.wait();
    let _ = Stdio::null();
}

#[test]
fn unauthenticated_or_forged_handshake_is_denied() {
    let dir = temp_dir("ipc-auth");
    let socket = dir.join("runtime.sock");
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    }
    let mut child = start_server(&dir, &socket);
    wait_for_socket(&socket);
    let forged = IpcClient::connect(&socket, [3; 32], TENANT, "app.terminal", PUBLISHER);
    assert!(forged.is_err());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn runtime_owner_can_manage_local_pairing_without_app_handshake() {
    let dir = temp_dir("ipc-local-pairing");
    let socket = dir.join("runtime.sock");
    {
        let _runtime = open_runtime(&dir, OperatingMode::HostOs);
    }
    let mut child = start_server(&dir, &socket);
    wait_for_socket(&socket);
    let mut stream = owner_connect(&socket);

    let identity = owner_call(&mut stream, empty_request("local_identity"));
    assert!(identity.ok, "{identity:?}");
    let identity: serde_json::Value = serde_json::from_str(&identity.body).unwrap();
    let node_id = identity["node_id"].as_str().unwrap().to_owned();
    let public_key = identity["public_key"].as_str().unwrap().to_owned();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let mut issue = empty_request("local_pair_issue");
    issue.group_id = "lab-ipc".into();
    issue.member_node_id = node_id;
    issue.pairing_revision = 1;
    issue.expires_unix_ms = now + 60_000;
    let invitation = owner_call(&mut stream, issue);
    assert!(invitation.ok, "{invitation:?}");

    let mut apply = empty_request("local_pair_apply");
    apply.input = invitation.body.clone();
    apply.public_key = public_key.clone();
    let applied = owner_call(&mut stream, apply);
    assert!(applied.ok, "{applied:?}");
    let status: serde_json::Value = serde_json::from_str(&applied.body).unwrap();
    assert_eq!(status["local_role"], "local_master");
    assert_eq!(status["local_group_authority_active"], true);

    let status_response = owner_call(&mut stream, empty_request("local_pair_status"));
    assert!(status_response.ok);
    let status: serde_json::Value = serde_json::from_str(&status_response.body).unwrap();
    assert_eq!(status["arcum"], "not_installed");
    assert_eq!(status["arcum_menu_visibility"], "hidden");
    assert_eq!(status["global_management_authorized"], false);

    let unpaired = owner_call(&mut stream, empty_request("local_pair_unpair"));
    assert!(unpaired.ok, "{unpaired:?}");
    let status: serde_json::Value = serde_json::from_str(&unpaired.body).unwrap();
    assert_eq!(status["local_role"], "standalone");
    assert_eq!(status["local_group_authority_active"], false);

    let mut stale_apply = empty_request("local_pair_apply");
    stale_apply.input = invitation.body;
    stale_apply.public_key = public_key.clone();
    assert!(!owner_call(&mut stream, stale_apply).ok);

    let mut stale_issue = empty_request("local_pair_issue");
    stale_issue.group_id = "lab-ipc".into();
    stale_issue.member_node_id = identity["node_id"].as_str().unwrap().to_owned();
    stale_issue.pairing_revision = 1;
    stale_issue.expires_unix_ms = now + 60_000;
    assert!(!owner_call(&mut stream, stale_issue).ok);

    let mut renewed_issue = empty_request("local_pair_issue");
    renewed_issue.group_id = "lab-ipc".into();
    renewed_issue.member_node_id = identity["node_id"].as_str().unwrap().to_owned();
    renewed_issue.pairing_revision = 2;
    renewed_issue.expires_unix_ms = now + 60_000;
    let renewed = owner_call(&mut stream, renewed_issue);
    assert!(renewed.ok, "{renewed:?}");

    let mut renewed_apply = empty_request("local_pair_apply");
    renewed_apply.input = renewed.body;
    renewed_apply.public_key = public_key;
    let rejoined = owner_call(&mut stream, renewed_apply);
    assert!(rejoined.ok, "{rejoined:?}");
    let status: serde_json::Value = serde_json::from_str(&rejoined.body).unwrap();
    assert_eq!(status["local_role"], "local_master");
    assert_eq!(status["local_group_authority_active"], true);

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn local_pair_cli_creates_private_invitations_and_enforces_unpair_revision_floor() {
    let dir = temp_dir("local-pair-cli");
    let socket = dir.join("runtime.sock");
    {
        let _runtime = open_runtime(&dir, OperatingMode::HostOs);
    }
    let mut child = start_server(&dir, &socket);
    wait_for_socket(&socket);

    let cli = env!("CARGO_BIN_EXE_mini-horizon-local-pair");
    let cli_home = dir.join("cli-home");
    std::fs::create_dir_all(&cli_home).unwrap();
    let identity_output = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "identity"])
        .output()
        .unwrap();
    assert!(identity_output.status.success());
    let identity: serde_json::Value = serde_json::from_slice(&identity_output.stdout).unwrap();
    let public_key = identity["public_key"].as_str().unwrap().to_owned();

    let master_invitation = dir.join("master.invitation.json");
    let master_init = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "master-init",
            "lab-cli",
            "1",
            master_invitation.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        master_init.status.success(),
        "{}",
        String::from_utf8_lossy(&master_init.stderr)
    );
    assert_eq!(
        std::fs::metadata(&master_invitation)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let trust_dir = dir.join("local-pairing");
    let trust_file = trust_dir.join("trusted-masters.json");
    assert_eq!(
        std::fs::metadata(&trust_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&trust_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let trust_store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&trust_file).unwrap()).unwrap();
    assert_eq!(trust_store["lab-cli"], public_key);

    std::fs::set_permissions(&trust_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let insecure_store = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "list-pins"])
        .output()
        .unwrap();
    assert!(
        !insecure_store.status.success(),
        "trust store must reject permissive file modes"
    );
    std::fs::set_permissions(&trust_file, std::fs::Permissions::from_mode(0o600)).unwrap();

    let bad_data = dir.join("bad-data");
    let redirected_pairing = dir.join("redirected-pairing");
    std::fs::create_dir_all(&bad_data).unwrap();
    std::fs::create_dir_all(&redirected_pairing).unwrap();
    std::os::unix::fs::symlink(&redirected_pairing, bad_data.join("local-pairing")).unwrap();
    let symlink_store = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &bad_data)
        .args([socket.to_str().unwrap(), "list-pins"])
        .output()
        .unwrap();
    assert!(
        !symlink_store.status.success(),
        "trust store must reject a symlinked local-pairing directory"
    );

    let list_pins = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "list-pins"])
        .output()
        .unwrap();
    assert!(list_pins.status.success());
    let listed: serde_json::Value = serde_json::from_slice(&list_pins.stdout).unwrap();
    assert_eq!(listed["lab-cli"], public_key);

    let same_pin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "pin-master",
            "lab-cli",
            &public_key,
        ])
        .output()
        .unwrap();
    assert!(same_pin.status.success());
    let changed_pin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "pin-master",
            "lab-cli",
            &"f".repeat(64),
        ])
        .output()
        .unwrap();
    assert!(
        !changed_pin.status.success(),
        "pin-master must not rotate silently"
    );
    let replace_pin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "replace-master-pin",
            "lab-cli",
            &"f".repeat(64),
        ])
        .output()
        .unwrap();
    assert!(replace_pin.status.success());
    let restore_pin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "replace-master-pin",
            "lab-cli",
            &public_key,
        ])
        .output()
        .unwrap();
    assert!(restore_pin.status.success());

    let overwrite = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "master-init",
            "lab-cli",
            "2",
            master_invitation.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !overwrite.status.success(),
        "invitation file must not be overwritten"
    );

    let status = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["local_role"], "local_master");
    assert_eq!(status["local_group_authority_active"], true);

    let member_invitation = dir.join("member.invitation.json");
    let fake_member = "node-11111111111111111111111111111111";
    let issue_member = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "issue-member",
            "lab-cli",
            fake_member,
            "1",
            member_invitation.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        issue_member.status.success(),
        "{}",
        String::from_utf8_lossy(&issue_member.stderr)
    );
    assert_eq!(
        std::fs::metadata(&member_invitation)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let unpair = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "unpair"])
        .output()
        .unwrap();
    assert!(unpair.status.success());
    let old_apply = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "apply-pinned",
            master_invitation.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!old_apply.status.success());

    let renewed_master = dir.join("master-v2.invitation.json");
    let renewed = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "master-init",
            "lab-cli",
            "2",
            renewed_master.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        renewed.status.success(),
        "{}",
        String::from_utf8_lossy(&renewed.stderr)
    );
    let reapplied = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "apply-pinned",
            renewed_master.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        reapplied.status.success(),
        "{}",
        String::from_utf8_lossy(&reapplied.stderr)
    );

    let unpin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([socket.to_str().unwrap(), "unpin-master", "lab-cli"])
        .output()
        .unwrap();
    assert!(unpin.status.success());
    let apply_without_pin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "apply-pinned",
            renewed_master.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !apply_without_pin.status.success(),
        "apply-pinned must fail after unpin"
    );
    let repin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "pin-master",
            "lab-cli",
            &public_key,
        ])
        .output()
        .unwrap();
    assert!(repin.status.success());
    let apply_after_repin = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "apply-pinned",
            renewed_master.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(apply_after_repin.status.success());

    let renewed_member = dir.join("member-v2.invitation.json");
    let issue_member_v2 = Command::new(cli)
        .env("HOME", &cli_home)
        .env("ZERO_HORIZON_DATA_DIR", &dir)
        .args([
            socket.to_str().unwrap(),
            "issue-member",
            "lab-cli",
            fake_member,
            "2",
            renewed_member.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        issue_member_v2.status.success(),
        "{}",
        String::from_utf8_lossy(&issue_member_v2.stderr)
    );

    let _ = child.kill();
    let _ = child.wait();
}
