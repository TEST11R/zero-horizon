mod common;

use common::*;
use mini_horizon_v2::auth::hex_encode;
use mini_horizon_v2::contracts::TenantId;
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use std::process::Stdio;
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
