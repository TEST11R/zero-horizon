mod common;

use common::*;
use mini_horizon_v2::contracts::{ClientId, TenantId};
use mini_horizon_v2::host_runtime::{HostRuntime, HostRuntimeError};
use std::time::{SystemTime, UNIX_EPOCH};
use zero_workload::WorkloadError;
use zero_workload::cp167::Cp167Harness;

fn lease() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000
}

fn prepare_zero(dir: &std::path::Path, socket: &std::path::Path) -> HostRuntime {
    let mut runtime = HostRuntime::create_zero_native_cp167_test_harness(
        dir,
        worker_path(),
        AUTH_SEED,
        socket,
        1,
        lease(),
    )
    .unwrap();
    enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    let tenant = TenantId::new(TENANT).unwrap();
    runtime
        .register_capability_provider(&tenant, CAPABILITY, "arcum.host.native", OPERATION)
        .unwrap();
    runtime
        .register_action(
            &tenant,
            &ClientId::new("app.terminal").unwrap(),
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            ACTION,
            CAPABILITY,
            Some(MODULE),
        )
        .unwrap();
    let digest = [5; 32];
    let signature = sign_module(&runtime, digest);
    runtime
        .register_module(
            &tenant,
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            MODULE,
            ACTION,
            CAPABILITY,
            0,
            digest,
            signature,
        )
        .unwrap();
    runtime
}

#[test]
fn mini_horizon_zero_native_cp167_action_path_succeeds_with_valid_receipt() {
    let dir = temp_dir("mh-cp167-ok");
    let harness = Cp167Harness::start(&dir.join("zero"), false).unwrap();
    let mut runtime = prepare_zero(&dir, &harness.broker_socket);
    let tenant = TenantId::new(TENANT).unwrap();
    let identity = runtime
        .auth()
        .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
        .unwrap();
    runtime
        .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
        .unwrap();
    let receipt = runtime
        .invoke(
            &identity,
            ACTION,
            CAPABILITY,
            OPERATION,
            Some(MODULE),
            77,
            b"zero",
        )
        .expect("Zero-native CP167 invoke");
    assert!(receipt.task_id > 0);
}

#[test]
fn mini_horizon_zero_native_fail_closed_on_missing_broker_and_never_falls_back() {
    let dir = temp_dir("mh-cp167-missing");
    let mut runtime = open_runtime(&dir, zero_workload::contract::OperatingMode::ZeroNative);
    enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    let tenant = TenantId::new(TENANT).unwrap();
    runtime
        .register_capability_provider(&tenant, CAPABILITY, "arcum.host.native", OPERATION)
        .unwrap();
    runtime
        .register_action(
            &tenant,
            &ClientId::new("app.terminal").unwrap(),
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            ACTION,
            CAPABILITY,
            Some(MODULE),
        )
        .unwrap();
    let digest = [5; 32];
    let signature = sign_module(&runtime, digest);
    runtime
        .register_module(
            &tenant,
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            MODULE,
            ACTION,
            CAPABILITY,
            0,
            digest,
            signature,
        )
        .unwrap();
    let identity = runtime
        .auth()
        .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
        .unwrap();
    runtime
        .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
        .unwrap();
    assert_eq!(
        runtime
            .invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                78,
                b"zero",
            )
            .unwrap_err(),
        HostRuntimeError::Denied
    );
}

#[test]
fn mini_horizon_zero_native_denies_revoked_generation_and_expired_lease() {
    let dir = temp_dir("mh-cp167-deny");
    let harness = Cp167Harness::start(&dir.join("zero"), false).unwrap();
    let expired = HostRuntime::create_zero_native_cp167_test_harness(
        dir.join("expired"),
        worker_path(),
        AUTH_SEED,
        &harness.broker_socket,
        1,
        1,
    );
    assert!(
        expired.is_err() || {
            let mut runtime = expired.unwrap();
            enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
            let tenant = TenantId::new(TENANT).unwrap();
            runtime
                .register_capability_provider(&tenant, CAPABILITY, "arcum.host.native", OPERATION)
                .unwrap();
            runtime
                .register_action(
                    &tenant,
                    &ClientId::new("app.terminal").unwrap(),
                    &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
                    ACTION,
                    CAPABILITY,
                    Some(MODULE),
                )
                .unwrap();
            let digest = [5; 32];
            let signature = sign_module(&runtime, digest);
            runtime
                .register_module(
                    &tenant,
                    &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
                    MODULE,
                    ACTION,
                    CAPABILITY,
                    0,
                    digest,
                    signature,
                )
                .unwrap();
            let identity = runtime
                .auth()
                .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
                .unwrap();
            runtime
                .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
                .unwrap();
            runtime
                .invoke(
                    &identity,
                    ACTION,
                    CAPABILITY,
                    OPERATION,
                    Some(MODULE),
                    79,
                    b"zero",
                )
                .is_err()
        }
    );

    let mut runtime = prepare_zero(&dir.join("revoke"), &harness.broker_socket);
    let tenant = TenantId::new(TENANT).unwrap();
    let identity = runtime
        .auth()
        .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
        .unwrap();
    let grant = runtime
        .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
        .unwrap();
    runtime.revoke_grant(&grant).unwrap();
    assert_eq!(
        runtime
            .invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                80,
                b"zero",
            )
            .unwrap_err(),
        HostRuntimeError::Auth(mini_horizon_v2::auth::AuthError::Denied)
    );
    let _ = WorkloadError::ZeroNotReady;
}
