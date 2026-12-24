mod common;

use common::*;
use mini_horizon_v2::contracts::{ClientId, PublisherId, TenantId};
use mini_horizon_v2::host_runtime::HostRuntimeError;
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use mini_horizon_v2::module_exec::ModuleSupervisor;
use std::time::Duration;
use zero_workload::contract::{
    CONTRACT_VERSION, OperatingMode, SecurityRequirement, SpawnRequest, WorkloadBinding,
};
use zero_workload::{WorkloadError, WorkloadRuntime};

fn prepare_host(dir: &std::path::Path) -> mini_horizon_v2::host_runtime::HostRuntime {
    let mut runtime = open_runtime(dir, OperatingMode::HostOs);
    enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    enroll_app(&mut runtime, "app.sellxbuy", SELLXBUY_SEED);
    let tenant = TenantId::new(TENANT).unwrap();
    runtime
        .register_capability_provider(&tenant, CAPABILITY, "arcum.host.native", OPERATION)
        .unwrap();
    for app in ["app.terminal", "app.sellxbuy"] {
        runtime
            .register_action(
                &tenant,
                &ClientId::new(app).unwrap(),
                &PublisherId::new(PUBLISHER).unwrap(),
                ACTION,
                CAPABILITY,
                Some(MODULE),
            )
            .unwrap();
    }
    let digest = [5; 32];
    let signature = sign_module(&runtime, digest);
    runtime
        .register_module(
            &tenant,
            &PublisherId::new(PUBLISHER).unwrap(),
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
fn host_os_two_app_isolation_restart_upgrade_rollback_and_revocation() {
    let dir = temp_dir("dual-host");
    let tenant = TenantId::new(TENANT).unwrap();
    {
        let mut runtime = prepare_host(&dir);
        let terminal = runtime
            .auth()
            .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
            .unwrap();
        let sellxbuy = runtime
            .auth()
            .enrolled_identity(&tenant, &ClientId::new("app.sellxbuy").unwrap())
            .unwrap();
        let grant = runtime
            .issue_grant(&terminal, ACTION, CAPABILITY, OPERATION, Some(MODULE))
            .unwrap();
        runtime
            .issue_grant(&sellxbuy, ACTION, CAPABILITY, OPERATION, Some(MODULE))
            .unwrap();
        let first = runtime
            .invoke(
                &terminal,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                31,
                b"terminal",
            )
            .unwrap();
        let second = runtime
            .invoke(
                &sellxbuy,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                32,
                b"sellxbuy",
            )
            .unwrap();
        assert_ne!(first.task_id, second.task_id);
        assert!(runtime.observe(&sellxbuy, first.task_id).is_err());
        runtime.revoke_grant(&grant).unwrap();
        assert!(
            runtime
                .invoke(
                    &terminal,
                    ACTION,
                    CAPABILITY,
                    OPERATION,
                    Some(MODULE),
                    33,
                    b"after-revoke",
                )
                .is_err()
        );
        let digest = [6; 32];
        let signature = sign_module(&runtime, digest);
        runtime
            .register_module(
                &tenant,
                &PublisherId::new(PUBLISHER).unwrap(),
                MODULE,
                ACTION,
                CAPABILITY,
                1,
                digest,
                signature,
            )
            .unwrap();
        assert_eq!(
            runtime
                .lookup_module(&tenant, MODULE)
                .unwrap()
                .descriptor
                .version
                .patch,
            1
        );
        runtime.supervisor().health(TENANT, MODULE).unwrap();
        runtime.rollback_module(&tenant, MODULE).unwrap();
        assert_eq!(
            runtime
                .lookup_module(&tenant, MODULE)
                .unwrap()
                .descriptor
                .version
                .patch,
            0
        );
    }

    let runtime = open_runtime(&dir, OperatingMode::HostOs);
    let terminal = runtime
        .auth()
        .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
        .unwrap();
    assert!(!runtime.receipts_for(&terminal).is_empty());
    let module = runtime.lookup_module(&tenant, MODULE).unwrap();
    assert_eq!(module.descriptor.version.patch, 0);
}

#[test]
fn live_uds_generated_style_clients_share_runtime() {
    let dir = temp_dir("dual-uds");
    let socket = dir.join("runtime.sock");
    {
        let _runtime = prepare_host(&dir);
    }
    let mut child = start_server(&dir, &socket);
    wait_for_socket(&socket);
    let mut terminal =
        IpcClient::connect(&socket, TERMINAL_SEED, TENANT, "app.terminal", PUBLISHER).unwrap();
    let mut lookup = empty_request("lookup_action");
    lookup.action = ACTION.to_owned();
    assert!(terminal.call(lookup).unwrap().ok);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn zero_native_fail_closed_without_host_os_fallback() {
    let mut runtime = WorkloadRuntime::zero_native_unready(1);
    let request = SpawnRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        required_profile: SecurityRequirement::ZeroProtected,
        binding: WorkloadBinding {
            tenant: TENANT.to_owned(),
            app: "app.terminal".to_owned(),
            publisher: PUBLISHER.to_owned(),
            manifest_id: "app.terminal".to_owned(),
            manifest_version: "1.0.0".to_owned(),
            provider: "arcum.host.native".to_owned(),
            capability: CAPABILITY.to_owned(),
            policy_generation: 1,
            task_attempt: 1,
        },
        executable: "/bin/true".to_owned(),
        args: Vec::new(),
        env: Default::default(),
        deadline: Duration::from_secs(1),
        resources: Default::default(),
        effect: zero_workload::EffectClass::Idempotent,
    };
    assert_eq!(
        runtime.spawn(request.clone()).unwrap_err(),
        WorkloadError::ZeroNotReady
    );
    let mut host_mode = request.clone();
    host_mode.mode = OperatingMode::HostOs;
    host_mode.required_profile = SecurityRequirement::HostManaged;
    assert_eq!(
        runtime.spawn(host_mode).unwrap_err(),
        WorkloadError::SilentDowngradeRejected
    );

    let dir = temp_dir("dual-zero");
    let mut host = host_runtime_zero(&dir);
    let tenant = TenantId::new(TENANT).unwrap();
    enroll_app(&mut host, "app.terminal", TERMINAL_SEED);
    let identity = host
        .auth()
        .enrolled_identity(&tenant, &ClientId::new("app.terminal").unwrap())
        .unwrap();
    assert_eq!(
        host.invoke(
            &identity,
            ACTION,
            CAPABILITY,
            OPERATION,
            Some(MODULE),
            1,
            b"{}",
        )
        .unwrap_err(),
        HostRuntimeError::Denied
    );
}

fn host_runtime_zero(dir: &std::path::Path) -> mini_horizon_v2::host_runtime::HostRuntime {
    open_runtime(dir, OperatingMode::ZeroNative)
}

#[test]
fn supervisor_reports_host_managed_profile() {
    let dir = temp_dir("profile");
    let supervisor = ModuleSupervisor::new(dir.join("work"), worker_path()).unwrap();
    assert_eq!(supervisor.profile_label(), "host-managed");
    let controls = supervisor.controls();
    assert!(controls.linux);
    let _ = controls.reduced_profile;
}
