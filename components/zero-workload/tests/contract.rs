mod common;

use common::{binding, host_spawn, zero_spawn};
use std::time::Duration;
use zero_workload::contract::{CONTRACT_VERSION, OperatingMode, SecurityRequirement};
use zero_workload::{WorkloadError, WorkloadRuntime};

#[test]
fn contract_version_is_explicit_and_unknown_versions_are_rejected() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let mut request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    request.contract_version = CONTRACT_VERSION + 1;
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::UnsupportedContract
    );
}

#[test]
fn spawn_binds_trusted_identity_manifest_provider_generation_and_attempt() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    let spawned = runtime.spawn(request.clone()).expect("spawn");
    assert_eq!(spawned.admission.binding, request.binding);
    assert_eq!(spawned.admission.policy_generation, 1);
    assert_eq!(spawned.task.attempt, 1);
    spawned.admission.verify_fingerprint().unwrap();
    assert_eq!(spawned.admission.mode, OperatingMode::HostOs);
}

#[test]
fn host_os_never_labels_execution_zero_protected() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn(
            "app.one",
            &["sleep", "50"],
            Duration::from_secs(2),
        ))
        .unwrap();
    assert_eq!(
        spawned.admission.profile,
        zero_workload::SecurityProfile::HostManaged
    );
    let _ = runtime.stop(zero_workload::StopRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::HostOs,
        binding: spawned.admission.binding.clone(),
        task_id: spawned.task.task_id,
        receipt: spawned.admission.fingerprint,
    });
}

#[test]
fn zero_only_requirement_is_rejected_in_host_os_mode() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let mut request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    request.required_profile = SecurityRequirement::ZeroProtected;
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::ZeroOnlyRejectedInHostOs
    );
}

#[test]
fn invalid_identity_and_relative_executable_are_rejected() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let mut request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    request.binding.app = "APP ONE".into();
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::InvalidIdentity
    );

    let mut request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    request.executable = "zw-test-helper".into();
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::InvalidExecutable
    );
}

#[test]
fn stale_generation_is_denied_before_spawn() {
    let mut runtime = WorkloadRuntime::host_os(1);
    runtime.revoke_generation();
    let request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::StaleGeneration
    );
}

#[test]
fn zero_native_request_on_host_runtime_does_not_run() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let request = zero_spawn("app.one");
    assert_eq!(
        runtime.spawn(request).unwrap_err(),
        WorkloadError::ModeMismatch
    );
}

#[test]
fn binding_helper_is_scoped() {
    let one = binding("app.one", 1);
    let two = binding("app.two", 1);
    assert!(!one.same_scope(&two));
}
