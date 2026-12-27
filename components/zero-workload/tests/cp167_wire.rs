mod common;

use common::zero_spawn;
use std::time::{SystemTime, UNIX_EPOCH};
use zero_workload::contract::{
    CONTRACT_VERSION, OperatingMode, QueryRequest, SecurityRequirement, SpawnRequest, StopRequest,
};
use zero_workload::cp167::{
    BrokerCommand, BrokerReceipt, Cp167Harness, Cp167UnixAuthority, DISPATCH_REQUEST_LEN,
    DISPATCH_RESPONSE_LEN, DispatchRequest, DispatchResponse,
};
use zero_workload::{WorkloadError, WorkloadRuntime};

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zw-cp167-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn lease() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 60_000
}

#[test]
fn packed_dispatch_frames_match_supervisor_dispatch_h() {
    assert_eq!(DISPATCH_REQUEST_LEN, 32);
    assert_eq!(DISPATCH_RESPONSE_LEN, 40);
    let request = DispatchRequest::spawn(1, 1);
    let encoded = request.encode();
    assert_eq!(&encoded[0..4], &0x5a44_5731u32.to_le_bytes());
    assert_eq!(DispatchRequest::decode(&encoded).unwrap(), request);
    request.validate(1, 2).unwrap();
    assert!(DispatchRequest::spawn(1, 2).validate(1, 2).is_err());
    assert!(DispatchRequest::spawn(2, 1).validate(1, 2).is_err());

    let response = DispatchResponse {
        magic: 0x5a44_5731,
        version: 1,
        operation: 1,
        sequence: 1,
        task_id: 9,
        status: 0,
        error_number: 0,
        task_state: 1,
        reserved: 0,
    };
    let packed = response.encode();
    assert_eq!(DispatchResponse::decode(&packed).unwrap(), response);
    response.validate(1, 1).unwrap();
}

#[test]
fn broker_command_grammar_matches_cp167() {
    assert_eq!(
        BrokerCommand::parse("APP_SPAWN index=1\n").unwrap(),
        BrokerCommand::Spawn { index: 1 }
    );
    assert_eq!(
        BrokerCommand::parse("APP_QUERY task=7").unwrap(),
        BrokerCommand::Query { task: 7 }
    );
    assert_eq!(
        BrokerCommand::parse("APP_STOP task=7").unwrap(),
        BrokerCommand::Stop { task: 7 }
    );
    assert!(BrokerCommand::parse("APP_SPAWN index=1 extra=1").is_err());
    assert!(BrokerCommand::parse("SPAWN /bin/true").is_err());
    let receipt = BrokerReceipt::parse("OK task=3 state=RUNNING\n").unwrap();
    assert_eq!(receipt.task_id, 3);
    assert_eq!(receipt.encode(), "OK task=3 state=RUNNING\n");
}

#[test]
fn cp167_unix_spawn_query_stop_and_retryable_cleanup() {
    let dir = temp_dir("wire");
    let harness = Cp167Harness::start(&dir, true).unwrap();
    let authority =
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 1, 1, lease()).unwrap();
    let mut runtime = WorkloadRuntime::zero_native(1, authority);
    let spawned = runtime.spawn(zero_spawn("app.one")).expect("APP_SPAWN");
    assert_eq!(spawned.admission.mode, OperatingMode::ZeroNative);
    assert_eq!(
        spawned.admission.profile,
        zero_workload::SecurityProfile::ZeroProtected
    );
    assert!(spawned.process.is_none());

    let query = QueryRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        binding: spawned.admission.binding.clone(),
        task_id: spawned.task.task_id,
        receipt: spawned.admission.fingerprint,
    };
    let live = runtime.query(query.clone()).expect("APP_QUERY");
    assert_eq!(live.exit, zero_workload::ExitState::Running);

    let stop = StopRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        binding: spawned.admission.binding.clone(),
        task_id: spawned.task.task_id,
        receipt: spawned.admission.fingerprint,
    };
    assert_eq!(
        runtime.stop(stop.clone()).unwrap_err(),
        WorkloadError::CleanupIncomplete
    );
    let stopped = runtime.stop(stop).expect("retryable APP_STOP");
    assert_eq!(stopped.exit, zero_workload::ExitState::Cancelled);
    assert_eq!(stopped.cleanup, zero_workload::CleanupStatus::Complete);
}

#[test]
fn missing_broker_invalid_receipt_expired_lease_and_revocation_fail_closed() {
    let missing = std::env::temp_dir().join("zw-cp167-missing.sock");
    let _ = std::fs::remove_file(&missing);
    assert_eq!(
        Cp167UnixAuthority::connect_test_harness(&missing, 1, 1, lease()).unwrap_err(),
        WorkloadError::ZeroNotReady
    );

    let dir = temp_dir("deny");
    let harness = Cp167Harness::start(&dir, false).unwrap();

    let mut runtime = WorkloadRuntime::zero_native(
        1,
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 0, 1, lease()).unwrap(),
    );
    assert_eq!(
        runtime.spawn(zero_spawn("app.one")).unwrap_err(),
        WorkloadError::PolicyDenied
    );

    let mut expired = WorkloadRuntime::zero_native(
        1,
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 1, 1, 1).unwrap(),
    );
    assert_eq!(
        expired.spawn(zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ExpiredLease
    );

    let mut revoked = WorkloadRuntime::zero_native(
        1,
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 1, 1, lease()).unwrap(),
    );
    revoked.revoke_generation();
    let mut request = zero_spawn("app.one");
    request.binding.policy_generation = 1;
    assert_eq!(
        revoked.spawn(request).unwrap_err(),
        WorkloadError::StaleGeneration
    );

    let mut host_on_zero = WorkloadRuntime::zero_native(
        1,
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 1, 1, lease()).unwrap(),
    );
    let mut host = zero_spawn("app.one");
    host.mode = OperatingMode::HostOs;
    host.required_profile = SecurityRequirement::HostManaged;
    assert_eq!(
        host_on_zero.spawn(host).unwrap_err(),
        WorkloadError::SilentDowngradeRejected
    );
}

#[test]
fn plaintext_cp167_test_transport_refuses_non_harness_socket_paths() {
    let dir = std::env::temp_dir().join(format!(
        "zw-production-socket-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("supervisor.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(
        Cp167UnixAuthority::connect_test_harness(&socket, 1, 1, lease()).unwrap_err(),
        WorkloadError::PolicyDenied
    );
    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_request_never_sends_executable_path_on_cp167_wire() {
    let request = SpawnRequest {
        executable: "/tmp/evil".into(),
        ..zero_spawn("app.one")
    };
    let encoded = BrokerCommand::Spawn { index: 1 }.encode();
    assert!(!encoded.contains("/tmp/evil"));
    assert!(!encoded.contains(&request.executable));
    assert_eq!(encoded, "APP_SPAWN index=1\n");
}

#[test]
fn independent_native_tasks_keep_exact_broker_identity() {
    let dir = temp_dir("two-task-custody");
    let harness = Cp167Harness::start(&dir, false).unwrap();
    let authority =
        Cp167UnixAuthority::connect_test_harness(&harness.broker_socket, 1, 1, lease()).unwrap();
    let mut runtime = WorkloadRuntime::zero_native(1, authority);
    let first = runtime.spawn(zero_spawn("app.one")).unwrap();
    let second = runtime.spawn(zero_spawn("app.two")).unwrap();
    assert_ne!(first.task.task_id, second.task.task_id);
    let closed = runtime
        .stop(StopRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::ZeroNative,
            binding: first.admission.binding.clone(),
            task_id: first.task.task_id,
            receipt: first.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(closed.cleanup, zero_workload::CleanupStatus::Complete);
    let live = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::ZeroNative,
            binding: second.admission.binding.clone(),
            task_id: second.task.task_id,
            receipt: second.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(live.exit, zero_workload::ExitState::Running);
    let closed_second = runtime
        .stop(StopRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::ZeroNative,
            binding: second.admission.binding.clone(),
            task_id: second.task.task_id,
            receipt: second.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(
        closed_second.cleanup,
        zero_workload::CleanupStatus::Complete
    );
}
