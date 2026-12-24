mod common;

use common::{helper, host_spawn};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};
use zero_workload::contract::{
    CONTRACT_VERSION, CleanupStatus, ExitState, OperatingMode, QueryRequest, SecurityProfile,
    StopRequest,
};
use zero_workload::host_detect::{ControlState, detect_host_controls};
use zero_workload::host_os::HostOsBackend;
use zero_workload::{WorkloadError, WorkloadRuntime};

fn wait_until_terminal(runtime: &mut WorkloadRuntime, spawned: &zero_workload::SpawnResult) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let status = runtime
            .query(QueryRequest {
                contract_version: CONTRACT_VERSION,
                mode: OperatingMode::HostOs,
                binding: spawned.admission.binding.clone(),
                task_id: spawned.task.task_id,
                receipt: spawned.admission.fingerprint,
            })
            .expect("query");
        if status.exit != ExitState::Running {
            return;
        }
        if Instant::now() >= deadline {
            panic!("task did not terminate");
        }
        thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn detect_host_controls_reports_actual_availability() {
    let report = detect_host_controls();
    assert!(report.linux);
    assert_eq!(report.effective_uid, Some(nix_uid()));
    if report.effective_uid == Some(0) {
        assert_eq!(report.unprivileged, ControlState::Unavailable);
    } else {
        assert_eq!(report.unprivileged, ControlState::Available);
    }
    // Missing or unenforced controls must keep the profile reduced rather than
    // silently claiming a complete Zero-protected or fully isolated host.
    if report.cgroup_writable != ControlState::Available
        || report.namespaces != ControlState::Available
        || report.seccomp != ControlState::Available
    {
        assert!(report.reduced_profile);
    }
}

fn nix_uid() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| {
                        rest.split_whitespace()
                            .nth(1)
                            .or_else(|| rest.split_whitespace().next())
                    })
                    .and_then(|value| value.parse().ok())
            })
        })
        .unwrap()
}

#[test]
fn host_backend_refuses_root_and_degraded_unprivileged_state() {
    let mut report = detect_host_controls();
    report.effective_uid = Some(0);
    report.unprivileged = ControlState::Unavailable;
    let backend = HostOsBackend::with_controls(report);
    let request = host_spawn("app.one", &["exit", "0"], Duration::from_secs(2));
    assert_eq!(
        backend.admit(&request).unwrap_err(),
        WorkloadError::HostRootRejected
    );
}

#[test]
fn missing_controls_are_visible_on_the_runtime_report() {
    let runtime = WorkloadRuntime::host_os(1);
    let report = runtime.host_controls();
    assert_eq!(report.linux, cfg!(target_os = "linux"));
    // The Host OS profile is host-managed even when every probed control exists.
    assert_ne!(
        zero_workload::host_os::HostOsBackend::new().profile(),
        SecurityProfile::ZeroProtected
    );
}

#[test]
fn positive_spawn_query_and_clean_exit() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn(
            "app.one",
            &["exit", "0"],
            Duration::from_secs(2),
        ))
        .unwrap();
    wait_until_terminal(&mut runtime, &spawned);
    let status = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(status.exit, ExitState::Exited { code: 0 });
    assert_eq!(status.cleanup, CleanupStatus::Complete);
    assert_eq!(status.profile, SecurityProfile::HostManaged);
    assert!(status.execution.is_some());
}

#[test]
fn process_crash_is_observed_and_reaped() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["crash"], Duration::from_secs(2)))
        .unwrap();
    wait_until_terminal(&mut runtime, &spawned);
    let status = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    match status.exit {
        ExitState::Signaled { .. } | ExitState::Exited { .. } | ExitState::Failed => {}
        other => panic!("expected crash exit, got {other:?}"),
    }
    assert_eq!(status.cleanup, CleanupStatus::Complete);
}

#[test]
fn timeout_stops_and_reaps_the_process() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["hang"], Duration::from_millis(150)))
        .unwrap();
    let pid = spawned.process.unwrap().pid;
    wait_until_terminal(&mut runtime, &spawned);
    let status = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(status.exit, ExitState::TimedOut);
    assert_eq!(status.cleanup, CleanupStatus::Complete);
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn cancellation_stops_and_reaps_the_process() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["hang"], Duration::from_secs(5)))
        .unwrap();
    let pid = spawned.process.unwrap().pid;
    let status = runtime
        .stop(StopRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(status.exit, ExitState::Cancelled);
    assert_eq!(status.cleanup, CleanupStatus::Complete);
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn stale_or_invalid_receipt_is_denied() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["hang"], Duration::from_secs(5)))
        .unwrap();
    let mut bad = spawned.admission.fingerprint;
    bad.0[0] ^= 0xff;
    let err = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: bad,
        })
        .unwrap_err();
    assert_eq!(err, WorkloadError::InvalidReceipt);

    runtime.revoke_generation();
    let err = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap_err();
    assert_eq!(err, WorkloadError::StaleGeneration);
}

#[test]
fn child_runs_unprivileged_with_bounded_fds_and_no_new_privs() {
    if detect_host_controls().effective_uid == Some(0) {
        panic!("Host OS tests must not run as root");
    }
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["nnp"], Duration::from_secs(2)))
        .unwrap();
    wait_until_terminal(&mut runtime, &spawned);
    let status = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(status.exit, ExitState::Exited { code: 0 });

    // Open an inheritable descriptor in the parent; the child must not see it.
    let file = File::open("/dev/null").unwrap();
    let fd = file.as_raw_fd();
    assert!(fd > 2);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["fds"], Duration::from_secs(2)))
        .unwrap();
    wait_until_terminal(&mut runtime, &spawned);
    let status = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            binding: spawned.admission.binding.clone(),
            task_id: spawned.task.task_id,
            receipt: spawned.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(status.exit, ExitState::Exited { code: 0 });
    let _ = helper();
}

#[test]
fn non_idempotent_uncertain_work_is_not_retried() {
    let mut runtime = WorkloadRuntime::host_os(1);
    let spawned = runtime
        .spawn(host_spawn("app.one", &["hang"], Duration::from_secs(5)))
        .unwrap();
    assert!(!runtime.retry_allowed(spawned.task.task_id).unwrap());
    let _ = runtime.stop(StopRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::HostOs,
        binding: spawned.admission.binding.clone(),
        task_id: spawned.task.task_id,
        receipt: spawned.admission.fingerprint,
    });
}
