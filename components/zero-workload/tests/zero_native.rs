mod common;

use common::{host_spawn, zero_spawn};
use std::time::Duration;
use zero_workload::contract::{
    CONTRACT_VERSION, OperatingMode, QueryRequest, SecurityProfile, SpawnRequest, StopRequest,
};
use zero_workload::receipt::ReceiptFingerprint;
use zero_workload::zero_native::{
    FailClosedZeroNative, ZeroNativeAuthority, ZeroNativeBackend, ZeroNativeCall, ZeroNativeReceipt,
};
use zero_workload::{WorkloadError, WorkloadRuntime};

struct FixtureAuthority {
    ready: bool,
    revoked: bool,
    generation: u64,
    lease_expires_unix_ms: Option<u64>,
    receipt_fingerprint: ReceiptFingerprint,
    receipt_profile: SecurityProfile,
    receipt_generation: u64,
    receipt_lease: u64,
    spawn_calls: u32,
    receipt_task_id: u64,
    receipt_state_override: Option<u32>,
}

impl FixtureAuthority {
    fn ready() -> Self {
        Self {
            ready: true,
            revoked: false,
            generation: 1,
            lease_expires_unix_ms: Some(u64::MAX / 2),
            receipt_fingerprint: ReceiptFingerprint([7; 32]),
            receipt_profile: SecurityProfile::ZeroProtected,
            receipt_generation: 1,
            receipt_lease: u64::MAX / 2,
            spawn_calls: 0,
            receipt_task_id: 1,
            receipt_state_override: None,
        }
    }

    fn receipt(&self, call: ZeroNativeCall) -> ZeroNativeReceipt {
        let state = self
            .receipt_state_override
            .unwrap_or(if call == ZeroNativeCall::AppStop {
                3
            } else {
                1
            });
        ZeroNativeReceipt {
            call,
            fingerprint: self.receipt_fingerprint,
            policy_generation: self.receipt_generation,
            lease_expires_unix_ms: self.receipt_lease,
            profile: self.receipt_profile,
            cp167_task_id: self.receipt_task_id,
            cp167_state: state,
        }
    }
}

impl ZeroNativeAuthority for FixtureAuthority {
    fn ready(&self) -> bool {
        self.ready
    }
    fn policy_generation(&self) -> u64 {
        self.generation
    }
    fn lease_expires_unix_ms(&self) -> Option<u64> {
        self.lease_expires_unix_ms
    }
    fn revoked(&self) -> bool {
        self.revoked
    }
    fn app_spawn(&mut self, _request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        self.spawn_calls += 1;
        Ok(self.receipt(ZeroNativeCall::AppSpawn))
    }
    fn app_query(&mut self, _request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        Ok(self.receipt(ZeroNativeCall::AppQuery))
    }
    fn app_stop(&mut self, _request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        Ok(self.receipt(ZeroNativeCall::AppStop))
    }
}

#[test]
fn unreconciled_zero_native_runtime_fails_closed() {
    let mut runtime = WorkloadRuntime::zero_native_unready(1);
    assert_eq!(
        runtime.spawn(zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ZeroNotReady
    );
}

#[test]
fn fail_closed_interface_never_accepts_host_os_mode() {
    let backend = FailClosedZeroNative;
    let host = host_spawn("app.one", &["exit", "0"], Duration::from_secs(1));
    assert_eq!(
        backend.spawn(&host).unwrap_err(),
        WorkloadError::ModeMismatch
    );
}

#[test]
fn zero_not_ready_denies_and_does_not_run_host_os() {
    let mut backend = ZeroNativeBackend::new(Some(FixtureAuthority {
        ready: false,
        ..FixtureAuthority::ready()
    }));
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ZeroNotReady
    );

    let mut runtime = WorkloadRuntime::zero_native(
        1,
        FixtureAuthority {
            ready: false,
            ..FixtureAuthority::ready()
        },
    );
    assert_eq!(
        runtime.spawn(zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ZeroNotReady
    );
    // A Host OS request on a Zero-native runtime is a silent-downgrade attempt.
    let host = host_spawn("app.one", &["exit", "0"], Duration::from_secs(1));
    assert_eq!(
        runtime.spawn(host).unwrap_err(),
        WorkloadError::SilentDowngradeRejected
    );
}

#[test]
fn missing_authority_is_zero_not_ready() {
    let mut backend: ZeroNativeBackend<FixtureAuthority> = ZeroNativeBackend::new(None);
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ZeroNotReady
    );
}

#[test]
fn invalid_or_missing_receipt_is_denied() {
    let mut authority = FixtureAuthority::ready();
    authority.receipt_fingerprint = ReceiptFingerprint([0; 32]);
    let mut backend = ZeroNativeBackend::new(Some(authority));
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::InvalidReceipt
    );

    let mut authority = FixtureAuthority::ready();
    authority.receipt_profile = SecurityProfile::HostManaged;
    let mut backend = ZeroNativeBackend::new(Some(authority));
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
}

#[test]
fn expired_lease_denies_execution() {
    let mut authority = FixtureAuthority::ready();
    authority.lease_expires_unix_ms = Some(1);
    let mut backend = ZeroNativeBackend::with_clock(Some(authority), || 2);
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::ExpiredLease
    );
}

#[test]
fn revoked_or_stale_generation_denies_execution() {
    let mut authority = FixtureAuthority::ready();
    authority.revoked = true;
    let mut backend = ZeroNativeBackend::new(Some(authority));
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::StaleGeneration
    );

    let mut authority = FixtureAuthority::ready();
    authority.generation = 2;
    let mut backend = ZeroNativeBackend::new(Some(authority));
    assert_eq!(
        backend.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::StaleGeneration
    );
}

#[test]
fn verified_zero_native_receipt_is_accepted_without_host_fallback() {
    let mut runtime = WorkloadRuntime::zero_native(1, FixtureAuthority::ready());
    let spawned = runtime.spawn(zero_spawn("app.one")).expect("zero spawn");
    assert_eq!(spawned.admission.mode, OperatingMode::ZeroNative);
    assert_eq!(spawned.admission.profile, SecurityProfile::ZeroProtected);
    assert!(spawned.process.is_none());
}

#[test]
fn query_and_stop_use_typed_zero_native_calls() {
    let mut backend = ZeroNativeBackend::new(Some(FixtureAuthority::ready()));
    let spawn = backend.spawn(&zero_spawn("app.one")).unwrap();
    let query = QueryRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        binding: common::binding("app.one", 1),
        task_id: 1,
        receipt: spawn.fingerprint,
    };
    backend.query(&query).unwrap();
    let stop = StopRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        binding: common::binding("app.one", 1),
        task_id: 1,
        receipt: spawn.fingerprint,
    };
    backend.stop(&stop).unwrap();
}

#[test]
fn mismatched_native_task_or_unrecognized_state_cannot_close() {
    let query = QueryRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::ZeroNative,
        binding: common::binding("app.one", 1),
        task_id: 1,
        receipt: ReceiptFingerprint([7; 32]),
    };
    let stop = StopRequest {
        contract_version: query.contract_version,
        mode: query.mode,
        binding: query.binding.clone(),
        task_id: query.task_id,
        receipt: query.receipt,
    };
    let mut wrong = ZeroNativeBackend::new(Some(FixtureAuthority {
        receipt_task_id: 2,
        ..FixtureAuthority::ready()
    }));
    assert_eq!(
        wrong.query(&query).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
    assert_eq!(
        wrong.stop(&stop).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
    for state in [0, 4, u32::MAX] {
        let mut invalid = ZeroNativeBackend::new(Some(FixtureAuthority {
            receipt_state_override: Some(state),
            ..FixtureAuthority::ready()
        }));
        assert_eq!(
            invalid.spawn(&zero_spawn("app.one")).unwrap_err(),
            WorkloadError::InvalidReceipt
        );
        assert_eq!(
            invalid.query(&query).unwrap_err(),
            WorkloadError::InvalidReceipt
        );
        assert_eq!(
            invalid.stop(&stop).unwrap_err(),
            WorkloadError::InvalidReceipt
        );
    }
    let mut running = ZeroNativeBackend::new(Some(FixtureAuthority {
        receipt_state_override: Some(1),
        ..FixtureAuthority::ready()
    }));
    assert_eq!(
        running.stop(&stop).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
    let mut zero = ZeroNativeBackend::new(Some(FixtureAuthority {
        receipt_task_id: 0,
        ..FixtureAuthority::ready()
    }));
    assert_eq!(
        zero.spawn(&zero_spawn("app.one")).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
}

#[test]
fn duplicate_broker_task_id_does_not_overwrite_admission() {
    let mut runtime = WorkloadRuntime::zero_native(1, FixtureAuthority::ready());
    let first = runtime.spawn(zero_spawn("app.one")).unwrap();
    assert_eq!(
        runtime.spawn(zero_spawn("app.two")).unwrap_err(),
        WorkloadError::InvalidReceipt
    );
    let live = runtime
        .query(QueryRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::ZeroNative,
            binding: first.admission.binding.clone(),
            task_id: first.task.task_id,
            receipt: first.admission.fingerprint,
        })
        .unwrap();
    assert_eq!(live.admission.binding, first.admission.binding);
}
