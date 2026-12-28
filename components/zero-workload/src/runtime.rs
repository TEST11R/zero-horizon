//! Mode-selecting Zero Workload runtime. No silent downgrade.

#[path = "capture.rs"]
pub mod capture;
use crate::contract::{
    CleanupStatus, ExecutionReceipt, ExitState, OperatingMode, QueryRequest, SecurityProfile,
    SecurityRequirement, SpawnRequest, SpawnResult, StopRequest, TaskIdentity,
};
use crate::error::WorkloadError;
use crate::host_os::HostOsBackend;
use crate::receipt::{AdmissionReceipt, ReceiptFingerprint, execution_fingerprint};
use crate::zero_native::{FailClosedZeroNative, ZeroNativeAuthority, ZeroNativeBackend};
use std::collections::HashMap;
use std::time::Instant;

/// Runtime configuration. Mode is explicit and immutable for the process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeConfig {
    pub mode: OperatingMode,
    pub policy_generation: u64,
}

/// Observable task status returned by query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadStatus {
    pub task: TaskIdentity,
    pub mode: OperatingMode,
    pub profile: SecurityProfile,
    pub exit: ExitState,
    pub cleanup: CleanupStatus,
    pub admission: AdmissionReceipt,
    pub execution: Option<ExecutionReceipt>,
}

struct TaskRecord {
    binding_generation: u64,
    admission: AdmissionReceipt,
    exit: ExitState,
    cleanup: CleanupStatus,
    execution: Option<ExecutionReceipt>,
    effect: crate::contract::EffectClass,
    uncertain: bool,
}

/// Shared spawn/query/stop runtime.
pub struct WorkloadRuntime<A = FailClosedZeroNative> {
    config: RuntimeConfig,
    next_task: u64,
    host: HostOsBackend,
    zero: ZeroSlot<A>,
    tasks: HashMap<u64, TaskRecord>,
}

enum ZeroSlot<A> {
    FailClosed,
    Authority(ZeroNativeBackend<A>),
}

impl WorkloadRuntime<FailClosedZeroNative> {
    /// Host OS runtime. Zero-native requests fail closed.
    pub fn host_os(policy_generation: u64) -> Self {
        Self {
            config: RuntimeConfig {
                mode: OperatingMode::HostOs,
                policy_generation,
            },
            next_task: 1,
            host: HostOsBackend::new(),
            zero: ZeroSlot::FailClosed,
            tasks: HashMap::new(),
        }
    }

    /// Zero-native runtime with no reconciled authority. Always fail-closed.
    pub fn zero_native_unready(policy_generation: u64) -> Self {
        Self {
            config: RuntimeConfig {
                mode: OperatingMode::ZeroNative,
                policy_generation,
            },
            next_task: 1,
            host: HostOsBackend::new(),
            zero: ZeroSlot::FailClosed,
            tasks: HashMap::new(),
        }
    }
}

impl WorkloadRuntime<crate::cp167::BoundZeroAuthority> {
    /// Host OS runtime that keeps a fail-closed Zero slot and never downgrades.
    pub fn host_os_bound(policy_generation: u64) -> Self {
        let mut runtime = Self::zero_native(
            policy_generation,
            crate::cp167::BoundZeroAuthority::fail_closed(),
        );
        runtime.config.mode = OperatingMode::HostOs;
        runtime
    }
}

impl<A: ZeroNativeAuthority> WorkloadRuntime<A> {
    pub fn zero_native(policy_generation: u64, authority: A) -> Self {
        Self {
            config: RuntimeConfig {
                mode: OperatingMode::ZeroNative,
                policy_generation,
            },
            next_task: 1,
            host: HostOsBackend::new(),
            zero: ZeroSlot::Authority(ZeroNativeBackend::new(Some(authority))),
            tasks: HashMap::new(),
        }
    }

    /// Resume host allocation above durable task IDs. No process handle is
    /// reconstructed from a saved PID, and CP167 owns its own numbering.
    pub fn resume_host_ids(&mut self, last: u64) -> Result<(), WorkloadError> {
        if self.config.mode != OperatingMode::HostOs || !self.tasks.is_empty() {
            return Err(WorkloadError::ModeMismatch);
        }
        self.next_task = self
            .next_task
            .max(last.checked_add(1).ok_or(WorkloadError::PolicyDenied)?);
        Ok(())
    }

    pub fn mode(&self) -> OperatingMode {
        self.config.mode
    }

    pub fn policy_generation(&self) -> u64 {
        self.config.policy_generation
    }

    pub fn revoke_generation(&mut self) {
        self.config.policy_generation = self.config.policy_generation.saturating_add(1);
    }

    pub fn host_controls(&self) -> &crate::host_detect::HostControlReport {
        self.host.controls()
    }

    pub fn spawn(&mut self, request: SpawnRequest) -> Result<SpawnResult, WorkloadError> {
        request.validate()?;
        if request.mode != self.config.mode {
            return Err(if self.config.mode == OperatingMode::ZeroNative {
                WorkloadError::SilentDowngradeRejected
            } else {
                WorkloadError::ModeMismatch
            });
        }
        if request.binding.policy_generation != self.config.policy_generation {
            return Err(WorkloadError::StaleGeneration);
        }
        match self.config.mode {
            OperatingMode::HostOs => self.spawn_host(request, None, crate::host_sys::Streams::Null),
            OperatingMode::ZeroNative => self.spawn_zero(request),
        }
    }

    /// Host OS spawn with a per-task working directory. Zero-native mode
    /// still fail-closes and never falls back to this path.
    pub fn spawn_in(
        &mut self,
        request: SpawnRequest,
        cwd: Option<&std::path::Path>,
    ) -> Result<SpawnResult, WorkloadError> {
        request.validate()?;
        if request.mode != self.config.mode {
            return Err(if self.config.mode == OperatingMode::ZeroNative {
                WorkloadError::SilentDowngradeRejected
            } else {
                WorkloadError::ModeMismatch
            });
        }
        if request.binding.policy_generation != self.config.policy_generation {
            return Err(WorkloadError::StaleGeneration);
        }
        match self.config.mode {
            OperatingMode::HostOs => self.spawn_host(request, cwd, crate::host_sys::Streams::Null),
            OperatingMode::ZeroNative => self.spawn_zero(request),
        }
    }

    pub fn query(&mut self, request: QueryRequest) -> Result<WorkloadStatus, WorkloadError> {
        self.check_request_mode(request.mode, request.contract_version)?;
        request.binding.validate()?;
        let record = self
            .tasks
            .get(&request.task_id)
            .ok_or(WorkloadError::UnknownTask)?;
        self.check_receipt(record, &request.binding, request.receipt)?;
        if self.config.mode == OperatingMode::HostOs {
            self.refresh_host(request.task_id)?;
        } else if let ZeroSlot::Authority(backend) = &mut self.zero {
            let receipt = backend.query(&request)?;
            let exit = match receipt.cp167_state {
                1 => ExitState::Running,
                2 => ExitState::Exited { code: 0 },
                3 => ExitState::Cancelled,
                _ => ExitState::Failed,
            };
            if exit != ExitState::Running {
                self.finish(request.task_id, exit, CleanupStatus::Complete)?;
            }
        }
        let record = self
            .tasks
            .get(&request.task_id)
            .ok_or(WorkloadError::UnknownTask)?;
        Ok(WorkloadStatus {
            task: record.admission.task,
            mode: record.admission.mode,
            profile: record.admission.profile,
            exit: record.exit,
            cleanup: record.cleanup,
            admission: record.admission.clone(),
            execution: record.execution.clone(),
        })
    }

    pub fn stop(&mut self, request: StopRequest) -> Result<WorkloadStatus, WorkloadError> {
        self.check_request_mode(request.mode, request.contract_version)?;
        request.binding.validate()?;
        {
            let record = self
                .tasks
                .get(&request.task_id)
                .ok_or(WorkloadError::UnknownTask)?;
            self.check_receipt(record, &request.binding, request.receipt)?;
        }
        match self.config.mode {
            OperatingMode::HostOs => {
                if self.host.identity(request.task_id).is_some() {
                    let (exit, cleanup) = self.host.stop(request.task_id)?;
                    self.finish(request.task_id, exit, cleanup)?;
                } else {
                    self.refresh_host(request.task_id)?;
                }
            }
            OperatingMode::ZeroNative => match &mut self.zero {
                ZeroSlot::FailClosed => return Err(WorkloadError::ZeroNotReady),
                ZeroSlot::Authority(backend) => match backend.stop(&request) {
                    Ok(receipt) => {
                        let _ = receipt;
                        self.finish(
                            request.task_id,
                            ExitState::Cancelled,
                            CleanupStatus::Complete,
                        )?;
                    }
                    Err(WorkloadError::CleanupIncomplete) => {
                        self.finish(
                            request.task_id,
                            ExitState::Running,
                            CleanupStatus::Incomplete,
                        )?;
                    }
                    Err(error) => return Err(error),
                },
            },
        }
        self.query(QueryRequest {
            contract_version: request.contract_version,
            mode: request.mode,
            binding: request.binding,
            task_id: request.task_id,
            receipt: request.receipt,
        })
    }

    /// Automatic retry is forbidden for uncertain non-idempotent work.
    pub fn retry_allowed(&self, task_id: u64) -> Result<bool, WorkloadError> {
        let record = self.tasks.get(&task_id).ok_or(WorkloadError::UnknownTask)?;
        if record.uncertain && record.effect == crate::contract::EffectClass::NonIdempotent {
            return Ok(false);
        }
        Ok(record.effect == crate::contract::EffectClass::Idempotent)
    }

    fn spawn_host(
        &mut self,
        request: SpawnRequest,
        cwd: Option<&std::path::Path>,
        capture: crate::host_sys::Streams,
    ) -> Result<SpawnResult, WorkloadError> {
        if request.required_profile == SecurityRequirement::ZeroProtected {
            return Err(WorkloadError::ZeroOnlyRejectedInHostOs);
        }
        let task_id = self.next_task;
        self.next_task = task_id.checked_add(1).ok_or(WorkloadError::PolicyDenied)?;
        let process = self.host.launch(task_id, &request, cwd, capture)?;
        let task = TaskIdentity {
            task_id,
            attempt: request.binding.task_attempt,
        };
        let admission = AdmissionReceipt::issue(
            task,
            request.binding.clone(),
            OperatingMode::HostOs,
            SecurityProfile::HostManaged,
            Some(process),
            None,
        );
        if admission.profile != SecurityProfile::HostManaged {
            return Err(WorkloadError::PolicyDenied);
        }
        self.tasks.insert(
            task_id,
            TaskRecord {
                binding_generation: request.binding.policy_generation,
                admission: admission.clone(),
                exit: ExitState::Running,
                cleanup: CleanupStatus::Pending,
                execution: None,
                effect: request.effect,
                uncertain: false,
            },
        );
        Ok(SpawnResult {
            task,
            process: Some(process),
            admission,
            deadline_at: Instant::now() + request.deadline,
        })
    }

    fn spawn_zero(&mut self, request: SpawnRequest) -> Result<SpawnResult, WorkloadError> {
        match &mut self.zero {
            ZeroSlot::FailClosed => {
                let _ = FailClosedZeroNative.spawn(&request)?;
                Err(WorkloadError::ZeroNotReady)
            }
            ZeroSlot::Authority(backend) => {
                let receipt = backend.spawn(&request)?;
                let task_id = receipt.cp167_task_id;
                if task_id == 0 || self.tasks.contains_key(&task_id) {
                    return Err(WorkloadError::InvalidReceipt);
                }
                if task_id >= self.next_task {
                    self.next_task = task_id
                        .checked_add(1)
                        .ok_or(WorkloadError::InvalidReceipt)?;
                }
                let task = TaskIdentity {
                    task_id,
                    attempt: request.binding.task_attempt,
                };
                let admission = AdmissionReceipt::issue(
                    task,
                    request.binding.clone(),
                    OperatingMode::ZeroNative,
                    SecurityProfile::ZeroProtected,
                    None,
                    Some(receipt.lease_expires_unix_ms),
                );
                self.tasks.insert(
                    task_id,
                    TaskRecord {
                        binding_generation: request.binding.policy_generation,
                        admission: admission.clone(),
                        exit: ExitState::Running,
                        cleanup: CleanupStatus::Pending,
                        execution: None,
                        effect: request.effect,
                        uncertain: false,
                    },
                );
                Ok(SpawnResult {
                    task,
                    process: None,
                    admission,
                    deadline_at: Instant::now() + request.deadline,
                })
            }
        }
    }

    fn refresh_host(&mut self, task_id: u64) -> Result<(), WorkloadError> {
        if self.host.identity(task_id).is_none() {
            return Ok(());
        }
        let (exit, cleanup) = self.host.poll(task_id)?;
        if exit != ExitState::Running {
            self.finish(task_id, exit, cleanup)?;
        }
        Ok(())
    }

    fn finish(
        &mut self,
        task_id: u64,
        exit: ExitState,
        cleanup: CleanupStatus,
    ) -> Result<(), WorkloadError> {
        let record = self
            .tasks
            .get_mut(&task_id)
            .ok_or(WorkloadError::UnknownTask)?;
        record.exit = exit;
        record.cleanup = cleanup;
        let exit_code = match exit {
            ExitState::Exited { code } => code,
            ExitState::Signaled { signal } => -signal,
            ExitState::TimedOut => -9,
            ExitState::Cancelled => -15,
            ExitState::Failed => -1,
            ExitState::Running => 0,
        };
        let cleanup_byte = match cleanup {
            CleanupStatus::Complete => 1,
            CleanupStatus::Incomplete => 2,
            CleanupStatus::Pending => 3,
            CleanupStatus::NotStarted => 0,
        };
        record.execution = Some(ExecutionReceipt {
            contract_version: crate::contract::CONTRACT_VERSION,
            task: record.admission.task,
            mode: record.admission.mode,
            profile: record.admission.profile,
            admission: record.admission.fingerprint,
            exit,
            cleanup,
            fingerprint: execution_fingerprint(
                record.admission.task,
                record.admission.mode,
                record.admission.profile,
                record.admission.fingerprint,
                exit_code,
                cleanup_byte,
            ),
        });
        if cleanup == CleanupStatus::Incomplete {
            return Err(WorkloadError::CleanupIncomplete);
        }
        Ok(())
    }

    fn check_request_mode(
        &self,
        mode: OperatingMode,
        contract_version: u32,
    ) -> Result<(), WorkloadError> {
        if contract_version != crate::contract::CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        if mode != self.config.mode {
            return Err(if self.config.mode == OperatingMode::ZeroNative {
                WorkloadError::SilentDowngradeRejected
            } else {
                WorkloadError::ModeMismatch
            });
        }
        Ok(())
    }

    fn check_receipt(
        &self,
        record: &TaskRecord,
        binding: &crate::contract::WorkloadBinding,
        receipt: ReceiptFingerprint,
    ) -> Result<(), WorkloadError> {
        record.admission.verify_fingerprint()?;
        if receipt != record.admission.fingerprint {
            return Err(WorkloadError::InvalidReceipt);
        }
        if binding != &record.admission.binding {
            return Err(WorkloadError::IdentityMismatch);
        }
        if binding.policy_generation != self.config.policy_generation
            || record.binding_generation != self.config.policy_generation
        {
            return Err(WorkloadError::StaleGeneration);
        }
        Ok(())
    }
}
