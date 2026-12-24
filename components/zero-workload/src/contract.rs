//! Versioned Zero Workload contract types.

use crate::error::WorkloadError;
use crate::ids::{parse_executable, parse_id, parse_version};
use crate::receipt::{AdmissionReceipt, ReceiptFingerprint};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Current typed contract revision. Unknown revisions are rejected.
pub const CONTRACT_VERSION: u32 = 1;

pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_LEN: usize = 4096;
pub const MAX_ENV_VARS: usize = 32;
pub const MAX_ENV_KEY_LEN: usize = 128;
pub const MAX_ENV_VALUE_LEN: usize = 4096;
pub const MAX_DEADLINE: Duration = Duration::from_secs(120);

/// Explicit operating mode. There is no implicit default at spawn time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperatingMode {
    HostOs,
    ZeroNative,
}

/// Declared security profile recorded on receipts and status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityProfile {
    HostManaged,
    ZeroProtected,
}

/// Minimum security the workload requires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityRequirement {
    HostManaged,
    ZeroProtected,
}

/// Retry class. Non-idempotent work is never automatically redispatched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EffectClass {
    Idempotent,
    NonIdempotent,
}

/// Trusted binding supplied by the embedding after identity verification.
/// These fields are labels copied from trusted context, not caller proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkloadBinding {
    pub tenant: String,
    pub app: String,
    pub publisher: String,
    pub manifest_id: String,
    pub manifest_version: String,
    pub provider: String,
    pub capability: String,
    pub policy_generation: u64,
    pub task_attempt: u64,
}

impl WorkloadBinding {
    pub fn validate(&self) -> Result<(), WorkloadError> {
        parse_id(&self.tenant)?;
        parse_id(&self.app)?;
        parse_id(&self.publisher)?;
        parse_id(&self.manifest_id)?;
        parse_version(&self.manifest_version)?;
        parse_id(&self.provider)?;
        parse_id(&self.capability)?;
        if self.policy_generation == 0 || self.task_attempt == 0 {
            return Err(WorkloadError::InvalidIdentity);
        }
        Ok(())
    }

    pub fn same_scope(&self, other: &Self) -> bool {
        self.tenant == other.tenant && self.app == other.app && self.publisher == other.publisher
    }
}

/// Resource ceilings applied by the selected backend when the host can enforce them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceCeilings {
    pub cpu_seconds: u64,
    pub memory_bytes: u64,
    pub open_files: u64,
    pub processes: u64,
}

impl Default for ResourceCeilings {
    fn default() -> Self {
        Self {
            cpu_seconds: 130,
            memory_bytes: 256 * 1024 * 1024,
            open_files: 64,
            processes: 512,
        }
    }
}

/// Spawn request. Mode and required profile are explicit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnRequest {
    pub contract_version: u32,
    pub mode: OperatingMode,
    pub required_profile: SecurityRequirement,
    pub binding: WorkloadBinding,
    pub executable: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub deadline: Duration,
    pub resources: ResourceCeilings,
    pub effect: EffectClass,
}

impl SpawnRequest {
    pub fn validate(&self) -> Result<(), WorkloadError> {
        if self.contract_version != CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        self.binding.validate()?;
        parse_executable(&self.executable)?;
        if self.args.len() > MAX_ARGS || self.args.iter().any(|arg| arg.len() > MAX_ARG_LEN) {
            return Err(WorkloadError::InvalidExecutable);
        }
        if self.env.len() > MAX_ENV_VARS {
            return Err(WorkloadError::InvalidEnvironment);
        }
        for (key, value) in &self.env {
            if key.is_empty()
                || key.len() > MAX_ENV_KEY_LEN
                || value.len() > MAX_ENV_VALUE_LEN
                || key.as_bytes().contains(&0)
                || value.as_bytes().contains(&0)
                || key.contains('=')
            {
                return Err(WorkloadError::InvalidEnvironment);
            }
        }
        if self.deadline.is_zero() || self.deadline > MAX_DEADLINE {
            return Err(WorkloadError::InvalidDeadline);
        }
        Ok(())
    }
}

/// Query an existing task. Receipt and binding must match the admission record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryRequest {
    pub contract_version: u32,
    pub mode: OperatingMode,
    pub binding: WorkloadBinding,
    pub task_id: u64,
    pub receipt: ReceiptFingerprint,
}

/// Stop/cancel an existing task. Stop is receipt-bound; it is not raw signal authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StopRequest {
    pub contract_version: u32,
    pub mode: OperatingMode,
    pub binding: WorkloadBinding,
    pub task_id: u64,
    pub receipt: ReceiptFingerprint,
}

/// Process identity captured at admission. PID reuse is fenced by start time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub pidfd: bool,
}

/// Task identity allocated by Zero Workload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskIdentity {
    pub task_id: u64,
    pub attempt: u64,
}

/// Observed process exit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExitState {
    Running,
    Exited { code: i32 },
    Signaled { signal: i32 },
    TimedOut,
    Cancelled,
    Failed,
}

/// Cleanup after stop, timeout, crash or completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupStatus {
    NotStarted,
    Pending,
    Complete,
    Incomplete,
}

/// Terminal execution receipt. Distinct from the admission receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionReceipt {
    pub contract_version: u32,
    pub task: TaskIdentity,
    pub mode: OperatingMode,
    pub profile: SecurityProfile,
    pub admission: ReceiptFingerprint,
    pub exit: ExitState,
    pub cleanup: CleanupStatus,
    pub fingerprint: ReceiptFingerprint,
}

/// Successful spawn result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpawnResult {
    pub task: TaskIdentity,
    pub process: Option<ProcessIdentity>,
    pub admission: AdmissionReceipt,
    pub deadline_at: Instant,
}
