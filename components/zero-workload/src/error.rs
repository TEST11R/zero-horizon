//! Shared denial and failure vocabulary. Errors never imply a mode downgrade.

/// Fail-closed workload errors. A denial is not a Host OS fallback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WorkloadError {
    UnsupportedContract,
    InvalidIdentity,
    InvalidExecutable,
    InvalidEnvironment,
    InvalidDeadline,
    ModeMismatch,
    SilentDowngradeRejected,
    ZeroOnlyRejectedInHostOs,
    ZeroNotReady,
    HostRootRejected,
    MissingControl,
    PolicyDenied,
    StaleGeneration,
    StaleReceipt,
    InvalidReceipt,
    ExpiredLease,
    ExpiredDeadline,
    Cancelled,
    UnknownTask,
    IdentityMismatch,
    RetryForbidden,
    SpawnFailed,
    CleanupIncomplete,
    NotLinux,
}

impl WorkloadError {
    /// Stable machine-readable code for tests and audit records.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedContract => "unsupported_contract",
            Self::InvalidIdentity => "invalid_identity",
            Self::InvalidExecutable => "invalid_executable",
            Self::InvalidEnvironment => "invalid_environment",
            Self::InvalidDeadline => "invalid_deadline",
            Self::ModeMismatch => "mode_mismatch",
            Self::SilentDowngradeRejected => "silent_downgrade_rejected",
            Self::ZeroOnlyRejectedInHostOs => "zero_only_rejected_in_host_os",
            Self::ZeroNotReady => "zero_not_ready",
            Self::HostRootRejected => "host_root_rejected",
            Self::MissingControl => "missing_control",
            Self::PolicyDenied => "policy_denied",
            Self::StaleGeneration => "stale_generation",
            Self::StaleReceipt => "stale_receipt",
            Self::InvalidReceipt => "invalid_receipt",
            Self::ExpiredLease => "expired_lease",
            Self::ExpiredDeadline => "expired_deadline",
            Self::Cancelled => "cancelled",
            Self::UnknownTask => "unknown_task",
            Self::IdentityMismatch => "identity_mismatch",
            Self::RetryForbidden => "retry_forbidden",
            Self::SpawnFailed => "spawn_failed",
            Self::CleanupIncomplete => "cleanup_incomplete",
            Self::NotLinux => "not_linux",
        }
    }
}
