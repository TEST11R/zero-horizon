//! Admission and execution receipts. Fingerprints bind identity, mode and generation.

use crate::contract::{
    CONTRACT_VERSION, OperatingMode, ProcessIdentity, SecurityProfile, TaskIdentity,
    WorkloadBinding,
};
use crate::error::WorkloadError;
use sha2::{Digest, Sha256};

/// Opaque 32-byte receipt fingerprint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptFingerprint(pub [u8; 32]);

impl ReceiptFingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Admission receipt issued after a backend accepts spawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionReceipt {
    pub contract_version: u32,
    pub task: TaskIdentity,
    pub binding: WorkloadBinding,
    pub mode: OperatingMode,
    pub profile: SecurityProfile,
    pub process: Option<ProcessIdentity>,
    pub policy_generation: u64,
    pub lease_expires_unix_ms: Option<u64>,
    pub fingerprint: ReceiptFingerprint,
}

impl AdmissionReceipt {
    pub fn issue(
        task: TaskIdentity,
        binding: WorkloadBinding,
        mode: OperatingMode,
        profile: SecurityProfile,
        process: Option<ProcessIdentity>,
        lease_expires_unix_ms: Option<u64>,
    ) -> Self {
        let mut receipt = Self {
            contract_version: CONTRACT_VERSION,
            task,
            policy_generation: binding.policy_generation,
            binding,
            mode,
            profile,
            process,
            lease_expires_unix_ms,
            fingerprint: ReceiptFingerprint([0; 32]),
        };
        receipt.fingerprint = receipt.compute_fingerprint();
        receipt
    }

    pub fn compute_fingerprint(&self) -> ReceiptFingerprint {
        let mut hasher = Sha256::new();
        hasher.update(b"zw-admit-v1");
        hasher.update(self.contract_version.to_le_bytes());
        hasher.update(self.task.task_id.to_le_bytes());
        hasher.update(self.task.attempt.to_le_bytes());
        hasher.update(mode_byte(self.mode));
        hasher.update(profile_byte(self.profile));
        hasher.update(self.policy_generation.to_le_bytes());
        hasher.update(self.binding.tenant.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.app.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.publisher.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.manifest_id.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.manifest_version.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.provider.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.capability.as_bytes());
        hasher.update([0]);
        hasher.update(self.binding.task_attempt.to_le_bytes());
        if let Some(process) = self.process {
            hasher.update(process.pid.to_le_bytes());
            hasher.update(process.start_time_ticks.to_le_bytes());
            hasher.update([u8::from(process.pidfd)]);
        }
        if let Some(lease) = self.lease_expires_unix_ms {
            hasher.update(lease.to_le_bytes());
        }
        ReceiptFingerprint(hasher.finalize().into())
    }

    pub fn verify_fingerprint(&self) -> Result<(), WorkloadError> {
        if self.fingerprint == self.compute_fingerprint() {
            Ok(())
        } else {
            Err(WorkloadError::InvalidReceipt)
        }
    }
}

pub fn execution_fingerprint(
    task: TaskIdentity,
    mode: OperatingMode,
    profile: SecurityProfile,
    admission: ReceiptFingerprint,
    exit_code: i32,
    cleanup: u8,
) -> ReceiptFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(b"zw-exec-v1");
    hasher.update(task.task_id.to_le_bytes());
    hasher.update(task.attempt.to_le_bytes());
    hasher.update(mode_byte(mode));
    hasher.update(profile_byte(profile));
    hasher.update(admission.0);
    hasher.update(exit_code.to_le_bytes());
    hasher.update([cleanup]);
    ReceiptFingerprint(hasher.finalize().into())
}

fn mode_byte(mode: OperatingMode) -> [u8; 1] {
    [match mode {
        OperatingMode::HostOs => 1,
        OperatingMode::ZeroNative => 2,
    }]
}

fn profile_byte(profile: SecurityProfile) -> [u8; 1] {
    [match profile {
        SecurityProfile::HostManaged => 1,
        SecurityProfile::ZeroProtected => 2,
    }]
}
