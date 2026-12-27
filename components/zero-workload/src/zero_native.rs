//! Narrow Zero-native backend interface. Fail-closed until CP167 is reconciled.

use crate::contract::{
    OperatingMode, QueryRequest, SecurityProfile, SecurityRequirement, SpawnRequest, StopRequest,
};
use crate::error::WorkloadError;
use crate::receipt::ReceiptFingerprint;

/// Authenticated Zero-native operations matching the planned CP167 dispatcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZeroNativeCall {
    AppSpawn,
    AppQuery,
    AppStop,
}

/// Typed receipt returned by a Zero-native authority. Mini Horizon never forges this.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZeroNativeReceipt {
    pub call: ZeroNativeCall,
    pub fingerprint: ReceiptFingerprint,
    pub policy_generation: u64,
    pub lease_expires_unix_ms: u64,
    pub profile: SecurityProfile,
    pub cp167_task_id: u64,
    pub cp167_state: u32,
}

/// Privileged Zero authority boundary. Implementations must not expose keys or FDs.
pub trait ZeroNativeAuthority {
    fn ready(&self) -> bool;
    fn policy_generation(&self) -> u64;
    fn lease_expires_unix_ms(&self) -> Option<u64>;
    fn revoked(&self) -> bool;
    fn app_spawn(&mut self, request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError>;
    fn app_query(&mut self, request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError>;
    fn app_stop(&mut self, request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError>;
}

/// Fail-closed backend used when Zero is not ready or CP167 is unreconciled.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedZeroNative;

impl ZeroNativeAuthority for FailClosedZeroNative {
    fn ready(&self) -> bool {
        false
    }
    fn policy_generation(&self) -> u64 {
        0
    }
    fn lease_expires_unix_ms(&self) -> Option<u64> {
        None
    }
    fn revoked(&self) -> bool {
        true
    }
    fn app_spawn(&mut self, _request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        Err(WorkloadError::ZeroNotReady)
    }
    fn app_query(&mut self, _request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        Err(WorkloadError::ZeroNotReady)
    }
    fn app_stop(&mut self, _request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        Err(WorkloadError::ZeroNotReady)
    }
}

impl FailClosedZeroNative {
    pub fn spawn(&self, request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        request.validate()?;
        if request.mode != OperatingMode::ZeroNative {
            return Err(WorkloadError::ModeMismatch);
        }
        Err(WorkloadError::ZeroNotReady)
    }

    pub fn query(&self, request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        if request.contract_version != crate::contract::CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        if request.mode != OperatingMode::ZeroNative {
            return Err(WorkloadError::ModeMismatch);
        }
        Err(WorkloadError::ZeroNotReady)
    }

    pub fn stop(&self, request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        if request.contract_version != crate::contract::CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        if request.mode != OperatingMode::ZeroNative {
            return Err(WorkloadError::ModeMismatch);
        }
        Err(WorkloadError::ZeroNotReady)
    }
}

/// Verifying wrapper around a Zero-native authority. Never falls back to Host OS.
pub struct ZeroNativeBackend<A> {
    authority: Option<A>,
    now_unix_ms: fn() -> u64,
}

impl<A: ZeroNativeAuthority> ZeroNativeBackend<A> {
    pub fn new(authority: Option<A>) -> Self {
        Self {
            authority,
            now_unix_ms: unix_now_ms,
        }
    }

    pub fn with_clock(authority: Option<A>, now_unix_ms: fn() -> u64) -> Self {
        Self {
            authority,
            now_unix_ms,
        }
    }

    pub fn spawn(&mut self, request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        request.validate()?;
        self.preflight(
            request.mode,
            request.required_profile,
            request.binding.policy_generation,
        )?;
        let authority = self.authority.as_mut().ok_or(WorkloadError::ZeroNotReady)?;
        let receipt = authority.app_spawn(request)?;
        self.verify_receipt(
            &receipt,
            ZeroNativeCall::AppSpawn,
            request.binding.policy_generation,
        )?;
        if receipt.cp167_task_id == 0 || receipt.cp167_state != crate::cp167::TASK_RUNNING {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(receipt)
    }

    pub fn query(&mut self, request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        if request.contract_version != crate::contract::CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        self.preflight(
            request.mode,
            SecurityRequirement::ZeroProtected,
            request.binding.policy_generation,
        )?;
        request.binding.validate()?;
        let authority = self.authority.as_mut().ok_or(WorkloadError::ZeroNotReady)?;
        let receipt = authority.app_query(request)?;
        self.verify_receipt(
            &receipt,
            ZeroNativeCall::AppQuery,
            request.binding.policy_generation,
        )?;
        if receipt.cp167_task_id == 0
            || receipt.cp167_task_id != request.task_id
            || !matches!(
                receipt.cp167_state,
                crate::cp167::TASK_RUNNING | crate::cp167::TASK_EXITED | crate::cp167::TASK_STOPPED
            )
        {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(receipt)
    }

    pub fn stop(&mut self, request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        if request.contract_version != crate::contract::CONTRACT_VERSION {
            return Err(WorkloadError::UnsupportedContract);
        }
        self.preflight(
            request.mode,
            SecurityRequirement::ZeroProtected,
            request.binding.policy_generation,
        )?;
        request.binding.validate()?;
        let authority = self.authority.as_mut().ok_or(WorkloadError::ZeroNotReady)?;
        let receipt = authority.app_stop(request)?;
        self.verify_receipt(
            &receipt,
            ZeroNativeCall::AppStop,
            request.binding.policy_generation,
        )?;
        if receipt.cp167_task_id == 0
            || receipt.cp167_task_id != request.task_id
            || !matches!(
                receipt.cp167_state,
                crate::cp167::TASK_EXITED | crate::cp167::TASK_STOPPED
            )
        {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(receipt)
    }

    fn preflight(
        &self,
        mode: OperatingMode,
        required: SecurityRequirement,
        generation: u64,
    ) -> Result<(), WorkloadError> {
        if mode != OperatingMode::ZeroNative {
            return Err(WorkloadError::SilentDowngradeRejected);
        }
        if required != SecurityRequirement::ZeroProtected
            && required != SecurityRequirement::HostManaged
        {
            return Err(WorkloadError::PolicyDenied);
        }
        let authority = self.authority.as_ref().ok_or(WorkloadError::ZeroNotReady)?;
        if !authority.ready() {
            return Err(WorkloadError::ZeroNotReady);
        }
        if authority.revoked() || authority.policy_generation() != generation {
            return Err(WorkloadError::StaleGeneration);
        }
        match authority.lease_expires_unix_ms() {
            Some(expires) if (self.now_unix_ms)() < expires => Ok(()),
            Some(_) => Err(WorkloadError::ExpiredLease),
            None => Err(WorkloadError::ExpiredLease),
        }
    }

    fn verify_receipt(
        &self,
        receipt: &ZeroNativeReceipt,
        call: ZeroNativeCall,
        generation: u64,
    ) -> Result<(), WorkloadError> {
        if receipt.call != call {
            return Err(WorkloadError::InvalidReceipt);
        }
        if receipt.profile != SecurityProfile::ZeroProtected {
            return Err(WorkloadError::InvalidReceipt);
        }
        if receipt.policy_generation != generation {
            return Err(WorkloadError::StaleGeneration);
        }
        if receipt.fingerprint.0 == [0; 32] {
            return Err(WorkloadError::InvalidReceipt);
        }
        if (self.now_unix_ms)() >= receipt.lease_expires_unix_ms {
            return Err(WorkloadError::ExpiredLease);
        }
        Ok(())
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}
