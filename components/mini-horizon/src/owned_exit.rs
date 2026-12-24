//! Signed historical observation of the exact owned Host OS process exit.
//! This is NOT a descendant containment proof or Terminal lease completion.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedExitBinding {
    pub tenant: String,
    pub app: String,
    pub publisher: String,
    pub enrolled_key: [u8; 32],
    pub task_id: u64,
    pub attempt: u64,
    pub idempotency_key: u64,
    pub input_digest: [u8; 32],
    pub invocation: [u8; 32],
    pub admission: [u8; 32],
    pub policy_generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnedExitScope {
    HostManagedOwnedProcessOnlyDescendantsUnconfirmed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnedProcessExit {
    pub scope: OwnedExitScope,
    pub binding: OwnedExitBinding,
    pub execution: [u8; 32],
    pub pid: u32,
    pub start_time_ticks: u64,
    pub outcome: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOwnedProcessExit {
    pub observation: OwnedProcessExit,
    pub signature: Vec<u8>,
}

impl OwnedProcessExit {
    pub(crate) fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        // Fixed domain and scope: future descendant-closure evidence must use
        // a different contract. No caller-supplied scope/boolean can upgrade it.
        serde_json::to_vec(&(
            "zh-owned-process-exit-v1",
            "host_managed_not_fully_activated",
            "descendants_unconfirmed",
            self,
        ))
    }
}

impl SignedOwnedProcessExit {
    /// The verifier requires the independently pinned runtime authority key and
    /// the exact expected admission. This historical fact is neither a current
    /// execution grant nor authority to release a Terminal lease.
    pub fn verify(&self, pinned_key: &[u8; 32], expected: &OwnedExitBinding) -> bool {
        if &self.observation.binding != expected
            || self.observation.pid == 0
            || self.observation.start_time_ticks == 0
        {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(pinned_key) else {
            return false;
        };
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        let Ok(bytes) = self.observation.signing_bytes() else {
            return false;
        };
        key.verify_strict(&bytes, &signature).is_ok()
    }
}
