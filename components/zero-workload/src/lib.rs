//! Zero Workload: versioned spawn/query/stop contract and mode-specific backends.
//!
//! Mini Horizon orchestrates. This crate executes and reports typed receipts.
//! It does not mint identity, grants, broker keys, owner keys, or unrestricted
//! signal authority. Host OS mode never claims Zero-protected guarantees.
//! Zero-native mode fails closed and never falls back to Host OS mode.

#![deny(unsafe_code)]

pub mod activation;
pub mod contract;
pub mod cp167;
pub mod error;
pub mod host_detect;
pub mod host_os;
mod host_sys;
pub mod ids;
pub mod receipt;
pub mod runtime;
pub mod zero_native;

pub use activation::{
    ActivationDecision, ActivationError, ActivationState, CP167_SOCKET_ENV, DEFAULT_CP167_SOCKET,
    RequestedMode, ZeroOsDetection, decide_activation, detect_zero_os, resolve_cp167_socket,
    select_activation,
};
pub use contract::{
    CONTRACT_VERSION, CleanupStatus, EffectClass, ExecutionReceipt, ExitState, OperatingMode,
    QueryRequest, ResourceCeilings, SecurityProfile, SecurityRequirement, SpawnRequest,
    SpawnResult, StopRequest, TaskIdentity, WorkloadBinding,
};
pub use cp167::{BoundZeroAuthority, Cp167Harness, Cp167UnixAuthority};
pub use error::WorkloadError;
pub use host_detect::{ControlState, HostControlReport, detect_host_controls};
pub use host_os::HostOsBackend;
pub use receipt::{AdmissionReceipt, ReceiptFingerprint};
pub use runtime::{RuntimeConfig, WorkloadRuntime, WorkloadStatus};
pub use zero_native::{
    FailClosedZeroNative, ZeroNativeAuthority, ZeroNativeBackend, ZeroNativeCall, ZeroNativeReceipt,
};
