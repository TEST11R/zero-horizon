//! CP167 Zero-native transport: broker `APP_SPAWN`/`APP_QUERY`/`APP_STOP`
//! commands and the private supervisor dispatch SEQPACKET protocol.
//!
//! This crate never holds broker keys, owner keys, or pidfds. A missing or
//! unready Zero socket fails closed and never falls back to Host OS mode.

use crate::contract::SecurityProfile;
use crate::contract::{QueryRequest, SpawnRequest, StopRequest};
use crate::error::WorkloadError;
use crate::receipt::ReceiptFingerprint;
use crate::zero_native::{ZeroNativeAuthority, ZeroNativeCall, ZeroNativeReceipt};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// `ARCUM_SUPERVISOR_DISPATCH_MAGIC` (`0x5a445731`).
pub const DISPATCH_MAGIC: u32 = 0x5a44_5731;
pub const DISPATCH_VERSION: u16 = 1;
pub const DISPATCH_SPAWN: u16 = 1;
pub const DISPATCH_STOP: u16 = 2;
pub const DISPATCH_QUERY: u16 = 3;
pub const DISPATCH_QUIT: u16 = 4;
pub const TASK_EMPTY: u32 = 0;
pub const TASK_RUNNING: u32 = 1;
pub const TASK_EXITED: u32 = 2;
pub const TASK_STOPPED: u32 = 3;
pub const DISPATCH_REQUEST_LEN: usize = 32;
pub const DISPATCH_RESPONSE_LEN: usize = 40;

/// Packed CP167 supervisor dispatch request. Layout matches `supervisor_dispatch.h`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchRequest {
    pub magic: u32,
    pub version: u16,
    pub operation: u16,
    pub sequence: u64,
    pub task_id: u64,
    pub manifest_index: u32,
    pub reserved: u32,
}

/// Packed CP167 supervisor dispatch response. Layout matches `supervisor_dispatch.h`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchResponse {
    pub magic: u32,
    pub version: u16,
    pub operation: u16,
    pub sequence: u64,
    pub task_id: u64,
    pub status: i32,
    pub error_number: i32,
    pub task_state: u32,
    pub reserved: u32,
}

impl DispatchRequest {
    pub fn spawn(sequence: u64, manifest_index: u32) -> Self {
        Self {
            magic: DISPATCH_MAGIC,
            version: DISPATCH_VERSION,
            operation: DISPATCH_SPAWN,
            sequence,
            task_id: 0,
            manifest_index,
            reserved: 0,
        }
    }

    pub fn query(sequence: u64, task_id: u64) -> Self {
        Self {
            magic: DISPATCH_MAGIC,
            version: DISPATCH_VERSION,
            operation: DISPATCH_QUERY,
            sequence,
            task_id,
            manifest_index: 0,
            reserved: 0,
        }
    }

    pub fn stop(sequence: u64, task_id: u64) -> Self {
        Self {
            magic: DISPATCH_MAGIC,
            version: DISPATCH_VERSION,
            operation: DISPATCH_STOP,
            sequence,
            task_id,
            manifest_index: 0,
            reserved: 0,
        }
    }

    pub fn encode(self) -> [u8; DISPATCH_REQUEST_LEN] {
        let mut out = [0u8; DISPATCH_REQUEST_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.operation.to_le_bytes());
        out[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16..24].copy_from_slice(&self.task_id.to_le_bytes());
        out[24..28].copy_from_slice(&self.manifest_index.to_le_bytes());
        out[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WorkloadError> {
        if bytes.len() != DISPATCH_REQUEST_LEN {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(Self {
            magic: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            version: u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
            operation: u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
            sequence: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            task_id: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            manifest_index: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            reserved: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
        })
    }

    pub fn validate(
        self,
        expected_sequence: u64,
        manifest_entries: u32,
    ) -> Result<(), WorkloadError> {
        if expected_sequence == 0
            || self.magic != DISPATCH_MAGIC
            || self.version != DISPATCH_VERSION
            || self.sequence != expected_sequence
            || self.reserved != 0
            || manifest_entries > 32
        {
            return Err(WorkloadError::InvalidReceipt);
        }
        match self.operation {
            DISPATCH_SPAWN if self.task_id == 0 && self.manifest_index < manifest_entries => Ok(()),
            DISPATCH_STOP | DISPATCH_QUERY if self.task_id != 0 && self.manifest_index == 0 => {
                Ok(())
            }
            DISPATCH_QUIT if self.task_id == 0 && self.manifest_index == 0 => Ok(()),
            DISPATCH_SPAWN | DISPATCH_STOP | DISPATCH_QUERY | DISPATCH_QUIT => {
                Err(WorkloadError::PolicyDenied)
            }
            _ => Err(WorkloadError::PolicyDenied),
        }
    }
}

impl DispatchResponse {
    pub fn encode(self) -> [u8; DISPATCH_RESPONSE_LEN] {
        let mut out = [0u8; DISPATCH_RESPONSE_LEN];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.operation.to_le_bytes());
        out[8..16].copy_from_slice(&self.sequence.to_le_bytes());
        out[16..24].copy_from_slice(&self.task_id.to_le_bytes());
        out[24..28].copy_from_slice(&self.status.to_le_bytes());
        out[28..32].copy_from_slice(&self.error_number.to_le_bytes());
        out[32..36].copy_from_slice(&self.task_state.to_le_bytes());
        out[36..40].copy_from_slice(&self.reserved.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WorkloadError> {
        if bytes.len() != DISPATCH_RESPONSE_LEN {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(Self {
            magic: u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
            version: u16::from_le_bytes(bytes[4..6].try_into().unwrap()),
            operation: u16::from_le_bytes(bytes[6..8].try_into().unwrap()),
            sequence: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            task_id: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            status: i32::from_le_bytes(bytes[24..28].try_into().unwrap()),
            error_number: i32::from_le_bytes(bytes[28..32].try_into().unwrap()),
            task_state: u32::from_le_bytes(bytes[32..36].try_into().unwrap()),
            reserved: u32::from_le_bytes(bytes[36..40].try_into().unwrap()),
        })
    }

    pub fn validate(self, operation: u16, sequence: u64) -> Result<(), WorkloadError> {
        if sequence == 0
            || self.magic != DISPATCH_MAGIC
            || self.version != DISPATCH_VERSION
            || self.operation != operation
            || self.sequence != sequence
            || (self.status != 0 && self.status != -1)
            || self.reserved != 0
            || self.task_state > TASK_STOPPED
            || (self.status == 0 && self.error_number != 0)
            || (self.status == -1 && self.error_number <= 0)
        {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(())
    }
}

pub fn task_state_name(state: u32) -> &'static str {
    match state {
        TASK_EMPTY => "EMPTY",
        TASK_RUNNING => "RUNNING",
        TASK_EXITED => "EXITED",
        TASK_STOPPED => "STOPPED",
        _ => "INVALID",
    }
}

/// Broker-facing CP167 command. Paths, argv and PIDs are never accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrokerCommand {
    Spawn { index: u64 },
    Query { task: u64 },
    Stop { task: u64 },
}

impl BrokerCommand {
    pub fn encode(&self) -> String {
        match self {
            Self::Spawn { index } => format!("APP_SPAWN index={index}\n"),
            Self::Query { task } => format!("APP_QUERY task={task}\n"),
            Self::Stop { task } => format!("APP_STOP task={task}\n"),
        }
    }

    pub fn parse(line: &str) -> Result<Self, WorkloadError> {
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some(value) = line.strip_prefix("APP_SPAWN index=") {
            return parse_u64(value).map(|index| Self::Spawn { index });
        }
        if let Some(value) = line.strip_prefix("APP_QUERY task=") {
            return parse_u64(value).map(|task| Self::Query { task });
        }
        if let Some(value) = line.strip_prefix("APP_STOP task=") {
            return parse_u64(value).map(|task| Self::Stop { task });
        }
        Err(WorkloadError::PolicyDenied)
    }
}

/// Broker receipt line: `OK task=N state=RUNNING`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrokerReceipt {
    pub task_id: u64,
    pub state: u32,
}

impl BrokerReceipt {
    pub fn encode(&self) -> String {
        format!(
            "OK task={} state={}\n",
            self.task_id,
            task_state_name(self.state)
        )
    }

    pub fn parse(line: &str) -> Result<Self, WorkloadError> {
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some(rest) = line.strip_prefix("ERR ") {
            return Err(map_broker_error(rest));
        }
        let rest = line
            .strip_prefix("OK task=")
            .ok_or(WorkloadError::InvalidReceipt)?;
        let (task, state) = rest
            .split_once(" state=")
            .ok_or(WorkloadError::InvalidReceipt)?;
        let task_id = parse_u64(task)?;
        let state = match state {
            "EMPTY" => TASK_EMPTY,
            "RUNNING" => TASK_RUNNING,
            "EXITED" => TASK_EXITED,
            "STOPPED" => TASK_STOPPED,
            _ => return Err(WorkloadError::InvalidReceipt),
        };
        if task_id == 0 {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(Self { task_id, state })
    }
}

fn parse_u64(value: &str) -> Result<u64, WorkloadError> {
    if value.is_empty() || value.starts_with('+') || value.starts_with('-') || value.contains(' ') {
        return Err(WorkloadError::PolicyDenied);
    }
    value
        .parse::<u64>()
        .map_err(|_| WorkloadError::PolicyDenied)
}

fn map_broker_error(rest: &str) -> WorkloadError {
    if rest == "app-dispatch-denied" {
        WorkloadError::PolicyDenied
    } else if rest.starts_with("app-dispatch errno=") {
        let errno = rest
            .trim_start_matches("app-dispatch errno=")
            .parse::<i32>()
            .unwrap_or(0);
        if errno == 5 {
            WorkloadError::CleanupIncomplete
        } else if errno == 2 {
            WorkloadError::UnknownTask
        } else {
            WorkloadError::PolicyDenied
        }
    } else {
        WorkloadError::InvalidReceipt
    }
}

fn fingerprint(
    call: ZeroNativeCall,
    task_id: u64,
    state: u32,
    generation: u64,
    lease: u64,
) -> ReceiptFingerprint {
    let mut hasher = Sha256::new();
    hasher.update(b"zw-cp167-v1");
    hasher.update([match call {
        ZeroNativeCall::AppSpawn => 1,
        ZeroNativeCall::AppQuery => 2,
        ZeroNativeCall::AppStop => 3,
    }]);
    hasher.update(task_id.to_le_bytes());
    hasher.update(state.to_le_bytes());
    hasher.update(generation.to_le_bytes());
    hasher.update(lease.to_le_bytes());
    ReceiptFingerprint(hasher.finalize().into())
}

/// Plaintext Unix-socket client for the CP167 APP_* line protocol.
///
/// SECURITY BOUNDARY: this is a test/contract transport for Cp167Harness
/// and compatible test brokers only. It does NOT implement the production
/// Zero Core owner/broker Ed25519 + X25519 handshake or AEAD channel and
/// MUST NOT be pointed at the production broker socket. Production use
/// requires a separate trusted owner-side proxy; owner keys never belong
/// in Mini Horizon or this crate. Until that proxy is qualified, activation
/// must remain fail-closed.
#[derive(Debug)]
pub struct Cp167UnixAuthority {
    socket_path: PathBuf,
    manifest_index: u32,
    policy_generation: u64,
    lease_expires_unix_ms: u64,
    last_task_id: u64,
    last_state: u32,
    revoked: bool,
}

impl Cp167UnixAuthority {
    /// Connect only to a local disposable Cp167Harness endpoint. This is not
    /// a production owner-channel constructor.
    pub fn connect_test_harness(
        socket_path: impl AsRef<Path>,
        manifest_index: u32,
        policy_generation: u64,
        lease_expires_unix_ms: u64,
    ) -> Result<Self, WorkloadError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        if !socket_path.exists() {
            return Err(WorkloadError::ZeroNotReady);
        }
        let temp = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| WorkloadError::ZeroNotReady)?;
        let parent = socket_path
            .parent()
            .and_then(|path| path.canonicalize().ok())
            .ok_or(WorkloadError::PolicyDenied)?;
        let relative = parent
            .strip_prefix(&temp)
            .map_err(|_| WorkloadError::PolicyDenied)?;
        if !relative
            .components()
            .any(|component| component.as_os_str().to_string_lossy().contains("cp167"))
        {
            return Err(WorkloadError::PolicyDenied);
        }
        UnixStream::connect(&socket_path).map_err(|_| WorkloadError::ZeroNotReady)?;
        Ok(Self {
            socket_path,
            manifest_index,
            policy_generation,
            lease_expires_unix_ms,
            last_task_id: 0,
            last_state: TASK_EMPTY,
            revoked: false,
        })
    }

    pub fn missing(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            manifest_index: 0,
            policy_generation: 0,
            lease_expires_unix_ms: 0,
            last_task_id: 0,
            last_state: TASK_EMPTY,
            revoked: true,
        }
    }

    pub fn last_task_id(&self) -> u64 {
        self.last_task_id
    }

    pub fn last_state(&self) -> u32 {
        self.last_state
    }

    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    fn transact(&mut self, command: BrokerCommand) -> Result<BrokerReceipt, WorkloadError> {
        if !self.socket_path.exists() {
            return Err(WorkloadError::ZeroNotReady);
        }
        let mut stream =
            UnixStream::connect(&self.socket_path).map_err(|_| WorkloadError::ZeroNotReady)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| WorkloadError::ZeroNotReady)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| WorkloadError::ZeroNotReady)?;
        stream
            .write_all(command.encode().as_bytes())
            .map_err(|_| WorkloadError::ZeroNotReady)?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|_| WorkloadError::InvalidReceipt)?;
        let receipt = BrokerReceipt::parse(&line)?;
        let valid = match command {
            BrokerCommand::Spawn { .. } => receipt.state == TASK_RUNNING,
            BrokerCommand::Query { task } => {
                receipt.task_id == task
                    && matches!(receipt.state, TASK_RUNNING | TASK_EXITED | TASK_STOPPED)
            }
            BrokerCommand::Stop { task } => {
                receipt.task_id == task && matches!(receipt.state, TASK_EXITED | TASK_STOPPED)
            }
        };
        if !valid {
            return Err(WorkloadError::InvalidReceipt);
        }
        self.last_task_id = receipt.task_id;
        self.last_state = receipt.state;
        Ok(receipt)
    }

    fn native_receipt(&self, call: ZeroNativeCall, broker: BrokerReceipt) -> ZeroNativeReceipt {
        ZeroNativeReceipt {
            call,
            fingerprint: fingerprint(
                call,
                broker.task_id,
                broker.state,
                self.policy_generation,
                self.lease_expires_unix_ms,
            ),
            policy_generation: self.policy_generation,
            lease_expires_unix_ms: self.lease_expires_unix_ms,
            profile: SecurityProfile::ZeroProtected,
            cp167_task_id: broker.task_id,
            cp167_state: broker.state,
        }
    }
}

impl ZeroNativeAuthority for Cp167UnixAuthority {
    fn ready(&self) -> bool {
        !self.revoked && self.socket_path.exists()
    }
    fn policy_generation(&self) -> u64 {
        self.policy_generation
    }
    fn lease_expires_unix_ms(&self) -> Option<u64> {
        if self.lease_expires_unix_ms == 0 {
            None
        } else {
            Some(self.lease_expires_unix_ms)
        }
    }
    fn revoked(&self) -> bool {
        self.revoked
    }
    fn app_spawn(&mut self, _request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        let receipt = self.transact(BrokerCommand::Spawn {
            index: u64::from(self.manifest_index),
        })?;
        if receipt.state != TASK_RUNNING {
            return Err(WorkloadError::InvalidReceipt);
        }
        Ok(self.native_receipt(ZeroNativeCall::AppSpawn, receipt))
    }
    fn app_query(&mut self, request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        let task = request.task_id;
        let receipt = self.transact(BrokerCommand::Query { task })?;
        Ok(self.native_receipt(ZeroNativeCall::AppQuery, receipt))
    }
    fn app_stop(&mut self, request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        let task = request.task_id;
        let receipt = self.transact(BrokerCommand::Stop { task })?;
        Ok(self.native_receipt(ZeroNativeCall::AppStop, receipt))
    }
}

/// Bound Zero authority used by Mini Horizon orchestrators.
#[derive(Debug)]
pub enum BoundZeroAuthority {
    FailClosed(crate::zero_native::FailClosedZeroNative),
    Cp167(Cp167UnixAuthority),
}

impl BoundZeroAuthority {
    pub fn fail_closed() -> Self {
        Self::FailClosed(crate::zero_native::FailClosedZeroNative)
    }

    pub fn cp167_test_harness(authority: Cp167UnixAuthority) -> Self {
        Self::Cp167(authority)
    }
}

impl ZeroNativeAuthority for BoundZeroAuthority {
    fn ready(&self) -> bool {
        match self {
            Self::FailClosed(inner) => inner.ready(),
            Self::Cp167(inner) => inner.ready(),
        }
    }
    fn policy_generation(&self) -> u64 {
        match self {
            Self::FailClosed(inner) => inner.policy_generation(),
            Self::Cp167(inner) => inner.policy_generation(),
        }
    }
    fn lease_expires_unix_ms(&self) -> Option<u64> {
        match self {
            Self::FailClosed(inner) => inner.lease_expires_unix_ms(),
            Self::Cp167(inner) => inner.lease_expires_unix_ms(),
        }
    }
    fn revoked(&self) -> bool {
        match self {
            Self::FailClosed(inner) => inner.revoked(),
            Self::Cp167(inner) => inner.revoked(),
        }
    }
    fn app_spawn(&mut self, request: &SpawnRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        match self {
            Self::FailClosed(inner) => inner.app_spawn(request),
            Self::Cp167(inner) => inner.app_spawn(request),
        }
    }
    fn app_query(&mut self, request: &QueryRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        match self {
            Self::FailClosed(inner) => inner.app_query(request),
            Self::Cp167(inner) => inner.app_query(request),
        }
    }
    fn app_stop(&mut self, request: &StopRequest) -> Result<ZeroNativeReceipt, WorkloadError> {
        match self {
            Self::FailClosed(inner) => inner.app_stop(request),
            Self::Cp167(inner) => inner.app_stop(request),
        }
    }
}

#[derive(Debug)]
struct HarnessTask {
    state: u32,
    stop_failures_remaining: u32,
}

#[derive(Debug)]
struct HarnessState {
    next_sequence: u64,
    next_task: u64,
    manifest_entries: u32,
    allowed_app_index: u32,
    tasks: BTreeMap<u64, HarnessTask>,
    first_stop_fails: bool,
}

impl HarnessState {
    fn dispatch(&mut self, request: DispatchRequest) -> DispatchResponse {
        let mut response = DispatchResponse {
            magic: DISPATCH_MAGIC,
            version: DISPATCH_VERSION,
            operation: request.operation,
            sequence: request.sequence,
            task_id: 0,
            status: 0,
            error_number: 0,
            task_state: TASK_EMPTY,
            reserved: 0,
        };
        if request
            .validate(self.next_sequence, self.manifest_entries)
            .is_err()
        {
            response.status = -1;
            response.error_number = 71; // EPROTO
            return response;
        }
        self.next_sequence += 1;
        match request.operation {
            DISPATCH_SPAWN => {
                if request.manifest_index != self.allowed_app_index {
                    response.status = -1;
                    response.error_number = 1;
                    return response;
                }
                let id = self.next_task;
                self.next_task += 1;
                self.tasks.insert(
                    id,
                    HarnessTask {
                        state: TASK_RUNNING,
                        stop_failures_remaining: if self.first_stop_fails { 1 } else { 0 },
                    },
                );
                response.task_id = id;
                response.task_state = TASK_RUNNING;
            }
            DISPATCH_QUERY => match self.tasks.get(&request.task_id) {
                Some(task) => {
                    response.task_id = request.task_id;
                    response.task_state = task.state;
                }
                None => {
                    response.status = -1;
                    response.error_number = 2;
                }
            },
            DISPATCH_STOP => match self.tasks.get_mut(&request.task_id) {
                Some(task) => {
                    if task.stop_failures_remaining > 0 {
                        task.stop_failures_remaining -= 1;
                        response.status = -1;
                        response.error_number = 5; // EIO, retryable pidfd cleanup
                    } else {
                        task.state = TASK_STOPPED;
                        response.task_id = request.task_id;
                        response.task_state = TASK_STOPPED;
                    }
                }
                None => {
                    response.status = -1;
                    response.error_number = 2;
                }
            },
            _ => {
                response.status = -1;
                response.error_number = 95;
            }
        }
        response
    }
}

/// Local CP167 harness: broker `APP_*` socket plus exact supervisor dispatch frames.
pub struct Cp167Harness {
    pub broker_socket: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Cp167Harness {
    pub fn start(dir: &Path, first_stop_fails: bool) -> Result<Self, WorkloadError> {
        std::fs::create_dir_all(dir).map_err(|_| WorkloadError::ZeroNotReady)?;
        let broker_socket = dir.join("cp167-broker.sock");
        let _ = std::fs::remove_file(&broker_socket);
        let listener =
            UnixListener::bind(&broker_socket).map_err(|_| WorkloadError::ZeroNotReady)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| WorkloadError::ZeroNotReady)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let state = Arc::new(Mutex::new(HarnessState {
            next_sequence: 1,
            next_task: 1,
            manifest_entries: 2,
            allowed_app_index: 1,
            tasks: BTreeMap::new(),
            first_stop_fails,
        }));
        let thread = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        handle_broker_client(stream, &state);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            broker_socket,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Cp167Harness {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.broker_socket);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.broker_socket);
    }
}

fn handle_broker_client(stream: UnixStream, state: &Arc<Mutex<HarnessState>>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone broker stream"));
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let reply = match BrokerCommand::parse(&line) {
        Ok(command) => {
            let mut guard = state.lock().expect("harness state");
            let sequence = guard.next_sequence;
            let request = match command {
                BrokerCommand::Spawn { index } => DispatchRequest::spawn(sequence, index as u32),
                BrokerCommand::Query { task } => DispatchRequest::query(sequence, task),
                BrokerCommand::Stop { task } => DispatchRequest::stop(sequence, task),
            };
            // Round-trip the exact packed supervisor_dispatch.h frames.
            let encoded = request.encode();
            let decoded = DispatchRequest::decode(&encoded).expect("request codec");
            let response = guard.dispatch(decoded);
            let packed = response.encode();
            let verified = DispatchResponse::decode(&packed).expect("response codec");
            if verified
                .validate(request.operation, request.sequence)
                .is_err()
            {
                "ERR app-dispatch-denied\n".to_owned()
            } else if verified.status != 0 {
                format!("ERR app-dispatch errno={}\n", verified.error_number)
            } else {
                BrokerReceipt {
                    task_id: verified.task_id,
                    state: verified.task_state,
                }
                .encode()
            }
        }
        Err(_) => "ERR app-dispatch-denied\n".to_owned(),
    };
    let mut stream = stream;
    let _ = stream.write_all(reply.as_bytes());
}
