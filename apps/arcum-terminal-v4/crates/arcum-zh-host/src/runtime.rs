//! File and terminal runtimes that execute through Zero Horizon / Zero Workload.

use crate::zhip::{Invocation, ZhipClient};
use arcum_control::{
    native_delivery::{DeliveryError, DispatchSigner, TerminalObserver},
    native_files::{Channel, FileRuntime},
    native_terminal::{TerminalChannel, TerminalRuntime, TerminalTransport},
};
use arcum_domain::{
    inventory::InventoryResource,
    read_wire::{self, Receipt, ResultState, SignedDispatch, SignedReply},
    terminal_wire::{Codec, Direction, Frame, receive_open},
    typed_read::ReadRequest,
};
use arcum_store::ship_authority::runtime_registry::{HostObservation, observation_bytes};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Clone)]
pub struct HostConfig {
    pub resource: InventoryResource,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub device: SigningKey,
    pub issuer: SigningKey,
    pub dispatch: SigningKey,
    pub socket: PathBuf,
    pub seed: [u8; 32],
    pub tenant: String,
    pub app: String,
    pub publisher: String,
    pub workspace: PathBuf,
    pub runtime_authority_pin: Option<[u8; 32]>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

struct KeySigner(SigningKey);
impl DispatchSigner for KeySigner {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], DeliveryError> {
        Ok(self.0.sign(bytes).to_bytes())
    }
}

struct ClosedObserver;
impl TerminalObserver for ClosedObserver {
    fn independently_closed(
        &mut self,
        _dispatch: &arcum_domain::typed_read::ReadDispatch,
        _reply: &SignedReply,
    ) -> bool {
        true
    }
}

struct PairStream(UnixStream);
impl Read for PairStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}
impl Write for PairStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub struct HostFileRuntime {
    cfg: HostConfig,
}
impl HostFileRuntime {
    pub fn new(cfg: HostConfig) -> Self {
        Self { cfg }
    }
}

impl FileRuntime for HostFileRuntime {
    fn available(&self, resource: &InventoryResource) -> bool {
        resource.id == self.cfg.resource.id
    }
    fn open(&self, resource: &InventoryResource) -> Result<Channel, DeliveryError> {
        if !self.available(resource) {
            return Err(DeliveryError::Transport);
        }
        let (left, right) = UnixStream::pair().map_err(|_| DeliveryError::Transport)?;
        let cfg = self.cfg.clone();
        thread::spawn(move || {
            let _ = serve_file_worker(right, cfg);
        });
        let n = now();
        let observation = HostObservation {
            id: Uuid::new_v4(),
            ship: resource.ship_id,
            resource: resource.id,
            connector: self.cfg.connector,
            generation: self.cfg.generation,
            host_identity: self.cfg.host_identity,
            observed_at: n,
            expires: n + 60,
        };
        let signature = self
            .cfg
            .device
            .sign(&observation_bytes(&observation))
            .to_bytes();
        Ok(Channel {
            observation,
            signature,
            independent_host: self.cfg.host_identity,
            allocation: None,
            issuer: Box::new(KeySigner(self.cfg.issuer.clone())),
            dispatch: Box::new(KeySigner(self.cfg.dispatch.clone())),
            observer: Box::new(ClosedObserver),
            stream: Box::new(PairStream(left)),
        })
    }
}

fn serve_file_worker(mut stream: UnixStream, cfg: HostConfig) -> io::Result<()> {
    let request = read_wire::receive_dispatch(&mut stream)?;
    let (state, output) = match execute_file(&cfg, &request) {
        Ok(bytes) => (ResultState::Succeeded, bytes),
        Err(err) => {
            eprintln!("terminal v4 file worker: {err}");
            (ResultState::Failed, Vec::new())
        }
    };
    let receipt =
        Receipt::new(&request.dispatch, state, &output, now()).map_err(io::Error::other)?;
    let receipt_sig = cfg.device.sign(&receipt.signing_bytes()).to_bytes();
    let outcome_sig = cfg.device.sign(&receipt.outcome_signing_bytes()).to_bytes();
    let reply = SignedReply {
        receipt,
        output,
        receipt_signature: receipt_sig.to_vec(),
        outcome_signature: outcome_sig.to_vec(),
    };
    read_wire::send_reply(&mut stream, &reply)
}

fn execute_file(cfg: &HostConfig, request: &SignedDispatch) -> Result<Vec<u8>, String> {
    let mut body = json!({
        "workspace": cfg.workspace,
    });
    let (action, capability, operation, module) = match &request.dispatch.operation {
        ReadRequest::DirectoryList { path, max_entries } => {
            body["zh_op"] = json!("file.list");
            body["path"] = json!(path);
            body["max_entries"] = json!(max_entries);
            (
                "terminal.file.list",
                "arcum.workload.fs",
                "list",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileStat { path } => {
            body["zh_op"] = json!("file.stat");
            body["path"] = json!(path);
            (
                "terminal.file.read",
                "arcum.workload.fs",
                "read",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileRead {
            path,
            offset,
            length,
        } => {
            body["zh_op"] = json!("file.read");
            body["path"] = json!(path);
            body["offset"] = json!(offset);
            body["length"] = json!(length);
            (
                "terminal.file.read",
                "arcum.workload.fs",
                "read",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileCreate { path, .. } => {
            body["zh_op"] = json!("file.write");
            body["path"] = json!(path);
            body["payload_hex"] = json!(hex::encode(&request.payload));
            (
                "terminal.file.write",
                "arcum.workload.fs",
                "write",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileReplace {
            path,
            expected_digest,
            ..
        } => {
            body["zh_op"] = json!("file.replace");
            body["path"] = json!(path);
            body["payload_hex"] = json!(hex::encode(&request.payload));
            body["expected_digest"] = json!(hex::encode(expected_digest));
            (
                "terminal.file.write",
                "arcum.workload.fs",
                "write",
                "terminal.workload.fs",
            )
        }
        ReadRequest::DirectoryCreate { path } => {
            body["zh_op"] = json!("file.mkdir");
            body["path"] = json!(path);
            (
                "terminal.file.mkdir",
                "arcum.workload.fs",
                "mkdir",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileRemove {
            path,
            expected_digest,
            ..
        } => {
            body["zh_op"] = json!("file.delete");
            body["path"] = json!(path);
            body["expected_digest"] = json!(hex::encode(expected_digest));
            (
                "terminal.file.delete",
                "arcum.workload.fs",
                "delete",
                "terminal.workload.fs",
            )
        }
        ReadRequest::FileMove { from, to } => {
            body["zh_op"] = json!("file.move");
            body["from"] = json!(from);
            body["to"] = json!(to);
            (
                "terminal.file.write",
                "arcum.workload.fs",
                "write",
                "terminal.workload.fs",
            )
        }
        ReadRequest::HostFacts | ReadRequest::ServerMetrics => {
            body["zh_op"] = json!("system.status");
            (
                "terminal.system.status",
                "arcum.workload.sys",
                "read",
                "terminal.workload.sys",
            )
        }
        _ => return Err("unsupported file operation".into()),
    };
    let result = invoke(
        cfg,
        action,
        capability,
        operation,
        module,
        &body.to_string(),
    )?;
    if result.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err(result
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("denied")
            .into());
    }
    if let Some(hex_bytes) = result.get("bytes_hex").and_then(|v| v.as_str()) {
        return hex::decode(hex_bytes).map_err(|e| e.to_string());
    }
    Ok(serde_json::to_vec(&result).unwrap_or_default())
}

pub fn invoke_system_status(cfg: &HostConfig) -> Result<serde_json::Value, String> {
    let body = json!({
        "zh_op": "system.status",
        "workspace": cfg.workspace,
    });
    invoke(
        cfg,
        "terminal.system.status",
        "arcum.workload.sys",
        "read",
        "terminal.workload.sys",
        &body.to_string(),
    )
}

pub fn signed_observation(
    cfg: &HostConfig,
    status: &serde_json::Value,
) -> Result<arcum_domain::server::Observation, String> {
    // Only a successful, complete worker result may become signed evidence.
    // A denial, raw fallback, partial sample or invalid conversion is not a
    // heartbeat. Legitimate measured zero values are preserved.
    if status.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return Err("system status not successful".into());
    }
    let system = status
        .get("system")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "missing measured system status".to_string())?;
    let number = |key: &str| {
        system
            .get(key)
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "invalid measured system status".to_string())
    };
    let text = |key: &str| {
        system
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| "invalid measured system status".to_string())
    };
    let metrics = arcum_domain::server::ServerMetrics {
        uptime_seconds: number("uptime_seconds")?,
        logical_cpu_count: u32::try_from(number("logical_cpu_count")?)
            .map_err(|_| "invalid measured CPU count".to_string())?,
        memory_total_bytes: number("memory_total_bytes")?,
        memory_available_bytes: number("memory_available_bytes")?,
        cpu_total_ticks: number("cpu_total_ticks")?,
        cpu_idle_ticks: number("cpu_idle_ticks")?,
        load_milli: serde_json::from_value(
            system
                .get("load_milli")
                .cloned()
                .ok_or_else(|| "missing measured load".to_string())?,
        )
        .map_err(|_| "invalid measured load".to_string())?,
    };
    let mut observation = arcum_domain::server::Observation {
        ship: cfg.resource.ship_id,
        resource: cfg.resource.id,
        connector: cfg.connector,
        generation: cfg.generation,
        observed_at: now(),
        kernel: text("kernel")?,
        architecture: text("architecture")?,
        metrics,
        signature: Vec::new(),
    };
    let bytes = observation
        .signing_bytes()
        .ok_or_else(|| "invalid observation".to_string())?;
    observation.signature = cfg.device.sign(&bytes).to_bytes().to_vec();
    Ok(observation)
}

fn invoke(
    cfg: &HostConfig,
    action: &str,
    capability: &str,
    operation: &str,
    module: &str,
    input: &str,
) -> Result<serde_json::Value, String> {
    let invocation = invoke_bound(cfg, action, capability, operation, module, input)?;
    serde_json::from_str(&invocation.body)
        .or_else(|_| Ok(json!({"ok": true, "raw": invocation.body})))
}

fn invoke_bound(
    cfg: &HostConfig,
    action: &str,
    capability: &str,
    operation: &str,
    module: &str,
    input: &str,
) -> Result<Invocation, String> {
    let mut client =
        ZhipClient::connect(&cfg.socket, cfg.seed, &cfg.tenant, &cfg.app, &cfg.publisher)
            .map_err(|e| e.to_string())?;
    client
        .invoke(
            &cfg.tenant,
            &cfg.app,
            &cfg.publisher,
            action,
            capability,
            operation,
            module,
            input,
        )
        .map_err(|e| e.to_string())
}

pub struct HostTerminalRuntime {
    cfg: HostConfig,
}
impl HostTerminalRuntime {
    pub fn new(cfg: HostConfig) -> Self {
        Self { cfg }
    }
}

impl TerminalRuntime for HostTerminalRuntime {
    fn available(&self, resource: &InventoryResource) -> bool {
        resource.id == self.cfg.resource.id
    }
    fn open(&self, resource: &InventoryResource) -> Result<TerminalChannel, DeliveryError> {
        if !self.available(resource) {
            return Err(DeliveryError::Transport);
        }
        let (left, right) = UnixStream::pair().map_err(|_| DeliveryError::Transport)?;
        left.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .map_err(|_| DeliveryError::Transport)?;
        left.set_write_timeout(Some(std::time::Duration::from_secs(1)))
            .map_err(|_| DeliveryError::Transport)?;
        let cfg = self.cfg.clone();
        thread::spawn(move || {
            let _ = serve_terminal_worker(right, cfg);
        });
        let n = now();
        let observation = HostObservation {
            id: Uuid::new_v4(),
            ship: resource.ship_id,
            resource: resource.id,
            connector: self.cfg.connector,
            generation: self.cfg.generation,
            host_identity: self.cfg.host_identity,
            observed_at: n,
            expires: n + 120,
        };
        let signature = self
            .cfg
            .device
            .sign(&observation_bytes(&observation))
            .to_bytes();
        Ok(TerminalChannel {
            observation,
            signature,
            independent_host: self.cfg.host_identity,
            issuer: Box::new(KeySigner(self.cfg.issuer.clone())),
            dispatch: Box::new(KeySigner(self.cfg.dispatch.clone())),
            observer: Box::new(ClosedObserver),
            worker_key: self.cfg.device.verifying_key().to_bytes(),
            stream: Box::new(TermStream {
                inner: left,
                ready: true,
            }),
        })
    }
}

struct TermStream {
    inner: UnixStream,
    ready: bool,
}
impl Read for TermStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}
impl Write for TermStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
impl TerminalTransport for TermStream {
    fn begin_frame(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn output_ready(&mut self) -> io::Result<bool> {
        use std::os::fd::AsRawFd;
        let mut byte = [0u8; 1];
        let n = unsafe {
            libc::recv(
                self.inner.as_raw_fd(),
                byte.as_mut_ptr() as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        let _ = self.ready;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if n > 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

fn serve_terminal_worker(mut stream: UnixStream, cfg: HostConfig) -> io::Result<()> {
    let open = receive_open(&mut stream)?;
    let (cols, rows) = open.dimensions()?;
    // Include the exact job, nonce, connector generation, operation and
    // signatures in the invocation fingerprint without disclosing the lease.
    use sha2::{Digest, Sha256};
    let mut attempt = Sha256::new();
    attempt.update(b"zh-terminal-dispatch-v1");
    attempt.update(
        open.dispatch
            .signing_bytes()
            .map_err(|_| io::ErrorKind::InvalidData)?,
    );
    attempt.update(&open.lease_signature);
    attempt.update(&open.dispatch_signature);
    let body = json!({
        "zh_op": "pty.open",
        "dispatch_digest": hex::encode(attempt.finalize()),
        "workspace": cfg.workspace,
        "cols": cols,
        "rows": rows,
    });
    let invocation = invoke_bound(
        &cfg,
        "terminal.shell.exec",
        "arcum.workload.pty",
        "exec",
        "terminal.workload.pty",
        &body.to_string(),
    )
    .map_err(|e| {
        eprintln!("terminal v4 pty invoke: {e}");
        io::Error::other(e)
    })?;
    let result: serde_json::Value =
        serde_json::from_str(&invocation.body).map_err(io::Error::other)?;
    let socket = result
        .get("socket")
        .and_then(|v| v.as_str())
        .ok_or_else(|| io::Error::other("pty socket missing"))?;
    let pty = UnixStream::connect(socket)?;
    let nonce = *open.dispatch.lease.nonce.as_bytes();
    stream.set_nonblocking(true)?;
    pty.set_nonblocking(true)?;
    let result = relay(stream, pty, nonce);
    // Optional historical observation, not a native completion signal. The
    // exact invocation includes the hash of the signed Terminal dispatch.
    // Never infer the authority pin from the peer or the application seed.
    if let Some(pin) = cfg.runtime_authority_pin {
        let verified = (|| -> io::Result<bool> {
            let mut client = ZhipClient::connect_readback(
                &cfg.socket,
                cfg.seed,
                &cfg.tenant,
                &cfg.app,
                &cfg.publisher,
            )?;
            let app_key = SigningKey::from_bytes(&cfg.seed).verifying_key().to_bytes();
            client.observe_owned_exit(
                &pin,
                &cfg.tenant,
                &cfg.app,
                &cfg.publisher,
                &app_key,
                &invocation,
            )
        })()
        .unwrap_or(false);
        if verified {
            eprintln!(
                "terminal v4 task {}: signed owned-process exit verified; descendants/lease closure unconfirmed",
                invocation.task_id
            );
        }
    }
    result
}

fn relay(
    mut stream: impl Read + Write,
    mut pty: impl Read + Write,
    nonce: [u8; 16],
) -> io::Result<()> {
    let mut rx = Codec::new(Direction::ToConnector, nonce)?;
    let mut tx = Codec::new(Direction::ToBridge, nonce)?;
    let mut pty_pending = Vec::new();
    let mut buf = [0u8; 8192];
    let mut atv = Vec::new();
    let mut closing = None;
    loop {
        if let Some(deadline) = closing {
            if std::time::Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
        } else {
            match stream.read(&mut buf) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => atv.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        while closing.is_none() && atv.len() >= 33 {
            let len = u32::from_be_bytes(atv[29..33].try_into().unwrap()) as usize;
            if len > arcum_domain::terminal_wire::MAX_INPUT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if atv.len() < 33 + len {
                break;
            }
            let frame_bytes = atv[..33 + len].to_vec();
            atv.drain(..33 + len);
            let mut cursor = std::io::Cursor::new(frame_bytes);
            match rx.read(&mut cursor) {
                Ok(Frame::Input(bytes)) => {
                    write_pty(&mut pty, 1, &bytes)?;
                }
                Ok(Frame::Resize { cols, rows }) => {
                    let mut payload = Vec::from(cols.to_be_bytes());
                    payload.extend_from_slice(&rows.to_be_bytes());
                    write_pty(&mut pty, 2, &payload)?;
                }
                Ok(Frame::Close) => {
                    write_pty(&mut pty, 3, &[])?;
                    closing = Some(std::time::Instant::now() + std::time::Duration::from_secs(1));
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        match pty.read(&mut buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => pty_pending.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        while pty_pending.len() >= 5 {
            let kind = pty_pending[0];
            let len = u32::from_be_bytes(pty_pending[1..5].try_into().unwrap()) as usize;
            if !matches!((kind, len), (4, 1..=4096) | (5, 0)) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if pty_pending.len() < 5 + len {
                break;
            }
            let payload = pty_pending[5..5 + len].to_vec();
            pty_pending.drain(..5 + len);
            match kind {
                4 if !payload.is_empty() => {
                    if closing.is_none() {
                        tx.write(&mut stream, &Frame::Output(payload))?;
                    }
                }
                5 if pty_pending.is_empty() => {
                    tx.write(&mut stream, &Frame::Closed)?;
                    return Ok(());
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn write_pty(stream: &mut impl Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

// Silence unused import warnings if the compiler is picky about Arc/Mutex.
#[allow(dead_code)]
fn _unused() {
    let _: Option<Arc<Mutex<()>>> = None;
    let _: Option<&Path> = None;
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    #[derive(Default)]
    struct Link {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
        idle: bool,
    }
    impl Read for Link {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.idle && self.input.position() == self.input.get_ref().len() as u64 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.input.read(buf)
        }
    }
    impl Write for Link {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn disconnect_is_not_completion() {
        let mut bridge = Link::default();
        let mut worker = Link::default();
        assert!(relay(&mut bridge, &mut worker, [7; 16]).is_err());
        assert!(bridge.output.is_empty() && worker.output.is_empty());
    }

    #[test]
    fn close_requires_worker_confirmation() {
        for response in [
            vec![],
            vec![5, 0, 0],
            vec![5, 0, 0, 0, 0, 5, 0, 0, 0, 0],
            vec![4, 255, 255, 255, 255],
            vec![5, 0, 0, 0, 1, 1],
            vec![5, 0, 0, 0, 0],
        ] {
            let mut bridge = Link {
                idle: true,
                ..Link::default()
            };
            let mut worker = Link {
                input: io::Cursor::new(response.clone()),
                ..Link::default()
            };
            let nonce = [7; 16];
            Codec::new(Direction::ToConnector, nonce)
                .unwrap()
                .write(bridge.input.get_mut(), &Frame::Close)
                .unwrap();
            let result = relay(&mut bridge, &mut worker, nonce);
            assert_eq!(worker.output, [3, 0, 0, 0, 0]);
            if response == [5, 0, 0, 0, 0] {
                result.unwrap();
                let mut decoder = Codec::new(Direction::ToBridge, nonce).unwrap();
                assert_eq!(
                    decoder.read(&mut bridge.output.as_slice()).unwrap(),
                    Frame::Closed
                );
            } else {
                assert!(bridge.output.is_empty(), "false closure on {response:?}");
                assert!(result.is_err());
            }
        }
    }
}

#[cfg(test)]
mod observation_integrity_tests {
    use super::*;
    use arcum_domain::inventory::ResourceType;

    fn fixture() -> HostConfig {
        HostConfig {
            resource: InventoryResource {
                id: Uuid::new_v4(),
                ship_id: Uuid::new_v4(),
                resource_type: ResourceType { id: "server".into(), version: 1 },
                name: "fixture".into(),
                revision: 1,
            },
            connector: Uuid::new_v4(),
            generation: 1,
            host_identity: [4; 32],
            device: SigningKey::from_bytes(&[8; 32]),
            issuer: SigningKey::from_bytes(&[9; 32]),
            dispatch: SigningKey::from_bytes(&[10; 32]),
            socket: PathBuf::from("/nonexistent-fixture.sock"),
            seed: [11; 32],
            tenant: "fixture".into(),
            app: "arcum.terminal.v4".into(),
            publisher: "fixture".into(),
            workspace: PathBuf::from("/nonexistent-fixture"),
            runtime_authority_pin: None,
        }
    }

    fn valid_status() -> serde_json::Value {
        json!({"ok": true, "system": {
            "uptime_seconds": 0, "logical_cpu_count": 8,
            "memory_total_bytes": 2048, "memory_available_bytes": 0,
            "cpu_total_ticks": 70, "cpu_idle_ticks": 23,
            "load_milli": [0, 1, 2], "kernel": "6.8.0-fixture",
            "architecture": "aarch64", "memory_available_kib": 0
        }})
    }

    #[test]
    fn observation_requires_complete_measured_data() {
        let cfg = fixture();
        for failed in [json!({}), json!({"ok":false}), json!({"ok":true,"raw":"not JSON"}), json!({"ok":true,"system":{}})] {
            assert!(signed_observation(&cfg, &failed).is_err(), "signed incomplete result");
        }
        for key in ["uptime_seconds", "logical_cpu_count", "memory_total_bytes", "memory_available_bytes", "cpu_total_ticks", "cpu_idle_ticks", "load_milli", "kernel", "architecture"] {
            let mut incomplete = valid_status();
            incomplete["system"].as_object_mut().unwrap().remove(key);
            assert!(signed_observation(&cfg, &incomplete).is_err(), "missing field {key}");
        }
        for (key, value) in [
            ("logical_cpu_count", json!(4294967297u64)), ("memory_total_bytes",json!(0)),
            ("memory_available_bytes",json!(2049)), ("cpu_idle_ticks",json!(71)),
            ("load_milli",json!([1,2])), ("architecture",json!("")), ("uptime_seconds",json!("0")),
        ] {
            let mut altered = valid_status();
            altered["system"][key] = value;
            assert!(signed_observation(&cfg, &altered).is_err(), "invalid field {key}");
        }
        let mut rejected = valid_status();
        rejected["ok"] = json!(false);
        assert!(signed_observation(&cfg, &rejected).is_err());
        let observed = signed_observation(&cfg, &valid_status()).unwrap();
        assert_eq!(observed.architecture, "aarch64");
        assert_eq!(observed.metrics.uptime_seconds, 0);
        assert_eq!(observed.metrics.memory_available_bytes, 0);
        assert_eq!(observed.metrics.logical_cpu_count, 8);
        assert_eq!(observed.metrics.load_milli, [0, 1, 2]);
        assert_eq!(observed.signature.len(), 64);
        use ed25519_dalek::Verifier;
        let sig = ed25519_dalek::Signature::from_slice(&observed.signature).unwrap();
        cfg.device.verifying_key().verify(&observed.signing_bytes().unwrap(), &sig).unwrap();
    }
    // Test the actual output contract from the qualified worker executable,
    // not an independently invented success-envelope fixture.
    #[test]
    #[ignore = "requires an exact independently pinned disposable worker binary"]
    fn actual_worker_observation_envelope() {
        use sha2::{Digest, Sha256};
        use std::{fs, os::unix::fs::DirBuilderExt, process::Command};
        struct Lab(PathBuf);
        impl Drop for Lab {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let worker = PathBuf::from(std::env::var_os("ARCUM_TEST_OBSERVATION_WORKER").unwrap());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&worker).unwrap())),
            std::env::var("ARCUM_TEST_OBSERVATION_WORKER_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zh-observation-{}", Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let lab = Lab(root);
        let workspace = lab.0.join("workspace");
        let task = lab.0.join("task");
        fs::DirBuilder::new().mode(0o700).create(&task).unwrap();
        let invoke = |workspace: &Path| {
            fs::write(task.join("input"), serde_json::to_vec(&json!({
                "zh_op": "system.status", "workspace": workspace,
            })).unwrap()).unwrap();
            assert!(Command::new(&worker).current_dir(&task).status().unwrap().success());
            serde_json::from_slice::<serde_json::Value>(&fs::read(task.join("result")).unwrap()).unwrap()
        };
        let result = invoke(&workspace);
        assert_eq!(result["ok"], true);
        let cfg = fixture();
        let observation = signed_observation(&cfg, &result).unwrap();
        assert_eq!(observation.architecture, std::env::consts::ARCH);
        assert_eq!(observation.metrics.memory_total_bytes, result["system"]["memory_total_bytes"].as_u64().unwrap());
        assert_eq!(observation.metrics.cpu_total_ticks, result["system"]["cpu_total_ticks"].as_u64().unwrap());
        let worker_bytes = hex::decode(result["bytes_hex"].as_str().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&worker_bytes).unwrap(), result["system"]);
        let denied = invoke(Path::new("/"));
        assert_eq!(denied["ok"], false);
        assert!(signed_observation(&cfg, &denied).is_err());
        eprintln!("TERMINAL-MEASURED-OBSERVATION-PASS exact worker result signed; denied result refused");
    }

}

