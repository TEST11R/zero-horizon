//! Framed authenticated Unix-domain IPC for the Mini Horizon runtime.
//!
//! Caller-supplied tenant/app fields are labels checked against enrolled
//! identity. Cross-app task lookup, cancel and event reads are denied.

use crate::auth::{
    AuthAuthority, AuthError, SignedEnrollment, hex_decode, hex_encode, verify_app_handshake,
};
use crate::bootstrap::VerifiedApp;
use crate::contracts::{ClientId, PublisherId, TenantId};
use crate::host_runtime::{HostRuntime, HostRuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAGIC: &[u8; 4] = b"ZHIP";
const VERSION: u8 = 1;
const MAX_FRAME: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcRequest {
    pub op: String,
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub publisher: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub module: String,
    #[serde(default)]
    pub capability: String,
    #[serde(default)]
    pub operation: String,
    #[serde(default)]
    pub idempotency_key: u64,
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub patch: u32,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub package_signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub error: String,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub task_id: u64,
    #[serde(default)]
    pub result: Option<u64>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub body: String,
}

pub fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut header = [0u8; 10];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = 0;
    header[6..10].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

pub fn read_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 10];
    stream.read_exact(&mut header)?;
    if &header[..4] != MAGIC || header[4] != VERSION {
        return Err(std::io::Error::other("bad frame"));
    }
    let len = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

pub struct IpcServer {
    runtime: Arc<Mutex<HostRuntime>>,
}

impl IpcServer {
    pub fn new(runtime: HostRuntime) -> Self {
        Self {
            runtime: Arc::new(Mutex::new(runtime)),
        }
    }

    pub fn serve(self, socket: impl AsRef<Path>) -> std::io::Result<()> {
        let socket = socket.as_ref();
        if socket.exists() {
            std::fs::remove_file(socket)?;
        }
        let listener = UnixListener::bind(socket)?;
        listener.set_nonblocking(false)?;
        let runtime = Arc::downgrade(&self.runtime);
        std::thread::Builder::new()
            .name("zh-owned-exit".into())
            .spawn(move || {
                while let Some(shared) = runtime.upgrade() {
                    if let Ok(mut host) = shared.lock() {
                        host.poll_owned();
                    }
                    drop(shared);
                    std::thread::sleep(Duration::from_millis(100));
                }
            })?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            let runtime = Arc::clone(&self.runtime);
            std::thread::spawn(move || {
                let _ = handle_client(&runtime, &mut stream);
            });
        }
        Ok(())
    }

    pub fn serve_once(&self, stream: &mut UnixStream) -> std::io::Result<()> {
        handle_client(&self.runtime, stream)
    }
}

fn handle_client(
    runtime: &Arc<Mutex<HostRuntime>>,
    stream: &mut UnixStream,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    if !peer_uid_ok(stream) {
        let response = err("peer uid denied");
        write_frame(stream, &serde_json::to_vec(&response).unwrap())?;
        return Ok(());
    }
    let nonce = random_nonce();
    let challenge = IpcResponse {
        ok: true,
        error: String::new(),
        nonce: hex_encode(&nonce),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision: 0,
        generation: 0,
        body: "challenge".to_owned(),
    };
    write_frame(stream, &serde_json::to_vec(&challenge).unwrap())?;
    let mut session: Option<VerifiedApp> = None;
    loop {
        let frame = match read_frame(stream) {
            Ok(frame) => frame,
            Err(_) => return Ok(()),
        };
        let request: IpcRequest = match serde_json::from_slice(&frame) {
            Ok(request) => request,
            Err(_) => {
                write_frame(stream, &serde_json::to_vec(&err("malformed")).unwrap())?;
                continue;
            }
        };
        let response = dispatch(runtime, &nonce, &mut session, request);
        write_frame(stream, &serde_json::to_vec(&response).unwrap())?;
    }
}

fn dispatch(
    runtime: &Arc<Mutex<HostRuntime>>,
    nonce: &[u8],
    session: &mut Option<VerifiedApp>,
    request: IpcRequest,
) -> IpcResponse {
    if request.op == "handshake" {
        return handshake(runtime, nonce, session, &request);
    }
    if request.op == "enroll_app" {
        return enroll_app(runtime, &request);
    }
    let Some(identity) = session.clone() else {
        return err("unauthenticated");
    };
    if request.tenant != identity.tenant.as_str()
        || request.app != identity.client.as_str()
        || (!request.publisher.is_empty() && request.publisher != identity.publisher.as_str())
    {
        return err("scope denied");
    }
    let mut runtime = match runtime.lock() {
        Ok(runtime) => runtime,
        Err(_) => return err("busy"),
    };
    match request.op.as_str() {
        "register_action" => match runtime.register_action(
            &identity.tenant,
            &identity.client,
            &identity.publisher,
            &request.action,
            &request.capability,
            nonempty(&request.module),
        ) {
            Ok(revision) => ok_revision(revision),
            Err(_) => err("denied"),
        },
        "lookup_action" => {
            match runtime.lookup_action(&identity.tenant, &identity.client, &request.action) {
                Ok(record) => IpcResponse {
                    ok: true,
                    error: String::new(),
                    nonce: String::new(),
                    task_id: 0,
                    result: None,
                    events: Vec::new(),
                    revision: record.revision.get(),
                    generation: 0,
                    body: record.descriptor.id.as_str().to_owned(),
                },
                Err(_) => err("denied"),
            }
        }
        "register_module" => {
            let digest = decode32(&request.digest).unwrap_or([0; 32]);
            let signature = decode64(&request.package_signature).unwrap_or([0; 64]);
            match runtime.register_module(
                &identity.tenant,
                &identity.publisher,
                &request.module,
                &request.action,
                &request.capability,
                request.patch,
                digest,
                signature,
            ) {
                Ok(generation) => IpcResponse {
                    ok: true,
                    error: String::new(),
                    nonce: String::new(),
                    task_id: 0,
                    result: None,
                    events: Vec::new(),
                    revision: 0,
                    generation,
                    body: request.module,
                },
                Err(_) => err("denied"),
            }
        }
        "lookup_module" => match runtime.lookup_module(&identity.tenant, &request.module) {
            Ok(record) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: 0,
                result: None,
                events: Vec::new(),
                revision: record.revision.get(),
                generation: record.generation.get(),
                body: format!("{:?}", record.lifecycle),
            },
            Err(_) => err("denied"),
        },
        "invoke" => match runtime.invoke(
            &identity,
            &request.action,
            &request.capability,
            &request.operation,
            nonempty(&request.module),
            request.idempotency_key,
            request.input.as_bytes(),
        ) {
            Ok(receipt) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: receipt.task_id,
                result: receipt.result,
                events: receipt.events,
                revision: 0,
                generation: 0,
                body: receipt.action,
            },
            Err(HostRuntimeError::CrossApp) => err("cross-app denied"),
            Err(HostRuntimeError::Mode) => err("zero-native fail-closed"),
            Err(_) => err("denied"),
        },
        "observe_owned_exit" => match runtime.observe_owned_exit(&identity, request.task_id) {
            Ok(evidence) => match serde_json::to_string(&evidence) {
                Ok(body) => IpcResponse {
                    ok: true,
                    error: String::new(),
                    nonce: String::new(),
                    task_id: request.task_id,
                    result: None,
                    events: Vec::new(),
                    revision: 0,
                    generation: 0,
                    body,
                },
                Err(_) => err("encode failed"),
            },
            Err(HostRuntimeError::CrossApp) => err("cross-app denied"),
            Err(_) => err("owned exit unavailable"),
        },
        "observe" | "events" => match runtime.observe(&identity, request.task_id) {
            Ok(receipt) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: receipt.task_id,
                result: receipt.result,
                events: receipt.events,
                revision: 0,
                generation: 0,
                body: String::new(),
            },
            Err(HostRuntimeError::CrossApp) => err("cross-app denied"),
            Err(_) => err("denied"),
        },
        "cancel" => match runtime.cancel(&identity, request.task_id) {
            Ok(receipt) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: receipt.task_id,
                result: receipt.result,
                events: receipt.events,
                revision: 0,
                generation: 0,
                body: "cancelled".to_owned(),
            },
            Err(HostRuntimeError::CrossApp) => err("cross-app denied"),
            Err(_) => err("denied"),
        },
        "issue_grant" => match runtime.issue_grant(
            &identity,
            &request.action,
            &request.capability,
            &request.operation,
            nonempty(&request.module),
        ) {
            Ok(grant_id) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: 0,
                result: None,
                events: Vec::new(),
                revision: 0,
                generation: 0,
                body: grant_id,
            },
            Err(_) => err("denied"),
        },
        "list_actions" => {
            let is_admin = identity.client.as_str() == crate::mcp::ADMIN_CLIENT_ID;
            let app_filter = if is_admin {
                nonempty(&request.input).and_then(|s| ClientId::new(s).ok())
            } else {
                Some(identity.client.clone())
            };
            let actions = runtime.list_actions(&identity.tenant, app_filter.as_ref());
            match serde_json::to_string(&actions) {
                Ok(body) => IpcResponse {
                    ok: true,
                    error: String::new(),
                    nonce: String::new(),
                    task_id: 0,
                    result: None,
                    events: Vec::new(),
                    revision: 0,
                    generation: 0,
                    body,
                },
                Err(_) => err("encode failed"),
            }
        }
        "set_app_mcp" => {
            let is_admin = identity.client.as_str() == crate::mcp::ADMIN_CLIENT_ID;
            let target_app = if is_admin {
                match ClientId::new(&request.action) {
                    Ok(id) => id,
                    Err(_) => return err("invalid app"),
                }
            } else {
                identity.client.clone()
            };
            let enabled = crate::mcp::parse_enabled_flag(&request.input);
            match runtime.set_app_mcp_enabled(&identity.tenant, &target_app, enabled) {
                Ok(revision) => ok_revision(revision),
                Err(_) => err("denied"),
            }
        }
        "revoke_grant" => match runtime.revoke_grant(&request.input) {
            Ok(()) => IpcResponse {
                ok: true,
                error: String::new(),
                nonce: String::new(),
                task_id: 0,
                result: None,
                events: Vec::new(),
                revision: 0,
                generation: 0,
                body: "revoked".to_owned(),
            },
            Err(_) => err("denied"),
        },
        _ => err("unknown op"),
    }
}

fn handshake(
    runtime: &Arc<Mutex<HostRuntime>>,
    nonce: &[u8],
    session: &mut Option<VerifiedApp>,
    request: &IpcRequest,
) -> IpcResponse {
    let runtime = match runtime.lock() {
        Ok(runtime) => runtime,
        Err(_) => return err("busy"),
    };
    let tenant = match TenantId::new(&request.tenant) {
        Ok(value) => value,
        Err(_) => return err("denied"),
    };
    let app = match ClientId::new(&request.app) {
        Ok(value) => value,
        Err(_) => return err("denied"),
    };
    let publisher = match PublisherId::new(&request.publisher) {
        Ok(value) => value,
        Err(_) => return err("denied"),
    };
    let (identity, public_key) = if app.as_str() == crate::mcp::ADMIN_CLIENT_ID {
        (
            VerifiedApp {
                tenant: tenant.clone(),
                client: app.clone(),
                publisher: publisher.clone(),
            },
            runtime.auth().public_key_bytes(),
        )
    } else {
        let Some(identity) = runtime.auth().enrolled_identity(&tenant, &app) else {
            return err("denied");
        };
        if identity.publisher != publisher {
            return err("denied");
        }
        let Some(public_key) = runtime.auth().app_public_key(&tenant, &app) else {
            return err("denied");
        };
        (identity, public_key)
    };
    let signature = match decode64(&request.signature) {
        Some(value) => value,
        None => return err("denied"),
    };
    if verify_app_handshake(
        &public_key,
        nonce,
        tenant.as_str(),
        app.as_str(),
        publisher.as_str(),
        &signature,
    )
    .is_err()
    {
        return err("denied");
    }
    *session = Some(identity);
    IpcResponse {
        ok: true,
        error: String::new(),
        nonce: String::new(),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision: 0,
        generation: 0,
        body: "authenticated".to_owned(),
    }
}

fn enroll_app(runtime: &Arc<Mutex<HostRuntime>>, request: &IpcRequest) -> IpcResponse {
    let mut runtime = match runtime.lock() {
        Ok(runtime) => runtime,
        Err(_) => return err("busy"),
    };
    let tenant = match TenantId::new(&request.tenant) {
        Ok(id) => id,
        Err(_) => return err("invalid tenant"),
    };
    let app = match ClientId::new(&request.app) {
        Ok(id) => id,
        Err(_) => return err("invalid app"),
    };
    let publisher = match PublisherId::new(&request.publisher) {
        Ok(id) => id,
        Err(_) => return err("invalid publisher"),
    };
    let Some(public_key) = decode32(&request.public_key) else {
        return err("invalid public key");
    };
    let Some(signature) = decode64(&request.signature) else {
        return err("invalid signature");
    };
    let capability = if request.capability.is_empty() {
        "arcum.host.arithmetic"
    } else {
        request.capability.as_str()
    };
    let operation = if request.operation.is_empty() {
        "invoke"
    } else {
        request.operation.as_str()
    };
    if runtime
        .ensure_capability_provider(&tenant, capability, "arcum.host.native", operation)
        .is_err()
    {
        return err("capability provider failed");
    }
    let enrollment = SignedEnrollment {
        tenant: tenant.clone(),
        app: app.clone(),
        publisher,
        public_key,
        signature,
    };
    if runtime
        .enroll_signed(&enrollment, capability, operation)
        .is_err()
    {
        return err("enrollment denied");
    }
    if request.input.contains("mcp_enabled=false") {
        let _ = runtime.set_app_mcp_enabled(&tenant, &app, false);
    } else if request.input.contains("mcp_enabled=true") {
        let _ = runtime.set_app_mcp_enabled(&tenant, &app, true);
    }
    IpcResponse {
        ok: true,
        error: String::new(),
        nonce: String::new(),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision: 0,
        generation: 0,
        body: "enrolled".to_owned(),
    }
}

fn peer_uid_ok(stream: &UnixStream) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        match rustix::net::sockopt::socket_peercred(stream.as_fd()) {
            Ok(cred) => cred.uid.as_raw() == rustix::process::geteuid().as_raw(),
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        false
    }
}

fn random_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut nonce);
    }
    nonce
}

fn err(message: &str) -> IpcResponse {
    IpcResponse {
        ok: false,
        error: message.to_owned(),
        nonce: String::new(),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision: 0,
        generation: 0,
        body: String::new(),
    }
}

fn ok_revision(revision: u64) -> IpcResponse {
    IpcResponse {
        ok: true,
        error: String::new(),
        nonce: String::new(),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision,
        generation: 0,
        body: String::new(),
    }
}

fn nonempty(value: &str) -> Option<&str> {
    if value.is_empty() { None } else { Some(value) }
}

fn decode32(text: &str) -> Option<[u8; 32]> {
    let bytes = hex_decode(text).ok()?;
    bytes.try_into().ok()
}

fn decode64(text: &str) -> Option<[u8; 64]> {
    let bytes = hex_decode(text).ok()?;
    bytes.try_into().ok()
}

#[allow(dead_code)]
fn _auth_error(_: AuthError, _: BTreeMap<String, String>) {}
