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
use crate::platform_amf::{self, PlatformAmfGateway};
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
    #[serde(default)]
    pub group_id: String,
    #[serde(default)]
    pub member_node_id: String,
    #[serde(default)]
    pub pairing_revision: u64,
    #[serde(default)]
    pub expires_unix_ms: u64,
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

/// Optional operator-provisioned, distinct non-root Terminal service UID.
/// This affects only local transport admission, never application authority.
#[derive(Clone)]
struct TerminalPeer {
    uid: u32,
    tenant: String,
}

#[derive(Clone, Copy)]
enum PeerRole<'a> {
    RuntimeOwner,
    Terminal(&'a TerminalPeer),
}

fn peer_role(
    runtime_uid: u32,
    peer_uid: u32,
    terminal: Option<&TerminalPeer>,
) -> Option<PeerRole<'_>> {
    if peer_uid == runtime_uid {
        Some(PeerRole::RuntimeOwner)
    } else if peer_uid != 0 {
        terminal
            .filter(|p| p.uid == peer_uid)
            .map(PeerRole::Terminal)
    } else {
        None
    }
}

impl PeerRole<'_> {
    fn permits(&self, request: &IpcRequest) -> bool {
        match self {
            Self::RuntimeOwner => true,
            Self::Terminal(peer) => {
                request.tenant == peer.tenant
                    && request.app == "arcum.terminal.v4"
                    && request.publisher == "arcum.official"
                    && matches!(
                        request.op.as_str(),
                        "handshake"
                            | "issue_grant"
                            | "invoke"
                            | "observe"
                            | "events"
                            | "cancel"
                            | "observe_owned_exit"
                            | platform_amf::IPC_OP
                    )
            }
        }
    }
}

pub struct IpcServer {
    runtime: Arc<Mutex<HostRuntime>>,
    terminal_peer: Option<Arc<TerminalPeer>>,
    platform_amf: Option<Arc<dyn PlatformAmfGateway>>,
}

struct AuthenticatedSession {
    identity: VerifiedApp,
    handshake_key: [u8; 32],
}

impl IpcServer {
    pub fn new(runtime: HostRuntime) -> Self {
        Self {
            runtime: Arc::new(Mutex::new(runtime)),
            terminal_peer: None,
            platform_amf: None,
        }
    }

    /// Install a trusted, platform-owned AMF backend on this same listener.
    /// The native MCP enable setting is supplied by trusted startup; the
    /// default and explicit disabled mode have no backend.
    pub fn with_platform_amf(
        mut self,
        enabled: bool,
        gateway: Arc<dyn PlatformAmfGateway>,
    ) -> Self {
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.bind_amf_controls(enabled, gateway.bound_ai_providers());
            self.platform_amf = enabled.then_some(gateway);
        }
        self
    }

    /// Enable the existing Terminal action path for one distinct service UID.
    /// The operator must provide a private provisioned account and socket group.
    /// Same-UID deployments are unchanged unless explicitly configured.
    pub fn with_terminal_peer(mut self, uid: u32, tenant: &str) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let own = rustix::process::geteuid().as_raw();
            if uid == 0
                || uid == own
                || own == 0
                || TenantId::new(tenant).is_err()
                || self
                    .runtime
                    .lock()
                    .map_err(|_| std::io::Error::other("busy"))?
                    .mode()
                    != zero_workload::OperatingMode::HostOs
            {
                return Err(std::io::Error::other(
                    "invalid distinct Host OS Terminal peer",
                ));
            }
            self.terminal_peer = Some(Arc::new(TerminalPeer {
                uid,
                tenant: tenant.to_owned(),
            }));
            Ok(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (uid, tenant);
            Err(std::io::Error::other("unsupported distinct peer"))
        }
    }

    pub fn serve(self, socket: impl AsRef<Path>) -> std::io::Result<()> {
        self.serve_with_ready(socket, || Ok(()))
    }

    /// Publish readiness only after the kernel has accepted our own socket.
    pub fn serve_with_ready(
        self,
        socket: impl AsRef<Path>,
        ready: impl FnOnce() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        let socket = socket.as_ref();
        require_unused_socket_path(socket)?;
        // bind remains the atomic collision check; never unlink any path,
        // including a socket that may belong to another live listener.
        let listener = UnixListener::bind(socket)?;
        if self.terminal_peer.is_some() {
            restrict_peer_socket(socket)?;
        }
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
        ready()?;
        for stream in listener.incoming() {
            let mut stream = stream?;
            let runtime = Arc::clone(&self.runtime);
            let terminal = self.terminal_peer.clone();
            let gateway = self.platform_amf.clone();
            std::thread::spawn(move || {
                let _ = handle_client(&runtime, &mut stream, terminal.as_deref(), gateway.as_ref());
            });
        }
        Ok(())
    }

    pub fn serve_once(&self, stream: &mut UnixStream) -> std::io::Result<()> {
        handle_client(
            &self.runtime,
            stream,
            self.terminal_peer.as_deref(),
            self.platform_amf.as_ref(),
        )
    }
}

/// Refuse any occupied filesystem entry, including dangling symlinks. Service
/// managers should own the lifecycle of the private runtime directory.
pub fn require_unused_socket_path(socket: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(socket) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "IPC socket path is occupied; existing entry preserved",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "linux")]
fn restrict_peer_socket(socket: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    let metadata = std::fs::symlink_metadata(socket)?;
    if !metadata.file_type().is_socket() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(std::io::Error::other("socket ownership denied"));
    }
    // No world access. Exact peer UID plus Ed25519 enrollment still governs
    // dispatch even for other members of the socket group.
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660))
}

#[cfg(not(target_os = "linux"))]
fn restrict_peer_socket(_socket: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("unsupported distinct peer"))
}

fn handle_client(
    runtime: &Arc<Mutex<HostRuntime>>,
    stream: &mut UnixStream,
    terminal: Option<&TerminalPeer>,
    gateway: Option<&Arc<dyn PlatformAmfGateway>>,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let Some(role) = peer_scope(stream, terminal) else {
        let response = err("peer uid denied");
        write_frame(stream, &serde_json::to_vec(&response).unwrap())?;
        return Ok(());
    };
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
    let mut session: Option<AuthenticatedSession> = None;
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
        let response = if role.permits(&request) {
            dispatch(runtime, &nonce, &mut session, request, gateway)
        } else {
            err("peer scope denied")
        };
        write_frame(stream, &serde_json::to_vec(&response).unwrap())?;
    }
}

fn local_status_body(runtime: &HostRuntime) -> Result<String, ()> {
    let state = runtime.operating_state();
    serde_json::to_string(&serde_json::json!({
        "substrate": state.substrate.as_str(),
        "activation_label": state.substrate.activation_label(),
        "local_role": state.local_role.name(),
        "local_group_id": state.local_role.binding().map(|binding| binding.group_id.as_str()),
        "local_master_node_id": state.local_role.binding().map(|binding| binding.master_node_id.as_str()),
        "pairing_revision": state.local_role.binding().map(|binding| binding.pairing_revision),
        "local_group_authority_active": state.local_group_authority_active(),
        "arcum": state.effective_arcum_state().as_str(),
        "arcum_management_role": state.arcum_management_role().map(|role| role.as_str()),
        "global_management_authorized": state.global_management_authorized(),
        "arcum_managed_master_controls_enabled": state.arcum_managed_master_controls_enabled(),
        "arcum_menu_visibility": state.arcum_menu_visibility().as_str(),
    }))
    .map_err(|_| ())
}

fn local_ok(body: String) -> IpcResponse {
    IpcResponse {
        ok: true,
        error: String::new(),
        nonce: String::new(),
        task_id: 0,
        result: None,
        events: Vec::new(),
        revision: 0,
        generation: 0,
        body,
    }
}

fn owner_amf_status(
    runtime: &HostRuntime,
    gateway: Option<&Arc<dyn PlatformAmfGateway>>,
) -> serde_json::Value {
    let mut result = runtime.amf_control_status();
    let state = runtime.operating_state();
    result["routing"] = serde_json::json!({"mode":"local_standalone","local_role":state.local_role.name(),
        "arcum_state":state.effective_arcum_state().as_str(),"global_management_authorized":state.global_management_authorized(),
        "remote_data_plane_ready":false});
    // Owner diagnostics are not consulted for admission or dispatch.
    result["diagnostics"] = gateway
        .and_then(|g| g.owner_diagnostics())
        .unwrap_or(serde_json::Value::Null);
    result
}

/// The authenticated Unix runtime-owner peer is checked before dispatch.
/// Never hold the HostRuntime mutex across external Auth network calls.
fn dispatch_owner_login(
    shared: &Arc<Mutex<HostRuntime>>,
    request: &IpcRequest,
    gateway: Option<&Arc<dyn PlatformAmfGateway>>,
) -> IpcResponse {
    let Some(gateway) = gateway else {
        return err("platform login unavailable");
    };
    if request.input.len() > 8192 {
        return err("invalid platform login request");
    }
    let current = |revision: u64| {
        shared
            .lock()
            .ok()
            .and_then(|runtime| {
                runtime
                    .platform_control_fence(platform_amf::ControlTarget::Endpoint)
                    .ok()
            })
            .is_some_and(|fence| fence[0] == revision)
    };
    if request.op == "local_amf_login_logout" {
        let Ok(input) = serde_json::from_str::<platform_amf::OwnerLoginLogout>(&request.input)
        else {
            return err("invalid platform logout");
        };
        let Some(browser) = platform_amf::login_browser(&input.browser, input.expected_revision)
        else {
            return err("invalid platform logout");
        };
        // Revocation of a previously admitted binding remains available
        // while the endpoint is disabled; local custody is removed first.
        if gateway.owner_login_logout(browser, &input.pin) {
            return local_ok(r#"{"status":"revoked"}"#.into());
        }
        return err("platform logout unconfirmed");
    }
    let Some(now) = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
    else {
        return err("platform clock unavailable");
    };
    match request.op.as_str() {
        "local_amf_login_begin" => {
            let Ok(input) = serde_json::from_str::<platform_amf::OwnerLoginBegin>(&request.input)
            else {
                return err("invalid platform login");
            };
            let Some(browser) =
                platform_amf::login_browser(&input.browser, input.expected_revision)
            else {
                return err("invalid platform login");
            };
            let valid_id = |s: &str| {
                !s.is_empty()
                    && s.len() <= 128
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            };
            if !current(input.expected_revision)
                || !valid_id(&input.ship)
                || !valid_id(&input.pilot)
                || input.expires <= now
                || input.expires > now.saturating_add(14_400)
            {
                return err("platform login denied");
            }
            let Some(start) =
                gateway.owner_login_begin(browser, &input.ship, &input.pilot, input.expires, now)
            else {
                return err("platform login denied");
            };
            if !current(input.expected_revision) {
                return err("platform login changed");
            }
            match serde_json::to_string(&start) {
                Ok(body) => local_ok(body),
                Err(_) => err("encode failed"),
            }
        }
        "local_amf_login_finish" => {
            let Ok(input) = serde_json::from_str::<platform_amf::OwnerLoginFinish>(&request.input)
            else {
                return err("invalid platform login");
            };
            let Some(browser) =
                platform_amf::login_browser(&input.browser, input.expected_revision)
            else {
                return err("invalid platform login");
            };
            if !current(input.expected_revision) {
                return err("platform login denied");
            }
            let Some(session) = gateway.owner_login_finish(browser, &input.state, &input.code, now)
            else {
                return err("platform login denied");
            };
            if !current(input.expected_revision) {
                let _ = gateway.owner_login_logout(browser, &session.pin);
                return err("platform login changed");
            }
            match serde_json::to_string(&session) {
                Ok(body) => local_ok(body),
                Err(_) => {
                    let _ = gateway.owner_login_logout(browser, &session.pin);
                    err("encode failed")
                }
            }
        }
        _ => err("platform login unavailable"),
    }
}

/// Runtime-owner-only control plane for local identity and signed pairing.
/// TerminalPeer is rejected by PeerRole::permits before this function.
fn dispatch_local_management(
    shared: &Arc<Mutex<HostRuntime>>,
    request: &IpcRequest,
    gateway: Option<&Arc<dyn PlatformAmfGateway>>,
) -> IpcResponse {
    let mut runtime = match shared.lock() {
        Ok(runtime) => runtime,
        Err(_) => return err("busy"),
    };
    match request.op.as_str() {
        "local_identity" => {
            let body = serde_json::json!({
                "node_id": runtime.local_node_id(),
                "public_key": hex_encode(&runtime.local_node_public_key()),
            });
            match serde_json::to_string(&body) {
                Ok(body) => local_ok(body),
                Err(_) => err("encode failed"),
            }
        }
        "local_amf_status" => local_ok(owner_amf_status(&runtime, gateway).to_string()),
        "local_amf_toggle" => {
            let Ok(change) = serde_json::from_str::<platform_amf::ControlChange>(&request.input)
            else {
                return err("invalid native control");
            };
            match runtime.change_amf_control(change) {
                Ok(()) => local_ok(owner_amf_status(&runtime, gateway).to_string()),
                Err(HostRuntimeError::Stale) => err("stale native control revision"),
                Err(_) => err("native control denied"),
            }
        }
        "local_pair_status" => match local_status_body(&runtime) {
            Ok(body) => local_ok(body),
            Err(_) => err("encode failed"),
        },
        "local_pair_issue" => match runtime.issue_local_group_invitation(
            &request.group_id,
            &request.member_node_id,
            request.pairing_revision,
            request.expires_unix_ms,
        ) {
            Ok(invitation) => match serde_json::to_string(&invitation) {
                Ok(body) => local_ok(body),
                Err(_) => err("encode failed"),
            },
            Err(_) => err("denied"),
        },
        "local_pair_apply" => {
            let invitation = match serde_json::from_str(&request.input) {
                Ok(invitation) => invitation,
                Err(_) => return err("invalid invitation"),
            };
            let trusted_master = match decode32(&request.public_key) {
                Some(key) => key,
                None => return err("invalid pinned master key"),
            };
            match runtime.apply_local_group_invitation(&invitation, trusted_master) {
                Ok(_) => match local_status_body(&runtime) {
                    Ok(body) => local_ok(body),
                    Err(_) => err("encode failed"),
                },
                Err(_) => err("pairing denied"),
            }
        }
        "local_pair_unpair" => {
            match runtime.set_local_topology_role(
                crate::operating_state::LocalTopologyRole::Standalone,
                None,
            ) {
                Ok(_) => match local_status_body(&runtime) {
                    Ok(body) => local_ok(body),
                    Err(_) => err("encode failed"),
                },
                Err(_) => err("unpair denied"),
            }
        }
        _ => err("unknown local management operation"),
    }
}

fn dispatch(
    shared: &Arc<Mutex<HostRuntime>>,
    nonce: &[u8],
    session: &mut Option<AuthenticatedSession>,
    request: IpcRequest,
    gateway: Option<&Arc<dyn PlatformAmfGateway>>,
) -> IpcResponse {
    if matches!(
        request.op.as_str(),
        "local_amf_login_begin" | "local_amf_login_finish" | "local_amf_login_logout"
    ) {
        return dispatch_owner_login(shared, &request, gateway);
    }
    if request.op.starts_with("local_") {
        return dispatch_local_management(shared, &request, gateway);
    }
    if request.op == "handshake" {
        return handshake(shared, nonce, session, &request);
    }
    if request.op == "enroll_app" {
        return enroll_app(shared, &request);
    }
    let Some(authenticated) = session.as_ref() else {
        return err("unauthenticated");
    };
    let identity = authenticated.identity.clone();
    if request.tenant != identity.tenant.as_str()
        || request.app != identity.client.as_str()
        || (!request.publisher.is_empty() && request.publisher != identity.publisher.as_str())
    {
        return err("scope denied");
    }
    let mut runtime = match shared.lock() {
        Ok(runtime) => runtime,
        Err(_) => return err("busy"),
    };
    // The legacy application self-management operations cannot mint or
    // qualify the reserved gateway admission scope.
    if matches!(request.op.as_str(), "issue_grant" | "register_action")
        && platform_amf::reserved(&request.action, &request.capability)
    {
        return err("platform AMF owner provisioning required");
    }
    match request.op.as_str() {
        platform_amf::IPC_OP => {
            let Some(gateway) = gateway else {
                return err("AMF unavailable");
            };
            // The envelope contains no caller-selected action, provider,
            // placement, credentials or alternative destination.
            if request.action != platform_amf::action_for(identity.client.as_str())
                || request.capability != platform_amf::CAPABILITY
                || request.operation != platform_amf::OPERATION
                || !request.module.is_empty()
                || request.idempotency_key != 0
                || request.task_id != 0
                || !request.signature.is_empty()
                || !request.public_key.is_empty()
                || request.patch != 0
                || !request.digest.is_empty()
                || !request.package_signature.is_empty()
                || !request.group_id.is_empty()
                || !request.member_node_id.is_empty()
                || request.pairing_revision != 0
                || request.expires_unix_ms != 0
            {
                return err("AMF scope denied");
            }
            let Some(now) = platform_amf::now_unix() else {
                return err("AMF unavailable");
            };
            let Some(mut envelope) = platform_amf::GatewayRequest::decode(&request.input, now)
            else {
                return err("AMF scope denied");
            };
            let target = envelope.control_target();
            let Ok(control) = runtime.platform_control_fence(target) else {
                return err("AMF control disabled");
            };
            let Ok(before) =
                runtime.authorize_platform_amf(&identity, &authenticated.handshake_key)
            else {
                return err("AMF denied");
            };
            let method = envelope.method.clone();
            if method == "amf/submit" || method == "amf/result" {
                use platform_amf::{LiveIngress, OwnedPoll};
                // Same exact call fingerprint across synchronous attempts,
                // submission and result polling. Polling never executes.
                envelope.method = "amf/call".into();
                let owner = identity.clone();
                let handshake = authenticated.handshake_key;
                let access = Arc::clone(shared);
                let live: LiveIngress = Arc::new(move || {
                    access.lock().ok().is_some_and(|host| {
                        host.authorize_platform_amf(&owner, &handshake) == Ok(before)
                            && host.platform_control_fence(target) == Ok(control)
                    })
                });
                if method == "amf/submit" {
                    if runtime.owned_amf_busy() {
                        return err("AMF busy");
                    }
                    let Ok(Some(key)) =
                        runtime.reserve_owned_amf(&identity, &envelope, now, before)
                    else {
                        return err("AMF attempt denied");
                    };
                    let worker_runtime = Arc::clone(shared);
                    let worker_gateway = Arc::clone(gateway);
                    let worker_identity = identity.clone();
                    let worker_live = live.clone();
                    drop(runtime);
                    let launched = std::thread::Builder::new()
                        .name("zh-owned-inference".into())
                        .spawn(move || {
                            let result = if worker_live() {
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    worker_gateway.request_owned(
                                        &worker_identity,
                                        &envelope,
                                        worker_live.clone(),
                                    )
                                }))
                                .ok()
                                .flatten()
                                .filter(|_| worker_live())
                            } else {
                                None
                            };
                            if let Ok(mut rt) = worker_runtime.lock() {
                                // Final ingress check while holding the runtime fence.
                                let result = result.filter(|_| {
                                    rt.authorize_platform_amf(&worker_identity, &handshake)
                                        == Ok(before)
                                        && rt.platform_control_fence(target) == Ok(control)
                                });
                                let _ = rt.finish_async_owned_amf(
                                    &worker_identity,
                                    key,
                                    before,
                                    result,
                                );
                            }
                        });
                    if launched.is_err() {
                        if let Ok(mut rt) = shared.lock() {
                            let _ = rt.finish_async_owned_amf(&identity, key, before, None);
                        }
                        return err("AMF unavailable");
                    }
                    return local_ok(serde_json::json!({"state":"pending"}).to_string());
                }
                let Ok(view) = runtime.observe_async_owned_amf(&identity, &envelope, now, before)
                else {
                    return err("AMF result denied");
                };
                let result = match view {
                    OwnedPoll::Pending => {
                        return local_ok(serde_json::json!({"state":"pending"}).to_string());
                    }
                    OwnedPoll::Withheld => {
                        return local_ok(
                            serde_json::json!({"state":"outcome_withheld"}).to_string(),
                        );
                    }
                    OwnedPoll::Ready(result) => result,
                };
                // Never hold the runtime mutex while the node calls its
                // live ingress closure, and reject simultaneous node entry.
                if !runtime.start_owned_result_check() {
                    return local_ok(serde_json::json!({"state":"pending"}).to_string());
                }
                drop(runtime);
                let valid = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    gateway.revalidate_owned_result(&identity, &envelope, &result.pin, live.clone())
                }))
                .unwrap_or(false);
                let Ok(mut runtime) = shared.lock() else {
                    return err("AMF result denied");
                };
                runtime.end_owned_result_check();
                let Some(now) = platform_amf::now_unix() else {
                    return err("AMF result denied");
                };
                if !valid
                    || runtime.authorize_platform_amf(&identity, &handshake) != Ok(before)
                    || runtime.platform_control_fence(target) != Ok(control)
                {
                    return err("AMF result denied");
                }
                let Ok(OwnedPoll::Ready(current)) =
                    runtime.observe_async_owned_amf(&identity, &envelope, now, before)
                else {
                    return err("AMF result denied");
                };
                if current.pin != result.pin || current.value != result.value {
                    return err("AMF result denied");
                }
                let body =
                    serde_json::json!({"state":"complete","result":current.value}).to_string();
                if body.len() > platform_amf::MAX_RESPONSE {
                    return err("AMF response denied");
                }
                return local_ok(body);
            }
            // A normal synchronous call holds runtime authority across the
            // backend. Refuse it before node entry while an async callback
            // may need that same runtime mutex.
            if runtime.owned_amf_busy() {
                return err("AMF busy");
            }
            // This trusted local backend uses current application/session
            // identity and the canonical AMF Guard/effect path, not this
            // ingress grant as execution authority.
            let Ok(owned) = runtime.reserve_owned_amf(&identity, &envelope, now, before) else {
                return err("AMF attempt denied");
            };
            let Some(result) = gateway.request(&identity, &envelope) else {
                let _ = runtime.finish_owned_amf(&identity, owned, before, None);
                return err("AMF denied");
            };
            if platform_amf::now_unix().is_none_or(|at| at < now || at >= envelope.expires)
                || runtime.authorize_platform_amf(&identity, &authenticated.handshake_key)
                    != Ok(before)
                || runtime.platform_control_fence(target) != Ok(control)
            {
                let _ = runtime.finish_owned_amf(&identity, owned, before, None);
                return err("AMF denied");
            }
            match serde_json::to_string(&result) {
                Ok(body) if body.len() <= platform_amf::MAX_RESPONSE => {
                    if runtime
                        .finish_owned_amf(&identity, owned, before, Some(&body))
                        .is_err()
                    {
                        return err("AMF result custody denied");
                    }
                    local_ok(body)
                }
                _ => {
                    let _ = runtime.finish_owned_amf(&identity, owned, before, None);
                    err("AMF response denied")
                }
            }
        }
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
    session: &mut Option<AuthenticatedSession>,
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
    *session = Some(AuthenticatedSession {
        identity,
        handshake_key: public_key,
    });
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

fn peer_scope<'a>(stream: &UnixStream, terminal: Option<&'a TerminalPeer>) -> Option<PeerRole<'a>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;
        let cred = rustix::net::sockopt::socket_peercred(stream.as_fd()).ok()?;
        peer_role(
            rustix::process::geteuid().as_raw(),
            cred.uid.as_raw(),
            terminal,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (stream, terminal);
        None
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

#[cfg(test)]
mod peer_tests {
    use super::*;
    use crate::ipc_client::empty_request;
    #[test]
    fn optional_distinct_peer_is_exact_terminal_scope_not_owner() {
        let peer = TerminalPeer {
            uid: 2000,
            tenant: "lab.tenant".into(),
        };
        assert!(peer_role(1000, 2000, None).is_none());
        assert!(peer_role(1000, 2001, Some(&peer)).is_none());
        assert!(peer_role(1000, 0, Some(&peer)).is_none());
        let restricted = peer_role(1000, 2000, Some(&peer)).unwrap();
        let owner = peer_role(1000, 1000, Some(&peer)).unwrap();
        let mut request = empty_request("handshake");
        request.tenant = "lab.tenant".into();
        request.app = "arcum.terminal.v4".into();
        request.publisher = "arcum.official".into();
        for op in [
            "handshake",
            "issue_grant",
            "invoke",
            "observe",
            "events",
            "cancel",
            "observe_owned_exit",
        ] {
            request.op = op.into();
            assert!(restricted.permits(&request));
        }
        for op in [
            "enroll_app",
            "register_action",
            "register_module",
            "set_mcp_enabled",
            "issue_owner_grant",
        ] {
            request.op = op.into();
            assert!(!restricted.permits(&request));
            assert!(owner.permits(&request));
        }
        request.op = "invoke".into();
        request.app = "another.app".into();
        assert!(!restricted.permits(&request));
        request.app = "arcum.terminal.v4".into();
        request.tenant = "another.tenant".into();
        assert!(!restricted.permits(&request));
        request.tenant = "lab.tenant".into();
        request.publisher = "another.publisher".into();
        assert!(!restricted.permits(&request));
    }
}

#[cfg(test)]
mod local_management_peer_tests {
    use super::*;

    #[test]
    fn terminal_peer_cannot_use_runtime_owner_local_pairing_operations() {
        let peer = TerminalPeer {
            uid: 2001,
            tenant: "tenant.local".into(),
        };
        for op in [
            "local_identity",
            "local_pair_status",
            "local_amf_status",
            "local_amf_toggle",
            "local_amf_login_begin",
            "local_amf_login_finish",
            "local_amf_login_logout",
            "local_pair_issue",
            "local_pair_apply",
            "local_pair_unpair",
        ] {
            let request: IpcRequest = serde_json::from_value(serde_json::json!({
                "op": op,
                "tenant": "tenant.local",
                "app": "arcum.terminal.v4",
                "publisher": "arcum.official"
            }))
            .unwrap();
            assert!(!PeerRole::Terminal(&peer).permits(&request));
            assert!(PeerRole::RuntimeOwner.permits(&request));
        }
    }
}

#[cfg(test)]
mod owner_login_fence_tests {
    use super::*;
    use crate::{
        ipc_client::empty_request,
        platform_amf::{
            BoundAiProviders, ControlChange, ControlTarget, OwnerLoginSession, OwnerLoginStart,
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct LoginFixture {
        shared: Arc<Mutex<HostRuntime>>,
        browser: Mutex<Option<[u8; 32]>>,
        finish: AtomicUsize,
        logout: AtomicUsize,
    }
    impl PlatformAmfGateway for LoginFixture {
        fn request(
            &self,
            _: &VerifiedApp,
            _: &platform_amf::GatewayRequest,
        ) -> Option<serde_json::Value> {
            None
        }
        fn owner_login_begin(
            &self,
            browser: [u8; 32],
            _: &str,
            _: &str,
            _: u64,
            _: u64,
        ) -> Option<OwnerLoginStart> {
            assert!(
                self.shared.try_lock().is_ok(),
                "owner begin must not hold runtime mutex"
            );
            *self.browser.lock().unwrap() = Some(browser);
            Some(OwnerLoginStart {
                issuer: "https://auth.lab.invalid".into(),
                client_id: "synthetic".into(),
                redirect: "https://app.lab.invalid/callback".into(),
                audience: "https://app.lab.invalid/api".into(),
                state: "synthetic".into(),
                nonce: "synthetic".into(),
                challenge: "synthetic".into(),
            })
        }
        fn owner_login_finish(
            &self,
            browser: [u8; 32],
            _: &str,
            _: &str,
            now: u64,
        ) -> Option<OwnerLoginSession> {
            assert_eq!(*self.browser.lock().unwrap(), Some(browser));
            self.finish.fetch_add(1, Ordering::SeqCst);
            // Simulate actual authority changing during the network callback.
            let mut rt = self
                .shared
                .try_lock()
                .expect("runtime mutex must be released for Auth");
            rt.change_amf_control(ControlChange {
                target: ControlTarget::Endpoint,
                enabled: false,
                expected_revision: 1,
            })
            .unwrap();
            rt.change_amf_control(ControlChange {
                target: ControlTarget::Endpoint,
                enabled: true,
                expected_revision: 2,
            })
            .unwrap();
            Some(OwnerLoginSession {
                pin: [9; 32],
                ship: "ship".into(),
                pilot: "pilot".into(),
                expires: now + 60,
            })
        }
        fn owner_login_logout(&self, _: [u8; 32], pin: &[u8; 32]) -> bool {
            assert!(
                self.shared.try_lock().is_ok(),
                "logout must not hold runtime mutex"
            );
            assert_eq!(*pin, [9; 32]);
            self.logout.fetch_add(1, Ordering::SeqCst);
            true
        }
    }

    fn request(op: &str, input: serde_json::Value) -> IpcRequest {
        let mut r = empty_request(op);
        r.input = input.to_string();
        r
    }

    #[test]
    fn owner_login_generation_is_fenced_and_late_result_revoked() {
        let dir = std::env::temp_dir().join(format!(
            "zh-owner-login-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let worker = std::env::current_exe().unwrap();
        let mut rt = HostRuntime::create(
            &dir,
            &worker,
            [11; 32],
            zero_workload::OperatingMode::HostOs,
        )
        .unwrap();
        rt.bind_amf_controls(true, BoundAiProviders::default());
        let shared = Arc::new(Mutex::new(rt));
        let concrete = Arc::new(LoginFixture {
            shared: shared.clone(),
            browser: Mutex::new(None),
            finish: AtomicUsize::new(0),
            logout: AtomicUsize::new(0),
        });
        let gateway: Arc<dyn PlatformAmfGateway> = concrete.clone();
        let browser = [12; 32];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let begin = request(
            "local_amf_login_begin",
            serde_json::json!({"browser":browser,"expected_revision":1,"ship":"ship","pilot":"pilot","expires":now+120}),
        );
        assert!(dispatch_owner_login(&shared, &begin, Some(&gateway)).ok);
        let old = *concrete.browser.lock().unwrap();
        let finish = request(
            "local_amf_login_finish",
            serde_json::json!({"browser":browser,"expected_revision":1,"state":"s","code":"synthetic"}),
        );
        let denied = dispatch_owner_login(&shared, &finish, Some(&gateway));
        assert!(!denied.ok && denied.body.is_empty());
        assert_eq!(concrete.finish.load(Ordering::SeqCst), 1);
        assert_eq!(concrete.logout.load(Ordering::SeqCst), 1);
        assert!(!dispatch_owner_login(&shared, &finish, Some(&gateway)).ok);
        assert_eq!(concrete.finish.load(Ordering::SeqCst), 1);
        let new_begin = request(
            "local_amf_login_begin",
            serde_json::json!({"browser":browser,"expected_revision":3,"ship":"ship","pilot":"pilot","expires":now+120}),
        );
        assert!(dispatch_owner_login(&shared, &new_begin, Some(&gateway)).ok);
        assert_ne!(old, *concrete.browser.lock().unwrap());
        drop(gateway);
        drop(concrete);
        drop(shared);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
