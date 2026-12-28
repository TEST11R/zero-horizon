//! Minimal ZHIP client so Terminal V4 can invoke Zero Horizon actions.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

const MAGIC: &[u8; 4] = b"ZHIP";
const VERSION: u8 = 1;
const MAX_FRAME: usize = 64 * 1024;

#[derive(Serialize)]
struct IpcRequest {
    op: String,
    tenant: String,
    app: String,
    publisher: String,
    action: String,
    module: String,
    capability: String,
    operation: String,
    idempotency_key: u64,
    task_id: u64,
    input: String,
    signature: String,
    public_key: String,
    patch: u32,
    digest: String,
    package_signature: String,
}

#[derive(Deserialize)]
struct IpcResponse {
    ok: bool,
    error: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    task_id: u64,
    #[serde(default)]
    result: Option<u64>,
}

fn write_frame(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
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

fn read_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 10];
    stream.read_exact(&mut header)?;
    if &header[..4] != MAGIC || header[4] != VERSION {
        return Err(std::io::Error::other("bad ZHIP header"));
    }
    let n = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::other("bad ZHIP length"));
    }
    let mut payload = vec![0; n];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn handshake_bytes(nonce: &[u8], tenant: &str, app: &str, publisher: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"zh-handshake-v1");
    hasher.update(nonce);
    hasher.update(tenant.as_bytes());
    hasher.update(app.as_bytes());
    hasher.update(publisher.as_bytes());
    hasher.finalize().to_vec()
}

fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::{Signer, SigningKey};
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Exact correlation for the local invocation. Retained only for a bounded
/// historical owned-process observation; never a Terminal lease release.
pub struct Invocation {
    pub task_id: u64,
    pub body: String,
    key: u64,
    input_digest: [u8; 32],
    admission: Option<AdmissionLink>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AdmissionLink {
    attempt: u64,
    invocation: [u8; 32],
    admission: [u8; 32],
}

fn admission_link(events: &[String]) -> Option<AdmissionLink> {
    let mut items = events
        .iter()
        .filter_map(|e| e.strip_prefix("zw-admission-v1:"));
    let first = items.next()?;
    if items.next().is_some() {
        return None;
    }
    let mut fields = first.split(':');
    let attempt = fields.next()?.parse::<u64>().ok()?;
    let invocation = hex::decode(fields.next()?).ok()?.try_into().ok()?;
    let admission = hex::decode(fields.next()?).ok()?.try_into().ok()?;
    if attempt == 0 || fields.next().is_some() {
        return None;
    }
    Some(AdmissionLink {
        attempt,
        invocation,
        admission,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedExitBinding {
    tenant: String,
    app: String,
    publisher: String,
    enrolled_key: [u8; 32],
    task_id: u64,
    attempt: u64,
    idempotency_key: u64,
    input_digest: [u8; 32],
    invocation: [u8; 32],
    admission: [u8; 32],
    policy_generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedProcessExit {
    scope: String,
    binding: OwnedExitBinding,
    execution: [u8; 32],
    pid: u32,
    start_time_ticks: u64,
    outcome: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedOwnedExit {
    observation: OwnedProcessExit,
    signature: Vec<u8>,
}

fn verify_owned_exit(
    response: &IpcResponse,
    pin: &[u8; 32],
    tenant: &str,
    app: &str,
    publisher: &str,
    enrolled_key: &[u8; 32],
    expected: &Invocation,
) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    if !response.ok
        || response.task_id != expected.task_id
        || response.result.is_some()
        || !response.events.is_empty()
    {
        return false;
    }
    let Some(link) = expected.admission.as_ref() else {
        return false;
    };
    let Ok(evidence) = serde_json::from_str::<SignedOwnedExit>(&response.body) else {
        return false;
    };
    let observation = &evidence.observation;
    let binding = &observation.binding;
    if observation.scope != "host_managed_owned_process_only_descendants_unconfirmed"
        || observation.pid == 0
        || observation.start_time_ticks == 0
        || binding.policy_generation == 0
        || binding.tenant != tenant
        || binding.app != app
        || binding.publisher != publisher
        || &binding.enrolled_key != enrolled_key
        || binding.task_id != expected.task_id
        || binding.idempotency_key != expected.key
        || binding.input_digest != expected.input_digest
        || binding.attempt != link.attempt
        || binding.invocation != link.invocation
        || binding.admission != link.admission
    {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec(&(
        "zh-owned-process-exit-v1",
        "host_managed_not_fully_activated",
        "descendants_unconfirmed",
        observation,
    )) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(pin) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&evidence.signature) else {
        return false;
    };
    key.verify_strict(&bytes, &signature).is_ok()
}

/// Application-facing wire envelope for the platform's existing ZHIP.
#[derive(Serialize)]
pub(crate) struct GatewayEnvelope<'a> {
    pub session_pin: &'a [u8; 32],
    pub ship: &'a str,
    pub pilot: &'a str,
    pub expires: u64,
    pub method: &'a str,
    pub params: serde_json::Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GatewayFailure {
    Invalid,
    Transport,
    Denied,
    Response,
}

pub struct ZhipClient {
    stream: UnixStream,
}

impl ZhipClient {
    pub fn connect(
        socket: &Path,
        seed: [u8; 32],
        tenant: &str,
        app: &str,
        publisher: &str,
    ) -> std::io::Result<Self> {
        Self::connect_inner(socket, seed, tenant, app, publisher, None)
    }

    pub fn connect_readback(
        socket: &Path,
        seed: [u8; 32],
        tenant: &str,
        app: &str,
        publisher: &str,
    ) -> std::io::Result<Self> {
        Self::connect_inner(
            socket,
            seed,
            tenant,
            app,
            publisher,
            Some(std::time::Duration::from_secs(1)),
        )
    }

    fn connect_inner(
        socket: &Path,
        seed: [u8; 32],
        tenant: &str,
        app: &str,
        publisher: &str,
        timeout: Option<std::time::Duration>,
    ) -> std::io::Result<Self> {
        let mut stream = UnixStream::connect(socket)?;
        if let Some(timeout) = timeout {
            stream.set_read_timeout(Some(timeout))?;
            stream.set_write_timeout(Some(timeout))?;
        }
        let challenge: IpcResponse = serde_json::from_slice(&read_frame(&mut stream)?)
            .map_err(|_| std::io::Error::other("bad challenge"))?;
        if !challenge.ok {
            return Err(std::io::Error::other("challenge denied"));
        }
        if challenge.nonce.len() % 2 != 0 {
            return Err(std::io::Error::other("bad nonce"));
        }
        let nonce = (0..challenge.nonce.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&challenge.nonce[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| std::io::Error::other("bad nonce"))?;
        let signature = sign(&seed, &handshake_bytes(&nonce, tenant, app, publisher));
        let mut client = Self { stream };
        let response = client.call(IpcRequest {
            op: "handshake".into(),
            tenant: tenant.into(),
            app: app.into(),
            publisher: publisher.into(),
            action: String::new(),
            module: String::new(),
            capability: String::new(),
            operation: String::new(),
            idempotency_key: 0,
            task_id: 0,
            input: String::new(),
            signature: hex_encode(&signature),
            public_key: String::new(),
            patch: 0,
            digest: String::new(),
            package_signature: String::new(),
        })?;
        if !response.ok {
            return Err(std::io::Error::other(response.error));
        }
        Ok(client)
    }

    pub(crate) fn connect_gateway(
        socket: &Path,
        seed: [u8; 32],
        tenant: &str,
        app: &str,
        publisher: &str,
    ) -> std::io::Result<Self> {
        Self::connect_inner(
            socket,
            seed,
            tenant,
            app,
            publisher,
            Some(std::time::Duration::from_secs(5)),
        )
    }

    /// Client only: never issues the gateway grant, opens a listener, or
    /// dispatches a local connector when the platform refuses the request.
    pub(crate) fn request_amf(
        &mut self,
        scope: (&str, &str, &str),
        request: GatewayEnvelope<'_>,
    ) -> Option<serde_json::Value> {
        self.request_amf_checked(scope, request).ok()
    }

    /// Distinguish an explicit platform refusal from a transport failure.
    /// A timed-out call may have completed an effect: never retry it.
    pub(crate) fn request_amf_checked(
        &mut self,
        scope: (&str, &str, &str),
        request: GatewayEnvelope<'_>,
    ) -> Result<serde_json::Value, GatewayFailure> {
        if !matches!(request.method, "amf/status" | "amf/call") || request.session_pin == &[0; 32] {
            return Err(GatewayFailure::Invalid);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| GatewayFailure::Invalid)?
            .as_secs();
        let deadline = request
            .params
            .get("expires")
            .and_then(serde_json::Value::as_u64)
            .map_or(request.expires, |expires| expires.min(request.expires));
        let remaining = deadline
            .checked_sub(now)
            .filter(|seconds| *seconds > 0)
            .ok_or(GatewayFailure::Invalid)?;
        // Handshake and write retain the existing 5 s bounds. The response
        // must fit the current signed request/session deadline, at most 15 s.
        self.stream
            .set_read_timeout(Some(std::time::Duration::from_secs(remaining.min(15))))
            .map_err(|_| GatewayFailure::Transport)?;
        let input = serde_json::to_string(&request).map_err(|_| GatewayFailure::Invalid)?;
        if input.len() > 32 * 1024 {
            return Err(GatewayFailure::Invalid);
        }
        let response = self
            .call(IpcRequest {
                op: "platform_amf_v1".into(),
                tenant: scope.0.into(),
                app: scope.1.into(),
                publisher: scope.2.into(),
                action: format!(
                    "arcum.amf.gateway.app.s{:x}",
                    Sha256::digest(scope.1.as_bytes())
                ),
                module: String::new(),
                capability: "arcum.amf.gateway".into(),
                operation: "access".into(),
                idempotency_key: 0,
                task_id: 0,
                input,
                signature: String::new(),
                public_key: String::new(),
                patch: 0,
                digest: String::new(),
                package_signature: String::new(),
            })
            .map_err(|_| GatewayFailure::Transport)?;
        if !response.ok {
            return Err(GatewayFailure::Denied);
        }
        if response.task_id != 0
            || response.result.is_some()
            || !response.events.is_empty()
            || response.body.len() > 24 * 1024
        {
            return Err(GatewayFailure::Response);
        }
        let value: serde_json::Value =
            serde_json::from_str(&response.body).map_err(|_| GatewayFailure::Response)?;
        if value.is_object() {
            Ok(value)
        } else {
            Err(GatewayFailure::Response)
        }
    }

    fn call(&mut self, request: IpcRequest) -> std::io::Result<IpcResponse> {
        let payload = serde_json::to_vec(&request).map_err(std::io::Error::other)?;
        write_frame(&mut self.stream, &payload)?;
        serde_json::from_slice(&read_frame(&mut self.stream)?).map_err(std::io::Error::other)
    }

    pub fn invoke(
        &mut self,
        tenant: &str,
        app: &str,
        publisher: &str,
        action: &str,
        capability: &str,
        operation: &str,
        module: &str,
        input: &str,
    ) -> std::io::Result<Invocation> {
        let key = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as u64)
            .unwrap_or(1)
            .max(1);
        let grant = self.call(IpcRequest {
            op: "issue_grant".into(),
            tenant: tenant.into(),
            app: app.into(),
            publisher: publisher.into(),
            action: action.into(),
            module: module.into(),
            capability: capability.into(),
            operation: operation.into(),
            idempotency_key: 0,
            task_id: 0,
            input: String::new(),
            signature: String::new(),
            public_key: String::new(),
            patch: 0,
            digest: String::new(),
            package_signature: String::new(),
        })?;
        if !grant.ok {
            return Err(std::io::Error::other(grant.error));
        }
        let response = self.call(IpcRequest {
            op: "invoke".into(),
            tenant: tenant.into(),
            app: app.into(),
            publisher: publisher.into(),
            action: action.into(),
            module: module.into(),
            capability: capability.into(),
            operation: operation.into(),
            idempotency_key: key,
            task_id: 0,
            input: input.into(),
            signature: String::new(),
            public_key: String::new(),
            patch: 0,
            digest: String::new(),
            package_signature: String::new(),
        })?;
        if !response.ok {
            return Err(std::io::Error::other(response.error));
        }
        let body = response
            .events
            .iter()
            .find_map(|e| e.strip_prefix("zw-result:").map(str::to_owned))
            .filter(|s| !s.is_empty())
            .unwrap_or(response.body);
        Ok(Invocation {
            task_id: response.task_id,
            body,
            key,
            input_digest: Sha256::digest(input.as_bytes()).into(),
            admission: admission_link(&response.events),
        })
    }

    pub fn observe_owned_exit(
        &mut self,
        pin: &[u8; 32],
        tenant: &str,
        app: &str,
        publisher: &str,
        enrolled_key: &[u8; 32],
        expected: &Invocation,
    ) -> std::io::Result<bool> {
        if expected.task_id == 0 || expected.admission.is_none() {
            return Ok(false);
        }
        let response = self.call(IpcRequest {
            op: "observe_owned_exit".into(),
            tenant: tenant.into(),
            app: app.into(),
            publisher: publisher.into(),
            action: String::new(),
            module: String::new(),
            capability: String::new(),
            operation: String::new(),
            idempotency_key: 0,
            task_id: expected.task_id,
            input: String::new(),
            signature: String::new(),
            public_key: String::new(),
            patch: 0,
            digest: String::new(),
            package_signature: String::new(),
        })?;
        Ok(verify_owned_exit(
            &response,
            pin,
            tenant,
            app,
            publisher,
            enrolled_key,
            expected,
        ))
    }
}

// Test against the actual producer's wire serialization, not a second
// independently invented test schema. This is test-only source reuse; no
// runtime/engine code is linked into the Terminal product.
#[cfg(test)]
#[path = "../../../../../components/mini-horizon/src/owned_exit.rs"]
mod producer_contract;

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use producer_contract::{
        OwnedExitBinding, OwnedExitScope, OwnedProcessExit, SignedOwnedProcessExit,
    };
    #[test]
    fn owned_exit_matches_actual_producer_and_exact_invocation() {
        let authority = SigningKey::from_bytes(&[9; 32]);
        let app = SigningKey::from_bytes(&[7; 32]);
        let link = AdmissionLink {
            attempt: 2,
            invocation: [3; 32],
            admission: [4; 32],
        };
        let expected = Invocation {
            task_id: 42,
            body: String::new(),
            key: 12,
            input_digest: [5; 32],
            admission: Some(link.clone()),
        };
        let observation = OwnedProcessExit {
            scope: OwnedExitScope::HostManagedOwnedProcessOnlyDescendantsUnconfirmed,
            binding: OwnedExitBinding {
                tenant: "lab.tenant".into(),
                app: "arcum.terminal.v4".into(),
                publisher: "arcum.official".into(),
                enrolled_key: app.verifying_key().to_bytes(),
                task_id: 42,
                attempt: 2,
                idempotency_key: 12,
                input_digest: [5; 32],
                invocation: [3; 32],
                admission: [4; 32],
                policy_generation: 1,
            },
            execution: [6; 32],
            pid: 17,
            start_time_ticks: 22,
            outcome: "Exited:0".into(),
        };
        let signed = SignedOwnedProcessExit {
            signature: authority
                .sign(&observation.signing_bytes().unwrap())
                .to_bytes()
                .to_vec(),
            observation,
        };
        assert!(signed.verify(
            &authority.verifying_key().to_bytes(),
            &signed.observation.binding
        ));
        let mut response = IpcResponse {
            ok: true,
            error: String::new(),
            nonce: String::new(),
            body: serde_json::to_string(&signed).unwrap(),
            events: Vec::new(),
            task_id: 42,
            result: None,
        };
        let check = |r: &IpcResponse, pin: &[u8; 32], e: &Invocation| {
            verify_owned_exit(
                r,
                pin,
                "lab.tenant",
                "arcum.terminal.v4",
                "arcum.official",
                &app.verifying_key().to_bytes(),
                e,
            )
        };
        let pin = authority.verifying_key().to_bytes();
        assert!(check(&response, &pin, &expected));
        assert!(!check(
            &response,
            &app.verifying_key().to_bytes(),
            &expected
        ));
        let wrong = Invocation {
            task_id: 42,
            body: String::new(),
            key: 12,
            input_digest: [8; 32],
            admission: Some(link.clone()),
        };
        assert!(!check(&response, &pin, &wrong));
        response.task_id = 43;
        assert!(!check(&response, &pin, &expected));
        response.task_id = 42;
        let mut altered = serde_json::to_value(&signed).unwrap();
        altered["observation"]["scope"] = serde_json::json!("descendants_confirmed");
        response.body = altered.to_string();
        assert!(!check(&response, &pin, &expected));
        let event = format!(
            "zw-admission-v1:2:{}:{}",
            hex::encode(link.invocation),
            hex::encode(link.admission)
        );
        assert_eq!(admission_link(std::slice::from_ref(&event)), Some(link));
        assert!(admission_link(&[event.clone(), event]).is_none());
    }
}

#[cfg(test)]
mod platform_gateway_client_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn gateway_client_only_sends_fixed_platform_scope_never_issues_grant() {
        for allowed in [true, false] {
            let directory = std::env::temp_dir().join(format!(
                "zhip-gateway-{}-{}",
                std::process::id(),
                allowed
            ));
            std::fs::create_dir(&directory).unwrap();
            let socket = directory.join("platform.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let challenge =
                    serde_json::json!({"ok":true,"error":"","nonce":hex_encode(&[9;32])});
                write_frame(&mut stream, &serde_json::to_vec(&challenge).unwrap()).unwrap();
                let handshake: serde_json::Value =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(handshake["op"], "handshake");
                assert_eq!(
                    handshake["signature"],
                    hex_encode(&sign(
                        &[7; 32],
                        &handshake_bytes(
                            &[9; 32],
                            "tenant-a",
                            "arcum.terminal.v4",
                            "arcum.official"
                        )
                    ))
                );
                write_frame(&mut stream, br#"{"ok":true,"error":""}"#).unwrap();
                let wire: serde_json::Value =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(wire["op"], "platform_amf_v1");
                assert_eq!(
                    wire["action"],
                    format!(
                        "arcum.amf.gateway.app.s{:x}",
                        Sha256::digest(b"arcum.terminal.v4")
                    )
                );
                assert_eq!(wire["capability"], "arcum.amf.gateway");
                assert_eq!(wire["operation"], "access");
                assert_eq!(wire["idempotency_key"], 0);
                let body: serde_json::Value =
                    serde_json::from_str(wire["input"].as_str().unwrap()).unwrap();
                assert_eq!(body["method"], "amf/call");
                assert_eq!(body["ship"], "ship-a");
                assert_eq!(body["pilot"], "pilot-a");
                assert_eq!(
                    body["session_pin"],
                    serde_json::to_value([8u8; 32]).unwrap()
                );
                let response = serde_json::json!({"ok":allowed,"error":if allowed{""}else{"denied"},
                    "body": if allowed {r#"{"payload":[7]}"#} else {""}});
                write_frame(&mut stream, &serde_json::to_vec(&response).unwrap()).unwrap();
                assert!(
                    read_frame(&mut stream).is_err(),
                    "no retry or fallback request"
                );
            });
            let mut client = ZhipClient::connect_gateway(
                &socket,
                [7; 32],
                "tenant-a",
                "arcum.terminal.v4",
                "arcum.official",
            )
            .unwrap();
            let result = client.request_amf(
                ("tenant-a", "arcum.terminal.v4", "arcum.official"),
                GatewayEnvelope {
                    session_pin: &[8; 32],
                    ship: "ship-a",
                    pilot: "pilot-a",
                    expires: 4_000_000_000,
                    method: "amf/call",
                    params: serde_json::json!({"service":"test"}),
                },
            );
            assert_eq!(
                result,
                allowed.then_some(serde_json::json!({"payload":[7]}))
            );
            drop(client);
            server.join().unwrap();
            std::fs::remove_file(socket).unwrap();
            std::fs::remove_dir(directory).unwrap();
        }
    }
}
