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
        let mut stream = UnixStream::connect(socket)?;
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
    ) -> std::io::Result<(u64, String)> {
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
        Ok((response.task_id, body))
    }
}
