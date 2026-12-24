//! Authenticated Rust SDK client for the Mini Horizon Unix-domain runtime.

use crate::auth::{handshake_bytes, hex_encode, sign_with_seed};
use crate::ipc::{IpcRequest, IpcResponse, read_frame, write_frame};
use std::os::unix::net::UnixStream;
use std::path::Path;

pub struct IpcClient {
    stream: UnixStream,
    seed: [u8; 32],
    tenant: String,
    app: String,
    publisher: String,
}

impl IpcClient {
    pub fn connect(
        socket: impl AsRef<Path>,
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
        let nonce = crate::auth::hex_decode(&challenge.nonce)
            .map_err(|_| std::io::Error::other("bad nonce"))?;
        let signature = sign_with_seed(&seed, &handshake_bytes(&nonce, tenant, app, publisher));
        let mut client = Self {
            stream,
            seed,
            tenant: tenant.to_owned(),
            app: app.to_owned(),
            publisher: publisher.to_owned(),
        };
        let response = client.call(IpcRequest {
            op: "handshake".to_owned(),
            tenant: tenant.to_owned(),
            app: app.to_owned(),
            publisher: publisher.to_owned(),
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

    pub fn call(&mut self, mut request: IpcRequest) -> std::io::Result<IpcResponse> {
        if request.tenant.is_empty() {
            request.tenant = self.tenant.clone();
        }
        if request.app.is_empty() {
            request.app = self.app.clone();
        }
        if request.publisher.is_empty() {
            request.publisher = self.publisher.clone();
        }
        write_frame(
            &mut self.stream,
            &serde_json::to_vec(&request).map_err(|_| std::io::Error::other("encode"))?,
        )?;
        serde_json::from_slice(&read_frame(&mut self.stream)?)
            .map_err(|_| std::io::Error::other("decode"))
    }

    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
}

pub fn empty_request(op: &str) -> IpcRequest {
    IpcRequest {
        op: op.to_owned(),
        tenant: String::new(),
        app: String::new(),
        publisher: String::new(),
        action: String::new(),
        module: String::new(),
        capability: String::new(),
        operation: String::new(),
        idempotency_key: 0,
        task_id: 0,
        input: String::new(),
        signature: String::new(),
        public_key: String::new(),
        patch: 0,
        digest: String::new(),
        package_signature: String::new(),
    }
}
