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
            group_id: String::new(),
            member_node_id: String::new(),
            pairing_revision: 0,
            expires_unix_ms: 0,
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

    /// Read a historical, independently signed owned-process exit. The caller
    /// must supply an independently pinned key and exact expected admission.
    /// This observation cannot establish descendant or Terminal lease closure.
    pub fn observe_owned_exit(
        &mut self,
        pinned_key: &[u8; 32],
        expected: &crate::owned_exit::OwnedExitBinding,
    ) -> std::io::Result<crate::owned_exit::SignedOwnedProcessExit> {
        if expected.tenant != self.tenant
            || expected.app != self.app
            || expected.publisher != self.publisher
            || expected.enrolled_key != crate::auth::public_from_seed(&self.seed)
        {
            return Err(std::io::Error::other("owned exit scope denied"));
        }
        let mut request = empty_request("observe_owned_exit");
        request.task_id = expected.task_id;
        let response = self.call(request)?;
        if !response.ok
            || response.task_id != expected.task_id
            || response.result.is_some()
            || !response.events.is_empty()
        {
            return Err(std::io::Error::other("owned exit unavailable"));
        }
        let evidence: crate::owned_exit::SignedOwnedProcessExit =
            serde_json::from_str(&response.body).map_err(std::io::Error::other)?;
        if !evidence.verify(pinned_key, expected) {
            return Err(std::io::Error::other(
                "owned exit signature or binding denied",
            ));
        }
        Ok(evidence)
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
        group_id: String::new(),
        member_node_id: String::new(),
        pairing_revision: 0,
        expires_unix_ms: 0,
    }
}

/// Runtime-owner client for local identity and pairing administration.
/// The server admits these operations by Unix peer UID; this client does not
/// impersonate an enrolled application or grant Terminal a management path.
pub struct OwnerIpcClient {
    stream: UnixStream,
}

impl OwnerIpcClient {
    pub fn connect(socket: impl AsRef<Path>) -> std::io::Result<Self> {
        let mut stream = UnixStream::connect(socket)?;
        let challenge: IpcResponse = serde_json::from_slice(&read_frame(&mut stream)?)
            .map_err(|_| std::io::Error::other("bad owner challenge"))?;
        if !challenge.ok || challenge.body != "challenge" {
            return Err(std::io::Error::other("runtime owner denied"));
        }
        Ok(Self { stream })
    }

    pub fn call(&mut self, request: IpcRequest) -> std::io::Result<IpcResponse> {
        if !matches!(
            request.op.as_str(),
            "local_identity"
                | "local_pair_status"
                | "local_pair_issue"
                | "local_pair_apply"
                | "local_pair_unpair"
                | "local_amf_status"
                | "local_amf_toggle"
                | "local_amf_login_begin"
                | "local_amf_login_finish"
                | "local_amf_login_logout"
        ) {
            return Err(std::io::Error::other("owner client operation denied"));
        }
        write_frame(
            &mut self.stream,
            &serde_json::to_vec(&request).map_err(|_| std::io::Error::other("encode"))?,
        )?;
        serde_json::from_slice(&read_frame(&mut self.stream)?)
            .map_err(|_| std::io::Error::other("decode"))
    }
}
