//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Shared client for a separate Vault custody broker. Carries references only;
//! neither requests nor responses contain provider credentials.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

const LIMIT: usize = 131_072;
/// Matches the ssdb-grid lab broker: worst-case JSON byte-array encoding fits LIMIT.
pub const MAX_CUSTODY_PAYLOAD: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultCustodyAction {
    Test,
    Invoke,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCustodyRequest {
    pub version: u8,
    pub action: VaultCustodyAction,
    pub ship: String,
    pub pilot: String,
    pub provider: String,
    pub credential: String,
    pub binding_revision: u64,
    pub operation: String,
    pub nonce: [u8; 16],
    pub expires: u64,
    pub intent: [u8; 32],
    pub payload: Vec<u8>,
}

impl VaultCustodyRequest {
    pub fn digest(&self) -> Result<[u8; 32], VaultCustodyError> {
        let bytes = serde_json::to_vec(self).map_err(|_| VaultCustodyError::Denied)?;
        let mut h = Sha256::new();
        h.update(b"zero-horizon/vault-custody-client/v1");
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
        Ok(h.finalize().into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultCustodyOutcome {
    Closed,
    Denied,
    Unavailable,
    Unknown,
}

/// The broker returns Closed only after recording witnessed worker closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCustodyResponse {
    pub version: u8,
    pub request: [u8; 32],
    pub outcome: VaultCustodyOutcome,
    pub provider_status: Option<u16>,
    pub closure: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultCustodyError {
    Denied,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct VaultCustodyResult {
    pub provider_status: u16,
    pub vault_closed: bool,
}

#[derive(Debug, Clone)]
pub struct VaultCustodyClient {
    socket: PathBuf,
}

fn write_frame<T: Serialize>(w: &mut impl Write, v: &T) -> Result<(), VaultCustodyError> {
    let b = serde_json::to_vec(v).map_err(|_| VaultCustodyError::Unknown)?;
    if b.is_empty() || b.len() > LIMIT {
        return Err(VaultCustodyError::Denied);
    }
    w.write_all(&(b.len() as u32).to_be_bytes())
        .and_then(|_| w.write_all(&b))
        .map_err(|_| VaultCustodyError::Unknown)
}

fn read_frame<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> Result<T, VaultCustodyError> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n).map_err(|_| VaultCustodyError::Unknown)?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > LIMIT {
        return Err(VaultCustodyError::Unknown);
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).map_err(|_| VaultCustodyError::Unknown)?;
    serde_json::from_slice(&b).map_err(|_| VaultCustodyError::Unknown)
}

pub fn read_vault_custody_request(r: &mut impl Read) -> Result<VaultCustodyRequest, VaultCustodyError> {
    read_frame(r)
}

pub fn write_vault_custody_response(
    w: &mut impl Write,
    response: &VaultCustodyResponse,
) -> Result<(), VaultCustodyError> {
    write_frame(w, response)
}

impl VaultCustodyClient {
    /// Trusted startup configuration; never derived from a browser request.
    pub fn new(socket: &Path) -> Result<Self, VaultCustodyError> {
        if !socket.is_absolute() || socket.file_name().is_none() {
            return Err(VaultCustodyError::Denied);
        }
        Ok(Self {
            socket: socket.to_owned(),
        })
    }

    fn check_socket(&self) -> Result<(), VaultCustodyError> {
        let parent = self.socket.parent().ok_or(VaultCustodyError::Denied)?;
        let p = std::fs::symlink_metadata(parent).map_err(|_| VaultCustodyError::Unavailable)?;
        let s = std::fs::symlink_metadata(&self.socket).map_err(|_| VaultCustodyError::Unavailable)?;
        if !p.is_dir()
            || p.mode() & 0o077 != 0
            || !s.file_type().is_socket()
            || s.uid() != p.uid()
            || std::fs::canonicalize(parent).map_err(|_| VaultCustodyError::Denied)? != parent
        {
            return Err(VaultCustodyError::Denied);
        }
        Ok(())
    }

    /// One attempt only. After sending begins, an incomplete reply is unknown.
    pub fn execute(&self, request: &VaultCustodyRequest) -> Result<VaultCustodyResult, VaultCustodyError> {
        if request.version != 1
            || request.payload.is_empty()
            || request.payload.len() > MAX_CUSTODY_PAYLOAD
            || request.nonce == [0; 16]
            || request.intent == [0; 32]
            || [&request.ship, &request.pilot, &request.provider, &request.credential]
                .iter()
                .any(|id| id.is_empty() || id.len() > 64)
            || request.operation.is_empty()
            || request.operation.len() > 256
        {
            return Err(VaultCustodyError::Denied);
        }
        self.check_socket()?;
        let digest = request.digest()?;
        let mut stream = UnixStream::connect(&self.socket).map_err(|_| VaultCustodyError::Unavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(5))))
            .map_err(|_| VaultCustodyError::Unavailable)?;
        write_frame(&mut stream, request)?;
        let response: VaultCustodyResponse = read_frame(&mut stream)?;
        if response.version != 1 || response.request != digest {
            return Err(VaultCustodyError::Unknown);
        }
        match response.outcome {
            VaultCustodyOutcome::Closed => {
                let status = response
                    .provider_status
                    .filter(|s| (100..=599).contains(s))
                    .ok_or(VaultCustodyError::Unknown)?;
                if response.closure.is_none_or(|c| c == [0; 32]) {
                    return Err(VaultCustodyError::Unknown);
                }
                Ok(VaultCustodyResult {
                    provider_status: status,
                    vault_closed: true,
                })
            }
            outcome => {
                if response.provider_status.is_some() || response.closure.is_some() {
                    return Err(VaultCustodyError::Unknown);
                }
                Err(match outcome {
                    VaultCustodyOutcome::Denied => VaultCustodyError::Denied,
                    VaultCustodyOutcome::Unavailable => VaultCustodyError::Unavailable,
                    _ => VaultCustodyError::Unknown,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn run(case: u8) -> Result<VaultCustodyResult, VaultCustodyError> {
        let dir = std::env::temp_dir().join(format!(
            "zh-vc-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let socket = dir.join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let q = read_vault_custody_request(&mut s).unwrap();
            let mut response = VaultCustodyResponse {
                version: 1,
                request: q.digest().unwrap(),
                outcome: VaultCustodyOutcome::Closed,
                provider_status: Some(204),
                closure: Some([7; 32]),
            };
            match case {
                1 => response.request[0] ^= 1,
                2 => response.closure = None,
                3 => {
                    response.outcome = VaultCustodyOutcome::Denied;
                    response.provider_status = None;
                    response.closure = None;
                }
                4 => {
                    let raw = b"{\"secret\":\"unexpected\"}";
                    s.write_all(&(raw.len() as u32).to_be_bytes()).unwrap();
                    s.write_all(raw).unwrap();
                    return;
                }
                5 => return,
                _ => {}
            }
            write_vault_custody_response(&mut s, &response).unwrap();
        });
        let request = VaultCustodyRequest {
            version: 1,
            action: if case == 0 { VaultCustodyAction::Test } else { VaultCustodyAction::Invoke },
            ship: "ship".into(),
            pilot: "pilot".into(),
            provider: "provider".into(),
            credential: "credential".into(),
            binding_revision: 1,
            operation: "health".into(),
            nonce: [1; 16],
            expires: 100,
            intent: [2; 32],
            payload: vec![1, 2, 3],
        };
        let result = VaultCustodyClient::new(&socket).unwrap().execute(&request);
        server.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        result
    }

    #[test]
    fn shared_vault_client_accepts_only_matching_closed_results() {
        assert_eq!(
            run(0),
            Ok(VaultCustodyResult { provider_status: 204, vault_closed: true })
        );
        for case in [1, 2, 4, 5] {
            assert_eq!(run(case), Err(VaultCustodyError::Unknown));
        }
        assert_eq!(run(3), Err(VaultCustodyError::Denied));
        assert!(VaultCustodyClient::new(Path::new("relative")).is_err());
        assert_eq!(
            VaultCustodyClient::new(Path::new("/nonexistent-zh-vault/socket"))
                .unwrap()
                .check_socket(),
            Err(VaultCustodyError::Unavailable)
        );
    }

    #[test]
    fn payload_limit_matches_lab_broker() {
        let client = VaultCustodyClient::new(Path::new("/nonexistent-zh-vc/broker.sock")).unwrap();
        let mut r = VaultCustodyRequest {
            version: 1,
            action: VaultCustodyAction::Test,
            ship: "01".repeat(16),
            pilot: "02".repeat(16),
            provider: "06".repeat(16),
            credential: "19".repeat(16),
            binding_revision: 1,
            operation: "provider.test".into(),
            nonce: [1; 16],
            expires: 1,
            intent: [9; 32],
            payload: vec![255; MAX_CUSTODY_PAYLOAD + 1],
        };
        // Over the limit: refused before any socket access.
        assert_eq!(client.execute(&r), Err(VaultCustodyError::Denied));
        // At the limit: passes validation, then the missing socket is unavailable.
        r.payload = vec![255; MAX_CUSTODY_PAYLOAD];
        assert_eq!(client.execute(&r), Err(VaultCustodyError::Unavailable));
        // Worst-case encoding at the limit still fits one frame.
        assert!(serde_json::to_vec(&r).unwrap().len() <= LIMIT);
    }
}
