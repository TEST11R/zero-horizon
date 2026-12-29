//! Phase 3 db-vault: isolated PRIVATE/CRITICAL encrypted secrets store.
//! Only Profile::Vault + Protection::Critical + Purpose::TenantCritical routes
//! are admitted here. Plaintext secrets are NEVER stored at rest and NEVER
//! returned by public metadata/list APIs.

use crate::{
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use arcum_domain::{
    connectors::{compute_secret_fingerprint_and_hint, SecretKind, SecretMetadata},
    same_hash,
};
use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Endpoint, Filter, Operation, Outcome, Profile,
    Scalar, ScalarRef, Session,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const TABLE: &str = "vault-v1";
pub const COLUMNS: &[&str] = &["!text", "text", "text", "text", "text", "integer"];
pub const FENCE: &str = "@vault-fence-v1";
const FENCE_ROW: u64 = 1;
const SECRET_KIND: &str = "SECRET_V1";
const MAX_PLAINTEXT_BYTES: usize = 1024;

#[derive(Clone)]
pub struct VaultKey([u8; 32]);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, StoreError> {
        if bytes == [0; 32] {
            return Err(StoreError::Denied);
        }
        Ok(Self(bytes))
    }

    pub fn load_from_path(path: &Path) -> Result<Self, StoreError> {
        let meta = fs::metadata(path).map_err(|_| StoreError::Contract)?;
        if !meta.is_file() || (meta.permissions().mode() & 0o077) != 0 {
            return Err(StoreError::Denied);
        }
        let raw = fs::read(path).map_err(|_| StoreError::Contract)?;
        if raw.len() != 32 {
            return Err(StoreError::Decode);
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        Self::from_bytes(bytes)
    }

    pub fn load_or_create(path: &Path) -> Result<Self, StoreError> {
        if path.exists() {
            return Self::load_from_path(path);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|_| StoreError::Contract)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        if bytes == [0; 32] {
            bytes[0] = 1;
        }
        fs::write(path, bytes).map_err(|_| StoreError::Contract)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|_| StoreError::Contract)?;
        Self::from_bytes(bytes)
    }

    fn enc_subkey(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"arcum-vault-enc-v1");
        h.update(self.0);
        h.finalize().into()
    }

    fn mac_subkey(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"arcum-vault-mac-v1");
        h.update(self.0);
        h.finalize().into()
    }
}

/// RFC 2104 HMAC-SHA256 using sha2::Sha256 (zero extra crate dependencies).
fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

#[cfg(test)]
std::thread_local! {
    static KEYSTREAM_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn xor_keystream(k_enc: &[u8; 32], nonce: &[u8; 24], input: &[u8]) -> Vec<u8> {
    #[cfg(test)]
    KEYSTREAM_CALLS.with(|count| count.set(count.get() + 1));
    let mut out = Vec::with_capacity(input.len());
    let mut counter: u32 = 0;
    for chunk in input.chunks(32) {
        let mut h = Sha256::new();
        h.update(b"arcum-vault-ks-v1");
        h.update(k_enc);
        h.update(nonce);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn encrypt_secret(
    key: &VaultKey,
    aad: &[u8],
    plaintext: &[u8],
) -> ([u8; 24], Vec<u8>, [u8; 32]) {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let k_enc = key.enc_subkey();
    let k_mac = key.mac_subkey();
    let ciphertext = xor_keystream(&k_enc, &nonce, plaintext);
    let aad_len = (aad.len() as u64).to_be_bytes();
    let tag = hmac_sha256(&k_mac, &[b"arcum-vault-tag-v1", &aad_len, aad, &nonce, &ciphertext]);
    (nonce, ciphertext, tag)
}

pub fn decrypt_secret(
    key: &VaultKey,
    aad: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    tag: &[u8; 32],
) -> Result<Vec<u8>, StoreError> {
    authenticate_ciphertext(key, aad, nonce, ciphertext, tag)?;
    let k_enc = key.enc_subkey();
    Ok(xor_keystream(&k_enc, nonce, ciphertext))
}

fn authenticate_ciphertext(
    key: &VaultKey,
    aad: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
    tag: &[u8; 32],
) -> Result<(), StoreError> {
    let k_mac = key.mac_subkey();
    let aad_len = (aad.len() as u64).to_be_bytes();
    let expected = hmac_sha256(&k_mac, &[b"arcum-vault-tag-v1", &aad_len, aad, nonce, ciphertext]);
    if !same_hash(&expected, tag) {
        return Err(StoreError::Denied);
    }
    Ok(())
}

fn secret_aad(ship_id: Uuid, secret_id: Uuid, kind: SecretKind) -> Vec<u8> {
    let kind_str = serde_json::to_string(&kind).unwrap_or_default();
    format!("vault-aad-v1:{ship_id}:{secret_id}:{kind_str}").into_bytes()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EncryptedSecretEnvelope {
    metadata: SecretMetadata,
    nonce_hex: String,
    ciphertext_hex: String,
    tag_hex: String,
}

struct DecodedEnvelope {
    aad: Vec<u8>,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    tag: [u8; 32],
}

impl DecodedEnvelope {
    fn decode(env: &EncryptedSecretEnvelope, ship_id: Uuid, secret_id: Uuid) -> Result<Self, StoreError> {
        let nonce_vec = hex::decode(&env.nonce_hex).map_err(|_| StoreError::Decode)?;
        let tag_vec = hex::decode(&env.tag_hex).map_err(|_| StoreError::Decode)?;
        let ciphertext = hex::decode(&env.ciphertext_hex).map_err(|_| StoreError::Decode)?;
        if nonce_vec.len() != 24 || tag_vec.len() != 32 {
            return Err(StoreError::Decode);
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_vec);
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&tag_vec);
        let aad = secret_aad(ship_id, secret_id, env.metadata.kind);
        Ok(Self { aad, nonce, ciphertext, tag })
    }

    fn available(&self, key: &VaultKey) -> Result<bool, StoreError> {
        authenticate_ciphertext(key, &self.aad, &self.nonce, &self.ciphertext, &self.tag)?;
        // V1 preserves length. Authenticate even empty ciphertext before reporting absence.
        Ok(!self.ciphertext.is_empty())
    }
}

#[derive(Clone)]
struct VaultRack {
    scope: ScopeKey,
    session: Arc<Session>,
    wake: Arc<Mutex<Vec<Instant>>>,
}

struct Fence {
    version: u64,
    next: u64,
}

fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}

impl VaultRack {
    fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        if scope.purpose != Purpose::TenantCritical {
            return Err(StoreError::Denied);
        }
        let route = registry.resolve(scope)?;
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if scope.tenant.is_nil()
            || scope.policy_revision == 0
            || route.visibility != Visibility::Private
            || route.protection != Protection::Critical
            || endpoint.profile != Profile::Vault
            || RackIdentity::from_endpoint(&endpoint) != route.identity
        {
            return Err(StoreError::Denied);
        }
        if endpoint.tables.len() != 2
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.revision > 0)
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == TABLE && t.columns == 6 && t.revision > 0)
        {
            return Err(StoreError::Contract);
        }
        let session = Session::open(connection).map_err(|_| StoreError::Contract)?;
        if session.profile() != Profile::Vault {
            return Err(StoreError::Denied);
        }
        Ok(Self {
            scope,
            session: Arc::new(session),
            wake: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn admit(&self) -> Result<(), StoreError> {
        let mut calls = self.wake.lock().map_err(|_| StoreError::Contract)?;
        let now = Instant::now();
        calls.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(5));
        if calls.len() >= 48 {
            return Err(StoreError::Limit);
        }
        calls.push(now);
        Ok(())
    }

    fn fence(&self) -> Result<Fence, StoreError> {
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let (version, bytes) = match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => (version, bytes),
            Outcome::Missing => return Err(StoreError::Missing),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(kind), Scalar::Text(next), Scalar::Text(v), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        let expected_rev = i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let next_row: u64 = next.parse().map_err(|_| StoreError::Decode)?;
        if id != FENCE
            || owner != &self.scope.tenant.to_string()
            || kind != "FENCE"
            || v != "V1"
            || *rev != expected_rev
            || next_row < 2
            || next.starts_with('0')
        {
            return Err(StoreError::Conflict);
        }
        Ok(Fence {
            version,
            next: next_row,
        })
    }
}

pub fn initialize_empty_vault_rack(
    registry: &RouteRegistry,
    scope: ScopeKey,
    connection: &Path,
    exclusive_empty_verified: bool,
) -> Result<(), StoreError> {
    if !exclusive_empty_verified {
        return Err(StoreError::Denied);
    }
    let rack = VaultRack::open(registry, scope, connection)?;
    let table = rack.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
    rack.admit()?;
    if table
        .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(FENCE))
        .map_err(engine)?
        .is_some()
    {
        return Err(StoreError::Conflict);
    }
    let owner = scope.tenant.to_string();
    let rev = i64::try_from(scope.policy_revision).map_err(|_| StoreError::Limit)?;
    let values = [
        ScalarRef::Text(FENCE),
        ScalarRef::Text(&owner),
        ScalarRef::Text("FENCE"),
        ScalarRef::Text("2"),
        ScalarRef::Text("V1"),
        ScalarRef::Integer(rev),
    ];
    rack.admit()?;
    match table.submit(
        *Uuid::new_v4().as_bytes(),
        &Operation::Commit {
            changes: &[Change::Insert {
                row: FENCE_ROW,
                values: &values,
            }],
        },
    ) {
        Ok(Outcome::Committed(_)) => {
            rack.fence()?;
            Ok(())
        }
        Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
        _ => Err(StoreError::Engine("vault bootstrap outcome unknown".into())),
    }
}

pub fn advance_vault_rack_policy_revision(
    registry: &RouteRegistry,
    old_scope: ScopeKey,
    new_policy_revision: u64,
    connection: &Path,
) -> Result<(), StoreError> {
    if new_policy_revision <= old_scope.policy_revision {
        return Ok(());
    }
    let rack = VaultRack::open(registry, old_scope, connection)?;
    let f = rack.fence()?;
    let owner = old_scope.tenant.to_string();
    let next = f.next.to_string();
    let rev = i64::try_from(new_policy_revision).map_err(|_| StoreError::Limit)?;
    let values = [
        ScalarRef::Text(FENCE),
        ScalarRef::Text(&owner),
        ScalarRef::Text("FENCE"),
        ScalarRef::Text(&next),
        ScalarRef::Text("V1"),
        ScalarRef::Integer(rev),
    ];
    rack.admit()?;
    let table = rack.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
    match table.submit(
        *Uuid::new_v4().as_bytes(),
        &Operation::Commit {
            changes: &[Change::Update {
                row: FENCE_ROW,
                version: f.version,
                values: &values,
            }],
        },
    ) {
        Ok(Outcome::Committed(_)) => Ok(()),
        Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
        _ => Err(StoreError::Engine("vault policy revision advance unknown".into())),
    }
}

#[derive(Clone)]
pub struct VaultStore {
    rack: VaultRack,
    key: VaultKey,
}

impl VaultStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        key_path: &Path,
    ) -> Result<Self, StoreError> {
        let key = VaultKey::load_from_path(key_path)?;
        let rack = VaultRack::open(registry, scope, connection)?;
        rack.fence()?;
        Ok(Self { rack, key })
    }

    pub fn open_with_key(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        key: VaultKey,
    ) -> Result<Self, StoreError> {
        let rack = VaultRack::open(registry, scope, connection)?;
        rack.fence()?;
        Ok(Self { rack, key })
    }

    fn secret_key(secret_id: Uuid) -> String {
        format!("@secret/{secret_id}")
    }

    fn owner_for(ship_id: Uuid) -> String {
        format!("@vault-secret/{ship_id}")
    }

    /// Encrypt and store a secret in db-vault. Returns non-secret SecretMetadata only.
    pub fn put_secret(
        &self,
        ship_id: Uuid,
        label: String,
        kind: SecretKind,
        plaintext: &[u8],
        now: u64,
    ) -> Result<SecretMetadata, StoreError> {
        if ship_id != self.rack.scope.tenant
            || plaintext.is_empty()
            || plaintext.len() > MAX_PLAINTEXT_BYTES
            || now == 0
        {
            return Err(StoreError::Denied);
        }
        let secret_id = Uuid::new_v4();
        let (fingerprint, masked_hint) = compute_secret_fingerprint_and_hint(plaintext);
        let metadata = SecretMetadata {
            secret_id,
            ship_id,
            label: label.trim().to_string(),
            kind,
            fingerprint,
            masked_hint,
            created_at: now,
            updated_at: now,
        };
        metadata.validate().map_err(|_| StoreError::Denied)?;

        let aad = secret_aad(ship_id, secret_id, kind);
        let (nonce, ciphertext, tag) = encrypt_secret(&self.key, &aad, plaintext);
        let envelope = EncryptedSecretEnvelope {
            metadata: metadata.clone(),
            nonce_hex: hex::encode(nonce),
            ciphertext_hex: hex::encode(ciphertext),
            tag_hex: hex::encode(tag),
        };
        let body = serde_json::to_string(&envelope).map_err(|_| StoreError::Decode)?;
        if body.len() > 4000 {
            return Err(StoreError::Limit);
        }

        let f = self.rack.fence()?;
        let next_row = f.next.checked_add(1).ok_or(StoreError::Limit)?;
        let owner = Self::owner_for(ship_id);
        let key = Self::secret_key(secret_id);
        let fence_owner = self.rack.scope.tenant.to_string();
        let fence_next = next_row.to_string();
        let fence_rev =
            i64::try_from(self.rack.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let fence_vals = [
            ScalarRef::Text(FENCE),
            ScalarRef::Text(&fence_owner),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text(&fence_next),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(fence_rev),
        ];
        let secret_vals = [
            ScalarRef::Text(&key),
            ScalarRef::Text(&owner),
            ScalarRef::Text(SECRET_KIND),
            ScalarRef::Text(&body),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(1),
        ];
        let table = self
            .rack
            .session
            .bind(TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.rack.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[
                    Change::Update {
                        row: FENCE_ROW,
                        version: f.version,
                        values: &fence_vals,
                    },
                    Change::Insert {
                        row: f.next,
                        values: &secret_vals,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(metadata),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine("vault commit outcome unknown".into())),
        }
    }

    fn read_envelope(
        &self,
        ship_id: Uuid,
        secret_id: Uuid,
    ) -> Result<Option<EncryptedSecretEnvelope>, StoreError> {
        if ship_id != self.rack.scope.tenant || secret_id.is_nil() {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let table = self
            .rack
            .session
            .bind(TABLE)
            .map_err(|_| StoreError::Contract)?;
        let key = Self::secret_key(secret_id);
        self.rack.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        if row <= FENCE_ROW || row >= f.next {
            return Err(StoreError::Conflict);
        }
        self.rack.admit()?;
        let bytes = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => bytes,
            Outcome::Missing => return Ok(None),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let [Scalar::Text(k), Scalar::Text(own), Scalar::Text(kind), Scalar::Text(body), Scalar::Text(v), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        if k != &key
            || own != &Self::owner_for(ship_id)
            || kind != SECRET_KIND
            || v != "V1"
            || *rev <= 0
        {
            return Err(StoreError::Denied);
        }
        let env: EncryptedSecretEnvelope =
            serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
        if env.metadata.ship_id != ship_id || env.metadata.secret_id != secret_id {
            return Err(StoreError::Denied);
        }
        Ok(Some(env))
    }

    /// Public metadata lookup. NEVER returns plaintext secret bytes.
    pub fn get_secret_metadata(
        &self,
        ship_id: Uuid,
        secret_id: Uuid,
    ) -> Result<Option<SecretMetadata>, StoreError> {
        Ok(self.read_envelope(ship_id, secret_id)?.map(|e| e.metadata))
    }

    /// List all secret metadata for a Ship. NEVER returns plaintext secret bytes.
    pub fn list_secret_metadata(&self, ship_id: Uuid) -> Result<Vec<SecretMetadata>, StoreError> {
        if ship_id != self.rack.scope.tenant {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let table = self
            .rack
            .session
            .bind(TABLE)
            .map_err(|_| StoreError::Contract)?;
        let owner = Self::owner_for(ship_id);
        self.rack.admit()?;
        let rows = match table
            .submit_paginated(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&owner),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => Vec::new(),
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        let mut out = Vec::new();
        for row in rows {
            if row.row <= FENCE_ROW || row.row >= f.next {
                return Err(StoreError::Conflict);
            }
            let [Scalar::Text(_), Scalar::Text(own), Scalar::Text(kind), Scalar::Text(body), Scalar::Text(v), Scalar::Integer(rev)] =
                row.values.as_slice()
            else {
                return Err(StoreError::Decode);
            };
            if own != &owner || kind != SECRET_KIND || v != "V1" || *rev <= 0 {
                return Err(StoreError::Denied);
            }
            let env: EncryptedSecretEnvelope =
                serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
            if env.metadata.ship_id != ship_id {
                return Err(StoreError::Denied);
            }
            out.push(env.metadata);
        }
        out.sort_by_key(|m| m.created_at);
        Ok(out)
    }

    fn decoded_secret(&self, ship_id: Uuid, secret_id: Uuid) -> Result<DecodedEnvelope, StoreError> {
        let env = self.read_envelope(ship_id, secret_id)?.ok_or(StoreError::Missing)?;
        DecodedEnvelope::decode(&env, ship_id, secret_id)
    }

    /// Authenticate the current envelope without deriving the encryption subkey.
    /// False means authenticated but empty. This grants no permission to invoke.
    pub fn check_secret_available(&self, ship_id: Uuid, secret_id: Uuid) -> Result<bool, StoreError> {
        self.decoded_secret(ship_id, secret_id)?.available(&self.key)
    }

    /// Internal runtime helper: decrypts a secret inside the server runtime
    /// when invoking a connector (Phase 4). Never expose on HTTP read/list endpoints.
    pub fn resolve_secret(&self, ship_id: Uuid, secret_id: Uuid) -> Result<Vec<u8>, StoreError> {
        let env = self.decoded_secret(ship_id, secret_id)?;
        decrypt_secret(&self.key, &env.aad, &env.nonce, &env.ciphertext, &env.tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "native-grid"))]
    use crate::mapper::RackRoute;

    #[test]
    fn availability_authenticates_without_plaintext() {
        let key = VaultKey::from_bytes([0x42; 32]).unwrap();
        let ship = Uuid::new_v4();
        let id = Uuid::new_v4();
        let aad = secret_aad(ship, id, SecretKind::ApiKey);
        let fixture = |input: &[u8]| {
            let (nonce, ciphertext, tag) = encrypt_secret(&key, &aad, input);
            EncryptedSecretEnvelope {
                metadata: SecretMetadata {
                    secret_id: id,
                    ship_id: ship,
                    label: "fixture".into(),
                    kind: SecretKind::ApiKey,
                    fingerprint: String::new(),
                    masked_hint: String::new(),
                    created_at: 1,
                    updated_at: 1,
                },
                nonce_hex: hex::encode(nonce),
                tag_hex: hex::encode(tag),
                ciphertext_hex: hex::encode(ciphertext),
            }
        };
        let valid = fixture(b"fixture");
        let empty = fixture(b"");
        let calls = || KEYSTREAM_CALLS.with(std::cell::Cell::get);
        let before = calls();
        let check = |e: &EncryptedSecretEnvelope, s, i| {
            DecodedEnvelope::decode(e, s, i)?.available(&key)
        };
        assert!(check(&valid, ship, id).unwrap());
        assert!(!check(&empty, ship, id).unwrap());
        for (s, i) in [(Uuid::new_v4(), id), (ship, Uuid::new_v4())] {
            assert!(matches!(check(&valid, s, i), Err(StoreError::Denied)));
        }
        let mut wrong_kind = valid.clone();
        wrong_kind.metadata.kind = SecretKind::Custom;
        assert!(matches!(check(&wrong_kind, ship, id), Err(StoreError::Denied)));
        for field in 0..3 {
            let mut altered = valid.clone();
            let value = match field {
                0 => &mut altered.nonce_hex,
                1 => &mut altered.tag_hex,
                _ => &mut altered.ciphertext_hex,
            };
            let mut bytes = hex::decode(&*value).unwrap();
            bytes[0] ^= 1;
            *value = hex::encode(bytes);
            assert!(matches!(check(&altered, ship, id), Err(StoreError::Denied)));
        }
        for malformed in ["00", "zz"] {
            let mut bad = valid.clone();
            bad.nonce_hex = malformed.into();
            assert!(matches!(check(&bad, ship, id), Err(StoreError::Decode)));
            let mut bad = valid.clone();
            bad.tag_hex = malformed.into();
            assert!(matches!(check(&bad, ship, id), Err(StoreError::Decode)));
        }
        let mut truncated = valid.clone();
        truncated.ciphertext_hex.clear();
        assert!(matches!(check(&truncated, ship, id), Err(StoreError::Denied)));
        truncated.ciphertext_hex = "zz".into();
        assert!(matches!(check(&truncated, ship, id), Err(StoreError::Decode)));
        assert_eq!(calls(), before);
        let e = DecodedEnvelope::decode(&empty, ship, id).unwrap();
        assert!(decrypt_secret(&key, &e.aad, &e.nonce, &e.ciphertext, &e.tag).unwrap().is_empty());
        assert_eq!(calls(), before + 1);
    }

    #[test]
    fn authenticated_encryption_roundtrip_and_tamper_rejection() {
        let key = VaultKey::from_bytes([0x42; 32]).unwrap();
        let wrong_key = VaultKey::from_bytes([0x99; 32]).unwrap();
        let aad = b"vault-aad-v1:ship-a:secret-1:api_key";
        let plaintext = b"sk-live-super-secret-token-998877";

        let (nonce, ciphertext, tag) = encrypt_secret(&key, aad, plaintext);
        assert_ne!(ciphertext.as_slice(), plaintext);
        assert!(!ciphertext.windows(plaintext.len()).any(|w| w == plaintext));

        let decrypted = decrypt_secret(&key, aad, &nonce, &ciphertext, &tag).unwrap();
        assert_eq!(decrypted, plaintext);

        // Wrong key rejected
        assert!(matches!(decrypt_secret(&wrong_key, aad, &nonce, &ciphertext, &tag), Err(StoreError::Denied)));
        // Tampered ciphertext rejected
        let mut bad_ct = ciphertext.clone();
        bad_ct[0] ^= 0x01;
        assert!(matches!(decrypt_secret(&key, aad, &nonce, &bad_ct, &tag), Err(StoreError::Denied)));
        // Tampered tag rejected
        let mut bad_tag = tag;
        bad_tag[31] ^= 0x80;
        assert!(matches!(decrypt_secret(&key, aad, &nonce, &ciphertext, &bad_tag), Err(StoreError::Denied)));
        // Tampered AAD (cross-Ship transplant) rejected
        assert!(matches!(decrypt_secret(&key, b"vault-aad-v1:ship-b:secret-1:api_key", &nonce, &ciphertext, &tag), Err(StoreError::Denied)));
    }

    #[cfg(not(feature = "native-grid"))]
    #[test]
    fn vault_store_encrypts_at_rest_and_rejects_wrong_key() {
        let dir = std::env::temp_dir().join(format!("arcum-vault-test-{}", Uuid::new_v4()));
        let conn = libssdb::client::provision_local_with_profile(
            &dir.join("db-vault"),
            "vault",
            &[(TABLE, 6)],
            Profile::Vault,
        )
        .unwrap();
        let ship_id = Uuid::new_v4();
        let ep = Endpoint::read(&conn).unwrap();
        let route = RackRoute {
            scope: ScopeKey {
                tenant: ship_id,
                purpose: Purpose::TenantCritical,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Critical,
            identity: RackIdentity::from_endpoint(&ep),
        };
        let registry = RouteRegistry::validate_vault_lab(vec![route]).unwrap();
        initialize_empty_vault_rack(&registry, route.scope, &conn, true).unwrap();

        let key_path = dir.join("vault.key");
        let _ = VaultKey::load_or_create(&key_path).unwrap();
        let store = VaultStore::open(&registry, route.scope, &conn, &key_path).unwrap();

        let secret = b"sk-ant-api03-plaintext-must-never-leak-7744";
        let meta = store
            .put_secret(ship_id, "Anthropic Prod".into(), SecretKind::ApiKey, secret, 1_700_000_000)
            .unwrap();
        assert_eq!(meta.masked_hint, "••••7744");
        assert!(meta.fingerprint.starts_with("sha256:"));

        // Public metadata APIs never contain plaintext
        let fetched = store
            .get_secret_metadata(ship_id, meta.secret_id)
            .unwrap()
            .unwrap();
        assert_eq!(fetched, meta);
        let listed = store.list_secret_metadata(ship_id).unwrap();
        assert_eq!(listed, vec![meta.clone()]);
        let meta_json = serde_json::to_string(&listed).unwrap();
        assert!(!meta_json.contains("plaintext-must-never-leak"));

        // On-disk db-vault table JSON contains zero plaintext bytes
        let table_raw =
            fs::read_to_string(dir.join("db-vault/apps/vault/tables/vault-v1.json")).unwrap();
        assert!(!table_raw.contains("plaintext-must-never-leak"));

        let before = KEYSTREAM_CALLS.with(std::cell::Cell::get);
        assert!(store.check_secret_available(ship_id, meta.secret_id).unwrap());
        assert!(matches!(
            store.check_secret_available(ship_id, Uuid::new_v4()),
            Err(StoreError::Missing)
        ));
        assert!(matches!(
            store.check_secret_available(Uuid::new_v4(), meta.secret_id),
            Err(StoreError::Denied)
        ));
        assert_eq!(KEYSTREAM_CALLS.with(std::cell::Cell::get), before);

        // Internal runtime helper decrypts cleanly
        let resolved = store.resolve_secret(ship_id, meta.secret_id).unwrap();
        assert_eq!(resolved, secret);

        // Wrong master key cannot decrypt
        let wrong_store = VaultStore::open_with_key(
            &registry,
            route.scope,
            &conn,
            VaultKey::from_bytes([0x11; 32]).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            wrong_store.check_secret_available(ship_id, meta.secret_id),
            Err(StoreError::Denied)
        ));
        assert!(matches!(wrong_store.resolve_secret(ship_id, meta.secret_id), Err(StoreError::Denied)));

        let _ = fs::remove_dir_all(&dir);
    }
}
