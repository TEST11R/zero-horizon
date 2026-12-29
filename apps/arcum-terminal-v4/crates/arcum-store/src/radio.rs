//! Phase 5 db-radio: isolated high-volume Radio (Timeline, Chats, Inbox) store
//! plus content-addressed local Cloud Object Storage (<blobs_dir>/<sha256>)
//! metered against db-commercial cloud_storage_quota_bytes.

use crate::{
    commercial::ship::ShipCommercial,
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use arcum_domain::radio::{
    normalize_channel, BlobRecord, RadioChatMessage, RadioInboxItem, RadioPost, RadioScope,
    MAX_BLOB_BYTES,
};
use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Endpoint, Filter, Operation, Outcome, Profile,
    Scalar, ScalarRef, Session,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const TABLE: &str = "radio-v1";
pub const FENCE: &str = "@radio-fence-v1";
const FENCE_ROW: u64 = 1;

const BLOB_KIND: &str = "BLOB_V1";
const POST_KIND: &str = "POST_V1";
const CHAT_KIND: &str = "CHAT_V1";
const INBOX_KIND: &str = "INBOX_V1";

#[derive(Clone)]
struct RadioRack {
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

impl RadioRack {
    fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        if scope.purpose != Purpose::Radio {
            return Err(StoreError::Denied);
        }
        let route = registry.resolve(scope)?;
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if scope.tenant.is_nil()
            || scope.policy_revision == 0
            || route.visibility != Visibility::Private
            || route.protection != Protection::Protected
            || endpoint.profile != Profile::Private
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
        if session.profile() != Profile::Private {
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
        if calls.len() >= 128 {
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
        let expected_rev =
            i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?;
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

    fn insert_record(
        &self,
        key: &str,
        owner: &str,
        kind: &str,
        body: &str,
    ) -> Result<(), StoreError> {
        if body.len() > 4000 {
            return Err(StoreError::Limit);
        }
        let f = self.fence()?;
        let next_row = f.next.checked_add(1).ok_or(StoreError::Limit)?;
        let fence_owner = self.scope.tenant.to_string();
        let fence_next = next_row.to_string();
        let fence_rev = i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let fence_vals = [
            ScalarRef::Text(FENCE),
            ScalarRef::Text(&fence_owner),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text(&fence_next),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(fence_rev),
        ];
        let rec_vals = [
            ScalarRef::Text(key),
            ScalarRef::Text(owner),
            ScalarRef::Text(kind),
            ScalarRef::Text(body),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(1),
        ];
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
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
                        values: &rec_vals,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine("radio commit outcome unknown".into())),
        }
    }

    fn locate_record(
        &self,
        key: &str,
        expected_owner: &str,
        expected_kind: &str,
    ) -> Result<Option<(u64, u64, String, i64)>, StoreError> {
        let f = self.fence()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        if row <= FENCE_ROW || row >= f.next {
            return Err(StoreError::Conflict);
        }
        self.admit()?;
        let (version, bytes) = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => (version, bytes),
            Outcome::Missing => return Ok(None),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let [Scalar::Text(k), Scalar::Text(own), Scalar::Text(kind), Scalar::Text(body), Scalar::Text(v), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        if k != key || own != expected_owner || kind != expected_kind || v != "V1" || *rev <= 0 {
            return Err(StoreError::Denied);
        }
        Ok(Some((row, version, body.clone(), *rev)))
    }

    fn update_record(
        &self,
        row: u64,
        version: u64,
        key: &str,
        owner: &str,
        kind: &str,
        body: &str,
        next_rev: i64,
    ) -> Result<(), StoreError> {
        if body.len() > 4000 {
            return Err(StoreError::Limit);
        }
        let f = self.fence()?;
        if row <= FENCE_ROW || row >= f.next {
            return Err(StoreError::Conflict);
        }
        let rec_vals = [
            ScalarRef::Text(key),
            ScalarRef::Text(owner),
            ScalarRef::Text(kind),
            ScalarRef::Text(body),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(next_rev),
        ];
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[Change::Update {
                    row,
                    version,
                    values: &rec_vals,
                }],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine("radio update outcome unknown".into())),
        }
    }

    fn list_by_owner(&self, owner: &str, expected_kind: &str) -> Result<Vec<String>, StoreError> {
        let f = self.fence()?;
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let bytes = match table
            .submit_paginated(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(owner),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => return Ok(Vec::new()),
            Outcome::Data { bytes, .. } => bytes,
            Outcome::Committed(_) => {
                return Err(StoreError::Engine("radio match returned a mutation".into()))
            }
        };
        let rows = decode_matches(&bytes).map_err(|_| StoreError::Decode)?;
        let mut out = Vec::new();
        for m in rows {
            if m.row <= FENCE_ROW || m.row >= f.next {
                continue;
            }
            let [Scalar::Text(_k), Scalar::Text(own), Scalar::Text(kind), Scalar::Text(body), Scalar::Text(v), Scalar::Integer(rev)] =
                m.values.as_slice()
            else {
                continue;
            };
            if own == owner && kind == expected_kind && v == "V1" && *rev > 0 {
                out.push(body.clone());
            }
        }
        Ok(out)
    }
}

pub fn initialize_empty_radio_rack(
    registry: &RouteRegistry,
    scope: ScopeKey,
    connection: &Path,
    exclusive_empty_verified: bool,
) -> Result<(), StoreError> {
    if !exclusive_empty_verified {
        return Err(StoreError::Denied);
    }
    let rack = RadioRack::open(registry, scope, connection)?;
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
        _ => Err(StoreError::Engine("radio bootstrap outcome unknown".into())),
    }
}

pub fn advance_radio_rack_policy_revision(
    registry: &RouteRegistry,
    old_scope: ScopeKey,
    new_policy_revision: u64,
    connection: &Path,
) -> Result<(), StoreError> {
    if new_policy_revision <= old_scope.policy_revision {
        return Ok(());
    }
    let rack = RadioRack::open(registry, old_scope, connection)?;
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
        _ => Err(StoreError::Engine(
            "radio policy revision advance unknown".into(),
        )),
    }
}

#[derive(Clone)]
pub struct RadioStore {
    rack: RadioRack,
    blobs_dir: PathBuf,
}

impl RadioStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        blobs_dir: &Path,
    ) -> Result<Self, StoreError> {
        let rack = RadioRack::open(registry, scope, connection)?;
        rack.fence()?;
        fs::create_dir_all(blobs_dir).map_err(|_| StoreError::Contract)?;
        fs::set_permissions(blobs_dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| StoreError::Contract)?;
        Ok(Self {
            rack,
            blobs_dir: blobs_dir.to_path_buf(),
        })
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    pub fn ship_id(&self) -> Uuid {
        self.rack.scope.tenant
    }

    fn blob_owner(ship_id: Uuid) -> String {
        format!("@radio-blob/{ship_id}")
    }

    fn blob_key(ship_id: Uuid, sha256: &str) -> String {
        format!("@blob/{ship_id}/{sha256}")
    }

    fn post_owner(ship_id: Uuid) -> String {
        format!("@radio-post/{ship_id}")
    }

    fn post_key(id: Uuid) -> String {
        format!("@post/{id}")
    }

    fn chat_owner(ship_id: Uuid) -> String {
        format!("@radio-chat/{ship_id}")
    }

    fn chat_key(id: Uuid) -> String {
        format!("@chat/{id}")
    }

    fn inbox_owner(ship_id: Uuid) -> String {
        format!("@radio-inbox/{ship_id}")
    }

    fn inbox_key(id: Uuid) -> String {
        format!("@inbox/{id}")
    }

    fn read_blob_file(
        &self,
        sha256: &str,
        expected_size: Option<u64>,
    ) -> Result<Vec<u8>, StoreError> {
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(StoreError::Contract);
        }
        let path = self.blobs_dir.join(sha256);
        let metadata = fs::symlink_metadata(&path).map_err(|_| StoreError::Contract)?;
        if !metadata.file_type().is_file()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > MAX_BLOB_BYTES as u64
            || expected_size.is_some_and(|size| size != metadata.len())
        {
            return Err(StoreError::Contract);
        }
        let bytes = fs::read(&path).map_err(|_| StoreError::Contract)?;
        if bytes.len() as u64 != metadata.len() || hex::encode(Sha256::digest(&bytes)) != sha256 {
            return Err(StoreError::Contract);
        }
        Ok(bytes)
    }

    fn write_blob_atomic(&self, sha256: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let final_path = self.blobs_dir.join(sha256);
        match fs::symlink_metadata(&final_path) {
            Ok(_) => {
                self.read_blob_file(sha256, Some(bytes.len() as u64))?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Contract),
        }
        let tmp_path = self.blobs_dir.join(format!(".blob-{}.tmp", Uuid::new_v4()));
        let res = (|| -> std::io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &final_path)?;
            if let Ok(dir) = fs::File::open(&self.blobs_dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res.map_err(|_| StoreError::Contract)
    }

    /// Content-addressed blob upload with strict db-commercial quota enforcement
    /// and per-Ship sha256 deduplication. Returns (BlobRecord, deduplicated).
    pub fn put_blob(
        &self,
        commercial: &ShipCommercial,
        owner_pilot_id: Uuid,
        filename: String,
        content_type: String,
        bytes: &[u8],
        now: u64,
    ) -> Result<(BlobRecord, bool), StoreError> {
        let ship_id = self.rack.scope.tenant;
        if owner_pilot_id.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(StoreError::Limit);
        }
        let size_bytes = bytes.len() as u64;

        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let sha256 = hex::encode(hasher.finalize());

        let key = Self::blob_key(ship_id, &sha256);
        let owner = Self::blob_owner(ship_id);

        if let Some((row, version, existing_body, rev)) =
            self.rack.locate_record(&key, &owner, BLOB_KIND)?
        {
            let mut rec: BlobRecord =
                serde_json::from_str(&existing_body).map_err(|_| StoreError::Decode)?;
            if rec.ship_id != ship_id || rec.sha256 != sha256 {
                return Err(StoreError::Denied);
            }
            rec.ref_count = rec.ref_count.checked_add(1).ok_or(StoreError::Limit)?;
            let next_rev = rev.checked_add(1).ok_or(StoreError::Limit)?;
            let updated_body = serde_json::to_string(&rec).map_err(|_| StoreError::Decode)?;
            self.write_blob_atomic(&sha256, bytes)?;
            self.rack.update_record(
                row,
                version,
                &key,
                &owner,
                BLOB_KIND,
                &updated_body,
                next_rev,
            )?;
            return Ok((rec, true));
        }

        let record = BlobRecord {
            id: Uuid::new_v4(),
            ship_id,
            sha256: sha256.clone(),
            filename: filename.trim().to_string(),
            content_type: content_type.trim().to_string(),
            size_bytes,
            owner_pilot_id,
            ref_count: 1,
            created_at: now,
        };
        record.validate().map_err(|_| StoreError::Denied)?;

        let body = serde_json::to_string(&record).map_err(|_| StoreError::Decode)?;
        let delta = i64::try_from(size_bytes).map_err(|_| StoreError::Limit)?;

        // Reserve quota with the commercial rack's CAS before durable blob or
        // metadata publication. This prevents concurrent uploads exceeding quota.
        // Ambiguous metadata outcomes retain the reservation pending reconciliation.
        commercial.record_storage_delta(delta, now)?;
        if let Err(error) = self.write_blob_atomic(&sha256, bytes) {
            if commercial.record_storage_delta(-delta, now).is_err() {
                return Err(StoreError::Engine(
                    "radio blob write failed; quota reservation rollback needs reconciliation"
                        .into(),
                ));
            }
            return Err(error);
        }
        match self.rack.insert_record(&key, &owner, BLOB_KIND, &body) {
            Ok(()) => Ok((record, false)),
            Err(StoreError::Conflict) => {
                if commercial.record_storage_delta(-delta, now).is_err() {
                    return Err(StoreError::Engine(
                        "radio metadata conflict; quota reservation rollback needs reconciliation"
                            .into(),
                    ));
                }
                Err(StoreError::Conflict)
            }
            Err(error) => Err(error),
        }
    }

    pub fn list_blobs(&self) -> Result<Vec<BlobRecord>, StoreError> {
        let ship_id = self.rack.scope.tenant;
        let bodies = self
            .rack
            .list_by_owner(&Self::blob_owner(ship_id), BLOB_KIND)?;
        let mut out = Vec::with_capacity(bodies.len());
        for body in bodies {
            let rec: BlobRecord = serde_json::from_str(&body).map_err(|_| StoreError::Decode)?;
            rec.validate().map_err(|_| StoreError::Decode)?;
            if rec.ship_id == ship_id {
                out.push(rec);
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Resolve metadata in this Ship's private rack and verify the private file's
    /// type, permissions, size, and SHA-256 before returning bytes.
    pub fn read_blob(&self, id: Uuid) -> Result<(BlobRecord, Vec<u8>), StoreError> {
        let record = self
            .list_blobs()?
            .into_iter()
            .find(|record| record.id == id)
            .ok_or(StoreError::Missing)?;
        if record.ship_id != self.rack.scope.tenant {
            return Err(StoreError::Denied);
        }
        let bytes = self.read_blob_file(&record.sha256, Some(record.size_bytes))?;
        Ok((record, bytes))
    }

    fn verify_attachments(&self, attachment_blob_ids: &[Uuid]) -> Result<(), StoreError> {
        if attachment_blob_ids.is_empty() {
            return Ok(());
        }
        let blobs = self.list_blobs()?;
        for id in attachment_blob_ids {
            if !blobs.iter().any(|b| b.id == *id) {
                return Err(StoreError::Missing);
            }
        }
        Ok(())
    }

    pub fn create_post(&self, post: RadioPost) -> Result<RadioPost, StoreError> {
        if post.ship_id != self.rack.scope.tenant {
            return Err(StoreError::Denied);
        }
        post.validate().map_err(|_| StoreError::Denied)?;
        self.verify_attachments(&post.attachment_blob_ids)?;
        let body = serde_json::to_string(&post).map_err(|_| StoreError::Decode)?;
        self.rack.insert_record(
            &Self::post_key(post.id),
            &Self::post_owner(post.ship_id),
            POST_KIND,
            &body,
        )?;
        Ok(post)
    }

    pub fn list_posts(&self, scope: Option<RadioScope>) -> Result<Vec<RadioPost>, StoreError> {
        let ship_id = self.rack.scope.tenant;
        let bodies = self
            .rack
            .list_by_owner(&Self::post_owner(ship_id), POST_KIND)?;
        let mut out = Vec::with_capacity(bodies.len());
        for body in bodies {
            let post: RadioPost = serde_json::from_str(&body).map_err(|_| StoreError::Decode)?;
            if post.ship_id == ship_id && scope.is_none_or(|s| post.scope == s) {
                out.push(post);
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    pub fn create_chat_message(
        &self,
        mut msg: RadioChatMessage,
    ) -> Result<RadioChatMessage, StoreError> {
        if msg.ship_id != self.rack.scope.tenant {
            return Err(StoreError::Denied);
        }
        msg.channel = normalize_channel(&msg.channel);
        msg.validate().map_err(|_| StoreError::Denied)?;
        self.verify_attachments(&msg.attachment_blob_ids)?;
        let body = serde_json::to_string(&msg).map_err(|_| StoreError::Decode)?;
        self.rack.insert_record(
            &Self::chat_key(msg.id),
            &Self::chat_owner(msg.ship_id),
            CHAT_KIND,
            &body,
        )?;
        Ok(msg)
    }

    pub fn list_chat_messages(
        &self,
        channel: Option<&str>,
    ) -> Result<Vec<RadioChatMessage>, StoreError> {
        let ship_id = self.rack.scope.tenant;
        let filter_ch = channel.map(normalize_channel);
        let bodies = self
            .rack
            .list_by_owner(&Self::chat_owner(ship_id), CHAT_KIND)?;
        let mut out = Vec::with_capacity(bodies.len());
        for body in bodies {
            let msg: RadioChatMessage =
                serde_json::from_str(&body).map_err(|_| StoreError::Decode)?;
            if msg.ship_id == ship_id && filter_ch.as_deref().is_none_or(|c| msg.channel == c) {
                out.push(msg);
            }
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    pub fn create_inbox_item(&self, item: RadioInboxItem) -> Result<RadioInboxItem, StoreError> {
        if item.ship_id != self.rack.scope.tenant {
            return Err(StoreError::Denied);
        }
        item.validate().map_err(|_| StoreError::Denied)?;
        let body = serde_json::to_string(&item).map_err(|_| StoreError::Decode)?;
        self.rack.insert_record(
            &Self::inbox_key(item.id),
            &Self::inbox_owner(item.ship_id),
            INBOX_KIND,
            &body,
        )?;
        Ok(item)
    }

    pub fn list_inbox_items(
        &self,
        recipient_pilot_id: Uuid,
    ) -> Result<Vec<RadioInboxItem>, StoreError> {
        let ship_id = self.rack.scope.tenant;
        let bodies = self
            .rack
            .list_by_owner(&Self::inbox_owner(ship_id), INBOX_KIND)?;
        let mut out = Vec::with_capacity(bodies.len());
        for body in bodies {
            let item: RadioInboxItem =
                serde_json::from_str(&body).map_err(|_| StoreError::Decode)?;
            if item.ship_id == ship_id && item.recipient_pilot_id == recipient_pilot_id {
                out.push(item);
            }
        }
        out.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    pub fn mark_inbox_read(
        &self,
        id: Uuid,
        recipient_pilot_id: Uuid,
    ) -> Result<RadioInboxItem, StoreError> {
        let ship_id = self.rack.scope.tenant;
        let key = Self::inbox_key(id);
        let owner = Self::inbox_owner(ship_id);
        let (row, version, existing_body, rev) = self
            .rack
            .locate_record(&key, &owner, INBOX_KIND)?
            .ok_or(StoreError::Missing)?;
        let mut item: RadioInboxItem =
            serde_json::from_str(&existing_body).map_err(|_| StoreError::Decode)?;
        if item.ship_id != ship_id || item.recipient_pilot_id != recipient_pilot_id {
            return Err(StoreError::Denied);
        }
        if item.read {
            return Ok(item);
        }
        item.read = true;
        let next_rev = rev.checked_add(1).ok_or(StoreError::Limit)?;
        let updated_body = serde_json::to_string(&item).map_err(|_| StoreError::Decode)?;
        self.rack.update_record(
            row,
            version,
            &key,
            &owner,
            INBOX_KIND,
            &updated_body,
            next_rev,
        )?;
        Ok(item)
    }
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests {
    use super::*;
    use crate::commercial::initialize_empty_lab_rack;
    use crate::mapper::RackRoute;
    use arcum_domain::entitlements::PlanTier;
    use arcum_domain::radio::{InboxItemKind, RadioScope};
    use arcum_domain::ship::PilotKind;
    use libssdb::client::provision_local;

    fn make_route(conn: &Path, tenant: Uuid, purpose: Purpose, policy_revision: u64) -> RackRoute {
        let ep = Endpoint::read(conn).unwrap();
        RackRoute {
            scope: ScopeKey {
                tenant,
                purpose,
                policy_revision,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ep),
        }
    }

    #[test]
    fn radio_store_distinct_identity_quota_dedup_and_comms_roundtrip() {
        let base = std::env::temp_dir().join(format!("arcum-radio-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();

        let ship_id = Uuid::new_v4();
        let pilot_id = Uuid::new_v4();
        let other_pilot = Uuid::new_v4();

        let comm_conn = provision_local(
            &base.join("db-commercial"),
            "commercial",
            &[("commercial-v1", 6)],
        )
        .unwrap();
        let radio_conn = provision_local(&base.join("db-radio"), "radio", &[(TABLE, 6)]).unwrap();

        let comm_route = make_route(&comm_conn, ship_id, Purpose::ShipCommercial, 2);
        let radio_route = make_route(&radio_conn, ship_id, Purpose::Radio, 2);

        // Distinct store identity guaranteed
        assert_ne!(comm_route.identity, radio_route.identity);

        let reg = RouteRegistry::validate_bridge_lab(vec![comm_route, radio_route]).unwrap();
        initialize_empty_lab_rack(&reg, comm_route.scope, &comm_conn, true).unwrap();
        initialize_empty_radio_rack(&reg, radio_route.scope, &radio_conn, true).unwrap();

        let commercial = ShipCommercial::open(&reg, comm_route.scope, &comm_conn).unwrap();
        let blobs_dir = base.join("blobs");
        let radio = RadioStore::open(&reg, radio_route.scope, &radio_conn, &blobs_dir).unwrap();
        assert_eq!(
            fs::metadata(&blobs_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // 1. BaseLocal (0 GB) denies blob upload
        let base_ent = PlanTier::BaseLocal.default_entitlements(ship_id, 1_700_000_000);
        commercial.put_entitlements(&base_ent).unwrap();
        assert!(matches!(
            radio.put_blob(
                &commercial,
                pilot_id,
                "hello.txt".into(),
                "text/plain".into(),
                b"hello zero horizon",
                1_700_000_001,
            ),
            Err(StoreError::Denied)
        ));

        // Text-only Timeline/Chat/Inbox still work on 0 GB plan
        let post = radio
            .create_post(RadioPost {
                id: Uuid::new_v4(),
                ship_id,
                author_pilot_id: pilot_id,
                author_kind: PilotKind::Human,
                scope: RadioScope::Ship,
                body: "First Ship broadcast".into(),
                attachment_blob_ids: vec![],
                created_at: 1_700_000_002,
            })
            .unwrap();
        let posts = radio.list_posts(None).unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].id, post.id);

        // 2. Upgrade to Standard10G (10 GB): upload succeeds, updates cloud_storage_used_bytes, and deduplicates by sha256
        let std_ent = PlanTier::Standard10G.default_entitlements(ship_id, 1_700_000_003);
        commercial.put_entitlements(&std_ent).unwrap();

        let payload = b"content-addressed payload bytes";
        let (blob1, dedup1) = radio
            .put_blob(
                &commercial,
                pilot_id,
                "report.txt".into(),
                "text/plain".into(),
                payload,
                1_700_000_004,
            )
            .unwrap();
        assert!(!dedup1);
        assert_eq!(blob1.ref_count, 1);
        assert_eq!(blob1.size_bytes, payload.len() as u64);
        assert_eq!(fs::read(blobs_dir.join(&blob1.sha256)).unwrap(), payload);

        let ent_after = commercial.get_entitlements().unwrap().unwrap();
        assert_eq!(ent_after.cloud_storage_used_bytes, payload.len() as u64);

        let (read_record, read_bytes) = radio.read_blob(blob1.id).unwrap();
        assert_eq!(read_record.id, blob1.id);
        assert_eq!(read_bytes, payload);

        // Tampered content-addressed bytes and symlink substitutions fail closed.
        fs::write(blobs_dir.join(&blob1.sha256), b"tampered").unwrap();
        assert!(matches!(
            radio.read_blob(blob1.id),
            Err(StoreError::Contract)
        ));
        fs::write(blobs_dir.join(&blob1.sha256), payload).unwrap();
        let external = base.join("external-blob");
        fs::write(&external, payload).unwrap();
        fs::remove_file(blobs_dir.join(&blob1.sha256)).unwrap();
        std::os::unix::fs::symlink(&external, blobs_dir.join(&blob1.sha256)).unwrap();
        assert!(matches!(
            radio.read_blob(blob1.id),
            Err(StoreError::Contract)
        ));
        fs::remove_file(blobs_dir.join(&blob1.sha256)).unwrap();
        fs::write(blobs_dir.join(&blob1.sha256), payload).unwrap();
        fs::set_permissions(
            blobs_dir.join(&blob1.sha256),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();

        // Re-uploading identical bytes deduplicates without double-counting storage
        let (blob2, dedup2) = radio
            .put_blob(
                &commercial,
                pilot_id,
                "report-copy.txt".into(),
                "text/plain".into(),
                payload,
                1_700_000_005,
            )
            .unwrap();
        assert!(dedup2);
        assert_eq!(blob2.id, blob1.id);
        assert_eq!(blob2.ref_count, 2);
        let ent_after_dedup = commercial.get_entitlements().unwrap().unwrap();
        assert_eq!(
            ent_after_dedup.cloud_storage_used_bytes,
            payload.len() as u64
        );

        // 3. Chat & Inbox + mark-read round-trip
        let chat = radio
            .create_chat_message(RadioChatMessage {
                id: Uuid::new_v4(),
                ship_id,
                channel: "".into(), // normalizes to "general"
                sender_pilot_id: pilot_id,
                sender_kind: PilotKind::Human,
                body: "Attached report".into(),
                attachment_blob_ids: vec![blob1.id],
                created_at: 1_700_000_006,
            })
            .unwrap();
        assert_eq!(chat.channel, "general");
        let chats = radio.list_chat_messages(Some("general")).unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0].attachment_blob_ids, vec![blob1.id]);

        let inbox = radio
            .create_inbox_item(RadioInboxItem {
                id: Uuid::new_v4(),
                recipient_pilot_id: pilot_id,
                ship_id,
                kind: InboxItemKind::Dm,
                sender_pilot_id: other_pilot,
                subject: "Status check".into(),
                body: "Are all nodes green?".into(),
                read: false,
                created_at: 1_700_000_007,
            })
            .unwrap();
        assert!(!inbox.read);
        let items = radio.list_inbox_items(pilot_id).unwrap();
        assert_eq!(items.len(), 1);
        assert!(!items[0].read);

        let marked = radio.mark_inbox_read(inbox.id, pilot_id).unwrap();
        assert!(marked.read);
        let items2 = radio.list_inbox_items(pilot_id).unwrap();
        assert!(items2[0].read);

        let _ = fs::remove_dir_all(&base);
    }
}
