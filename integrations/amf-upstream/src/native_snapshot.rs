//! Canonical GRID snapshot storage over a pre-enrolled, dedicated private table.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Not a second database, and not an independent rollback witness publisher.
//! Callers must retain the returned witness in independent current custody.
//! Failure never authorizes a new write, new enrollment, or service activation.
use libssdb::client::{Endpoint, Outcome, Profile, Scalar, ScalarRef, Session, decode_scalars};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::Read};
use zh_platform::durable::{DurableRecord, MAX_PAYLOAD_BYTES};

pub mod segmented;

const KEY: &str = "runtime.snapshot";
const HEAD: &str = "@zh-snapshot/head/v1";
const MAGIC: &[u8; 8] = b"ZHNSDB01";
const MIGRATED_MAGIC: &[u8; 8] = b"ZHNSDB03";
const CHUNK: usize = 8192;
const MAX_CHUNKS: usize = MAX_PAYLOAD_BYTES.div_ceil(CHUNK);
const HEAD_LEN: usize = 8 + 8 + 8 + 8 + 32;

// Canonical GRID 2e42809 storage codec caps each Rack snapshot at 8 MiB,
// including record and receipt metadata. A raw payload at or above that
// bound cannot fit even in an empty Rack. Never begin a doomed partial
// single-Rack import or raise the canonical cap to accommodate it.
const SINGLE_RACK_RAW_LIMIT: usize = 8 * 1024 * 1024;

pub fn ensure_initial_import_capacity(payload_len: usize) -> Result<(), SnapshotError> {
    if payload_len >= SINGLE_RACK_RAW_LIMIT {
        return Err(SnapshotError::Limit);
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn initial_import_refuses_impossible_single_rack_payload_before_writes() {
    assert!(ensure_initial_import_capacity(SINGLE_RACK_RAW_LIMIT - 1).is_ok());
    assert_eq!(
        ensure_initial_import_capacity(SINGLE_RACK_RAW_LIMIT),
        Err(SnapshotError::Limit)
    );
    assert_eq!(
        ensure_initial_import_capacity(20_635_145),
        Err(SnapshotError::Limit)
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Scope,
    Missing,
    Stale,
    Malformed,
    Limit,
    Unavailable,
    WriteUnknown,
}

/// Exact native head evidence. The caller must compare it to an independently
/// current authenticated expectation; never derive that expectation from the
/// directory or engine being restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotWitness {
    pub revision: u64,
    pub sequence: u64,
    pub record_digest: [u8; 32],
    pub head_digest: [u8; 32],
    pub head_version: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeltaHead {
    parent_revision: u64,
    parent_head_digest: [u8; 32],
    patch_len: usize,
    patch_digest: [u8; 32],
    depth: u8,
}
const DELTA_MAGIC: &[u8; 8] = b"ZHNSDB02";
const DELTA_HEAD_LEN: usize = HEAD_LEN + 8 + 32 + 8 + 32 + 1;
const MAX_DEPTH: u8 = 64;
const DELTA_STRIDE: u64 = (crate::snapshot_delta::MAX_DELTA_BYTES.div_ceil(CHUNK) + 1) as u64;
const DELTA_SLOTS: u64 = MAX_CHUNKS as u64 / DELTA_STRIDE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Head {
    revision: u64,
    sequence: u64,
    len: usize,
    digest: [u8; 32],
    delta: Option<DeltaHead>,
    migrated_base: bool,
}

impl Head {
    fn from_record(record: &DurableRecord) -> Result<Self, SnapshotError> {
        if record.key != KEY
            || record.revision == 0
            || record.sequence == 0
            || record.payload.is_empty()
            || record.payload.len() > MAX_PAYLOAD_BYTES
        {
            return Err(SnapshotError::Limit);
        }
        if record.digest != record_digest(record.revision, record.sequence, &record.payload) {
            return Err(SnapshotError::Malformed);
        }
        Ok(Self {
            revision: record.revision,
            sequence: record.sequence,
            len: record.payload.len(),
            digest: record.digest,
            delta: None,
            migrated_base: false,
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(DELTA_HEAD_LEN);
        b.extend_from_slice(if self.delta.is_some() {
            DELTA_MAGIC
        } else if self.migrated_base {
            MIGRATED_MAGIC
        } else {
            MAGIC
        });
        b.extend_from_slice(&self.revision.to_be_bytes());
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&(self.len as u64).to_be_bytes());
        b.extend_from_slice(&self.digest);
        if let Some(d) = self.delta {
            b.extend_from_slice(&d.parent_revision.to_be_bytes());
            b.extend_from_slice(&d.parent_head_digest);
            b.extend_from_slice(&(d.patch_len as u64).to_be_bytes());
            b.extend_from_slice(&d.patch_digest);
            b.push(d.depth);
        }
        b
    }
    fn decode(b: &[u8]) -> Result<Self, SnapshotError> {
        let incremental = match b.len() {
            HEAD_LEN if &b[..8] == MAGIC || &b[..8] == MIGRATED_MAGIC => false,
            DELTA_HEAD_LEN if &b[..8] == DELTA_MAGIC => true,
            _ => return Err(SnapshotError::Malformed),
        };
        let number =
            |a: usize| u64::from_be_bytes(b[a..a + 8].try_into().expect("validated head length"));
        let h = Self {
            revision: number(8),
            sequence: number(16),
            len: usize::try_from(number(24)).map_err(|_| SnapshotError::Limit)?,
            digest: b[32..64].try_into().expect("validated head length"),
            migrated_base: !incremental && &b[..8] == MIGRATED_MAGIC,
            delta: if incremental {
                Some(DeltaHead {
                    parent_revision: number(64),
                    parent_head_digest: b[72..104].try_into().expect("validated head length"),
                    patch_len: usize::try_from(number(104)).map_err(|_| SnapshotError::Limit)?,
                    patch_digest: b[112..144].try_into().expect("validated head length"),
                    depth: b[144],
                })
            } else {
                None
            },
        };
        if h.revision == 0 || h.sequence == 0 || !(1..=MAX_PAYLOAD_BYTES).contains(&h.len) {
            return Err(SnapshotError::Malformed);
        }
        if let Some(d) = h.delta
            && (d.parent_revision == 0
                || d.parent_revision >= h.revision
                || !(1..=crate::snapshot_delta::MAX_DELTA_BYTES).contains(&d.patch_len)
                || !(1..=MAX_DEPTH).contains(&d.depth))
        {
            return Err(SnapshotError::Malformed);
        }
        Ok(h)
    }
    fn witness(&self, version: u64) -> SnapshotWitness {
        SnapshotWitness {
            revision: self.revision,
            sequence: self.sequence,
            record_digest: self.digest,
            head_digest: Sha256::digest(self.encode()).into(),
            head_version: version,
        }
    }
    fn depth(&self) -> u8 {
        self.delta.map_or(0, |d| d.depth)
    }
    fn stored_len(&self) -> usize {
        self.delta.map_or(self.len, |d| d.patch_len)
    }
    fn chunks(&self) -> usize {
        self.stored_len().div_ceil(CHUNK)
    }
    // Reserve the unused revision-zero full-record range (rows 2..8193).
    // A repeated slot is never overwritten: exact revision keys and the
    // native insert fence refuse collisions until authorized retirement.
    fn metadata_row(revision: u64) -> Result<u64, SnapshotError> {
        if revision == 0 {
            return Err(SnapshotError::Malformed);
        }
        Ok(2 + (revision % DELTA_SLOTS) * DELTA_STRIDE)
    }
    fn metadata_key(revision: u64) -> String {
        format!("@zh-snapshot/v2/manifest/{revision}")
    }
    fn row(&self, index: usize) -> Result<u64, SnapshotError> {
        if index >= self.chunks() {
            return Err(SnapshotError::Limit);
        }
        if self.delta.is_some() {
            return Self::metadata_row(self.revision)?
                .checked_add(index as u64 + 1)
                .ok_or(SnapshotError::Limit);
        }
        let physical_base = if self.migrated_base { 1 } else { self.revision };
        let row = physical_base
            .checked_mul(MAX_CHUNKS as u64)
            .and_then(|n| n.checked_add(index as u64 + 2))
            .ok_or(SnapshotError::Limit)?;
        Ok(row)
    }
    fn chunk_key(&self, index: usize) -> String {
        let version = if self.delta.is_some() {
            "v2"
        } else if self.migrated_base {
            "v3"
        } else {
            "v1"
        };
        format!("@zh-snapshot/{version}/{}/{index}", self.revision)
    }
}
fn record_digest(revision: u64, sequence: u64, payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    // Exact existing Mini Horizon DurableRecord digest contract.
    h.update(b"ZHDUR001");
    h.update(KEY.as_bytes());
    h.update(revision.to_le_bytes());
    h.update(sequence.to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

/// Explicit cold-recovery scheduling only. This never alters a GRID
/// delegation, request limit, or wake policy, and never retries a refusal.
/// All clones share a monotonic request window, including the startup
/// store's second authenticated read. A lower actual authority limit
/// still refuses normally; this pacing is not an authorization.
#[derive(Clone)]
pub struct ColdReadPace {
    inner: std::sync::Arc<std::sync::Mutex<ColdReadWindow>>,
}
struct ColdReadWindow {
    max: usize,
    window: std::time::Duration,
    admitted: std::collections::VecDeque<std::time::Instant>,
}
impl ColdReadPace {
    pub fn new(max_requests: u16, window_seconds: u16) -> Result<Self, SnapshotError> {
        if !(16..=64).contains(&max_requests) || !(61..=120).contains(&window_seconds) {
            return Err(SnapshotError::Limit);
        }
        Ok(Self {
            inner: std::sync::Arc::new(std::sync::Mutex::new(ColdReadWindow {
                max: usize::from(max_requests),
                window: std::time::Duration::from_secs(u64::from(window_seconds)),
                admitted: std::collections::VecDeque::new(),
            })),
        })
    }
    fn before_read(&self) -> Result<(), SnapshotError> {
        let mut w = self.inner.lock().map_err(|_| SnapshotError::Unavailable)?;
        loop {
            let now = std::time::Instant::now();
            while w
                .admitted
                .front()
                .is_some_and(|old| now.duration_since(*old) >= w.window)
            {
                w.admitted.pop_front();
            }
            if w.admitted.len() < w.max {
                w.admitted.push_back(now);
                return Ok(());
            }
            let oldest = *w.admitted.front().ok_or(SnapshotError::Malformed)?;
            let delay = w.window.saturating_sub(now.duration_since(oldest));
            std::thread::sleep(delay);
        }
    }
}
struct Requests {
    used: HashSet<[u8; 16]>,
    cold_read_pace: Option<ColdReadPace>,
}
impl Requests {
    fn new() -> Self {
        Self {
            used: HashSet::new(),
            cold_read_pace: None,
        }
    }
    fn cold(pace: Option<ColdReadPace>) -> Self {
        Self {
            used: HashSet::new(),
            cold_read_pace: pace,
        }
    }
    fn next(&mut self) -> Result<[u8; 16], SnapshotError> {
        if let Some(pace) = &self.cold_read_pace {
            pace.before_read()?;
        }
        let mut id = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut id))
            .map_err(|_| SnapshotError::Unavailable)?;
        if id == [0; 16] || !self.used.insert(id) {
            return Err(SnapshotError::Unavailable);
        }
        Ok(id)
    }
}

/// A bound canonical Session. No engine, table or credential is provisioned
/// here. The independently pinned endpoint must already bind the exact
/// dedicated snapshot table with schema (!text, bytes) and authorized peer.
pub struct NativeSnapshot {
    session: Session,
}
impl NativeSnapshot {
    pub fn new(session: Session, expected: &Endpoint) -> Result<Self, SnapshotError> {
        let ep = session.endpoint();
        if ep != expected
            || ep.profile != Profile::Private
            || !ep
                .tables
                .iter()
                .any(|t| t.id == ep.table && t.columns == 2 && t.revision > 0)
            || ep.request_bytes < (CHUNK + 512) as u32
            || ep.output_bytes < (CHUNK + 512) as u32
        {
            return Err(SnapshotError::Scope);
        }
        Ok(Self { session })
    }
    fn read(
        &self,
        row: u64,
        req: &mut Requests,
    ) -> Result<Option<(u64, String, Vec<u8>)>, SnapshotError> {
        self.read_with_client_failure(row, req, &mut None)
    }
    fn read_with_client_failure(
        &self,
        row: u64,
        req: &mut Requests,
        failure: &mut Option<&'static str>,
    ) -> Result<Option<(u64, String, Vec<u8>)>, SnapshotError> {
        match self
            .session
            .read(req.next()?, row, &[0, 1])
            .map_err(|error| {
                *failure = Some(client_failure_category(error));
                SnapshotError::Unavailable
            })? {
            Outcome::Missing => Ok(None),
            Outcome::Data { version, bytes } => {
                let values = decode_scalars(&bytes).map_err(|_| SnapshotError::Malformed)?;
                match values.as_slice() {
                    [Scalar::Text(key), Scalar::Bytes(value)] if version > 0 => {
                        Ok(Some((version, key.clone(), value.clone())))
                    }
                    _ => Err(SnapshotError::Malformed),
                }
            }
            _ => Err(SnapshotError::Malformed),
        }
    }
    fn head(&self, req: &mut Requests) -> Result<Option<(u64, Head)>, SnapshotError> {
        let Some((version, key, bytes)) = self.read(1, req)? else {
            return Ok(None);
        };
        if key != HEAD {
            return Err(SnapshotError::Malformed);
        }
        Ok(Some((version, Head::decode(&bytes)?)))
    }
    fn read_stored(
        &self,
        h: Head,
        snapshot: &libssdb::client::ProjectionSnapshot<'_>,
        req: &mut Requests,
    ) -> Result<Vec<u8>, SnapshotError> {
        let ep = self.session.endpoint();
        let max_rows = ((ep.output_bytes as usize).saturating_sub(64) / (CHUNK + 256))
            .max(1)
            .min(ep.records as usize)
            .min(64);
        if max_rows == 0 {
            return Err(SnapshotError::Limit);
        }
        let mut out = Vec::with_capacity(h.stored_len());
        let mut index = 0;
        let mut after = h.row(0)?.checked_sub(1).ok_or(SnapshotError::Malformed)?;
        while index < h.chunks() {
            let wanted = (h.chunks() - index).min(max_rows);
            let page = snapshot
                .page(req.next()?, &[0, 1], Some(after), wanted as u8)
                .map_err(|_| SnapshotError::Unavailable)?;
            if page.rows.len() != wanted {
                return Err(SnapshotError::Missing);
            }
            for row in page.rows {
                if row.row != h.row(index)? || row.version == 0 {
                    return Err(SnapshotError::Malformed);
                }
                let [Scalar::Text(key), Scalar::Bytes(value)] = row.values.as_slice() else {
                    return Err(SnapshotError::Malformed);
                };
                let expected = (h.stored_len() - out.len()).min(CHUNK);
                if key != &h.chunk_key(index) || value.len() != expected {
                    return Err(SnapshotError::Malformed);
                }
                out.extend_from_slice(value);
                after = row.row;
                index += 1;
            }
            if index < h.chunks() && page.next_after != Some(after) {
                return Err(SnapshotError::Malformed);
            }
        }
        if out.len() != h.stored_len() {
            return Err(SnapshotError::Malformed);
        }
        if let Some(delta) = h.delta {
            let digest: [u8; 32] = Sha256::digest(&out).into();
            if digest != delta.patch_digest {
                return Err(SnapshotError::Malformed);
            }
        } else if record_digest(h.revision, h.sequence, &out) != h.digest {
            return Err(SnapshotError::Malformed);
        }
        Ok(out)
    }

    fn read_chunks(&self, h: Head, req: &mut Requests) -> Result<Vec<u8>, SnapshotError> {
        let snapshot = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        let payload = self.reconstruct(h, &snapshot, req)?;
        snapshot
            .verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        Ok(payload)
    }

    fn reconstruct(
        &self,
        h: Head,
        view: &libssdb::client::ProjectionSnapshot<'_>,
        req: &mut Requests,
    ) -> Result<Vec<u8>, SnapshotError> {
        let stored = self.read_stored(h, view, req)?;
        let Some(d) = h.delta else { return Ok(stored) };
        let (_, key, bytes) = self
            .read(Head::metadata_row(d.parent_revision)?, req)?
            .ok_or(SnapshotError::Missing)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if key != Head::metadata_key(d.parent_revision) || digest != d.parent_head_digest {
            return Err(SnapshotError::Malformed);
        }
        let parent = Head::decode(&bytes)?;
        if parent.revision != d.parent_revision
            || parent.sequence >= h.sequence
            || parent.depth() + 1 != d.depth
        {
            return Err(SnapshotError::Malformed);
        }
        let old = self.reconstruct(parent, view, req)?;
        let payload = crate::snapshot_delta::apply_delta(&old, &stored)
            .map_err(|_| SnapshotError::Malformed)?;
        if payload.len() != h.len || record_digest(h.revision, h.sequence, &payload) != h.digest {
            return Err(SnapshotError::Malformed);
        }
        Ok(payload)
    }

    fn recover_observed(
        &self,
        expected: SnapshotWitness,
    ) -> Result<(DurableRecord, u64), SnapshotError> {
        self.recover_cold_observed(expected, None)
    }
    fn recover_cold_observed(
        &self,
        expected: SnapshotWitness,
        pace: Option<ColdReadPace>,
    ) -> Result<(DurableRecord, u64), SnapshotError> {
        let mut req = Requests::cold(pace);
        let view = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        let (version, h) = self.head(&mut req)?.ok_or(SnapshotError::Missing)?;
        if h.witness(version) != expected {
            return Err(SnapshotError::Stale);
        }
        let payload = self.reconstruct(h, &view, &mut req)?;
        if self.head(&mut req)? != Some((version, h)) {
            return Err(SnapshotError::Stale);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        Ok((
            DurableRecord {
                key: KEY.into(),
                revision: h.revision,
                sequence: h.sequence,
                payload,
                digest: h.digest,
            },
            view.generation(),
        ))
    }
    /// Read only a snapshot matching independently current evidence.
    /// A missing head is never interpreted as empty recovered state.
    pub fn recover(&self, expected: SnapshotWitness) -> Result<DurableRecord, SnapshotError> {
        self.recover_observed(expected).map(|(record, _)| record)
    }

    /// Explicit first enrollment, on an independently authorized empty table.
    /// This is not a recovery fallback. Existing head or staged row denies.
    pub fn initialize(&self, record: &DurableRecord) -> Result<SnapshotWitness, SnapshotError> {
        self.publish(None, record)
    }
    /// Replace the complete snapshot only from exact independently current
    /// evidence. Chunks are immutable; a single CAS publishes the head only
    /// after exact staged readback. Unknown mutation outcome is never retried.
    /// Historical chunks are retained; retirement is a separate authorized
    /// retention operation. The actual large-state quota is not inferred.
    pub fn replace(
        &self,
        expected: SnapshotWitness,
        record: &DurableRecord,
    ) -> Result<SnapshotWitness, SnapshotError> {
        self.publish(Some(expected), record)
    }
    fn verify_generation(&self, expected: u64) -> Result<(), SnapshotError> {
        let mut req = Requests::new();
        let view = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if view.generation() != expected {
            return Err(SnapshotError::Stale);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)
    }

    /// Incremental publication from the exact fully recovered boot-local
    /// record and its last observed canonical table generation. Any
    /// intervening native mutation, unexpected generation, ambiguous write
    /// or changed owner witness poisons the caller. No full-write fallback.
    #[cfg(test)]
    fn replace_delta(
        &self,
        expected: SnapshotWitness,
        old_record: &DurableRecord,
        old_generation: u64,
        record: &DurableRecord,
    ) -> Result<(SnapshotWitness, u64), SnapshotError> {
        self.replace_delta_anchored(expected, old_record, old_generation, record, None)
            .map(|(w, g, _, _)| (w, g))
    }

    fn parent_head(&self, h: Head, req: &mut Requests) -> Result<Option<Head>, SnapshotError> {
        let Some(d) = h.delta else { return Ok(None) };
        let (_, key, bytes) = self
            .read(Head::metadata_row(d.parent_revision)?, req)?
            .ok_or(SnapshotError::Missing)?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if key != Head::metadata_key(d.parent_revision) || digest != d.parent_head_digest {
            return Err(SnapshotError::Malformed);
        }
        let parent = Head::decode(&bytes)?;
        if parent.revision != d.parent_revision
            || parent.sequence >= h.sequence
            || parent.depth() + 1 != d.depth
        {
            return Err(SnapshotError::Malformed);
        }
        Ok(Some(parent))
    }

    fn verified_ancestor(
        &self,
        mut head: Head,
        anchor: Head,
        req: &mut Requests,
    ) -> Result<bool, SnapshotError> {
        for _ in 0..=MAX_DEPTH {
            if head == anchor {
                return Ok(true);
            }
            let Some(parent) = self.parent_head(head, req)? else {
                return Ok(false);
            };
            head = parent;
        }
        Err(SnapshotError::Malformed)
    }

    fn replace_delta_anchored(
        &self,
        expected: SnapshotWitness,
        old_record: &DurableRecord,
        old_generation: u64,
        record: &DurableRecord,
        anchor: Option<(Head, &DurableRecord)>,
    ) -> Result<(SnapshotWitness, u64, Head, bool), SnapshotError> {
        let old = Head::from_record(old_record)?;
        let mut next = Head::from_record(record)?;
        if next.revision <= old.revision
            || next.sequence <= old.sequence
            || old.revision != expected.revision
            || old.sequence != expected.sequence
            || old.digest != expected.record_digest
        {
            return Err(SnapshotError::Stale);
        }
        let mut req = Requests::new();
        let initial = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if initial.generation() != old_generation {
            return Err(SnapshotError::Stale);
        }
        let (version, parent) = self.head(&mut req)?.ok_or(SnapshotError::Missing)?;
        if parent.witness(version) != expected || parent.len != old.len {
            return Err(SnapshotError::Stale);
        }
        // A cached older checkpoint may replace several small deltas,
        // but only if it is an exact ancestor of the current authenticated head.
        // Selection occurs before any native mutation; an oversized proposed
        // squash does not retry a rejected native request.
        let mut selected = parent;
        let mut base = old_record;
        let mut squash = None;
        if let Some((candidate, value)) = anchor
            && candidate.revision < parent.revision
            && candidate.depth() < parent.depth()
        {
            let measured = Head::from_record(value)?;
            if measured.revision != candidate.revision
                || measured.sequence != candidate.sequence
                || measured.len != candidate.len
                || measured.digest != candidate.digest
                || !self.verified_ancestor(parent, candidate, &mut req)?
            {
                return Err(SnapshotError::Malformed);
            }
            if let Ok(delta) = crate::snapshot_delta::encode_delta(&value.payload, &record.payload)
            {
                selected = candidate;
                base = value;
                squash = Some(delta);
            }
        }
        let compacted = squash.is_some();
        let depth = selected
            .depth()
            .checked_add(1)
            .ok_or(SnapshotError::Limit)?;
        if depth > MAX_DEPTH {
            return Err(SnapshotError::Limit);
        }
        let patch = match squash {
            Some(delta) => delta,
            None => crate::snapshot_delta::encode_delta(&old_record.payload, &record.payload)
                .map_err(|_| SnapshotError::Limit)?,
        };
        // Even a skipped previous head is retained as rollback evidence.
        let parent_bytes = parent.encode();
        next.delta = Some(DeltaHead {
            parent_revision: selected.revision,
            parent_head_digest: Sha256::digest(selected.encode()).into(),
            patch_len: patch.len(),
            patch_digest: Sha256::digest(&patch).into(),
            depth,
        });
        next.row(next.chunks() - 1)?;
        let metadata_row = Head::metadata_row(parent.revision)?;
        let metadata_key = Head::metadata_key(parent.revision);
        let old_meta = self.read(metadata_row, &mut req)?;
        if old_meta
            .as_ref()
            .is_some_and(|(_, key, value)| key != &metadata_key || value != &parent_bytes)
        {
            return Err(SnapshotError::Malformed);
        }
        initial
            .verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        let mut generation = old_generation;
        let mut insert = |row, key: &str, value: &[u8]| -> Result<(), SnapshotError> {
            let got = self
                .session
                .insert(
                    req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                    row,
                    &[ScalarRef::Text(key), ScalarRef::Bytes(value)],
                )
                .map_err(|_| SnapshotError::WriteUnknown)?;
            if generation.checked_add(1) != Some(got) {
                return Err(SnapshotError::WriteUnknown);
            }
            generation = got;
            Ok(())
        };
        if old_meta.is_none() {
            insert(metadata_row, &metadata_key, &parent_bytes)?;
        }
        for (index, part) in patch.chunks(CHUNK).enumerate() {
            insert(next.row(index)?, &next.chunk_key(index), part)?;
        }
        let view = self
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if view.generation() != generation {
            return Err(SnapshotError::WriteUnknown);
        }
        let staged = self
            .read_stored(next, &view, &mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if staged != patch
            || crate::snapshot_delta::apply_delta(&base.payload, &staged)
                .map_err(|_| SnapshotError::WriteUnknown)?
                != record.payload
        {
            return Err(SnapshotError::WriteUnknown);
        }
        if self
            .head(&mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            != Some((version, parent))
        {
            return Err(SnapshotError::WriteUnknown);
        }
        view.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        let body = next.encode();
        let got = self
            .session
            .update(
                req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                1,
                version,
                &[ScalarRef::Text(HEAD), ScalarRef::Bytes(&body)],
            )
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if generation.checked_add(1) != Some(got) {
            return Err(SnapshotError::WriteUnknown);
        }
        let now = self
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if now.generation() != got {
            return Err(SnapshotError::WriteUnknown);
        }
        let (new_version, actual) = self
            .head(&mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            .ok_or(SnapshotError::WriteUnknown)?;
        if actual != next {
            return Err(SnapshotError::WriteUnknown);
        }
        now.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        Ok((next.witness(new_version), got, next, compacted))
    }

    fn publish(
        &self,
        expected: Option<SnapshotWitness>,
        record: &DurableRecord,
    ) -> Result<SnapshotWitness, SnapshotError> {
        let h = Head::from_record(record)?;
        let mut req = Requests::new();
        let previous = self.head(&mut req)?;
        match (expected, previous) {
            (None, None) => {
                let view = self
                    .session
                    .projection_snapshot(req.next()?)
                    .map_err(|_| SnapshotError::Unavailable)?;
                let page = view
                    .page(req.next()?, &[0], None, 1)
                    .map_err(|_| SnapshotError::Unavailable)?;
                if !page.rows.is_empty() || page.next_after.is_some() {
                    return Err(SnapshotError::Stale);
                }
                view.verify_current(req.next()?)
                    .map_err(|_| SnapshotError::Unavailable)?;
            }
            (Some(pin), Some((version, current)))
                if current.witness(version) == pin
                    && h.revision > current.revision
                    && h.sequence > current.sequence =>
            {
                self.recover(pin)?;
            }
            _ => return Err(SnapshotError::Stale),
        }
        // Validate the highest row in the bounded range before mutating.
        h.row(h.chunks() - 1)?;
        for (i, part) in record.payload.chunks(CHUNK).enumerate() {
            let key = h.chunk_key(i);
            self.session
                .insert(
                    req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                    h.row(i)?,
                    &[ScalarRef::Text(&key), ScalarRef::Bytes(part)],
                )
                .map_err(|_| SnapshotError::WriteUnknown)?;
        }
        if self
            .read_chunks(h, &mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            != record.payload
        {
            return Err(SnapshotError::WriteUnknown);
        }
        let body = h.encode();
        let values = [ScalarRef::Text(HEAD), ScalarRef::Bytes(&body)];
        match previous {
            None => self.session.insert(
                req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                1,
                &values,
            ),
            Some((version, _)) => self.session.update(
                req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                1,
                version,
                &values,
            ),
        }
        .map_err(|_| SnapshotError::WriteUnknown)?;
        let (version, actual) = self
            .head(&mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            .ok_or(SnapshotError::WriteUnknown)?;
        if actual != h {
            return Err(SnapshotError::WriteUnknown);
        }
        let witness = h.witness(version);
        if self
            .recover(witness)
            .map_err(|_| SnapshotError::WriteUnknown)?
            != *record
        {
            return Err(SnapshotError::WriteUnknown);
        }
        Ok(witness)
    }
}

/// Bridge the existing platform DurableStore and publisher-bound witness
/// contracts to the canonical engine. The witness provider must be independent
/// current authenticated custody; an in-memory or same-rollback-domain
/// witness is not production anti-rollback protection.
pub struct NativeRuntimeDurable<W: zh_platform::durable::SsdbWitnessPublisher + Send> {
    native: NativeSnapshot,
    authority: W,
    publisher: String,
    enrollment_generation: u64,
    current: SnapshotWitness,
    cached: DurableRecord,
    placement_generation: u64,
    anchor: Head,
    anchor_record: DurableRecord,
    steps_since_anchor: u8,
    cold_read_pace: Option<ColdReadPace>,
    poisoned: bool,
}

fn client_failure_category(error: libssdb::client::Error) -> &'static str {
    use libssdb::client::Error;
    match error {
        Error::Connect(e) | Error::Exchange(e) => match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "transport_timeout",
            _ => "transport_failure",
        },
        Error::Busy => "listener_busy",
        Error::Rejected => "authority_or_budget_refusal",
        Error::Protocol => "protocol",
        Error::Peer => "peer",
        Error::Profile => "profile",
        Error::Request => "request",
        Error::Clock => "clock",
        Error::Config => "configuration",
    }
}

fn durable_error(error: SnapshotError) -> zh_platform::durable::DurableError {
    use zh_platform::durable::DurableError as D;
    match error {
        SnapshotError::Scope => D::WitnessRejected,
        SnapshotError::Missing => D::Missing,
        SnapshotError::Stale => D::RolledBack,
        SnapshotError::Malformed => D::Tampered,
        SnapshotError::Limit => D::LimitReached,
        SnapshotError::Unavailable | SnapshotError::WriteUnknown => D::Io,
    }
}

impl<W: zh_platform::durable::SsdbWitnessPublisher + Send> NativeRuntimeDurable<W> {
    /// Existing state only. Even an empty authenticated native table is not
    /// accepted as a recovered platform identity.
    pub fn open(
        native: NativeSnapshot,
        authority: W,
        publisher: String,
        enrollment_generation: u64,
    ) -> Result<Self, zh_platform::durable::DurableError> {
        Self::open_inner(native, authority, publisher, enrollment_generation, None)
    }
    fn open_inner(
        native: NativeSnapshot,
        authority: W,
        publisher: String,
        enrollment_generation: u64,
        cold_read_pace: Option<ColdReadPace>,
    ) -> Result<Self, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if publisher.is_empty() || enrollment_generation == 0 {
            return Err(D::WitnessRejected);
        }
        let independent = authority.read_witness()?.ok_or(D::Missing)?;
        if independent.publisher != publisher || independent.generation != enrollment_generation {
            return Err(D::WitnessRejected);
        }
        let (version, head) = native
            .head(&mut Requests::cold(cold_read_pace.clone()))
            .map_err(durable_error)?
            .ok_or(D::Missing)?;
        let current = head.witness(version);
        if independent.sequence != current.sequence || independent.digest != current.record_digest {
            return Err(D::RolledBack);
        }
        let (cached, placement_generation) = native
            .recover_cold_observed(current, cold_read_pace.clone())
            .map_err(durable_error)?;
        if authority.read_witness()?.as_ref() != Some(&independent) {
            return Err(D::WitnessRejected);
        }
        let anchor_record = cached.clone();
        Ok(Self {
            native,
            authority,
            publisher,
            enrollment_generation,
            current,
            cached,
            placement_generation,
            anchor: head,
            anchor_record,
            steps_since_anchor: 0,
            cold_read_pace,
            poisoned: false,
        })
    }
    fn expected(&self) -> zh_platform::durable::PublisherBoundWitness {
        zh_platform::durable::PublisherBoundWitness {
            publisher: self.publisher.clone(),
            sequence: self.current.sequence,
            generation: self.enrollment_generation,
            digest: self.current.record_digest,
        }
    }
    fn verify_witness(&self) -> Result<(), zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if self.poisoned {
            return Err(D::WitnessRejected);
        }
        if self.authority.read_witness()?.as_ref() != Some(&self.expected()) {
            return Err(D::WitnessRejected);
        }
        Ok(())
    }
}
impl<W: zh_platform::durable::SsdbWitnessPublisher + Send> zh_platform::durable::DurableStore
    for NativeRuntimeDurable<W>
{
    fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        self.verify_witness()?;
        if key != KEY || revision <= self.current.revision {
            return Err(D::RolledBack);
        }
        let sequence = self
            .current
            .sequence
            .checked_add(1)
            .ok_or(D::LimitReached)?;
        let record = DurableRecord {
            key: KEY.into(),
            revision,
            sequence,
            payload: payload.to_vec(),
            digest: record_digest(revision, sequence, payload),
        };
        // Once a native publication is attempted, an unknown outcome or an
        // unavailable independent witness is sticky. Never automatically issue
        // another write or treat the native head as its own authority.
        let anchor = (self.steps_since_anchor >= 7).then_some((self.anchor, &self.anchor_record));
        let (next, placement_generation, next_head, compacted) =
            match self.native.replace_delta_anchored(
                self.current,
                &self.cached,
                self.placement_generation,
                &record,
                anchor,
            ) {
                Ok(next) => next,
                Err(e) => {
                    self.poisoned = true;
                    return Err(durable_error(e));
                }
            };
        self.current = next;
        let publication = self.expected();
        if self.authority.publish_witness(&publication).is_err() {
            self.poisoned = true;
            return Err(D::WitnessRejected);
        }
        if self.verify_witness().is_err()
            || self.native.verify_generation(placement_generation).is_err()
        {
            self.poisoned = true;
            return Err(D::WitnessRejected);
        }
        self.cached = record.clone();
        self.placement_generation = placement_generation;
        if compacted {
            self.steps_since_anchor = 0;
        } else if self.steps_since_anchor >= 7 {
            // A large delta did not fit the retained anchor. Advance only to
            // the authenticated, published current head; never rewrite data.
            self.anchor = next_head;
            self.anchor_record = record.clone();
            self.steps_since_anchor = 0;
        } else {
            self.steps_since_anchor = self.steps_since_anchor.saturating_add(1);
        }
        Ok(record)
    }
    fn get(&self, key: &str) -> Result<Option<DurableRecord>, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if key != KEY {
            return Err(D::Missing);
        }
        self.verify_witness()?;
        let (record, generation) = self
            .native
            .recover_cold_observed(self.current, self.cold_read_pace.clone())
            .map_err(durable_error)?;
        if generation != self.placement_generation || record != self.cached {
            return Err(D::RolledBack);
        }
        self.verify_witness()?;
        Ok(Some(record))
    }
    fn checkpoint(&mut self) -> Result<u64, zh_platform::durable::DurableError> {
        self.verify_witness()?;
        Ok(self.current.sequence)
    }
    fn sequence(&self) -> u64 {
        self.current.sequence
    }
    fn floor(&self) -> u64 {
        self.current.sequence
    }
}

/// Explicit offline import of the exact pre-existing independently witnessed
/// record. The reserved base range is independent of the logical revision.
/// No live runtime is opened and a partial import never publishes a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportProgress {
    Observed { chunks: usize },
    Staged { chunks: usize },
    Ready,
}
enum ImportPhase {
    Observe,
    Stage,
    Ready,
    Poisoned,
}
pub struct InitialImport<'a> {
    native: &'a NativeSnapshot,
    authority: &'a NativeWitnessStore,
    record: &'a DurableRecord,
    expected: zh_platform::durable::PublisherBoundWitness,
    head: Head,
    generation: u64,
    schema_revision: u64,
    index: usize,
    phase: ImportPhase,
}
impl NativeSnapshot {
    /// Use only a dedicated offline target and an existing, independently
    /// qualified source witness. After an unknown mutation the previous
    /// importer must be closed before a new explicit observation can begin.
    pub fn begin_initial_import<'a>(
        &'a self,
        authority: &'a NativeWitnessStore,
        record: &'a DurableRecord,
        expected: zh_platform::durable::PublisherBoundWitness,
    ) -> Result<InitialImport<'a>, SnapshotError> {
        use zh_platform::durable::SsdbWitnessPublisher;
        let data = self.session.endpoint();
        let witness = authority.cell.session.endpoint();
        if data.building != witness.building
            || data.flat == witness.flat
            || data.principal == witness.principal
            || authority.publisher != expected.publisher
            || authority.generation != expected.generation
        {
            return Err(SnapshotError::Scope);
        }
        ensure_initial_import_capacity(record.payload.len())?;
        let mut head = Head::from_record(record)?;
        head.migrated_base = true;
        if expected.publisher.is_empty()
            || expected.generation == 0
            || expected.sequence != record.sequence
            || expected.digest != record.digest
            || authority
                .read_witness()
                .map_err(|_| SnapshotError::Scope)?
                .as_ref()
                != Some(&expected)
        {
            return Err(SnapshotError::Scope);
        }
        let mut req = Requests::new();
        let view = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if self.head(&mut req)?.is_some() {
            return Err(SnapshotError::Stale);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        Ok(InitialImport {
            native: self,
            authority,
            record,
            expected,
            head,
            generation: view.generation(),
            schema_revision: view.schema_revision(),
            index: 0,
            phase: ImportPhase::Observe,
        })
    }
}
impl InitialImport<'_> {
    fn verify_source(&self) -> Result<(), SnapshotError> {
        use zh_platform::durable::SsdbWitnessPublisher;
        if self
            .authority
            .read_witness()
            .map_err(|_| SnapshotError::Scope)?
            .as_ref()
            != Some(&self.expected)
        {
            return Err(SnapshotError::Scope);
        }
        Ok(())
    }
    fn check_values(
        &self,
        index: usize,
        row: u64,
        version: u64,
        values: &[Scalar],
    ) -> Result<(), SnapshotError> {
        if index >= self.head.chunks() || version == 0 || row != self.head.row(index)? {
            return Err(SnapshotError::Malformed);
        }
        let [Scalar::Text(key), Scalar::Bytes(bytes)] = values else {
            return Err(SnapshotError::Malformed);
        };
        let begin = index * CHUNK;
        let end = (begin + CHUNK).min(self.record.payload.len());
        if key != &self.head.chunk_key(index) || bytes != &self.record.payload[begin..end] {
            return Err(SnapshotError::Malformed);
        }
        Ok(())
    }
    fn max_rows(&self) -> usize {
        let ep = self.native.session.endpoint();
        ((ep.output_bytes as usize).saturating_sub(64) / (CHUNK + 256))
            .max(1)
            .min(ep.records as usize)
            .min(8)
    }
    pub fn verified_chunks(&self) -> usize {
        self.index
    }

    /// One bounded observation or staging step. Any refusal is sticky for
    /// this importer. The caller must not automatically repeat a failed step.
    pub fn advance(&mut self) -> Result<ImportProgress, SnapshotError> {
        let result = self.advance_inner();
        if result.is_err() {
            self.phase = ImportPhase::Poisoned;
        }
        result
    }
    fn advance_inner(&mut self) -> Result<ImportProgress, SnapshotError> {
        self.verify_source()?;
        let mut req = Requests::new();
        let view = self
            .native
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if view.generation() != self.generation || view.schema_revision() != self.schema_revision {
            return Err(SnapshotError::Stale);
        }
        let max = self.max_rows();
        if max == 0 {
            return Err(SnapshotError::Limit);
        }
        match self.phase {
            ImportPhase::Poisoned => Err(SnapshotError::WriteUnknown),
            ImportPhase::Ready => Ok(ImportProgress::Ready),
            ImportPhase::Observe => {
                let after = if self.index == 0 {
                    None
                } else {
                    Some(self.head.row(self.index - 1)?)
                };
                let page = view
                    .page(req.next()?, &[0, 1], after, max as u8)
                    .map_err(|_| SnapshotError::Unavailable)?;
                for row in &page.rows {
                    self.check_values(self.index, row.row, row.version, &row.values)?;
                    self.index += 1;
                }
                if let Some(next) = page.next_after {
                    if page.rows.is_empty()
                        || self.index > self.head.chunks()
                        || next != self.head.row(self.index - 1)?
                    {
                        return Err(SnapshotError::Malformed);
                    }
                } else {
                    self.phase = if self.index == self.head.chunks() {
                        ImportPhase::Ready
                    } else {
                        ImportPhase::Stage
                    };
                }
                view.verify_current(req.next()?)
                    .map_err(|_| SnapshotError::Stale)?;
                self.verify_source()?;
                Ok(if matches!(self.phase, ImportPhase::Ready) {
                    ImportProgress::Ready
                } else {
                    ImportProgress::Observed { chunks: self.index }
                })
            }
            ImportPhase::Stage => {
                view.verify_current(req.next()?)
                    .map_err(|_| SnapshotError::Stale)?;
                let start = self.index;
                let end = (start + max).min(self.head.chunks());
                let mut generation = self.generation;
                for i in start..end {
                    let a = i * CHUNK;
                    let b = (a + CHUNK).min(self.record.payload.len());
                    self.verify_source()
                        .map_err(|_| SnapshotError::WriteUnknown)?;
                    let got = self
                        .native
                        .session
                        .insert(
                            req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                            self.head.row(i)?,
                            &[
                                ScalarRef::Text(&self.head.chunk_key(i)),
                                ScalarRef::Bytes(&self.record.payload[a..b]),
                            ],
                        )
                        .map_err(|_| SnapshotError::WriteUnknown)?;
                    if generation.checked_add(1) != Some(got) {
                        return Err(SnapshotError::WriteUnknown);
                    }
                    generation = got;
                }
                let view = self
                    .native
                    .session
                    .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
                    .map_err(|_| SnapshotError::WriteUnknown)?;
                if view.generation() != generation || view.schema_revision() != self.schema_revision
                {
                    return Err(SnapshotError::WriteUnknown);
                }
                let after = if start == 0 {
                    None
                } else {
                    Some(self.head.row(start - 1)?)
                };
                let page = view
                    .page(
                        req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                        &[0, 1],
                        after,
                        max as u8,
                    )
                    .map_err(|_| SnapshotError::WriteUnknown)?;
                if page.rows.len() != end - start {
                    return Err(SnapshotError::WriteUnknown);
                }
                // The canonical signed projection contract emits a cursor
                // whenever the physical page is full, even at exact EOF.
                if let Some(after) = page.next_after {
                    if after != self.head.row(end - 1)? {
                        return Err(SnapshotError::WriteUnknown);
                    }
                    let tail = view
                        .page(
                            req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                            &[0, 1],
                            Some(after),
                            1,
                        )
                        .map_err(|_| SnapshotError::WriteUnknown)?;
                    if !tail.rows.is_empty() || tail.next_after.is_some() {
                        return Err(SnapshotError::WriteUnknown);
                    }
                }
                for (i, row) in (start..end).zip(&page.rows) {
                    self.check_values(i, row.row, row.version, &row.values)
                        .map_err(|_| SnapshotError::WriteUnknown)?;
                }
                view.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
                    .map_err(|_| SnapshotError::WriteUnknown)?;
                self.verify_source()
                    .map_err(|_| SnapshotError::WriteUnknown)?;
                self.generation = generation;
                self.index = end;
                if end == self.head.chunks() {
                    self.phase = ImportPhase::Ready;
                    Ok(ImportProgress::Ready)
                } else {
                    Ok(ImportProgress::Staged { chunks: end })
                }
            }
        }
    }
    /// Publish only a fully verified source after a separate explicit finish.
    /// The independent existing witness remains unchanged.
    pub fn finish(self) -> Result<SnapshotWitness, SnapshotError> {
        if !matches!(self.phase, ImportPhase::Ready) || self.index != self.head.chunks() {
            return Err(SnapshotError::Missing);
        }
        self.verify_source()?;
        let mut req = Requests::new();
        let view = self
            .native
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if view.generation() != self.generation
            || view.schema_revision() != self.schema_revision
            || self.native.head(&mut req)?.is_some()
        {
            return Err(SnapshotError::Stale);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        self.verify_source()?;
        let body = self.head.encode();
        let got = self
            .native
            .session
            .insert(
                req.next()?,
                1,
                &[ScalarRef::Text(HEAD), ScalarRef::Bytes(&body)],
            )
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if self.generation.checked_add(1) != Some(got) {
            return Err(SnapshotError::WriteUnknown);
        }
        let now = self
            .native
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if now.generation() != got || now.schema_revision() != self.schema_revision {
            return Err(SnapshotError::WriteUnknown);
        }
        let (version, head) = self
            .native
            .head(&mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            .ok_or(SnapshotError::WriteUnknown)?;
        if head != self.head {
            return Err(SnapshotError::WriteUnknown);
        }
        now.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.verify_source()
            .map_err(|_| SnapshotError::WriteUnknown)?;
        Ok(head.witness(version))
    }
}

/// Real native publisher-bound witness in a separately enrolled authority
/// Rack of the same canonical GRID engine. It is independent of per-app Rack
/// restore, not a hardware or whole-engine anti-rollback anchor.
pub struct NativeWitnessStore {
    cell: NativeSnapshot,
    publisher: String,
    generation: u64,
}
const WITNESS_MAGIC: &[u8; 8] = b"ZHNWIT01";
const WITNESS_ROW: &str = "@zh-runtime-witness/v1";

impl NativeWitnessStore {
    pub fn new(
        session: Session,
        expected: &Endpoint,
        publisher: String,
        generation: u64,
    ) -> Result<Self, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if publisher.is_empty()
            || publisher.len() > 128
            || generation == 0
            || !publisher
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(D::WitnessRejected);
        }
        Ok(Self {
            cell: NativeSnapshot::new(session, expected).map_err(durable_error)?,
            publisher,
            generation,
        })
    }
    fn encode(
        &self,
        w: &zh_platform::durable::PublisherBoundWitness,
    ) -> Result<Vec<u8>, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if w.publisher != self.publisher || w.generation != self.generation || w.sequence == 0 {
            return Err(D::WitnessRejected);
        }
        let mut b = Vec::new();
        b.extend_from_slice(WITNESS_MAGIC);
        b.extend_from_slice(&(self.publisher.len() as u16).to_be_bytes());
        b.extend_from_slice(self.publisher.as_bytes());
        b.extend_from_slice(&w.sequence.to_be_bytes());
        b.extend_from_slice(&w.generation.to_be_bytes());
        b.extend_from_slice(&w.digest);
        Ok(b)
    }
    fn observe(
        &self,
        req: &mut Requests,
    ) -> Result<
        Option<(u64, zh_platform::durable::PublisherBoundWitness)>,
        zh_platform::durable::DurableError,
    > {
        self.observe_with_client_failure(req, &mut None)
    }
    fn observe_with_client_failure(
        &self,
        req: &mut Requests,
        failure: &mut Option<&'static str>,
    ) -> Result<
        Option<(u64, zh_platform::durable::PublisherBoundWitness)>,
        zh_platform::durable::DurableError,
    > {
        use zh_platform::durable::{DurableError as D, PublisherBoundWitness};
        let Some((version, key, b)) = self
            .cell
            .read_with_client_failure(1, req, failure)
            .map_err(durable_error)?
        else {
            return Ok(None);
        };
        let prefix = 10 + self.publisher.len();
        if key != WITNESS_ROW
            || b.len() != prefix + 48
            || &b[..8] != WITNESS_MAGIC
            || u16::from_be_bytes(b[8..10].try_into().expect("validated witness length")) as usize
                != self.publisher.len()
            || &b[10..prefix] != self.publisher.as_bytes()
        {
            return Err(D::Tampered);
        }
        let w = PublisherBoundWitness {
            publisher: self.publisher.clone(),
            sequence: u64::from_be_bytes(
                b[prefix..prefix + 8]
                    .try_into()
                    .expect("validated witness length"),
            ),
            generation: u64::from_be_bytes(
                b[prefix + 8..prefix + 16]
                    .try_into()
                    .expect("validated witness length"),
            ),
            digest: b[prefix + 16..]
                .try_into()
                .expect("validated witness length"),
        };
        if self.encode(&w)? != b {
            return Err(D::Tampered);
        }
        Ok(Some((version, w)))
    }
    /// Explicit owner enrollment only; no automatic witness creation after
    /// a missing or failed recovery read.
    pub fn initialize(
        &mut self,
        w: &zh_platform::durable::PublisherBoundWitness,
    ) -> Result<(), zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        let mut req = Requests::new();
        if self.observe(&mut req)?.is_some() {
            return Err(D::WitnessRejected);
        }
        let view = self
            .cell
            .session
            .projection_snapshot(req.next().map_err(durable_error)?)
            .map_err(|_| D::Io)?;
        let page = view
            .page(req.next().map_err(durable_error)?, &[0], None, 1)
            .map_err(|_| D::Io)?;
        if !page.rows.is_empty() || page.next_after.is_some() {
            return Err(D::WitnessRejected);
        }
        view.verify_current(req.next().map_err(durable_error)?)
            .map_err(|_| D::Io)?;
        let bytes = self.encode(w)?;
        self.cell
            .session
            .insert(
                req.next().map_err(durable_error)?,
                1,
                &[ScalarRef::Text(WITNESS_ROW), ScalarRef::Bytes(&bytes)],
            )
            .map_err(|_| D::WitnessRejected)?;
        if self.observe(&mut req)?.map(|(_, v)| v).as_ref() != Some(w) {
            return Err(D::WitnessRejected);
        }
        Ok(())
    }
}
impl zh_platform::durable::SsdbWitnessPublisher for NativeWitnessStore {
    fn publish_witness(
        &mut self,
        w: &zh_platform::durable::PublisherBoundWitness,
    ) -> Result<(), zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        let bytes = self.encode(w)?;
        let mut req = Requests::new();
        let (version, current) = self.observe(&mut req)?.ok_or(D::Missing)?;
        if w.sequence <= current.sequence {
            return Err(D::WitnessRejected);
        }
        self.cell
            .session
            .update(
                req.next().map_err(durable_error)?,
                1,
                version,
                &[ScalarRef::Text(WITNESS_ROW), ScalarRef::Bytes(&bytes)],
            )
            .map_err(|_| D::WitnessRejected)?;
        if self.observe(&mut req)?.map(|(_, v)| v).as_ref() != Some(w) {
            return Err(D::WitnessRejected);
        }
        Ok(())
    }
    fn read_witness(
        &self,
    ) -> Result<
        Option<zh_platform::durable::PublisherBoundWitness>,
        zh_platform::durable::DurableError,
    > {
        Ok(self.observe(&mut Requests::new())?.map(|(_, w)| w))
    }
}
impl NativeRuntimeDurable<NativeWitnessStore> {
    pub fn open_paired(
        native: NativeSnapshot,
        authority: NativeWitnessStore,
        publisher: String,
        generation: u64,
    ) -> Result<Self, zh_platform::durable::DurableError> {
        Self::open_paired_with_cold_read_pace(native, authority, publisher, generation, None)
    }
    pub fn open_paired_with_cold_read_pace(
        native: NativeSnapshot,
        authority: NativeWitnessStore,
        publisher: String,
        generation: u64,
        pace: Option<ColdReadPace>,
    ) -> Result<Self, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        let data = native.session.endpoint();
        let witness = authority.cell.session.endpoint();
        if data.building != witness.building
            || data.flat == witness.flat
            || data.principal == witness.principal
            || authority.publisher != publisher
            || authority.generation != generation
        {
            return Err(D::WitnessRejected);
        }
        Self::open_inner(native, authority, publisher, generation, pace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::{fs::DirBuilderExt, net::UnixStream},
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    use zh_platform::durable::{DurableStore, MemoryDurableStore};

    #[test]
    fn native_head_uses_existing_durable_digest_and_bounds() {
        let mut memory = MemoryDurableStore::default();
        let record = memory.put(KEY, 1, &[1; CHUNK + 1]).unwrap();
        let head = Head::from_record(&record).unwrap();
        assert_eq!(Head::decode(&head.encode()), Ok(head));
        assert_eq!(head.chunks(), 2);
        assert_ne!(head.row(0), head.row(1));
        let mut wrong = record.clone();
        wrong.digest = [0; 32];
        assert_eq!(Head::from_record(&wrong), Err(SnapshotError::Malformed));
    }

    struct Lab {
        root: PathBuf,
        child: Option<Child>,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn cli(bin: &Path, args: &[&str]) {
        let result = Command::new(bin).args(args).output().unwrap();
        assert!(
            result.status.success(),
            "synthetic GRID CLI refused: {}",
            result.status
        );
    }
    fn start(lab: &mut Lab, bin: &Path, db: &Path, socket: &Path) {
        lab.child = Some(
            Command::new(bin)
                .args(["serve", db.to_str().unwrap()])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(lab.root.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(lab.child.as_mut().unwrap().try_wait().unwrap().is_none());
            if UnixStream::connect(socket).is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "disposable engine socket unavailable"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    #[ignore = "large exact synthetic segmented GRID test; explicit operator pacing and disposable storage required"]
    fn actual_segmented_full_size_native_scale() {
        use super::segmented::{Progress, SEGMENT_BYTES, SegmentedImport, recover};
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let size: usize = std::env::var("ARCUM_SEGMENTED_SCALE_BYTES")
            .unwrap()
            .parse()
            .unwrap();
        assert!(size > SEGMENT_BYTES && size <= 20_635_145);
        let names = (0..size.div_ceil(SEGMENT_BYTES))
            .map(|i| format!("segment{i}"))
            .collect::<Vec<_>>();
        let root = std::env::temp_dir().join(format!("zhs-segmented-scale-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [("witness", "current"), ("manifest", "snapshot")]
            .into_iter()
            .chain(names.iter().map(|name| (name.as_str(), "snapshot")))
        {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let bind = |app: &str, table: &str| {
            Session::open(db.join("apps").join(app).join("connection"))
                .unwrap()
                .bind(table)
                .unwrap()
        };
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let seps = names
            .iter()
            .map(|name| bind(name, "snapshot").endpoint().clone())
            .collect::<Vec<_>>();
        start(&mut lab, &bin, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for ep in std::iter::once(&pep).chain(seps.iter()) {
            while UnixStream::connect(&ep.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let payload = (0..size)
            .map(|n| (n.wrapping_mul(67).wrapping_add(n / 251) % 256) as u8)
            .collect::<Vec<_>>();
        let record = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.scale".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            expected.generation,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        let racks = names
            .iter()
            .zip(&seps)
            .map(|(name, ep)| NativeSnapshot::new(bind(name, "snapshot"), ep).unwrap())
            .collect::<Vec<_>>();
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        let mut recent = std::collections::VecDeque::<Instant>::new();
        let window = Duration::from_secs(61);
        let mut completed = 0;
        let mut ready = false;
        println!(
            "SEGMENTED_SCALE_START payload_bytes={size} racks={} original_wake_maximum=100",
            racks.len()
        );
        for _ in 0..4096 {
            loop {
                let now = Instant::now();
                while recent
                    .front()
                    .is_some_and(|x| now.duration_since(*x) >= window)
                {
                    recent.pop_front();
                }
                if recent.len() < 4 {
                    recent.push_back(now);
                    break;
                }
                std::thread::sleep(
                    window.saturating_sub(now.duration_since(*recent.front().unwrap())),
                );
            }
            let progress = import.advance().unwrap_or_else(|error| {
                eprintln!("SEGMENTED_SCALE_FAILURE {error:?} {:?}",import.failure_context());
                // Synthetic lab only. Record aggregate ciphertext file counts
                // and sizes, never contents or key paths; release the fixture
                // normally after capturing the exact unknown-operation context.
                for name in ["witness", "manifest"].into_iter().chain(names.iter().map(String::as_str)) {
                    let app = db.join("apps").join(name);
                    for kind in ["flat","ledger"] {
                        let (files,bytes) = fs::read_dir(app.join(kind)).unwrap()
                            .filter_map(Result::ok)
                            .filter_map(|entry| entry.metadata().ok())
                            .filter(|meta|meta.is_file())
                            .fold((0usize,0u64),|(f,b),meta|(f+1,b+meta.len()));
                        eprintln!("SEGMENTED_SCALE_RACK_METRIC fixture_rack={name} kind={kind} files={files} bytes={bytes}");
                    }
                }
                panic!("full-size qualification refused; explicit reconciliation required");
            });
            match progress {
                Progress::SegmentComplete => {
                    completed += 1;
                    println!(
                        "SEGMENTED_SCALE_SEGMENT_COMPLETE {completed}/{}",
                        racks.len()
                    );
                }
                Progress::Ready => {
                    ready = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(ready);
        assert!(publication.read(1, &mut Requests::new()).unwrap().is_none());
        std::thread::sleep(Duration::from_secs(61));
        let pin = import.finish().unwrap();
        let pace = ColdReadPace::new(40, 61).unwrap();
        assert_eq!(
            recover(&authority, &publication, &racks, &expected, pin, Some(pace)).unwrap(),
            record
        );
        println!(
            "SEGMENTED_SCALE_PASS payload_bytes={size} racks={} exact witness and manifest; no publication before final, native readback verified",
            racks.len()
        );
    }

    #[test]
    fn fresh_audit_budget_proves_single_ledger_insufficient_without_mutation() {
        use super::segmented::minimum_fresh_audit_budget;
        let budget = minimum_fresh_audit_budget(20_635_145).unwrap();
        assert_eq!(budget.segments, 5);
        assert_eq!(budget.chunks, 2519);
        assert_eq!(budget.minimum_stage_steps, 423);
        assert_eq!(budget.minimum_witness_reads, 3379);
        assert_eq!(budget.minimum_audit_events, 13516);
        assert_eq!(budget.minimum_fresh_ledgers, 2);
        assert_eq!(
            minimum_fresh_audit_budget(CHUNK * 2 + 19)
                .unwrap()
                .minimum_audit_events,
            44
        );
        assert!(minimum_fresh_audit_budget(0).is_err());
        assert!(minimum_fresh_audit_budget(MAX_PAYLOAD_BYTES + 1).is_err());
    }

    #[test]
    #[ignore = "requires exact qualified canonical GRID CLI; disposable offline segmented lab only"]
    fn actual_segmented_native_restart_resume_and_generation_refusal() {
        use super::segmented::{Progress, SegmentedImport, recover};
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-segmented-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
        ] {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let bind = |app: &str, table: &str| {
            Session::open(db.join("apps").join(app).join("connection"))
                .unwrap()
                .bind(table)
                .unwrap()
        };
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        let open = || {
            (
                NativeWitnessStore::new(
                    bind("witness", "current"),
                    &wep,
                    "lab.segmented.operator".into(),
                    7,
                )
                .unwrap(),
                NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap(),
                vec![NativeSnapshot::new(bind("segment", "snapshot"), &sep).unwrap()],
            )
        };
        let await_other = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for ep in [&pep, &sep] {
                while UnixStream::connect(&ep.socket).is_err() {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        start(&mut lab, &bin, &db, &wep.socket);
        await_other();
        let payload = (0..CHUNK * 9 + 17)
            .map(|n| (n % 251) as u8)
            .collect::<Vec<_>>();
        let record = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.operator".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let (mut authority, publication, racks) = open();
        authority.initialize(&expected).unwrap();
        assert!(
            SegmentedImport::begin(&authority, &publication, &[], &record, expected.clone())
                .is_err()
        );
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        assert_eq!(import.advance(), Ok(Progress::Observed));
        assert_eq!(import.advance(), Ok(Progress::Staged));
        assert!(publication.read(1, &mut Requests::new()).unwrap().is_none());
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        let first = import.advance().unwrap_err();
        let diagnostic = import.failure_context().unwrap();
        assert_eq!(diagnostic.error, first);
        assert_eq!(diagnostic.segment_index, 0);
        assert_eq!(diagnostic.operation, "witness_before_step");
        assert_eq!(diagnostic.client_failure, Some("transport_failure"));
        assert_eq!(import.advance(), Err(SnapshotError::WriteUnknown));
        assert_eq!(import.failure_context(), Some(diagnostic));
        drop(import);
        drop(racks);
        drop(publication);
        drop(authority);
        start(&mut lab, &bin, &db, &wep.socket);
        await_other();
        std::thread::sleep(Duration::from_secs(61));
        let (authority, publication, racks) = open();
        let mut resumed =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        for _ in 0..16 {
            if resumed.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let pin = resumed.finish().unwrap();
        assert_eq!(
            recover(&authority, &publication, &racks, &expected, pin, None).unwrap(),
            record
        );
        assert!(recover(&authority, &publication, &racks, &expected, [0; 32], None).is_err());
        assert!(
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .is_err()
        );
        racks[0]
            .session
            .insert(
                Requests::new().next().unwrap(),
                999,
                &[ScalarRef::Text("@unexpected"), ScalarRef::Bytes(b"changed")],
            )
            .unwrap();
        assert!(recover(&authority, &publication, &racks, &expected, pin, None).is_err());
        println!(
            "NATIVE-SEGMENTED-PASS actual three Rack import, no premature publication, SIGKILL resume, exact record, wrong pin and changed generation refused"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires exact canonical witnessed migration engine, independent synthetic recorder fixture, and actual segmented CLI"]
    fn actual_segmented_operator_witness_rollover_before_publication() {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use zh_platform::durable::{FileDurableStore, PublisherBoundWitness};
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").unwrap());
        let operator = PathBuf::from(std::env::var_os("ARCUM_SEGMENTED_BIN").unwrap());
        let recorder = PathBuf::from(std::env::var_os("ARCUM_LAB_RECORDER_BIN").unwrap());
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        for (p, key) in [
            (&engine, "ARCUM_SSDB_SHA256"),
            (&operator, "ARCUM_SEGMENTED_BIN_SHA256"),
            (&recorder, "ARCUM_LAB_RECORDER_SHA256"),
        ] {
            assert_eq!(hashes(p), std::env::var(key).unwrap());
        }
        let root = PathBuf::from(format!(
            "/var/tmp/zhs-witnessed-rollover-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("fixture-only"))
            .unwrap()
            .write_all(b"zero-horizon disposable synthetic witness fixture v1\n")
            .unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&engine, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
        ] {
            cli(
                &engine,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let descriptor = |app: &str| db.join("apps").join(app).join("connection");
        let bind =
            |app: &str, table: &str| Session::open(descriptor(app)).unwrap().bind(table).unwrap();
        let await_socket = |socket: &Path, lab: &mut Lab| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while UnixStream::connect(socket).is_err() {
                assert!(
                    lab.child.as_mut().unwrap().try_wait().unwrap().is_none()
                        && Instant::now() < deadline,
                    "synthetic native listener unavailable"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let stop = |lab: &mut Lab| {
            cli(&engine, &["stop", dbs]);
            let mut child = lab.child.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("synthetic native engine failed to stop");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let run = |args: &[&str]| Command::new(&engine).args(args).output().unwrap();
        let run_ok = |args: &[&str]| {
            let out = run(args);
            assert!(
                out.status.success(),
                "native migration step refused: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        let field = |text: &str, key: &str| {
            text.split_whitespace()
                .find_map(|w| w.strip_prefix(key))
                .unwrap()
                .to_owned()
        };
        let call_recorder = |mode: &str, slot: &str, source: &str, migration: &str, pin: &str| {
            let out = Command::new(&recorder)
                .args(["synthetic_recorder_step", "--ignored", "--nocapture"])
                .env("ARCUM_LAB_RECORDER_ROOT", &root)
                .env("ARCUM_LAB_RECORDER_MODE", mode)
                .env("ARCUM_LAB_RECORDER_SLOT", slot)
                .env("ARCUM_LAB_SOURCE", source)
                .env("ARCUM_LAB_MIGRATION", migration)
                .env("ARCUM_LAB_PLAN_PIN", pin)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "independent synthetic RECORDER refused"
            );
            let out = String::from_utf8(out.stdout).unwrap();
            assert!(out.contains("SYNTHETIC_RECORDER_OK"));
            (field(&out, "signer="), field(&out, "public="))
        };
        let wep = bind("witness", "current").endpoint().clone();
        start(&mut lab, &engine, &db, &wep.socket);
        await_socket(&bind("manifest", "snapshot").endpoint().socket, &mut lab);
        await_socket(&bind("segment", "snapshot").endpoint().socket, &mut lab);
        let backup = root.join("checkpoint");
        fs::DirBuilder::new().mode(0o700).create(&backup).unwrap();
        let mut local = FileDurableStore::open(&backup).unwrap();
        let payload = (0..CHUNK * 2 + 19)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let record = local.put(KEY, 18943, &payload).unwrap();
        local.checkpoint().unwrap();
        drop(local);
        for name in ["snapshot", "floor", "append.log"] {
            fs::set_permissions(backup.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let old = [
            hashes(&backup.join("snapshot")),
            hashes(&backup.join("floor")),
            hashes(&backup.join("append.log")),
        ];
        let expected = PublisherBoundWitness {
            publisher: "lab.rollover.operator".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        drop(authority);
        stop(&mut lab);
        let (signer, public) = call_recorder("source", "original", "witness", "", "");
        let witness_dir = root.join("recorders/original/witness");
        start(&mut lab, &engine, &db, &wep.socket);
        let mount = |app: &str, table: &str| {
            let p = descriptor(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let mut plan = serde_json::json!({"format":"zh-native-segmented-import-v1","publisher":expected.publisher,
            "enrollment_generation":7,"expected_sequence":record.sequence,"expected_digest":hex::encode(record.digest),
            "source_backup_directory":backup,"snapshot_sha256":old[0],"floor_sha256":old[1],"empty_log_sha256":old[2],
            "witness":mount("witness","current"),"publication":mount("manifest","snapshot"),"segments":[mount("segment","snapshot")],
            "max_steps":2,"steps_per_window":4,"window_seconds":61,"permit_finalize":false});
        let write = |name: &str, value: &serde_json::Value| {
            let p = root.join(name);
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap()
                .write_all(&serde_json::to_vec(value).unwrap())
                .unwrap();
            let sha = hashes(&p);
            (p, sha)
        };
        let call = |mode: &str, path: &Path, pin: &str| {
            Command::new(&operator)
                .args([mode, path.to_str().unwrap(), pin])
                .output()
                .unwrap()
        };
        let (first, first_pin) = write("initial-plan.json", &plan);
        let before = call("stage", &first, &first_pin);
        assert!(
            before.status.success(),
            "{}",
            String::from_utf8_lossy(&before.stderr)
        );
        assert!(String::from_utf8_lossy(&before.stdout).contains("head_not_published=true"));
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        assert!(publication.read(1, &mut Requests::new()).unwrap().is_none());
        drop(publication);
        stop(&mut lab);
        call_recorder("source", "original", "witness", "", "");
        let prepared = run_ok(&[
            "migration-prepare",
            dbs,
            "witness",
            "rollover",
            witness_dir.to_str().unwrap(),
            &signer,
            &public,
        ]);
        let pin = field(&prepared, "plan_sha256=");
        run_ok(&["migration-step", dbs, "rollover", &pin, "fence"]);
        assert!(
            !run(&["migration-step", dbs, "rollover", &pin, "restore"])
                .status
                .success()
        );
        call_recorder("terminal", "original", "", "rollover", &pin);
        run_ok(&["migration-step", dbs, "rollover", &pin, "restore"]);
        let (next_signer, next_public) = call_recorder("destination", "next", "", "rollover", &pin);
        let next_dir = root.join("recorders/next/witness");
        let stage = run_ok(&[
            "migration-register-stage",
            dbs,
            "rollover",
            &pin,
            "witness-next",
            next_dir.to_str().unwrap(),
            &next_signer,
            &next_public,
        ]);
        let route = field(&stage, "route_sha256=");
        run_ok(&[
            "migration-register-publish",
            dbs,
            "rollover",
            &pin,
            "witness-next",
            &route,
        ]);
        lab.child = Some(
            Command::new(&engine)
                .args(["serve-routed", dbs, &format!("witness-next={route}")])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(root.join("routed-engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        );
        await_socket(&bind("witness-next", "current").endpoint().socket, &mut lab);
        await_socket(&bind("manifest", "snapshot").endpoint().socket, &mut lab);
        await_socket(&bind("segment", "snapshot").endpoint().socket, &mut lab);
        assert!(!db.join("apps/witness/nsoe.sock").exists());
        assert!(!call("stage", &first, &first_pin).status.success());
        plan["witness"] = mount("witness-next", "current");
        plan["publication"] = mount("manifest", "snapshot");
        plan["segments"] = serde_json::json!([mount("segment", "snapshot")]);
        plan["max_steps"] = 4.into();
        plan["permit_finalize"] = true.into();
        let (second, second_pin) = write("owner-repinned-plan.json", &plan);
        let finish = call("finish", &second, &second_pin);
        assert!(
            finish.status.success(),
            "{}",
            String::from_utf8_lossy(&finish.stderr)
        );
        let stdout = String::from_utf8(finish.stdout).unwrap();
        assert!(stdout.contains("SEGMENTED_PUBLISHED"));
        plan["manifest_pin"] = field(&stdout, "manifest_sha256=").into();
        let (verify, verify_pin) = write("verify-plan.json", &plan);
        let result = call("verify", &verify, &verify_pin);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("SEGMENTED_VERIFIED"));
        assert_eq!(
            [
                hashes(&backup.join("snapshot")),
                hashes(&backup.join("floor")),
                hashes(&backup.join("append.log"))
            ],
            old
        );
        stop(&mut lab);
        println!(
            "NATIVE_SEGMENTED_WITNESS_ROLLOVER_PASS actual CLI staged data preserved across independently witnessed native route move, old plan rejected, refreshed plan publishes and verifies exact checkpoint"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires exact canonical native rollover engine, synthetic RECORDER, and operator; may run for hours at full size"]
    fn actual_segmented_in_memory_witness_rollover_scale() {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use zh_platform::durable::{FileDurableStore, PublisherBoundWitness};
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").unwrap());
        let operator = PathBuf::from(std::env::var_os("ARCUM_SEGMENTED_BIN").unwrap());
        let recorder = PathBuf::from(std::env::var_os("ARCUM_LAB_RECORDER_BIN").unwrap());
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        for (p, key) in [
            (&engine, "ARCUM_SSDB_SHA256"),
            (&operator, "ARCUM_SEGMENTED_BIN_SHA256"),
            (&recorder, "ARCUM_LAB_RECORDER_SHA256"),
        ] {
            assert_eq!(hashes(p), std::env::var(key).unwrap());
        }
        let size: usize = std::env::var("ARCUM_ROLLOVER_SCALE_BYTES")
            .unwrap()
            .parse()
            .unwrap();
        assert!(size == CHUNK * 8 + 19 || size == 20_635_145);
        let large = size == 20_635_145;
        let parent = if large {
            "/data/zeromium-build"
        } else {
            "/var/tmp"
        };
        let root = PathBuf::from(format!(
            "{parent}/zhs-witnessed-rollover-{}",
            std::process::id()
        ));
        let names = (0..size.div_ceil(segmented::SEGMENT_BYTES))
            .map(|i| format!("segment{i}"))
            .collect::<Vec<_>>();
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("fixture-only"))
            .unwrap()
            .write_all(b"zero-horizon disposable synthetic witness fixture v1\n")
            .unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&engine, &["init", dbs]);
        for (app, table) in [("witness", "current"), ("manifest", "snapshot")]
            .into_iter()
            .chain(names.iter().map(|n| (n.as_str(), "snapshot")))
        {
            cli(
                &engine,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let descriptor = |app: &str| db.join("apps").join(app).join("connection");
        let bind =
            |app: &str, table: &str| Session::open(descriptor(app)).unwrap().bind(table).unwrap();
        let await_socket = |socket: &Path, lab: &mut Lab| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while UnixStream::connect(socket).is_err() {
                assert!(
                    lab.child.as_mut().unwrap().try_wait().unwrap().is_none()
                        && Instant::now() < deadline,
                    "synthetic native listener unavailable"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let stop = |lab: &mut Lab| {
            cli(&engine, &["stop", dbs]);
            let mut child = lab.child.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("synthetic native engine failed to stop");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let run = |args: &[&str]| Command::new(&engine).args(args).output().unwrap();
        let run_ok = |args: &[&str]| {
            let out = run(args);
            assert!(
                out.status.success(),
                "native migration step refused: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap()
        };
        let field = |text: &str, key: &str| {
            text.split_whitespace()
                .find_map(|w| w.strip_prefix(key))
                .unwrap()
                .to_owned()
        };
        let call_recorder =
            |mode: &str, slot: &str, source: &str, migration: &str, pin: &str, source_pin: &str| {
                let out = Command::new(&recorder)
                    .args(["synthetic_recorder_step", "--ignored", "--nocapture"])
                    .env("ARCUM_LAB_RECORDER_ROOT", &root)
                    .env("ARCUM_LAB_RECORDER_MODE", mode)
                    .env("ARCUM_LAB_RECORDER_SLOT", slot)
                    .env("ARCUM_LAB_SOURCE", source)
                    .env("ARCUM_LAB_MIGRATION", migration)
                    .env("ARCUM_LAB_PLAN_PIN", pin)
                    .env("ARCUM_LAB_SOURCE_ROUTE_PIN", source_pin)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "independent synthetic RECORDER refused"
                );
                let out = String::from_utf8(out.stdout).unwrap();
                assert!(out.contains("SYNTHETIC_RECORDER_OK"));
                (field(&out, "signer="), field(&out, "public="))
            };
        let wep = bind("witness", "current").endpoint().clone();
        start(&mut lab, &engine, &db, &wep.socket);
        await_socket(&bind("manifest", "snapshot").endpoint().socket, &mut lab);
        for n in &names {
            await_socket(&bind(n, "snapshot").endpoint().socket, &mut lab);
        }
        let backup = root.join("checkpoint");
        fs::DirBuilder::new().mode(0o700).create(&backup).unwrap();
        let mut local = FileDurableStore::open(&backup).unwrap();
        let payload = (0..size)
            // The large fixture must also fit the existing JSON checkpoint frame
            // limit. Preserve the full raw byte count while using a valid
            // synthetic two-digit representation. No storage limit changes.
            .map(|i| {
                (i.wrapping_mul(67).wrapping_add(i / 251) % if large { 100 } else { 256 }) as u8
            })
            .collect::<Vec<_>>();
        let record = local.put(KEY, 18943, &payload).unwrap();
        local.checkpoint().unwrap();
        drop(local);
        for name in ["snapshot", "floor", "append.log"] {
            fs::set_permissions(backup.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let old = [
            hashes(&backup.join("snapshot")),
            hashes(&backup.join("floor")),
            hashes(&backup.join("append.log")),
        ];
        let expected = PublisherBoundWitness {
            publisher: "lab.rollover.operator".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };

        use super::segmented::{Progress, SegmentedImport};
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        drop(authority);
        stop(&mut lab);
        let mut source_name = "witness".to_owned();
        let mut signer_slot = "original".to_owned();
        let (mut signer, mut public) =
            call_recorder("source", &signer_slot, &source_name, "", "", "");
        let mut route_pins = Vec::<(String, String)>::new();
        let mut source_route_pin = String::new();
        let start_current = |lab: &mut Lab, name: &str, pins: &[(String, String)]| {
            if pins.is_empty() {
                start(lab, &engine, &db, &bind(name, "current").endpoint().socket);
            } else {
                let args = pins
                    .iter()
                    .map(|(n, p)| format!("{n}={p}"))
                    .collect::<Vec<_>>();
                lab.child = Some(
                    Command::new(&engine)
                        .args(["serve-routed", dbs])
                        .args(args)
                        .stdout(Stdio::null())
                        .stderr(Stdio::from(
                            fs::File::create(root.join("routed-engine.log")).unwrap(),
                        ))
                        .spawn()
                        .unwrap(),
                );
                await_socket(&bind(name, "current").endpoint().socket, lab);
            }
            await_socket(&bind("manifest", "snapshot").endpoint().socket, lab);
            for n in &names {
                await_socket(&bind(n, "snapshot").endpoint().socket, lab);
            }
        };
        let disk_guard = || {
            let df = Command::new("df")
                .args(["-P", "/", "/data"])
                .output()
                .unwrap();
            assert!(df.status.success());
            for (i, line) in String::from_utf8(df.stdout)
                .unwrap()
                .lines()
                .skip(1)
                .enumerate()
            {
                let pct = line
                    .split_whitespace()
                    .nth(4)
                    .unwrap()
                    .trim_end_matches('%')
                    .parse::<u32>()
                    .unwrap();
                assert!(
                    pct < if i == 0 { 82 } else { 84 },
                    "synthetic scale disk guard"
                );
            }
        };
        let status = |name: &str, pin: &str| {
            let out = if pin.is_empty() {
                run_ok(&["audit-status", dbs, name])
            } else {
                run_ok(&["audit-status-routed", dbs, name, pin])
            };
            let max = field(&out, "maximum_events=").parse::<usize>().unwrap();
            assert_eq!(max, 8192);
            field(&out, "audit_events=").parse::<usize>().unwrap()
        };
        let window = Duration::from_secs(61);
        let mut recent = std::collections::VecDeque::<Instant>::new();
        let mut progress = None;
        let mut rollovers = 0usize;
        let mut steps = 0usize;
        start_current(&mut lab, &source_name, &route_pins);
        println!(
            "ROLLOVER_SCALE_START payload_bytes={size} racks={} wake_maximum=100",
            names.len()
        );
        let manifest_pin = 'completed: loop {
            disk_guard();
            let wep = bind(&source_name, "current").endpoint().clone();
            let authority = NativeWitnessStore::new(
                bind(&source_name, "current"),
                &wep,
                expected.publisher.clone(),
                expected.generation,
            )
            .unwrap();
            let pep = bind("manifest", "snapshot").endpoint().clone();
            let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
            let racks = names
                .iter()
                .map(|name| {
                    let ep = bind(name, "snapshot").endpoint().clone();
                    NativeSnapshot::new(bind(name, "snapshot"), &ep).unwrap()
                })
                .collect::<Vec<_>>();
            let mut import = if let Some(carry) = progress.take() {
                SegmentedImport::resume_after_witness_rollover(
                    carry,
                    &authority,
                    &publication,
                    &racks,
                    &record,
                )
                .unwrap()
            } else {
                SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                    .unwrap()
            };
            loop {
                disk_guard();
                let now = Instant::now();
                while recent
                    .front()
                    .is_some_and(|x| now.duration_since(*x) >= window)
                {
                    recent.pop_front();
                }
                if recent.len() >= 4 {
                    std::thread::sleep(
                        window.saturating_sub(now.duration_since(*recent.front().unwrap())),
                    );
                    continue;
                }
                recent.push_back(now);
                steps += 1;
                assert!(steps <= 4096);
                let result = import.advance().unwrap_or_else(|e| {
                    panic!(
                        "rollover scale operation refused: {e:?} {:?}",
                        import.failure_context()
                    )
                });
                if result == Progress::SegmentComplete {
                    println!("ROLLOVER_SCALE_SEGMENT step={steps}");
                }
                // Read actual authenticated redacted capacity only on a
                // closed step boundary. Lower lab threshold never increases
                // canonical limits and keeps each witness audit bounded.
                let check = result == Progress::Ready
                    || steps % 8 == 0
                    || (!large && result == Progress::Staged && rollovers == 0);
                let count = if check {
                    status(&source_name, &source_route_pin)
                } else {
                    0
                };
                if check {
                    println!(
                        "ROLLOVER_SCALE_PROGRESS step={steps} rollovers={rollovers} witness_audit_events={count}"
                    );
                }
                let need_rollover = (!large && result == Progress::Staged && rollovers == 0)
                    || (large && count >= 1200)
                    || (large && result == Progress::Ready && count > 250);
                if need_rollover {
                    progress = Some(import.suspend_for_witness_rollover().unwrap());
                    break;
                }
                if result == Progress::Ready {
                    std::thread::sleep(window);
                    let pin = import.finish().unwrap();
                    break 'completed pin;
                }
            }
            drop(racks);
            drop(publication);
            drop(authority);
            stop(&mut lab);
            disk_guard();
            rollovers += 1;
            assert!(rollovers <= 40);
            call_recorder(
                "source",
                &signer_slot,
                &source_name,
                "",
                "",
                &source_route_pin,
            );
            let migration = format!("move-{rollovers}");
            let witness_dir = root.join("recorders").join(&signer_slot).join("witness");
            let prepared = if source_route_pin.is_empty() {
                run_ok(&[
                    "migration-prepare",
                    dbs,
                    &source_name,
                    &migration,
                    witness_dir.to_str().unwrap(),
                    &signer,
                    &public,
                ])
            } else {
                run_ok(&[
                    "migration-prepare-routed",
                    dbs,
                    &source_name,
                    &source_route_pin,
                    &migration,
                ])
            };
            let pin = field(&prepared, "plan_sha256=");
            run_ok(&["migration-step", dbs, &migration, &pin, "fence"]);
            assert!(
                !run(&["migration-step", dbs, &migration, &pin, "restore"])
                    .status
                    .success()
            );
            call_recorder("terminal", &signer_slot, "", &migration, &pin, "");
            run_ok(&["migration-step", dbs, &migration, &pin, "restore"]);
            signer_slot = format!("recorder-{rollovers}");
            (signer, public) = call_recorder("destination", &signer_slot, "", &migration, &pin, "");
            let next_dir = root.join("recorders").join(&signer_slot).join("witness");
            let next_name = format!("witness-{rollovers}");
            let staged = run_ok(&[
                "migration-register-stage",
                dbs,
                &migration,
                &pin,
                &next_name,
                next_dir.to_str().unwrap(),
                &signer,
                &public,
            ]);
            let next_pin = field(&staged, "route_sha256=");
            run_ok(&[
                "migration-register-publish",
                dbs,
                &migration,
                &pin,
                &next_name,
                &next_pin,
            ]);
            route_pins.push((next_name.clone(), next_pin.clone()));
            let retired = source_name.clone();
            source_name = next_name;
            source_route_pin = next_pin;
            start_current(&mut lab, &source_name, &route_pins);
            assert!(!db.join("apps").join(retired).join("nsoe.sock").exists());
            println!("ROLLOVER_SCALE_MIGRATION_COMPLETE count={rollovers}");
        };
        assert!(rollovers > 0);
        let mount = |app: &str, table: &str| {
            let p = descriptor(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let segments = names
            .iter()
            .map(|name| mount(name, "snapshot"))
            .collect::<Vec<_>>();
        let plan = serde_json::json!({"format":"zh-native-segmented-import-v1","publisher":expected.publisher,
            "enrollment_generation":7,"expected_sequence":record.sequence,"expected_digest":hex::encode(record.digest),
            "source_backup_directory":backup,"snapshot_sha256":old[0],"floor_sha256":old[1],"empty_log_sha256":old[2],
            "witness":mount(&source_name,"current"),"publication":mount("manifest","snapshot"),"segments":segments,
            "max_steps":4,"steps_per_window":4,"window_seconds":61,"permit_finalize":false,"manifest_pin":hex::encode(manifest_pin)});
        let file = root.join("verify-full.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .unwrap()
            .write_all(&serde_json::to_vec(&plan).unwrap())
            .unwrap();
        let verify = Command::new(&operator)
            .args(["verify", file.to_str().unwrap(), &hashes(&file)])
            .output()
            .unwrap();
        assert!(
            verify.status.success(),
            "{}",
            String::from_utf8_lossy(&verify.stderr)
        );
        assert!(String::from_utf8_lossy(&verify.stdout).contains("SEGMENTED_VERIFIED"));
        assert_eq!(
            [
                hashes(&backup.join("snapshot")),
                hashes(&backup.join("floor")),
                hashes(&backup.join("append.log"))
            ],
            old
        );
        stop(&mut lab);
        println!(
            "NATIVE_SEGMENTED_ROLLOVER_SCALE_PASS payload_bytes={size} steps={steps} migrations={rollovers} exact actual CLI verify"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires pinned native segmented CLI and disposable canonical GRID"]
    fn actual_segmented_operator_cli_stage_finish_verify() {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use zh_platform::durable::{FileDurableStore, PublisherBoundWitness};
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified GRID"));
        let operator =
            PathBuf::from(std::env::var_os("ARCUM_SEGMENTED_BIN").expect("qualified operator"));
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        assert_eq!(hashes(&engine), std::env::var("ARCUM_SSDB_SHA256").unwrap());
        assert_eq!(
            hashes(&operator),
            std::env::var("ARCUM_SEGMENTED_BIN_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-segcli-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&engine, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
        ] {
            cli(
                &engine,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let descriptor = |app: &str| db.join("apps").join(app).join("connection");
        let bind =
            |app: &str, table: &str| Session::open(descriptor(app)).unwrap().bind(table).unwrap();
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        start(&mut lab, &engine, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for ep in [&pep, &sep] {
            while UnixStream::connect(&ep.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let backup = root.join("checkpoint");
        fs::DirBuilder::new().mode(0o700).create(&backup).unwrap();
        let mut local = FileDurableStore::open(&backup).unwrap();
        let payload = (0..CHUNK * 2 + 19)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let record = local.put(KEY, 18942, &payload).unwrap();
        local.checkpoint().unwrap();
        drop(local);
        for name in ["snapshot", "floor", "append.log"] {
            fs::set_permissions(backup.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let old = [
            hashes(&backup.join("snapshot")),
            hashes(&backup.join("floor")),
            hashes(&backup.join("append.log")),
        ];
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.operator".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        let mount = |app: &str, table: &str| {
            let p = descriptor(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let mut plan = serde_json::json!({"format":"zh-native-segmented-import-v1","publisher":expected.publisher,
            "enrollment_generation":7,"expected_sequence":record.sequence,"expected_digest":hex::encode(record.digest),
            "source_backup_directory":backup,"snapshot_sha256":old[0],"floor_sha256":old[1],"empty_log_sha256":old[2],
            "witness":mount("witness","current"),"publication":mount("manifest","snapshot"),"segments":[mount("segment","snapshot")],
            "max_steps":1,"steps_per_window":4,"window_seconds":61,"permit_finalize":false});
        let write = |name: &str, value: &serde_json::Value| {
            let p = root.join(name);
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap()
                .write_all(&serde_json::to_vec(value).unwrap())
                .unwrap();
            let sha = hashes(&p);
            (p, sha)
        };
        let call = |mode: &str, p: &Path, sha: &str| {
            Command::new(&operator)
                .arg(mode)
                .arg(p)
                .arg(sha)
                .output()
                .unwrap()
        };
        let (first, pin) = write("stage.json", &plan);
        let budget = call("budget", &first, &pin);
        assert!(budget.status.success());
        assert!(String::from_utf8_lossy(&budget.stdout).contains("minimum_audit_events=44"));
        assert!(String::from_utf8_lossy(&budget.stdout).contains("requires_rollover=false"));
        assert!(!call("budget", &first, &"0".repeat(64)).status.success());
        assert!(publication.read(1, &mut Requests::new()).unwrap().is_none());
        assert!(!call("finish", &first, &pin).status.success());
        assert!(!call("stage", &first, &"0".repeat(64)).status.success());
        let result = call("stage", &first, &pin);
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("head_not_published=true"));
        assert!(publication.read(1, &mut Requests::new()).unwrap().is_none());
        plan["max_steps"] = serde_json::json!(8);
        plan["permit_finalize"] = serde_json::json!(true);
        let (finish, pin) = write("finish.json", &plan);
        let result = call("finish", &finish, &pin);
        assert!(
            result.status.success(),
            "actual segmented finish refused: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        let stdout = String::from_utf8(result.stdout).unwrap();
        let manifest = stdout
            .split_whitespace()
            .find_map(|s| s.strip_prefix("manifest_sha256="))
            .unwrap();
        assert_eq!(manifest.len(), 64);
        plan["manifest_pin"] = serde_json::json!(manifest);
        let (verify, pin) = write("verify.json", &plan);
        let result = call("verify", &verify, &pin);
        assert!(
            result.status.success(),
            "actual segmented verify refused: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("SEGMENTED_VERIFIED"));
        plan["manifest_pin"] = serde_json::json!("0".repeat(64));
        let (bad, pin) = write("bad.json", &plan);
        assert!(!call("verify", &bad, &pin).status.success());
        assert_eq!(
            old,
            [
                hashes(&backup.join("snapshot")),
                hashes(&backup.join("floor")),
                hashes(&backup.join("append.log"))
            ]
        );
        println!(
            "NATIVE_SEGMENTED_OPERATOR_PASS actual pinned CLI stage/finish/verify, wrong pins and unauthorized finish denied, source checkpoint unchanged"
        );
    }

    #[test]
    #[ignore = "requires pinned canonical GRID and disposable segmented journal Racks"]
    fn actual_segmented_runtime_journal_current_witness_and_restart() {
        use super::segmented::{
            Progress, SegmentedImport, journal::SegmentedRuntimeDurable, recover,
        };
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let root =
            std::env::temp_dir().join(format!("zhs-segmented-journal-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
        ] {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let bind = |app: &str, table: &str| {
            Session::open(db.join("apps").join(app).join("connection"))
                .unwrap()
                .bind(table)
                .unwrap()
        };
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        let jep = bind("journal", "snapshot").endpoint().clone();
        let open = || {
            (
                NativeWitnessStore::new(
                    bind("witness", "current"),
                    &wep,
                    "lab.segmented.runtime".into(),
                    7,
                )
                .unwrap(),
                NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap(),
                vec![NativeSnapshot::new(bind("segment", "snapshot"), &sep).unwrap()],
                NativeSnapshot::new(bind("journal", "snapshot"), &jep).unwrap(),
            )
        };
        let await_other = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for ep in [&pep, &sep, &jep] {
                while UnixStream::connect(&ep.socket).is_err() {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        start(&mut lab, &bin, &db, &wep.socket);
        await_other();
        let payload = (0..CHUNK * 2 + 19)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let original = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.runtime".into(),
            generation: 7,
            sequence: original.sequence,
            digest: original.digest,
        };
        let (mut authority, publication, racks, journal) = open();
        authority.initialize(&expected).unwrap();
        let mut import = SegmentedImport::begin(
            &authority,
            &publication,
            &racks,
            &original,
            expected.clone(),
        )
        .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let pin = import.finish().unwrap();
        let mut runtime = SegmentedRuntimeDurable::open(
            authority,
            publication,
            racks,
            journal,
            expected.clone(),
            pin,
            None,
        )
        .unwrap();
        assert_eq!(runtime.get(KEY).unwrap().unwrap(), original);
        let mut change = original.payload.clone();
        change.extend_from_slice(b"first authenticated change");
        let next = runtime.put(KEY, 18943, &change).unwrap();
        change[21] ^= 1;
        change.extend_from_slice(b"second authenticated change");
        let final_record = runtime.put(KEY, 18944, &change).unwrap();
        assert_eq!(final_record.sequence, next.sequence + 1);
        assert_eq!(runtime.checkpoint().unwrap(), final_record.sequence);
        assert!(runtime.put(KEY, 18944, &change).is_err());
        drop(runtime);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &wep.socket);
        await_other();
        std::thread::sleep(Duration::from_secs(61));
        let (authority, publication, racks, journal) = open();
        assert!(recover(&authority, &publication, &racks, &expected, pin, None).is_err());
        let runtime = SegmentedRuntimeDurable::open(
            authority,
            publication,
            racks,
            journal,
            expected.clone(),
            pin,
            None,
        )
        .unwrap();
        assert_eq!(runtime.get(KEY).unwrap().unwrap(), final_record);
        let outside = bind("journal", "snapshot");
        outside
            .insert(
                Requests::new().next().unwrap(),
                999,
                &[ScalarRef::Text("@unexpected"), ScalarRef::Bytes(b"changed")],
            )
            .unwrap();
        assert!(runtime.get(KEY).is_err());
        drop(runtime);
        let (authority, publication, racks, journal) = open();
        assert!(
            SegmentedRuntimeDurable::open(
                authority,
                publication,
                racks,
                journal,
                expected,
                pin,
                None
            )
            .is_err()
        );
        println!(
            "SEGMENTED_RUNTIME_JOURNAL_PASS actual post-import writes, exact current witness, historical-only base, restart and extra-row refusal"
        );
    }

    #[test]
    #[ignore = "requires pinned canonical GRID and disposable disjoint rotation Racks"]
    fn actual_segmented_runtime_explicit_disjoint_rotation() {
        use super::segmented::{Progress, SegmentedImport, journal::SegmentedRuntimeDurable};
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let root =
            std::env::temp_dir().join(format!("zhs-segmented-rotation-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
            ("nextmanifest", "snapshot"),
            ("nextsegment", "snapshot"),
            ("nextjournal", "snapshot"),
        ] {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let bind = |app: &str, table: &str| {
            Session::open(db.join("apps").join(app).join("connection"))
                .unwrap()
                .bind(table)
                .unwrap()
        };
        let wep = bind("witness", "current").endpoint().clone();
        let ep = |app: &str| bind(app, "snapshot").endpoint().clone();
        let pep = ep("manifest");
        let sep = ep("segment");
        let jep = ep("journal");
        let np = ep("nextmanifest");
        let ns = ep("nextsegment");
        let nj = ep("nextjournal");
        start(&mut lab, &bin, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for e in [&pep, &sep, &jep, &np, &ns, &nj] {
            while UnixStream::connect(&e.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let witness = || {
            NativeWitnessStore::new(
                bind("witness", "current"),
                &wep,
                "lab.segmented.rotation".into(),
                7,
            )
            .unwrap()
        };
        let rack = |app: &str, e: &Endpoint| NativeSnapshot::new(bind(app, "snapshot"), e).unwrap();
        let payload = (0..CHUNK + 33).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let original = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.rotation".into(),
            generation: 7,
            sequence: original.sequence,
            digest: original.digest,
        };
        let mut authority = witness();
        authority.initialize(&expected).unwrap();
        let publication = rack("manifest", &pep);
        let racks = vec![rack("segment", &sep)];
        let journal = rack("journal", &jep);
        let mut import = SegmentedImport::begin(
            &authority,
            &publication,
            &racks,
            &original,
            expected.clone(),
        )
        .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let base_pin = import.finish().unwrap();
        let mut runtime = SegmentedRuntimeDurable::open(
            authority,
            publication,
            racks,
            journal,
            expected.clone(),
            base_pin,
            None,
        )
        .unwrap();
        let mut change = original.payload.clone();
        change.extend_from_slice(b"rotation anchor");
        let rotated = runtime.put(KEY, 18943, &change).unwrap();
        let next_expected = PublisherBoundWitness {
            publisher: expected.publisher.clone(),
            generation: 7,
            sequence: rotated.sequence,
            digest: rotated.digest,
        };
        let publication = rack("nextmanifest", &np);
        let racks = vec![rack("nextsegment", &ns)];
        let journal = rack("nextjournal", &nj);
        let crossed = rack("journal", &jep);
        assert!(
            runtime
                .prepare_rotation(&publication, &racks, &crossed)
                .is_err()
        );
        assert_eq!(runtime.get(KEY).unwrap().unwrap(), rotated);
        // The original witness stays current during explicit rotation.
        std::thread::sleep(Duration::from_secs(61));
        let mut rotation = runtime
            .prepare_rotation(&publication, &racks, &journal)
            .unwrap();
        for _ in 0..8 {
            if rotation.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let pin = rotation.finish().unwrap();
        assert!(runtime.get(KEY).is_err());
        drop(runtime);
        let mut rotated_runtime = SegmentedRuntimeDurable::open(
            witness(),
            publication,
            racks,
            journal,
            next_expected,
            pin,
            None,
        )
        .unwrap();
        assert_eq!(rotated_runtime.get(KEY).unwrap().unwrap(), rotated);
        change.extend_from_slice(b"new journal");
        let final_record = rotated_runtime.put(KEY, 18944, &change).unwrap();
        assert_eq!(final_record.sequence, rotated.sequence + 1);
        assert_eq!(rotated_runtime.get(KEY).unwrap().unwrap(), final_record);
        // Preserve the old Rack data; its former witness can no longer serve.
        assert!(
            rack("manifest", &pep)
                .read(1, &mut Requests::new())
                .unwrap()
                .is_some()
        );
        println!(
            "SEGMENTED_RUNTIME_ROTATION_PASS exact current checkpoint, disjoint pinned target, closed old instance and new journal write"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires actual pinned offline rotation operator and disposable GRID Racks"]
    fn actual_owner_pinned_rotation_operator() {
        use super::segmented::{Progress, SegmentedImport, journal::SegmentedRuntimeDurable};
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let operator = PathBuf::from(
            std::env::var_os("ARCUM_SEGMENTED_OPERATOR_BIN").expect("qualified operator"),
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&operator).unwrap())),
            std::env::var("ARCUM_SEGMENTED_OPERATOR_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!(
            "zhs-segmented-rotation-operator-{}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
            ("nextmanifest", "snapshot"),
            ("nextsegment", "snapshot"),
            ("nextjournal", "snapshot"),
        ] {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let bind = |app: &str, table: &str| {
            Session::open(db.join("apps").join(app).join("connection"))
                .unwrap()
                .bind(table)
                .unwrap()
        };
        let wep = bind("witness", "current").endpoint().clone();
        let ep = |app: &str| bind(app, "snapshot").endpoint().clone();
        let pep = ep("manifest");
        let sep = ep("segment");
        let jep = ep("journal");
        let np = ep("nextmanifest");
        let ns = ep("nextsegment");
        let nj = ep("nextjournal");
        start(&mut lab, &bin, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for e in [&pep, &sep, &jep, &np, &ns, &nj] {
            while UnixStream::connect(&e.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let witness = || {
            NativeWitnessStore::new(
                bind("witness", "current"),
                &wep,
                "lab.segmented.rotation".into(),
                7,
            )
            .unwrap()
        };
        let rack = |app: &str, e: &Endpoint| NativeSnapshot::new(bind(app, "snapshot"), e).unwrap();
        let payload = (0..CHUNK + 33).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let original = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.rotation".into(),
            generation: 7,
            sequence: original.sequence,
            digest: original.digest,
        };
        let mut authority = witness();
        authority.initialize(&expected).unwrap();
        let publication = rack("manifest", &pep);
        let racks = vec![rack("segment", &sep)];
        let journal = rack("journal", &jep);
        let mut import = SegmentedImport::begin(
            &authority,
            &publication,
            &racks,
            &original,
            expected.clone(),
        )
        .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let base_pin = import.finish().unwrap();
        let mut runtime = SegmentedRuntimeDurable::open(
            authority,
            publication,
            racks,
            journal,
            expected.clone(),
            base_pin,
            None,
        )
        .unwrap();
        let mut change = original.payload.clone();
        change.extend_from_slice(b"rotation anchor");
        let rotated = runtime.put(KEY, 18943, &change).unwrap();
        let next_expected = PublisherBoundWitness {
            publisher: expected.publisher.clone(),
            generation: 7,
            sequence: rotated.sequence,
            digest: rotated.digest,
        };
        drop(runtime);
        let hex = |d: &[u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let hash = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        let mount = |app: &str, table: &str| {
            let p = db.join("apps").join(app).join("connection");
            serde_json::json!({"connection_file":p, "connection_sha256":hash(&p), "table":table})
        };
        let write = |path: &Path, value: &serde_json::Value| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap()
                .write_all(&serde_json::to_vec(value).unwrap())
                .unwrap();
        };
        let local_key = [19u8; 32];
        let config = root.join("current-runtime.json");
        write(
            &config,
            &serde_json::json!({
                "format":"zh-native-segmented-durable-v1",
                "publisher":expected.publisher,
                "enrollment_generation":expected.generation,
                "base_sequence":original.sequence,
                "base_digest":hex(&original.digest),
                "manifest_sha256":hex(&base_pin),
                "local_public_key":hex(&local_key),
                "witness":mount("witness","current"),
                "publication":mount("manifest","snapshot"),
                "segments":[mount("segment","snapshot")],
                "journal":mount("journal","snapshot"),
                "cold_read_pace":{"max_requests_per_window":40,"window_seconds":61}
            }),
        );
        let plan = serde_json::json!({
            "format":"zh-native-segmented-rotation-v1",
            "source_runtime_config":config,
            "source_runtime_config_sha256":hash(&config),
            "expected_revision":rotated.revision,
            "expected_sequence":rotated.sequence,
            "expected_digest":hex(&rotated.digest),
            "expected_local_public_key":hex(&local_key),
            "publication":mount("nextmanifest","snapshot"),
            "segments":[mount("nextsegment","snapshot")],
            "journal":mount("nextjournal","snapshot"),
            "max_steps":8,"steps_per_window":4,"window_seconds":61,
            "permit_finalize":true,"offline_rotation":true
        });
        let final_plan = root.join("rotate-final.json");
        write(&final_plan, &plan);
        let run = |mode: &str, path: &Path, digest: &str| {
            Command::new(&operator)
                .args([mode])
                .arg(path)
                .arg(digest)
                .output()
                .unwrap()
        };
        assert!(
            !run("rotate-finish", &final_plan, &"0".repeat(64))
                .status
                .success()
        );
        let mut refused = plan.clone();
        refused["permit_finalize"] = false.into();
        let refused_path = root.join("rotate-refused.json");
        write(&refused_path, &refused);
        assert!(
            !run("rotate-finish", &refused_path, &hash(&refused_path))
                .status
                .success()
        );
        let mut stage_plan = plan.clone();
        stage_plan["permit_finalize"] = false.into();
        stage_plan["max_steps"] = 1.into();
        let staged = root.join("rotate-stage.json");
        write(&staged, &stage_plan);
        std::thread::sleep(Duration::from_secs(61));
        let out = run("rotate-stage", &staged, &hash(&staged));
        assert!(
            out.status.success(),
            "stage refused: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("head_not_published=true"));
        std::thread::sleep(Duration::from_secs(61));
        let out = run("rotate-finish", &final_plan, &hash(&final_plan));
        assert!(
            out.status.success(),
            "finish refused: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("SEGMENTED_ROTATION_PUBLISHED"));
        let pin = text
            .split_whitespace()
            .find_map(|v| v.strip_prefix("manifest_sha256="))
            .unwrap();
        let pin = super::segmented::owner_config::hex32(pin).unwrap();
        let publication = rack("nextmanifest", &np);
        let racks = vec![rack("nextsegment", &ns)];
        let journal = rack("nextjournal", &nj);
        std::thread::sleep(Duration::from_secs(61));
        let mut rotated_runtime = SegmentedRuntimeDurable::open(
            witness(),
            publication,
            racks,
            journal,
            next_expected,
            pin,
            None,
        )
        .unwrap();
        assert_eq!(rotated_runtime.get(KEY).unwrap().unwrap(), rotated);
        change.extend_from_slice(b"new journal");
        let final_record = rotated_runtime.put(KEY, 18944, &change).unwrap();
        assert_eq!(final_record.sequence, rotated.sequence + 1);
        assert_eq!(rotated_runtime.get(KEY).unwrap().unwrap(), final_record);
        // Preserve the old Rack data; its former witness can no longer serve.
        assert!(
            rack("manifest", &pep)
                .read(1, &mut Requests::new())
                .unwrap()
                .is_some()
        );
        println!(
            "SEGMENTED_RUNTIME_ROTATION_PASS exact current checkpoint, disjoint pinned target, closed old instance and new journal write"
        );
        println!(
            "SEGMENTED_ROTATION_OPERATOR_PASS stage, resume, publication, exact new-journal mutation and old-scope refusal"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires exact runtime executable and disposable canonical segmented GRID"]
    fn actual_segmented_runtime_owner_config_and_binary_preflight() {
        use super::segmented::{
            Progress, SegmentedImport, journal::SegmentedRuntimeDurable,
            owner_config::prepare_runtime,
        };
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use zh_platform::durable::PublisherBoundWitness;
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified GRID"));
        let runtime_bin = PathBuf::from(
            std::env::var_os("ARCUM_SEGMENTED_RUNTIME_BIN").expect("qualified runtime"),
        );
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        assert_eq!(hashes(&engine), std::env::var("ARCUM_SSDB_SHA256").unwrap());
        assert_eq!(
            hashes(&runtime_bin),
            std::env::var("ARCUM_SEGMENTED_RUNTIME_BIN_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-segruntime-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&engine, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
        ] {
            cli(
                &engine,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let descriptor = |app: &str| db.join("apps").join(app).join("connection");
        let bind =
            |app: &str, table: &str| Session::open(descriptor(app)).unwrap().bind(table).unwrap();
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        let jep = bind("journal", "snapshot").endpoint().clone();
        start(&mut lab, &engine, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for ep in [&pep, &sep, &jep] {
            while UnixStream::connect(&ep.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let payload = (0..CHUNK + 17).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let record = DurableRecord {
            key: KEY.into(),
            revision: 18942,
            sequence: 19001,
            digest: record_digest(18942, 19001, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.runtime".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        let racks = vec![NativeSnapshot::new(bind("segment", "snapshot"), &sep).unwrap()];
        let journal = NativeSnapshot::new(bind("journal", "snapshot"), &jep).unwrap();
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let manifest = import.finish().unwrap();
        let mut runtime = SegmentedRuntimeDurable::open(
            authority,
            publication,
            racks,
            journal,
            expected.clone(),
            manifest,
            None,
        )
        .unwrap();
        let mut change = record.payload.clone();
        change.extend_from_slice(b"current runtime configuration");
        let updated = runtime.put(KEY, 18943, &change).unwrap();
        drop(runtime);
        std::thread::sleep(Duration::from_secs(61));
        let mount = |app: &str, table: &str| {
            let p = descriptor(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let local = zh_platform::auth::public_from_seed(&[23u8; 32]);
        let plan = serde_json::json!({"format":"zh-native-segmented-durable-v1","publisher":expected.publisher,
            "enrollment_generation":7,"base_sequence":record.sequence,"base_digest":hex::encode(record.digest),
            "manifest_sha256":hex::encode(manifest),"local_public_key":hex::encode(local),
            "witness":mount("witness","current"),"publication":mount("manifest","snapshot"),"segments":[mount("segment","snapshot")],
            "journal":mount("journal","snapshot"),"cold_read_pace":{"max_requests_per_window":40,"window_seconds":61}});
        let path = root.join("runtime.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(&serde_json::to_vec(&plan).unwrap())
            .unwrap();
        let pin = hashes(&path);
        assert!(prepare_runtime(&path, &"0".repeat(64)).is_err());
        let recovered = prepare_runtime(&path, &pin).unwrap();
        assert_eq!(recovered.expected_local_public_key, local);
        assert_eq!(recovered.store.get(KEY).unwrap().unwrap(), updated);
        drop(recovered);
        let invoke = |digest: &str, duplicate: bool| {
            let mut command = Command::new(&runtime_bin);
            command
                .arg("--trusted-amf-config")
                .arg(root.join("unused-amf-config"))
                .arg("--trusted-segmented-recovery-config")
                .arg(&path)
                .arg(digest);
            if duplicate {
                command
                    .arg("--trusted-native-recovery-config")
                    .arg(&path)
                    .arg(digest);
            }
            command.arg("--check-segmented-recovery").output().unwrap()
        };
        assert!(!invoke(&"0".repeat(64), false).status.success());
        assert!(!invoke(&pin, true).status.success());
        let result = invoke(&pin, false);
        assert!(
            result.status.success(),
            "actual recovery preflight refused: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            String::from_utf8_lossy(&result.stdout)
                .contains("Segmented native recovery and current journal preflight passed")
        );
        println!(
            "SEGMENTED_RUNTIME_ENTRYPOINT_PASS actual runtime preflight, current journal record, local-key pin, wrong config and duplicate selection refused"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires pinned worker and canonical GRID; disposable actual HostRuntime recovery"]
    fn actual_host_runtime_uses_segmented_store_without_local_fallback() {
        use super::segmented::{Progress, SegmentedImport, owner_config::prepare_runtime};
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use zero_workload::contract::OperatingMode;
        use zh_platform::{
            durable::{FileDurableStore, PublisherBoundWitness},
            host_runtime::HostRuntime,
        };
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified GRID"));
        let worker =
            PathBuf::from(std::env::var_os("ARCUM_TEST_WORKER_BIN").expect("qualified worker"));
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        assert_eq!(hashes(&engine), std::env::var("ARCUM_SSDB_SHA256").unwrap());
        assert_eq!(
            hashes(&worker),
            std::env::var("ARCUM_TEST_WORKER_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-real-composed-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        // Genuine historical application state, generated by the existing local
        // source implementation in this disposable fixture only.
        let old_path = root.join("historical-source");
        let seed = [23u8; 32];
        let mut old = HostRuntime::create(&old_path, &worker, seed, OperatingMode::HostOs).unwrap();
        old.record_arcum_installation_detected().unwrap();
        assert_eq!(
            old.operating_state().arcum.as_str(),
            "installed_unconfigured"
        );
        drop(old);
        let mut source = FileDurableStore::open(old_path.join("durable")).unwrap();
        let record = source.get(KEY).unwrap().unwrap();
        source.checkpoint().unwrap();
        drop(source);
        let old_sha = hashes(&old_path.join("durable/snapshot"));
        cli(&engine, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
        ] {
            cli(
                &engine,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let desc = |app: &str| db.join("apps").join(app).join("connection");
        let bind = |app: &str, table: &str| Session::open(desc(app)).unwrap().bind(table).unwrap();
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        let jep = bind("journal", "snapshot").endpoint().clone();
        let wait_other = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            for ep in [&pep, &sep, &jep] {
                while UnixStream::connect(&ep.socket).is_err() {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        start(&mut lab, &engine, &db, &wep.socket);
        wait_other();
        let expected = PublisherBoundWitness {
            publisher: "lab.actual.host".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        let racks = vec![NativeSnapshot::new(bind("segment", "snapshot"), &sep).unwrap()];
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let manifest = import.finish().unwrap();
        drop(authority);
        drop(publication);
        drop(racks);
        let mount = |app: &str, table: &str| {
            let p = desc(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let plan = serde_json::json!({"format":"zh-native-segmented-durable-v1","publisher":expected.publisher,
            "enrollment_generation":7,"base_sequence":record.sequence,"base_digest":hex::encode(record.digest),
            "manifest_sha256":hex::encode(manifest),"local_public_key":hex::encode(zh_platform::auth::public_from_seed(&seed)),
            "witness":mount("witness","current"),"publication":mount("manifest","snapshot"),"segments":[mount("segment","snapshot")],
            "journal":mount("journal","snapshot"),"cold_read_pace":{"max_requests_per_window":40,"window_seconds":61}});
        let config = root.join("runtime.json");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&config)
            .unwrap()
            .write_all(&serde_json::to_vec(&plan).unwrap())
            .unwrap();
        let pin = hashes(&config);
        let target = root.join("recovered-runtime");
        let recovered = prepare_runtime(&config, &pin).unwrap();
        let mut runtime = HostRuntime::create_with_recovered_store(
            &target,
            &worker,
            seed,
            OperatingMode::HostOs,
            recovered.store,
        )
        .unwrap();
        assert_eq!(
            runtime.operating_state().arcum.as_str(),
            "installed_unconfigured"
        );
        let revision = runtime.record_arcum_configuration_validated().unwrap();
        assert_eq!(
            runtime.operating_state().arcum.as_str(),
            "configured_disconnected"
        );
        assert!(
            !runtime
                .operating_state()
                .arcum_managed_master_controls_enabled()
        );
        assert!(!target.join("durable").exists());
        drop(runtime);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &engine, &db, &wep.socket);
        wait_other();
        std::thread::sleep(Duration::from_secs(61));
        let recovered = prepare_runtime(&config, &pin).unwrap();
        let stored = recovered.store.get(KEY).unwrap().unwrap();
        assert_eq!(stored.revision, revision);
        assert!(stored.sequence > record.sequence);
        let runtime = HostRuntime::create_with_recovered_store(
            &target,
            &worker,
            seed,
            OperatingMode::HostOs,
            recovered.store,
        )
        .unwrap();
        assert_eq!(
            runtime.operating_state().arcum.as_str(),
            "configured_disconnected"
        );
        assert_eq!(
            runtime.local_node_public_key(),
            zh_platform::auth::public_from_seed(&seed)
        );
        assert!(
            !runtime
                .operating_state()
                .arcum_managed_master_controls_enabled()
        );
        assert!(!target.join("durable").exists());
        assert_eq!(hashes(&old_path.join("durable/snapshot")), old_sha);
        println!(
            "ACTUAL_HOST_SEGMENTED_COMPOSITION_PASS real durable HostRuntime state persisted and restored through native journal, no local fallback or fresh authority"
        );
    }

    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires exact runtime/worker, disposable GRID and local Unix IPC only"]
    fn actual_segmented_runtime_normal_amf_startup_no_new_tcp() {
        use super::segmented::{Progress, SegmentedImport};
        use amf_contracts::Identifier;
        use amf_core::{
            ServiceRecord,
            durable::DurableCatalogue,
            durable_services::DurableServiceRegistry,
            services::{ServiceKind, ServiceSpec},
        };
        use amf_storage::{KvStore, SsdbKvStore};
        use ed25519_dalek::{Signer, SigningKey};
        use mini_horizon_canonical_runtime::{
            connector_custody::connector_record_key,
            publisher_trust::{PublisherAuthorization, publisher_record_key},
        };
        use mini_horizon_v2::{
            amf_adapter::{
                AmfEffect,
                connector::{ConnectorFamily, ConnectorManifest, SignedConnector},
            },
            contracts::{PublisherId, PublisherKeyId, TenantId},
        };
        use std::{io::Write, os::unix::fs::OpenOptionsExt, sync::Arc};
        use zero_workload::contract::OperatingMode;
        use zh_platform::{
            durable::{FileDurableStore, PublisherBoundWitness},
            host_runtime::HostRuntime,
            ipc_client::{OwnerIpcClient, empty_request},
        };
        struct RuntimeChild(Child);
        impl Drop for RuntimeChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let engine = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified GRID"));
        let worker =
            PathBuf::from(std::env::var_os("ARCUM_TEST_WORKER_BIN").expect("qualified worker"));
        let executable = PathBuf::from(
            std::env::var_os("ARCUM_SEGMENTED_RUNTIME_BIN").expect("qualified runtime"),
        );
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        assert_eq!(hashes(&engine), std::env::var("ARCUM_SSDB_SHA256").unwrap());
        assert_eq!(
            hashes(&worker),
            std::env::var("ARCUM_TEST_WORKER_SHA256").unwrap()
        );
        assert_eq!(
            hashes(&executable),
            std::env::var("ARCUM_SEGMENTED_RUNTIME_BIN_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-seg-normal-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        let seed = [23u8; 32];
        let old_path = root.join("historical");
        let mut source =
            HostRuntime::create(&old_path, &worker, seed, OperatingMode::HostOs).unwrap();
        source.record_arcum_installation_detected().unwrap();
        drop(source);
        let mut source = FileDurableStore::open(old_path.join("durable")).unwrap();
        let record = source.get(KEY).unwrap().unwrap();
        source.checkpoint().unwrap();
        drop(source);
        let old_sha = hashes(&old_path.join("durable/snapshot"));
        cli(&engine, &["init", dbs]);
        for (app, table) in [
            ("witness", "current"),
            ("manifest", "snapshot"),
            ("segment", "snapshot"),
            ("journal", "snapshot"),
            ("amf", "catalogue"),
        ] {
            let mut enrollment = vec![
                "enroll",
                dbs,
                app,
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ];
            // The existing independent AMF lab fixture (native_host_ssdb.py)
            // explicitly scopes its disposable table across random u64 row IDs.
            // Preserve all other Rack scopes, wake and page limits.
            if app == "amf" {
                enrollment.extend(["first_row=1", "last_row=18446744073709551615"]);
            }
            cli(&engine, &enrollment);
            cli(
                &engine,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let desc = |app: &str| db.join("apps").join(app).join("connection");
        let bind = |app: &str, table: &str| Session::open(desc(app)).unwrap().bind(table).unwrap();
        let wep = bind("witness", "current").endpoint().clone();
        let pep = bind("manifest", "snapshot").endpoint().clone();
        let sep = bind("segment", "snapshot").endpoint().clone();
        let jep = bind("journal", "snapshot").endpoint().clone();
        let aep = bind("amf", "catalogue").endpoint().clone();
        start(&mut lab, &engine, &db, &wep.socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        for ep in [&pep, &sep, &jep, &aep] {
            while UnixStream::connect(&ep.socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let expected = PublisherBoundWitness {
            publisher: "lab.segmented.normal".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            bind("witness", "current"),
            &wep,
            expected.publisher.clone(),
            7,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let publication = NativeSnapshot::new(bind("manifest", "snapshot"), &pep).unwrap();
        let racks = vec![NativeSnapshot::new(bind("segment", "snapshot"), &sep).unwrap()];
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected.clone())
                .unwrap();
        for _ in 0..8 {
            if import.advance().unwrap() == Progress::Ready {
                break;
            }
        }
        let manifest = import.finish().unwrap();
        drop(authority);
        drop(publication);
        drop(racks);
        // Actual native AMF metadata and independent synthetic publisher
        // signature, not an external session or effect grant.
        let store: Arc<dyn KvStore> =
            Arc::new(SsdbKvStore::open_table(desc("amf"), "catalogue").unwrap());
        // Probe the existing AMF atomic storage contract before registry retries.
        let raw_store_probe = store.compare_put("phase8-probe", None, b"native-grid");
        assert!(
            raw_store_probe.is_ok(),
            "actual AMF single atomic insert: {raw_store_probe:?}"
        );
        assert_eq!(
            store.get("phase8-probe").unwrap().as_deref(),
            Some(b"native-grid".as_slice())
        );
        store
            .compare_delete("phase8-probe", b"native-grid")
            .unwrap();
        let services = DurableServiceRegistry::from_store(store.clone());
        let catalogue = DurableCatalogue::from_store(store.clone());
        let tenant = "tenant-a";
        let router = "router-a";
        let id = |s: &str| Identifier::parse(s).unwrap();
        let issued = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(1);
        let m = ConnectorManifest {
            format: 1,
            family: ConnectorFamily::Infrastructure,
            publisher: PublisherId::new("lab.publisher").unwrap(),
            key: PublisherKeyId::new("lab.key").unwrap(),
            tenant: TenantId::new(tenant).unwrap(),
            app_router: router.into(),
            service_id: "inventory".into(),
            provider_id: "ssdb-grid".into(),
            revision: 7,
            generation: 7,
            policy_revision: 7,
            issued_at_unix: issued,
            expires_at_unix: issued + 600,
            max_payload_bytes: 4096,
            max_result_bytes: 8192,
            operations: [("tools/call:lookup".into(), AmfEffect::Read)].into(),
        };
        let signer = SigningKey::from_bytes(&[73; 32]);
        let owner = SigningKey::from_bytes(&[93; 32]);
        let signed = SignedConnector {
            signature: signer.sign(&m.signing_bytes().unwrap()).to_bytes(),
            manifest: m.clone(),
        };
        services
            .register(
                &ServiceSpec {
                    service_id: id(&m.service_id),
                    kind: ServiceKind::Mcp,
                    tenant_id: id(tenant),
                    app_router_id: id(router),
                    operations: m.operations.keys().cloned().collect(),
                    write_operations: Default::default(),
                    max_payload_bytes: m.max_payload_bytes as usize,
                    max_result_bytes: m.max_result_bytes as usize,
                },
                7,
            )
            .unwrap();
        catalogue
            .publish_metadata(&ServiceRecord {
                tenant: id(tenant),
                service: id(&m.service_id),
                provider: id(&m.provider_id),
                revision: 7,
                metadata_digest: m.metadata_digest().unwrap(),
            })
            .unwrap();
        store
            .compare_put(
                &connector_record_key(tenant, router, &m.service_id).unwrap(),
                None,
                &signed.encode().unwrap(),
            )
            .unwrap();
        let authz = PublisherAuthorization::for_manifest(
            &m,
            signer.verifying_key().to_bytes(),
            m.issued_at_unix,
            m.expires_at_unix,
        )
        .unwrap();
        store
            .compare_put(
                &publisher_record_key(&m).unwrap(),
                None,
                &authz.encode(owner.sign(&authz.signing_bytes()).to_bytes()),
            )
            .unwrap();
        let private = |p: &Path, raw: &[u8]| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(p)
                .unwrap()
                .write_all(raw)
                .unwrap();
        };
        let cert = rcgen::generate_simple_self_signed(vec!["fixture.invalid".into()]).unwrap();
        let anchor = root.join("auth.der");
        private(&anchor, cert.cert.der());
        // Deliberately no TCP listener, login or request to this fixture issuer.
        let amf = root.join("amf.json");
        private(&amf,&serde_json::to_vec(&serde_json::json!({"tenant":tenant,"router":router,"policy_revision":7,
            "table":"catalogue","connection_file":desc("amf"),"publisher_owner_public_key":hex::encode(owner.verifying_key().to_bytes()),
            "auth":{"issuer":"https://fixture.invalid","client_id":"fixture-client","redirect":"https://fixture.invalid/callback","audience":"https://fixture.invalid/api","trust_anchor_der_file":anchor}})).unwrap());
        let mount = |app: &str, table: &str| {
            let p = desc(app);
            serde_json::json!({"connection_file":p,"connection_sha256":hashes(&p),"table":table})
        };
        let recovery = root.join("runtime.json");
        private(&recovery,&serde_json::to_vec(&serde_json::json!({"format":"zh-native-segmented-durable-v1","publisher":expected.publisher,
            "enrollment_generation":7,"base_sequence":record.sequence,"base_digest":hex::encode(record.digest),"manifest_sha256":hex::encode(manifest),"local_public_key":hex::encode(zh_platform::auth::public_from_seed(&seed)),
            "witness":mount("witness","current"),"publication":mount("manifest","snapshot"),"segments":[mount("segment","snapshot")],"journal":mount("journal","snapshot"),"cold_read_pace":{"max_requests_per_window":40,"window_seconds":61}})).unwrap());
        let seed_file = root.join("seed");
        private(&seed_file, &seed);
        let socket = root.join("runtime.sock");
        let status = root.join("status.json");
        let data = root.join("recovered");
        std::thread::sleep(Duration::from_secs(61));
        let child = Command::new(&executable)
            .arg("--trusted-amf-config")
            .arg(&amf)
            .arg("--trusted-segmented-recovery-config")
            .arg(&recovery)
            .arg(hashes(&recovery))
            .args(["--mode=host-os", "--platform-amf=enabled", "--seed-file"])
            .arg(&seed_file)
            .arg("--data-dir")
            .arg(&data)
            .arg("--socket")
            .arg(&socket)
            .arg("--worker")
            .arg(&worker)
            .arg("--status-file")
            .arg(&status)
            .stdout(Stdio::null())
            .stderr(Stdio::from(
                fs::File::create(root.join("runtime.log")).unwrap(),
            ))
            .spawn()
            .unwrap();
        let mut child = RuntimeChild(child);
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Ok(raw) = fs::read(&status) {
                let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                assert_eq!(value["platform_amf_state"], "bound");
                assert_eq!(value["fully_zero_activated"], false);
                break;
            }
            assert!(
                child.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "actual runtime refused: {}",
                fs::read_to_string(root.join("runtime.log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        let mut client = OwnerIpcClient::connect(&socket).unwrap();
        let mut request = empty_request("local_amf_status");
        request.input = "{}".into();
        let response = client.call(request).unwrap();
        assert!(response.ok);
        let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(value["local-llm"]["bound"], false);
        drop(client);
        drop(child);
        assert!(!data.join("durable").exists());
        assert_eq!(hashes(&old_path.join("durable/snapshot")), old_sha);
        println!(
            "SEGMENTED_NORMAL_RUNTIME_IPC_PASS actual native recovered HostOS runtime and signed AMF catalogue on existing Unix listener; no new TCP or external session/effect"
        );
    }

    #[test]
    #[ignore = "requires an exact qualified canonical GRID CLI; disposable synthetic lab only"]
    fn native_snapshot_sigkill_and_stale_or_corrupt_refusal() {
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        // The pinned endpoint is retained by the lab owner before engine death.
        let ep = bind().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let mut original = MemoryDurableStore::default();
        let r1 = original.put(KEY, 1, &vec![0x53; CHUNK + 31]).unwrap();
        let w1 = native.initialize(&r1).unwrap();
        assert_eq!(native.recover(w1), Ok(r1.clone()));
        assert_eq!(native.initialize(&r1), Err(SnapshotError::Stale));
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert_eq!(native.recover(w1), Ok(r1));
        let r2 = original.put(KEY, 2, &vec![0x21; CHUNK + 7]).unwrap();
        let w2 = native.replace(w1, &r2).unwrap();
        assert_eq!(native.recover(w2), Ok(r2.clone()));
        assert_eq!(native.recover(w1), Err(SnapshotError::Stale));

        // A process may die after staging but before head publication. An
        // occupied immutable chunk refuses further publication, not recovery.
        let r3 = original.put(KEY, 3, &vec![0x31; CHUNK + 9]).unwrap();
        let head3 = Head::from_record(&r3).unwrap();
        let h3key = head3.chunk_key(0);
        let mut req = Requests::new();
        bind()
            .insert(
                req.next().unwrap(),
                head3.row(0).unwrap(),
                &[
                    ScalarRef::Text(&h3key),
                    ScalarRef::Bytes(&r3.payload[..CHUNK]),
                ],
            )
            .unwrap();
        assert_eq!(native.replace(w2, &r3), Err(SnapshotError::WriteUnknown));
        assert_eq!(native.recover(w2), Ok(r2.clone()));

        // Change one authenticated stored chunk on this synthetic engine.
        // The independent head witness cannot accept a forged payload.
        let h2 = Head::from_record(&r2).unwrap();
        let s = bind();
        let Outcome::Data { version, .. } = s
            .read(req.next().unwrap(), h2.row(0).unwrap(), &[0, 1])
            .unwrap()
        else {
            panic!("missing fixture chunk")
        };
        s.update(
            req.next().unwrap(),
            h2.row(0).unwrap(),
            version,
            &[
                ScalarRef::Text(&h2.chunk_key(0)),
                ScalarRef::Bytes(&vec![0x41; CHUNK]),
            ],
        )
        .unwrap();
        assert_eq!(native.recover(w2), Err(SnapshotError::Malformed));
        assert_eq!(native.replace(w2, &r3), Err(SnapshotError::Malformed));
        println!("NATIVE-SNAPSHOT-SIGKILL-PASS exact durable frame, stale/orphan/corrupt refusal");
    }

    #[derive(Clone, Default)]
    struct LabWitness(
        std::sync::Arc<std::sync::Mutex<Option<zh_platform::durable::PublisherBoundWitness>>>,
    );
    impl zh_platform::durable::SsdbWitnessPublisher for LabWitness {
        fn publish_witness(
            &mut self,
            w: &zh_platform::durable::PublisherBoundWitness,
        ) -> Result<(), zh_platform::durable::DurableError> {
            use zh_platform::durable::DurableError as D;
            let mut current = self.0.lock().map_err(|_| D::WitnessRejected)?;
            if current.as_ref().is_some_and(|c| {
                w.sequence <= c.sequence
                    || w.generation != c.generation
                    || w.publisher != c.publisher
            }) {
                return Err(D::WitnessRejected);
            }
            *current = Some(w.clone());
            Ok(())
        }
        fn read_witness(
            &self,
        ) -> Result<
            Option<zh_platform::durable::PublisherBoundWitness>,
            zh_platform::durable::DurableError,
        > {
            Ok(self
                .0
                .lock()
                .map_err(|_| zh_platform::durable::DurableError::WitnessRejected)?
                .clone())
        }
    }

    #[test]
    #[ignore = "requires qualified canonical GRID CLI; synthetic independent witness only"]
    fn host_runtime_reopens_native_durable_state_without_local_fallback() {
        use zero_workload::contract::OperatingMode;
        use zh_platform::{
            durable::{FileDurableStore, PublisherBoundWitness, SsdbWitnessPublisher},
            host_runtime::HostRuntime,
            operating_state::ArcumIntegrationState,
        };
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-host-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        // Use the original file-backed runtime only as a disposable migration
        // source. The native runtime below never opens a local store.
        let old = root.join("old-source");
        let seed = [23u8; 32];
        let mut source =
            HostRuntime::create(&old, "/usr/bin/true", seed, OperatingMode::HostOs).unwrap();
        source.record_arcum_installation_detected().unwrap();
        drop(source);
        let old_store = FileDurableStore::open(old.join("durable")).unwrap();
        let record = old_store.get(KEY).unwrap().unwrap();
        drop(old_store);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let receipt = native.initialize(&record).unwrap();
        // Test-only independent custody retained outside the engine process.
        // Never use this in-memory witness as production anti-rollback.
        let mut owner = LabWitness::default();
        let first = PublisherBoundWitness {
            publisher: "zero.runtime.lab".into(),
            sequence: receipt.sequence,
            generation: 7,
            digest: receipt.record_digest,
        };
        owner.publish_witness(&first).unwrap();
        let store = NativeRuntimeDurable::open(native, owner.clone(), "zero.runtime.lab".into(), 7)
            .unwrap();
        let working = root.join("native-host");
        let mut runtime = HostRuntime::create_with_recovered_store(
            &working,
            "/usr/bin/true",
            seed,
            OperatingMode::HostOs,
            Box::new(store),
        )
        .unwrap();
        assert!(!working.join("durable").exists());
        assert_eq!(
            runtime.operating_state().effective_arcum_state(),
            ArcumIntegrationState::InstalledUnconfigured
        );
        runtime.record_arcum_configuration_validated().unwrap();
        assert!(!runtime.operating_state().global_management_authorized());
        drop(runtime);
        let current = owner.read_witness().unwrap().unwrap();
        assert!(current.sequence > first.sequence);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let store = NativeRuntimeDurable::open(native, owner.clone(), "zero.runtime.lab".into(), 7)
            .unwrap();
        let restarted = root.join("native-restart");
        let runtime = HostRuntime::create_with_recovered_store(
            &restarted,
            "/usr/bin/true",
            seed,
            OperatingMode::HostOs,
            Box::new(store),
        )
        .unwrap();
        assert_eq!(
            runtime.operating_state().effective_arcum_state(),
            ArcumIntegrationState::ConfiguredDisconnected
        );
        assert!(!runtime.operating_state().global_management_authorized());
        assert!(!restarted.join("durable").exists());
        drop(runtime);
        let stale = LabWitness(std::sync::Arc::new(std::sync::Mutex::new(Some(first))));
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert!(matches!(
            NativeRuntimeDurable::open(native, stale, "zero.runtime.lab".into(), 7),
            Err(zh_platform::durable::DurableError::RolledBack)
        ));
        println!(
            "HOST-NATIVE-SIGKILL-PASS actual platform operating state recovered, no local store or restored authority"
        );
    }
    #[test]
    #[ignore = "requires qualified canonical GRID CLI and disposable separate authority Rack"]
    fn host_runtime_persistent_native_witness_recovery() {
        use zero_workload::contract::OperatingMode;
        use zh_platform::{
            durable::{FileDurableStore, PublisherBoundWitness, SsdbWitnessPublisher},
            host_runtime::HostRuntime,
            operating_state::ArcumIntegrationState,
        };
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-host-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "witness",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "witness", "create", "current", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        let witness_descriptor = db.join("apps/witness/connection");
        let witness_socket = Endpoint::read(&witness_descriptor).unwrap().socket;
        let witness_bind = || {
            Session::open(&witness_descriptor)
                .unwrap()
                .bind("current")
                .unwrap()
        };
        let witness_ep = witness_bind().endpoint().clone();
        let await_witness = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while UnixStream::connect(&witness_socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        start(&mut lab, &bin, &db, &socket);
        await_witness();
        // Use the original file-backed runtime only as a disposable migration
        // source. The native runtime below never opens a local store.
        let old = root.join("old-source");
        let seed = [23u8; 32];
        let mut source =
            HostRuntime::create(&old, "/usr/bin/true", seed, OperatingMode::HostOs).unwrap();
        source.record_arcum_installation_detected().unwrap();
        drop(source);
        let old_store = FileDurableStore::open(old.join("durable")).unwrap();
        let record = old_store.get(KEY).unwrap().unwrap();
        drop(old_store);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let receipt = native.initialize(&record).unwrap();
        // The actual witness is a separate authority Rack of this one
        // disposable engine, not another database or whole-host trust anchor.
        let mut owner =
            NativeWitnessStore::new(witness_bind(), &witness_ep, "zero.runtime.lab".into(), 7)
                .unwrap();
        let first = PublisherBoundWitness {
            publisher: "zero.runtime.lab".into(),
            sequence: receipt.sequence,
            generation: 7,
            digest: receipt.record_digest,
        };
        owner.initialize(&first).unwrap();
        let crossed = NativeWitnessStore::new(bind(), &ep, "zero.runtime.lab".into(), 7).unwrap();
        let other_data = NativeSnapshot::new(bind(), &ep).unwrap();
        assert!(matches!(
            NativeRuntimeDurable::open_paired(other_data, crossed, "zero.runtime.lab".into(), 7),
            Err(zh_platform::durable::DurableError::WitnessRejected)
        ));
        let store =
            NativeRuntimeDurable::open_paired(native, owner, "zero.runtime.lab".into(), 7).unwrap();
        let working = root.join("native-host");
        let mut runtime = HostRuntime::create_with_recovered_store(
            &working,
            "/usr/bin/true",
            seed,
            OperatingMode::HostOs,
            Box::new(store),
        )
        .unwrap();
        assert!(!working.join("durable").exists());
        assert_eq!(
            runtime.operating_state().effective_arcum_state(),
            ArcumIntegrationState::InstalledUnconfigured
        );
        runtime.record_arcum_configuration_validated().unwrap();
        assert!(!runtime.operating_state().global_management_authorized());
        drop(runtime);
        let owner =
            NativeWitnessStore::new(witness_bind(), &witness_ep, "zero.runtime.lab".into(), 7)
                .unwrap();
        let current = owner.read_witness().unwrap().unwrap();
        drop(owner);
        assert!(current.sequence > first.sequence);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        await_witness();
        let mut owner =
            NativeWitnessStore::new(witness_bind(), &witness_ep, "zero.runtime.lab".into(), 7)
                .unwrap();
        assert_eq!(owner.read_witness().unwrap(), Some(current));
        assert!(owner.publish_witness(&first).is_err());
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert_eq!(native.recover(receipt), Err(SnapshotError::Stale));
        #[cfg(feature = "external-auth")]
        let store: Box<dyn zh_platform::durable::DurableStore + Send> = {
            drop((native, owner));
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let public = zh_platform::auth::public_from_seed(&seed);
            let config = serde_json::json!({
                "format":"zh-native-durable-v1","publisher":"zero.runtime.lab",
                "enrollment_generation":7,"local_public_key":hex::encode(public),
                "data":{"connection_file":descriptor,
                    "connection_sha256":format!("{:x}",Sha256::digest(fs::read(&descriptor).unwrap())),
                    "table":"snapshot"},
                "witness":{"connection_file":witness_descriptor,
                    "connection_sha256":format!("{:x}",Sha256::digest(fs::read(&witness_descriptor).unwrap())),
                    "table":"current"}
            });
            let config_path = root.join("native-recovery.json");
            let bytes = serde_json::to_vec(&config).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&config_path)
                .unwrap()
                .write_all(&bytes)
                .unwrap();
            assert!(
                crate::startup::prepare_recovered_runtime(&config_path, &"0".repeat(64)).is_err()
            );
            let mut wrong = config;
            wrong["data"]["connection_sha256"] = serde_json::Value::String("0".repeat(64));
            let wrong_path = root.join("wrong-native-recovery.json");
            let wrong_bytes = serde_json::to_vec(&wrong).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&wrong_path)
                .unwrap()
                .write_all(&wrong_bytes)
                .unwrap();
            assert!(
                crate::startup::prepare_recovered_runtime(
                    &wrong_path,
                    &format!("{:x}", Sha256::digest(&wrong_bytes))
                )
                .is_err()
            );
            let recovered = crate::startup::prepare_recovered_runtime(
                &config_path,
                &format!("{:x}", Sha256::digest(&bytes)),
            )
            .unwrap();
            assert_eq!(recovered.expected_local_public_key, public);
            recovered.store
        };
        #[cfg(not(feature = "external-auth"))]
        let store: Box<dyn zh_platform::durable::DurableStore + Send> = Box::new(
            NativeRuntimeDurable::open_paired(native, owner, "zero.runtime.lab".into(), 7).unwrap(),
        );
        let restarted = root.join("native-restart");
        let runtime = HostRuntime::create_with_recovered_store(
            &restarted,
            "/usr/bin/true",
            seed,
            OperatingMode::HostOs,
            store,
        )
        .unwrap();
        assert_eq!(
            runtime.operating_state().effective_arcum_state(),
            ArcumIntegrationState::ConfiguredDisconnected
        );
        assert!(!runtime.operating_state().global_management_authorized());
        assert!(!restarted.join("durable").exists());
        drop(runtime);
        println!(
            "HOST-PERSISTENT-WITNESS-SIGKILL-PASS native separate Rack witness and platform state recovered; old witness publication refused"
        );
    }

    #[test]
    #[ignore = "requires qualified canonical GRID CLI; synthetic multi-page recovery"]
    fn native_snapshot_recovers_across_projection_pages() {
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-pages-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let mut memory = MemoryDurableStore::default();
        // Eight full physical chunks require more than one page at the
        // original 65536-byte output limit. Every chunk remains checked.
        let record = memory.put(KEY, 1, &vec![0x42; CHUNK * 7 + 75]).unwrap();
        let witness = native.initialize(&record).unwrap();
        assert_eq!(native.recover(witness), Ok(record.clone()));
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert_eq!(native.recover(witness), Ok(record));
        println!(
            "NATIVE-PAGED-RECOVERY-PASS eight chunks, unchanged signed output and wake limits"
        );
    }

    #[test]
    #[ignore = "requires qualified canonical GRID CLI; disposable incremental snapshot lab"]
    fn native_delta_cas_generation_fence_and_crash() {
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-delta-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let mut memory = MemoryDurableStore::default();
        let old: Vec<u8> = (0..(CHUNK * 4 + 13)).map(|i| (i % 251) as u8).collect();
        let r1 = memory.put(KEY, 1, &old).unwrap();
        let w1 = native.initialize(&r1).unwrap();
        let (mut cached, mut generation) = native.recover_observed(w1).unwrap();
        let mut payload = old.clone();
        payload.splice(29..35, b"first inserted edit".iter().copied());
        let r2 = memory.put(KEY, 2, &payload).unwrap();
        let (w2, g2) = native.replace_delta(w1, &cached, generation, &r2).unwrap();
        let (_, head) = native.head(&mut Requests::new()).unwrap().unwrap();
        assert_eq!(head.depth(), 1);
        assert!(head.delta.unwrap().patch_len < CHUNK);
        cached = r2;
        generation = g2;
        payload.splice(15_000..15_010, b"second edit".iter().copied());
        let r3 = memory.put(KEY, 3, &payload).unwrap();
        let (w3, _) = native.replace_delta(w2, &cached, generation, &r3).unwrap();
        assert_eq!(native.recover(w3), Ok(r3.clone()));
        assert_eq!(native.recover(w2), Err(SnapshotError::Stale));
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let (cached, generation) = native.recover_observed(w3).unwrap();
        assert_eq!(cached, r3);
        // Changed parent bytes while the current head is unchanged must not
        // be accepted as the base of another incremental publication.
        let old_head = Head::from_record(&r1).unwrap();
        let session = bind();
        let mut req = Requests::new();
        let Outcome::Data { version, .. } = session
            .read(req.next().unwrap(), old_head.row(0).unwrap(), &[0, 1])
            .unwrap()
        else {
            panic!("missing synthetic parent chunk")
        };
        session
            .update(
                req.next().unwrap(),
                old_head.row(0).unwrap(),
                version,
                &[
                    ScalarRef::Text(&old_head.chunk_key(0)),
                    ScalarRef::Bytes(&vec![0x44; CHUNK]),
                ],
            )
            .unwrap();
        payload.push(5);
        let r4 = memory.put(KEY, 4, &payload).unwrap();
        assert_eq!(
            native.replace_delta(w3, &cached, generation, &r4),
            Err(SnapshotError::Stale)
        );
        assert_eq!(native.recover(w3), Err(SnapshotError::Malformed));
        println!(
            "NATIVE-DELTA-SIGKILL-PASS two incremental CAS publications recovered; intervening write refused"
        );
    }
    #[test]
    #[ignore = "requires qualified canonical GRID CLI; disposable incremental snapshot lab"]
    fn native_delta_anchor_squash_survives_crash() {
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        let expected = std::env::var("ARCUM_SSDB_SHA256").unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            expected
        );
        let root = std::env::temp_dir().join(format!("zhs-squash-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let mut memory = MemoryDurableStore::default();
        let old: Vec<u8> = (0..(CHUNK * 4 + 13)).map(|i| (i % 251) as u8).collect();
        let r1 = memory.put(KEY, 1, &old).unwrap();
        let w1 = native.initialize(&r1).unwrap();
        let (mut cached, mut generation) = native.recover_observed(w1).unwrap();
        let mut payload = old.clone();
        payload.splice(29..35, b"first inserted edit".iter().copied());
        let r2 = memory.put(KEY, 2, &payload).unwrap();
        let (w2, g2) = native.replace_delta(w1, &cached, generation, &r2).unwrap();
        let (_, head) = native.head(&mut Requests::new()).unwrap().unwrap();
        assert_eq!(head.depth(), 1);
        assert!(head.delta.unwrap().patch_len < CHUNK);
        cached = r2;
        generation = g2;
        payload.splice(15_000..15_010, b"second edit".iter().copied());
        let r3 = memory.put(KEY, 3, &payload).unwrap();
        let (w3, _) = native.replace_delta(w2, &cached, generation, &r3).unwrap();
        assert_eq!(native.recover(w3), Ok(r3.clone()));
        assert_eq!(native.recover(w2), Err(SnapshotError::Stale));
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        // Preserve the original 100-wake enrollment and allow its normal
        // 60-second window to expire before the next independent phase.
        std::thread::sleep(std::time::Duration::from_secs(61));
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let (cached, generation) = native.recover_observed(w3).unwrap();
        assert_eq!(cached, r3);
        let anchor = Head::from_record(&r1).unwrap();
        payload.splice(300..304, b"third edit".iter().copied());
        let r4 = memory.put(KEY, 4, &payload).unwrap();
        let (w4, _, head, compacted) = native
            .replace_delta_anchored(w3, &cached, generation, &r4, Some((anchor, &r1)))
            .unwrap();
        assert!(compacted);
        assert_eq!(head.depth(), 1);
        assert_eq!(head.delta.unwrap().parent_revision, r1.revision);
        assert!(native.recover(w4).is_ok_and(|record| record == r4));
        assert_eq!(native.recover(w3), Err(SnapshotError::Stale));
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert!(native.recover(w4).is_ok_and(|record| record == r4));
        println!(
            "NATIVE-ANCHOR-SQUASH-PASS exact retained ancestor, depth one and SIGKILL recovery"
        );
    }
    #[test]
    #[ignore = "requires qualified canonical GRID CLI; dedicated offline import fixture"]
    fn native_high_revision_initial_import_resumes_after_crash() {
        use zh_platform::durable::PublisherBoundWitness;
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-import-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "runtime",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "runtime", "create", "snapshot", "!text", "bytes",
            ],
        );
        cli(
            &bin,
            &[
                "enroll",
                dbs,
                "witness",
                "private",
                "wake_maximum=100",
                "records=64",
                "request_bytes=16384",
                "output_bytes=65536",
            ],
        );
        cli(
            &bin,
            &[
                "table", dbs, "witness", "create", "current", "!text", "bytes",
            ],
        );
        let descriptor = db.join("apps/runtime/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let ep = bind().endpoint().clone();
        let witness_descriptor = db.join("apps/witness/connection");
        let witness_socket = Endpoint::read(&witness_descriptor).unwrap().socket;
        let witness_bind = || {
            Session::open(&witness_descriptor)
                .unwrap()
                .bind("current")
                .unwrap()
        };
        let witness_ep = witness_bind().endpoint().clone();
        let await_witness = || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while UnixStream::connect(&witness_socket).is_err() {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        start(&mut lab, &bin, &db, &socket);
        await_witness();
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let payload: Vec<u8> = (0..(CHUNK * 8 + 23)).map(|i| (i % 251) as u8).collect();
        let record = DurableRecord {
            key: KEY.into(),
            revision: 18_942,
            sequence: 18_942,
            digest: record_digest(18_942, 18_942, &payload),
            payload,
        };
        let expected = PublisherBoundWitness {
            publisher: "synthetic-migration".into(),
            generation: 1,
            sequence: record.sequence,
            digest: record.digest,
        };
        let mut authority = NativeWitnessStore::new(
            witness_bind(),
            &witness_ep,
            expected.publisher.clone(),
            expected.generation,
        )
        .unwrap();
        authority.initialize(&expected).unwrap();
        let crossed =
            NativeWitnessStore::new(bind(), &ep, expected.publisher.clone(), expected.generation)
                .unwrap();
        assert!(matches!(
            native.begin_initial_import(&crossed, &record, expected.clone()),
            Err(SnapshotError::Scope)
        ));
        let mut wrong = expected.clone();
        wrong.digest[0] ^= 1;
        assert!(matches!(
            native.begin_initial_import(&authority, &record, wrong),
            Err(SnapshotError::Scope)
        ));
        let mut import = native
            .begin_initial_import(&authority, &record, expected.clone())
            .unwrap();
        assert_eq!(import.advance(), Ok(ImportProgress::Observed { chunks: 0 }));
        let staged = import.advance();
        assert!(
            matches!(staged, Ok(ImportProgress::Staged { chunks: 1..=8 })),
            "{staged:?}"
        );
        assert!(native.head(&mut Requests::new()).unwrap().is_none());
        drop(import);
        drop(authority);
        drop(native);
        let mut child = lab.child.take().unwrap();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        start(&mut lab, &bin, &db, &socket);
        await_witness();
        std::thread::sleep(std::time::Duration::from_secs(61));
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        let authority = NativeWitnessStore::new(
            witness_bind(),
            &witness_ep,
            expected.publisher.clone(),
            expected.generation,
        )
        .unwrap();
        let mut import = native
            .begin_initial_import(&authority, &record, expected.clone())
            .unwrap();
        assert!(matches!(
            import.advance(),
            Ok(ImportProgress::Observed { chunks: 1..=8 })
        ));
        for _ in 0..12 {
            if import.advance().unwrap() == ImportProgress::Ready {
                break;
            }
        }
        let witness = import.finish().unwrap();
        assert_eq!(witness.revision, 18_942);
        assert!(native.recover(witness).is_ok_and(|r| r == record));
        assert!(matches!(
            native.begin_initial_import(&authority, &record, expected),
            Err(SnapshotError::Stale)
        ));
        let (_, head) = native.head(&mut Requests::new()).unwrap().unwrap();
        assert!(head.migrated_base);
        assert_eq!(head.row(0).unwrap(), MAX_CHUNKS as u64 + 2);
        println!(
            "NATIVE-HIGH-REVISION-IMPORT-PASS preserved logical revision, exact prefix reconciled after SIGKILL, no premature head"
        );
        // The same authenticated source is read through the actual runtime
        // store, not a simulated page reader. Shared pacing spans open/get.
        let pace = ColdReadPace::new(16, 61).unwrap();
        let started = std::time::Instant::now();
        let mut store = NativeRuntimeDurable::open_paired_with_cold_read_pace(
            native,
            authority,
            "synthetic-migration".into(),
            1,
            Some(pace),
        )
        .unwrap();
        assert!(store.get(KEY).unwrap().is_some_and(|r| r == record));
        assert!(store.get(KEY).unwrap().is_some_and(|r| r == record));
        assert!(started.elapsed() >= std::time::Duration::from_secs(60));
        println!(
            "NATIVE-COLD-READ-PACE-PASS full actual runtime reads across natural authority window, unchanged quota"
        );
        let mut next = record.payload.clone();
        next.extend_from_slice(b"verified post-import write");
        let saved = store.put(KEY, 18_943, &next).unwrap();
        assert_eq!(saved.sequence, 18_943);
        let pin = store.current;
        drop(store);
        let reopened = NativeSnapshot::new(bind(), &ep).unwrap();
        assert!(reopened.recover(pin).is_ok_and(|r| r == saved));
        let witness =
            NativeWitnessStore::new(witness_bind(), &witness_ep, "synthetic-migration".into(), 1)
                .unwrap();
        use zh_platform::durable::SsdbWitnessPublisher;
        assert_eq!(
            witness.read_witness().unwrap().unwrap().digest,
            saved.digest
        );
        println!(
            "NATIVE-MIGRATED-WRITE-PASS post-import delta and separate current witness verified"
        );
    }
    #[test]
    fn cold_read_pace_bounds_are_explicit() {
        assert!(ColdReadPace::new(15, 61).is_err());
        assert!(ColdReadPace::new(65, 61).is_err());
        assert!(ColdReadPace::new(16, 60).is_err());
        assert!(ColdReadPace::new(16, 121).is_err());
        assert!(ColdReadPace::new(16, 61).is_ok());
    }
    #[cfg(feature = "external-auth")]
    #[test]
    #[ignore = "requires canonical GRID CLI; disposable owner-pinned checkpoint import"]
    fn native_owner_pinned_checkpoint_operator_import() {
        owner_pinned_checkpoint_case(None);
    }
    #[cfg(feature = "external-auth")]
    pub(super) fn owner_pinned_checkpoint_case(scale: Option<usize>) {
        use crate::startup::import_checkpointed_native;
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use zh_platform::durable::{FileDurableStore, PublisherBoundWitness, SsdbWitnessPublisher};
        let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_SSDB_SHA256").unwrap()
        );
        let root = std::env::temp_dir().join(format!("zhs-ownerimport-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut lab = Lab {
            root: root.clone(),
            child: None,
        };
        let db = root.join("db");
        let dbs = db.to_str().unwrap();
        cli(&bin, &["init", dbs]);
        for (app, table) in [("runtime", "snapshot"), ("witness", "current")] {
            cli(
                &bin,
                &[
                    "enroll",
                    dbs,
                    app,
                    "private",
                    "wake_maximum=100",
                    "records=64",
                    "request_bytes=16384",
                    "output_bytes=65536",
                ],
            );
            cli(
                &bin,
                &["table", dbs, app, "create", table, "!text", "bytes"],
            );
        }
        let descriptor = db.join("apps/runtime/connection");
        let wd = db.join("apps/witness/connection");
        let socket = Endpoint::read(&descriptor).unwrap().socket;
        let ws = Endpoint::read(&wd).unwrap().socket;
        let bind = || {
            Session::open(&descriptor)
                .unwrap()
                .bind("snapshot")
                .unwrap()
        };
        let wb = || Session::open(&wd).unwrap().bind("current").unwrap();
        let ep = bind().endpoint().clone();
        let wep = wb().endpoint().clone();
        start(&mut lab, &bin, &db, &socket);
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(&ws).is_err() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        let backup = root.join("checkpoint-source");
        fs::DirBuilder::new().mode(0o700).create(&backup).unwrap();
        let mut source = FileDurableStore::open(&backup).unwrap();
        let payload: Vec<u8> = match scale {
            None => (0..(CHUNK * 2 + 19)).map(|i| (i % 251) as u8).collect(),
            Some(n) => {
                assert!((1_048_576..=20_635_145).contains(&n));
                // Exact-size synthetic JSON, not the installed live snapshot.
                let prefix = b"{\"synthetic\":\"";
                let suffix = b"\"}";
                let mut data = Vec::with_capacity(n);
                data.extend_from_slice(prefix);
                data.resize(n - suffix.len(), b'a');
                data.extend_from_slice(suffix);
                assert_eq!(data.len(), n);
                data
            }
        };
        let record = source.put(KEY, 18_942, &payload).unwrap();
        source.checkpoint().unwrap();
        drop(source);
        for name in ["snapshot", "floor", "append.log"] {
            fs::set_permissions(backup.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let hashes = |p: &Path| format!("{:x}", Sha256::digest(fs::read(p).unwrap()));
        let before = [
            hashes(&backup.join("snapshot")),
            hashes(&backup.join("floor")),
            hashes(&backup.join("append.log")),
        ];
        let mut owner =
            NativeWitnessStore::new(wb(), &wep, "lab.checkpoint.operator".into(), 7).unwrap();
        let current = PublisherBoundWitness {
            publisher: "lab.checkpoint.operator".into(),
            generation: 7,
            sequence: record.sequence,
            digest: record.digest,
        };
        owner.initialize(&current).unwrap();
        let write_cfg = |name: &str, v: &serde_json::Value| {
            let p = root.join(name);
            let bytes = serde_json::to_vec(v).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .unwrap()
                .write_all(&bytes)
                .unwrap();
            let sha = format!("{:x}", Sha256::digest(&bytes));
            (p, sha)
        };
        let (recovery, recovery_sha) = write_cfg(
            "recovery.json",
            &serde_json::json!({
                "format":"zh-native-durable-v1","publisher":current.publisher,
                "enrollment_generation":7,"local_public_key":hex::encode(zh_platform::auth::public_from_seed(&[23u8;32])),
                "data":{"connection_file":descriptor,"connection_sha256":hashes(&descriptor),"table":"snapshot"},
                "witness":{"connection_file":wd,"connection_sha256":hashes(&wd),"table":"current"}
            }),
        );
        let mut plan = serde_json::json!({"format":"zh-native-initial-import-v1","recovery_config_sha256":recovery_sha,
            "source_backup_directory":backup,"snapshot_sha256":before[0],"floor_sha256":before[1],"empty_log_sha256":before[2],
            "max_steps":if scale.is_some(){4096}else{8},"steps_per_window":4,"window_seconds":61,"permit_finalize":false});
        let (stage, stage_sha) = write_cfg("stage.json", &plan);
        let mut wrong = plan.clone();
        wrong["snapshot_sha256"] = serde_json::Value::String("0".repeat(64));
        let (wrong_path, wrong_sha) = write_cfg("wrong-source.json", &wrong);
        assert!(
            import_checkpointed_native(&recovery, &recovery_sha, &wrong_path, &wrong_sha, false)
                .is_err()
        );
        assert!(
            import_checkpointed_native(&recovery, &recovery_sha, &stage, &"0".repeat(64), false)
                .is_err()
        );
        assert!(
            import_checkpointed_native(&recovery, &recovery_sha, &stage, &stage_sha, true).is_err()
        );
        let import_bin = PathBuf::from(
            std::env::var_os("ARCUM_IMPORT_BIN").expect("qualified actual import CLI"),
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&import_bin).unwrap())),
            std::env::var("ARCUM_IMPORT_BIN_SHA256").unwrap()
        );
        let native = NativeSnapshot::new(bind(), &ep).unwrap();
        assert!(native.head(&mut Requests::new()).unwrap().is_none());
        if scale.is_none() {
            let output = Command::new(&import_bin)
                .arg("--native-import-stage")
                .arg(&recovery)
                .arg(&recovery_sha)
                .arg(&stage)
                .arg(&stage_sha)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "actual stage CLI refused: {}",
                output.status
            );
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .contains("verified_chunks=3 ready=true head_not_published=true")
            );
            assert!(native.head(&mut Requests::new()).unwrap().is_none());
        }
        plan["permit_finalize"] = serde_json::Value::Bool(true);
        let (finish, finish_sha) = write_cfg("finish.json", &plan);
        let output = Command::new(&import_bin)
            .arg("--native-import-finish")
            .arg(&recovery)
            .arg(&recovery_sha)
            .arg(&finish)
            .arg(&finish_sha)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "actual finish CLI refused: {}",
            output.status
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!(
            "revision=18942 sequence={}; no runtime started",
            record.sequence
        )));
        assert_eq!(owner.read_witness().unwrap(), Some(current.clone()));
        if scale.is_some() {
            // Fresh cold-recovery authority window after the last staging batch.
            std::thread::sleep(Duration::from_secs(61));
            let pace = ColdReadPace::new(40, 61).unwrap();
            let store = NativeRuntimeDurable::open_paired_with_cold_read_pace(
                native,
                owner,
                current.publisher.clone(),
                current.generation,
                Some(pace),
            )
            .unwrap();
            assert!(store.get(KEY).unwrap().is_some_and(|r| r == record));
        } else {
            let (v, h) = native.head(&mut Requests::new()).unwrap().unwrap();
            assert!(native.recover(h.witness(v)).is_ok_and(|r| r == record));
        }
        assert_eq!(
            [
                hashes(&backup.join("snapshot")),
                hashes(&backup.join("floor")),
                hashes(&backup.join("append.log"))
            ],
            before
        );
        if let Some(n) = scale {
            use std::os::unix::fs::MetadataExt;
            fn allocated(p: &Path) -> u64 {
                fs::read_dir(p)
                    .unwrap()
                    .map(|e| {
                        let e = e.unwrap();
                        let m = e.metadata().unwrap();
                        if m.is_dir() {
                            allocated(&e.path())
                        } else {
                            m.blocks() * 512
                        }
                    })
                    .sum()
            }
            println!(
                "NATIVE-SCALE-PASS synthetic_payload_bytes={n} native_allocated_bytes={} exact_source=true current_witness=true",
                allocated(&db)
            );
        } else {
            println!(
                "NATIVE-OWNER-PINNED-IMPORT-PASS exact backup/floor/empty log, staged head absent, explicit finalize, source bytes unchanged"
            );
        }
    }
}

#[cfg(all(test, feature = "external-auth"))]
mod scale_tests {
    #[test]
    #[ignore = "requires actual canonical GRID and import CLI; bounded synthetic scale qualification"]
    fn native_owner_pinned_scale() {
        let n = std::env::var("ARCUM_SCALE_IMPORT_BYTES")
            .expect("explicit lab byte budget")
            .parse()
            .unwrap();
        super::tests::owner_pinned_checkpoint_case(Some(n));
    }
}
