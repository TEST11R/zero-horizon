//! Bounded post-import delta journal in one explicitly pinned canonical GRID Rack.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No serving startup, auto-provisioning, automatic retry, or implicit compaction.
use super::super::{
    CHUNK, ColdReadPace, KEY, NativeSnapshot, NativeWitnessStore, Requests, SnapshotError,
    durable_error, record_digest,
};
use super::{RecoveredBase, Scope, current, recover_base, verify_generations};
use crate::snapshot_delta::{MAX_DELTA_BYTES, apply_delta, encode_delta};
use libssdb::client::{Scalar, ScalarRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zh_platform::durable::{
    DurableError, DurableRecord, DurableStore, PublisherBoundWitness, SsdbWitnessPublisher,
};

const HEAD_KEY: &str = "@zh-segmented-journal/head/v1";
const FORMAT: &str = "zh-segmented-journal-v1";
const MAX_ENTRIES: usize = 64;
const STRIDE: u64 = 1 + MAX_DELTA_BYTES.div_ceil(CHUNK) as u64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    format: String,
    base_manifest: [u8; 32],
    scope: Scope,
    entries: usize,
    revision: u64,
    sequence: u64,
    digest: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    revision: u64,
    sequence: u64,
    digest: [u8; 32],
    parent_digest: [u8; 32],
    patch_len: usize,
    patch_digest: [u8; 32],
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, SnapshotError> {
    let bytes = serde_json::to_vec(v).map_err(|_| SnapshotError::Malformed)?;
    if bytes.len() > CHUNK {
        return Err(SnapshotError::Limit);
    }
    Ok(bytes)
}
fn decode<T: Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, SnapshotError> {
    if bytes.len() > CHUNK {
        return Err(SnapshotError::Limit);
    }
    let value: T = serde_json::from_slice(bytes).map_err(|_| SnapshotError::Malformed)?;
    if encode(&value)? != bytes {
        return Err(SnapshotError::Malformed);
    }
    Ok(value)
}
fn entry_row(index: usize) -> Result<u64, SnapshotError> {
    if index >= MAX_ENTRIES {
        return Err(SnapshotError::Limit);
    }
    Ok(2 + index as u64 * STRIDE)
}
fn entry_key(index: usize) -> String {
    format!("@zh-segmented-journal/v1/{index}/meta")
}
fn patch_key(index: usize, chunk: usize) -> String {
    format!("@zh-segmented-journal/v1/{index}/{chunk}")
}
fn expected_for(base: &PublisherBoundWitness, record: &DurableRecord) -> PublisherBoundWitness {
    PublisherBoundWitness {
        publisher: base.publisher.clone(),
        generation: base.generation,
        sequence: record.sequence,
        digest: record.digest,
    }
}
fn scope(base: &RecoveredBase, journal: &NativeSnapshot) -> Result<Scope, SnapshotError> {
    let j = Scope::from_endpoint(journal.session.endpoint())?;
    let m = &base.manifest;
    if j.building != m.witness.building
        || std::iter::once(&m.witness)
            .chain(std::iter::once(&m.publication))
            .chain(m.segments.iter().map(|s| &s.scope))
            .any(|s| s.flat == j.flat || s.principal == j.principal)
    {
        return Err(SnapshotError::Scope);
    }
    Ok(j)
}
fn read_exact(
    j: &NativeSnapshot,
    row: u64,
    k: &str,
    req: &mut Requests,
) -> Result<(u64, Vec<u8>), SnapshotError> {
    let (version, key, bytes) = j.read(row, req)?.ok_or(SnapshotError::Missing)?;
    if key != k {
        return Err(SnapshotError::Malformed);
    }
    Ok((version, bytes))
}
fn check_rows(
    j: &NativeSnapshot,
    generation: u64,
    schema: u64,
    rows: &[(u64, String)],
    req: &mut Requests,
) -> Result<(), SnapshotError> {
    let view = j
        .session
        .projection_snapshot(req.next()?)
        .map_err(|_| SnapshotError::Unavailable)?;
    if view.generation() != generation || view.schema_revision() != schema {
        return Err(SnapshotError::Stale);
    }
    let max = j.session.endpoint().records.min(64);
    if max == 0 {
        return Err(SnapshotError::Limit);
    }
    let mut index = 0;
    let mut after = None;
    loop {
        let page = view
            .page(req.next()?, &[0], after, max as u8)
            .map_err(|_| SnapshotError::Unavailable)?;
        for row in &page.rows {
            let (id, key) = rows.get(index).ok_or(SnapshotError::Malformed)?;
            let [Scalar::Text(observed)] = row.values.as_slice() else {
                return Err(SnapshotError::Malformed);
            };
            if row.row != *id || row.version == 0 || observed != key {
                return Err(SnapshotError::Malformed);
            }
            index += 1;
        }
        match page.next_after {
            None => break,
            Some(cursor) => {
                if page.rows.last().is_none_or(|r| r.row != cursor) {
                    return Err(SnapshotError::Malformed);
                }
                after = Some(cursor);
            }
        }
    }
    if index != rows.len() {
        return Err(SnapshotError::Missing);
    }
    view.verify_current(req.next()?)
        .map_err(|_| SnapshotError::Stale)
}

struct RecoveredJournal {
    record: DurableRecord,
    generation: u64,
    head_version: Option<u64>,
    entries: usize,
}
fn recover_journal(
    base: &RecoveredBase,
    journal: &NativeSnapshot,
    journal_scope: &Scope,
    base_manifest: [u8; 32],
    expected: &PublisherBoundWitness,
    req: &mut Requests,
) -> Result<RecoveredJournal, SnapshotError> {
    let view = journal
        .session
        .projection_snapshot(req.next()?)
        .map_err(|_| SnapshotError::Unavailable)?;
    if view.schema_revision() != journal_scope.schema {
        return Err(SnapshotError::Stale);
    }
    let generation = view.generation();
    let mut record = base.record.clone();
    let Some((version, key, bytes)) = journal.read(1, req)? else {
        if expected.sequence != record.sequence || expected.digest != record.digest {
            return Err(SnapshotError::Stale);
        }
        check_rows(journal, generation, journal_scope.schema, &[], req)?;
        return Ok(RecoveredJournal {
            record,
            generation,
            head_version: None,
            entries: 0,
        });
    };
    if key != HEAD_KEY {
        return Err(SnapshotError::Malformed);
    }
    let head: Head = decode(&bytes)?;
    if head.format != FORMAT
        || head.base_manifest != base_manifest
        || &head.scope != journal_scope
        || head.entries == 0
        || head.entries > MAX_ENTRIES
        || head.sequence != expected.sequence
        || head.digest != expected.digest
        || record.sequence.checked_add(head.entries as u64) != Some(head.sequence)
    {
        return Err(SnapshotError::Stale);
    }
    let mut rows = vec![(1, HEAD_KEY.to_owned())];
    for index in 0..head.entries {
        let row = entry_row(index)?;
        let k = entry_key(index);
        let (_, meta) = read_exact(journal, row, &k, req)?;
        rows.push((row, k));
        let entry: Entry = decode(&meta)?;
        if entry.revision <= record.revision
            || record.sequence.checked_add(1) != Some(entry.sequence)
            || entry.parent_digest != record.digest
            || entry.patch_len == 0
            || entry.patch_len > MAX_DELTA_BYTES
        {
            return Err(SnapshotError::Malformed);
        }
        let mut patch = Vec::with_capacity(entry.patch_len);
        for chunk in 0..entry.patch_len.div_ceil(CHUNK) {
            let id = row + chunk as u64 + 1;
            let k = patch_key(index, chunk);
            let (_, bytes) = read_exact(journal, id, &k, req)?;
            rows.push((id, k));
            if bytes.len() != (entry.patch_len - chunk * CHUNK).min(CHUNK) {
                return Err(SnapshotError::Malformed);
            }
            patch.extend_from_slice(&bytes);
        }
        if <[u8; 32]>::from(Sha256::digest(&patch)) != entry.patch_digest {
            return Err(SnapshotError::Malformed);
        }
        let payload = apply_delta(&record.payload, &patch).map_err(|_| SnapshotError::Malformed)?;
        if record_digest(entry.revision, entry.sequence, &payload) != entry.digest {
            return Err(SnapshotError::Malformed);
        }
        record = DurableRecord {
            key: KEY.into(),
            revision: entry.revision,
            sequence: entry.sequence,
            payload,
            digest: entry.digest,
        };
    }
    if record.revision != head.revision
        || record.sequence != expected.sequence
        || record.digest != expected.digest
    {
        return Err(SnapshotError::Stale);
    }
    check_rows(journal, generation, journal_scope.schema, &rows, req)?;
    Ok(RecoveredJournal {
        record,
        generation,
        head_version: Some(version),
        entries: head.entries,
    })
}

/// A verified runtime cache, fenced by all actual Rack generations and an
/// independent current witness. This bounded journal never rotates implicitly.
pub struct SegmentedRuntimeDurable {
    authority: NativeWitnessStore,
    publication: NativeSnapshot,
    racks: Vec<NativeSnapshot>,
    journal: NativeSnapshot,
    base_expected: PublisherBoundWitness,
    base_manifest: [u8; 32],
    base: RecoveredBase,
    journal_scope: Scope,
    head_version: Option<u64>,
    entries: usize,
    journal_generation: u64,
    cached: DurableRecord,
    poisoned: bool,
}
impl SegmentedRuntimeDurable {
    pub fn open(
        authority: NativeWitnessStore,
        publication: NativeSnapshot,
        racks: Vec<NativeSnapshot>,
        journal: NativeSnapshot,
        base_expected: PublisherBoundWitness,
        base_manifest: [u8; 32],
        pace: Option<ColdReadPace>,
    ) -> Result<Self, DurableError> {
        let independent = authority.read_witness()?.ok_or(DurableError::Missing)?;
        let base = recover_base(
            &authority,
            &publication,
            &racks,
            &base_expected,
            &independent,
            base_manifest,
            pace.clone(),
        )
        .map_err(durable_error)?;
        let journal_scope = scope(&base, &journal).map_err(durable_error)?;
        let j = recover_journal(
            &base,
            &journal,
            &journal_scope,
            base_manifest,
            &independent,
            &mut Requests::cold(pace),
        )
        .map_err(durable_error)?;
        current(&authority, &independent).map_err(durable_error)?;
        let opened = Self {
            authority,
            publication,
            racks,
            journal,
            base_expected,
            base_manifest,
            base,
            journal_scope,
            head_version: j.head_version,
            entries: j.entries,
            journal_generation: j.generation,
            cached: j.record,
            poisoned: false,
        };
        opened.verify()?;
        Ok(opened)
    }
    /// Explicit offline re-anchoring to independently pre-enrolled disjoint
    /// target Racks. Old storage is retained. This closes this runtime instance
    /// before staging; no process or live service is stopped automatically.
    pub fn prepare_rotation<'a>(
        &'a mut self,
        publication: &'a NativeSnapshot,
        racks: &'a [NativeSnapshot],
        new_journal: &NativeSnapshot,
    ) -> Result<super::SegmentedImport<'a>, DurableError> {
        self.verify()?;
        let (w, p, rs) =
            super::scopes(&self.authority, publication, racks).map_err(durable_error)?;
        let j = Scope::from_endpoint(new_journal.session.endpoint()).map_err(durable_error)?;
        let current_scopes = std::iter::once(&self.base.manifest.publication)
            .chain(self.base.manifest.segments.iter().map(|s| &s.scope))
            .chain(std::iter::once(&self.journal_scope))
            .collect::<Vec<_>>();
        for proposed in std::iter::once(&p)
            .chain(rs.iter())
            .chain(std::iter::once(&j))
        {
            if proposed.building != w.building
                || proposed.flat == w.flat
                || proposed.principal == w.principal
                || current_scopes
                    .iter()
                    .any(|old| old.flat == proposed.flat || old.principal == proposed.principal)
            {
                return Err(DurableError::WitnessRejected);
            }
        }
        if std::iter::once(&p)
            .chain(rs.iter())
            .any(|s| s.flat == j.flat || s.principal == j.principal)
        {
            return Err(DurableError::WitnessRejected);
        }
        super::empty(new_journal, &mut Requests::new()).map_err(durable_error)?;
        let expected = expected_for(&self.base_expected, &self.cached);
        let import = super::SegmentedImport::begin(
            &self.authority,
            publication,
            racks,
            &self.cached,
            expected,
        )
        .map_err(durable_error)?;
        self.poisoned = true;
        Ok(import)
    }

    /// Read-only recheck of a proposed journal before and after offline
    /// publication. Never creates rows or provides an activation receipt.
    pub fn verify_empty_rotation_journal(journal: &NativeSnapshot) -> Result<(), DurableError> {
        super::empty(journal, &mut Requests::new())
            .map(|_| ())
            .map_err(durable_error)
    }

    fn verify_base(&self) -> Result<(), SnapshotError> {
        verify_generations(&self.base.manifest, &self.racks, &mut Requests::new())?;
        self.publication
            .verify_generation(self.base.publication_generation)
    }
    fn verify(&self) -> Result<(), DurableError> {
        if self.poisoned {
            return Err(DurableError::WitnessRejected);
        }
        let expected = expected_for(&self.base_expected, &self.cached);
        current(&self.authority, &expected).map_err(durable_error)?;
        self.verify_base().map_err(durable_error)?;
        self.journal
            .verify_generation(self.journal_generation)
            .map_err(durable_error)?;
        current(&self.authority, &expected).map_err(durable_error)
    }
    /// Exact stable prior generation, append-only rows, signed readback, then
    /// head CAS. All errors after a mutation attempt are sticky to the caller.
    fn publish(&mut self, record: &DurableRecord, patch: &[u8]) -> Result<(), SnapshotError> {
        let index = self.entries;
        let row = entry_row(index)?;
        let entry = Entry {
            revision: record.revision,
            sequence: record.sequence,
            digest: record.digest,
            parent_digest: self.cached.digest,
            patch_len: patch.len(),
            patch_digest: Sha256::digest(patch).into(),
        };
        let mut writes = vec![(row, entry_key(index), encode(&entry)?)];
        for (chunk, bytes) in patch.chunks(CHUNK).enumerate() {
            writes.push((
                row + chunk as u64 + 1,
                patch_key(index, chunk),
                bytes.to_vec(),
            ));
        }
        let head = Head {
            format: FORMAT.into(),
            base_manifest: self.base_manifest,
            scope: self.journal_scope.clone(),
            entries: index + 1,
            revision: record.revision,
            sequence: record.sequence,
            digest: record.digest,
        };
        let final_bytes = encode(&head)?;
        let previous = expected_for(&self.base_expected, &self.cached);
        let mut req = Requests::new();
        let mut generation = self.journal_generation;
        for (id, k, bytes) in &writes {
            current(&self.authority, &previous).map_err(|_| SnapshotError::WriteUnknown)?;
            let got = self
                .journal
                .session
                .insert(
                    req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                    *id,
                    &[ScalarRef::Text(k), ScalarRef::Bytes(bytes)],
                )
                .map_err(|_| SnapshotError::WriteUnknown)?;
            if generation.checked_add(1) != Some(got) {
                return Err(SnapshotError::WriteUnknown);
            }
            generation = got;
        }
        let view = self
            .journal
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if view.generation() != generation || view.schema_revision() != self.journal_scope.schema {
            return Err(SnapshotError::WriteUnknown);
        }
        for (id, k, bytes) in &writes {
            let (_, observed) = read_exact(&self.journal, *id, k, &mut req)
                .map_err(|_| SnapshotError::WriteUnknown)?;
            if &observed != bytes {
                return Err(SnapshotError::WriteUnknown);
            }
        }
        view.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.verify_base()
            .map_err(|_| SnapshotError::WriteUnknown)?;
        current(&self.authority, &previous).map_err(|_| SnapshotError::WriteUnknown)?;
        let values = [ScalarRef::Text(HEAD_KEY), ScalarRef::Bytes(&final_bytes)];
        let id = req.next().map_err(|_| SnapshotError::WriteUnknown)?;
        let got = match self.head_version {
            None => self.journal.session.insert(id, 1, &values),
            Some(version) => self.journal.session.update(id, 1, version, &values),
        }
        .map_err(|_| SnapshotError::WriteUnknown)?;
        if generation.checked_add(1) != Some(got) {
            return Err(SnapshotError::WriteUnknown);
        }
        let now = self
            .journal
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if now.generation() != got || now.schema_revision() != self.journal_scope.schema {
            return Err(SnapshotError::WriteUnknown);
        }
        let (version, observed) = read_exact(&self.journal, 1, HEAD_KEY, &mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if version != got || observed != final_bytes {
            return Err(SnapshotError::WriteUnknown);
        }
        now.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.verify_base()
            .map_err(|_| SnapshotError::WriteUnknown)?;
        current(&self.authority, &previous).map_err(|_| SnapshotError::WriteUnknown)?;
        let expected = expected_for(&self.base_expected, record);
        self.authority
            .publish_witness(&expected)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        current(&self.authority, &expected).map_err(|_| SnapshotError::WriteUnknown)?;
        self.journal
            .verify_generation(got)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.verify_base()
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.head_version = Some(version);
        self.journal_generation = got;
        self.entries = index + 1;
        Ok(())
    }
}
impl DurableStore for SegmentedRuntimeDurable {
    fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, DurableError> {
        self.verify()?;
        if key != KEY || revision <= self.cached.revision {
            return Err(DurableError::RolledBack);
        }
        if self.entries >= MAX_ENTRIES {
            return Err(DurableError::LimitReached);
        }
        let patch =
            encode_delta(&self.cached.payload, payload).map_err(|_| DurableError::LimitReached)?;
        let sequence = self
            .cached
            .sequence
            .checked_add(1)
            .ok_or(DurableError::LimitReached)?;
        let record = DurableRecord {
            key: KEY.into(),
            revision,
            sequence,
            payload: payload.to_vec(),
            digest: record_digest(revision, sequence, payload),
        };
        if let Err(e) = self.publish(&record, &patch) {
            self.poisoned = true;
            return Err(durable_error(e));
        }
        self.cached = record.clone();
        Ok(record)
    }
    fn get(&self, key: &str) -> Result<Option<DurableRecord>, DurableError> {
        if key != KEY {
            return Err(DurableError::Missing);
        }
        self.verify()?;
        Ok(Some(self.cached.clone()))
    }
    fn checkpoint(&mut self) -> Result<u64, DurableError> {
        self.verify()?;
        Ok(self.cached.sequence)
    }
    fn sequence(&self) -> u64 {
        self.cached.sequence
    }
    fn floor(&self) -> u64 {
        self.cached.sequence
    }
}
