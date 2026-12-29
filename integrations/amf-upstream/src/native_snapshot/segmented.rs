//! Explicit offline segmented recovery using pre-enrolled Racks of one GRID.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No provisioning, new database, new authority, automatic retry or serving.
pub mod journal;
#[cfg(feature = "external-auth")]
pub mod owner_config;

use super::{
    CHUNK, Head, KEY, MAX_PAYLOAD_BYTES, NativeSnapshot, NativeWitnessStore, Requests,
    SnapshotError, record_digest,
};
use libssdb::client::{Endpoint, Profile, Scalar, ScalarRef};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zh_platform::durable::{DurableRecord, PublisherBoundWitness, SsdbWitnessPublisher};

pub const SEGMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_SEGMENT_STAGE_ROWS: usize = 6;

/// Planning only. The pinned ordinary canonical GRID profile records four
/// audit events per admitted witness read (real native test); its ledger
/// maximum is 8192 including the baseline. This is not an admission grant.
/// Additional checks, existing audit entries, smaller pages, or interruptions
/// only increase the required authority capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshAuditBudget {
    pub segments: usize,
    pub chunks: usize,
    pub minimum_stage_steps: usize,
    pub minimum_witness_reads: usize,
    pub minimum_audit_events: usize,
    pub minimum_fresh_ledgers: usize,
}

pub const CANONICAL_ORDINARY_AUDIT_MAXIMUM: usize = 8192;
const CANONICAL_ORDINARY_EVENTS_PER_READ: usize = 4;

pub fn minimum_fresh_audit_budget(payload_bytes: usize) -> Result<FreshAuditBudget, SnapshotError> {
    if payload_bytes == 0 || payload_bytes > MAX_PAYLOAD_BYTES {
        return Err(SnapshotError::Limit);
    }
    let mut remaining = payload_bytes;
    let mut segments = 0;
    let mut chunks = 0;
    let mut minimum_stage_steps = 0;
    while remaining > 0 {
        let len = remaining.min(SEGMENT_BYTES);
        let count = len.div_ceil(CHUNK);
        chunks += count;
        minimum_stage_steps += count.div_ceil(MAX_SEGMENT_STAGE_ROWS);
        segments += 1;
        remaining -= len;
    }
    // Begin once, two witness checks per initially empty segment observation,
    // one before each inserted chunk, two per staged step, three on finish.
    let minimum_witness_reads = chunks + 2 * minimum_stage_steps + 2 * segments + 4;
    let minimum_audit_events = minimum_witness_reads * CANONICAL_ORDINARY_EVENTS_PER_READ;
    Ok(FreshAuditBudget {
        segments,
        chunks,
        minimum_stage_steps,
        minimum_witness_reads,
        minimum_audit_events,
        minimum_fresh_ledgers: minimum_audit_events.div_ceil(CANONICAL_ORDINARY_AUDIT_MAXIMUM - 1),
    })
}

const MAX_SEGMENTS: usize = MAX_PAYLOAD_BYTES.div_ceil(SEGMENT_BYTES);
const MANIFEST_KEY: &str = "@zh-segmented/manifest/v1";
const FORMAT: &str = "zh-segmented-grid-v1";
const MAX_MANIFEST: usize = 12_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    building: [u8; 16],
    flat: [u8; 16],
    principal: [u8; 16],
    reception: [u8; 16],
    epoch: u64,
    policy_epoch: u64,
    table: u64,
    schema: u64,
    read: [u8; 16],
    write: [u8; 16],
}
impl Scope {
    fn from_endpoint(e: &Endpoint) -> Result<Self, SnapshotError> {
        if e.profile != Profile::Private {
            return Err(SnapshotError::Scope);
        }
        let b = e
            .tables
            .iter()
            .find(|t| t.id == e.table && t.columns == 2 && t.revision > 0)
            .ok_or(SnapshotError::Scope)?;
        Ok(Self {
            building: e.building,
            flat: e.flat,
            principal: e.principal,
            reception: e.reception,
            epoch: e.epoch,
            policy_epoch: e.policy_epoch,
            table: e.table,
            schema: b.revision,
            read: e.read_delegation,
            write: e.write_delegation,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Segment {
    scope: Scope,
    offset: usize,
    length: usize,
    digest: [u8; 32],
    generation: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: String,
    publisher: String,
    enrollment_generation: u64,
    revision: u64,
    sequence: u64,
    length: usize,
    record_digest: [u8; 32],
    witness: Scope,
    publication: Scope,
    segments: Vec<Segment>,
}
fn segment_digest(index: usize, bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ZHSG-SEGMENT-001");
    h.update((index as u64).to_be_bytes());
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
fn scopes(
    authority: &NativeWitnessStore,
    publication: &NativeSnapshot,
    racks: &[NativeSnapshot],
) -> Result<(Scope, Scope, Vec<Scope>), SnapshotError> {
    let w = Scope::from_endpoint(authority.cell.session.endpoint())?;
    let p = Scope::from_endpoint(publication.session.endpoint())?;
    let rs = racks
        .iter()
        .map(|r| Scope::from_endpoint(r.session.endpoint()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut flats = HashSet::new();
    let mut principals = HashSet::new();
    for s in std::iter::once(&w)
        .chain(std::iter::once(&p))
        .chain(rs.iter())
    {
        if s.building != w.building || !flats.insert(s.flat) || !principals.insert(s.principal) {
            return Err(SnapshotError::Scope);
        }
    }
    Ok((w, p, rs))
}
fn current(
    authority: &NativeWitnessStore,
    expected: &PublisherBoundWitness,
) -> Result<(), SnapshotError> {
    if authority
        .read_witness()
        .map_err(|_| SnapshotError::Scope)?
        .as_ref()
        != Some(expected)
    {
        return Err(SnapshotError::Scope);
    }
    Ok(())
}
fn current_with_context(
    authority: &NativeWitnessStore,
    expected: &PublisherBoundWitness,
    context: &mut FailureContext,
) -> Result<(), SnapshotError> {
    let mut client_failure = None;
    let observed = authority
        .observe_with_client_failure(&mut Requests::new(), &mut client_failure)
        .map_err(|_| {
            context.client_failure = client_failure.or(Some("witness_invalid_or_unavailable"));
            SnapshotError::Scope
        })?;
    if observed.as_ref().map(|(_, value)| value) != Some(expected) {
        context.client_failure = Some("witness_missing_or_mismatched");
        return Err(SnapshotError::Scope);
    }
    Ok(())
}
impl Manifest {
    fn validate(
        &self,
        expected: &PublisherBoundWitness,
        w: &Scope,
        p: &Scope,
        rs: &[Scope],
        published: bool,
    ) -> Result<(), SnapshotError> {
        if self.format != FORMAT
            || self.publisher != expected.publisher
            || self.enrollment_generation != expected.generation
            || self.revision == 0
            || self.sequence != expected.sequence
            || self.record_digest != expected.digest
            || self.length == 0
            || self.length > MAX_PAYLOAD_BYTES
            || &self.witness != w
            || &self.publication != p
            || self.segments.len() != self.length.div_ceil(SEGMENT_BYTES)
            || self.segments.len() > MAX_SEGMENTS
            || self.segments.len() != rs.len()
        {
            return Err(SnapshotError::Scope);
        }
        let mut offset = 0usize;
        for (s, pin) in self.segments.iter().zip(rs) {
            let len = self
                .length
                .checked_sub(offset)
                .ok_or(SnapshotError::Malformed)?
                .min(SEGMENT_BYTES);
            if &s.scope != pin
                || s.offset != offset
                || len == 0
                || s.length != len
                || (published && s.generation == 0)
            {
                return Err(SnapshotError::Malformed);
            }
            offset += len;
        }
        if offset != self.length {
            return Err(SnapshotError::Malformed);
        }
        Ok(())
    }
    fn bytes(&self) -> Result<Vec<u8>, SnapshotError> {
        let bytes = serde_json::to_vec(self).map_err(|_| SnapshotError::Malformed)?;
        if bytes.len() > MAX_MANIFEST {
            return Err(SnapshotError::Limit);
        }
        Ok(bytes)
    }
}
fn max_rows(r: &NativeSnapshot) -> usize {
    let e = r.session.endpoint();
    ((e.output_bytes as usize).saturating_sub(64) / (CHUNK + 256))
        .min(e.records as usize)
        .min(MAX_SEGMENT_STAGE_ROWS)
}
fn key(revision: u64, index: usize, chunk: usize) -> String {
    format!("@zh-segmented/v1/{revision}/{index}/{chunk}")
}
fn exact_chunk(
    segment: &Segment,
    revision: u64,
    index: usize,
    chunk: usize,
    row: u64,
    version: u64,
    values: &[Scalar],
) -> Result<Vec<u8>, SnapshotError> {
    let offset = chunk.checked_mul(CHUNK).ok_or(SnapshotError::Limit)?;
    if offset >= segment.length || row != chunk as u64 + 1 || version == 0 {
        return Err(SnapshotError::Malformed);
    }
    let [Scalar::Text(k), Scalar::Bytes(bytes)] = values else {
        return Err(SnapshotError::Malformed);
    };
    if k != &key(revision, index, chunk) || bytes.len() != (segment.length - offset).min(CHUNK) {
        return Err(SnapshotError::Malformed);
    }
    Ok(bytes.clone())
}
fn empty(r: &NativeSnapshot, req: &mut Requests) -> Result<u64, SnapshotError> {
    let view = r
        .session
        .projection_snapshot(req.next()?)
        .map_err(|_| SnapshotError::Unavailable)?;
    let page = view
        .page(req.next()?, &[0, 1], None, 1)
        .map_err(|_| SnapshotError::Unavailable)?;
    if !page.rows.is_empty() || page.next_after.is_some() {
        return Err(SnapshotError::Stale);
    }
    view.verify_current(req.next()?)
        .map_err(|_| SnapshotError::Stale)?;
    Ok(view.generation())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Observed,
    Staged,
    SegmentComplete,
    Ready,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Observe,
    Stage,
    Ready,
    Poisoned,
}

/// Safe diagnostics for a single failed attempt. The authoritative
/// SnapshotError remains unchanged and a poisoned attempt is never retried.
/// No descriptor, key, payload, digest, or raw transport message is logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailureContext {
    pub segment_index: usize,
    pub next_chunk: usize,
    pub operation: &'static str,
    pub client_failure: Option<&'static str>,
    pub error: SnapshotError,
}

impl FailureContext {
    fn operation(&mut self, operation: &'static str) {
        self.operation = operation;
        self.client_failure = None;
    }

    fn client(&mut self, error: libssdb::client::Error, reported: SnapshotError) -> SnapshotError {
        self.client_failure = Some(super::client_failure_category(error));
        reported
    }
}

/// Each call is one bounded page or batch. Caller must pace calls under the
/// original canonical authority window; a refusal is sticky, never retried.
pub struct SegmentedImport<'a> {
    authority: &'a NativeWitnessStore,
    publication: &'a NativeSnapshot,
    racks: &'a [NativeSnapshot],
    record: &'a DurableRecord,
    expected: PublisherBoundWitness,
    manifest: Manifest,
    publication_generation: u64,
    index: usize,
    chunk: usize,
    generation: Option<u64>,
    phase: Phase,
    failure: Option<FailureContext>,
}
/// Non-serializable continuation from a successful, still-unpublished import.
/// Its private fields cannot be reconstructed from a caller-supplied progress
/// counter or an untrusted file. A process restart must use normal begin,
/// which observes every staged row again.
pub struct SuspendedImport {
    expected: PublisherBoundWitness,
    manifest: Manifest,
    publication_generation: u64,
    index: usize,
    chunk: usize,
    generation: Option<u64>,
    phase: Phase,
}

impl SuspendedImport {
    fn failure_inconsistent(&self) -> bool {
        let count = self.manifest.segments.len();
        if self.phase == Phase::Poisoned
            || self.index > count
            || (self.phase == Phase::Ready) != (self.index == count)
        {
            return true;
        }
        if self.index == count {
            self.chunk != 0 || self.generation.is_some()
        } else {
            self.chunk > self.manifest.segments[self.index].length.div_ceil(CHUNK)
                || (self.chunk != 0 && self.generation.is_none())
        }
    }
}

fn same_rack_after_policy_refresh(old: &Scope, new: &Scope) -> bool {
    let mut old = old.clone();
    if new.policy_epoch <= old.policy_epoch {
        return false;
    }
    old.policy_epoch = new.policy_epoch;
    old == *new
}

fn same_witness_after_rollover(old: &Scope, new: &Scope) -> bool {
    old.building == new.building
        && old.flat == new.flat
        && old.reception == new.reception
        && old.table == new.table
        && old.schema == new.schema
        && old.epoch.checked_add(1) == Some(new.epoch)
        && new.policy_epoch > old.policy_epoch
        && old.principal != new.principal
        && old.read != new.read
        && old.write != new.write
}

impl<'a> SegmentedImport<'a> {
    pub fn begin(
        authority: &'a NativeWitnessStore,
        publication: &'a NativeSnapshot,
        racks: &'a [NativeSnapshot],
        record: &'a DurableRecord,
        expected: PublisherBoundWitness,
    ) -> Result<Self, SnapshotError> {
        Head::from_record(record)?;
        let (w, p, rs) = scopes(authority, publication, racks)?;
        if racks.len() != record.payload.len().div_ceil(SEGMENT_BYTES)
            || record.digest != expected.digest
            || record.sequence != expected.sequence
        {
            return Err(SnapshotError::Scope);
        }
        current(authority, &expected)?;
        let segments = record
            .payload
            .chunks(SEGMENT_BYTES)
            .zip(&rs)
            .enumerate()
            .map(|(i, (bytes, scope))| Segment {
                scope: scope.clone(),
                offset: i * SEGMENT_BYTES,
                length: bytes.len(),
                digest: segment_digest(i, bytes),
                generation: 0,
            })
            .collect();
        let manifest = Manifest {
            format: FORMAT.into(),
            publisher: expected.publisher.clone(),
            enrollment_generation: expected.generation,
            revision: record.revision,
            sequence: record.sequence,
            length: record.payload.len(),
            record_digest: record.digest,
            witness: w.clone(),
            publication: p.clone(),
            segments,
        };
        manifest.validate(&expected, &w, &p, &rs, false)?;
        manifest.bytes()?;
        let publication_generation = empty(publication, &mut Requests::new())?;
        Ok(Self {
            authority,
            publication,
            racks,
            record,
            expected,
            manifest,
            publication_generation,
            index: 0,
            chunk: 0,
            generation: None,
            phase: Phase::Observe,
            failure: None,
        })
    }
    /// Pause at a successfully verified operation boundary for an explicit
    /// offline owner-controlled native witness migration. No publication,
    /// no serialization, and no continuation after uncertainty.
    pub fn suspend_for_witness_rollover(self) -> Result<SuspendedImport, SnapshotError> {
        if self.phase == Phase::Poisoned || self.failure.is_some() {
            return Err(SnapshotError::WriteUnknown);
        }
        Ok(SuspendedImport {
            expected: self.expected,
            manifest: self.manifest,
            publication_generation: self.publication_generation,
            index: self.index,
            chunk: self.chunk,
            generation: self.generation,
            phase: self.phase,
        })
    }

    /// Rebind a still-in-memory, unpublished continuation to owner-pinned
    /// native sessions after the trusted canonical migration coordinator has
    /// independently qualified the witness rollover. This does not establish
    /// migration authority itself. Data Racks and publication must retain
    /// exact identities, keys, schemas, grants and generations; the new
    /// witness must retain its logical Rack and advance its key epoch exactly.
    /// Re-observe current authority and all previously verified generation
    /// fences. Subsequent advance and finish still perform their normal
    /// authority checks. If the operator/process died or a write was
    /// uncertain, the caller must use ordinary begin, not this continuation.
    pub fn resume_after_witness_rollover(
        progress: SuspendedImport,
        authority: &'a NativeWitnessStore,
        publication: &'a NativeSnapshot,
        racks: &'a [NativeSnapshot],
        record: &'a DurableRecord,
    ) -> Result<Self, SnapshotError> {
        Head::from_record(record)?;
        let (w, p, rs) = scopes(authority, publication, racks)?;
        let old = &progress.manifest;
        if !same_witness_after_rollover(&old.witness, &w)
            || !same_rack_after_policy_refresh(&old.publication, &p)
            || rs.len() != old.segments.len()
            || old.revision != record.revision
            || old.sequence != record.sequence
            || old.record_digest != record.digest
            || old.length != record.payload.len()
            || progress.expected.sequence != record.sequence
            || progress.expected.digest != record.digest
            || progress.failure_inconsistent()
        {
            return Err(SnapshotError::Scope);
        }
        for (index, ((seg, scope), bytes)) in old
            .segments
            .iter()
            .zip(&rs)
            .zip(record.payload.chunks(SEGMENT_BYTES))
            .enumerate()
        {
            if !same_rack_after_policy_refresh(&seg.scope, scope)
                || seg.length != bytes.len()
                || seg.digest != segment_digest(index, bytes)
                || seg.offset != index * SEGMENT_BYTES
                || scope.policy_epoch != w.policy_epoch
            {
                return Err(SnapshotError::Scope);
            }
        }
        if p.policy_epoch != w.policy_epoch {
            return Err(SnapshotError::Scope);
        }
        // A committed publication is never repinned by this path.
        current(authority, &progress.expected)?;
        let mut req = Requests::new();
        if empty(publication, &mut req)? != progress.publication_generation {
            return Err(SnapshotError::Stale);
        }
        for (i, rack) in racks.iter().enumerate() {
            let generation = if i < progress.index {
                Some(old.segments[i].generation)
            } else if i == progress.index {
                progress.generation
            } else {
                None
            };
            if let Some(generation) = generation {
                current(authority, &progress.expected)?;
                let view = rack
                    .session
                    .projection_snapshot(req.next()?)
                    .map_err(|_| SnapshotError::Unavailable)?;
                if view.generation() != generation || view.schema_revision() != rs[i].schema {
                    return Err(SnapshotError::Stale);
                }
                view.verify_current(req.next()?)
                    .map_err(|_| SnapshotError::Stale)?;
                current(authority, &progress.expected)?;
            }
        }
        current(authority, &progress.expected)?;
        let mut manifest = progress.manifest;
        manifest.witness = w.clone();
        manifest.publication = p.clone();
        for (seg, scope) in manifest.segments.iter_mut().zip(&rs) {
            seg.scope = scope.clone();
        }
        manifest.validate(&progress.expected, &w, &p, &rs, false)?;
        manifest.bytes()?;
        Ok(Self {
            authority,
            publication,
            racks,
            record,
            expected: progress.expected,
            manifest,
            publication_generation: progress.publication_generation,
            index: progress.index,
            chunk: progress.chunk,
            generation: progress.generation,
            phase: progress.phase,
            failure: None,
        })
    }

    fn done_segment(&mut self, generation: u64) -> Progress {
        self.manifest.segments[self.index].generation = generation;
        self.index += 1;
        self.chunk = 0;
        self.generation = None;
        self.phase = if self.index == self.racks.len() {
            Phase::Ready
        } else {
            Phase::Observe
        };
        if self.phase == Phase::Ready {
            Progress::Ready
        } else {
            Progress::SegmentComplete
        }
    }
    pub fn failure_context(&self) -> Option<FailureContext> {
        self.failure
    }

    pub fn advance(&mut self) -> Result<Progress, SnapshotError> {
        if self.phase == Phase::Poisoned {
            return Err(SnapshotError::WriteUnknown);
        }
        let mut context = FailureContext {
            segment_index: self.index,
            next_chunk: self.chunk,
            operation: "advance",
            client_failure: None,
            error: SnapshotError::Unavailable,
        };
        let result = self.advance_inner(&mut context);
        if let Err(error) = result {
            context.error = error;
            self.failure = Some(context);
            self.phase = Phase::Poisoned;
        }
        result
    }
    fn advance_inner(&mut self, context: &mut FailureContext) -> Result<Progress, SnapshotError> {
        if self.phase == Phase::Ready {
            return Ok(Progress::Ready);
        }
        context.operation("witness_before_step");
        current_with_context(self.authority, &self.expected, context)?;
        let rack = &self.racks[self.index];
        let seg = &self.manifest.segments[self.index];
        let count = seg.length.div_ceil(CHUNK);
        let max = max_rows(rack);
        if max == 0 {
            return Err(SnapshotError::Limit);
        }
        let mut req = Requests::new();
        context.operation("target_stamp");
        let view = rack
            .session
            .projection_snapshot(req.next()?)
            .map_err(|e| context.client(e, SnapshotError::Unavailable))?;
        context.operation("target_stamp_scope");
        if view.schema_revision() != seg.scope.schema
            || self.generation.is_some_and(|g| g != view.generation())
        {
            return Err(SnapshotError::Stale);
        }
        self.generation = Some(view.generation());
        let start = self.chunk;
        let after = if start == 0 { None } else { Some(start as u64) };
        let end = (start + max).min(count);
        if self.phase == Phase::Observe {
            context.operation("observe_target_page");
            let page = view
                .page(req.next()?, &[0, 1], after, max as u8)
                .map_err(|e| context.client(e, SnapshotError::Unavailable))?;
            context.operation("observe_exact_rows");
            for row in &page.rows {
                let n = self.chunk;
                context.next_chunk = n;
                let data = exact_chunk(
                    seg,
                    self.manifest.revision,
                    self.index,
                    n,
                    row.row,
                    row.version,
                    &row.values,
                )?;
                let a = seg.offset + n * CHUNK;
                if self.record.payload.get(a..a + data.len()) != Some(data.as_slice()) {
                    return Err(SnapshotError::Malformed);
                }
                self.chunk += 1;
            }
            if page.next_after.is_some_and(|next| {
                page.rows.is_empty() || next != self.chunk as u64 || self.chunk > count
            }) {
                return Err(SnapshotError::Malformed);
            }
            context.operation("observe_generation_readback");
            view.verify_current(req.next()?)
                .map_err(|e| context.client(e, SnapshotError::Stale))?;
            context.operation("witness_after_observe");
            current_with_context(self.authority, &self.expected, context)?;
            if page.next_after.is_none() {
                if self.chunk == count {
                    return Ok(self.done_segment(view.generation()));
                }
                self.phase = Phase::Stage;
            }
            return Ok(Progress::Observed);
        }
        context.operation("prewrite_generation");
        view.verify_current(req.next()?)
            .map_err(|e| context.client(e, SnapshotError::Stale))?;
        let mut generation = view.generation();
        for chunk in start..end {
            context.next_chunk = chunk;
            context.operation("witness_before_chunk");
            current_with_context(self.authority, &self.expected, context)
                .map_err(|_| SnapshotError::WriteUnknown)?;
            let a = seg.offset + chunk * CHUNK;
            let b = (a + CHUNK).min(seg.offset + seg.length);
            let k = key(self.manifest.revision, self.index, chunk);
            context.operation("insert_chunk");
            let got = rack
                .session
                .insert(
                    req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                    chunk as u64 + 1,
                    &[
                        ScalarRef::Text(&k),
                        ScalarRef::Bytes(&self.record.payload[a..b]),
                    ],
                )
                .map_err(|e| context.client(e, SnapshotError::WriteUnknown))?;
            context.operation("insert_generation");
            if generation.checked_add(1) != Some(got) {
                return Err(SnapshotError::WriteUnknown);
            }
            generation = got;
        }
        context.operation("postwrite_stamp");
        let now = rack
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|e| context.client(e, SnapshotError::WriteUnknown))?;
        context.operation("postwrite_stamp_scope");
        if now.generation() != generation || now.schema_revision() != seg.scope.schema {
            return Err(SnapshotError::WriteUnknown);
        }
        context.operation("postwrite_exact_page");
        let page = now
            .page(
                req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                &[0, 1],
                after,
                max as u8,
            )
            .map_err(|e| context.client(e, SnapshotError::WriteUnknown))?;
        context.operation("postwrite_page_count");
        if page.rows.len() != end - start {
            return Err(SnapshotError::WriteUnknown);
        }
        // A full canonical projection page can carry a cursor at exact EOF.
        // Verify the signed empty tail before accepting newly staged rows.
        if let Some(cursor) = page.next_after {
            context.operation("postwrite_tail_cursor");
            if cursor != end as u64 {
                return Err(SnapshotError::WriteUnknown);
            }
            context.operation("postwrite_empty_tail");
            let tail = now
                .page(
                    req.next().map_err(|_| SnapshotError::WriteUnknown)?,
                    &[0, 1],
                    Some(cursor),
                    1,
                )
                .map_err(|e| context.client(e, SnapshotError::WriteUnknown))?;
            if !tail.rows.is_empty() || tail.next_after.is_some() {
                return Err(SnapshotError::WriteUnknown);
            }
        }
        for (chunk, row) in (start..end).zip(page.rows) {
            context.next_chunk = chunk;
            context.operation("postwrite_chunk_equality");
            let data = exact_chunk(
                seg,
                self.manifest.revision,
                self.index,
                chunk,
                row.row,
                row.version,
                &row.values,
            )
            .map_err(|_| SnapshotError::WriteUnknown)?;
            let a = seg.offset + chunk * CHUNK;
            if self.record.payload.get(a..a + data.len()) != Some(data.as_slice()) {
                return Err(SnapshotError::WriteUnknown);
            }
        }
        context.operation("postwrite_generation_readback");
        now.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|e| context.client(e, SnapshotError::WriteUnknown))?;
        context.operation("witness_after_write");
        current_with_context(self.authority, &self.expected, context)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        self.chunk = end;
        self.generation = Some(generation);
        if end == count {
            return Ok(self.done_segment(generation));
        }
        Ok(Progress::Staged)
    }
    /// Final manifest is the only publication point. Any uncertain write
    /// requires explicit recovery, not an automatic retry.
    pub fn finish(self) -> Result<[u8; 32], SnapshotError> {
        if self.phase != Phase::Ready {
            return Err(SnapshotError::Missing);
        }
        let (w, p, rs) = scopes(self.authority, self.publication, self.racks)?;
        self.manifest.validate(&self.expected, &w, &p, &rs, true)?;
        let mut req = Requests::new();
        current(self.authority, &self.expected)?;
        verify_generations(&self.manifest, self.racks, &mut req)?;
        if empty(self.publication, &mut req)? != self.publication_generation {
            return Err(SnapshotError::Stale);
        }
        current(self.authority, &self.expected)?;
        let bytes = self.manifest.bytes()?;
        let got = self
            .publication
            .session
            .insert(
                req.next()?,
                1,
                &[ScalarRef::Text(MANIFEST_KEY), ScalarRef::Bytes(&bytes)],
            )
            .map_err(|_| SnapshotError::WriteUnknown)?;
        if self.publication_generation.checked_add(1) != Some(got) {
            return Err(SnapshotError::WriteUnknown);
        }
        let view = self
            .publication
            .session
            .projection_snapshot(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        let (_, k, data) = self
            .publication
            .read(1, &mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?
            .ok_or(SnapshotError::WriteUnknown)?;
        if view.generation() != got
            || view.schema_revision() != p.schema
            || k != MANIFEST_KEY
            || data != bytes
        {
            return Err(SnapshotError::WriteUnknown);
        }
        verify_generations(&self.manifest, self.racks, &mut req)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        view.verify_current(req.next().map_err(|_| SnapshotError::WriteUnknown)?)
            .map_err(|_| SnapshotError::WriteUnknown)?;
        current(self.authority, &self.expected).map_err(|_| SnapshotError::WriteUnknown)?;
        Ok(Sha256::digest(bytes).into())
    }
}
fn verify_generations(
    m: &Manifest,
    racks: &[NativeSnapshot],
    req: &mut Requests,
) -> Result<(), SnapshotError> {
    for (s, r) in m.segments.iter().zip(racks) {
        let view = r
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if view.generation() != s.generation || view.schema_revision() != s.scope.schema {
            return Err(SnapshotError::Stale);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
    }
    Ok(())
}

/// Read only an explicit manifest digest under the independent current witness.
/// Never returns partial data or treats the storage manifest as authority.
pub fn recover(
    authority: &NativeWitnessStore,
    publication: &NativeSnapshot,
    racks: &[NativeSnapshot],
    expected: &PublisherBoundWitness,
    manifest_pin: [u8; 32],
    pace: Option<super::ColdReadPace>,
) -> Result<DurableRecord, SnapshotError> {
    recover_base(
        authority,
        publication,
        racks,
        expected,
        expected,
        manifest_pin,
        pace,
    )
    .map(|base| base.record)
}

struct RecoveredBase {
    record: DurableRecord,
    manifest: Manifest,
    publication_generation: u64,
}

// Historical base is only an intermediate for the private journal
// recovery path. The current independent authority is checked throughout.
fn recover_base(
    authority: &NativeWitnessStore,
    publication: &NativeSnapshot,
    racks: &[NativeSnapshot],
    base: &PublisherBoundWitness,
    expected: &PublisherBoundWitness,
    manifest_pin: [u8; 32],
    pace: Option<super::ColdReadPace>,
) -> Result<RecoveredBase, SnapshotError> {
    if base.publisher != expected.publisher
        || base.generation != expected.generation
        || base.sequence > expected.sequence
        || (base.sequence == expected.sequence && base.digest != expected.digest)
    {
        return Err(SnapshotError::Scope);
    }
    let (w, p, rs) = scopes(authority, publication, racks)?;
    current(authority, expected)?;
    let mut req = Requests::cold(pace);
    let pubview = publication
        .session
        .projection_snapshot(req.next()?)
        .map_err(|_| SnapshotError::Unavailable)?;
    let page = pubview
        .page(req.next()?, &[0, 1], None, 2)
        .map_err(|_| SnapshotError::Unavailable)?;
    if page.rows.len() != 1
        || page.next_after.is_some()
        || page.rows[0].row != 1
        || page.rows[0].version == 0
    {
        return Err(SnapshotError::Malformed);
    }
    let [Scalar::Text(k), Scalar::Bytes(bytes)] = page.rows[0].values.as_slice() else {
        return Err(SnapshotError::Malformed);
    };
    if k != MANIFEST_KEY
        || bytes.len() > MAX_MANIFEST
        || <[u8; 32]>::from(Sha256::digest(bytes)) != manifest_pin
    {
        return Err(SnapshotError::Malformed);
    }
    let m: Manifest = serde_json::from_slice(bytes).map_err(|_| SnapshotError::Malformed)?;
    m.validate(base, &w, &p, &rs, true)?;
    if m.bytes()? != *bytes || pubview.schema_revision() != p.schema {
        return Err(SnapshotError::Malformed);
    }
    let mut payload = Vec::with_capacity(m.length);
    for (index, (segment, rack)) in m.segments.iter().zip(racks).enumerate() {
        let view = rack
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        if view.generation() != segment.generation || view.schema_revision() != segment.scope.schema
        {
            return Err(SnapshotError::Stale);
        }
        let max = max_rows(rack);
        if max == 0 {
            return Err(SnapshotError::Limit);
        }
        let count = segment.length.div_ceil(CHUNK);
        let mut chunk = 0;
        while chunk < count {
            let after = if chunk == 0 { None } else { Some(chunk as u64) };
            let wanted = (count - chunk).min(max);
            let page = view
                .page(req.next()?, &[0, 1], after, wanted as u8)
                .map_err(|_| SnapshotError::Unavailable)?;
            if page.rows.len() != wanted {
                return Err(SnapshotError::Missing);
            }
            for row in page.rows {
                let data = exact_chunk(
                    segment,
                    m.revision,
                    index,
                    chunk,
                    row.row,
                    row.version,
                    &row.values,
                )?;
                payload.extend_from_slice(&data);
                chunk += 1;
            }
            if chunk < count {
                if page.next_after != Some(chunk as u64) {
                    return Err(SnapshotError::Malformed);
                }
            } else if let Some(cursor) = page.next_after {
                if cursor != chunk as u64 {
                    return Err(SnapshotError::Malformed);
                }
                let tail = view
                    .page(req.next()?, &[0, 1], Some(cursor), 1)
                    .map_err(|_| SnapshotError::Unavailable)?;
                if !tail.rows.is_empty() || tail.next_after.is_some() {
                    return Err(SnapshotError::Malformed);
                }
            }
        }
        if payload.len() != segment.offset + segment.length
            || segment_digest(index, &payload[segment.offset..]) != segment.digest
        {
            return Err(SnapshotError::Malformed);
        }
        view.verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        current(authority, expected)?;
    }
    verify_generations(&m, racks, &mut req)?;
    pubview
        .verify_current(req.next()?)
        .map_err(|_| SnapshotError::Stale)?;
    current(authority, expected)?;
    if record_digest(m.revision, m.sequence, &payload) != m.record_digest {
        return Err(SnapshotError::Malformed);
    }
    Ok(RecoveredBase {
        record: DurableRecord {
            key: KEY.into(),
            revision: m.revision,
            sequence: m.sequence,
            digest: m.record_digest,
            payload,
        },
        manifest: m,
        publication_generation: pubview.generation(),
    })
}
