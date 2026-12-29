//! Canonical GRID snapshot storage over a pre-enrolled, dedicated private table.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Not a second database, and not an independent rollback witness publisher.
//! Callers must retain the returned witness in independent current custody.
//! Failure never authorizes a new write, new enrollment, or service activation.
use libssdb::client::{Endpoint, Outcome, Profile, Scalar, ScalarRef, Session, decode_scalars};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, io::Read};
use zh_platform::durable::{DurableRecord, MAX_PAYLOAD_BYTES};

const KEY: &str = "runtime.snapshot";
const HEAD: &str = "@zh-snapshot/head/v1";
const MAGIC: &[u8; 8] = b"ZHNSDB01";
const CHUNK: usize = 8192;
const MAX_CHUNKS: usize = MAX_PAYLOAD_BYTES.div_ceil(CHUNK);
const HEAD_LEN: usize = 8 + 8 + 8 + 8 + 32;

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
struct Head {
    revision: u64,
    sequence: u64,
    len: usize,
    digest: [u8; 32],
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
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(HEAD_LEN);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.revision.to_be_bytes());
        b.extend_from_slice(&self.sequence.to_be_bytes());
        b.extend_from_slice(&(self.len as u64).to_be_bytes());
        b.extend_from_slice(&self.digest);
        b
    }
    fn decode(b: &[u8]) -> Result<Self, SnapshotError> {
        if b.len() != HEAD_LEN || &b[..8] != MAGIC {
            return Err(SnapshotError::Malformed);
        }
        let number =
            |a: usize| u64::from_be_bytes(b[a..a + 8].try_into().expect("validated head length"));
        let h = Self {
            revision: number(8),
            sequence: number(16),
            len: usize::try_from(number(24)).map_err(|_| SnapshotError::Limit)?,
            digest: b[32..].try_into().expect("validated head length"),
        };
        if h.revision == 0 || h.sequence == 0 || !(1..=MAX_PAYLOAD_BYTES).contains(&h.len) {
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
    fn chunks(&self) -> usize {
        self.len.div_ceil(CHUNK)
    }
    fn row(&self, index: usize) -> Result<u64, SnapshotError> {
        if index >= self.chunks() {
            return Err(SnapshotError::Limit);
        }
        // Distinct immutable ranges per nonzero revision; row 1 is the head.
        self.revision
            .checked_mul(MAX_CHUNKS as u64)
            .and_then(|n| n.checked_add(index as u64 + 2))
            .ok_or(SnapshotError::Limit)
    }
    fn chunk_key(&self, index: usize) -> String {
        format!("@zh-snapshot/v1/{}/{index}", self.revision)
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

struct Requests {
    used: HashSet<[u8; 16]>,
}
impl Requests {
    fn new() -> Self {
        Self {
            used: HashSet::new(),
        }
    }
    fn next(&mut self) -> Result<[u8; 16], SnapshotError> {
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
        match self
            .session
            .read(req.next()?, row, &[0, 1])
            .map_err(|_| SnapshotError::Unavailable)?
        {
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
    fn read_chunks(&self, h: Head, req: &mut Requests) -> Result<Vec<u8>, SnapshotError> {
        // The existing signed projection route pages physical rows without
        // rescanning preceding revisions. Pin one generation for the whole
        // read and verify it again before returning any payload.
        let ep = self.session.endpoint();
        let max_rows = ((ep.output_bytes as usize).saturating_sub(64) / (CHUNK + 256))
            .max(1)
            .min(ep.records as usize)
            .min(64);
        if max_rows == 0 {
            return Err(SnapshotError::Limit);
        }
        let snapshot = self
            .session
            .projection_snapshot(req.next()?)
            .map_err(|_| SnapshotError::Unavailable)?;
        let mut out = Vec::with_capacity(h.len);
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
                let expected = (h.len - out.len()).min(CHUNK);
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
        snapshot
            .verify_current(req.next()?)
            .map_err(|_| SnapshotError::Stale)?;
        if out.len() != h.len || record_digest(h.revision, h.sequence, &out) != h.digest {
            return Err(SnapshotError::Malformed);
        }
        Ok(out)
    }
    /// Read only a snapshot matching independently current evidence.
    /// A missing head is never interpreted as empty recovered state.
    pub fn recover(&self, expected: SnapshotWitness) -> Result<DurableRecord, SnapshotError> {
        let mut req = Requests::new();
        let (version, h) = self.head(&mut req)?.ok_or(SnapshotError::Missing)?;
        if h.witness(version) != expected {
            return Err(SnapshotError::Stale);
        }
        let payload = self.read_chunks(h, &mut req)?;
        if self.head(&mut req)? != Some((version, h)) {
            return Err(SnapshotError::Stale);
        }
        Ok(DurableRecord {
            key: KEY.into(),
            revision: h.revision,
            sequence: h.sequence,
            payload,
            digest: h.digest,
        })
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
    poisoned: bool,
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
        use zh_platform::durable::DurableError as D;
        if publisher.is_empty() || enrollment_generation == 0 {
            return Err(D::WitnessRejected);
        }
        let independent = authority.read_witness()?.ok_or(D::Missing)?;
        if independent.publisher != publisher || independent.generation != enrollment_generation {
            return Err(D::WitnessRejected);
        }
        let (version, head) = native
            .head(&mut Requests::new())
            .map_err(durable_error)?
            .ok_or(D::Missing)?;
        let current = head.witness(version);
        if independent.sequence != current.sequence || independent.digest != current.record_digest {
            return Err(D::RolledBack);
        }
        native.recover(current).map_err(durable_error)?;
        if authority.read_witness()?.as_ref() != Some(&independent) {
            return Err(D::WitnessRejected);
        }
        Ok(Self {
            native,
            authority,
            publisher,
            enrollment_generation,
            current,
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
        let next = match self.native.replace(self.current, &record) {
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
        if self.verify_witness().is_err() {
            self.poisoned = true;
            return Err(D::WitnessRejected);
        }
        Ok(record)
    }
    fn get(&self, key: &str) -> Result<Option<DurableRecord>, zh_platform::durable::DurableError> {
        use zh_platform::durable::DurableError as D;
        if key != KEY {
            return Err(D::Missing);
        }
        self.verify_witness()?;
        let record = self.native.recover(self.current).map_err(durable_error)?;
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
        use zh_platform::durable::{DurableError as D, PublisherBoundWitness};
        let Some((version, key, b)) = self.cell.read(1, req).map_err(durable_error)? else {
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
        Self::open(native, authority, publisher, generation)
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
}
