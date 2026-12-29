//! Crash-safe durable persistence for Mini Horizon registries and receipts.
//!
//! A local file store is not a host-root anti-rollback anchor and is not the
//! canonical SSDB GRID service. Canonical SSDB plugs in through [`SsdbWitnessPublisher`].

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"ZHDUR001";
/// Hard bound for one serialized durable frame (including JSON's expansion of
/// byte vectors). The runtime snapshot contains a binary payload represented
/// as a JSON number array inside `DurableRecord`, so its on-disk frame can be
/// roughly 3.3x the inner snapshot size. Keep this bounded, but above the
/// previous 8 MiB ceiling so normal receipt growth cannot wedge persistence.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
const SNAPSHOT_KEY: &str = "runtime.snapshot";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DurableError {
    Io,
    Tampered,
    RolledBack,
    LimitReached,
    Missing,
    WitnessRejected,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DurableRecord {
    pub key: String,
    pub revision: u64,
    pub sequence: u64,
    pub payload: Vec<u8>,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PublisherBoundWitness {
    pub publisher: String,
    pub sequence: u64,
    pub generation: u64,
    pub digest: [u8; 32],
}

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Only the file store changes representation. Public records, signatures and
// witnesses continue to use the exact original bytes.
#[derive(Serialize)]
#[serde(untagged)]
enum DiskRecord<'a> {
    Legacy(&'a DurableRecord),
    Text {
        key: &'a str,
        revision: u64,
        sequence: u64,
        payload: TextV2,
        digest: &'a [u8; 32],
    },
}

fn disk_record(record: &DurableRecord) -> DiskRecord<'_> {
    if record.key == SNAPSHOT_KEY
        && let Ok(text) = std::str::from_utf8(&record.payload)
        && text.len() >= 64
        && text.starts_with('{')
        && !text.bytes().any(|b| b < 32)
    {
        // For this subset even escaped quotes cost less than decimal arrays.
        return DiskRecord::Text {
            key: &record.key,
            revision: record.revision,
            sequence: record.sequence,
            payload: TextV2 {
                utf8_v2: text.to_owned(),
            },
            digest: &record.digest,
        };
    }
    DiskRecord::Legacy(record)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextV2 {
    utf8_v2: String,
}

// Decode decimal arrays directly, without an untagged intermediate tree of
// JSON values for millions of bytes. The versioned object is the compact encoding.
fn disk_payload<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<u8>, D::Error> {
    struct Payload;
    impl<'de> serde::de::Visitor<'de> for Payload {
        type Value = Vec<u8>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("snapshot text or a byte array")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<u8>, A::Error> {
            let mut bytes = Vec::new();
            while let Some(byte) = seq.next_element::<u8>()? {
                bytes.push(byte);
            }
            Ok(bytes)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Vec<u8>, A::Error> {
            let text = TextV2::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
            Ok(text.utf8_v2.into_bytes())
        }
    }
    de.deserialize_any(Payload)
}

#[derive(Deserialize)]
#[serde(remote = "DurableRecord")]
struct StoredRecord {
    key: String,
    revision: u64,
    sequence: u64,
    #[serde(deserialize_with = "disk_payload")]
    payload: Vec<u8>,
    digest: [u8; 32],
}

#[derive(Deserialize)]
struct ReadRecord(#[serde(with = "StoredRecord")] DurableRecord);

/// Durable key/value store with monotonic revisions and tamper detection.
pub trait DurableStore {
    fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, DurableError>;
    fn get(&self, key: &str) -> Result<Option<DurableRecord>, DurableError>;
    fn checkpoint(&mut self) -> Result<u64, DurableError>;
    fn sequence(&self) -> u64;
    fn floor(&self) -> u64;
}

/// Publisher-bound SSDB witness seam. Canonical SSDB GRID implements this
/// without changing Mini Horizon core.
pub trait SsdbWitnessPublisher {
    fn publish_witness(&mut self, witness: &PublisherBoundWitness) -> Result<(), DurableError>;
    fn read_witness(&self) -> Result<Option<PublisherBoundWitness>, DurableError>;
}

/// Insert-only local witness used until canonical SSDB GRID is qualified.
#[derive(Default)]
pub struct LocalInsertOnlyWitness {
    current: Option<PublisherBoundWitness>,
}

impl SsdbWitnessPublisher for LocalInsertOnlyWitness {
    fn publish_witness(&mut self, witness: &PublisherBoundWitness) -> Result<(), DurableError> {
        if let Some(current) = &self.current {
            if witness.sequence <= current.sequence || witness.generation < current.generation {
                return Err(DurableError::WitnessRejected);
            }
        }
        self.current = Some(witness.clone());
        Ok(())
    }

    fn read_witness(&self) -> Result<Option<PublisherBoundWitness>, DurableError> {
        Ok(self.current.clone())
    }
}

/// Adapter that writes durable records and publishes a matching witness.
pub struct SsdbDurableAdapter<S, W> {
    store: S,
    witness: W,
    publisher: String,
    generation: u64,
}

impl<S: DurableStore, W: SsdbWitnessPublisher> SsdbDurableAdapter<S, W> {
    pub fn new(store: S, witness: W, publisher: impl Into<String>, generation: u64) -> Self {
        Self {
            store,
            witness,
            publisher: publisher.into(),
            generation,
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, DurableError> {
        let record = self.store.put(key, revision, payload)?;
        let sequence = self.store.checkpoint()?;
        self.witness.publish_witness(&PublisherBoundWitness {
            publisher: self.publisher.clone(),
            sequence,
            generation: self.generation,
            digest: record.digest,
        })?;
        Ok(record)
    }
}

/// In-memory store for unit tests. Not crash-safe.
#[derive(Default)]
pub struct MemoryDurableStore {
    records: BTreeMap<String, DurableRecord>,
    sequence: u64,
    floor: u64,
}

impl DurableStore for MemoryDurableStore {
    fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, DurableError> {
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(DurableError::LimitReached);
        }
        if let Some(existing) = self.records.get(key) {
            if revision <= existing.revision {
                return Err(DurableError::RolledBack);
            }
        }
        self.sequence = self.sequence.saturating_add(1);
        let record = DurableRecord {
            key: key.to_owned(),
            revision,
            sequence: self.sequence,
            payload: payload.to_vec(),
            digest: digest_payload(key, revision, self.sequence, payload),
        };
        self.records.insert(key.to_owned(), record.clone());
        Ok(record)
    }

    fn get(&self, key: &str) -> Result<Option<DurableRecord>, DurableError> {
        Ok(self.records.get(key).cloned())
    }

    fn checkpoint(&mut self) -> Result<u64, DurableError> {
        self.floor = self.sequence;
        Ok(self.sequence)
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }

    fn floor(&self) -> u64 {
        self.floor
    }
}

/// Atomic file-backed store: fsynced temp+rename snapshots plus an append log.
#[derive(Debug)]
pub struct FileDurableStore {
    root: PathBuf,
    records: BTreeMap<String, DurableRecord>,
    sequence: u64,
    floor: u64,
}

impl FileDurableStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, DurableError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|_| DurableError::Io)?;
        let mut store = Self {
            root,
            records: BTreeMap::new(),
            sequence: 0,
            floor: 0,
        };
        store.load()?;
        Ok(store)
    }

    pub fn snapshot_bytes(&self) -> Result<Vec<u8>, DurableError> {
        let records: BTreeMap<_, _> = self
            .records
            .iter()
            .map(|(k, r)| (k, disk_record(r)))
            .collect();
        let bytes = serde_json::to_vec(&records).map_err(|_| DurableError::Io)?;
        if bytes.len() > MAX_PAYLOAD_BYTES {
            return Err(DurableError::LimitReached);
        }
        Ok(bytes)
    }

    fn snapshot_path(&self) -> PathBuf {
        self.root.join("snapshot")
    }

    fn log_path(&self) -> PathBuf {
        self.root.join("append.log")
    }

    fn floor_path(&self) -> PathBuf {
        self.root.join("floor")
    }

    fn load(&mut self) -> Result<(), DurableError> {
        self.floor = read_floor(&self.floor_path())?;
        if self.snapshot_path().exists() {
            let bytes = fs::read(self.snapshot_path()).map_err(|_| DurableError::Io)?;
            let (sequence, payload) = decode_frame(&bytes)?;
            if sequence < self.floor {
                return Err(DurableError::RolledBack);
            }
            let records: BTreeMap<String, ReadRecord> =
                serde_json::from_slice(&payload).map_err(|_| DurableError::Tampered)?;
            self.records = records.into_iter().map(|(k, r)| (k, r.0)).collect();
            self.sequence = sequence;
            verify_records(&self.records)?;
        }
        if self.log_path().exists() {
            let bytes = fs::read(self.log_path()).map_err(|_| DurableError::Io)?;
            let mut offset = 0;
            let mut last = self.sequence;
            while offset < bytes.len() {
                let (sequence, payload, consumed) = decode_frame_at(&bytes[offset..])?;
                if sequence <= last {
                    return Err(DurableError::RolledBack);
                }
                let ReadRecord(record) =
                    serde_json::from_slice(&payload).map_err(|_| DurableError::Tampered)?;
                verify_record(&record)?;
                if record.sequence != sequence {
                    return Err(DurableError::Tampered);
                }
                if let Some(existing) = self.records.get(&record.key) {
                    if record.revision <= existing.revision {
                        return Err(DurableError::RolledBack);
                    }
                }
                last = sequence;
                self.sequence = sequence;
                self.records.insert(record.key.clone(), record);
                offset += consumed;
            }
        }
        if self.sequence < self.floor {
            return Err(DurableError::RolledBack);
        }
        Ok(())
    }
}

impl DurableStore for FileDurableStore {
    fn put(
        &mut self,
        key: &str,
        revision: u64,
        payload: &[u8],
    ) -> Result<DurableRecord, DurableError> {
        if payload.len() > MAX_PAYLOAD_BYTES || key.is_empty() || key.len() > 256 {
            return Err(DurableError::LimitReached);
        }
        if let Some(existing) = self.records.get(key) {
            if revision <= existing.revision {
                return Err(DurableError::RolledBack);
            }
        }
        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(DurableError::LimitReached)?;
        let record = DurableRecord {
            key: key.to_owned(),
            revision,
            sequence,
            payload: payload.to_vec(),
            digest: digest_payload(key, revision, sequence, payload),
        };
        let encoded = serde_json::to_vec(&disk_record(&record)).map_err(|_| DurableError::Io)?;
        append_frame(&self.log_path(), sequence, &encoded)?;
        self.sequence = sequence;
        self.records.insert(key.to_owned(), record.clone());
        Ok(record)
    }

    fn get(&self, key: &str) -> Result<Option<DurableRecord>, DurableError> {
        if let Some(record) = self.records.get(key) {
            verify_record(record)?;
            Ok(Some(record.clone()))
        } else {
            Ok(None)
        }
    }

    fn checkpoint(&mut self) -> Result<u64, DurableError> {
        let payload = self.snapshot_bytes()?;
        atomic_write(
            &self.snapshot_path(),
            &encode_frame(self.sequence, &payload)?,
        )?;
        atomic_write(&self.floor_path(), self.sequence.to_string().as_bytes())?;
        // Truncate the append log only after the snapshot and floor are durable.
        atomic_write(&self.log_path(), &[])?;
        self.floor = self.sequence;
        Ok(self.sequence)
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }

    fn floor(&self) -> u64 {
        self.floor
    }
}

/// Recover one exact runtime record from an already checkpointed, immutable
/// backup. This parser has no filesystem or mutation side effects. The
/// caller must independently authenticate all three exact source files and
/// the returned record before provisioning a new native placement.
pub fn recover_checkpointed_runtime_record(
    snapshot: &[u8],
    floor: &[u8],
    append_log: &[u8],
) -> Result<DurableRecord, DurableError> {
    if !append_log.is_empty() {
        return Err(DurableError::Tampered);
    }
    let floor = std::str::from_utf8(floor)
        .map_err(|_| DurableError::Tampered)?
        .trim()
        .parse::<u64>()
        .map_err(|_| DurableError::Tampered)?;
    let (sequence, payload) = decode_frame(snapshot)?;
    if sequence == 0 || sequence != floor {
        return Err(DurableError::RolledBack);
    }
    let disk: BTreeMap<String, ReadRecord> =
        serde_json::from_slice(&payload).map_err(|_| DurableError::Tampered)?;
    let mut records: BTreeMap<String, DurableRecord> =
        disk.into_iter().map(|(k, r)| (k, r.0)).collect();
    verify_records(&records)?;
    if records.len() != 1 {
        return Err(DurableError::Tampered);
    }
    let record = records.remove(SNAPSHOT_KEY).ok_or(DurableError::Missing)?;
    if record.sequence != sequence || record.key != SNAPSHOT_KEY {
        return Err(DurableError::Tampered);
    }
    Ok(record)
}

pub fn persist_snapshot<S: DurableStore + ?Sized>(
    store: &mut S,
    revision: u64,
    payload: &[u8],
) -> Result<DurableRecord, DurableError> {
    let record = store.put(SNAPSHOT_KEY, revision, payload)?;
    store.checkpoint()?;
    Ok(record)
}

pub fn load_snapshot<S: DurableStore + ?Sized>(store: &S) -> Result<Option<Vec<u8>>, DurableError> {
    Ok(store.get(SNAPSHOT_KEY)?.map(|record| record.payload))
}

fn digest_payload(key: &str, revision: u64, sequence: u64, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MAGIC);
    hasher.update(key.as_bytes());
    hasher.update(revision.to_le_bytes());
    hasher.update(sequence.to_le_bytes());
    hasher.update(payload);
    hasher.finalize().into()
}

fn verify_record(record: &DurableRecord) -> Result<(), DurableError> {
    let expected = digest_payload(
        &record.key,
        record.revision,
        record.sequence,
        &record.payload,
    );
    if expected != record.digest {
        return Err(DurableError::Tampered);
    }
    Ok(())
}

fn verify_records(records: &BTreeMap<String, DurableRecord>) -> Result<(), DurableError> {
    for record in records.values() {
        verify_record(record)?;
    }
    Ok(())
}

fn encode_frame(sequence: u64, payload: &[u8]) -> Result<Vec<u8>, DurableError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(DurableError::LimitReached);
    }
    let mut hasher = Sha256::new();
    hasher.update(MAGIC);
    hasher.update(sequence.to_le_bytes());
    hasher.update((payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = Vec::with_capacity(8 + 8 + 8 + payload.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&digest);
    Ok(out)
}

fn decode_frame(bytes: &[u8]) -> Result<(u64, Vec<u8>), DurableError> {
    let (sequence, payload, consumed) = decode_frame_at(bytes)?;
    if consumed != bytes.len() {
        return Err(DurableError::Tampered);
    }
    Ok((sequence, payload))
}

fn decode_frame_at(bytes: &[u8]) -> Result<(u64, Vec<u8>, usize), DurableError> {
    if bytes.len() < 8 + 8 + 8 + 32 {
        return Err(DurableError::Tampered);
    }
    if &bytes[..8] != MAGIC {
        return Err(DurableError::Tampered);
    }
    let sequence = u64::from_le_bytes(
        bytes[8..16]
            .try_into()
            .map_err(|_| DurableError::Tampered)?,
    );
    let len = u64::from_le_bytes(
        bytes[16..24]
            .try_into()
            .map_err(|_| DurableError::Tampered)?,
    ) as usize;
    if len > MAX_PAYLOAD_BYTES {
        return Err(DurableError::LimitReached);
    }
    let end = 24 + len;
    if bytes.len() < end + 32 {
        return Err(DurableError::Tampered);
    }
    let payload = bytes[24..end].to_vec();
    let digest = &bytes[end..end + 32];
    let mut hasher = Sha256::new();
    hasher.update(MAGIC);
    hasher.update(sequence.to_le_bytes());
    hasher.update((len as u64).to_le_bytes());
    hasher.update(&payload);
    let expected: [u8; 32] = hasher.finalize().into();
    if digest != expected {
        return Err(DurableError::Tampered);
    }
    Ok((sequence, payload, end + 32))
}

fn append_frame(path: &Path, sequence: u64, payload: &[u8]) -> Result<(), DurableError> {
    let frame = encode_frame(sequence, payload)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| DurableError::Io)?;
    file.write_all(&frame).map_err(|_| DurableError::Io)?;
    file.sync_all().map_err(|_| DurableError::Io)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), DurableError> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp).map_err(|_| DurableError::Io)?;
        file.write_all(bytes).map_err(|_| DurableError::Io)?;
        file.sync_all().map_err(|_| DurableError::Io)?;
    }
    fs::rename(&tmp, path).map_err(|_| DurableError::Io)?;
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| DurableError::Io)?;
    }
    Ok(())
}

fn read_floor(path: &Path) -> Result<u64, DurableError> {
    if !path.exists() {
        return Ok(0);
    }
    let mut text = String::new();
    File::open(path)
        .and_then(|mut file| file.read_to_string(&mut text))
        .map_err(|_| DurableError::Io)?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| DurableError::Tampered)
}

#[cfg(test)]
mod checkpointed_import_tests {
    use super::*;
    #[test]
    fn exact_checkpoint_import_preserves_legacy_and_compact_payloads() {
        let mut mem = MemoryDurableStore::default();
        let payload = format!("{{\"state\":\"{}\"}}", "x".repeat(128));
        let record = mem.put(SNAPSHOT_KEY, 18_942, payload.as_bytes()).unwrap();
        let legacy = serde_json::to_vec(&BTreeMap::from([(SNAPSHOT_KEY, &record)])).unwrap();
        let compact =
            serde_json::to_vec(&BTreeMap::from([(SNAPSHOT_KEY, disk_record(&record))])).unwrap();
        for body in [legacy, compact] {
            let frame = encode_frame(record.sequence, &body).unwrap();
            assert_eq!(
                recover_checkpointed_runtime_record(&frame, b"1", b""),
                Ok(record.clone())
            );
            assert_eq!(
                recover_checkpointed_runtime_record(&frame, b"2", b""),
                Err(DurableError::RolledBack)
            );
            assert_eq!(
                recover_checkpointed_runtime_record(&frame, b"1", b"uncheckpointed"),
                Err(DurableError::Tampered)
            );
            let mut corrupt = frame.clone();
            let last = corrupt.len() - 1;
            corrupt[last] ^= 1;
            assert_eq!(
                recover_checkpointed_runtime_record(&corrupt, b"1", b""),
                Err(DurableError::Tampered)
            );
        }
    }
    #[test]
    fn checkpoint_import_refuses_extra_or_mismatched_record() {
        let mut mem = MemoryDurableStore::default();
        let other = mem.put("other", 1, b"not runtime").unwrap();
        let body = serde_json::to_vec(&BTreeMap::from([(SNAPSHOT_KEY, &other)])).unwrap();
        let frame = encode_frame(1, &body).unwrap();
        assert_eq!(
            recover_checkpointed_runtime_record(&frame, b"1", b""),
            Err(DurableError::Tampered)
        );
        let record = mem.put(SNAPSHOT_KEY, 1, b"state").unwrap();
        let body = serde_json::to_vec(&BTreeMap::from([
            (SNAPSHOT_KEY, &record),
            ("other", &other),
        ]))
        .unwrap();
        let frame = encode_frame(2, &body).unwrap();
        assert_eq!(
            recover_checkpointed_runtime_record(&frame, b"2", b""),
            Err(DurableError::Tampered)
        );
    }
}
