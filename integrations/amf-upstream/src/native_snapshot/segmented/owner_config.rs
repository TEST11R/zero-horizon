//! Exact owner-pinned file and native descriptor custody for segmented recovery.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use super::super::ColdReadPace;
use super::{NativeSnapshot, NativeWitnessStore, SEGMENT_BYTES, journal::SegmentedRuntimeDurable};
use libssdb::client::{Endpoint, Session};
use serde::Deserialize;
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zh_platform::durable::{MAX_PAYLOAD_BYTES, PublisherBoundWitness};
pub const MAX_CONFIG: usize = 16 * 1024;
const MAX_CONNECTION: u64 = 64 * 1024;
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
}

struct PrivateFile {
    file: File,
    path: PathBuf,
    initial: Metadata,
}
impl PrivateFile {
    fn open(path: &Path, max: u64) -> Result<Self, &'static str> {
        Self::open_with_empty(path, max, false)
    }
    fn open_with_empty(path: &Path, max: u64, allow_empty: bool) -> Result<Self, &'static str> {
        let uid = rustix::process::geteuid().as_raw();
        if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
            return Err("trusted provisioning path denied");
        }
        let parent = path.parent().ok_or("trusted provisioning path denied")?;
        let scope = fs::symlink_metadata(parent)
            .map_err(|_| "trusted provisioning directory unavailable")?;
        if !scope.is_dir() || scope.uid() != uid || scope.mode() & 0o7777 != 0o700 {
            return Err("trusted provisioning requires an owner-private directory");
        }
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "trusted provisioning file unavailable")?;
        let file = File::from(fd);
        let initial = file
            .metadata()
            .map_err(|_| "trusted provisioning metadata unavailable")?;
        if !initial.is_file()
            || initial.uid() != uid
            || initial.mode() & 0o7777 != 0o600
            || initial.nlink() != 1
            || (!allow_empty && initial.len() == 0)
            || initial.len() > max
        {
            return Err("trusted provisioning file identity or size denied");
        }
        let held = Self {
            file,
            path: path.to_owned(),
            initial,
        };
        if !held.unchanged() {
            return Err("trusted provisioning file changed");
        }
        Ok(held)
    }
    fn unchanged(&self) -> bool {
        self.file
            .metadata()
            .ok()
            .zip(fs::symlink_metadata(&self.path).ok())
            .is_some_and(|(held, named)| {
                same_file(&self.initial, &held) && same_file(&held, &named)
            })
    }
    fn read(mut self, max: usize) -> Result<Vec<u8>, &'static str> {
        let mut raw = Vec::new();
        (&mut self.file)
            .take(max as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "trusted provisioning read failed")?;
        if raw.len() > max || raw.len() as u64 != self.initial.len() || !self.unchanged() {
            return Err("trusted provisioning file changed or oversized");
        }
        Ok(raw)
    }
}

pub fn read_expected(path: &Path, max: usize, digest: &str) -> Result<Vec<u8>, &'static str> {
    let raw = PrivateFile::open(path, max as u64)?.read(max)?;
    if digest.len() != 64 || amf_contracts::sha256_digest(&raw) != digest {
        return Err("owner input digest mismatch");
    }
    Ok(raw)
}
pub fn hex32(s: &str) -> Result<[u8; 32], &'static str> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid pinned digest");
    }
    let mut result = [0; 32];
    for (i, b) in result.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "invalid pinned digest")?;
    }
    Ok(result)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    connection_file: PathBuf,
    connection_sha256: String,
    table: String,
}
pub fn open_mount(m: &Mount) -> Result<(Session, Endpoint), &'static str> {
    let raw = read_expected(
        &m.connection_file,
        MAX_CONNECTION as usize,
        &m.connection_sha256,
    )?;
    let ep = Endpoint::read(&m.connection_file).map_err(|_| "segmented descriptor refused")?;
    let key = PrivateFile::open(&ep.key, 32)?;
    if key.initial.len() != 32 {
        return Err("segmented key refused");
    }
    let session = Session::open(&m.connection_file).map_err(|_| "segmented session refused")?;
    if session.endpoint() != &ep
        || !key.unchanged()
        || read_expected(
            &m.connection_file,
            MAX_CONNECTION as usize,
            &m.connection_sha256,
        )? != raw
    {
        return Err("segmented descriptor or key changed");
    }
    let bound = session
        .bind(&m.table)
        .map_err(|_| "segmented table refused")?;
    let pinned = bound.endpoint().clone();
    Ok((bound, pinned))
}

pub fn read_empty_expected(path: &Path, digest: &str) -> Result<Vec<u8>, &'static str> {
    let log = PrivateFile::open_with_empty(path, 0, true)?.read(0)?;
    if amf_contracts::sha256_digest(&log) != digest {
        return Err("checkpoint log pin refused");
    }
    Ok(log)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pace {
    max_requests_per_window: u16,
    window_seconds: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeConfig {
    format: String,
    publisher: String,
    enrollment_generation: u64,
    base_sequence: u64,
    base_digest: String,
    manifest_sha256: String,
    local_public_key: String,
    witness: Mount,
    publication: Mount,
    segments: Vec<Mount>,
    journal: Mount,
    cold_read_pace: Pace,
}

/// Explicit native segmented startup. No provisioning, listener, issuer,
/// owner-key creation, or implicit fallback to the legacy store.
pub fn prepare_runtime(
    path: &Path,
    expected_digest: &str,
) -> Result<zh_platform::runtime_startup::RecoveredRuntime, &'static str> {
    let (store, local_public_key) = open_runtime_store(path, expected_digest)?;
    Ok(zh_platform::runtime_startup::RecoveredRuntime {
        store: Box::new(store),
        expected_local_public_key: local_public_key,
    })
}

/// Resolve the same independently pinned native custody for an offline
/// operator. Does not start a runtime or claim another process has stopped.
pub fn open_runtime_store(
    path: &Path,
    expected_digest: &str,
) -> Result<(SegmentedRuntimeDurable, [u8; 32]), &'static str> {
    let raw = read_expected(path, MAX_CONFIG, expected_digest)?;
    let config: RuntimeConfig =
        serde_json::from_slice(&raw).map_err(|_| "invalid segmented runtime configuration")?;
    if config.format != "zh-native-segmented-durable-v1"
        || config.publisher.is_empty()
        || config.enrollment_generation == 0
        || config.base_sequence == 0
        || config.segments.is_empty()
        || config.segments.len() > MAX_PAYLOAD_BYTES.div_ceil(SEGMENT_BYTES)
    {
        return Err("segmented runtime scope refused");
    }
    let local_public_key = hex32(&config.local_public_key)?;
    if local_public_key == [0; 32] {
        return Err("segmented local key pin refused");
    }
    let expected = PublisherBoundWitness {
        publisher: config.publisher,
        generation: config.enrollment_generation,
        sequence: config.base_sequence,
        digest: hex32(&config.base_digest)?,
    };
    let manifest = hex32(&config.manifest_sha256)?;
    let pace = ColdReadPace::new(
        config.cold_read_pace.max_requests_per_window,
        config.cold_read_pace.window_seconds,
    )
    .map_err(|_| "segmented runtime pacing refused")?;
    let (s, e) = open_mount(&config.witness)?;
    let authority = NativeWitnessStore::new(s, &e, expected.publisher.clone(), expected.generation)
        .map_err(|_| "segmented runtime witness refused")?;
    let (s, e) = open_mount(&config.publication)?;
    let publication =
        NativeSnapshot::new(s, &e).map_err(|_| "segmented runtime publication refused")?;
    let racks = config
        .segments
        .iter()
        .map(|m| {
            let (s, e) = open_mount(m)?;
            NativeSnapshot::new(s, &e).map_err(|_| "segmented runtime Rack refused")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (s, e) = open_mount(&config.journal)?;
    let journal = NativeSnapshot::new(s, &e).map_err(|_| "segmented runtime journal refused")?;
    let store = SegmentedRuntimeDurable::open(
        authority,
        publication,
        racks,
        journal,
        expected,
        manifest,
        Some(pace),
    )
    .map_err(|_| "segmented runtime witness or journal refused")?;
    if read_expected(path, MAX_CONFIG, expected_digest)? != raw {
        return Err("segmented runtime configuration changed");
    }
    Ok((store, local_public_key))
}
