//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Offline rehearsal only. Run in a private, trusted directory with a frozen
//! backup named v1/ (snapshot, floor and empty append.log). Never install the
//! output directly. Keep v1 intact for rollback before admitting any writes.
//! After new writes, restoring v1 would lose history and is prohibited.
use mini_horizon_v2::durable::{DurableStore, FileDurableStore, MAX_PAYLOAD_BYTES};
use std::{fs, io, os::unix::fs::DirBuilderExt, path::Path};

fn main() -> io::Result<()> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new("--offline-rehearsal"))
        || std::env::args_os().count() != 2
    {
        return Err(io::Error::other("expected --offline-rehearsal"));
    }
    let source = Path::new("v1");
    if !source.symlink_metadata()?.is_dir() || fs::read_dir(source)?.count() != 3 {
        return Err(io::Error::other("expected a frozen three-file backup"));
    }
    let target = Path::new("pending");
    if Path::new("verified-v2").try_exists()? {
        return Err(io::Error::other("output exists"));
    }
    fs::DirBuilder::new().mode(0o700).create(target)?;
    for (name, limit) in [
        ("snapshot", MAX_PAYLOAD_BYTES + 56),
        ("floor", 20),
        ("append.log", 0),
    ] {
        let file = source.join(name);
        let meta = file.symlink_metadata()?;
        if !meta.is_file() || meta.len() > limit as u64 || (limit > 0 && meta.len() == 0) {
            return Err(io::Error::other("incomplete or uncheckpointed backup"));
        }
        fs::copy(file, target.join(name))?;
    }
    let open = || FileDurableStore::open(target).map_err(|_| io::Error::other("invalid store"));
    let mut store = open()?;
    let seq = store.sequence();
    let key = "runtime.snapshot";
    let record = store
        .get(key)
        .ok()
        .flatten()
        .ok_or_else(|| io::Error::other("missing runtime"))?;
    if seq == 0 || seq != store.floor() || seq != record.sequence {
        return Err(io::Error::other("inconsistent checkpoint"));
    }
    let bytes = store
        .snapshot_bytes()
        .map_err(|_| io::Error::other("encode failed"))?;
    store
        .checkpoint()
        .map_err(|_| io::Error::other("checkpoint failed"))?;
    drop(store);
    let restored = open()?;
    if restored.sequence() != seq
        || restored.floor() != seq
        || restored.get(key).ok().flatten().as_ref() != Some(&record)
        || restored.snapshot_bytes().as_ref() != Ok(&bytes)
    {
        return Err(io::Error::other("round trip failed"));
    }
    let before = source.join("snapshot").metadata()?.len();
    let after = target.join("snapshot").metadata()?.len();
    fs::rename(target, "verified-v2")?;
    println!("verified bytes {before} -> {after}, record, digest, revision and floor unchanged");
    Ok(())
}
