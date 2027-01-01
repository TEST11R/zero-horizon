//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Explicit offline-only account migration. The signed plan fixes the frozen
//! source evidence, exact private destination and seeded fence. No listener.
use arcum_store::account_store::legacy_copy::{OutcomeState, VerifiedCopyPlan};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

fn private_bytes(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let fail = || "offline account input refused".to_string();
    if !path.is_absolute() || path.canonicalize().map_err(|_| fail())? != path {
        return Err(fail());
    }
    let uid = unsafe { libc::geteuid() };
    let parent = path.parent().ok_or_else(fail)?;
    let dir = fs::symlink_metadata(parent).map_err(|_| fail())?;
    if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o7777 != 0o700 {
        return Err(fail());
    }
    let before = fs::symlink_metadata(path).map_err(|_| fail())?;
    if !before.is_file() || before.uid() != uid || before.nlink() != 1
        || before.mode() & 0o077 != 0 || before.len() == 0 || before.len() > max
    {
        return Err(fail());
    }
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).map_err(|_| fail())?;
    let opened = file.metadata().map_err(|_| fail())?;
    let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.uid(), m.mode(), m.nlink(),
        m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
    if stamp(&opened) != stamp(&before) { return Err(fail()); }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes).map_err(|_| fail())?;
    if bytes.len() as u64 != before.len()
        || stamp(&fs::symlink_metadata(path).map_err(|_| fail())?) != stamp(&before)
    { return Err(fail()); }
    Ok(bytes)
}

/// Usage only from the standalone worker command; no HTTP mutation path.
pub(crate) fn run(args: &[String]) -> Result<(), String> {
    let [mode, plan, pin, sig, public] = args else {
        return Err("usage: arcum-zh-host legacy-account-copy apply|reconcile PLAN SHA256 SIGNATURE RAW_PUBLIC_KEY".into());
    };
    if !matches!(mode.as_str(), "apply" | "reconcile") {
        return Err("invalid offline account copy mode".into());
    }
    let expected: [u8;32] = hex::decode(pin).map_err(|_| "invalid plan pin")?.try_into()
        .map_err(|_| "invalid plan pin")?;
    let raw = private_bytes(Path::new(plan), 65536)?;
    if <[u8;32]>::from(Sha256::digest(&raw)) != expected {
        return Err("offline account plan pin refused".into());
    }
    let signature: [u8;64] = private_bytes(Path::new(sig), 64)?.try_into()
        .map_err(|_| "offline account signature refused")?;
    let key: [u8;32] = private_bytes(Path::new(public), 32)?.try_into()
        .map_err(|_| "offline account public key refused")?;
    let verified = VerifiedCopyPlan::verify(&raw, expected, key, signature)
        .map_err(|_| "offline account copy plan refused")?;
    let result = match mode.as_str() {
        "apply" => verified.apply(),
        "reconcile" => verified.reconcile(),
        _ => unreachable!(),
    }.map_err(|e| match e {
        arcum_store::StoreError::Engine(_) => "offline account copy outcome unresolved; reconcile only",
        _ => "offline account copy refused",
    })?;
    let mut report = verified.report();
    report["outcome"] = match result { OutcomeState::Ready => "ready", OutcomeState::Exact => "exact" }.into();
    println!("{report}");
    Ok(())
}
