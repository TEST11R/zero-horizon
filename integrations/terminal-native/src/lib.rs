//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Trusted host only. Open existing connections in a quiescent owner-controlled
//! directory. Pins must come from current independent custody, never the restore.
//! Session open does not prove engine state freshness or authorize serving.
#![forbid(unsafe_code)]
use libssdb::client::{Endpoint, Profile, Session};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    File,
    Pin,
    Identity,
    Route,
    Descriptor,
    Session,
}

type Result<T> = std::result::Result<T, Refusal>;
pub type Digest32 = [u8; 32];

pub struct StorePin {
    pub descriptor: Digest32,
    pub route_identity: Value,
    pub epoch: u64,
    pub policy_epoch: u64,
}

pub struct Current {
    pub generation: u64,
    pub ids: Digest32,
    pub bridge: Digest32,
    pub admin: Digest32,
    pub vault_key: Digest32,
    pub ship_store: StorePin,
    pub admin_store: StorePin,
    pub commercial_store: StorePin,
    pub vault_store: StorePin,
    pub radio_store: StorePin,
}

pub struct Connections {
    pub ship: Session,
    pub admin: Session,
    pub commercial: Session,
    pub vault: Session,
    pub radio: Session,
}

fn private(path: &Path, pin: Digest32) -> Result<Vec<u8>> {
    let fail = |_| Refusal::File;
    if !path.is_absolute()
        || path.canonicalize().map_err(fail)?.as_os_str() != path.as_os_str()
        || !path.symlink_metadata().map_err(fail)?.is_file()
    {
        return Err(Refusal::File);
    }
    let file = fs::File::open(path).map_err(fail)?;
    let m = file.metadata().map_err(fail)?;
    if !m.is_file() || m.nlink() != 1 || m.mode() & 0o077 != 0 || !(1..=1048576).contains(&m.len())
    {
        return Err(Refusal::File);
    }
    let mut data = Vec::new();
    file.take(1048577).read_to_end(&mut data).map_err(fail)?;
    if data.len() as u64 != m.len() || Digest32::from(Sha256::digest(&data)) != pin {
        return Err(Refusal::Pin);
    }
    Ok(data)
}

fn json(path: &Path, pin: Digest32) -> Result<Value> {
    serde_json::from_slice(&private(path, pin)?).map_err(|_| Refusal::Identity)
}

fn identity(root: &Path, pin: Digest32, generation: u64) -> Result<Value> {
    let ids = json(&root.join("ids.json"), pin)?;
    let host: Digest32 =
        serde_json::from_value(ids["host_identity"].clone()).map_err(|_| Refusal::Identity)?;
    if host == [0; 32]
        || generation == 0
        || ids["generation"].as_u64() != Some(generation)
        || ["ship", "master", "resource", "connector", "platform"]
            .iter()
            .any(|k| ids[*k].as_str().is_none_or(str::is_empty))
    {
        return Err(Refusal::Identity);
    }
    private(&root.join("host-identity"), Sha256::digest(host).into())?;
    Ok(ids)
}

fn descriptor(path: &Path, pin: &StorePin, vault: bool) -> Result<Endpoint> {
    private(path, pin.descriptor)?;
    let ep = Endpoint::read(path).map_err(|_| Refusal::Descriptor)?;
    if ep.epoch != pin.epoch
        || ep.policy_epoch != pin.policy_epoch
        || !matches!(
            (&ep.profile, vault),
            (Profile::Vault, true) | (Profile::Private, false)
        )
    {
        return Err(Refusal::Descriptor);
    }
    Ok(ep)
}

pub fn open(root: &Path, pins: &Current) -> Result<Connections> {
    let ids = identity(root, pins.ids, pins.generation)?;
    let bridge = json(&root.join("bridge.json"), pins.bridge)?;
    let admin = json(&root.join("admin.json"), pins.admin)?;
    let vault_key = root.join("vault.key");
    if bridge["observation_master"] != ids["master"]
        || bridge["vault"]["key_path"].as_str() != vault_key.to_str()
        || admin["sources"].as_array().map(Vec::len) != Some(1)
        || admin["sources"][0]["connection"] != bridge["commercial"]["connection"]
        || admin["sources"][0]["route"] != bridge["commercial"]["route"]
    {
        return Err(Refusal::Route);
    }
    private(&vault_key, pins.vault_key)?;
    let mut paths = Vec::<PathBuf>::new();
    let mut seen = std::collections::HashSet::new();
    for (mount, pin, vault) in [
        (&bridge, &pins.ship_store, false),
        (&admin["authority"], &pins.admin_store, false),
        (&bridge["commercial"], &pins.commercial_store, false),
        (&bridge["vault"], &pins.vault_store, true),
        (&bridge["radio"], &pins.radio_store, false),
    ] {
        let path = PathBuf::from(mount["connection"].as_str().ok_or(Refusal::Route)?);
        let ep = descriptor(&path, pin, vault)?;
        if !seen.insert((ep.building, ep.flat))
            || !pin.route_identity.is_object()
            || mount["route"]["identity"] != pin.route_identity
        {
            return Err(Refusal::Route);
        }
        paths.push(path);
    }
    let session = |i: usize| Session::open(&paths[i]).map_err(|_| Refusal::Session);
    Ok(Connections {
        ship: session(0)?,
        admin: session(1)?,
        commercial: session(2)?,
        vault: session(3)?,
        radio: session(4)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::{symlink, OpenOptionsExt};
    fn fixture(name: &str, f: impl FnOnce(&Path)) {
        let dir = std::env::temp_dir().join(format!("zh-native-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        f(&dir);
        fs::remove_dir_all(dir).unwrap();
    }
    fn put(path: &Path, data: &[u8]) -> Digest32 {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(data)
            .unwrap();
        Sha256::digest(data).into()
    }
    fn pin(d: Digest32) -> StorePin {
        StorePin {
            route_identity: Value::Null,
            descriptor: d,
            epoch: 1,
            policy_epoch: 1,
        }
    }
    #[test]
    fn missing_descriptor_is_not_created() {
        fixture("missing", |d| {
            let path = d.join("connection");
            assert_eq!(
                descriptor(&path, &pin([1; 32]), false).err(),
                Some(Refusal::File)
            );
            assert!(!path.exists());
        });
    }
    #[test]
    fn malformed_descriptor_reaches_native_parser() {
        fixture("corrupt", |d| {
            let path = d.join("connection");
            let h = put(&path, b"invalid native descriptor");
            assert_eq!(
                descriptor(&path, &pin(h), false).err(),
                Some(Refusal::Descriptor)
            );
        });
    }
    #[test]
    fn stale_bytes_and_path_substitution() {
        fixture("stale", |d| {
            let path = d.join("connection");
            let h = put(&path, b"old");
            assert_eq!(
                descriptor(&path, &pin(Sha256::digest(b"current").into()), false).err(),
                Some(Refusal::Pin)
            );
            let link = d.join("alias");
            symlink(&path, &link).unwrap();
            assert_eq!(descriptor(&link, &pin(h), false).err(), Some(Refusal::File));
        });
    }
    #[test]
    fn partial_identity_and_rollback() {
        fixture("identity", |d| {
            let ids = serde_json::json!({"ship":"s","master":"m","resource":"r","connector":"c",
                "platform":"p","generation":4,"host_identity":vec![9u8;32]});
            let h = put(&d.join("ids.json"), ids.to_string().as_bytes());
            assert_eq!(identity(d, h, 4), Err(Refusal::File));
            put(&d.join("host-identity"), &[9; 32]);
            assert_eq!(identity(d, h, 4).unwrap(), ids);
            assert_eq!(identity(d, h, 5), Err(Refusal::Identity));
            fs::remove_file(d.join("ids.json")).unwrap();
            assert_eq!(identity(d, h, 4), Err(Refusal::File));
        });
    }
}
