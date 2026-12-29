//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Trusted host only. Open existing connections in a quiescent owner-controlled
//! directory. Pins must come from current independent custody, never the restore.
//! Session open does not prove engine state freshness or authorize serving.
#![forbid(unsafe_code)]
use libssdb::client::{Endpoint, Profile, Session};
use serde::{Deserialize, Serialize};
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
    Recovery,
}

type Result<T> = std::result::Result<T, Refusal>;
pub type Digest32 = [u8; 32];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorePin {
    pub descriptor: Digest32,
    pub route_identity: Value,
    pub epoch: u64,
    pub policy_epoch: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Owner-private, pinned native launcher configuration and identities.
/// This is a read-only admission seam, not a way to issue new credentials.
pub fn owner_private_pinned(path: &Path, pin: Digest32, max: u64) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    let fail = |_| Refusal::File;
    let uid = rustix::process::geteuid().as_raw();
    if !path.is_absolute() || path.canonicalize().map_err(fail)? != path {
        return Err(Refusal::File);
    }
    let parent = path.parent().ok_or(Refusal::File)?;
    let dir = parent.symlink_metadata().map_err(fail)?;
    if !dir.is_dir() || dir.uid() != uid || dir.mode() & 0o7777 != 0o700 {
        return Err(Refusal::File);
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| Refusal::File)?;
    let file = fs::File::from(fd);
    let first = file.metadata().map_err(fail)?;
    if !first.is_file()
        || first.uid() != uid
        || first.mode() & 0o7777 != 0o600
        || first.nlink() != 1
        || !(1..=max).contains(&first.len())
    {
        return Err(Refusal::File);
    }
    let mut data = Vec::new();
    (&file).take(max + 1).read_to_end(&mut data).map_err(fail)?;
    let same = |m: &fs::Metadata| {
        m.is_file()
            && m.dev() == first.dev()
            && m.ino() == first.ino()
            && m.uid() == first.uid()
            && m.mode() == first.mode()
            && m.nlink() == 1
            && m.len() == first.len()
            && m.mtime() == first.mtime()
            && m.mtime_nsec() == first.mtime_nsec()
            && m.ctime() == first.ctime()
            && m.ctime_nsec() == first.ctime_nsec()
    };
    if data.len() as u64 != first.len()
        || !same(&file.metadata().map_err(fail)?)
        || !same(&path.symlink_metadata().map_err(fail)?)
    {
        return Err(Refusal::File);
    }
    if Digest32::from(Sha256::digest(&data)) != pin {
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

fn endpoint_identity(ep: &Endpoint) -> Value {
    serde_json::json!({
        "building": ep.building,
        "flat": ep.flat,
        "principal": ep.principal,
        "epoch": ep.epoch,
        "policy_epoch": ep.policy_epoch,
    })
}

fn validate(root: &Path, pins: &Current) -> Result<Vec<(PathBuf, Endpoint)>> {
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
    let mut paths = Vec::with_capacity(5);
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
            || pin.route_identity != endpoint_identity(&ep)
            || mount["route"]["identity"] != pin.route_identity
        {
            return Err(Refusal::Route);
        }
        paths.push((path, ep));
    }
    Ok(paths)
}

// Compare the full endpoint, including the table, delegations, peer identity,
// limits and policy epochs. A matching path alone does not bind the session.
fn same_endpoint(expected: &Endpoint, actual: &Endpoint) -> Result<()> {
    if expected != actual {
        return Err(Refusal::Descriptor);
    }
    Ok(())
}

pub fn open(root: &Path, pins: &Current) -> Result<Connections> {
    let paths = validate(root, pins)?;
    let session = |i: usize| {
        let (path, expected) = &paths[i];
        let opened = Session::open(path).map_err(|_| Refusal::Session)?;
        same_endpoint(expected, opened.endpoint())?;
        Ok(opened)
    };
    let connections = Connections {
        ship: session(0)?,
        admin: session(1)?,
        commercial: session(2)?,
        vault: session(3)?,
        radio: session(4)?,
    };
    // Refuse mixed generations if any mount changed while opening the set.
    if validate(root, pins)? != paths {
        return Err(Refusal::Descriptor);
    }
    Ok(connections)
}

/// A current table stamp must be supplied by independent trusted recovery
/// custody, never reconstructed or accepted from the directory being restored.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableGeneration {
    pub name: String,
    pub generation: u64,
    pub schema_revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrdinaryRecoveryWitness {
    pub enrollment_generation: u64,
    pub ship: Vec<TableGeneration>,
    pub admin: Vec<TableGeneration>,
    pub commercial: Vec<TableGeneration>,
    pub radio: Vec<TableGeneration>,
}

/// Recovery-qualified ordinary lanes only. This is intentionally not a full
/// Terminal runtime handle: Vault requires its separate critical authority.
pub struct OrdinaryConnections {
    pub ship: Session,
    pub admin: Session,
    pub commercial: Session,
    pub radio: Session,
}

fn check_table_pins(session: &Session, pins: &[TableGeneration]) -> Result<()> {
    check_endpoint_table_pins(session.endpoint(), pins)
}

fn check_endpoint_table_pins(ep: &Endpoint, pins: &[TableGeneration]) -> Result<()> {
    if ep.profile != Profile::Private || pins.is_empty() || pins.len() != ep.tables.len() {
        return Err(Refusal::Recovery);
    }
    let mut names = std::collections::HashSet::new();
    for pin in pins {
        if pin.generation == 0
            || pin.schema_revision == 0
            || !names.insert(pin.name.as_str())
            || !ep
                .tables
                .iter()
                .any(|table| table.name == pin.name && table.revision == pin.schema_revision)
        {
            return Err(Refusal::Recovery);
        }
    }
    Ok(())
}

/// Prove the four ordinary lanes agree with independently current table pins.
/// Call only under a quiescent, independently authenticated native engine
/// and mount. A fresh signed reception request observes every table twice;
/// no read is retried or refreshed after failure, and no state is written.
/// This does not qualify Vault, release a key, or authorize a listener.
pub fn open_ordinary_recovery(
    root: &Path,
    current: &Current,
    witness: &OrdinaryRecoveryWitness,
    mut request_id: impl FnMut() -> [u8; 16],
) -> Result<OrdinaryConnections> {
    if witness.enrollment_generation != current.generation {
        return Err(Refusal::Recovery);
    }
    // Keep all mount, host and key integrity checks. Do not load a Vault
    // session signer just to discard it during ordinary recovery.
    let mounts = validate(root, current)?;
    let [ship, admin, commercial, radio] = selection::select(
        &mounts,
        |(_, ep)| matches!(ep.profile, Profile::Private),
        |(path, expected)| {
            let opened = Session::open(path).map_err(|_| Refusal::Session)?;
            same_endpoint(expected, opened.endpoint())?;
            Ok(opened)
        },
        Refusal::Descriptor,
    )?;
    if validate(root, current)? != mounts {
        return Err(Refusal::Descriptor);
    }
    let ordinary = OrdinaryConnections {
        ship,
        admin,
        commercial,
        radio,
    };
    let lanes = [
        (&ordinary.ship, &witness.ship),
        (&ordinary.admin, &witness.admin),
        (&ordinary.commercial, &witness.commercial),
        (&ordinary.radio, &witness.radio),
    ];
    for (session, pins) in lanes {
        check_table_pins(session, pins)?;
    }
    let mut requests = std::collections::HashSet::new();
    for _ in 0..2 {
        for (session, pins) in lanes {
            for pin in pins {
                let id = request_id();
                if id == [0; 16] || !requests.insert(id) {
                    return Err(Refusal::Recovery);
                }
                let table = session.bind(&pin.name).map_err(|_| Refusal::Recovery)?;
                let observed = table
                    .projection_snapshot(id)
                    .map_err(|_| Refusal::Recovery)?;
                if observed.generation() != pin.generation
                    || observed.schema_revision() != pin.schema_revision
                {
                    return Err(Refusal::Recovery);
                }
            }
        }
    }
    let paths = validate(root, current)?;
    for (index, session) in [
        (0, &ordinary.ship),
        (1, &ordinary.admin),
        (2, &ordinary.commercial),
        (4, &ordinary.radio),
    ] {
        same_endpoint(&paths[index].1, session.endpoint())?;
    }
    Ok(ordinary)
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

    #[test]
    fn reject_crossed_or_stale_session() {
        let expected = Endpoint {
            socket: "/synthetic/socket".into(),
            uid: 1000,
            gid: 1000,
            key: "/synthetic/key".into(),
            reception: [1; 16],
            principal: [2; 16],
            read_delegation: [3; 16],
            write_delegation: [4; 16],
            building: [5; 16],
            floor: [6; 16],
            flat: [7; 16],
            epoch: 8,
            policy_epoch: 9,
            table: 10,
            request_bytes: 1024,
            output_bytes: 2048,
            records: 32,
            profile: Profile::Private,
            tables: vec![],
        };
        assert_eq!(same_endpoint(&expected, &expected), Ok(()));
        for change in [
            (|e: &mut Endpoint| e.epoch -= 1) as fn(&mut Endpoint),
            |e| e.policy_epoch -= 1,
            |e| e.flat = [8; 16],
            |e| e.table += 1,
            |e| e.principal = [9; 16],
            |e| e.read_delegation = [10; 16],
            |e| e.output_bytes += 1,
            |e| e.profile = Profile::Vault,
        ] {
            let mut actual = expected.clone();
            change(&mut actual);
            assert_eq!(same_endpoint(&expected, &actual), Err(Refusal::Descriptor));
        }
    }
}

/// Exact legacy table contract, authenticated separately from the descriptor.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableContract {
    pub name: String,
    pub id: u64,
    pub columns: usize,
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyTableContracts {
    pub ship: Vec<TableContract>,
    pub admin: Vec<TableContract>,
    pub commercial: Vec<TableContract>,
    pub vault: Vec<TableContract>,
    pub radio: Vec<TableContract>,
}

/// Offline-only native mount admission after an independently authenticated
/// migration plan. No Session::open, grant issuance or signer loading here.
/// The signed ordinary table generations still require actual engine readback.
pub fn validate_staged_configuration(
    root: &Path,
    current: &Current,
    witness: &OrdinaryRecoveryWitness,
    vault_schema_revision: u64,
    contracts: &LegacyTableContracts,
) -> Result<()> {
    if witness.enrollment_generation != current.generation || vault_schema_revision == 0 {
        return Err(Refusal::Recovery);
    }
    let mounts = validate(root, current)?;
    for (index, pins) in [
        (0, &witness.ship),
        (1, &witness.admin),
        (2, &witness.commercial),
        (4, &witness.radio),
    ] {
        check_endpoint_table_pins(&mounts[index].1, pins)?;
    }
    for (index, tables) in [
        (0, &contracts.ship),
        (1, &contracts.admin),
        (2, &contracts.commercial),
        (3, &contracts.vault),
        (4, &contracts.radio),
    ] {
        let ep = &mounts[index].1;
        let mut names = std::collections::HashSet::new();
        let mut ids = std::collections::HashSet::new();
        if tables.len() != 2
            || tables.len() != ep.tables.len()
            || !tables.iter().all(|t| {
                names.insert(t.name.as_str())
                    && ids.insert(t.id)
                    && ep.tables.iter().any(|a| {
                        a.name == t.name
                            && a.id == t.id
                            && usize::from(a.columns) == t.columns
                            && a.revision == t.revision
                    })
            })
            || !tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.id == ep.table)
        {
            return Err(Refusal::Recovery);
        }
    }
    let vault = &mounts[3].1;
    if vault.profile != Profile::Vault
        || vault.tables.len() != 2
        || !vault.tables.iter().any(|t| t.name == "records")
        || !vault
            .tables
            .iter()
            .any(|t| t.name == "vault-v1" && t.revision == vault_schema_revision && t.columns == 6)
    {
        return Err(Refusal::Recovery);
    }
    if validate(root, current)? != mounts {
        return Err(Refusal::Descriptor);
    }
    Ok(())
}

pub mod migration;
pub mod probe;
mod selection;
