//! File-backed Session API matching the Terminal V4 libssdb client surface.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub enum Error {
    Contract,
    Rejected,
    Busy,
    Exchange(std::io::Error),
    Io(String),
    Decode,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Contract => write!(f, "libssdb contract rejected"),
            Self::Rejected => write!(f, "libssdb request rejected"),
            Self::Busy => write!(f, "libssdb busy"),
            Self::Exchange(err) => write!(f, "libssdb exchange: {err}"),
            Self::Io(msg) => write!(f, "libssdb io: {msg}"),
            Self::Decode => write!(f, "libssdb decode failed"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Public,
    Private,
    Vault,
}

impl Profile {
    pub fn allows_ordinary(self) -> bool {
        !matches!(self, Self::Vault)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TableBinding {
    pub id: u16,
    pub name: String,
    pub columns: u16,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub building: [u8; 16],
    pub flat: [u8; 16],
    pub principal: [u8; 16],
    pub reception: [u8; 16],
    pub epoch: u64,
    pub policy_epoch: u64,
    pub profile: Profile,
    pub tables: Vec<TableBinding>,
    pub request_bytes: u32,
    pub output_bytes: u32,
    pub records: u32,
    pub socket: PathBuf,
    pub key: PathBuf,
    pub table: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConnectionFile {
    format: String,
    profile: Profile,
    data_dir: PathBuf,
    building: [u8; 16],
    flat: [u8; 16],
    principal: [u8; 16],
    reception: [u8; 16],
    epoch: u64,
    policy_epoch: u64,
    request_bytes: u32,
    output_bytes: u32,
    records: u32,
    tables: Vec<TableBinding>,
}

impl Endpoint {
    pub fn read(path: impl AsRef<Path>) -> Result<Self, Error> {
        let raw = fs::read_to_string(path.as_ref())?;
        let conn: ConnectionFile = serde_json::from_str(&raw).map_err(|_| Error::Contract)?;
        if conn.format != "ZH-LOCAL-SSDB-1" || conn.tables.is_empty() {
            return Err(Error::Contract);
        }
        Ok(Self {
            building: conn.building,
            flat: conn.flat,
            principal: conn.principal,
            reception: conn.reception,
            epoch: conn.epoch,
            policy_epoch: conn.policy_epoch,
            profile: conn.profile,
            tables: conn.tables,
            request_bytes: conn.request_bytes,
            output_bytes: conn.output_bytes,
            records: conn.records,
            socket: conn.data_dir.join("nsoe.sock"),
            key: conn.data_dir.join("seed"),
            table: 0,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Scalar {
    Null,
    Text(String),
    Integer(i64),
}

#[derive(Clone, Copy, Debug)]
pub enum ScalarRef<'a> {
    Null,
    Text(&'a str),
    Integer(i64),
}

impl ScalarRef<'_> {
    fn to_owned_scalar(self) -> Scalar {
        match self {
            Self::Null => Scalar::Null,
            Self::Text(text) => Scalar::Text(text.to_owned()),
            Self::Integer(n) => Scalar::Integer(n),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compare {
    Equal,
    NotEqual,
}

#[derive(Clone, Copy, Debug)]
pub struct Filter<'a> {
    pub column: u8,
    pub compare: Compare,
    pub value: ScalarRef<'a>,
}

#[derive(Clone, Copy, Debug)]
pub enum Change<'a> {
    Insert {
        row: u64,
        values: &'a [ScalarRef<'a>],
    },
    Update {
        row: u64,
        version: u64,
        values: &'a [ScalarRef<'a>],
    },
    Remove {
        row: u64,
        version: u64,
    },
}

#[derive(Clone, Copy, Debug)]
pub enum Operation<'a> {
    Match {
        columns: &'a [u8],
        filter: Filter<'a>,
        limit: u16,
    },
    Commit {
        changes: &'a [Change<'a>],
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    Missing,
    Data { version: u64, bytes: Vec<u8> },
    Committed(u64),
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatchRow {
    pub row: u64,
    pub version: u64,
    pub values: Vec<Scalar>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectionRow {
    pub row: u64,
    pub version: u64,
    pub values: Vec<Scalar>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProjectionPage {
    pub rows: Vec<ProjectionRow>,
    pub next_after: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IntegerHit {
    pub value: i64,
    pub row: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IntegerPage {
    pub hits: Vec<IntegerHit>,
    pub more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredRow {
    version: u64,
    values: Vec<Scalar>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct TableFile {
    rows: BTreeMap<u64, StoredRow>,
}

#[derive(Clone)]
pub struct Session {
    endpoint: Endpoint,
    data_dir: PathBuf,
    bound: Option<String>,
    lock: Arc<Mutex<()>>,
}

impl Session {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let connection = path.as_ref().to_path_buf();
        let endpoint = Endpoint::read(&connection)?;
        let raw = fs::read_to_string(&connection)?;
        let conn: ConnectionFile = serde_json::from_str(&raw).map_err(|_| Error::Contract)?;
        fs::create_dir_all(conn.data_dir.join("tables"))?;
        Ok(Self {
            endpoint,
            data_dir: conn.data_dir,
            bound: None,
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn profile(&self) -> Profile {
        self.endpoint.profile
    }

    pub fn bind(&self, name: &str) -> Result<Self, Error> {
        let table = self
            .endpoint
            .tables
            .iter()
            .find(|item| item.name == name)
            .ok_or(Error::Contract)?;
        let mut next = self.clone();
        next.bound = Some(name.to_owned());
        next.endpoint.table = table.id;
        Ok(next)
    }

    fn table_name(&self) -> Result<&str, Error> {
        self.bound.as_deref().ok_or(Error::Contract)
    }

    fn table_path(&self) -> Result<PathBuf, Error> {
        Ok(self
            .data_dir
            .join("tables")
            .join(format!("{}.json", self.table_name()?)))
    }

    fn load_table(&self) -> Result<TableFile, Error> {
        let path = self.table_path()?;
        if !path.exists() {
            return Ok(TableFile::default());
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|_| Error::Decode)
    }

    fn save_table(&self, table: &TableFile) -> Result<(), Error> {
        let path = self.table_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let raw = serde_json::to_vec(table).map_err(|_| Error::Decode)?;
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            file.write_all(&raw)?;
            file.sync_all()?;
        }
        fs::rename(tmp, path)?;
        Ok(())
    }

    fn with_table<T>(
        &self,
        f: impl FnOnce(&mut TableFile) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let lock_path = self.data_dir.join("engine.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        lock_file.lock()?;
        let mut table = self.load_table()?;
        let result = f(&mut table);
        if result.is_ok() {
            self.save_table(&table)?;
        }
        let _ = lock_file.unlock();
        result
    }

    pub fn read(&self, _request: [u8; 16], row: u64, columns: &[u8]) -> Result<Outcome, Error> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let table = self.load_table()?;
        let Some(stored) = table.rows.get(&row) else {
            return Ok(Outcome::Missing);
        };
        let values = project(&stored.values, columns);
        Ok(Outcome::Data {
            version: stored.version,
            bytes: encode_scalars(&values)?,
        })
    }

    pub fn locate(
        &self,
        _request: [u8; 16],
        column: u8,
        value: ScalarRef<'_>,
    ) -> Result<Option<u64>, Error> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let table = self.load_table()?;
        let want = value.to_owned_scalar();
        for (row, stored) in &table.rows {
            if stored.values.get(column as usize) == Some(&want) {
                return Ok(Some(*row));
            }
        }
        Ok(None)
    }

    pub fn update(
        &self,
        _request: [u8; 16],
        row: u64,
        version: u64,
        values: &[ScalarRef<'_>],
    ) -> Result<Outcome, Error> {
        self.with_table(|table| {
            let Some(stored) = table.rows.get_mut(&row) else {
                return Err(Error::Rejected);
            };
            if stored.version != version {
                return Err(Error::Rejected);
            }
            stored.values = values
                .iter()
                .copied()
                .map(ScalarRef::to_owned_scalar)
                .collect();
            stored.version = stored.version.saturating_add(1);
            Ok(Outcome::Committed(stored.version))
        })
    }

    pub fn remove(&self, _request: [u8; 16], row: u64, version: u64) -> Result<Outcome, Error> {
        self.with_table(|table| {
            let Some(stored) = table.rows.get(&row) else {
                return Err(Error::Rejected);
            };
            if stored.version != version {
                return Err(Error::Rejected);
            }
            table.rows.remove(&row);
            Ok(Outcome::Committed(version.saturating_add(1)))
        })
    }

    pub fn commit(&self, request: [u8; 16], changes: &[Change<'_>]) -> Result<Outcome, Error> {
        self.submit(request, &Operation::Commit { changes })
    }

    pub fn submit(&self, _request: [u8; 16], operation: &Operation<'_>) -> Result<Outcome, Error> {
        match operation {
            Operation::Match {
                columns,
                filter,
                limit,
            } => {
                let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
                let table = self.load_table()?;
                let mut rows = Vec::new();
                for (row, stored) in &table.rows {
                    let current = stored
                        .values
                        .get(filter.column as usize)
                        .cloned()
                        .unwrap_or(Scalar::Null);
                    let matched = match filter.compare {
                        Compare::Equal => current == filter.value.to_owned_scalar(),
                        Compare::NotEqual => current != filter.value.to_owned_scalar(),
                    };
                    if matched {
                        rows.push(MatchRow {
                            row: *row,
                            version: stored.version,
                            values: project(&stored.values, columns),
                        });
                    }
                }
                if rows.len() > *limit as usize {
                    return Err(Error::Rejected);
                }
                Ok(Outcome::Data {
                    version: 1,
                    bytes: encode_matches(&rows)?,
                })
            }
            Operation::Commit { changes } => self.with_table(|table| {
                if changes.is_empty() || changes.len() > 16 {
                    return Err(Error::Rejected);
                }
                let mut next = table.clone();
                for change in *changes {
                    match *change {
                        Change::Insert { row, values } => {
                            if next.rows.contains_key(&row) {
                                return Err(Error::Rejected);
                            }
                            next.rows.insert(
                                row,
                                StoredRow {
                                    version: 1,
                                    values: values
                                        .iter()
                                        .copied()
                                        .map(ScalarRef::to_owned_scalar)
                                        .collect(),
                                },
                            );
                        }
                        Change::Update {
                            row,
                            version,
                            values,
                        } => {
                            let Some(stored) = next.rows.get_mut(&row) else {
                                return Err(Error::Rejected);
                            };
                            if stored.version != version {
                                return Err(Error::Rejected);
                            }
                            stored.values = values
                                .iter()
                                .copied()
                                .map(ScalarRef::to_owned_scalar)
                                .collect();
                            stored.version = stored.version.saturating_add(1);
                        }
                        Change::Remove { row, version } => {
                            let Some(stored) = next.rows.get(&row) else {
                                return Err(Error::Rejected);
                            };
                            if stored.version != version {
                                return Err(Error::Rejected);
                            }
                            next.rows.remove(&row);
                        }
                    }
                }
                *table = next;
                Ok(Outcome::Committed(1))
            }),
        }
    }

    pub fn projection_page(
        &self,
        _request: [u8; 16],
        columns: &[u8],
        after: Option<u64>,
        max_rows: u8,
    ) -> Result<ProjectionPage, Error> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let table = self.load_table()?;
        let mut rows = Vec::new();
        for (row, stored) in table.rows.range((after.unwrap_or(0) + 1)..) {
            rows.push(ProjectionRow {
                row: *row,
                version: stored.version,
                values: project(&stored.values, columns),
            });
            if rows.len() == max_rows as usize {
                break;
            }
        }
        let next_after = if rows.len() == max_rows as usize {
            rows.last().map(|r| r.row)
        } else {
            None
        };
        Ok(ProjectionPage { rows, next_after })
    }

    pub fn integer_range_page(
        &self,
        _request: [u8; 16],
        column: u8,
        minimum: i64,
        maximum: i64,
        limit: u8,
        after: Option<(i64, u64)>,
    ) -> Result<IntegerPage, Error> {
        let _guard = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let table = self.load_table()?;
        let mut hits = Vec::new();
        for (row, stored) in &table.rows {
            let Some(Scalar::Integer(value)) = stored.values.get(column as usize) else {
                continue;
            };
            if *value < minimum || *value > maximum {
                continue;
            }
            if let Some((after_value, after_row)) = after {
                if *value < after_value || (*value == after_value && *row <= after_row) {
                    continue;
                }
            }
            hits.push(IntegerHit {
                value: *value,
                row: *row,
            });
        }
        hits.sort_by_key(|hit| (hit.value, hit.row));
        let more = hits.len() > limit as usize;
        hits.truncate(limit as usize);
        Ok(IntegerPage { hits, more })
    }
}

fn project(values: &[Scalar], columns: &[u8]) -> Vec<Scalar> {
    columns
        .iter()
        .map(|column| {
            values
                .get(*column as usize)
                .cloned()
                .unwrap_or(Scalar::Null)
        })
        .collect()
}

pub fn encode_scalars(values: &[Scalar]) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(values).map_err(|_| Error::Decode)
}

pub fn decode_scalars(bytes: &[u8]) -> Result<Vec<Scalar>, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::Decode)
}

pub fn encode_matches(rows: &[MatchRow]) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(rows).map_err(|_| Error::Decode)
}

pub fn decode_matches(bytes: &[u8]) -> Result<Vec<MatchRow>, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::Decode)
}

/// Deterministic per-store routing identity derived from store role and path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalStoreIdentity {
    pub seed: [u8; 32],
    pub building: [u8; 16],
    pub flat: [u8; 16],
    pub principal: [u8; 16],
    pub reception: [u8; 16],
}

fn non_zero_16(mut bytes: [u8; 16]) -> [u8; 16] {
    if bytes == [0u8; 16] {
        bytes[0] = 1;
    }
    bytes
}

fn derive_16(tag: &[u8], scope: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(b" ");
    h.update(scope.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    non_zero_16(out)
}

fn derive_32(tag: &[u8], scope: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(b" ");
    h.update(scope.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    if out == [0u8; 32] {
        out[0] = 1;
    }
    out
}

/// Derive distinct deterministic routing identity and seed for a local store.
pub fn derive_local_identity(engine_dir: &Path, app: &str) -> LocalStoreIdentity {
    let scope = format!("{}/apps/{}", engine_dir.to_string_lossy(), app);
    LocalStoreIdentity {
        seed: derive_32(b"ZH-LOCAL-SSDB-1/seed", &scope),
        building: derive_16(b"ZH-LOCAL-SSDB-1/building", &scope),
        flat: derive_16(b"ZH-LOCAL-SSDB-1/flat", &scope),
        principal: derive_16(b"ZH-LOCAL-SSDB-1/principal", &scope),
        reception: derive_16(b"ZH-LOCAL-SSDB-1/reception", &scope),
    }
}

/// Legacy hardcoded local identity used before per-store identity derivation.
pub fn is_legacy_local_identity(
    building: [u8; 16],
    flat: [u8; 16],
    principal: [u8; 16],
) -> bool {
    building == [1; 16] && flat == [2; 16] && principal == [3; 16]
}

/// Idempotently upgrade a legacy ZH-LOCAL-SSDB-1 store from hardcoded
/// [1;16]/[2;16]/[3;16]/[4;16] + [7;32] seed to its distinct deterministic
/// per-store identity. Returns Ok(true) if upgraded, Ok(false) if already distinct.
pub fn migrate_legacy_local_identity(engine_dir: &Path, app: &str) -> Result<bool, Error> {
    let data_dir = engine_dir.join("apps").join(app);
    let connection = data_dir.join("connection");
    if !connection.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&connection)?;
    let mut conn: ConnectionFile = serde_json::from_str(&raw).map_err(|_| Error::Contract)?;
    if conn.format != "ZH-LOCAL-SSDB-1" || conn.tables.is_empty() {
        return Err(Error::Contract);
    }
    let identity = derive_local_identity(engine_dir, app);
    let mut changed = false;
    if is_legacy_local_identity(conn.building, conn.flat, conn.principal)
        && conn.reception == [4; 16]
    {
        conn.building = identity.building;
        conn.flat = identity.flat;
        conn.principal = identity.principal;
        conn.reception = identity.reception;
        let tmp = data_dir.join(".connection.migrate.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(&conn).unwrap())?;
        fs::rename(&tmp, &connection)?;
        changed = true;
    }
    let seed_path = data_dir.join("seed");
    if let Ok(existing_seed) = fs::read(&seed_path) {
        if existing_seed.as_slice() == [7u8; 32] {
            let tmp = data_dir.join(".seed.migrate.tmp");
            fs::write(&tmp, identity.seed)?;
            fs::rename(&tmp, &seed_path)?;
            changed = true;
        }
    }
    Ok(changed)
}

/// Create a local durable engine directory and connection file.
pub fn provision_local(
    engine_dir: &Path,
    app: &str,
    tables: &[(&str, u16)],
) -> Result<PathBuf, Error> {
    provision_local_with_profile(engine_dir, app, tables, Profile::Private)
}

/// Create a local durable engine directory and connection file with an explicit profile
/// (e.g. Profile::Vault for db-vault).
pub fn provision_local_with_profile(
    engine_dir: &Path,
    app: &str,
    tables: &[(&str, u16)],
    profile: Profile,
) -> Result<PathBuf, Error> {
    fs::create_dir_all(engine_dir.join("apps").join(app))?;
    let data_dir = engine_dir.join("apps").join(app);
    fs::create_dir_all(data_dir.join("tables"))?;
    let identity = derive_local_identity(engine_dir, app);
    let seed = data_dir.join("seed");
    if !seed.exists() {
        fs::write(&seed, identity.seed)?;
    }
    let mut bindings = vec![TableBinding {
        id: 1,
        name: "records".into(),
        columns: 2,
        revision: 1,
    }];
    for (index, (name, columns)) in tables.iter().enumerate() {
        if *name == "records" {
            continue;
        }
        bindings.push(TableBinding {
            id: (index as u16) + 2,
            name: (*name).to_owned(),
            columns: *columns,
            revision: 1,
        });
        let table_path = data_dir.join("tables").join(format!("{name}.json"));
        if !table_path.exists() {
            fs::write(table_path, b"{\"rows\":{}}")?;
        }
    }
    let records_path = data_dir.join("tables").join("records.json");
    if !records_path.exists() {
        fs::write(records_path, b"{\"rows\":{}}")?;
    }
    let conn = ConnectionFile {
        format: "ZH-LOCAL-SSDB-1".into(),
        profile,
        data_dir: data_dir.clone(),
        building: identity.building,
        flat: identity.flat,
        principal: identity.principal,
        reception: identity.reception,
        epoch: 1,
        policy_epoch: 1,
        request_bytes: 16_384,
        output_bytes: 65_536,
        records: 4_096,
        tables: bindings,
    };
    let connection = data_dir.join("connection");
    fs::write(&connection, serde_json::to_vec_pretty(&conn).unwrap())?;
    let _ = File::open(&connection)?;
    Ok(connection)
}

// MatchRow needs Serialize for encode_matches.
impl Serialize for MatchRow {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Helper<'a> {
            row: u64,
            version: u64,
            values: &'a [Scalar],
        }
        Helper {
            row: self.row,
            version: self.version,
            values: &self.values,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MatchRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Helper {
            row: u64,
            version: u64,
            values: Vec<Scalar>,
        }
        let helper = Helper::deserialize(deserializer)?;
        Ok(Self {
            row: helper.row,
            version: helper.version,
            values: helper.values,
        })
    }
}

#[cfg(test)]
mod local_identity_tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn distinct_store_identities_for_all_roles() {
        let base = std::env::temp_dir().join(format!("libssdb-id-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let roles = [
            ("db-ship", "ship"),
            ("db-commercial", "commercial"),
            ("db-admin", "admin"),
            ("db-vault", "vault"),
            ("db-radio", "radio"),
        ];
        let mut seeds = HashSet::new();
        let mut flats = HashSet::new();
        let mut principals = HashSet::new();
        for (dir, app) in roles {
            let conn = provision_local(&base.join(dir), app, &[("records", 2)]).unwrap();
            let ep = Endpoint::read(&conn).unwrap();
            let seed = fs::read(&ep.key).unwrap();
            assert_eq!(seed.len(), 32);
            assert_ne!(seed.as_slice(), &[7u8; 32]);
            assert_ne!(ep.building, [0u8; 16]);
            assert_ne!(ep.flat, [0u8; 16]);
            assert_ne!(ep.principal, [0u8; 16]);
            assert!(seeds.insert(seed), "duplicate seed for {dir}/{app}");
            assert!(flats.insert((ep.building, ep.flat)), "duplicate building/flat for {dir}/{app}");
            assert!(principals.insert(ep.principal), "duplicate principal for {dir}/{app}");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn migrate_legacy_identity_is_idempotent() {
        let base = std::env::temp_dir().join(format!("libssdb-mig-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let engine = base.join("db-ship");
        let data_dir = engine.join("apps/ship");
        fs::create_dir_all(data_dir.join("tables")).unwrap();
        fs::write(data_dir.join("seed"), [7u8; 32]).unwrap();
        let legacy = ConnectionFile {
            format: "ZH-LOCAL-SSDB-1".into(),
            profile: Profile::Private,
            data_dir: data_dir.clone(),
            building: [1; 16],
            flat: [2; 16],
            principal: [3; 16],
            reception: [4; 16],
            epoch: 1,
            policy_epoch: 1,
            request_bytes: 16384,
            output_bytes: 65536,
            records: 4096,
            tables: vec![TableBinding {
                id: 1,
                name: "records".into(),
                columns: 2,
                revision: 1,
            }],
        };
        let conn = data_dir.join("connection");
        fs::write(&conn, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();
        assert!(migrate_legacy_local_identity(&engine, "ship").unwrap());
        let ep = Endpoint::read(&conn).unwrap();
        assert!(!is_legacy_local_identity(ep.building, ep.flat, ep.principal));
        assert_ne!(fs::read(&ep.key).unwrap().as_slice(), &[7u8; 32]);
        assert!(!migrate_legacy_local_identity(&engine, "ship").unwrap());
        let _ = fs::remove_dir_all(&base);
    }
}
