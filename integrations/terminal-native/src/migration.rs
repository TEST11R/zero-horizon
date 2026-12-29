//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Single-table staging only, under exclusive offline custody. Never serve
//! a staged rack until independent whole-install reconciliation succeeds.
use super::*;
use libssdb::client::{Change, Scalar, ScalarRef};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Ship,
    Admin,
    Commercial,
    Radio,
}

pub struct Transfer<'a> {
    pub source: &'a Path,
    pub destination: &'a Path,
    pub current: &'a Current,
    pub witness: &'a OrdinaryRecoveryWitness,
    pub lane: Lane,
    pub table: &'a str,
    pub source_connection: Digest32,
    pub source_table: Digest32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Refused,
    Unsupported,
    Uncertain,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Source {
    rows: BTreeMap<u64, Row>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    version: u64,
    values: Vec<Cell>,
}
#[derive(Deserialize, Serialize)]
enum Cell {
    Null,
    Text(String),
    Integer(i64),
    Reference(Link),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Link {
    building: [u8; 16],
    flat: [u8; 16],
    epoch: u64,
    table: u64,
    row: u64,
    version: u64,
}

impl Cell {
    fn borrow(&self) -> std::result::Result<ScalarRef<'_>, Failure> {
        Ok(match self {
            Self::Reference(_) => return Err(Failure::Unsupported),
            Self::Null => ScalarRef::Null,
            Self::Integer(v) => ScalarRef::Integer(*v),
            Self::Text(v) => ScalarRef::Text(v),
        })
    }
    fn expected(&self) -> Scalar {
        match self {
            Self::Null => Scalar::Null,
            Self::Integer(v) => Scalar::Integer(*v),
            Self::Text(v) => Scalar::Text(v.clone()),
            Self::Reference(r) => Scalar::Reference(libssdb::client::Reference {
                building: r.building,
                flat: r.flat,
                epoch: r.epoch,
                table: r.table,
                row: r.row,
                version: r.version,
            }),
        }
    }
}

fn parse(bytes: &[u8], width: usize) -> std::result::Result<Source, Failure> {
    // A map decoder alone silently overwrites duplicate numeric row keys.
    // Require byte-exact round trip through the bundled compact representation.
    let source: Source = serde_json::from_slice(bytes).map_err(|_| Failure::Unsupported)?;
    if !(1..=32).contains(&width)
        || !(1..=16).contains(&source.rows.len())
        || source
            .rows
            .iter()
            .any(|(&id, r)| id == 0 || r.version == 0 || r.values.len() != width)
        || serde_json::to_vec(&source).map_err(|_| Failure::Unsupported)? != bytes
    {
        return Err(Failure::Unsupported);
    }
    Ok(source)
}

fn private_json(path: &Path, hash: Digest32) -> std::result::Result<Value, Failure> {
    let bytes = owner_private_pinned(path, hash, 262144).map_err(|_| Failure::Refused)?;
    serde_json::from_slice(&bytes).map_err(|_| Failure::Refused)
}

impl Transfer<'_> {
    fn lane(&self) -> (&str, &[TableGeneration]) {
        match self.lane {
            Lane::Ship => ("ship", &self.witness.ship),
            Lane::Admin => ("admin", &self.witness.admin),
            Lane::Commercial => ("commercial", &self.witness.commercial),
            Lane::Radio => ("radio", &self.witness.radio),
        }
    }
    fn source(&self) -> std::result::Result<(Source, usize), Failure> {
        let (lane, _) = self.lane();
        let dir = self
            .source
            .join(format!("db-{lane}"))
            .join("apps")
            .join(lane);
        let name = self.table;
        if name.is_empty()
            || name.len() > 96
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(Failure::Refused);
        }
        identity(self.source, self.current.ids, self.current.generation)
            .map_err(|_| Failure::Refused)?;
        let c = private_json(&dir.join("connection"), self.source_connection)?;
        if c["format"] != "ZH-LOCAL-SSDB-1"
            || c["profile"] != "private"
            || c["data_dir"].as_str() != dir.to_str()
        {
            return Err(Failure::Refused);
        }
        let tables = c["tables"].as_array().ok_or(Failure::Refused)?;
        let mut bindings = tables.iter().filter(|b| b["name"] == name);
        let binding = bindings.next().ok_or(Failure::Refused)?;
        let width = binding["columns"].as_u64().ok_or(Failure::Refused)? as usize;
        if bindings.next().is_some()
            || binding["id"].as_u64().unwrap_or(0) == 0
            || binding["revision"].as_u64().unwrap_or(0) == 0
        {
            return Err(Failure::Refused);
        }
        let bytes = owner_private_pinned(
            &dir.join("tables").join(format!("{name}.json")),
            self.source_table,
            65536,
        )
        .map_err(|_| Failure::Refused)?;
        Ok((parse(&bytes, width)?, width))
    }
}

/// The host must independently authorize this exact transfer and hold an
/// exclusive, empty, disposable destination. Never retry Uncertain. Reconcile
/// the private stage against current authority before any further operation.
pub fn stage_table(
    plan: &Transfer<'_>,
    authorize: impl FnMut(&Transfer<'_>) -> bool,
    next: impl FnMut() -> [u8; 16],
) -> std::result::Result<u64, Failure> {
    operate(plan, authorize, next, false)
}

/// Compare a previously staged table, including versions and closed local
/// references. No inserts or updates, even on absence or mismatch.
/// Requires independent complete visibility and a fresh destination witness.
pub fn reconcile_table(
    plan: &Transfer<'_>,
    authorize: impl FnMut(&Transfer<'_>) -> bool,
    next: impl FnMut() -> [u8; 16],
) -> std::result::Result<u64, Failure> {
    operate(plan, authorize, next, true)
}

fn operate(
    plan: &Transfer<'_>,
    mut authorize: impl FnMut(&Transfer<'_>) -> bool,
    mut next: impl FnMut() -> [u8; 16],
    read_only: bool,
) -> std::result::Result<u64, Failure> {
    use Failure::{Refused, Uncertain};
    if plan.source == plan.destination || !authorize(plan) {
        return Err(Refused);
    }
    let (source, width) = plan.source()?;
    let mut used = std::collections::HashSet::new();
    let mut fresh = || {
        let id = next();
        if id == [0; 16] || !used.insert(id) {
            [0; 16]
        } else {
            id
        }
    };
    let sessions = open_ordinary_recovery(plan.destination, plan.current, plan.witness, &mut fresh)
        .map_err(|_| Refused)?;
    let parent = match plan.lane {
        Lane::Ship => sessions.ship,
        Lane::Admin => sessions.admin,
        Lane::Commercial => sessions.commercial,
        Lane::Radio => sessions.radio,
    };
    let pin = plan
        .lane()
        .1
        .iter()
        .find(|p| p.name == plan.table)
        .ok_or(Refused)?;
    // GRID assigns the next rack generation to every inserted row.
    // Never synthesize intermediate history to reach a legacy version.
    if !read_only
        && source.rows.values().any(|row| {
            Some(row.version) != pin.generation.checked_add(1)
                || row
                    .values
                    .iter()
                    .any(|cell| matches!(cell, Cell::Reference(_)))
        })
    {
        return Err(Failure::Unsupported);
    }
    let ep = parent.endpoint();
    if ep
        .tables
        .iter()
        .filter(|t| t.name == plan.table && usize::from(t.columns) == width)
        .count()
        != 1
        || ep.records < 17
    {
        return Err(Refused);
    }
    let session = parent.bind(plan.table).map_err(|_| Refused)?;
    let mut id = || {
        let n = fresh();
        (n != [0; 16]).then_some(n)
    };
    let columns: Vec<u8> = (0..width as u8).collect();
    let before = session
        .projection_snapshot(id().ok_or(Refused)?)
        .map_err(|_| Refused)?;
    if before.generation() != pin.generation || before.schema_revision() != pin.schema_revision {
        return Err(Refused);
    }
    let expected: Vec<_> = source
        .rows
        .iter()
        .map(|(&row, data)| libssdb::client::ProjectedRow {
            row,
            version: data.version,
            values: data.values.iter().map(Cell::expected).collect(),
        })
        .collect();
    if read_only {
        if !authorize(plan) {
            return Err(Refused);
        }
        before
            .verify_exact_history(id().ok_or(Refused)?, id().ok_or(Refused)?, &expected)
            .map_err(|_| Refused)?;
        plan.source()?;
        validate(plan.destination, plan.current).map_err(|_| Refused)?;
        if !authorize(plan) {
            return Err(Refused);
        }
        return Ok(pin.generation);
    }
    let page = before
        .page(id().ok_or(Refused)?, &columns, None, 1)
        .map_err(|_| Refused)?;
    if !page.rows.is_empty() || page.next_after.is_some() {
        return Err(Refused);
    }
    let data: Vec<Vec<_>> = source
        .rows
        .values()
        .map(|row| row.values.iter().map(Cell::borrow).collect())
        .collect::<std::result::Result<_, _>>()?;
    let changes: Vec<_> = source
        .rows
        .keys()
        .zip(&data)
        .map(|(&row, values)| Change::Insert { row, values })
        .collect();
    let request = id().ok_or(Refused)?;
    plan.source()?;
    if !authorize(plan) {
        return Err(Refused);
    }
    before
        .verify_current(id().ok_or(Refused)?)
        .map_err(|_| Refused)?;
    let committed = session.commit(request, &changes).map_err(|_| Uncertain)?;
    if !authorize(plan) || pin.generation.checked_add(1) != Some(committed) {
        return Err(Uncertain);
    }
    let after = session
        .projection_snapshot(id().ok_or(Uncertain)?)
        .map_err(|_| Uncertain)?;
    if after.generation() != committed || after.schema_revision() != pin.schema_revision {
        return Err(Uncertain);
    }
    after
        .verify_exact_history(id().ok_or(Uncertain)?, id().ok_or(Uncertain)?, &expected)
        .map_err(|_| Uncertain)?;
    if !authorize(plan)
        || plan.source().is_err()
        || validate(plan.destination, plan.current).is_err()
    {
        return Err(Uncertain);
    }
    Ok(committed)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(version: u64) -> String {
        format!(r#"{{"version":{version},"values":[{{"Text":"opaque"}},{{"Integer":9}}]}}"#)
    }
    #[test]
    fn nonzero_versions() {
        for version in [0, 1, 2, u64::MAX] {
            let bytes = format!(r#"{{"rows":{{"1":{}}}}}"#, row(version));
            assert_eq!(parse(bytes.as_bytes(), 2).is_ok(), version != 0);
            assert!(parse(bytes.as_bytes(), 1).is_err());
        }
    }
    #[test]
    fn reject_duplicate_and_reference() {
        let duplicate = format!(r#"{{"rows":{{"1":{},"1":{}}}}}"#, row(1), row(1));
        assert!(parse(duplicate.as_bytes(), 2).is_err());
        assert!(parse(
            br#"{"rows":{"1":{"version":1,"values":[{"Reference":{"row":2}}]}}}"#,
            1
        )
        .is_err());
    }
    #[test]
    fn one_atomic_batch_only() {
        for size in [0, 16, 17] {
            let entries = (1..=size)
                .map(|i| format!(r#""{i}":{}"#, row(1)))
                .collect::<Vec<_>>()
                .join(",");
            let data = format!(r#"{{"rows":{{{entries}}}}}"#);
            assert_eq!(parse(data.as_bytes(), 2).is_ok(), size == 16);
        }
    }
}

pub mod report;
