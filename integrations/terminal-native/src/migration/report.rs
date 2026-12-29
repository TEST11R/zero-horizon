//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Read-only metadata for an externally pinned, quiescent replica only.
use super::*;
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    source: PathBuf,
    issued: u64,
    expires: u64,
    tables: Vec<Pin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    lane: String,
    table: String,
    connection: Digest32,
    data: Digest32,
}
#[derive(Serialize)]
pub struct Report {
    pub all_exact: bool,
    issued: u64,
    expires: u64,
    tables: Vec<Value>,
}

impl Audit {
    pub fn check_time(&self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Refusal::Recovery)?
            .as_secs();
        if self.issued > now || self.expires <= now || self.expires - self.issued > 900 {
            return Err(Refusal::Recovery);
        }
        Ok(())
    }

    pub fn inspect(
        &self,
        destination: &Path,
        current: &Current,
        witness: &OrdinaryRecoveryWitness,
        sessions: &OrdinaryConnections,
        mut nonce: impl FnMut() -> [u8; 16],
    ) -> Result<Report> {
        self.check_time()?;
        if self.source == destination
            || self.tables.len() > 32
            || self.tables.is_empty()
            || witness.enrollment_generation != current.generation
        {
            return Err(Refusal::Recovery);
        }
        identity(&self.source, current.ids, current.generation)?;
        let mut used = HashSet::new();
        let mut fresh = || {
            let id = nonce();
            if id == [0; 16] || !used.insert(id) {
                return Err(Refusal::Recovery);
            }
            Ok(id)
        };
        let mut report = Report {
            all_exact: true,
            issued: self.issued,
            expires: self.expires,
            tables: Vec::new(),
        };
        let mut files = Vec::new();
        let lanes = [
            ("ship", &sessions.ship, &witness.ship),
            ("admin", &sessions.admin, &witness.admin),
            ("commercial", &sessions.commercial, &witness.commercial),
            ("radio", &sessions.radio, &witness.radio),
        ];
        let mounts = validate(destination, current)?;
        for (index, (lane, session, pins)) in lanes.into_iter().enumerate() {
            same_endpoint(&mounts[[0, 1, 2, 4][index]].1, session.endpoint())?;
            check_table_pins(session, pins)?;
            let dir = self
                .source
                .join(format!("db-{lane}"))
                .join("apps")
                .join(lane);
            let pin = self
                .tables
                .iter()
                .find(|p| p.lane == lane)
                .ok_or(Refusal::Route)?;
            let path = dir.join("connection");
            let config = private_json(&path, pin.connection).map_err(|_| Refusal::Route)?;
            files.push((path, pin.connection, 262144));
            let declared = config["tables"].as_array().ok_or(Refusal::Route)?;
            if config["profile"] != "private"
                || config["format"] != "ZH-LOCAL-SSDB-1"
                || config["data_dir"].as_str() != dir.to_str()
                || declared.len() != pins.len()
                || pins.len() > 32
            {
                return Err(Refusal::Route);
            }
            let mut table_ids = HashSet::new();
            for target in pins {
                self.check_time()?;
                let name = &target.name;
                if name.is_empty()
                    || name.len() > 96
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Err(Refusal::Route);
                }
                let entry = self
                    .tables
                    .iter()
                    .find(|p| p.lane == lane && p.table == *name)
                    .ok_or(Refusal::Route)?;
                if entry.connection != pin.connection {
                    return Err(Refusal::Pin);
                }
                let binding = declared
                    .iter()
                    .find(|v| v["name"] == *name)
                    .ok_or(Refusal::Route)?;
                let source_id = binding["id"].as_u64().ok_or(Refusal::Route)?;
                if source_id == 0 || !table_ids.insert(source_id) {
                    return Err(Refusal::Route);
                }
                let revision = binding["revision"]
                    .as_u64()
                    .filter(|v| *v > 0)
                    .ok_or(Refusal::Route)?;
                let width = binding["columns"]
                    .as_u64()
                    .filter(|v| (1..=32).contains(v))
                    .ok_or(Refusal::Route)? as usize;
                let path = dir.join("tables").join(format!("{name}.json"));
                let data = owner_private_pinned(&path, entry.data, 262144)?;
                files.push((path, entry.data, 262144));
                let source: Source = serde_json::from_slice(&data).map_err(|_| Refusal::File)?;
                if source.rows.len() > 256
                    || serde_json::to_vec(&source).map_err(|_| Refusal::File)? != data
                    || source
                        .rows
                        .iter()
                        .any(|(&k, r)| k == 0 || r.version == 0 || r.values.len() != width)
                {
                    return Err(Refusal::File);
                }
                let table = session.bind(name).map_err(|_| Refusal::Route)?;
                let ep = table.endpoint();
                let schema = ep
                    .tables
                    .iter()
                    .find(|t| t.name == *name)
                    .ok_or(Refusal::Route)?;
                let mut versions = BTreeMap::new();
                let (references, old) = reference_counts(&source, ep.epoch)?;
                for row in source.rows.values() {
                    *versions.entry(row.version).or_insert(0usize) += 1;
                }
                let snapshot = table
                    .projection_snapshot(fresh()?)
                    .map_err(|_| Refusal::Recovery)?;
                if snapshot.generation() != target.generation
                    || snapshot.schema_revision() != target.schema_revision
                {
                    return Err(Refusal::Recovery);
                }
                let outcome = if old > 0 {
                    "old_epoch_reference"
                } else if width != usize::from(schema.columns) || revision != target.schema_revision
                {
                    "schema_mismatch"
                } else if source.rows.len() > 16 || data.len() > 65536 {
                    "outside_batch_limit"
                } else {
                    let expected: Vec<_> = source
                        .rows
                        .iter()
                        .map(|(&row, v)| libssdb::client::ProjectedRow {
                            row,
                            version: v.version,
                            values: v.values.iter().map(Cell::expected).collect(),
                        })
                        .collect();
                    if snapshot
                        .verify_exact_history(fresh()?, fresh()?, &expected)
                        .is_ok()
                    {
                        "exact"
                    } else if references > 0 {
                        "reference_or_comparison_refused"
                    } else if versions
                        .keys()
                        .any(|v| Some(*v) != target.generation.checked_add(1))
                    {
                        "historical_comparison_refused"
                    } else {
                        "comparison_refused"
                    }
                };
                snapshot
                    .verify_current(fresh()?)
                    .map_err(|_| Refusal::Recovery)?;
                report.all_exact &= outcome == "exact";
                let shape = if references > 0 {
                    "references_require_exact_history"
                } else if source.rows.is_empty() {
                    "no_rows"
                } else if width != usize::from(schema.columns) || revision != target.schema_revision
                {
                    "schema_mismatch"
                } else if source.rows.len() > 16 || data.len() > 65536 || ep.records < 17 {
                    "outside_batch_limit"
                } else if versions
                    .keys()
                    .any(|v| Some(*v) != target.generation.checked_add(1))
                {
                    "version_incompatible"
                } else {
                    let columns: Vec<_> = (0..width as u8).collect();
                    let first = snapshot
                        .page(fresh()?, &columns, None, 1)
                        .map_err(|_| Refusal::Recovery)?;
                    if first.rows.is_empty() && first.next_after.is_none() {
                        "compatible_visible_empty_requires_independent_approval"
                    } else {
                        "target_not_empty"
                    }
                };
                report.tables.push(serde_json::json!({
                    "lane":lane,"table":name,"source_schema":revision,"target_schema":target.schema_revision,
                    "generation":target.generation,"row_count":source.rows.len(),"version_counts":versions,
                    "reference_count":references,"old_epoch_count":old,"comparison":outcome,
                    "insert_shape":shape,"write_authorized":false
                }));
            }
        }
        if report.tables.len() != self.tables.len() {
            return Err(Refusal::Route);
        }
        for (path, hash, limit) in files {
            owner_private_pinned(&path, hash, limit)?;
        }
        identity(&self.source, current.ids, current.generation)?;
        if validate(destination, current)? != mounts {
            return Err(Refusal::Route);
        }
        for (_, session, pins) in lanes {
            for pin in pins {
                let table = session.bind(&pin.name).map_err(|_| Refusal::Route)?;
                let observed = table
                    .projection_snapshot(fresh()?)
                    .map_err(|_| Refusal::Recovery)?;
                if observed.generation() != pin.generation
                    || observed.schema_revision() != pin.schema_revision
                {
                    return Err(Refusal::Recovery);
                }
            }
        }
        self.check_time()?;
        Ok(report)
    }
}
fn reference_counts(source: &Source, epoch: u64) -> Result<(usize, usize)> {
    let mut total = 0;
    let mut prior = 0;
    for cell in source.rows.values().flat_map(|row| &row.values) {
        if let Cell::Reference(link) = cell {
            if link.epoch == 0 || link.row == 0 || link.table == 0 || link.version == 0 {
                return Err(Refusal::Identity);
            }
            total += 1;
            if link.epoch < epoch {
                prior += 1;
            }
        }
    }
    Ok((total, prior))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_reference_epochs_do_not_change_source() {
        let link = |epoch| {
            Cell::Reference(Link {
                building: [1; 16],
                flat: [2; 16],
                epoch,
                table: 1,
                row: 7,
                version: 4,
            })
        };
        let source = Source {
            rows: BTreeMap::from([
                (
                    7,
                    Row {
                        version: 4,
                        values: vec![Cell::Null, Cell::Null],
                    },
                ),
                (
                    11,
                    Row {
                        version: 6,
                        values: vec![link(1), link(2)],
                    },
                ),
            ]),
        };
        let original = serde_json::to_vec(&source).unwrap();
        assert_eq!(reference_counts(&source, 2), Ok((2, 1)));
        assert_eq!(reference_counts(&source, 3), Ok((2, 2)));
        assert_eq!(serde_json::to_vec(&source).unwrap(), original);
    }
}
