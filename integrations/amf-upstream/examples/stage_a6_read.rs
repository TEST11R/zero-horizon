//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Only for the private Stage A6 clone. Never connect via an original descriptor.
use libssdb::client::{Endpoint, Error, Session};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, io::Read};

fn id() -> [u8; 16] {
    let mut value = [0; 16];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut value)
        .unwrap();
    assert_ne!(value, [0; 16]);
    value
}

// Only fixed labels, source line and ordinal. Never render a library error,
// descriptor, row, key, panic payload or filesystem location.
#[track_caller]
fn checked<T>(result: Result<T, Error>, stage: &'static str, app: &str, table: usize) -> T {
    let line = std::panic::Location::caller().line();
    result.unwrap_or_else(|error| {
        let class = match error {
            Error::Config => "config",
            Error::Profile => "profile",
            Error::Request => "request",
            Error::Clock => "clock",
            Error::Connect(_) => "connect",
            Error::Busy => "busy",
            Error::Peer => "peer",
            Error::Rejected => "rejected",
            Error::Protocol => "protocol",
            Error::Exchange(_) => "exchange",
        };
        eprintln!("A6 {stage} {app} {table} {class} {line}");
        std::process::exit(1);
    })
}

// One row disproves emptiness. Never exceed the enrolled per-request limit.
fn empty_page_limit(records: u32) -> u8 {
    assert!(records > 0);
    1
}

// Historical default policy allows five wakes in 60 s. Snapshot, page
// and final stamp each consume one. Only zero has an explicit 8192 budget.
fn wait_before_table(name: &str, index: usize) -> std::time::Duration {
    if name != "zero" && index != 0 {
        std::time::Duration::from_secs(61)
    } else {
        std::time::Duration::ZERO
    }
}

fn main() {
    std::panic::set_hook(Box::new(|info| {
        let line = info.location().map_or(0, |loc| loc.line());
        eprintln!("A6 invariant probe 0 panic {line}");
    }));
    let root = std::env::current_dir().unwrap();
    assert!(root.starts_with("/var/tmp"));
    let apps = root.join("db/apps");
    let mut report = Vec::new();
    for name in ["zero", "notes", "sellxbuy"] {
        let old = checked(
            Endpoint::read(&root.join("frozen/apps").join(name).join("connection")),
            "frozen",
            name,
            0,
        );
        for restored in [false, true] {
            let app = if restored {
                format!("copy{name}")
            } else {
                name.to_owned()
            };
            let dir = apps.join(&app);
            let path = dir.join("connection");
            assert!(path.canonicalize().unwrap() == path);
            let ep = checked(Endpoint::read(&path), "descriptor", &app, 0);
            assert!(ep.socket == dir.join("nsoe.sock"));
            assert!(ep.key.canonicalize().unwrap().parent() == Some(dir.as_path()));
            assert!(ep.key == dir.join("seed"));
            assert!(old.building == ep.building && old.reception == ep.reception);
            assert!(old.records == ep.records && old.tables.len() == ep.tables.len());
            assert!(old.request_bytes == ep.request_bytes && old.output_bytes == ep.output_bytes);
            if restored {
                assert!(old.epoch.checked_add(1) == Some(ep.epoch));
                assert!(old.flat == ep.flat && old.floor == ep.floor && old.principal != ep.principal);
            } else {
                assert!(old.epoch == ep.epoch && old.flat == ep.flat);
                assert!(old.principal == ep.principal && old.floor == ep.floor);
            }
            let mut identity = Sha256::new();
            for part in [ep.building, ep.reception, ep.floor, ep.flat, ep.principal] {
                identity.update(part);
            }
            if name != "zero" {
                assert_eq!(ep.tables.len(), 2);
            }
            let mut tables = Vec::new();
            for (index, table) in ep.tables.iter().enumerate() {
                let slot = index + 1;
                let prior = old.tables.iter().find(|t| t.name == table.name).unwrap();
                assert!(prior.id == table.id && prior.columns == 2 && table.columns == 2);
                if !restored {
                    assert!(prior.read == table.read && prior.write == table.write);
                }
                std::thread::sleep(wait_before_table(name, index));
                let client = checked(Session::open(&path), "session", &app, slot);
                let session = checked(client.bind(&table.name), "bind", &app, slot);
                let stamp = checked(session.projection_snapshot(id()), "snapshot", &app, slot);
                let page = checked(
                    stamp.page(id(), &[0, 1], None, empty_page_limit(ep.records)),
                    "page",
                    &app,
                    slot,
                );
                assert!(page.generation == stamp.generation());
                assert!(page.next_after.is_none() && page.rows.is_empty());
                checked(stamp.verify_current(id()), "current", &app, slot);
                tables.push(json!({
                    "name":table.name, "id":table.id, "generation":stamp.generation(),
                    "revision":stamp.schema_revision(), "count":page.rows.len(),
                    "sha256":format!("{:x}", Sha256::digest(b"[]"))
                }));
            }
            tables.sort_by_key(|t| t["id"].as_u64().unwrap());
            report.push(json!({
                "app":app, "epoch":ep.epoch, "policy_epoch":ep.policy_epoch,
                "identity":format!("{:x}", identity.finalize()), "tables":tables
            }));
        }
    }
    println!("{}", serde_json::to_string(&report).unwrap());
}

#[cfg(test)]
mod tests {
    use super::{empty_page_limit, wait_before_table};

    #[test]
    fn default_apps_wait_a_full_window_before_another_three_wakes() {
        for name in ["notes", "sellxbuy"] {
            assert!(wait_before_table(name, 0).is_zero());
            assert!(wait_before_table(name, 1).as_millis() > 60_000);
        }
        assert!(wait_before_table("zero", 8).is_zero());
    }

    #[test]
    fn empty_probe_respects_small_and_large_enrollments() {
        for records in [1, 4, 4096] {
            let limit = empty_page_limit(records);
            assert_eq!(limit, 1);
            assert!(u32::from(limit) <= records);
        }
    }

    #[test]
    #[should_panic]
    fn zero_budget_is_not_evidence_of_emptiness() {
        empty_page_limit(0);
    }
}
