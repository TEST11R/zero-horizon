//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Only for the private Stage A6 clone. Never connect via an original descriptor.
use libssdb::client::{Endpoint, Session};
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

fn main() {
    let root = std::env::current_dir().unwrap();
    assert!(root.starts_with("/var/tmp"));
    let apps = root.join("db/apps");
    let mut report = Vec::new();
    for name in ["zero", "notes", "sellxbuy"] {
        let old = Endpoint::read(&root.join("frozen/apps").join(name).join("connection")).unwrap();
        for restored in [false, true] {
            let app = if restored {
                format!("copy{name}")
            } else {
                name.to_owned()
            };
            let dir = apps.join(&app);
            let path = dir.join("connection");
            assert!(path.canonicalize().unwrap() == path);
            let ep = Endpoint::read(&path).unwrap();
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
            let mut tables = Vec::new();
            for table in &ep.tables {
                let prior = old.tables.iter().find(|t| t.name == table.name).unwrap();
                assert!(prior.id == table.id && prior.columns == 2 && table.columns == 2);
                if !restored {
                    assert!(prior.read == table.read && prior.write == table.write);
                }
                let session = Session::open(&path).unwrap().bind(&table.name).unwrap();
                let stamp = session.projection_snapshot(id()).unwrap();
                let page = stamp.page(id(), &[0, 1], None, 8).unwrap();
                assert!(page.generation == stamp.generation());
                assert!(page.next_after.is_none() && page.rows.is_empty());
                stamp.verify_current(id()).unwrap();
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
