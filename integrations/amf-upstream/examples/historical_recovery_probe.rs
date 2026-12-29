//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Fixed synthetic historical recovery canary. Never runs against installed state.
use amf_storage::{KvStore, SsdbKvStore, StoreError};
use libssdb::client::{Endpoint, Error, Scalar, ScalarRef, Session};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

const MARKER: &[u8] = b"zh-historical-restore-fixture-v1\n";
const GEN: &[u8] = b"17";
const FIRST: &[u8] = b"synthetic-restore-seed";
const RECORD: &[u8] = b"synthetic-restore-v1\x00\xff";
const NEXT: &[u8] = b"synthetic-restore-v2\x00\xfe";

fn id() -> [u8; 16] {
    let mut value = [0; 16];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut value)
        .unwrap();
    assert_ne!(value, [0; 16]);
    value
}

fn connection(root: &Path, app: &str) -> PathBuf {
    let path = root.join("db/apps").join(app).join("connection");
    assert_eq!(path, path.canonicalize().unwrap());
    let endpoint = Endpoint::read(&path).unwrap();
    assert!(endpoint.socket.starts_with(root.join("db/apps").join(app)));
    assert!(endpoint.key.starts_with(root.join("db/apps").join(app)));
    path
}

fn snapshot(session: &Session, expected: &[u8]) -> Value {
    let stamp = session.projection_snapshot(id()).unwrap();
    let page = stamp.page(id(), &[0, 1], None, 8).unwrap();
    assert_eq!(page.generation, stamp.generation());
    assert!(page.next_after.is_none());
    assert_eq!(page.rows.len(), 2);
    let mut rows = Vec::new();
    for row in page.rows {
        let [Scalar::Text(key), Scalar::Bytes(value)] = row.values.as_slice() else {
            panic!("incorrect synthetic schema or payload");
        };
        let want = match key.as_str() {
            "recovery/generation" => GEN,
            "recovery/record" => expected,
            _ => panic!("unexpected synthetic record"),
        };
        assert_eq!(value.as_slice(), want);
        assert!(row.row > 0 && row.version > 0);
        rows.push(json!({"id":row.row,"version":row.version,"key":key,"value":value}));
    }
    rows.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
    assert_eq!(rows[0]["key"], "recovery/generation");
    assert_eq!(rows[1]["key"], "recovery/record");
    stamp.verify_current(id()).unwrap();
    let ep = session.endpoint();
    json!({"epoch":ep.epoch,"policy_epoch":ep.policy_epoch,"table":ep.table,
        "records":ep.records,"generation":stamp.generation(),"schema_revision":stamp.schema_revision(),"rows":rows})
}

fn main() {
    let mut args = std::env::args().skip(1);
    let op = args.next().expect("fixed fixture operation");
    assert!(args.next().is_none());
    let root = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert_eq!(fs::read(root.join("fixture-marker")).unwrap(), MARKER);
    let (app, expected) = match op.as_str() {
        "seed" | "source" | "source-denials" | "source-policy" => ("lab", RECORD),
        "recovered" | "recovered-denials" => ("recovered", RECORD),
        "advance-source" => ("lab", NEXT),
        _ => panic!("unsupported fixture operation"),
    };
    let path = connection(&root, app);
    let store = SsdbKvStore::open_table(&path, "probe").unwrap();
    let session = Session::open(&path).unwrap().bind("probe").unwrap();
    assert_eq!(session.endpoint().epoch, if app == "lab" { 1 } else { 2 });
    let mut checks = Vec::new();
    if op == "seed" {
        // Native fixed fixture IDs stay inside the original enrollment row scope.
        // AMF compare_put allocates a random u64 for new rows; never broaden the
        // row range to accommodate it. Independent AMF reads verify both values.
        session
            .insert(
                id(),
                1,
                &[
                    ScalarRef::Text("recovery/generation"),
                    ScalarRef::Bytes(GEN),
                ],
            )
            .unwrap();
        session
            .insert(
                id(),
                2,
                &[ScalarRef::Text("recovery/record"), ScalarRef::Bytes(FIRST)],
            )
            .unwrap();
        store
            .compare_put("recovery/record", Some(FIRST), RECORD)
            .unwrap();
    } else if op == "advance-source" {
        let old = session.projection_snapshot(id()).unwrap();
        store
            .compare_put("recovery/record", Some(RECORD), NEXT)
            .unwrap();
        assert!(matches!(old.verify_current(id()), Err(Error::Rejected)));
        checks.push("stale_generation_refused");
    }
    assert_eq!(store.get("recovery/generation").unwrap().unwrap(), GEN);
    assert_eq!(store.get("recovery/record").unwrap().unwrap(), expected);
    let before = snapshot(&session, expected);
    if matches!(op.as_str(), "source-denials" | "recovered-denials") {
        assert!(matches!(
            store.compare_put("recovery/record", None, RECORD),
            Err(StoreError::Conflict)
        ));
        checks.push("duplicate_create_refused");
        let row = &before["rows"][1];
        let record = row["id"].as_u64().unwrap();
        let version = row["version"].as_u64().unwrap();
        assert!(version > 1);
        assert!(matches!(
            session.update(
                id(),
                record,
                version - 1,
                &[ScalarRef::Text("recovery/record"), ScalarRef::Bytes(RECORD)]
            ),
            Err(Error::Rejected)
        ));
        checks.push("stale_row_version_refused");
        if app == "recovered" {
            let mut stale = Endpoint::read(&path).unwrap();
            stale.epoch = 1;
            let stale_path = root.join("stale-recovered.connection");
            assert!(!stale_path.exists());
            stale.write(&stale_path).unwrap();
            let stale_session = Session::open(&stale_path).unwrap().bind("probe").unwrap();
            let denied = stale_session.read(id(), record, &[0, 1]);
            fs::remove_file(&stale_path).unwrap();
            assert!(matches!(denied, Err(Error::Rejected)));
            checks.push("stale_epoch_refused");
        }
        assert_eq!(snapshot(&session, expected), before);
    }
    if op == "source-policy" {
        let old_path = root.join("source-before-policy.connection");
        let old = Session::open(&old_path).unwrap().bind("probe").unwrap();
        assert_eq!(old.endpoint().epoch, session.endpoint().epoch);
        assert_eq!(old.endpoint().records, 64);
        assert_eq!(session.endpoint().records, 16);
        assert!(old.endpoint().policy_epoch < session.endpoint().policy_epoch);
        let record = before["rows"][1]["id"].as_u64().unwrap();
        assert!(matches!(
            old.read(id(), record, &[0, 1]),
            Err(Error::Rejected)
        ));
        assert_eq!(snapshot(&session, expected), before);
        checks.push("stale_policy_epoch_refused");
    }
    println!(
        "{}",
        json!({"app":app,"observation":before,"checks":checks})
    );
}
