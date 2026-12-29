//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Fixed synthetic recovery canary. No caller-selected key, table or data.
use amf_storage::{KvStore, SsdbKvStore};
use std::path::Path;

fn main() {
    let op = std::env::args().nth(1).expect("fixture operation");
    let (app, create) = match op.as_str() {
        "seed" => ("lab", true),
        "source" => ("lab", false),
        "recovered" => ("recovered", false),
        _ => panic!("unsupported operation"),
    };
    let path = Path::new("db/apps").join(app).join("connection");
    let store = SsdbKvStore::open_table(&path.canonicalize().unwrap(), "probe").unwrap();
    for (key, value) in [
        ("recovery/generation", b"17".as_slice()),
        ("recovery/record", b"synthetic-restore-v1\x00\xff".as_slice()),
    ] {
        if create {
            store.compare_put(key, None, value).unwrap();
        }
        let actual = store.get(key).unwrap().expect("missing canary");
        assert!(actual == value, "incorrect restored canary");
    }
}
