use mini_horizon_v2::durable::{
    DurableError, DurableStore, FileDurableStore, LocalInsertOnlyWitness, MemoryDurableStore,
    PublisherBoundWitness, SsdbDurableAdapter, SsdbWitnessPublisher, persist_snapshot,
};
use std::fs;
use std::path::PathBuf;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zh-durable-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn memory_store_rejects_revision_rollback() {
    let mut store = MemoryDurableStore::default();
    store.put("actions", 1, b"one").unwrap();
    assert_eq!(
        store.put("actions", 1, b"again").unwrap_err(),
        DurableError::RolledBack
    );
}

#[test]
fn file_store_survives_reopen_and_detects_tamper_and_rollback() {
    let dir = temp_dir("file");
    {
        let mut store = FileDurableStore::open(&dir).unwrap();
        persist_snapshot(&mut store, 1, b"{\"ok\":true}").unwrap();
        store.put("receipts", 1, b"receipt-a").unwrap();
        store.checkpoint().unwrap();
    }
    {
        let store = FileDurableStore::open(&dir).unwrap();
        let snapshot = store.get("runtime.snapshot").unwrap().unwrap();
        assert_eq!(snapshot.payload, b"{\"ok\":true}");
        assert_eq!(
            store.get("receipts").unwrap().unwrap().payload,
            b"receipt-a"
        );
        assert!(store.sequence() >= store.floor());
    }

    let snapshot = dir.join("snapshot");
    let mut bytes = fs::read(&snapshot).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&snapshot, bytes).unwrap();
    assert_eq!(
        FileDurableStore::open(&dir).unwrap_err(),
        DurableError::Tampered
    );

    let dir = temp_dir("rollback");
    let mut store = FileDurableStore::open(&dir).unwrap();
    persist_snapshot(&mut store, 1, b"v1").unwrap();
    let old = fs::read(dir.join("snapshot")).unwrap();
    persist_snapshot(&mut store, 2, b"v2").unwrap();
    fs::write(dir.join("snapshot"), old).unwrap();
    assert_eq!(
        FileDurableStore::open(&dir).unwrap_err(),
        DurableError::RolledBack
    );
}

#[test]
fn ssdb_seam_rejects_witness_rewrite() {
    let store = MemoryDurableStore::default();
    let witness = LocalInsertOnlyWitness::default();
    let mut adapter = SsdbDurableAdapter::new(store, witness, "mini-horizon", 1);
    adapter.put("runtime.snapshot", 1, b"one").unwrap();
    let current = adapter.store();
    let _ = current;
    let mut witness = LocalInsertOnlyWitness::default();
    witness
        .publish_witness(&PublisherBoundWitness {
            publisher: "mini-horizon".into(),
            sequence: 2,
            generation: 1,
            digest: [1; 32],
        })
        .unwrap();
    assert_eq!(
        witness
            .publish_witness(&PublisherBoundWitness {
                publisher: "mini-horizon".into(),
                sequence: 2,
                generation: 1,
                digest: [2; 32],
            })
            .unwrap_err(),
        DurableError::WitnessRejected
    );
}
