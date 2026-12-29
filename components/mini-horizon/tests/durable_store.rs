use mini_horizon_v2::durable::{
    DurableError, DurableStore, FileDurableStore, LocalInsertOnlyWitness, MAX_PAYLOAD_BYTES,
    MemoryDurableStore, PublisherBoundWitness, SsdbDurableAdapter, SsdbWitnessPublisher,
    persist_snapshot,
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
fn file_store_checkpoints_and_reopens_payloads_larger_than_legacy_eight_mib() {
    let dir = temp_dir("large-frame");
    let payload = vec![0x5a; 9 * 1024 * 1024];
    assert!(payload.len() > 8 * 1024 * 1024);
    assert!(payload.len() < MAX_PAYLOAD_BYTES);

    {
        let mut store = FileDurableStore::open(&dir).unwrap();
        persist_snapshot(&mut store, 1, &payload).unwrap();
    }

    {
        let store = FileDurableStore::open(&dir).unwrap();
        assert_eq!(
            store.get("runtime.snapshot").unwrap().unwrap().payload,
            payload
        );
        assert!(store.sequence() >= store.floor());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn memory_store_keeps_the_durable_frame_limit_bounded() {
    let mut store = MemoryDurableStore::default();
    let payload = vec![0xa5; 9 * 1024 * 1024];
    store.put("large-but-bounded", 1, &payload).unwrap();
    let excessive = vec![0; MAX_PAYLOAD_BYTES + 1];
    assert_eq!(
        store.put("over-limit", 1, &excessive).unwrap_err(),
        DurableError::LimitReached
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

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
#[test]
fn legacy_capacity_migration_survives_restart_without_dropping_history() {
    use mini_horizon_v2::durable::DurableRecord;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let dir = temp_dir("migration");
    let snapshot = dir.join("snapshot");
    let key = "runtime.snapshot";
    let mut payload = br#"{"history":""#.to_vec();
    payload.resize((MAX_PAYLOAD_BYTES - 2200) / 3, b'A');
    payload.extend_from_slice(br#""}"#);
    let mut legacy = MemoryDurableStore::default();
    let old = legacy.put(key, 1, &payload).unwrap();
    let json = serde_json::to_vec(&BTreeMap::from([(key, &old)])).unwrap();
    assert!(json.len() < MAX_PAYLOAD_BYTES && MAX_PAYLOAD_BYTES - json.len() < 2259);
    let mut frame = b"ZHDUR001".to_vec();
    frame.extend_from_slice(&1u64.to_le_bytes());
    frame.extend_from_slice(&(json.len() as u64).to_le_bytes());
    frame.extend_from_slice(&json);
    frame.extend_from_slice(&Sha256::digest(&frame));
    fs::write(&snapshot, &frame).unwrap();
    fs::write(dir.join("floor"), "1").unwrap();
    fs::write(dir.join("snapshot.tmp"), &frame[..100]).unwrap();
    let mut store = FileDurableStore::open(&dir).unwrap();
    assert!(store.get(key).unwrap().unwrap() == old);
    store.checkpoint().unwrap();
    drop(store);
    let compact = fs::read(&snapshot).unwrap();
    assert!(compact.len() < frame.len() / 2);
    // The legacy record decoder must refuse a new frame, never reset it.
    assert!(
        serde_json::from_slice::<BTreeMap<String, DurableRecord>>(&compact[24..compact.len() - 32])
            .is_err()
    );
    let mut store = FileDurableStore::open(&dir).unwrap();
    assert!(store.get(key).unwrap().unwrap() == old);
    assert_eq!((store.sequence(), store.floor()), (1, 1));
    assert_eq!(
        store.put(key, 1, b"again").unwrap_err(),
        DurableError::RolledBack
    );
    payload.splice(12..12, vec![b'A'; 753]);
    let next = store.put(key, 2, &payload).unwrap();
    drop(store);
    // Crash before checkpoint: replay the new log against a legacy snapshot.
    fs::write(&snapshot, &frame).unwrap();
    let mut recovered = FileDurableStore::open(&dir).unwrap();
    assert!(recovered.get(key).unwrap().unwrap() == next);
    recovered.checkpoint().unwrap();
    drop(recovered);
    fs::write(&snapshot, &frame).unwrap();
    assert_eq!(
        FileDurableStore::open(&dir).unwrap_err(),
        DurableError::RolledBack
    );
    fs::write(&snapshot, &compact[..compact.len() / 2]).unwrap();
    assert!(FileDurableStore::open(&dir).is_err());
    fs::remove_dir_all(dir).unwrap();
}
