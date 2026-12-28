//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use r2d2_bridge::durable_metric::{
    DurableMetricError, MetricStore, execute_metric, initial_metric_state, revoke_metric_grant,
    validate_metric_authority,
};
use r2d2_core::{GovernanceAuthority, WorkerCapability};
use zero_horizon_r2d2_metric::native_store::NativeMetricStore;

#[test]
#[ignore = "requires disposable verified native SSDB; run scripts/test-native-durable-metric.sh"]
fn native_metric_governance_restart() {
    let key = [31; 32]; // Disposable, synthetic test material only.
    let root = std::path::PathBuf::from(std::env::var_os("R2D2_NATIVE_LAB_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join("fixture-marker")).unwrap(),
        "R2D2_DURABLE_V1\n"
    );
    let path = std::path::PathBuf::from(std::env::var_os("R2D2_NATIVE_CONNECTION").unwrap())
        .canonicalize()
        .unwrap();
    assert!(path.starts_with(root.join("db")));
    let mut store = NativeMetricStore::open(&path, "r2d2-governance").unwrap();
    match std::env::var("R2D2_NATIVE_PHASE").unwrap().as_str() {
        "prepare" => {
            assert!(matches!(
                store.current(),
                Err(DurableMetricError::Authority)
            ));
            let mut g = GovernanceAuthority::new(&key);
            g.register_identity("alpha");
            g.register_identity("omega");
            let grant = g
                .issue_grant("omega", &[WorkerCapability::new("metric.calc")], 100, 60)
                .unwrap();
            let initial = initial_metric_state(&key, &g, 100).unwrap();
            assert_eq!(store.provision(&initial).unwrap().version, 1);
            let first =
                execute_metric(&mut store, &key, || 101, [1; 32], &[3, 7], &grant.id, 5).unwrap();
            assert_eq!(first.mean, 5);
            assert_eq!(first.cargo_id, "cargo-0001");
            let retained = store.current().unwrap();
            assert_eq!(retained.version, 3);
            assert!(store.compare_put(1, &initial).is_err());
            assert_eq!(store.current().unwrap(), retained);
            println!(
                "NATIVE-METRIC-PREPARE-PASS real result, version3, stale CAS refused, record bytes={}",
                retained.bytes.len()
            );
        }
        "resume" => {
            let before = store.current().unwrap();
            assert_eq!(before.version, 3);
            validate_metric_authority(&mut store, &key, 102, "grant-0001", Some([1; 32])).unwrap();
            assert_eq!(store.current().unwrap(), before);
            assert_eq!(
                execute_metric(&mut store, &key, || 102, [1; 32], &[3, 7], "grant-0001", 5),
                Err(DurableMetricError::Replay)
            );
            assert_eq!(store.current().unwrap(), before);
            let second =
                execute_metric(&mut store, &key, || 103, [2; 32], &[-3, 9], "grant-0001", 5)
                    .unwrap();
            assert_eq!(second.mean, 3);
            assert_eq!(second.cargo_id, "cargo-0017");
            let retained = store.current().unwrap();
            assert_eq!(retained.version, 5);
            revoke_metric_grant(&mut store, &key, 104, "grant-0001").unwrap();
            assert_eq!(store.current().unwrap().version, 6);
            println!(
                "NATIVE-METRIC-RESUME-PASS real result after service restart, unique Cargo, replay refused, version6 revoked, bytes={}",
                retained.bytes.len()
            );
        }
        "revoked" => {
            let before = store.current().unwrap();
            assert_eq!(before.version, 6);
            assert_eq!(
                validate_metric_authority(&mut store, &key, 105, "grant-0001", Some([2; 32])),
                Err(DurableMetricError::Authority)
            );
            assert_eq!(
                execute_metric(&mut store, &key, || 105, [3; 32], &[1], "grant-0001", 5),
                Err(DurableMetricError::Authority)
            );
            assert_eq!(
                execute_metric(&mut store, &key, || 105, [4; 32], &[1], "grant-9999", 5),
                Err(DurableMetricError::Authority)
            );
            assert_eq!(store.current().unwrap(), before);
            println!(
                "NATIVE-METRIC-REVOKED-PASS revocation persisted across second service restart, no writes"
            );
        }
        _ => panic!("unknown test phase"),
    }
}
