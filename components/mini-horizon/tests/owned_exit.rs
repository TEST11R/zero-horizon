// AI work, NOT RELEASE, not independently reviewed by a human specialist.
mod common;
use common::*;
use mini_horizon_v2::{
    contracts::{ClientId, TenantId},
    host_runtime::HostRuntime,
};
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    time::{Duration, Instant},
};
use zero_workload::contract::OperatingMode;

#[test]
fn readiness_then_owned_exit() {
    let dir = temp_dir("owned-exit");
    let worker = dir.join("zh-module-worker");
    fs::copy(worker_path(), &worker).unwrap();
    // Fixed local helper exercises the real wrapper's wait after readiness.
    let helper = dir.join("zh-t4-worker");
    fs::write(
        &helper,
        b"#!/bin/sh\nset -e\necho fixture > result\necho ready > ready\n/bin/sleep 0.15\n",
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let open = || HostRuntime::create(&dir, &worker, AUTH_SEED, OperatingMode::HostOs).unwrap();
    let mut runtime = open();
    let tenant = TenantId::new(TENANT).unwrap();
    let terminal = ClientId::new("app.terminal").unwrap();
    enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    runtime
        .register_capability_provider(&tenant, CAPABILITY, "arcum.host.native", OPERATION)
        .unwrap();
    runtime
        .register_action(
            &tenant,
            &terminal,
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            ACTION,
            CAPABILITY,
            Some(MODULE),
        )
        .unwrap();
    let digest = [5; 32];
    let signature = sign_module(&runtime, digest);
    runtime
        .register_module(
            &tenant,
            &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
            MODULE,
            ACTION,
            CAPABILITY,
            0,
            digest,
            signature,
        )
        .unwrap();
    let identity = runtime
        .auth()
        .enrolled_identity(&tenant, &terminal)
        .unwrap();
    let grant = runtime
        .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
        .unwrap();

    let sample = || {
        let m = fs::metadata(dir.join("durable/snapshot")).unwrap();
        (m.len(), m.blocks() * 512)
    };
    let before = sample();
    let mut previous = 0;
    let mut admissions = std::collections::BTreeSet::new();
    for key in 1..=20 {
        let invoke = |r: &mut HostRuntime, input: &[u8]| {
            r.invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                key,
                input,
            )
        };
        let input = br#"{"zh_op":"pty.open"}"#;
        let ready = invoke(&mut runtime, input).unwrap();
        assert!(ready.task_id > previous);
        previous = ready.task_id;
        assert_eq!(ready.result, None);
        let admission = ready
            .events
            .iter()
            .find_map(|e| e.strip_prefix("zw-admission-v1:"))
            .unwrap();
        assert!(admissions.insert(admission.to_owned()));
        assert_eq!(runtime.owned_reservations(&identity).unwrap(), 1);
        assert!(!ready.events.iter().any(|e| e.starts_with("zw-exit-v1:")));
        assert!(invoke(&mut runtime, b"changed").is_err());
        let mut wrong = identity.clone();
        wrong.client = ClientId::new("app.other").unwrap();
        assert!(runtime.observe(&wrong, previous).is_err());
        if key == 1 {
            std::thread::sleep(Duration::from_millis(220));
            // No IPC client remains to request an observation.
            runtime.poll_owned();
            assert_eq!(runtime.owned_reservations(&identity).unwrap(), 0);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let done = loop {
            let view = runtime.observe(&identity, previous).unwrap();
            if view.result.is_some() {
                break view;
            }
            assert!(
                Instant::now() < deadline,
                "still returning readiness after child exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(done.result, Some(0));
        assert!(done.events.iter().any(
            |e| e.starts_with(&format!("zw-exit-v1:{admission}:")) && e.ends_with(":Exited:0")
        ));
        assert_eq!(runtime.owned_reservations(&identity).unwrap(), 0);
        assert_eq!(
            done.events
                .iter()
                .filter(|e| e.starts_with("zw-exit-v1:"))
                .count(),
            1
        );
        assert_eq!(runtime.cancel(&identity, previous).unwrap(), done);
        let snapshot = fs::read(dir.join("durable/snapshot")).unwrap();
        assert_eq!(runtime.observe(&identity, previous).unwrap(), done);
        assert_eq!(invoke(&mut runtime, input).unwrap(), done);
        assert_eq!(fs::read(dir.join("durable/snapshot")).unwrap(), snapshot);
        assert_eq!(runtime.receipts_for(&identity).len(), key as usize);
    }
    eprintln!("snapshot apparent/allocated {before:?} -> {:?}", sample());
    let invoke = |r: &mut HostRuntime, key| {
        r.invoke(
            &identity,
            ACTION,
            CAPABILITY,
            OPERATION,
            Some(MODULE),
            key,
            br#"{"zh_op":"pty.open"}"#,
        )
        .unwrap()
    };
    let interrupted = invoke(&mut runtime, 21);
    assert_eq!(interrupted.result, None);
    drop(runtime);
    let mut runtime = open();
    runtime.poll_owned();
    assert_eq!(
        runtime.observe(&identity, interrupted.task_id).unwrap(),
        interrupted
    );
    // Restart restores the signed grant and the pending reservation, but
    // no live process handle. Observing or cancelling must not invent exit.
    assert_eq!(runtime.owned_reservations(&identity).unwrap(), 1);
    assert_eq!(
        runtime.cancel(&identity, interrupted.task_id).unwrap(),
        interrupted
    );
    let next = invoke(&mut runtime, 22);
    assert!(next.task_id > interrupted.task_id);
    let stopped = runtime.cancel(&identity, next.task_id).unwrap();
    assert_eq!(stopped.result, None);
    assert!(stopped.events.iter().any(|e| e.ends_with(":Cancelled")));
    assert_eq!(runtime.owned_reservations(&identity).unwrap(), 1);
    assert_eq!(runtime.cancel(&identity, next.task_id).unwrap(), stopped);
    runtime.revoke_grant(&grant).unwrap();
    assert!(
        runtime
            .invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                22,
                br#"{"zh_op":"pty.open"}"#
            )
            .is_err()
    );
    assert_eq!(
        runtime.observe(&identity, interrupted.task_id).unwrap(),
        interrupted
    );
    assert_eq!(
        runtime.observe(&identity, previous).unwrap().result,
        Some(0)
    );
    use mini_horizon_v2::auth::{AuthAuthority, public_from_seed};
    let different_key = runtime.auth().sign_enrollment(
        &tenant,
        &terminal,
        &identity.publisher,
        public_from_seed(&SELLXBUY_SEED),
    );
    assert!(
        runtime
            .enroll_signed(&different_key, CAPABILITY, OPERATION)
            .is_err()
    );
    // A refused duplicate must leave the existing receipt owner intact.
    assert_eq!(
        runtime.observe(&identity, previous).unwrap().result,
        Some(0)
    );
    // Exercise the receipt boundary against an actual changed authority key.
    runtime.auth_mut().enroll_app(&different_key).unwrap();
    assert!(runtime.observe(&identity, previous).is_err());
    assert!(runtime.receipts_for(&identity).is_empty());
    fs::remove_dir_all(dir).unwrap();
}
