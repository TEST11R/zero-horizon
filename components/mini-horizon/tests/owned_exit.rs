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

const APP: &str = "arcum.terminal.v4";
const PUBLISHER: &str = "arcum.official";
const ACTION: &str = "terminal.shell.exec";
const CAPABILITY: &str = "arcum.workload.pty";
const OPERATION: &str = "exec";
const MODULE: &str = "terminal.workload.pty";

#[test]
fn readiness_then_owned_exit() {
    let dir = temp_dir("owned-exit");
    let worker = dir.join("zh-module-worker");
    fs::copy(worker_path(), &worker).unwrap();
    // Fixed local helper exercises the real wrapper's wait after readiness.
    let helper = dir.join("zh-t4-worker");
    let release = dir.join("release-child");
    let helper_script = format!(
        "#!/bin/sh\nset -e\necho fixture > result\necho ready > ready\nwhile [ ! -e '{}' ]; do /bin/sleep 0.01; done\n",
        release.display()
    );
    fs::write(&helper, helper_script).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let open = || HostRuntime::create(&dir, &worker, AUTH_SEED, OperatingMode::HostOs).unwrap();
    let mut runtime = open();
    let tenant = TenantId::new(TENANT).unwrap();
    let terminal = ClientId::new(APP).unwrap();
    let publisher = mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap();
    let enrollment = runtime.auth().sign_enrollment(
        &tenant,
        &terminal,
        &publisher,
        mini_horizon_v2::auth::public_from_seed(&TERMINAL_SEED),
    );
    runtime
        .enroll_signed(&enrollment, CAPABILITY, OPERATION)
        .unwrap();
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
    let signature = runtime.auth().sign_package(&publisher, &digest);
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
    let workspace = fs::canonicalize(&dir).unwrap().join("workspaces/default");
    let input_json =
        serde_json::to_vec(&serde_json::json!({"zh_op":"pty.open","workspace":workspace})).unwrap();
    let wrong_workspace = serde_json::to_vec(
        &serde_json::json!({"zh_op":"pty.open","workspace":fs::canonicalize(&dir).unwrap().join("elsewhere")}),
    )
    .unwrap();
    // A valid PTY grant does not authorize an unrelated helper operation.
    let initial = runtime.receipts_for(&identity);
    for wrong_input in [
        br#"{"zh_op":"file.delete"}"#.as_slice(),
        br#"{"zh_op":"pty.open","zh_op":"file.delete"}"#,
        wrong_workspace.as_slice(),
    ] {
        assert!(
            runtime
                .invoke(
                    &identity,
                    ACTION,
                    CAPABILITY,
                    OPERATION,
                    Some(MODULE),
                    99,
                    wrong_input
                )
                .is_err()
        );
    }
    assert_eq!(runtime.receipts_for(&identity), initial);
    assert_eq!(runtime.owned_reservations(&identity).unwrap(), 0);
    let before = sample();
    let mut previous = 0;
    let mut admissions = std::collections::BTreeSet::new();
    let mut last_evidence = None;
    use sha2::{Digest, Sha256};
    let pinned_key = mini_horizon_v2::auth::public_from_seed(&AUTH_SEED);
    for key in 1..=20 {
        let _ = fs::remove_file(&release);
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
        let input = input_json.as_slice();
        let ready = invoke(&mut runtime, input).unwrap();
        assert!(ready.task_id > previous);
        previous = ready.task_id;
        assert_eq!(ready.result, None);
        assert!(runtime.observe_owned_exit(&identity, previous).is_err());
        fs::write(&release, b"release child").unwrap();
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
        let evidence = runtime.observe_owned_exit(&identity, previous).unwrap();
        assert_eq!(evidence.observation.scope, mini_horizon_v2::owned_exit::OwnedExitScope::HostManagedOwnedProcessOnlyDescendantsUnconfirmed);
        let binding = &evidence.observation.binding;
        assert_eq!(binding.task_id, previous);
        assert_eq!(binding.tenant, TENANT);
        assert_eq!(binding.app, APP);
        assert_eq!(binding.publisher, PUBLISHER);
        assert_eq!(
            binding.enrolled_key,
            mini_horizon_v2::auth::public_from_seed(&TERMINAL_SEED)
        );
        assert_eq!(binding.idempotency_key, key);
        assert_eq!(
            binding.input_digest,
            <[u8; 32]>::from(Sha256::digest(input))
        );
        assert!(evidence.verify(&pinned_key, binding));
        let mut wrong_binding = binding.clone();
        wrong_binding.input_digest = [0; 32];
        assert!(!evidence.verify(&pinned_key, &wrong_binding));
        assert!(!evidence.verify(
            &mini_horizon_v2::auth::public_from_seed(&TERMINAL_SEED),
            binding
        ));
        let mut wrong_result = evidence.clone();
        wrong_result.observation.outcome = "Exited:17".into();
        assert!(!wrong_result.verify(&pinned_key, binding));
        // A process-only observation cannot be relabelled as descendant proof.
        let mut overclaim = serde_json::to_value(&evidence).unwrap();
        overclaim["observation"]["scope"] = serde_json::json!("descendants_confirmed");
        assert!(
            serde_json::from_value::<mini_horizon_v2::owned_exit::SignedOwnedProcessExit>(
                overclaim
            )
            .is_err()
        );
        let mut wrong_process = evidence.clone();
        wrong_process.observation.start_time_ticks += 1;
        assert!(!wrong_process.verify(&pinned_key, binding));

        assert!(runtime.observe_owned_exit(&wrong, previous).is_err());
        assert_eq!(
            runtime.observe_owned_exit(&identity, previous).unwrap(),
            evidence
        );
        last_evidence = Some(evidence);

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
            input_json.as_slice(),
        )
        .unwrap()
    };
    let _ = fs::remove_file(&release);
    let interrupted = invoke(&mut runtime, 21);
    assert_eq!(interrupted.result, None);
    drop(runtime);
    let mut runtime = open();
    runtime.poll_owned();
    assert_eq!(
        runtime.observe(&identity, interrupted.task_id).unwrap(),
        interrupted
    );
    assert!(
        runtime
            .observe_owned_exit(&identity, interrupted.task_id)
            .is_err()
    );
    assert_eq!(
        runtime.observe_owned_exit(&identity, previous).unwrap(),
        last_evidence.unwrap()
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
    // Release any fixture helper whose process handle was intentionally lost
    // across the simulated runtime restart, so the test leaves no child behind.
    fs::write(&release, b"release remaining fixture children").unwrap();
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
                input_json.as_slice()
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
    let expected_wire = runtime.observe_owned_exit(&identity, previous).unwrap();
    // Exercise the receipt boundary against an actual changed authority key.
    runtime.auth_mut().enroll_app(&different_key).unwrap();
    assert!(runtime.observe(&identity, previous).is_err());
    assert!(runtime.receipts_for(&identity).is_empty());
    assert!(runtime.observe_owned_exit(&identity, previous).is_err());
    // The changed key above is an unpersisted fixture. Reopen the exact prior
    // durable state and exercise the real framed ZHIP server over a connected
    // local socket pair (not a listener, live deployment or browser test).
    drop(runtime);
    let runtime = open();
    verify_wire_observation(runtime, previous, &expected_wire);
    fs::remove_dir_all(dir).unwrap();
}

fn verify_wire_observation(
    runtime: HostRuntime,
    task_id: u64,
    expected: &mini_horizon_v2::owned_exit::SignedOwnedProcessExit,
) {
    use mini_horizon_v2::{
        auth::{handshake_bytes, hex_decode, hex_encode, public_from_seed, sign_with_seed},
        ipc::{IpcRequest, IpcResponse, IpcServer, read_frame, write_frame},
        ipc_client::empty_request,
    };
    use std::os::unix::net::UnixStream;
    let (mut client, mut peer) =
        UnixStream::pair().expect("local connected ZHIP test transport required");
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let server = IpcServer::new(runtime);
    let thread = std::thread::spawn(move || server.serve_once(&mut peer).unwrap());
    let challenge: IpcResponse = serde_json::from_slice(&read_frame(&mut client).unwrap()).unwrap();
    assert!(challenge.ok);
    let nonce = hex_decode(&challenge.nonce).unwrap();
    let mut request = empty_request("observe_owned_exit");
    request.tenant = TENANT.into();
    request.app = APP.into();
    request.publisher = PUBLISHER.into();
    request.task_id = task_id;
    let mut call = |req: &IpcRequest| -> IpcResponse {
        write_frame(&mut client, &serde_json::to_vec(req).unwrap()).unwrap();
        serde_json::from_slice(&read_frame(&mut client).unwrap()).unwrap()
    };
    let anonymous = call(&request);
    assert!(!anonymous.ok && anonymous.body.is_empty());
    let mut handshake = empty_request("handshake");
    handshake.tenant = TENANT.into();
    handshake.app = APP.into();
    handshake.publisher = PUBLISHER.into();
    handshake.signature = hex_encode(&sign_with_seed(
        &TERMINAL_SEED,
        &handshake_bytes(&nonce, TENANT, APP, PUBLISHER),
    ));
    assert!(call(&handshake).ok);
    let response = call(&request);
    assert!(response.ok);
    assert_eq!(response.task_id, task_id);
    assert!(response.result.is_none() && response.events.is_empty());
    let evidence: mini_horizon_v2::owned_exit::SignedOwnedProcessExit =
        serde_json::from_str(&response.body).unwrap();
    assert_eq!(&evidence, expected);
    assert!(evidence.verify(&public_from_seed(&AUTH_SEED), &expected.observation.binding));
    request.app = "app.other".into();
    let wrong = call(&request);
    assert!(!wrong.ok && wrong.body.is_empty());
    request.app = APP.into();
    request.task_id = u64::MAX;
    let unknown = call(&request);
    assert!(!unknown.ok && unknown.body.is_empty());
    drop(client);
    thread.join().unwrap();
}

#[test]
fn installed_helper_is_not_implicit_generic_worker() {
    let dir = temp_dir("terminal-helper-route");
    let worker = dir.join("zh-module-worker");
    fs::copy(worker_path(), &worker).unwrap();
    let helper = dir.join("zh-t4-worker");
    fs::write(&helper, b"#!/bin/sh\necho ran > helper-ran\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("input"), br#"{"zh_op":"pty.open"}"#).unwrap();
    let run = |args: &[&str]| {
        std::process::Command::new(&worker)
            .args(args)
            .current_dir(&dir)
            .status()
            .unwrap()
    };
    assert!(run(&["--patch", "0"]).success());
    assert!(!dir.join("helper-ran").exists());
    assert!(
        fs::read_to_string(dir.join("result"))
            .unwrap()
            .starts_with("ok patch=")
    );
    assert!(!run(&["--terminal-op", "file.read"]).success());
    assert!(!dir.join("helper-ran").exists());
    assert!(run(&["--terminal-op", "pty.open", "--host-reap"]).success());
    assert_eq!(fs::read_to_string(dir.join("helper-ran")).unwrap(), "ran\n");
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn terminal_wrapper_waits_for_adopted_child_before_success() {
    let dir = temp_dir("terminal-descendant-reap");
    let worker = dir.join("zh-module-worker");
    fs::copy(worker_path(), &worker).unwrap();
    let helper = dir.join("zh-t4-worker");
    // A normal orphaned child outlives the helper's successful direct exit.
    // Its file marker is only the test oracle, not production exit evidence.
    fs::write(&helper, b"#!/bin/sh\n(i=0; while [ ! -f release-child ] && [ \"$i\" -lt 100 ]; do /bin/sleep 0.01; i=$((i+1)); done; [ -f release-child ] && printf 'done\n' > descendant-finished.tmp && mv descendant-finished.tmp descendant-finished) &\nprintf '%s\n' \"$$\" > parent-finished.tmp && mv parent-finished.tmp parent-finished\nexit 0\n").unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("input"), br#"{"zh_op":"pty.open"}"#).unwrap();
    let mut child = std::process::Command::new(worker)
        .args(["--terminal-op", "pty.open", "--host-reap"])
        .current_dir(&dir)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while !dir.join("parent-finished").is_file() {
        assert!(
            Instant::now() < deadline,
            "helper failed before test observation"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let helper_pid: u32 = fs::read_to_string(dir.join("parent-finished"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    while std::path::Path::new(&format!("/proc/{helper_pid}")).exists() {
        assert!(Instant::now() < deadline, "helper was not reaped");
        std::thread::sleep(Duration::from_millis(5));
    }
    let still_running = child.try_wait().unwrap().is_none();
    // Always release our bounded fixture, including in a negative case.
    fs::write(dir.join("release-child"), b"release").unwrap();
    assert!(
        still_running,
        "wrapper exited while its adopted child was still gated"
    );
    assert!(child.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(dir.join("descendant-finished")).unwrap(),
        "done\n"
    );
    fs::remove_dir_all(dir).unwrap();
}
