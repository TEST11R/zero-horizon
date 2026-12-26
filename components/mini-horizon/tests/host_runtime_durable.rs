mod common;

use common::*;
use mini_horizon_v2::contracts::{ClientId, TenantId};
use mini_horizon_v2::durable::{DurableError, FileDurableStore};
use mini_horizon_v2::host_runtime::{HostRuntime, HostRuntimeError};
use std::fs;
use zero_workload::contract::OperatingMode;

#[test]
fn restart_preserves_registries_revisions_quarantine_and_receipts() {
    let dir = temp_dir("restart");
    let tenant = TenantId::new(TENANT).unwrap();
    let terminal = ClientId::new("app.terminal").unwrap();
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        assert_eq!(
            runtime.operating_state().arcum,
            mini_horizon_v2::operating_state::ArcumIntegrationState::NotInstalled
        );
        assert_eq!(runtime.operating_state().local_role.name(), "standalone");
        assert!(!runtime.operating_state().global_management_authorized());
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
        runtime
            .issue_grant(&identity, ACTION, CAPABILITY, OPERATION, Some(MODULE))
            .unwrap();
        let receipt = runtime
            .invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                11,
                b"{}",
            )
            .unwrap();
        assert_eq!(receipt.result, Some(0));

        // Optional Arcum can be installed/configured/uninstalled without
        // changing local app identity, local grants or Zero Workload receipts.
        runtime.record_arcum_installation_detected().unwrap();
        runtime.record_arcum_configuration_validated().unwrap();
        runtime.record_arcum_uninstalled().unwrap();
        assert_eq!(
            runtime.operating_state().arcum,
            mini_horizon_v2::operating_state::ArcumIntegrationState::NotInstalled
        );
        assert!(!runtime.operating_state().global_management_authorized());
        let second = runtime
            .invoke(
                &identity,
                ACTION,
                CAPABILITY,
                OPERATION,
                Some(MODULE),
                12,
                b"{}",
            )
            .unwrap();
        assert_eq!(second.result, Some(0));

        let revision = runtime.action_revision(&tenant, ACTION).unwrap();
        assert!(revision >= 1);
    }

    let runtime = open_runtime(&dir, OperatingMode::HostOs);
    assert!(runtime.action_revision(&tenant, ACTION).is_some());
    let module = runtime.lookup_module(&tenant, MODULE).unwrap();
    assert!(!module.quarantined);
    let identity = runtime
        .auth()
        .enrolled_identity(&tenant, &terminal)
        .unwrap();
    let receipts = runtime.receipts_for(&identity);
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(|receipt| receipt.result == Some(0)));
    assert_eq!(runtime.operating_state().arcum.as_str(), "not_installed");
    assert!(!runtime.operating_state().global_management_authorized());
}

#[test]
fn tampered_or_rolled_back_runtime_store_fails_closed() {
    let dir = temp_dir("tamper");
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    }
    let snapshot = dir.join("durable").join("snapshot");
    let mut bytes = fs::read(&snapshot).unwrap();
    bytes[20] ^= 0x55;
    fs::write(&snapshot, bytes).unwrap();
    assert!(host_runtime_open_fails(&dir));

    let dir = temp_dir("rollback-runtime");
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
        let old = fs::read(dir.join("durable").join("snapshot")).unwrap();
        enroll_app(&mut runtime, "app.sellxbuy", SELLXBUY_SEED);
        fs::write(dir.join("durable").join("snapshot"), old).unwrap();
    }
    assert!(matches!(
        FileDurableStore::open(dir.join("durable")),
        Err(DurableError::RolledBack | DurableError::Tampered)
    ));
}

fn host_runtime_open_fails(dir: &std::path::Path) -> bool {
    mini_horizon_v2::host_runtime::HostRuntime::create(
        dir,
        worker_path(),
        AUTH_SEED,
        OperatingMode::HostOs,
    )
    .is_err()
}

#[test]
fn invalid_module_signature_quarantines_and_denies_enablement() {
    let dir = temp_dir("quarantine");
    let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
    enroll_app(&mut runtime, "app.terminal", TERMINAL_SEED);
    let tenant = TenantId::new(TENANT).unwrap();
    let err = runtime.register_module(
        &tenant,
        &mini_horizon_v2::contracts::PublisherId::new(PUBLISHER).unwrap(),
        MODULE,
        ACTION,
        CAPABILITY,
        0,
        [5; 32],
        [0; 64],
    );
    assert!(err.is_err());
    assert!(runtime.module_quarantined(&tenant, MODULE));
}

#[test]
fn operating_state_persists_configuration_but_rechecks_substrate_and_arcum_connection() {
    use mini_horizon_v2::operating_state::{ArcumIntegrationState, SubstrateMode};

    let dir = temp_dir("operating-state");
    {
        let mut runtime = open_runtime(&dir, OperatingMode::HostOs);
        assert_eq!(runtime.operating_state().substrate, SubstrateMode::HostOs);
        assert_eq!(
            runtime.operating_state().arcum,
            ArcumIntegrationState::NotInstalled
        );
        runtime.record_arcum_installation_detected().unwrap();
        runtime.record_arcum_configuration_validated().unwrap();
        assert_eq!(
            runtime.operating_state().arcum,
            ArcumIntegrationState::ConfiguredDisconnected
        );
    }

    let restored = open_runtime(&dir, OperatingMode::ZeroNative);
    assert_eq!(restored.operating_state().substrate, SubstrateMode::ZeroOs);
    assert_eq!(
        restored.operating_state().arcum,
        ArcumIntegrationState::ConfiguredDisconnected
    );
    assert!(!restored.operating_state().global_management_authorized());
}

#[test]
fn signed_local_group_pairing_binds_master_member_and_revalidates_after_restart() {
    use mini_horizon_v2::operating_state::LocalTopologyRole;
    use std::time::{SystemTime, UNIX_EPOCH};

    let master_dir = temp_dir("local-pair-master");
    let member_dir = temp_dir("local-pair-member");
    let worker = worker_path();
    let mut master =
        HostRuntime::create(&master_dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
    let mut member =
        HostRuntime::create(&member_dir, &worker, [12; 32], OperatingMode::HostOs).unwrap();

    let master_public = master.local_node_public_key();
    let master_id = master.local_node_id();
    let member_id = member.local_node_id();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(
        master
            .issue_local_group_invitation("lab-east", &member_id, 1, now + 60_000)
            .is_err(),
        "standalone nodes cannot issue invitations to other members"
    );
    let master_invitation = master
        .issue_local_group_invitation("lab-east", &master_id, 1, now + 60_000)
        .unwrap();
    master
        .apply_local_group_invitation(&master_invitation, master_public)
        .unwrap();
    assert!(master.operating_state().local_group_authority_active());
    let invitation = master
        .issue_local_group_invitation("lab-east", &member_id, 1, now + 60_000)
        .unwrap();

    member
        .apply_local_group_invitation(&invitation, master_public)
        .unwrap();
    assert_eq!(member.operating_state().local_role.name(), "non_master");
    assert!(member.operating_state().local_group_authority_active());
    assert!(
        member
            .issue_local_group_invitation(
                "lab-east",
                "node-00000000000000000000000000000000",
                1,
                now + 60_000
            )
            .is_err(),
        "non-master nodes cannot issue invitations"
    );
    assert!(
        member
            .apply_local_group_invitation(&invitation, [99; 32])
            .is_err()
    );

    drop(member);
    let mut restored =
        HostRuntime::create(&member_dir, &worker, [12; 32], OperatingMode::HostOs).unwrap();
    assert_eq!(restored.operating_state().local_role.name(), "non_master");
    assert!(!restored.operating_state().local_group_authority_active());
    restored
        .apply_local_group_invitation(&invitation, master_public)
        .unwrap();
    assert!(restored.operating_state().local_group_authority_active());
    restored
        .set_local_topology_role(LocalTopologyRole::Standalone, None)
        .unwrap();
    drop(restored);

    // The revocation floor survives restart: the old signed invitation cannot
    // rejoin the group; a new higher-revision invitation is required.
    let mut after_unpair =
        HostRuntime::create(&member_dir, &worker, [12; 32], OperatingMode::HostOs).unwrap();
    assert_eq!(
        after_unpair.operating_state().local_role.name(),
        "standalone"
    );
    assert!(
        after_unpair
            .apply_local_group_invitation(&invitation, master_public)
            .is_err()
    );
    let renewed_master_invitation = master
        .issue_local_group_invitation("lab-east", &master_id, 2, now + 60_000)
        .unwrap();
    master
        .apply_local_group_invitation(&renewed_master_invitation, master_public)
        .unwrap();
    let renewed_invitation = master
        .issue_local_group_invitation("lab-east", &member_id, 2, now + 60_000)
        .unwrap();
    after_unpair
        .apply_local_group_invitation(&renewed_invitation, master_public)
        .unwrap();
    assert!(
        after_unpair
            .operating_state()
            .local_group_authority_active()
    );
    assert!(matches!(
        &master.operating_state().local_role,
        LocalTopologyRole::LocalMaster { .. }
    ));
    assert!(master.operating_state().local_group_authority_active());

    drop(after_unpair);
    drop(master);
    std::fs::remove_dir_all(master_dir).unwrap();
    std::fs::remove_dir_all(member_dir).unwrap();
}

#[test]
fn runtime_startup_fails_closed_while_a_restore_transaction_is_marked_active() {
    let dir = temp_dir("restore-guard");
    fs::write(
        dir.join(".restore-in-progress"),
        b"{\"version\":1,\"stage\":\".restore-txn-fixture\"}\n",
    )
    .unwrap();
    let result = HostRuntime::create(&dir, "/bin/true", [17; 32], OperatingMode::HostOs);
    assert!(matches!(result, Err(HostRuntimeError::RecoveryInProgress)));
    fs::remove_file(dir.join(".restore-in-progress")).unwrap();
    assert!(HostRuntime::create(&dir, "/bin/true", [17; 32], OperatingMode::HostOs).is_ok());
    fs::remove_dir_all(dir).unwrap();
}
