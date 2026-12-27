use super::*;
use crate::{
    mapper::RackRoute,
    ship_authority::bootstrap::{initialize_empty_ship_lab, Bootstrap},
    vault::{initialize_empty_vault_rack, VaultKey, TABLE as VAULT_TABLE},
};
use arcum_domain::entitlements::PlanTier;

const NOW: u64 = 1_700_000_000;

struct Fixture {
    dir: std::path::PathBuf,
    ship: Uuid,
    store: ShipAutomationStore,
    master: ShipContext,
    ai: ShipContext,
    vault: VaultStore,
    radio: RadioStore,
    servers: [Uuid; 2],
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("arcum-automation-test-{}", Uuid::new_v4()));
    let ship_conn =
        libssdb::client::provision_local(&dir.join("db-ship"), "ship", &[(MEMBERSHIP_TABLE, 6)])
            .unwrap();
    let vault_conn = libssdb::client::provision_local_with_profile(
        &dir.join("db-vault"),
        "vault",
        &[(VAULT_TABLE, 6)],
        Profile::Vault,
    )
    .unwrap();
    let radio_conn = libssdb::client::provision_local(
        &dir.join("db-radio"),
        "radio",
        &[(crate::radio::TABLE, 6)],
    )
    .unwrap();
    let ship = Uuid::new_v4();
    let master_id = Uuid::new_v4();
    let route = |conn: &std::path::Path, purpose, protection| RackRoute {
        scope: ScopeKey {
            tenant: ship,
            purpose,
            policy_revision: 1,
        },
        visibility: Visibility::Private,
        protection,
        identity: RackIdentity::from_endpoint(&Endpoint::read(conn).unwrap()),
    };
    let sr = route(&ship_conn, Purpose::TenantAuthority, Protection::Protected);
    let vr = route(&vault_conn, Purpose::TenantCritical, Protection::Critical);
    let rr = route(&radio_conn, Purpose::Radio, Protection::Protected);
    let reg = RouteRegistry::validate_bridge_lab(vec![sr, vr, rr]).unwrap();
    initialize_empty_ship_lab(
        &reg,
        sr.scope,
        &ship_conn,
        Bootstrap {
            master: master_id,
            membership: Uuid::new_v4(),
            visibility_grant: Uuid::new_v4(),
            reason: Uuid::new_v4(),
            now: NOW,
            visibility_expires: NOW + 3600,
        },
        true,
    )
    .unwrap();
    initialize_empty_vault_rack(&reg, vr.scope, &vault_conn, true).unwrap();
    crate::radio::initialize_empty_radio_rack(&reg, rr.scope, &radio_conn, true).unwrap();
    let key = dir.join("vault.key");
    VaultKey::load_or_create(&key).unwrap();
    let vault = VaultStore::open(&reg, vr.scope, &vault_conn, &key).unwrap();
    let radio = RadioStore::open(&reg, rr.scope, &radio_conn, &dir.join("blobs")).unwrap();
    let store = ShipAutomationStore::open(&reg, sr.scope, &ship_conn).unwrap();

    // Seed an AI crew member and two servers directly into the isolated fixture.
    let ai_id = Uuid::new_v4();
    let servers = [Uuid::new_v4(), Uuid::new_v4()];
    let snap = store.0.snapshot(sr.scope).unwrap();
    let table = store.0.session.bind(MEMBERSHIP_TABLE).unwrap();
    let ship_s = ship.to_string();
    let ai_member = Uuid::new_v4().to_string();
    let ai_s = ai_id.to_string();
    let mut data: Vec<(String, String, String, String, String)> = vec![(
        ai_member,
        ship_s.clone(),
        ai_s,
        "CREW:AI".into(),
        "ACTIVE".into(),
    )];
    for (i, id) in servers.iter().enumerate() {
        data.push((
            format!("@resource/{id}"),
            format!("@resource/{ship}"),
            json!({
                "record": {"id": id, "ship_id": ship, "resource_type": {"id":"server","version":1},
                "name": format!("server-{}", i + 1), "revision": 1},
                "origin": "BroughtIn", "active": true
            })
            .to_string(),
            "RESOURCE_V1".into(),
            "ACTIVE".into(),
        ));
    }
    let next = (snap.next_row + data.len() as u64).to_string();
    let fence = [
        ScalarRef::Text(FENCE_ID),
        ScalarRef::Text(&ship_s),
        ScalarRef::Text(&next),
        ScalarRef::Text("FENCE"),
        ScalarRef::Text("ACTIVE"),
        ScalarRef::Integer(1),
    ];
    let values: Vec<Vec<ScalarRef<'_>>> = data
        .iter()
        .map(|d| {
            vec![
                ScalarRef::Text(&d.0),
                ScalarRef::Text(&d.1),
                ScalarRef::Text(&d.2),
                ScalarRef::Text(&d.3),
                ScalarRef::Text(&d.4),
                ScalarRef::Integer(1),
            ]
        })
        .collect();
    let mut changes = vec![Change::Update {
        row: FENCE_ROW,
        version: snap.fence_version,
        values: &fence,
    }];
    for (i, v) in values.iter().enumerate() {
        changes.push(Change::Insert {
            row: snap.next_row + i as u64,
            values: v,
        });
    }
    table
        .submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        )
        .unwrap();
    let members = store.0.memberships(sr.scope).unwrap();
    let master = members.select(master_id).unwrap();
    let ai = members.select(ai_id).unwrap();
    Fixture {
        dir,
        ship,
        store,
        master,
        ai,
        vault,
        radio,
        servers,
    }
}

#[test]
fn automation_events_append_list_and_retain_bounded_history() {
    let f = fixture();
    let first = f
        .store
        .append_event(&f.master, "server.alert", "first", json!({"n":1}), NOW)
        .unwrap();
    let second = f
        .store
        .append_event(&f.ai, "job.completed", "second", json!({"n":2}), NOW)
        .unwrap();
    let list = f.store.list_events(&f.master, 100).unwrap();
    assert_eq!(list, vec![second.clone(), first]);
    assert_eq!(f.store.list_events(&f.ai, 100).unwrap(), vec![second]);
    for i in 0..RETAIN_LOGS {
        f.store
            .append_event(
                &f.master,
                "server.alert",
                &format!("event {i}"),
                json!({}),
                NOW + 1,
            )
            .unwrap();
    }
    let list = f.store.list_events(&f.master, 100).unwrap();
    assert_eq!(list.len(), RETAIN_LOGS);
    assert_eq!(list[0].summary, format!("event {}", RETAIN_LOGS - 1));
    assert_eq!(f.store.transfer_servers(&f.master).unwrap().len(), 2);
}

#[test]
fn automation_webhook_crud_links_vault_secret_without_plaintext() {
    let f = fixture();
    let secret = b"phase6-webhook-secret-never-plaintext";
    let w = WebhookSubscription {
        id: Uuid::new_v4(),
        ship_id: f.ship,
        name: "Operations".into(),
        url: "https://hooks.example.com/ship".into(),
        topics: vec!["*".into()],
        secret_ref: None,
        enabled: true,
        created_at: NOW,
    };
    assert!(f
        .store
        .create_webhook(&f.ai, Some(&f.vault), w.clone(), Some(secret))
        .is_err());
    let (saved, _) = f
        .store
        .create_webhook(&f.master, Some(&f.vault), w.clone(), Some(secret))
        .unwrap();
    let sid = saved.secret_ref.unwrap();
    assert_eq!(f.vault.resolve_secret(f.ship, sid).unwrap(), secret);
    assert_eq!(
        f.vault
            .get_secret_metadata(f.ship, sid)
            .unwrap()
            .unwrap()
            .kind,
        SecretKind::WebhookSecret
    );
    let raw = std::fs::read_to_string(f.dir.join("db-ship/apps/ship/tables/ship-memberships.json"))
        .unwrap();
    assert!(!raw.contains(std::str::from_utf8(secret).unwrap()));
    assert!(raw.contains(&sid.to_string()));

    let mut bad = w.clone();
    bad.id = Uuid::new_v4();
    bad.secret_ref = Some(Uuid::new_v4());
    assert!(f
        .store
        .create_webhook(&f.master, Some(&f.vault), bad, None)
        .is_err());

    let mut updated = saved.clone();
    updated.name = "Renamed".into();
    f.store
        .update_webhook(&f.master, Some(&f.vault), updated, NOW + 1)
        .unwrap();
    let (off, _) = f
        .store
        .toggle_webhook(&f.master, saved.id, None, NOW + 2)
        .unwrap();
    assert!(!off.enabled);
    assert!(f
        .store
        .matching_webhooks(&f.master, "server.alert")
        .unwrap()
        .is_empty());
    f.store
        .toggle_webhook(&f.master, saved.id, Some(true), NOW + 3)
        .unwrap();
    assert_eq!(
        f.store
            .matching_webhooks(&f.master, "server.alert")
            .unwrap()
            .len(),
        1
    );
    let d = WebhookDelivery {
        id: Uuid::new_v4(),
        subscription_id: saved.id,
        event_id: Uuid::new_v4(),
        status: WebhookDeliveryStatus::Delivered,
        http_status: Some(204),
        attempts: 1,
        last_error: None,
        created_at: NOW + 4,
    };
    f.store.record_delivery(&f.master, &d).unwrap();
    assert_eq!(f.store.list_deliveries(&f.master).unwrap(), vec![d]);
    f.store
        .delete_webhook(&f.master, saved.id, NOW + 5)
        .unwrap();
    assert!(f.store.list_webhooks(&f.master).unwrap().is_empty());
}

#[test]
fn automation_ai_approval_notifies_master_and_records_dual_attribution() {
    let f = fixture();
    let payload = json!({"server_id": f.servers[0]});
    let (a, _) = f
        .store
        .create_approval(
            &f.ai,
            &f.radio,
            "server.delete",
            "Delete server-1",
            payload.clone(),
            false,
            NOW,
        )
        .unwrap();
    assert_eq!(a.status, ApprovalStatus::Pending);
    assert_eq!(a.authorized_by_master_id, None);
    let inbox = f.radio.list_inbox_items(f.master.user_id()).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].kind, InboxItemKind::ApprovalRequest);
    assert_eq!(inbox[0].sender_pilot_id, f.ai.user_id());

    assert!(matches!(
        f.store
            .decide_approval(&f.ai, a.id, true, None, None, NOW + 1),
        Err(AutomationError::Store(StoreError::Denied))
    ));
    let approved = f
        .store
        .decide_approval(&f.master, a.id, true, Some("ok".into()), None, NOW + 1)
        .unwrap();
    assert_eq!(approved.approval.status, ApprovalStatus::Approved);
    assert_eq!(approved.approval.acted_by_pilot_id, Some(f.ai.user_id()));
    assert_eq!(
        approved.approval.authorized_by_master_id,
        Some(f.master.user_id())
    );
    assert!(f
        .store
        .decide_approval(&f.master, a.id, false, None, None, NOW + 2)
        .is_err());
    assert!(f
        .store
        .consume_approval(&f.ai, a.id, "server.delete", &json!({}), NOW + 2)
        .is_err());
    f.store
        .consume_approval(&f.ai, a.id, "server.delete", &payload, NOW + 2)
        .unwrap();
    assert!(f
        .store
        .consume_approval(&f.ai, a.id, "server.delete", &payload, NOW + 3)
        .is_err());

    let (b, _) = f
        .store
        .create_approval(
            &f.ai,
            &f.radio,
            "connector.mutate",
            "Change connector",
            json!({}),
            false,
            NOW,
        )
        .unwrap();
    let denied = f
        .store
        .decide_approval(&f.master, b.id, false, None, None, NOW + 1)
        .unwrap();
    assert_eq!(denied.approval.status, ApprovalStatus::Denied);
    assert_eq!(denied.approval.authorized_by_master_id, None);

    let (c, _) = f
        .store
        .create_approval(
            &f.master,
            &f.radio,
            "server.delete",
            "Simulated AI request",
            json!({}),
            true,
            NOW,
        )
        .unwrap();
    let list = f
        .store
        .list_approvals(&f.master, NOW + APPROVAL_TTL_SECONDS)
        .unwrap();
    assert_eq!(
        list.iter().find(|x| x.id == c.id).unwrap().status,
        ApprovalStatus::Expired
    );
    assert_eq!(
        f.radio.list_inbox_items(f.master.user_id()).unwrap().len(),
        3
    );
}

fn transfer(f: &Fixture, mode: ExecutorMode) -> TransferInput {
    TransferInput {
        source_server_id: f.servers[0],
        dest_server_id: f.servers[1],
        source_path: "/srv/source.txt".into(),
        dest_path: "/srv/dest.txt".into(),
        executor_mode: mode,
        simulate_ai: false,
    }
}

#[test]
fn automation_transfers_enforce_commercial_executor_tiers_and_ai_approval() {
    let f = fixture();
    let base = PlanTier::BaseLocal.default_entitlements(f.ship, NOW);
    let standard = PlanTier::Standard10G.default_entitlements(f.ship, NOW);
    let pro = PlanTier::Level3Pro50G.default_entitlements(f.ship, NOW);

    let local = f
        .store
        .create_transfer(
            &f.master,
            Some(&f.radio),
            &base,
            transfer(&f, ExecutorMode::LocalDirect),
            NOW,
        )
        .unwrap();
    assert_eq!(local.transfer.status, TransferStatus::Queued);
    assert!(local
        .transfer
        .note
        .as_deref()
        .unwrap()
        .contains("IP 1 -> IP 2"));

    for ent in [&base, &standard] {
        let blocked = f
            .store
            .create_transfer(
                &f.master,
                Some(&f.radio),
                ent,
                transfer(&f, ExecutorMode::Level3BackendExecutor),
                NOW,
            )
            .unwrap();
        assert_eq!(blocked.transfer.status, TransferStatus::BlockedByTier);
    }
    let paid = f
        .store
        .create_transfer(
            &f.master,
            Some(&f.radio),
            &pro,
            transfer(&f, ExecutorMode::Level3BackendExecutor),
            NOW,
        )
        .unwrap();
    assert_eq!(paid.transfer.status, TransferStatus::Queued);

    let ai = f
        .store
        .create_transfer(
            &f.ai,
            Some(&f.radio),
            &pro,
            transfer(&f, ExecutorMode::Level3BackendExecutor),
            NOW,
        )
        .unwrap();
    assert_eq!(ai.transfer.status, TransferStatus::PendingApproval);
    assert!(f
        .store
        .start_transfer(&f.master, ai.transfer.id, &pro, NOW + 1)
        .is_err());
    let approval = ai.approval.unwrap();
    let decided = f
        .store
        .decide_approval(&f.master, approval.id, true, None, Some(&pro), NOW + 1)
        .unwrap();
    let t = decided.transfer.unwrap();
    assert_eq!(t.status, TransferStatus::Queued);
    assert_eq!(t.requested_by_pilot_id, f.ai.user_id());
    assert_eq!(t.authorized_by_master_id, Some(f.master.user_id()));

    assert!(matches!(
        f.store.start_transfer(&f.master, t.id, &base, NOW + 2),
        Err(AutomationError::Level3Required)
    ));
    f.store
        .start_transfer(&f.master, t.id, &pro, NOW + 2)
        .unwrap();
    let (done, _) = f
        .store
        .finish_transfer(&f.master, t.id, Ok(12), NOW + 3)
        .unwrap();
    assert_eq!(done.status, TransferStatus::Completed);
    assert_eq!(done.bytes_transferred, 12);

    let denied = f
        .store
        .create_transfer(
            &f.ai,
            Some(&f.radio),
            &base,
            transfer(&f, ExecutorMode::LocalDirect),
            NOW,
        )
        .unwrap();
    let d = f
        .store
        .decide_approval(
            &f.master,
            denied.approval.unwrap().id,
            false,
            None,
            Some(&base),
            NOW + 1,
        )
        .unwrap();
    assert_eq!(d.transfer.unwrap().status, TransferStatus::Failed);

    let mut foreign = transfer(&f, ExecutorMode::LocalDirect);
    foreign.dest_server_id = Uuid::new_v4();
    assert!(f
        .store
        .create_transfer(&f.master, Some(&f.radio), &base, foreign, NOW)
        .is_err());
    assert!(f
        .store
        .list_events(&f.master, 100)
        .unwrap()
        .iter()
        .any(|e| e.topic == "transfer.blocked"));
}
