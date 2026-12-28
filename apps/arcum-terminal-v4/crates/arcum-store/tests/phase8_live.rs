//! Actual installed local durable SSDB adapter; distinct from canonical GRID.
//! All data are disposable. The external native NSOE descriptor is not
//! interpreted as the local client contract.
use arcum_domain::{enrollment::InstallClaim, execution_authority::Capability};
use arcum_store::{
    mapper::*,
    route_registry::RouteRegistry,
    ship_authority::{
        MEMBERSHIP_TABLE, ShipAuthorityReader,
        automation::ShipAutomationStore,
        bootstrap::{Bootstrap, initialize_empty_ship_lab},
        enrollment::ShipEnrollmentStore,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
    },
};
use libssdb::client::{Endpoint, provision_local};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Fixture {
    ship: Uuid,
    user: Uuid,
    store: ShipEnrollmentStore,
    automation: ShipAutomationStore,
    runtime: ShipRuntimeRegistry,
    ctx: arcum_domain::ship::ShipContext,
}
fn fixture(dir: &Path, now: u64) -> Fixture {
    let connection =
        provision_local(&dir.join("db-ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
    let ship = Uuid::new_v4();
    let user = Uuid::new_v4();
    let ep = Endpoint::read(&connection).unwrap();
    let r = RackRoute {
        scope: ScopeKey {
            tenant: ship,
            purpose: Purpose::TenantAuthority,
            policy_revision: 1,
        },
        visibility: Visibility::Private,
        protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(&ep),
    };
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    initialize_empty_ship_lab(
        &routes,
        r.scope,
        &connection,
        Bootstrap {
            master: user,
            membership: Uuid::new_v4(),
            visibility_grant: Uuid::new_v4(),
            reason: Uuid::new_v4(),
            now,
            visibility_expires: now + 3600,
        },
        true,
    )
    .unwrap();
    let reader = ShipAuthorityReader::open(&routes, r.scope, &connection).unwrap();
    let ctx = reader.memberships(r.scope).unwrap().select(user).unwrap();
    let store = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let automation = ShipAutomationStore::open(&routes, r.scope, &connection).unwrap();
    Fixture {
        ship,
        user,
        store,
        automation,
        runtime,
        ctx,
    }
}
#[test]
fn native_phase8_bulk_read_only_identity_and_revocation() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("phase8-local-durable-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = 1_800_000_000;
    let Fixture {
        ship,
        user,
        store,
        automation,
        runtime,
        ctx,
    } = fixture(&scratch.0.join("primary"), now);
    let first_key = arcum_domain::generate_connector_key();
    let second_key = arcum_domain::generate_connector_key();
    let third_key = arcum_domain::generate_connector_key();
    macro_rules! claim {
        ($token:expr, $key:expr) => {{
            let key = $key;
            let mut q = InstallClaim {
                token: $token,
                name: "phase8-lab-server".into(),
                existing_resource: None,
                request: Uuid::new_v4(),
                generation_id: Uuid::new_v4(),
                connector: Uuid::new_v4(),
                public_key: key.verifying_key().to_bytes(),
                signature: vec![],
            };
            q.signature = arcum_domain::sign_connector(key, &q.signing_bytes().unwrap()).to_vec();
            q
        }};
    }
    // The wall time and all data are synthetic; no live Ship is accessed.
    assert!(
        store
            .issue_phase8_install(&ctx, 101, now + 600, now)
            .is_err()
    );
    assert!(store.issue_phase8_install(&ctx, 0, now + 600, now).is_err());
    assert!(store.issue_phase8_install(&ctx, 1, now + 901, now).is_err());
    assert!(
        store
            .issue_phase8_install(&ctx, 100, now + 600, now)
            .is_ok()
    );
    let expired = store.issue_phase8_install(&ctx, 1, now + 1, now).unwrap();
    assert!(
        store
            .redeem_phase8_install(claim!(expired, &first_key), now + 1)
            .is_err()
    );
    let token = store.issue_phase8_install(&ctx, 2, now + 600, now).unwrap();
    let first = claim!(token.clone(), &first_key);
    let other = fixture(&scratch.0.join("other"), now);
    assert!(
        other
            .store
            .redeem_phase8_install(first.clone(), now)
            .is_err()
    );
    let a = store.redeem_phase8_install(first.clone(), now).unwrap();
    assert_eq!(a.ship, ship);
    assert!(a.receipt.ceiling.read_only);
    assert!(
        a.receipt
            .ceiling
            .capabilities
            .contains(&Capability::FilesRead)
    );
    assert!(
        !a.receipt
            .ceiling
            .capabilities
            .contains(&Capability::FilesWrite)
    );
    assert_eq!(a.expires_at, now + 30 * 86400);
    assert!(store.redeem_phase8_install(first.clone(), now).is_err());
    assert_eq!(store.phase8_install_receipt(first.clone(), now).unwrap(), a);
    assert!(
        store
            .redeem_phase8_install(claim!(token.clone(), &first_key), now)
            .is_err()
    );
    let mut replay = claim!(token.clone(), &second_key);
    replay.request = first.request;
    replay.signature =
        arcum_domain::sign_connector(&second_key, &replay.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(replay, now).is_err());
    let events = automation.list_events(&ctx, 100).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, first.request);
    assert_eq!(events[0].topic, "server.enrolled");
    assert_eq!(events[0].actor_pilot_id, user);
    assert_eq!(events[0].authorized_by_master_id, Some(user));
    assert_eq!(events[0].payload_json["source"], "signed_device_claim");
    assert_eq!(
        events[0].payload_json["resource_id"],
        a.resource.to_string()
    );
    assert_eq!(events[0].payload_json["read_only"], true);
    let mut crossed = claim!(token.clone(), &second_key);
    crossed.existing_resource = Some(Uuid::new_v4());
    crossed.signature =
        arcum_domain::sign_connector(&second_key, &crossed.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(crossed, now).is_err());
    let b = store
        .redeem_phase8_install(claim!(token.clone(), &second_key), now)
        .unwrap();
    assert_ne!(b.resource, a.resource);
    assert_ne!(b.receipt.public_key, a.receipt.public_key);
    assert_eq!(automation.list_events(&ctx, 100).unwrap().len(), 2);
    assert!(
        other
            .automation
            .list_events(&other.ctx, 100)
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .redeem_phase8_install(claim!(token, &third_key), now)
            .is_err()
    );
    let types = HashSet::from([arcum_domain::inventory::ResourceType {
        id: "server".into(),
        version: 1,
    }]);
    let rel = HashSet::new();
    let cat = Catalog {
        types: &types,
        relations: &rel,
        tools: &[],
        issuers: &[],
    };
    let mut sample = arcum_domain::server::Observation {
        ship,
        resource: a.resource,
        connector: a.receipt.connector,
        generation: a.receipt.generation,
        observed_at: now,
        kernel: "phase8-kernel".into(),
        architecture: "x86_64".into(),
        metrics: arcum_domain::server::ServerMetrics {
            uptime_seconds: 42,
            logical_cpu_count: 2,
            memory_total_bytes: 100,
            memory_available_bytes: 50,
            cpu_total_ticks: 100,
            cpu_idle_ticks: 60,
            load_milli: [0, 0, 0],
        },
        signature: vec![],
    };
    sample.signature =
        arcum_domain::sign_connector(&first_key, &sample.signing_bytes().unwrap()).to_vec();
    runtime
        .verify_server_observation(user, &cat, &sample, now)
        .unwrap();
    use arcum_domain::server::{AgentAuditEvent, AgentEventKind, AgentPoll};
    let mut audit = AgentAuditEvent {
        id: Uuid::new_v4(),
        ship,
        resource: a.resource,
        connector: a.receipt.connector,
        generation: a.receipt.generation,
        observed_at: now,
        kind: AgentEventKind::Audit,
        code: "agent.lab_started".into(),
        detail_digest: Some([42; 32]),
        signature: vec![],
    };
    audit.signature =
        arcum_domain::sign_connector(&first_key, &audit.signing_bytes().unwrap()).to_vec();
    runtime.record_agent_audit(user, &cat, &audit, now).unwrap();
    assert!(
        runtime.record_agent_audit(user, &cat, &audit, now).is_err(),
        "duplicate signed event must not append"
    );
    let mut altered = audit.clone();
    altered.id = Uuid::new_v4();
    altered.detail_digest = Some([43; 32]);
    assert!(
        runtime
            .record_agent_audit(user, &cat, &altered, now)
            .is_err()
    );
    assert!(
        other
            .runtime
            .record_agent_audit(other.user, &cat, &audit, now)
            .is_err()
    );
    let mut poll = AgentPoll {
        id: Uuid::new_v4(),
        ship,
        resource: a.resource,
        connector: a.receipt.connector,
        generation: a.receipt.generation,
        observed_at: now,
        signature: vec![],
    };
    poll.signature =
        arcum_domain::sign_connector(&first_key, &poll.signing_bytes().unwrap()).to_vec();
    runtime.verify_agent_poll(user, &cat, &poll, now).unwrap();
    assert!(
        runtime
            .verify_agent_poll(user, &cat, &poll, now + 121)
            .is_err()
    );
    let mut wrong = poll.clone();
    wrong.resource = b.resource;
    assert!(runtime.verify_agent_poll(user, &cat, &wrong, now).is_err());
    let mut other_ship = sample.clone();
    other_ship.ship = Uuid::new_v4();
    other_ship.signature =
        arcum_domain::sign_connector(&first_key, &other_ship.signing_bytes().unwrap()).to_vec();
    assert!(
        runtime
            .verify_server_observation(user, &cat, &other_ship, now)
            .is_err()
    );
    assert!(
        store
            .revoke_phase8_install(
                &ctx,
                a.resource,
                b.receipt.generation_id,
                Uuid::new_v4(),
                now
            )
            .is_err()
    );
    store
        .revoke_phase8_install(
            &ctx,
            a.resource,
            a.receipt.generation_id,
            Uuid::new_v4(),
            now,
        )
        .unwrap();
    assert!(
        runtime
            .verify_server_observation(user, &cat, &sample, now)
            .is_err()
    );
    audit.id = Uuid::new_v4();
    audit.signature =
        arcum_domain::sign_connector(&first_key, &audit.signing_bytes().unwrap()).to_vec();
    assert!(runtime.record_agent_audit(user, &cat, &audit, now).is_err());
    assert!(runtime.verify_agent_poll(user, &cat, &poll, now).is_err());
    assert!(store.phase8_install_receipt(first.clone(), now).is_err());
    let (inventory, _) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    assert_eq!(inventory.len(), 2);
    assert!(inventory.iter().any(|r| r.record.id == b.resource));
    println!(
        "PHASE8-LOCAL-DURABLE-BULK-PASS token100 cap, distinct identities, read-only ceilings, replay/expiry/excess/other Ship refused, revoked observation denied"
    );
}

#[test]
fn native_phase8_event_rollover() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("phase8-retention-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = 1_800_000_000;
    let Fixture {
        store,
        automation,
        ctx,
        ..
    } = fixture(&scratch.0.join("ship"), now);
    let mut oldest = None;
    for n in 0..100 {
        let e = automation
            .append_event(
                &ctx,
                "server.fixture",
                "synthetic retention",
                serde_json::json!({"n":n}),
                now,
            )
            .unwrap();
        if n == 0 {
            oldest = Some(e.id);
        }
    }
    assert_eq!(automation.list_events(&ctx, 100).unwrap().len(), 100);
    let key = arcum_domain::generate_connector_key();
    let token = store.issue_phase8_install(&ctx, 1, now + 600, now).unwrap();
    let mut q = InstallClaim {
        token,
        name: "retention-agent".into(),
        existing_resource: None,
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: key.verifying_key().to_bytes(),
        signature: vec![],
    };
    q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
    let receipt = store.redeem_phase8_install(q.clone(), now).unwrap();
    let events = automation.list_events(&ctx, 100).unwrap();
    assert_eq!(events.len(), 100);
    assert_eq!(events[0].id, q.request);
    assert!(!events.iter().any(|e| Some(e.id) == oldest));
    assert_eq!(store.phase8_install_receipt(q, now).unwrap(), receipt);
    assert_eq!(automation.list_events(&ctx, 100).unwrap(), events);
}
