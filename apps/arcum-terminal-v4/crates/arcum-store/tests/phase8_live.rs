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
    let view = store.phase8_identity_view(&ctx, a.resource, now).unwrap();
    assert!(view.active && view.read_only && !view.expired);
    assert_eq!(view.generation_id, a.receipt.generation_id);
    assert!(
        other
            .store
            .phase8_identity_view(&other.ctx, a.resource, now)
            .is_err()
    );
    let revoke_request = Uuid::new_v4();
    store
        .revoke_phase8_install(
            &ctx,
            a.resource,
            a.receipt.generation_id,
            revoke_request,
            now,
        )
        .unwrap();
    assert!(
        store
            .revoke_phase8_install(
                &ctx,
                a.resource,
                a.receipt.generation_id,
                revoke_request,
                now
            )
            .is_err()
    );
    let events = automation.list_events(&ctx, 100).unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].id, revoke_request);
    assert_eq!(events[0].topic, "server.enrollment_revoked");
    assert_eq!(events[0].payload_json["source"], "master_revocation");
    let revoked = store.phase8_identity_view(&ctx, a.resource, now).unwrap();
    assert!(!revoked.active);
    assert_eq!(revoked.generation_id, view.generation_id);
    assert!(
        store
            .phase8_identity_view(&ctx, b.resource, now + 31 * 86400)
            .unwrap()
            .expired
    );

    assert_eq!(
        events[0].payload_json["resource_id"],
        a.resource.to_string()
    );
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

#[test]
fn native_phase8_agent_receipt_does_not_close_job() {
    use arcum_domain::{
        common_authority::{ExecutionPolicy, Issuer, Target},
        execution_authority::{Lease, Mode},
        inventory::ResourceType,
        read_wire::{Receipt, ResultState, SignedReply},
        typed_read::{OperationKind, ReadRequest, ReadTool},
    };
    use arcum_store::ship_authority::{
        access::{GrantManager, GrantRequest, ShipAccessStore},
        leases::Phase,
        operating_policy::ShipPolicyStore,
        runtime_registry::{
            HostObservation, ReadQuery, RegistryGrant, RuntimeBinding, observation_bytes,
        },
    };
    let scratch = Scratch(std::env::temp_dir().join(format!("phase8-receipt-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let uid = Uuid::new_v4;
    let ship = uid();
    let user = uid();
    let connection =
        provision_local(&scratch.0.join("db-ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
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
            membership: uid(),
            visibility_grant: uid(),
            reason: uid(),
            now: now(),
            visibility_expires: now() + 3600,
        },
        true,
    )
    .unwrap();
    // An explicitly disposable test-only Ship uses the normal policy API.
    let go_mode = |mut route: RackRoute, mode| {
        let routes = RouteRegistry::validate(vec![route]).unwrap();
        let ctx = ShipAuthorityReader::open(&routes, route.scope, &connection)
            .unwrap()
            .memberships(route.scope)
            .unwrap()
            .select(user)
            .unwrap();
        let p = ShipPolicyStore::open(&routes, route.scope, &connection).unwrap();
        let (policy, fence) = p.load(&ctx).unwrap();
        assert_eq!(policy.mode, Mode::Locked);
        route.scope = p
            .set_mode(&ctx, fence, uid(), mode, uid(), true, now())
            .unwrap()
            .scope;
        route
    };
    let r = go_mode(r, Mode::Ready);
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    let ctx = ShipAuthorityReader::open(&routes, r.scope, &connection)
        .unwrap()
        .memberships(r.scope)
        .unwrap()
        .select(user)
        .unwrap();
    let access = ShipAccessStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let enroll = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let device = arcum_domain::generate_connector_key();
    let issuer_key = arcum_domain::generate_connector_key();
    let token = enroll
        .issue_phase8_install(&ctx, 1, now() + 600, now())
        .unwrap();
    let mut c = InstallClaim {
        token,
        name: "receipt-lab".into(),
        existing_resource: None,
        request: uid(),
        generation_id: uid(),
        connector: uid(),
        public_key: device.verifying_key().to_bytes(),
        signature: vec![],
    };
    c.signature = arcum_domain::sign_connector(&device, &c.signing_bytes().unwrap()).to_vec();
    let registered = enroll.redeem_phase8_install(c, now()).unwrap();
    let rid = registered.resource;
    let connector = registered.receipt.connector;
    let generation = registered.receipt.generation;
    let capability = Capability::FilesRead;
    let resource_type = ResourceType {
        id: "server".into(),
        version: 1,
    };
    let types = HashSet::from([resource_type.clone()]);
    let relations = HashSet::new();
    let tools = [ReadTool {
        id: uid(),
        resource_type,
        version: 1,
        adapter: uid(),
        adapter_version: 1,
        kind: OperationKind::DirectoryList,
        active: true,
    }];
    let issuers = [Issuer {
        id: uid(),
        ship,
        generation: 1,
        public_key: issuer_key.verifying_key().to_bytes(),
        expires: now() + 600,
        active: true,
    }];
    let cat = Catalog {
        types: &types,
        relations: &relations,
        tools: &tools,
        issuers: &issuers,
    };
    let (inventory, fence) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    let resource = inventory
        .into_iter()
        .find(|r| r.record.id == rid)
        .unwrap()
        .record;
    let host_identity = [35; 32];
    let registry_grant = RegistryGrant {
        id: uid(),
        ship,
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(rid),
        revision: 1,
        expires: now() + 600,
        active: true,
    };
    runtime
        .put_binding(
            &ctx,
            fence,
            &registry_grant,
            &cat,
            uid(),
            RuntimeBinding {
                id: uid(),
                ship,
                resource: rid,
                revision: 1,
                resource_revision: resource.revision,
                connector,
                generation,
                host_identity,
                issuer: issuers[0].clone(),
                active: true,
                policies: vec![ExecutionPolicy {
                    ship,
                    resource: rid,
                    capability,
                    revision: 1,
                    policy_revision: ctx.policy_revision(),
                    max_lease_seconds: 120,
                    concurrency_limit: 1,
                    maintenance_allowed: false,
                    active: true,
                }],
            },
            None,
            now(),
        )
        .unwrap();
    let manager = GrantManager {
        id: uid(),
        ship,
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![capability],
        expires: now() + 600,
        active: true,
    };
    let grant = access
        .issue_member_grant(
            &ctx,
            access.authority_fence(&ctx).unwrap(),
            &manager,
            &[resource],
            uid(),
            GrantRequest {
                id: uid(),
                user,
                target: Target::Resource(rid),
                capability,
                expires: now() + 480,
            },
            now(),
        )
        .unwrap();
    let operation = ReadRequest::DirectoryList {
        path: None,
        max_entries: 8,
    };
    let job = uid();
    let resolve = || {
        let t = now();
        let host = HostObservation {
            id: uid(),
            ship,
            resource: rid,
            connector,
            generation,
            host_identity,
            observed_at: t,
            expires: t + 120,
        };
        let sig = arcum_domain::sign_connector(&device, &observation_bytes(&host));
        runtime
            .resolve_operation(
                &ctx,
                &cat,
                &ReadQuery {
                    resource: rid,
                    tool: tools[0].id,
                    grant: grant.id,
                    job,
                    operation: &operation,
                    observation: &host,
                    observation_signature: &sig,
                    independent_host_identity: host_identity,
                    allocation: None,
                    now: t,
                },
            )
            .unwrap()
    };
    let (_, sig) = resolve()
        .admit_member_signed(&ctx, |current, issued_at| {
            let lease = Lease {
                binding: current.binding.clone(),
                nonce: uid(),
                issued_at,
                expires_at: current.valid_until.min(issued_at + 90),
            };
            let signature = arcum_domain::sign_connector(&issuer_key, &lease.signing_bytes());
            Ok::<_, arcum_store::StoreError>((lease, signature))
        })
        .unwrap();
    let d = resolve().claim_member(&ctx, uid(), &sig).unwrap();
    let ls = runtime.lease_store();
    let before = ls.inspect(&ctx, job, false).unwrap().0;
    assert_eq!(before.phase, Phase::DispatchClaimed);
    // Synthetic signed response to an actual durable dispatch; no remote
    // worker closure is simulated or asserted.
    let output = b"[]".to_vec();
    let receipt = Receipt::new(&d, ResultState::Succeeded, &output, now()).unwrap();
    let reply = SignedReply {
        receipt_signature: arcum_domain::sign_connector(&device, &receipt.signing_bytes()).to_vec(),
        outcome_signature: arcum_domain::sign_connector(&device, &receipt.outcome_signing_bytes())
            .to_vec(),
        receipt,
        output,
    };
    let mut forged = reply.clone();
    forged.outcome_signature[0] ^= 1;
    assert!(ls.record_agent_read_reply(&forged, now()).is_err());
    let mut changed = reply.clone();
    changed.output.push(b' ');
    assert!(ls.record_agent_read_reply(&changed, now()).is_err());
    ls.record_agent_read_reply(&reply, now()).unwrap();
    assert!(ls.record_agent_read_reply(&reply, now()).is_err());
    assert!(ls.confirm_read_reply(uid(), &reply, false, now()).is_err());
    assert_eq!(ls.inspect(&ctx, job, false).unwrap().0, before);
    enroll
        .revoke_phase8_install(&ctx, rid, registered.receipt.generation_id, uid(), now())
        .unwrap();
    assert!(ls.record_agent_read_reply(&reply, now()).is_err());
    println!("PHASE8-DURABLE-CLAIM-SIGNED-RECEIPT-NO-CLOSURE-PASS");
}

#[test]
#[ignore = "large disposable local durable cohort"]
fn native_phase8_full_100_device_cohort() {
    use arcum_domain::server::{AgentHeartbeat, DiskMetrics, Observation, ServerMetrics};
    let scratch = Scratch(std::env::temp_dir().join(format!("phase8-cohort-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = 1_800_000_000;
    let Fixture {
        ship,
        user,
        store,
        automation,
        runtime,
        ctx,
    } = fixture(&scratch.0.join("ship"), now);
    let token = store
        .issue_phase8_install(&ctx, 100, now + 600, now)
        .unwrap();
    let mut resources = HashSet::new();
    let mut connectors = HashSet::new();
    let mut keys = HashSet::new();
    let mut selected = Vec::new();
    for n in 0..101 {
        let key = arcum_domain::generate_connector_key();
        let mut q = InstallClaim {
            token: token.clone(),
            name: format!("cohort-{n:03}"),
            existing_resource: None,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            signature: vec![],
        };
        q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
        let result = store.redeem_phase8_install(q, now);
        if n == 100 {
            assert!(result.is_err());
            break;
        }
        let a = result.unwrap_or_else(|e| panic!("seat {} failed: {e:?}", n + 1));
        assert_eq!(a.ship, ship);
        assert!(a.receipt.ceiling.read_only);
        assert!(
            !a.receipt
                .ceiling
                .capabilities
                .contains(&Capability::FilesWrite)
        );
        assert!(resources.insert(a.resource));
        assert!(connectors.insert(a.receipt.connector));
        assert!(keys.insert(a.receipt.public_key));
        if n == 0 || n == 99 {
            selected.push((key, a));
        }
        if n % 10 == 9 {
            println!("cohort seats {} verified", n + 1);
        }
    }
    assert_eq!(resources.len(), 100);
    assert_eq!(automation.list_events(&ctx, 100).unwrap().len(), 100);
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
    let (inventory, _) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    assert_eq!(inventory.len(), 100);
    for (key, a) in &selected {
        for t in [now, now + 30] {
            let mut observation = Observation {
                ship,
                resource: a.resource,
                connector: a.receipt.connector,
                generation: a.receipt.generation,
                observed_at: t,
                kernel: "cohort".into(),
                architecture: "fixture".into(),
                metrics: ServerMetrics {
                    uptime_seconds: 42 + (t - now),
                    logical_cpu_count: 2,
                    memory_total_bytes: 100,
                    memory_available_bytes: 40,
                    cpu_total_ticks: 100,
                    cpu_idle_ticks: 50,
                    load_milli: [0; 3],
                },
                signature: vec![],
            };
            observation.signature =
                arcum_domain::sign_connector(key, &observation.signing_bytes().unwrap()).to_vec();
            let mut heartbeat = AgentHeartbeat {
                observation,
                disk: DiskMetrics {
                    total_bytes: 1000,
                    available_bytes: 200,
                },
                signature: vec![],
            };
            heartbeat.signature =
                arcum_domain::sign_connector(key, &heartbeat.signing_bytes().unwrap()).to_vec();
            runtime
                .verify_agent_heartbeat(user, &cat, &heartbeat, t)
                .unwrap();
            let mut changed = heartbeat.clone();
            changed.disk.available_bytes += 1;
            assert!(
                runtime
                    .verify_agent_heartbeat(user, &cat, &changed, t)
                    .is_err()
            );
            if a.resource == selected[1].1.resource && t == now + 30 {
                store
                    .revoke_phase8_install(
                        &ctx,
                        a.resource,
                        a.receipt.generation_id,
                        Uuid::new_v4(),
                        t,
                    )
                    .unwrap();
                assert!(
                    runtime
                        .verify_agent_heartbeat(user, &cat, &heartbeat, t)
                        .is_err()
                );
            }
        }
    }
    println!("PHASE8-FULL-100-DEVICE-COHORT-PASS");
}

#[test]
fn native_phase8_bound_renewal_preserves_identity() {
    let scratch = Scratch(std::env::temp_dir().join(format!("phase8-renewal-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = 1_800_000_000;
    let Fixture {
        ship,
        store,
        automation,
        ctx,
        ..
    } = fixture(&scratch.0.join("ship"), now);
    let key = arcum_domain::generate_connector_key();
    let wrong_key = arcum_domain::generate_connector_key();
    let mut initial = InstallClaim {
        token: store.issue_phase8_install(&ctx, 1, now + 600, now).unwrap(),
        name: "renewal-fixture".into(),
        existing_resource: None,
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: key.verifying_key().to_bytes(),
        signature: vec![],
    };
    initial.signature =
        arcum_domain::sign_connector(&key, &initial.signing_bytes().unwrap()).to_vec();
    let a = store.redeem_phase8_install(initial.clone(), now).unwrap();
    assert!(
        store
            .issue_install(&ctx, Some(a.resource), true, true, now + 600, now)
            .is_err()
    );
    let t = a.expires_at + 1;
    assert!(
        store
            .phase8_identity_view(&ctx, a.resource, t)
            .unwrap()
            .expired
    );
    let renewed_token = store
        .issue_phase8_renewal(&ctx, a.resource, a.receipt.generation_id, t + 600, t)
        .unwrap();
    let mut q = InstallClaim {
        token: renewed_token,
        name: "new-name-ignored".into(),
        existing_resource: Some(a.resource),
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: a.receipt.connector,
        public_key: a.receipt.public_key,
        signature: vec![],
    };
    q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
    let mut wrong = q.clone();
    wrong.public_key = wrong_key.verifying_key().to_bytes();
    wrong.signature =
        arcum_domain::sign_connector(&wrong_key, &wrong.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(wrong, t).is_err());
    let mut wrong = q.clone();
    wrong.existing_resource = None;
    wrong.signature = arcum_domain::sign_connector(&key, &wrong.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(wrong, t).is_err());
    let mut wrong = q.clone();
    wrong.generation_id = a.receipt.generation_id;
    wrong.signature = arcum_domain::sign_connector(&key, &wrong.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(wrong, t).is_err());
    let mut wrong = q.clone();
    wrong.token = store.issue_phase8_install(&ctx, 1, t + 600, t).unwrap();
    wrong.signature = arcum_domain::sign_connector(&key, &wrong.signing_bytes().unwrap()).to_vec();
    assert!(store.redeem_phase8_install(wrong, t).is_err());
    let b = store.redeem_phase8_install(q.clone(), t).unwrap();
    assert_eq!(a.ship, ship);
    assert_eq!(a.resource, b.resource);
    assert_eq!(a.receipt.connector, b.receipt.connector);
    assert_eq!(a.receipt.public_key, b.receipt.public_key);
    assert_eq!(a.receipt.generation + 1, b.receipt.generation);
    assert_ne!(a.receipt.generation_id, b.receipt.generation_id);
    assert_eq!(a.receipt.ceiling, b.receipt.ceiling);
    assert_eq!(b.expires_at, t + 30 * 86400);
    assert!(store.redeem_phase8_install(q.clone(), t).is_err());
    assert_eq!(store.phase8_install_receipt(q, t).unwrap(), b);
    assert!(store.phase8_install_receipt(initial, t).is_err());
    assert!(
        store
            .issue_phase8_renewal(&ctx, a.resource, a.receipt.generation_id, t + 600, t)
            .is_err()
    );
    assert!(
        store
            .revoke_phase8_install(&ctx, a.resource, a.receipt.generation_id, Uuid::new_v4(), t)
            .is_err()
    );
    assert_eq!(
        automation.list_events(&ctx, 100).unwrap()[0].topic,
        "server.enrollment_renewed"
    );
    store
        .revoke_phase8_install(&ctx, b.resource, b.receipt.generation_id, Uuid::new_v4(), t)
        .unwrap();
    assert!(
        store
            .issue_phase8_renewal(&ctx, b.resource, b.receipt.generation_id, t + 600, t)
            .is_err()
    );
    let events = automation.list_events(&ctx, 100).unwrap();
    assert_eq!(events.len(), 3);
    println!("PHASE8-EXACT-BOUND-RENEWAL-PASS");
}

#[test]
fn native_phase8_agent_audit_retention_and_replay_floor() {
    use arcum_domain::server::{AGENT_EVIDENCE_FRESH_SECONDS, AgentAuditEvent, AgentEventKind};
    use arcum_store::{StoreError, ship_authority::runtime_registry::AGENT_AUDIT_RETENTION};
    let scratch =
        Scratch(std::env::temp_dir().join(format!("phase8-audit-bounds-{}", Uuid::new_v4())));
    fs::create_dir(&scratch.0).unwrap();
    let now = 1_800_000_000;
    let f = fixture(&scratch.0.join("primary"), now);
    let key = arcum_domain::generate_connector_key();
    let mut q = InstallClaim {
        token: f
            .store
            .issue_phase8_install(&f.ctx, 1, now + 600, now)
            .unwrap(),
        name: "audit-bound-disposable".into(),
        existing_resource: None,
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: key.verifying_key().to_bytes(),
        signature: vec![],
    };
    q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
    let receipt = f.store.redeem_phase8_install(q, now).unwrap();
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
    let event = |at| {
        let mut e = AgentAuditEvent {
            id: Uuid::new_v4(),
            ship: f.ship,
            resource: receipt.resource,
            connector: receipt.receipt.connector,
            generation: receipt.receipt.generation,
            observed_at: at,
            kind: AgentEventKind::Audit,
            code: "agent.fixture".into(),
            detail_digest: None,
            signature: vec![],
        };
        e.signature = arcum_domain::sign_connector(&key, &e.signing_bytes().unwrap()).to_vec();
        e
    };
    let first = event(now);
    f.runtime
        .record_agent_audit(f.user, &cat, &first, now)
        .unwrap();
    for _ in 1..AGENT_AUDIT_RETENTION {
        f.runtime
            .record_agent_audit(f.user, &cat, &event(now), now)
            .unwrap();
    }
    assert_eq!(
        f.runtime.list_agent_audit(&f.ctx).unwrap().len(),
        AGENT_AUDIT_RETENTION
    );
    assert!(matches!(
        f.runtime.record_agent_audit(f.user, &cat, &first, now),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        f.runtime
            .record_agent_audit(f.user, &cat, &event(now + 1), now + 1),
        Err(StoreError::Limit)
    ));
    let later = now + AGENT_EVIDENCE_FRESH_SECONDS + 1;
    let fresh = event(later);
    f.runtime
        .record_agent_audit(f.user, &cat, &fresh, later)
        .unwrap();
    let list = f.runtime.list_agent_audit(&f.ctx).unwrap();
    assert_eq!(list.len(), AGENT_AUDIT_RETENTION);
    assert_eq!(list[0].id, fresh.id);
    assert!(!list.iter().any(|e| e.id == first.id));
    assert!(matches!(
        f.runtime.record_agent_audit(f.user, &cat, &first, later),
        Err(StoreError::Denied)
    ));
    // An old signed observation cannot reenter even if the observed wall
    // clock falls back inside its original freshness interval.
    assert!(matches!(
        f.runtime.record_agent_audit(f.user, &cat, &first, now),
        Err(StoreError::Denied)
    ));
    println!("PHASE8-AGENT-AUDIT-BOUNDED-REPLAY-FLOOR-PASS");
}
