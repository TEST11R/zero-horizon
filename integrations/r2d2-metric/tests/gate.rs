use amf_contracts::{Identifier, InvocationScope, sha256_digest};
use amf_core::{
    ServiceRecord,
    durable::DurableCatalogue,
    durable_services::DurableServiceRegistry,
    services::{ServiceKind, ServiceSpec},
};
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Identity, Principal, Session},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
};
use r2d2_bridge::HBridge;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use zero_horizon_r2d2_metric::*;

const DATA: &[u8] = br#"{"samples":[1,10,4]}"#;
struct Host {
    owner: Principal,
    allow: AtomicBool,
    valid: AtomicBool,
}
impl Identity for Host {
    fn resolve(&self, pin: &[u8; 32], _: u64) -> Option<Principal> {
        (*pin == [1; 32] && self.valid.load(SeqCst)).then(|| self.owner.clone())
    }
}
impl AmfEffectBoundary for Host {
    fn authorize_effect(
        &self,
        _: &AmfCataloguePin,
        s: &CanonicalInvocationScope,
        e: AmfEffect,
        _: u64,
    ) -> Result<(), AmfEffectDenial> {
        if self.allow.load(SeqCst)
            && e == AmfEffect::Write
            && s.caller == self.owner.caller().unwrap()
            && s.operation == OPERATION
            && s.tenant == "tenant-a"
            && s.service == SERVICE
        {
            Ok(())
        } else {
            Err(AmfEffectDenial::Denied)
        }
    }
}
#[cfg(feature = "legacy-fixture")]
struct Lab {
    provider: Provider,
    host: Arc<Host>,
    bridge: Arc<Mutex<HBridge>>,
    id: String,
    expires: u64,
}
fn id(s: &str) -> Identifier {
    Identifier::parse(s).unwrap()
}
#[cfg(feature = "legacy-fixture")]
fn lab(metadata: String) -> Lab {
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 45;
    let owner = Principal {
        tenant: "tenant-a".into(),
        router: "router-a".into(),
        ship: "ship-a".into(),
        pilot: "pilot-a".into(),
        expires,
    };
    let host = Arc::new(Host {
        owner: owner.clone(),
        allow: AtomicBool::new(true),
        valid: AtomicBool::new(true),
    });
    let store: Arc<dyn amf_storage::KvStore> = Arc::new(amf_storage::MemoryKvStore::default());
    let reg = DurableServiceRegistry::from_store(store.clone());
    let cat = DurableCatalogue::from_store(store);
    reg.register(
        &ServiceSpec {
            service_id: id(SERVICE),
            kind: ServiceKind::Custom,
            tenant_id: id(&owner.tenant),
            app_router_id: id(&owner.router),
            operations: vec![OPERATION.into()],
            write_operations: vec![OPERATION.into()],
            max_payload_bytes: 1024,
            max_result_bytes: 1024,
        },
        7,
    )
    .unwrap();
    cat.publish_metadata(&ServiceRecord {
        tenant: id(&owner.tenant),
        service: id(SERVICE),
        provider: id("ai.r2d2"),
        revision: 7,
        metadata_digest: metadata,
    })
    .unwrap();
    let guard = mh_amf::LaboratoryGuard::memory();
    guard
        .insert(&mh_amf::grant_for(InvocationScope {
            tenant: id(&owner.tenant),
            caller: id(&owner.caller().unwrap()),
            service: id(SERVICE),
            operation: Identifier::parse_operation(OPERATION).unwrap(),
            argument_digest: sha256_digest(DATA),
            expires_at_unix: expires,
            nonce: [2; 16],
            policy_revision: 7,
        }))
        .unwrap();
    let port = Arc::new(SsdbCanonicalAmfPort::from_parts(guard, reg, cat));
    let mut b = HBridge::new(b"disposable-governed-mean");
    b.register_worker(Box::new(r2d2_fabric::MetricCalcDroid::new(
        "meter", "node", 1,
    )));
    let g = b
        .issue_grant(&[r2d2_core::WorkerCapability::new("metric.calc")], 30)
        .unwrap();
    let id = g.id.clone();
    let bridge = Arc::new(Mutex::new(b));
    let provider =
        Provider::bind(port, host.clone(), owner, host.clone(), bridge.clone(), g).unwrap();
    Lab {
        provider,
        host,
        bridge,
        id,
        expires,
    }
}
fn session() -> Session<'static> {
    Session {
        pin: &[1; 32],
        ship: "ship-a",
        pilot: "pilot-a",
    }
}
#[cfg(feature = "legacy-fixture")]
#[test]
fn exact_request_and_replay() {
    let mut l = lab(metadata_digest());
    for data in [
        br#"{"samples":[]}"#.as_slice(),
        br#"{"samples":[1],"grant":"x"}"#,
        br#"{"samples":[2147483648]}"#,
        br#"{"samples":[9]}"#,
    ] {
        assert!(
            l.provider
                .invoke(&session(), data, [2; 16], l.expires)
                .is_err()
        );
    }
    assert!(
        l.provider
            .invoke(
                &Session {
                    pilot: "other",
                    ..session()
                },
                DATA,
                [2; 16],
                l.expires
            )
            .is_err()
    );
    assert!(
        l.provider
            .invoke(&session(), DATA, [3; 16], l.expires)
            .is_err()
    );
    assert_eq!(l.bridge.lock().unwrap().fabric().total_executions(), 0);
    let answer = l
        .provider
        .invoke(&session(), DATA, [2; 16], l.expires)
        .unwrap();
    assert_eq!((answer.mean, answer.sample_count), (5, 3));
    assert_eq!(
        answer.audit_head,
        l.bridge.lock().unwrap().governance().ledger().head_hash()
    );
    assert!(
        l.provider
            .invoke(&session(), DATA, [2; 16], l.expires)
            .is_err()
    );
    assert_eq!(l.bridge.lock().unwrap().fabric().total_executions(), 1);
}
#[cfg(feature = "legacy-fixture")]
#[test]
fn independent_vetoes() {
    for veto in ["metadata", "r2d2", "expiry", "effect", "identity"] {
        let mut l = lab(if veto == "metadata" {
            "a".repeat(64)
        } else {
            metadata_digest()
        });
        match veto {
            "r2d2" => l.bridge.lock().unwrap().revoke_grant(&l.id),
            "expiry" => l.bridge.lock().unwrap().advance(30),
            "effect" => l.host.allow.store(false, SeqCst),
            "identity" => l.host.valid.store(false, SeqCst),
            _ => (),
        }
        assert!(
            l.provider
                .invoke(&session(), DATA, [2; 16], l.expires)
                .is_err(),
            "{veto}"
        );
        assert_eq!(l.bridge.lock().unwrap().fabric().total_executions(), 0);
    }
}

fn signed_single_node(connection: &std::path::Path) {
    let store: Arc<dyn amf_storage::KvStore> =
        Arc::new(amf_storage::SsdbKvStore::open_table(connection, "r2d2-lab").unwrap());
    use ed25519_dalek::{Signer, SigningKey};
    use mini_horizon_canonical_runtime::{
        connector_custody::connector_record_key,
        gateway::{Call, Node, Observation},
        publisher_trust::{PublisherAuthorization, publisher_record_key},
    };
    use mini_horizon_v2::amf_adapter::connector::{
        ConnectorFamily, ConnectorManifest, SignedConnector,
    };
    use mini_horizon_v2::contracts::{PublisherId, PublisherKeyId, TenantId};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expires = now + 45;
    let owner = Principal {
        tenant: "tenant-a".into(),
        router: "router-a".into(),
        ship: "ship-a".into(),
        pilot: "pilot-a".into(),
        expires,
    };
    let host = Arc::new(Host {
        owner: owner.clone(),
        allow: AtomicBool::new(true),
        valid: AtomicBool::new(true),
    });
    let manifest = ConnectorManifest {
        format: 1,
        family: ConnectorFamily::AiProvider,
        publisher: PublisherId::new("lab.r2d2").unwrap(),
        key: PublisherKeyId::new("lab.r2d2-key").unwrap(),
        tenant: TenantId::new("tenant-a").unwrap(),
        app_router: "router-a".into(),
        service_id: SERVICE.into(),
        provider_id: "ai.r2d2".into(),
        revision: 7,
        generation: 7,
        policy_revision: 7,
        issued_at_unix: now - 1,
        expires_at_unix: now + 120,
        max_payload_bytes: 1024,
        max_result_bytes: 1024,
        operations: [(OPERATION.into(), AmfEffect::Write)].into(),
    };
    let signer = SigningKey::from_bytes(&[23; 32]);
    let owner_signer = SigningKey::from_bytes(&[24; 32]);
    let signed = SignedConnector {
        signature: signer.sign(&manifest.signing_bytes().unwrap()).to_bytes(),
        manifest: manifest.clone(),
    };
    let reg = DurableServiceRegistry::from_store(store.clone());
    reg.register(
        &ServiceSpec {
            service_id: id(SERVICE),
            kind: ServiceKind::Custom,
            tenant_id: id("tenant-a"),
            app_router_id: id("router-a"),
            operations: vec![OPERATION.into()],
            write_operations: vec![OPERATION.into()],
            max_payload_bytes: 1024,
            max_result_bytes: 1024,
        },
        7,
    )
    .unwrap();
    DurableCatalogue::from_store(store.clone())
        .publish_metadata(&ServiceRecord {
            tenant: id("tenant-a"),
            service: id(SERVICE),
            provider: id("ai.r2d2"),
            revision: 7,
            metadata_digest: manifest.metadata_digest().unwrap(),
        })
        .unwrap();
    store
        .compare_put(
            &connector_record_key("tenant-a", "router-a", SERVICE).unwrap(),
            None,
            &signed.encode().unwrap(),
        )
        .unwrap();
    let authorization = PublisherAuthorization::for_manifest(
        &manifest,
        signer.verifying_key().to_bytes(),
        now - 1,
        now + 120,
    )
    .unwrap();
    let auth_bytes =
        authorization.encode(owner_signer.sign(&authorization.signing_bytes()).to_bytes());
    let auth_key = publisher_record_key(&manifest).unwrap();
    store.compare_put(&auth_key, None, &auth_bytes).unwrap();
    let guard = mh_amf::LaboratoryGuard::from_store(store.clone());
    let grant_for = |nonce| {
        mh_amf::grant_for(InvocationScope {
            tenant: id("tenant-a"),
            caller: id(&owner.caller().unwrap()),
            service: id(SERVICE),
            operation: Identifier::parse_operation(OPERATION).unwrap(),
            argument_digest: sha256_digest(DATA),
            expires_at_unix: expires,
            nonce: [nonce; 16],
            policy_revision: 7,
        })
    };
    guard.insert(&grant_for(2)).unwrap();
    guard.insert(&grant_for(3)).unwrap();
    let port = Arc::new(SsdbCanonicalAmfPort::open(connection, "r2d2-lab").unwrap());
    let mut adapter = port.build_adapter(60);
    let pin = port
        .refresh_catalogue(&mut adapter, "tenant-a", "router-a", 7, now, 60)
        .unwrap();
    let services = adapter.discover("tenant-a", "router-a", now).unwrap();
    let mut b = HBridge::new(b"synthetic-signed-r2d2-destination");
    b.register_worker(Box::new(r2d2_fabric::MetricCalcDroid::new(
        "meter", "node", 1,
    )));
    let grant = b
        .issue_grant(&[r2d2_core::WorkerCapability::new(OPERATION)], 60)
        .unwrap();
    let grant_id = grant.id.clone();
    let bridge = Arc::new(Mutex::new(b));
    let mut wrong = manifest.clone();
    wrong.provider_id = "wrong-provider".into();
    assert!(
        MetricDestination::bind_signed(SignedMetricBinding {
            owner: owner.clone(),
            session_pin: [1; 32],
            identity: host.clone(),
            policy: host.clone(),
            bridge: bridge.clone(),
            grant: grant.clone(),
            manifest: wrong,
            catalogue: Observation {
                pin: pin.clone(),
                services: services.clone()
            }
        })
        .is_err()
    );
    let target = MetricDestination::bind_signed(SignedMetricBinding {
        owner: owner.clone(),
        session_pin: [1; 32],
        identity: host.clone(),
        policy: host.clone(),
        bridge: bridge.clone(),
        grant,
        manifest,
        catalogue: Observation {
            pin: pin.clone(),
            services,
        },
    })
    .unwrap();
    let trust = port
        .publisher_trust(owner_signer.verifying_key().to_bytes())
        .unwrap();
    let custody = port.connector_catalogue(trust).unwrap();
    // The provider supplies a destination, not a second Node. Only this
    // existing canonical Node verifies identity/manifest/Guard and dispatches.
    let mut node = Node::new_signed(
        port,
        "tenant-a".into(),
        "router-a".into(),
        Some(host.clone()),
        Some(target),
        custody,
    );
    let before = node.observe(&session()).unwrap().pin;
    let call = Call {
        pin: &before,
        service: SERVICE,
        operation: OPERATION,
        payload: DATA,
        expires,
        nonce: [2; 16],
    };
    let bytes = node.dispatch(&session(), &call).unwrap();
    let answer: Answer = serde_json::from_slice(&bytes).unwrap();
    assert_eq!((answer.mean, answer.sample_count), (5, 3));
    assert_eq!(
        answer.audit_head,
        bridge.lock().unwrap().governance().ledger().head_hash()
    );
    assert_eq!(
        node.revalidate_effect_result(&session(), &before, SERVICE, expires)
            .unwrap()
            .digest,
        before.digest
    );
    assert!(node.dispatch(&session(), &call).is_err());
    bridge.lock().unwrap().revoke_grant(&grant_id);
    assert!(
        node.dispatch(
            &session(),
            &Call {
                nonce: [3; 16],
                ..call
            }
        )
        .is_err()
    );
    assert_eq!(bridge.lock().unwrap().fabric().total_executions(), 1);
    store.compare_delete(&auth_key, &auth_bytes).unwrap();
    assert!(node.observe(&session()).is_err());
}
#[test]
#[ignore = "requires a disposable native SSDB fixture with dedicated R2D2 table"]
fn native_bound_r2d2_destination_uses_one_existing_signed_node() {
    let root = std::path::PathBuf::from(std::env::var_os("R2D2_NATIVE_LAB_ROOT").unwrap())
        .canonicalize()
        .unwrap();
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("r2d2-native.")
    );
    assert_eq!(
        std::fs::read_to_string(root.join("fixture-marker")).unwrap(),
        "R2D2_NATIVE_V1\n"
    );
    let connection = std::path::PathBuf::from(std::env::var_os("R2D2_NATIVE_CONNECTION").unwrap())
        .canonicalize()
        .unwrap();
    assert!(connection.starts_with(root.join("db")));
    signed_single_node(&connection);
}
