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
