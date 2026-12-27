use amf_contracts::{Identifier, InvocationScope};
use amf_core::{
    ServiceRecord,
    durable::DurableCatalogue,
    durable_services::DurableServiceRegistry,
    services::{ServiceKind, ServiceSpec},
};
use amf_storage::MemoryKvStore;
use mh_amf::LaboratoryGuard;
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    gateway::{Call, Denial, Destination, Identity, Node, Principal},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
};
use serde_json::json;
use std::sync::Arc;
fn id(value: &str) -> Identifier {
    Identifier::parse(value).unwrap()
}

fn fixture(revision: u64, grant: InvocationScope) -> SsdbCanonicalAmfPort {
    let store: Arc<dyn amf_storage::KvStore> = Arc::new(MemoryKvStore::default());
    let services = DurableServiceRegistry::from_store(Arc::clone(&store));
    let catalogue = DurableCatalogue::from_store(store);
    let spec = ServiceSpec {
        service_id: id("inventory"),
        kind: ServiceKind::Mcp,
        tenant_id: id("tenant-a"),
        app_router_id: id("router-a"),
        operations: vec!["tools/call:lookup".into(), "tools/call:update".into()],
        write_operations: vec!["tools/call:update".into()],
        max_payload_bytes: 4096,
        max_result_bytes: 8192,
    };
    services.register(&spec, revision).unwrap();
    catalogue
        .publish_metadata(&ServiceRecord {
            tenant: id("tenant-a"),
            service: id("inventory"),
            provider: id("ssdb-grid"),
            revision,
            metadata_digest: "a".repeat(64),
        })
        .unwrap();
    let guard = LaboratoryGuard::memory();
    guard.insert(&mh_amf::grant_for(grant)).unwrap();
    SsdbCanonicalAmfPort::from_parts(guard, services, catalogue)
}

struct Host;
impl Identity for Host {
    fn resolve(&self, pin: &[u8; 32], _: u64) -> Option<Principal> {
        (*pin == [1; 32]).then(|| Principal {
            tenant: "tenant-a".into(),
            router: "router-a".into(),
            ship: "a".into(),
            pilot: "b".into(),
            expires: 4_000_000_000,
        })
    }
}
impl AmfEffectBoundary for Host {
    fn authorize_effect(
        &self,
        _: &AmfCataloguePin,
        _: &CanonicalInvocationScope,
        _: AmfEffect,
        _: u64,
    ) -> Result<(), AmfEffectDenial> {
        Ok(())
    }
}
impl Destination for Host {
    fn execute(&self, _: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        Ok(c.payload.to_vec())
    }
}
#[test]
fn upstream_to_pinned_guard_and_back() {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 45;
    let grant = InvocationScope {
        tenant: id("tenant-a"),
        caller: id(&Host.resolve(&[1; 32], 0).unwrap().caller().unwrap()),
        service: id("inventory"),
        operation: Identifier::parse_operation("tools/call:lookup").unwrap(),
        argument_digest: amf_contracts::sha256_digest(b"{}"),
        expires_at_unix: expires,
        nonce: [9; 16],
        policy_revision: 7,
    };
    let n = Node::new(
        Arc::new(fixture(7, grant)),
        "tenant-a".into(),
        "router-a".into(),
        Some(Arc::new(Host)),
        Some(Arc::new(Host)),
    );
    let hook = zero_horizon_amf_upstream::upstream(n);
    let run = |ship: &str, method: &str, params| hook(&[1; 32], ship, "b", expires, method, params);
    assert!(run("x", "amf/status", json!({})).is_none());
    let status = run("a", "amf/status", json!({})).unwrap();
    assert_eq!(status["revision"], 7);
    assert_eq!(status["anp_ready"], false);
    let call = json!({"service":"inventory","operation":"tools/call:lookup","payload":[123,125],
                    "revision":7,"digest":status["digest"],"nonce":vec![9u8;16],"expires":expires});
    assert_eq!(
        run("a", "amf/call", call.clone()).unwrap()["payload"],
        json!([123, 125])
    );
    assert!(run("a", "amf/call", call).is_none());
}

#[test]
fn reopened_host_factory_does_not_reissue_authority() {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 45;
    let principal = Host.resolve(&[1; 32], 0).unwrap();
    let grant = InvocationScope {
        tenant: id("tenant-a"),
        caller: id(&principal.caller().unwrap()),
        service: id("inventory"),
        operation: Identifier::parse_operation("tools/call:lookup").unwrap(),
        argument_digest: amf_contracts::sha256_digest(b"{}"),
        expires_at_unix: expires,
        nonce: [11; 16],
        policy_revision: 7,
    };
    // Keep the same canonical store. Rebuilding the host factory must not
    // manufacture another Guard grant or revive a consumed nonce.
    let port = Arc::new(fixture(7, grant));
    let resolver: zero_horizon_amf_upstream::SessionResolver =
        Arc::new(move |pin| (*pin == [1; 32]).then(|| ("a".into(), "b".into(), expires)));
    let factory = |destination: Option<Arc<dyn Destination>>| {
        zero_horizon_amf_upstream::terminal_factory(
            port.clone(),
            "tenant-a".into(),
            "router-a".into(),
            "a".into(),
            destination,
        )(resolver.clone())
    };
    let hook = factory(Some(Arc::new(Host)));
    let status = hook(&[1; 32], "a", "b", expires, "amf/status", json!({})).unwrap();
    let call = json!({"service":"inventory","operation":"tools/call:lookup",
        "payload":[123,125], "revision":7, "digest":status["digest"],
        "nonce":vec![11u8;16],"expires":expires});
    assert_eq!(
        hook(&[1; 32], "a", "b", expires, "amf/call", call.clone()).unwrap()["payload"],
        json!([123, 125])
    );
    drop(hook);
    let reopened = factory(Some(Arc::new(Host)));
    assert_eq!(
        reopened(&[1; 32], "a", "b", expires, "amf/status", json!({})).unwrap()["digest"],
        status["digest"]
    );
    assert!(reopened(&[1; 32], "a", "b", expires, "amf/call", call.clone()).is_none());
    drop(reopened);
    let discovery_only = factory(None);
    assert!(discovery_only(&[1; 32], "a", "b", expires, "amf/status", json!({})).is_some());
    assert!(discovery_only(&[1; 32], "a", "b", expires, "amf/call", call).is_none());
    assert!(discovery_only(&[2; 32], "a", "b", expires, "amf/status", json!({})).is_none());
}
