//! Disposable loopback integration fixture only. Never use as a production launcher.
#[allow(dead_code)]
#[path = "../../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/provision.rs"]
mod provision;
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
    gateway::{Call, Denial, Destination, Principal},
};
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
};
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
impl AmfEffectBoundary for Host {
    fn authorize_effect(
        &self,
        _: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        effect: AmfEffect,
        _: u64,
    ) -> Result<(), AmfEffectDenial> {
        if effect != AmfEffect::Read
            || scope.service != "inventory"
            || scope.operation != "tools/call:lookup"
        {
            return Err(AmfEffectDenial::Denied);
        }
        Ok(())
    }
}
impl Destination for Host {
    fn execute(&self, _: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        Ok(c.payload.to_vec())
    }
}

#[tokio::main]
async fn main() {
    let dir = std::env::current_dir().unwrap().join("state");
    assert!(!dir.exists());
    let ids = provision::provision(
        &dir,
        "https://127.0.0.1:39444",
        "https://127.0.0.1:39445",
        "127.0.0.1:18792",
        "127.0.0.1:18793",
    )
    .unwrap();
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 45;
    let p = Principal {
        tenant: "tenant-a".into(),
        router: "router-a".into(),
        ship: ids.ship.to_string(),
        pilot: ids.master.to_string(),
        expires,
    };
    let grant = InvocationScope {
        tenant: id(&p.tenant),
        caller: id(&p.caller().unwrap()),
        service: id("inventory"),
        operation: Identifier::parse_operation("tools/call:lookup").unwrap(),
        argument_digest: amf_contracts::sha256_digest(b"{}"),
        expires_at_unix: expires,
        nonce: [9; 16],
        policy_revision: 7,
    };
    let factory = zero_horizon_amf_upstream::terminal_factory(
        Arc::new(fixture(7, grant)),
        p.tenant,
        p.router,
        p.ship,
        Some(Arc::new(Host)),
    );
    std::fs::write(dir.join("expires"), expires.to_string()).unwrap();
    arcum_control::native_runtime::serve_native_with_amf(
        &dir.join("bridge.json"),
        None,
        None,
        Box::new(move |resolver| {
            arcum_control::native_bridge::legacy_amf_upstream(factory(resolver))
        }),
    )
    .await
    .unwrap();
}
