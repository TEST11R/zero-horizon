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
    fixture_metadata(revision, grant, "a".repeat(64))
}
fn fixture_metadata(
    revision: u64,
    grant: InvocationScope,
    metadata_digest: String,
) -> SsdbCanonicalAmfPort {
    let infer = grant.operation.as_str() == "ai.infer";
    let service = grant.service.clone();
    let store: Arc<dyn amf_storage::KvStore> = Arc::new(MemoryKvStore::default());
    let services = DurableServiceRegistry::from_store(Arc::clone(&store));
    let catalogue = DurableCatalogue::from_store(store);
    let spec = ServiceSpec {
        service_id: service.clone(),
        kind: if infer {
            ServiceKind::Custom
        } else {
            ServiceKind::Mcp
        },
        tenant_id: id("tenant-a"),
        app_router_id: id("router-a"),
        operations: if infer {
            vec!["ai.infer".into()]
        } else {
            vec!["tools/call:lookup".into(), "tools/call:update".into()]
        },
        write_operations: if infer {
            vec!["ai.infer".into()]
        } else {
            vec!["tools/call:update".into()]
        },
        max_payload_bytes: 4096,
        max_result_bytes: 8192,
    };
    services.register(&spec, revision).unwrap();
    catalogue
        .publish_metadata(&ServiceRecord {
            tenant: id("tenant-a"),
            service,
            provider: id(if infer { "ai.local-llm" } else { "ssdb-grid" }),
            revision,
            metadata_digest,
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

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
struct Fixture {
    mode: &'static str,
    active: Arc<AtomicBool>,
    called: AtomicBool,
}
impl AmfEffectBoundary for Fixture {
    fn authorize_effect(
        &self,
        _: &AmfCataloguePin,
        _: &CanonicalInvocationScope,
        e: AmfEffect,
        _: u64,
    ) -> Result<(), AmfEffectDenial> {
        if self.mode == "deny" || e != AmfEffect::Write {
            Err(AmfEffectDenial::Denied)
        } else {
            Ok(())
        }
    }
}
impl Destination for Fixture {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        assert!(!self.called.swap(true, SeqCst));
        let mut out = json!({"nonce":c.nonce,"caller":p.caller()?,"request_digest":amf_contracts::sha256_digest(c.payload),"metadata_digest":"a".repeat(64),"text":"fixture","tokens":2});
        match self.mode {
            "revoke" => self.active.store(false, SeqCst),
            "oversize" => out["text"] = json!("x".repeat(8193)),
            "tokens" => out["tokens"] = json!(3),
            "nonce" => out["nonce"] = json!([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            "ok" => (),
            other => out[other] = json!("unexpected"),
        }
        Ok(out.to_string().into_bytes())
    }
}

#[test]
fn authenticated_inference_release() {
    for mode in [
        "ok",
        "deny",
        "revoke",
        "caller",
        "nonce",
        "request_digest",
        "metadata_digest",
        "tokens",
        "oversize",
        "tools",
    ] {
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 45;
        let payload = br#"{"prompt":"hi","max_tokens":2}"#;
        let grant = InvocationScope {
            tenant: id("tenant-a"),
            caller: id(&Host.resolve(&[1; 32], 0).unwrap().caller().unwrap()),
            service: id("ai.local-inference"),
            operation: Identifier::parse_operation("ai.infer").unwrap(),
            argument_digest: amf_contracts::sha256_digest(payload),
            expires_at_unix: expires,
            nonce: [3; 16],
            policy_revision: 7,
        };
        let active = Arc::new(AtomicBool::new(true));
        let dest = Arc::new(Fixture {
            mode,
            active: active.clone(),
            called: AtomicBool::new(false),
        });
        let hook = zero_horizon_amf_upstream::terminal_factory(
            Arc::new(fixture(7, grant)),
            "tenant-a".into(),
            "router-a".into(),
            "a".into(),
            Some(dest.clone()),
        )(Arc::new(move |pin| {
            (*pin == [1; 32] && active.load(SeqCst)).then(|| ("a".into(), "b".into(), expires))
        }));
        let status = hook(&[1; 32], "a", "b", expires, "amf/status", json!({})).unwrap();
        let req = json!({"service":"ai.local-inference","operation":"ai.infer","payload":payload.to_vec(),"nonce":vec![3u8;16],"revision":7,"digest":status["digest"],"expires":expires});
        for (ship, pilot) in [("x", "b"), ("a", "x")] {
            assert!(hook(&[1; 32], ship, pilot, expires, "amf/call", req.clone()).is_none());
        }
        assert!(!dest.called.load(SeqCst));
        let out = hook(&[1; 32], "a", "b", expires, "amf/call", req.clone());
        assert_eq!(out.is_some(), mode == "ok", "{mode}");
        assert_eq!(dest.called.load(SeqCst), mode != "deny");
        assert!(hook(&[1; 32], "a", "b", expires, "amf/call", req).is_none());
    }
}
#[test]
fn bounded_input() {
    use zero_horizon_amf_upstream::InferRequest;
    assert!(InferRequest::decode(br#"["hi",1]"#).is_none());
    for bad in [
        json!({"prompt":" ","max_tokens":1}),
        json!({"prompt":"x","max_tokens":129}),
        json!({"prompt":"x","max_tokens":0}),
        json!({"prompt":"x","max_tokens":1,"pilot":"b"}),
        json!({"prompt":"é".repeat(1025),"max_tokens":1}),
    ] {
        assert!(InferRequest::decode(bad.to_string().as_bytes()).is_none());
    }
}

const PROMPT: &[u8] = br#"{"prompt":"Once upon a time","max_tokens":12}"#;
struct CpuLab {
    binary: String,
    model: String,
    binary_hash: String,
    model_hash: String,
    metadata: String,
    expires: u64,
    receipt: std::sync::Mutex<Option<zero_workload::ExecutionReceipt>>,
}
impl AmfEffectBoundary for CpuLab {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        s: &CanonicalInvocationScope,
        e: AmfEffect,
        now: u64,
    ) -> Result<(), AmfEffectDenial> {
        if pin.tenant == "tenant-a"
            && pin.app_router == "router-a"
            && s.tenant == pin.tenant
            && s.caller == Host.resolve(&[1; 32], 0).unwrap().caller().unwrap()
            && s.service == "ai.local-inference"
            && s.operation == "ai.infer"
            && s.argument_digest == amf_contracts::sha256_digest(PROMPT)
            && s.nonce == [5; 16]
            && s.expires_at_unix == self.expires
            && now < self.expires
            && s.policy_revision == 7
            && e == AmfEffect::Write
        {
            Ok(())
        } else {
            Err(AmfEffectDenial::Denied)
        }
    }
}
impl Destination for CpuLab {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        use zero_workload::*;
        let input = zero_horizon_amf_upstream::InferRequest::decode(c.payload)
            .ok_or(Denial::Destination)?;
        let mut receipt = self.receipt.lock().map_err(|_| Denial::Destination)?;
        if receipt.is_some()
            || c.payload != PROMPT
            || c.nonce != [5; 16]
            || c.expires != self.expires
            || input.max_tokens != 12
            || input.prompt != "Once upon a time"
        {
            return Err(Denial::Destination);
        }
        let deadline = (std::time::UNIX_EPOCH + std::time::Duration::from_secs(c.expires))
            .duration_since(std::time::SystemTime::now())
            .map_err(|_| Denial::Stale)?;
        let request = SpawnRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            required_profile: SecurityRequirement::HostManaged,
            binding: WorkloadBinding {
                tenant: p.tenant.clone(),
                app: "lab".into(),
                publisher: "lab".into(),
                manifest_id: self.metadata.clone(),
                manifest_version: "1".into(),
                provider: "ai.local-llm".into(),
                capability: "ai.local-inference".into(),
                policy_generation: 7,
                task_attempt: 1,
            },
            executable: self.binary.clone(),
            args: vec![],
            env: Default::default(),
            deadline,
            resources: ResourceCeilings {
                memory_bytes: 2 << 30,
                ..Default::default()
            },
            effect: EffectClass::NonIdempotent,
        };
        let fixture = runtime::capture::CpuFixture {
            binary: &self.binary,
            binary_sha256: &self.binary_hash,
            model: &self.model,
            model_sha256: &self.model_hash,
        };
        let captured = WorkloadRuntime::host_os(7)
            .capture_cpu_fixture(request, &fixture)
            .map_err(|_| Denial::Destination)?;
        *receipt = captured.status().execution.clone();
        let text = std::str::from_utf8(captured.stdout()).map_err(|_| Denial::Destination)?;
        Ok(json!({"nonce":c.nonce,"caller":p.caller()?,"request_digest":amf_contracts::sha256_digest(c.payload),"metadata_digest":self.metadata,"text":text,"tokens":12}).to_string().into_bytes())
    }
}
#[test]
#[ignore = "requires independently pinned read-only llama.cpp and tiny GGUF lab files"]
fn local_cpu_response() {
    let env = |key| std::env::var(key).unwrap();
    let binary_hash = env("LLM_LAB_BIN_SHA256");
    let model_hash = env("LLM_LAB_MODEL_SHA256");
    let mut pair = b"zh.local-llm.lab-artifacts.v1".to_vec();
    for h in [&binary_hash, &model_hash] {
        pair.extend_from_slice(&(h.len() as u64).to_be_bytes());
        pair.extend_from_slice(h.as_bytes())
    }
    let metadata = amf_contracts::sha256_digest(&pair);
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 45;
    let grant = InvocationScope {
        tenant: id("tenant-a"),
        caller: id(&Host.resolve(&[1; 32], 0).unwrap().caller().unwrap()),
        service: id("ai.local-inference"),
        operation: Identifier::parse_operation("ai.infer").unwrap(),
        argument_digest: amf_contracts::sha256_digest(PROMPT),
        expires_at_unix: expires,
        nonce: [5; 16],
        policy_revision: 7,
    };
    let dest = Arc::new(CpuLab {
        binary: env("LLM_LAB_BIN"),
        model: env("LLM_LAB_MODEL"),
        binary_hash,
        model_hash,
        metadata: metadata.clone(),
        expires,
        receipt: Default::default(),
    });
    let hook = zero_horizon_amf_upstream::terminal_factory(
        Arc::new(fixture_metadata(7, grant, metadata)),
        "tenant-a".into(),
        "router-a".into(),
        "a".into(),
        Some(dest.clone()),
    )(Arc::new(move |pin| {
        (*pin == [1; 32]).then(|| ("a".into(), "b".into(), expires))
    }));
    let status = hook(&[1; 32], "a", "b", expires, "amf/status", json!({})).unwrap();
    let req = json!({"service":"ai.local-inference","operation":"ai.infer","payload":PROMPT.to_vec(),"nonce":vec![5u8;16],"revision":7,"digest":status["digest"],"expires":expires});
    assert!(hook(&[1; 32], "a", "wrong", expires, "amf/call", req.clone()).is_none());
    let response =
        hook(&[1; 32], "a", "b", expires, "amf/call", req.clone()).expect("no qualified result");
    let bytes: Vec<u8> = serde_json::from_value(response["payload"].clone()).unwrap();
    let result: zero_horizon_amf_upstream::InferResult = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result.text.len(), 43);
    assert_eq!(
        amf_contracts::sha256_digest(result.text.as_bytes()),
        "2e2a44f376902c3ae7b06c0817cf6658e4878a05b1ce51a0180c179fb2601ab5"
    );
    assert!(dest.receipt.lock().unwrap().is_some());
    assert!(hook(&[1; 32], "a", "b", expires, "amf/call", req).is_none());
}

struct ExactPolicy(CanonicalInvocationScope);
impl AmfEffectBoundary for ExactPolicy {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        e: AmfEffect,
        now: u64,
    ) -> Result<(), AmfEffectDenial> {
        if *scope == self.0
            && e == AmfEffect::Write
            && pin.app_router == "router-a"
            && now < scope.expires_at_unix
        {
            Ok(())
        } else {
            Err(AmfEffectDenial::Denied)
        }
    }
}

#[test]
#[ignore = "requires the pinned ARM64 llama-completion and GGUF on an immutable lab mount"]
fn local_cpu_private_prompt() {
    use zero_horizon_amf_upstream::local::{Host as LocalHost, LocalCpu};
    use zero_workload::{WorkloadBinding, WorkloadRuntime};
    for (seq, prompt, limit) in [(6u8, "Once upon a time", 8u16), (7, "The little dog", 10)] {
        let model = LocalCpu::open(
            std::env::var("LLM_LAB_BIN").unwrap(),
            std::env::var("LLM_LAB_MODEL").unwrap(),
        )
        .unwrap();
        let payload = json!({"prompt":prompt,"max_tokens":limit})
            .to_string()
            .into_bytes();
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 45;
        let scope = CanonicalInvocationScope {
            tenant: "tenant-a".into(),
            caller: Host.resolve(&[1; 32], 0).unwrap().caller().unwrap(),
            service: "ai.local-inference".into(),
            operation: "ai.infer".into(),
            argument_digest: amf_contracts::sha256_digest(&payload),
            expires_at_unix: expires,
            nonce: [seq; 16],
            policy_revision: 7,
        };
        let grant = InvocationScope {
            tenant: id(&scope.tenant),
            caller: id(&scope.caller),
            service: id(&scope.service),
            operation: Identifier::parse_operation(&scope.operation).unwrap(),
            argument_digest: scope.argument_digest.clone(),
            expires_at_unix: expires,
            nonce: scope.nonce,
            policy_revision: 7,
        };
        let port = Arc::new(fixture_metadata(7, grant, LocalCpu::metadata_digest()));
        let host = LocalHost {
            model,
            runtime: WorkloadRuntime::host_os(7),
            binding: WorkloadBinding {
                tenant: "tenant-a".into(),
                app: "lab".into(),
                publisher: "lab".into(),
                manifest_id: LocalCpu::metadata_digest(),
                manifest_version: "1".into(),
                provider: "ai.local-llm".into(),
                capability: "ai.local-inference".into(),
                policy_generation: 7,
                task_attempt: 1,
            },
            policy: Arc::new(ExactPolicy(scope)),
        };
        let hook =
            host.factory(port, "router-a".into(), "a".into()).unwrap()(Arc::new(move |pin| {
                (*pin == [1; 32]).then(|| ("a".into(), "b".into(), expires))
            }));
        let status = hook(&[1; 32], "a", "b", expires, "amf/status", json!({})).unwrap();
        let req = json!({"service":"ai.local-inference","operation":"ai.infer","payload":payload,"nonce":vec![seq;16],"revision":7,"digest":status["digest"],"expires":expires});
        assert!(hook(&[1; 32], "a", "wrong", expires, "amf/call", req.clone()).is_none());
        let out = hook(&[1; 32], "a", "b", expires, "amf/call", req.clone())
            .expect("no qualified private response");
        let bytes: Vec<u8> = serde_json::from_value(out["payload"].clone()).unwrap();
        let response: zero_horizon_amf_upstream::InferResult =
            serde_json::from_slice(&bytes).unwrap();
        assert!(!response.text.trim().is_empty() && (1..=limit).contains(&response.tokens));
        assert_eq!(response.nonce, [seq; 16]);
        assert!(hook(&[1; 32], "a", "b", expires, "amf/call", req).is_none());
        eprintln!(
            "private completion {seq}: {} bytes, {} sampled tokens",
            response.text.len(),
            response.tokens
        );
    }
}
