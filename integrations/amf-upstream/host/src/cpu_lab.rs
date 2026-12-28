//! Disposable HTTPS lab only. This module is absent from normal host builds.
use super::*;
use amf_contracts::sha256_digest;
use arcum_control::native_runtime::AmfFactory;
use mini_horizon_canonical_runtime::gateway::Principal;
use mini_horizon_v2::amf_adapter::{
    AmfCataloguePin, AmfCatalogueSnapshot, AmfEffect, AmfEffectBoundary, AmfEffectDenial,
    CanonicalInvocationScope,
};
use serde_json::json;
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zero_horizon_amf_upstream::{
    InferRequest, Upstream,
    local::{Host, LocalCpu},
};
use zero_workload::{WorkloadBinding, WorkloadRuntime};

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn isolated(root: &Path, connection: &Path) -> bool {
    let Ok(meta) = root.symlink_metadata() else {
        return false;
    };
    let Ok(outer) = required("AMF_OUTER_NETNS") else {
        return false;
    };
    root.is_absolute()
        && root.canonicalize().ok().as_deref() == Some(root)
        && meta.is_dir()
        && meta.uid() != 0
        && meta.mode() & 0o077 == 0
        && root
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("mhv2-amf-native."))
        && fs::read_to_string(root.join("fixture-marker"))
            .ok()
            .as_deref()
            == Some("AMF_DISPOSABLE_NATIVE_V1\n")
        && connection
            .canonicalize()
            .is_ok_and(|p| p.starts_with(root.join("db")))
        && outer.starts_with("net:[")
        && fs::read_link("/proc/self/ns/net").is_ok_and(|p| p != Path::new(&outer))
        && fs::read_to_string("/proc/net/dev").is_ok_and(|s| {
            s.lines()
                .skip(2)
                .filter_map(|l| l.split_once(':'))
                .map(|(name, _)| name.trim())
                .eq(["lo"])
        })
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Permit {
    ship: Uuid,
    pilot: Uuid,
    digest: String,
    nonce: [u8; 16],
    expires: u64,
}
impl Permit {
    fn scope(&self) -> Option<CanonicalInvocationScope> {
        let p = Principal {
            tenant: "tenant-a".into(),
            router: "router-a".into(),
            ship: self.ship.to_string(),
            pilot: self.pilot.to_string(),
            expires: self.expires,
        };
        Some(CanonicalInvocationScope {
            tenant: p.tenant.clone(),
            caller: p.caller().ok()?,
            service: "ai.local-inference".into(),
            operation: "ai.infer".into(),
            argument_digest: self.digest.clone(),
            nonce: self.nonce,
            expires_at_unix: self.expires,
            policy_revision: 7,
        })
    }
    fn read(path: &Path) -> Option<Self> {
        let meta = path.symlink_metadata().ok()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600 || meta.len() > 1024
        {
            return None;
        }
        let p: Self = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        let at = now()?;
        (at < p.expires
            && p.expires - at <= 60
            && p.digest.len() == 64
            && p.digest.bytes().all(|x| x.is_ascii_hexdigit()))
        .then_some(p)
    }
}
struct Synthetic {
    permit: Permit,
    path: PathBuf,
}
impl AmfEffectBoundary for Synthetic {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        s: &CanonicalInvocationScope,
        e: AmfEffect,
        at: u64,
    ) -> Result<(), AmfEffectDenial> {
        if e == AmfEffect::Write
            && pin.app_router == "router-a"
            && pin.tenant == "tenant-a"
            && at < self.permit.expires
            && self.permit.scope().as_ref() == Some(s)
            && Permit::read(&self.path).as_ref() == Some(&self.permit)
        {
            Ok(())
        } else {
            Err(AmfEffectDenial::Denied)
        }
    }
}

// The caller only supplies a typed prompt and budget. No raw invocation
// envelope or grant fields cross this API in the opted-in lab.
fn typed(inner: Upstream, permit: Permit) -> Upstream {
    Arc::new(move |pin, ship, pilot, expires, method, params| {
        if method == "amf/status" {
            return inner(pin, ship, pilot, expires, method, params);
        }
        if method != "amf/call"
            || ship != permit.ship.to_string()
            || pilot != permit.pilot.to_string()
            || expires < permit.expires
        {
            return None;
        }
        let payload = serde_json::to_vec(&params).ok()?;
        InferRequest::decode(&payload)?;
        if sha256_digest(&payload) != permit.digest {
            return None;
        }
        let status = inner(pin, ship, pilot, expires, "amf/status", json!({}))?;
        if status["revision"] != 7 {
            return None;
        }
        inner(
            pin,
            ship,
            pilot,
            expires,
            method,
            json!({"service":"ai.local-inference","operation":"ai.infer","payload":payload,"revision":7,"digest":status["digest"],"nonce":permit.nonce,"expires":permit.expires}),
        )
    })
}

pub fn prepare(
    root: PathBuf,
    connection: &Path,
    table: &str,
    ship: Uuid,
    snapshot: &AmfCatalogueSnapshot,
    port: Arc<SsdbCanonicalAmfPort>,
) -> Result<AmfFactory, String> {
    let tenant = snapshot.tenant.as_str();
    let router = snapshot.app_router.as_str();
    if !isolated(&root, connection)
        || table != "amf-lab"
        || tenant != "tenant-a"
        || router != "router-a"
        || PathBuf::from(required("ZH_T4_STATE")?) != root.join("state")
        || required("ZH_T4_USER_BIND")? != "127.0.0.1:18792"
        || required("ZH_T4_ADMIN_BIND")? != "127.0.0.1:18793"
        || snapshot.policy_revision != 7
        || !snapshot.services.iter().any(|s| {
            s.service_id == "ai.local-inference"
                && s.provider_id == "ai.local-llm"
                && s.metadata_digest == LocalCpu::metadata_digest()
                && s.operations
                    .iter()
                    .any(|op| op.name == "ai.infer" && op.effect == AmfEffect::Write)
        })
    {
        return Err("CPU lab isolation or enrollment unavailable".into());
    }
    let path = root.join("cpu-permit.json");
    let permit = Permit::read(&path)
        .filter(|p| p.ship == ship)
        .ok_or("CPU lab policy unavailable")?;
    let model = LocalCpu::open(required("LLM_LAB_BIN")?, required("LLM_LAB_MODEL")?)
        .map_err(|_| "CPU lab artifacts unavailable")?;
    let host = Host {
        model,
        runtime: WorkloadRuntime::host_os(7),
        binding: WorkloadBinding {
            tenant: tenant.into(),
            app: "lab".into(),
            publisher: "lab".into(),
            manifest_id: LocalCpu::metadata_digest(),
            manifest_version: "1".into(),
            provider: "ai.local-llm".into(),
            capability: "ai.local-inference".into(),
            policy_generation: 7,
            task_attempt: 1,
        },
        policy: Arc::new(Synthetic {
            permit: permit.clone(),
            path,
        }),
    };
    let factory = host
        .factory(port, router.into(), ship.to_string())
        .map_err(|_| "CPU lab unavailable")?;
    Ok(Box::new(move |resolver| {
        arcum_control::native_bridge::legacy_amf_upstream(typed(factory(resolver), permit))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use amf_contracts::{Identifier, InvocationScope};
    use amf_core::{
        ServiceRecord,
        durable::DurableCatalogue,
        durable_services::DurableServiceRegistry,
        services::{ServiceKind, ServiceSpec},
    };
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn payload() -> serde_json::Value {
        json!({"prompt":"The little dog","max_tokens":10})
    }
    fn permit(ship: Uuid, pilot: Uuid) -> Permit {
        Permit {
            ship,
            pilot,
            digest: sha256_digest(&serde_json::to_vec(&payload()).unwrap()),
            nonce: rand::random(),
            expires: now().unwrap() + 45,
        }
    }
    #[test]
    fn only_exact_typed_caller() {
        let p = permit(Uuid::new_v4(), Uuid::new_v4());
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let nonce = p.nonce;
        let hook = typed(
            Arc::new(move |_, _, _, _, method, args| {
                if method == "amf/status" {
                    return Some(json!({"revision":7,"digest":"test"}));
                }
                assert_eq!(args["nonce"], json!(nonce));
                assert_eq!(args["operation"], "ai.infer");
                calls.fetch_add(1, Ordering::SeqCst);
                Some(json!({}))
            }),
            p.clone(),
        );
        let run = |ship: Uuid, pilot: Uuid, args| {
            hook(
                &[1; 32],
                &ship.to_string(),
                &pilot.to_string(),
                p.expires,
                "amf/call",
                args,
            )
        };
        assert!(run(Uuid::nil(), p.pilot, payload()).is_none());
        assert!(run(p.ship, Uuid::nil(), payload()).is_none());
        for key in [
            "tenant", "caller", "nonce", "service", "model", "tools", "path", "expires", "context",
            "threads",
        ] {
            let mut forged = payload();
            forged[key] = json!("x");
            assert!(run(p.ship, p.pilot, forged).is_none())
        }
        assert!(run(p.ship, p.pilot, payload()).is_some());
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn withdrawal_closes_effect() {
        let permit = permit(Uuid::new_v4(), Uuid::new_v4());
        let scope = permit.scope().unwrap();
        let path = std::env::temp_dir().join(format!("cpu-policy-{}", Uuid::new_v4()));
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        serde_json::to_writer(f, &permit).unwrap();
        let policy = Synthetic {
            permit,
            path: path.clone(),
        };
        let pin = AmfCataloguePin {
            tenant: "tenant-a".into(),
            app_router: "router-a".into(),
            policy_revision: 7,
            generation: 7,
            digest: "a".repeat(64),
            expires_at_unix: scope.expires_at_unix,
        };
        let at = now().unwrap();
        let check =
            |s: &CanonicalInvocationScope| policy.authorize_effect(&pin, s, AmfEffect::Write, at);
        assert!(check(&scope).is_ok());
        let mut forged = scope.clone();
        forged.nonce[0] ^= 1;
        assert!(check(&forged).is_err());
        fs::remove_file(path).unwrap();
        assert!(check(&scope).is_err());
    }
    #[test]
    #[ignore = "disposable enrolled native table only"]
    fn seed_disposable() {
        let root = PathBuf::from(required("ZH_AMF_CPU_LAB_ROOT").unwrap());
        let connection = PathBuf::from(required("ZH_AMF_CONNECTION_FILE").unwrap());
        assert!(isolated(&root, &connection));
        let ids: crate::provision::HostIds =
            serde_json::from_slice(&fs::read(root.join("state/ids.json")).unwrap()).unwrap();
        let permit = permit(ids.ship, ids.master);
        let s = permit.scope().unwrap();
        let store: Arc<dyn amf_storage::KvStore> =
            Arc::new(amf_storage::SsdbKvStore::open_table(&connection, "amf-lab").unwrap());
        let id = |name: &str| Identifier::parse(name).unwrap();
        let service = id(&s.service);
        DurableServiceRegistry::from_store(store.clone())
            .register(
                &ServiceSpec {
                    service_id: service.clone(),
                    kind: ServiceKind::Custom,
                    tenant_id: id(&s.tenant),
                    app_router_id: id("router-a"),
                    operations: vec![s.operation.clone()],
                    write_operations: vec![s.operation.clone()],
                    max_payload_bytes: 4096,
                    max_result_bytes: 8192,
                },
                7,
            )
            .unwrap();
        DurableCatalogue::from_store(store.clone())
            .publish_metadata(&ServiceRecord {
                tenant: id(&s.tenant),
                service: service.clone(),
                provider: id("ai.local-llm"),
                revision: 7,
                metadata_digest: LocalCpu::metadata_digest(),
            })
            .unwrap();
        mh_amf::LaboratoryGuard::from_store(store)
            .insert(&mh_amf::grant_for(InvocationScope {
                tenant: id(&s.tenant),
                caller: id(&s.caller),
                service,
                operation: Identifier::parse_operation(&s.operation).unwrap(),
                argument_digest: s.argument_digest,
                expires_at_unix: s.expires_at_unix,
                nonce: s.nonce,
                policy_revision: 7,
            }))
            .unwrap();
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("cpu-permit.json"))
            .unwrap();
        serde_json::to_writer(file, &permit).unwrap();
    }
}
