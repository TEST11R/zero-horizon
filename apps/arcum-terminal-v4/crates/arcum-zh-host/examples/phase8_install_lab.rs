//! Disposable fixture only: actual bridge provisioner, signed lab installer.
#[allow(dead_code)]
#[path = "../src/provision.rs"]
mod provision;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};
#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    assert_eq!(args.len(), 3);
    let state = PathBuf::from(&args[1]);
    assert!(state.is_absolute());
    if args[2] == "verify-vault" {
        assert!(
            state
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("phase8-tls-fixture."))
        );
        use arcum_store::{mapper::RackRoute, route_registry::RouteRegistry, vault::VaultStore};
        let c: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("bridge.json")).unwrap()).unwrap();
        let route: RackRoute = serde_json::from_value(c["vault"]["route"].clone()).unwrap();
        let connection: PathBuf = serde_json::from_value(c["vault"]["connection"].clone()).unwrap();
        let key_path: PathBuf = serde_json::from_value(c["vault"]["key_path"].clone()).unwrap();
        let reg = RouteRegistry::validate_vault_lab(vec![route]).unwrap();
        let vault = VaultStore::open(&reg, route.scope, &connection, &key_path).unwrap();
        let mut raw = Vec::new();
        std::io::stdin().take(4096).read_to_end(&mut raw).unwrap();
        let expected: std::collections::HashMap<String, String> =
            serde_json::from_slice(&raw).unwrap();
        raw.fill(0);
        let list = vault.list_secret_metadata(route.scope.tenant).unwrap();
        for (label, value) in expected {
            let matches = list.iter().filter(|m| m.label == label).collect::<Vec<_>>();
            assert_eq!(matches.len(), 1);
            let mut actual = vault
                .resolve_secret(route.scope.tenant, matches[0].secret_id)
                .unwrap();
            assert!(actual == value.as_bytes());
            actual.fill(0);
        }
        println!("PHASE8-INDEPENDENT-DURABLE-VAULT-READBACK-PASS");
        return;
    }
    if args[2] == "verify-audits" {
        assert!(
            state
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("phase8-tls-fixture."))
        );
        use arcum_store::{
            mapper::RackRoute, route_registry::RouteRegistry,
            ship_authority::runtime_registry::ShipRuntimeRegistry,
        };
        let c: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("bridge.json")).unwrap()).unwrap();
        let ids: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("ids.json")).unwrap()).unwrap();
        let route: RackRoute = serde_json::from_value(c["route"].clone()).unwrap();
        let connection: PathBuf = serde_json::from_value(c["connection"].clone()).unwrap();
        let mut descriptors = vec![route];
        for name in ["commercial", "vault", "radio"] {
            if !c[name].is_null() {
                descriptors.push(serde_json::from_value(c[name]["route"].clone()).unwrap());
            }
        }
        let routes = RouteRegistry::validate_bridge_lab(descriptors).unwrap();
        let registry = ShipRuntimeRegistry::open(&routes, route.scope, &connection).unwrap();
        let master = serde_json::from_value(ids["master"].clone()).unwrap();
        let ctx = registry.select_member(master).unwrap();
        let mut raw = vec![];
        std::io::stdin().take(4096).read_to_end(&mut raw).unwrap();
        let expected: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let entries = registry.list_agent_audit(&ctx).unwrap();
        assert_eq!(entries.len(), 1);
        let event = &entries[0];
        assert_eq!(event.ship.to_string(), expected["ship"].as_str().unwrap());
        assert_eq!(
            event.resource.to_string(),
            expected["resource"].as_str().unwrap()
        );
        assert_eq!(
            event.connector.to_string(),
            expected["receipt"]["connector"].as_str().unwrap()
        );
        assert_eq!(
            event.generation,
            expected["receipt"]["generation"].as_u64().unwrap()
        );
        assert!(matches!(
            event.kind,
            arcum_domain::server::AgentEventKind::Online
        ));
        assert_eq!(event.code, "agent.online");
        let public: [u8; 32] =
            serde_json::from_value(expected["receipt"]["public_key"].clone()).unwrap();
        let signature: [u8; 64] = event.signature.as_slice().try_into().unwrap();
        arcum_domain::verify_execution_outcome(
            &public,
            &event.signing_bytes().unwrap(),
            &signature,
        )
        .unwrap();
        println!("PHASE8-INDEPENDENT-DURABLE-AGENT-AUDIT-READBACK-PASS");
        return;
    }
    assert!(!state.exists());
    let source = PathBuf::from(&args[2]);
    provision::provision(
        &state,
        "https://127.0.0.1:39444",
        "https://127.0.0.1:39445",
        "127.0.0.1:18792",
        "127.0.0.1:18793",
    )
    .unwrap();
    let bytes = fs::read(source).unwrap();
    let artifact = state.join("signed-fixture-connector");
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&artifact)
        .unwrap();
    out.write_all(&bytes).unwrap();
    out.sync_all().unwrap();
    drop(out);
    let hash = hex::encode(Sha256::digest(&bytes));
    let arch = std::env::consts::ARCH;
    let origin = "https://127.0.0.1:39444";
    let manifest = format!(
        "arcum-v4/phase8-installer/v1\0{origin}\n{arch}\n{hash}\n{}\narcum-enroll\n/v4/enroll/exchange\n/v4/agent/heartbeat\n",
        bytes.len()
    );
    let key = arcum_domain::generate_connector_key();
    let config = state.join("bridge.json");
    let mut c: serde_json::Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    c["phase8_installer"] = serde_json::json!({"artifact":artifact,"architecture":arch,"sha256":hash,
        "signer_public_key":hex::encode(key.verifying_key().to_bytes()),
        "signature":hex::encode(arcum_domain::sign_connector(&key,manifest.as_bytes()))});
    fs::write(&config, serde_json::to_vec(&c).unwrap()).unwrap();
    if std::env::var("PHASE8_PROBE_FENCE_FIXTURE").as_deref() == Ok("1") {
        // This synthetic AMF upstream is confined to the disposable example.
        // The real authenticated Bridge and native Ship store still execute
        // their normal checks. No production trust or external health claim.
        assert!(
            state
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("phase8-tls-fixture."))
        );
        use arcum_control::native_bridge::{AmfUpstream, AmfUpstreamError};
        use arcum_store::{
            mapper::RackRoute,
            route_registry::RouteRegistry,
            ship_authority::{
                connectors::{GatewayProviderKind, ShipConnectorStore},
                runtime_registry::ShipRuntimeRegistry,
            },
        };
        use serde_json::json;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let route: RackRoute = serde_json::from_value(c["route"].clone()).unwrap();
        let connection: PathBuf = serde_json::from_value(c["connection"].clone()).unwrap();
        let mut descriptors = vec![route];
        for name in ["commercial", "vault", "radio"] {
            if !c[name].is_null() {
                descriptors.push(serde_json::from_value(c[name]["route"].clone()).unwrap());
            }
        }
        let routes = RouteRegistry::validate_bridge_lab(descriptors).unwrap();
        let registry = ShipRuntimeRegistry::open(&routes, route.scope, &connection).unwrap();
        let connectors = ShipConnectorStore::open(&routes, route.scope, &connection).unwrap();
        let marker = state.join("probe-call-count");
        let factory: arcum_control::native_runtime::AmfFactory = Box::new(
            move |resolve| -> AmfUpstream {
                let status_count = AtomicUsize::new(0);
                let call_count = AtomicUsize::new(0);
                Arc::new(move |pin, ship, pilot, expires, method, _params| {
                    let Some((live_ship, live_pilot, live_expiry)) = resolve(pin) else {
                        return Err(AmfUpstreamError::Denied);
                    };
                    if live_ship != ship || live_pilot != pilot || live_expiry != expires {
                        return Err(AmfUpstreamError::Denied);
                    }
                    let disable = || {
                        let ctx = registry
                            .select_member(uuid::Uuid::parse_str(pilot).unwrap())
                            .unwrap();
                        assert_eq!(ctx.ship_id().to_string(), ship);
                        let active: Vec<_> = connectors
                            .list_gateway_providers(&ctx)
                            .unwrap()
                            .into_iter()
                            .filter(|b| b.enabled && b.kind == GatewayProviderKind::LocalLlm)
                            .collect();
                        assert_eq!(active.len(), 1);
                        connectors
                            .disable_gateway_provider(&ctx, active[0].id)
                            .unwrap();
                    };
                    match method {
                        "amf/status" => {
                            let n = status_count.fetch_add(1, Ordering::SeqCst) + 1;
                            if matches!(n, 3 | 7) {
                                disable();
                            }
                            Ok(json!({"revision":7,"digest":"ab".repeat(32),
                            "expires":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()+60,
                            "guard":"required_per_call","anp_ready":false,
                            "services":[{"service":"ai.local-inference","provider":"ai.local-llm","operations":["health","ai.infer"]}]}))
                        }
                        "amf/call" => {
                            let n = call_count.fetch_add(1, Ordering::SeqCst) + 1;
                            fs::write(&marker, n.to_string()).unwrap();
                            if matches!(n, 2 | 4) {
                                disable();
                            }
                            Ok(json!({"probe":"synthetic-fixture-only"}))
                        }
                        _ => Err(AmfUpstreamError::Denied),
                    }
                })
            },
        );
        arcum_control::native_runtime::serve_native_with_amf(&config, None, None, factory)
            .await
            .unwrap();
    } else {
        arcum_control::native_runtime::serve_native(&config)
            .await
            .unwrap();
    }
}
