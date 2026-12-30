#![cfg(feature = "platform-gateway")]
//! Actual platform ZHIP -> canonical signed AMF -> fixture destination on
//! disposable native SSDB. No new transport, live session, or model claim.
use amf_contracts::{Identifier, InvocationScope};
use amf_core::{
    ServiceRecord,
    durable::DurableCatalogue,
    durable_services::DurableServiceRegistry,
    services::{ServiceKind, ServiceSpec},
};
use amf_storage::{KvStore, SsdbKvStore};
use ed25519_dalek::{Signer, SigningKey};
use mh_amf::LaboratoryGuard;
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort,
    connector_custody::connector_record_key,
    gateway::{Call, Denial, Destination, Identity, Principal},
    publisher_trust::{PublisherAuthorization, publisher_record_key},
};
use mini_horizon_v2::{
    amf_adapter::{
        AmfCataloguePin, AmfEffect, AmfEffectBoundary, AmfEffectDenial, CanonicalInvocationScope,
        connector::{ConnectorFamily, ConnectorManifest, ConnectorPublisherTrust, SignedConnector},
    },
    contracts::{PublisherId, PublisherKeyId, TenantId},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zero_horizon_amf_upstream::platform::PlatformTerminalGateway;
use zh_platform::{
    auth::{LocalEd25519Authority, public_from_seed},
    contracts as zh_ids,
    host_runtime::HostRuntime,
    ipc::IpcServer,
    platform_amf,
};
#[allow(dead_code, clippy::too_many_arguments)]
// Rust 1.95 flags the pre-existing imported Terminal nonce parity syntax.
// Preserve that client source and its check; this allowance is test-module only.
#[allow(unknown_lints)] // Rust 1.89 does not know the newer test-only lint.
#[allow(clippy::manual_is_multiple_of)]
#[path = "../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/zhip.rs"]
mod terminal_zhip;

#[cfg(feature = "external-auth")]
#[path = "support/actual_auth_startup_fixture.rs"]
mod actual_auth_startup_fixture;
#[cfg(feature = "external-auth")]
#[path = "support/external_startup_fixture.rs"]
mod external_startup_fixture;
#[cfg(feature = "native-auth")]
#[path = "support/native_auth_fixture.rs"]
mod native_auth_fixture;

const TENANT: &str = "tenant-a";
const ROUTER: &str = "router-a";
const APP: &str = "arcum.terminal.v4";
const PUBLISHER: &str = "arcum.official";
const PIN: [u8; 32] = [35; 32];
const SEED: [u8; 32] = [61; 32];
const SIGNING: [u8; 32] = [73; 32];
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn id(s: &str) -> Identifier {
    Identifier::parse(s).unwrap()
}
fn current() -> Principal {
    Principal {
        tenant: TENANT.into(),
        router: ROUTER.into(),
        ship: "ship-a".into(),
        pilot: "pilot-a".into(),
        expires: 4_000_000_000,
    }
}
struct SessionAuthority;
impl Identity for SessionAuthority {
    fn resolve(&self, pin: &[u8; 32], _: u64) -> Option<Principal> {
        (*pin == PIN).then(current)
    }
}
struct Trust;
impl ConnectorPublisherTrust for Trust {
    fn public_key(&self, m: &ConnectorManifest) -> Option<[u8; 32]> {
        (m.tenant.as_str() == TENANT
            && m.app_router == ROUTER
            && m.publisher.as_str() == "lab.publisher"
            && m.key.as_str() == "lab.key")
            .then(|| SigningKey::from_bytes(&SIGNING).verifying_key().to_bytes())
    }
}
struct Effect {
    expected: Principal,
    manifests: Vec<SignedConnector>,
    called: AtomicUsize,
}
impl AmfEffectBoundary for Effect {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        e: AmfEffect,
        _: u64,
    ) -> Result<(), AmfEffectDenial> {
        if pin.tenant != TENANT
            || pin.app_router != ROUTER
            || scope.caller != current().caller().unwrap()
            || !self.manifests.iter().any(|m| {
                m.manifest.service_id == scope.service
                    && m.manifest.operations.get(&scope.operation) == Some(&e)
            })
        {
            return Err(AmfEffectDenial::Denied);
        }
        Ok(())
    }
}
impl Destination for Effect {
    fn execute(&self, p: &Principal, c: &Call<'_>) -> Result<Vec<u8>, Denial> {
        assert_eq!(p, &self.expected);
        self.called.fetch_add(1, Ordering::SeqCst);
        if c.service == "ai.local-inference" {
            let meta = self
                .manifests
                .iter()
                .find(|m| m.manifest.service_id == c.service)
                .unwrap()
                .manifest
                .metadata_digest()
                .unwrap();
            Ok(json!({"text":"synthetic AI fixture","tokens":2,"nonce":c.nonce,"caller":p.caller()?,
                "request_digest":amf_contracts::sha256_digest(c.payload),"metadata_digest":meta}).to_string().into_bytes())
        } else {
            Ok(c.payload.to_vec())
        }
    }
}
fn signed_manifests() -> Vec<SignedConnector> {
    let issued = now().saturating_sub(1);
    [
        (
            ConnectorFamily::Infrastructure,
            "inventory",
            "ssdb-grid",
            "tools/call:lookup",
            AmfEffect::Read,
        ),
        (
            ConnectorFamily::AiProvider,
            "ai.local-inference",
            "ai.local-llm",
            "ai.infer",
            AmfEffect::Write,
        ),
        (
            ConnectorFamily::Platform,
            "platform.echo",
            "platform.fixture",
            "tools/call:echo",
            AmfEffect::Read,
        ),
    ]
    .into_iter()
    .map(|(family, service, provider, operation, effect)| {
        let m = ConnectorManifest {
            format: 1,
            family,
            publisher: PublisherId::new("lab.publisher").unwrap(),
            key: PublisherKeyId::new("lab.key").unwrap(),
            tenant: TenantId::new(TENANT).unwrap(),
            app_router: ROUTER.into(),
            service_id: service.into(),
            provider_id: provider.into(),
            revision: 7,
            generation: 7,
            policy_revision: 7,
            issued_at_unix: issued,
            expires_at_unix: issued + 600,
            max_payload_bytes: 4096,
            max_result_bytes: 8192,
            operations: [(operation.into(), effect)].into(),
        };
        let signature = SigningKey::from_bytes(&SIGNING)
            .sign(&m.signing_bytes().unwrap())
            .to_bytes();
        SignedConnector {
            manifest: m,
            signature,
        }
    })
    .collect()
}

fn gateway_call(
    socket: &Path,
    pin: &[u8; 32],
    method: &str,
    params: Value,
    expires: u64,
) -> Result<Value, terminal_zhip::GatewayFailure> {
    let mut client =
        terminal_zhip::ZhipClient::connect_gateway(socket, SEED, TENANT, APP, PUBLISHER)
            .map_err(|_| terminal_zhip::GatewayFailure::Transport)?;
    client.request_amf_checked(
        (TENANT, APP, PUBLISHER),
        terminal_zhip::GatewayEnvelope {
            session_pin: pin,
            ship: "ship-a",
            pilot: "pilot-a",
            expires,
            method,
            params,
        },
    )
}
struct ListenStop(Arc<AtomicBool>);
impl Drop for ListenStop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
#[ignore = "requires disposable native SSDB connection and pinned platform worker"]
fn actual_platform_ipc_signed_three_families_and_current_scope() {
    let root = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_ROOT").unwrap());
    let connection = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_CONNECTION").unwrap());
    assert!(
        root.is_absolute()
            && root
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("amf-platform-native.")
    );
    assert_eq!(
        fs::read_to_string(root.join("fixture-marker")).unwrap(),
        "AMF_PLATFORM_NATIVE_V1\n"
    );
    assert!(
        connection
            .canonicalize()
            .unwrap()
            .starts_with(root.canonicalize().unwrap().join("db"))
    );
    let worker = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_WORKER").unwrap());
    assert!(worker.is_absolute());
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&worker).unwrap())),
        std::env::var("AMF_PLATFORM_LAB_WORKER_SHA").unwrap()
    );

    let store: Arc<dyn KvStore> =
        Arc::new(SsdbKvStore::open_table(&connection, "amf-platform-lab").unwrap());
    let services = DurableServiceRegistry::from_store(store.clone());
    let catalogue = DurableCatalogue::from_store(store.clone());
    let guard = LaboratoryGuard::from_store(store.clone());
    let r2d2_mode = match std::env::var("AMF_PLATFORM_R2D2").ok().as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        _ => panic!("invalid R2D2 fixture selector"),
    };
    let external_metric = std::env::var("AMF_PLATFORM_EXTERNAL_METRIC")
        .ok()
        .as_deref()
        == Some("1");
    #[allow(unused_mut)]
    let mut manifests = signed_manifests();
    #[cfg(not(feature = "r2d2-provider"))]
    assert!(
        !r2d2_mode && !external_metric,
        "R2D2 fixture requires explicit provider feature"
    );
    #[cfg(feature = "r2d2-provider")]
    if r2d2_mode || external_metric {
        let mut metric = manifests
            .iter()
            .find(|m| m.manifest.family == ConnectorFamily::AiProvider)
            .unwrap()
            .clone();
        metric.manifest.service_id = zero_horizon_r2d2_metric::SERVICE.into();
        metric.manifest.provider_id = "ai.r2d2".into();
        metric.manifest.operations =
            [(zero_horizon_r2d2_metric::OPERATION.into(), AmfEffect::Write)].into();
        metric.manifest.max_payload_bytes = 1024;
        metric.manifest.max_result_bytes = 1024;
        metric.signature = SigningKey::from_bytes(&SIGNING)
            .sign(&metric.manifest.signing_bytes().unwrap())
            .to_bytes();
        if external_metric {
            manifests.push(metric);
        } else {
            manifests = vec![metric];
        }
    }
    let owner_mode = match std::env::var("AMF_PLATFORM_OWNER_TRUST").ok().as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        _ => panic!("invalid lab publisher trust selector"),
    };
    // Distinct lab provisioning authority; neither the application nor the
    // connector publisher can mint this record.
    let owner = SigningKey::from_bytes(&[93; 32]);
    for signed in &manifests {
        let m = &signed.manifest;
        let spec = ServiceSpec {
            service_id: id(&m.service_id),
            kind: if m.family == ConnectorFamily::AiProvider {
                ServiceKind::Custom
            } else {
                ServiceKind::Mcp
            },
            tenant_id: id(TENANT),
            app_router_id: id(ROUTER),
            operations: m.operations.keys().cloned().collect(),
            write_operations: m
                .operations
                .iter()
                .filter(|(_, effect)| **effect == AmfEffect::Write)
                .map(|(name, _)| name.clone())
                .collect(),
            max_payload_bytes: m.max_payload_bytes as usize,
            max_result_bytes: m.max_result_bytes as usize,
        };
        services.register(&spec, 7).unwrap();
        catalogue
            .publish_metadata(&ServiceRecord {
                tenant: id(TENANT),
                service: id(&m.service_id),
                provider: id(&m.provider_id),
                revision: 7,
                metadata_digest: m.metadata_digest().unwrap(),
            })
            .unwrap();
        let key = connector_record_key(TENANT, ROUTER, &m.service_id).unwrap();
        store
            .compare_put(&key, None, &signed.encode().unwrap())
            .unwrap();
        if owner_mode {
            let authorization = PublisherAuthorization::for_manifest(
                m,
                SigningKey::from_bytes(&SIGNING).verifying_key().to_bytes(),
                m.issued_at_unix,
                m.expires_at_unix,
            )
            .unwrap();
            let record =
                authorization.encode(owner.sign(&authorization.signing_bytes()).to_bytes());
            store
                .compare_put(&publisher_record_key(m).unwrap(), None, &record)
                .unwrap();
        }
    }
    #[cfg(feature = "external-auth")]
    if std::env::var("AMF_PLATFORM_EXTERNAL_STARTUP")
        .ok()
        .as_deref()
        == Some("1")
    {
        assert!(owner_mode && !r2d2_mode);
        if std::env::var("AMF_PLATFORM_ACTUAL_AUTH").as_deref() == Ok("1") {
            actual_auth_startup_fixture::run(
                &root,
                &connection,
                &worker,
                owner.verifying_key().to_bytes(),
            );
            return;
        }
        external_startup_fixture::run(
            &root,
            &connection,
            &worker,
            owner.verifying_key().to_bytes(),
        );
        return;
    }
    let port = Arc::new(SsdbCanonicalAmfPort::open(&connection, "amf-platform-lab").unwrap());
    // Native Auth is an explicitly selected test fixture, not a production
    // fallback. The same single existing platform listener uses its identity.
    let native_auth = match std::env::var("AMF_PLATFORM_NATIVE_AUTH").ok().as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        _ => panic!("invalid native Auth fixture selector"),
    };
    #[cfg(not(feature = "native-auth"))]
    assert!(
        !native_auth,
        "native Auth fixture requires the explicit feature"
    );
    #[cfg(feature = "native-auth")]
    let native = native_auth.then(|| native_auth_fixture::NativeFixture::new(&root));
    assert!(
        !native_auth || owner_mode,
        "native Auth requires owner publisher trust"
    );
    #[allow(unused_mut)]
    let mut session_identity: Arc<dyn Identity> = Arc::new(SessionAuthority);
    #[allow(unused_mut)]
    let mut expected = current();
    #[allow(unused_mut)]
    let mut session_pin = PIN;
    #[cfg(feature = "native-auth")]
    if let Some(fixture) = &native {
        session_identity = fixture.identity.clone();
        expected.expires = fixture.expires;
        session_pin = fixture.pin;
    }
    let dest = Arc::new(Effect {
        expected: expected.clone(),
        manifests: manifests.clone(),
        called: AtomicUsize::new(0),
    });
    let observer: zero_horizon_amf_upstream::DenialObserver =
        Arc::new(|phase, denial| eprintln!("canonical phase={phase} denial={denial:?}"));
    let tenant = zh_ids::TenantId::new(TENANT).unwrap();
    assert!(
        !r2d2_mode || owner_mode,
        "R2D2 fixture requires independent owner trust"
    );
    #[allow(unused_mut)]
    let mut r2d2_backend: Option<PlatformTerminalGateway> = None;
    #[cfg(feature = "r2d2-provider")]
    let mut r2d2_bridge = None;
    #[cfg(feature = "r2d2-provider")]
    if r2d2_mode {
        use mini_horizon_canonical_runtime::gateway::Observation;
        use zero_horizon_r2d2_metric::SignedMetricBinding;
        let mut adapter = port.build_adapter(60);
        let at = now();
        let catalogue_pin = port
            .refresh_catalogue(&mut adapter, TENANT, ROUTER, 7, at, 60)
            .unwrap();
        let descriptors = adapter.discover(TENANT, ROUTER, at).unwrap();
        let mut bridge = r2d2_bridge::HBridge::new(b"disposable-platform-r2d2");
        bridge.register_worker(Box::new(r2d2_fabric::MetricCalcDroid::new(
            "meter", "node", 1,
        )));
        let grant = bridge
            .issue_grant(
                &[r2d2_core::WorkerCapability::new(
                    zero_horizon_r2d2_metric::OPERATION,
                )],
                60,
            )
            .unwrap();
        let grant_id = grant.id.clone();
        let bridge = Arc::new(std::sync::Mutex::new(bridge));
        let binding = SignedMetricBinding {
            owner: expected.clone(),
            session_pin,
            identity: session_identity.clone(),
            policy: dest.clone(),
            bridge: bridge.clone(),
            grant,
            manifest: manifests[0].manifest.clone(),
            catalogue: Observation {
                pin: catalogue_pin,
                services: descriptors,
            },
        };
        r2d2_backend = Some(
            PlatformTerminalGateway::with_r2d2_metric(
                port.clone(),
                tenant.clone(),
                ROUTER.into(),
                owner.verifying_key().to_bytes(),
                binding,
                Some(observer.clone()),
            )
            .unwrap(),
        );
        r2d2_bridge = Some((bridge, grant_id));
    }
    let effect_count = || {
        #[cfg(feature = "r2d2-provider")]
        if let Some((bridge, _)) = &r2d2_bridge {
            return bridge.lock().unwrap().fabric().total_executions() as usize;
        }
        dest.called.load(Ordering::SeqCst)
    };
    let backend = Arc::new(if let Some(provider) = r2d2_backend {
        provider
    } else if owner_mode {
        PlatformTerminalGateway::with_owner_publisher(
            port.clone(),
            tenant,
            ROUTER.into(),
            session_identity.clone(),
            owner.verifying_key().to_bytes(),
            Some(dest.clone()),
            Some(observer),
        )
        .unwrap()
    } else {
        PlatformTerminalGateway::new(
            port.clone(),
            tenant,
            ROUTER.into(),
            session_identity,
            Arc::new(Trust),
            Some(dest.clone()),
            Some(observer),
        )
        .unwrap()
    });
    let mut runtime = HostRuntime::create(
        root.join("platform"),
        &worker,
        [9; 32],
        zero_workload::OperatingMode::HostOs,
    )
    .unwrap();
    let tenant = zh_ids::TenantId::new(TENANT).unwrap();
    let app = zh_ids::ClientId::new(APP).unwrap();
    let publisher = zh_ids::PublisherId::new(PUBLISHER).unwrap();
    let signer = LocalEd25519Authority::from_seed([9; 32]);
    let enrollment = signer.sign_enrollment(&tenant, &app, &publisher, public_from_seed(&SEED));
    let identity = runtime
        .enroll_signed(
            &enrollment,
            platform_amf::CAPABILITY,
            platform_amf::OPERATION,
        )
        .unwrap();
    runtime
        .register_capability_provider(
            &tenant,
            platform_amf::CAPABILITY,
            platform_amf::PROVIDER,
            platform_amf::OPERATION,
        )
        .unwrap();
    let action = platform_amf::action_for(APP);
    runtime
        .register_action(
            &tenant,
            &app,
            &publisher,
            &action,
            platform_amf::CAPABILITY,
            None,
        )
        .unwrap();
    runtime
        .issue_grant(
            &identity,
            &action,
            platform_amf::CAPABILITY,
            platform_amf::OPERATION,
            None,
        )
        .unwrap();
    let socket = root.join("platform.sock");
    let normal_startup = match std::env::var("AMF_PLATFORM_NORMAL_STARTUP").ok().as_deref() {
        None | Some("0") => false,
        Some("1") => true,
        _ => panic!("invalid fixture startup selector"),
    };
    let manual = if normal_startup {
        // Preserve enrolment and grant state, then reopen through the exact
        // stock runtime startup entry point with independently supplied lab
        // authority. The listener thread lives only in this disposable test
        // process, which exits before the shell stops the isolated SSDB.
        drop(runtime);
        let status_path = root.join("platform-status.json");
        let args = vec![
            "--mode=host-os".to_owned(),
            "--platform-amf=enabled".to_owned(),
            "--seed-byte=9".to_owned(),
            "--data-dir".to_owned(),
            root.join("platform").display().to_string(),
            "--socket".to_owned(),
            socket.display().to_string(),
            "--worker".to_owned(),
            worker.display().to_string(),
            "--status-file".to_owned(),
            status_path.display().to_string(),
        ];
        let startup = std::thread::spawn(move || {
            zh_platform::runtime_startup::run_with_platform_amf(args, Some(backend))
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(bytes) = std::fs::read(&status_path) {
                let status: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(status["platform_amf_state"], "bound");
                assert_eq!(status["mode"], "host-os");
                assert_eq!(status["fully_zero_activated"], false);
                assert!(socket.exists());
                break;
            }
            assert!(
                !startup.is_finished(),
                "normal runtime returned before binding"
            );
            assert!(
                Instant::now() < deadline,
                "normal runtime readiness timeout"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        println!("NORMAL-PLATFORM-STARTUP-BOUND existing-durable-state");
        // Detaching is limited to the isolated test executable. It is not a
        // production service or a second listener.
        drop(startup);
        None
    } else {
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = ListenStop(Arc::new(AtomicBool::new(false)));
        let flag = stop.0.clone();
        let server = IpcServer::new(runtime).with_platform_amf(true, backend);
        let runner = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(180);
            while !flag.load(Ordering::SeqCst) && Instant::now() < end {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        server.serve_once(&mut stream).unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => panic!("isolated listener error: {e}"),
                }
            }
        });
        Some((stop, runner))
    };
    let session_expiry = (now() + 240).min(expected.expires);
    assert!(matches!(
        gateway_call(&socket, &[36; 32], "amf/status", json!({}), session_expiry),
        Err(terminal_zhip::GatewayFailure::Denied)
    ));
    assert_eq!(effect_count(), 0);
    // One client discovery pin; every operation still reloads canonical state on the platform.
    let status = gateway_call(&socket, &session_pin, "amf/status", json!({}), session_expiry)
            .unwrap_or_else(|failure| {
                eprintln!("status failure class: {:?}",failure);
                let at = now();
                let diagnostic = port.load_catalogue_snapshot(TENANT, ROUTER, 7, at, at + 60);
                let raw_scan = store.scan_prefix("services/");
                eprintln!("native service scan diagnostic: {}", match raw_scan {
                    Ok(_) => "ok",
                    Err(amf_storage::StoreError::Conflict) => "conflict/rejected",
                    Err(amf_storage::StoreError::Indeterminate) => "indeterminate",
                    Err(amf_storage::StoreError::Capacity) => "capacity",
                    Err(amf_storage::StoreError::Corrupt) => "corrupt",
                    Err(amf_storage::StoreError::Backend(ref detail)) if detail.contains("queue is full") => "listener busy",
                    Err(amf_storage::StoreError::Backend(_)) => "other backend error",
                    Err(_) => "other storage error",
                });
                eprintln!("initial signed status: canonical snapshot available={}, error={:?}", diagnostic.is_ok(), diagnostic.err());
                // Inspect a second exact authenticated read, not a tool call,
                // to distinguish connection timeout from platform rejection.
                let result = zh_platform::ipc_client::IpcClient::connect(&socket, SEED, TENANT, APP, PUBLISHER)
                    .and_then(|mut c| {
                        let mut req=zh_platform::ipc_client::empty_request(platform_amf::IPC_OP);
                        req.action=platform_amf::action_for(APP);req.capability=platform_amf::CAPABILITY.into();req.operation=platform_amf::OPERATION.into();
                        req.input=json!({"session_pin":session_pin,"ship":"ship-a","pilot":"pilot-a","expires":session_expiry,"method":"amf/status","params":{}}).to_string();
                        c.call(req).map(|r|(r.ok,r.error))
                    });
                eprintln!("signed status diagnostic: {:?}", result);
                panic!("signed status");
            });
    assert_eq!(status["anp_ready"], false);
    assert_eq!(
        status["services"].as_array().unwrap().len(),
        manifests.len()
    );
    let selected_family = match std::env::var("AMF_PLATFORM_TEST_FAMILY").ok().as_deref() {
        None | Some("all") => None,
        Some("platform") => Some(ConnectorFamily::Platform),
        Some("infrastructure") => Some(ConnectorFamily::Infrastructure),
        Some("ai") => Some(ConnectorFamily::AiProvider),
        _ => panic!("invalid synthetic family selector"),
    };
    // Each independent native Auth fixture tests one connector family within
    // its existing 30 logical-wake window. Do not silently raise the budget.
    assert!(
        !native_auth || selected_family.is_some(),
        "native Auth requires one family per independent fixture"
    );
    let phase = match std::env::var("AMF_PLATFORM_TEST_PHASE").ok().as_deref() {
        None | Some("full") => "full",
        Some("operation") => "operation",
        Some("effect-only") => "effect-only",
        Some("membership") => "membership",
        Some("budget-logout") => "budget-logout",
        _ => panic!("invalid fixture phase"),
    };
    assert!(
        phase == "full" || native_auth,
        "split phases are native Auth qualification only"
    );
    assert!(
        !native_auth || selected_family != Some(ConnectorFamily::AiProvider) || phase != "full",
        "AI post-effect checks and membership lifecycle must use independent existing wake windows"
    );
    assert!(
        phase != "effect-only" || (native_auth && r2d2_mode),
        "effect-only is the independent persistent R2D2 fixture"
    );
    if phase == "budget-logout" {
        assert!(native_auth && !r2d2_mode && std::env::var("AMF_PLATFORM_AUTH_RACK").as_deref() == Ok("1"));
        #[cfg(feature = "native-auth")]
        {
            let fixture = native.as_ref().expect("actual native Auth fixture");
            fixture.exhaust_member_wake_budget();
            fixture.logout_after_budget_exhausted();
            assert!(gateway_call(&socket, &session_pin, "amf/status", json!({}), session_expiry).is_err());
            assert_eq!(effect_count(), 0);
        }
    }
    let mut expected_count = 0;
    for (i, signed) in manifests.iter().enumerate() {
        if matches!(phase, "membership" | "budget-logout") {
            continue;
        }
        let m = &signed.manifest;
        if selected_family.is_some_and(|family| family != m.family) {
            continue;
        }
        let operation = m.operations.keys().next().unwrap();
        let payload = if operation == "metric.calc" {
            br#"{"samples":[1,10,4]}"#.to_vec()
        } else if operation == "ai.infer" {
            br#"{"prompt":"fixture","max_tokens":2}"#.to_vec()
        } else {
            b"{}".to_vec()
        };
        let expires = status["expires"].as_u64().unwrap().min(now() + 45) - 1;
        assert!(expires > now());
        let nonce = [81 + i as u8; 16];
        let grant = InvocationScope {
            tenant: id(TENANT),
            caller: id(&current().caller().unwrap()),
            service: id(&m.service_id),
            operation: Identifier::parse_operation(operation).unwrap(),
            argument_digest: amf_contracts::sha256_digest(&payload),
            expires_at_unix: expires,
            nonce,
            policy_revision: 7,
        };
        guard.insert(&mh_amf::grant_for(grant)).unwrap();
        let req = json!({"service":m.service_id,"operation":operation,"payload":payload,
            "revision":7,"digest":status["digest"],"nonce":nonce,"expires":expires});
        let when = Instant::now();
        let result = gateway_call(
            &socket,
            &session_pin,
            "amf/call",
            req.clone(),
            session_expiry,
        )
        .unwrap_or_else(|failure| {
            let raw = store.scan_prefix("services/");
            eprintln!(
                "dispatch diagnostic: raw scan {}",
                match raw {
                    Ok(_) => "ok",
                    Err(amf_storage::StoreError::Conflict) => "conflict/rejected",
                    Err(amf_storage::StoreError::Indeterminate) => "indeterminate",
                    Err(amf_storage::StoreError::Capacity) => "capacity",
                    Err(amf_storage::StoreError::Corrupt) => "corrupt",
                    Err(amf_storage::StoreError::Backend(ref detail))
                        if detail.contains("queue is full") =>
                        "listener busy",
                    Err(amf_storage::StoreError::Backend(_)) => "other backend error",
                    Err(_) => "other storage error",
                }
            );
            // Read-only diagnostic on the same synthetic enrolled table.
            // Do not retry the failed operation or change its authorization.
            if let Ok(raw_session) =
                libssdb::client::Session::open(&connection).and_then(|s| s.bind("amf-platform-lab"))
            {
                let endpoint = raw_session.endpoint();
                eprintln!(
                    "native limits: records={} output_bytes={} request_bytes={}",
                    endpoint.records, endpoint.output_bytes, endpoint.request_bytes
                );
                for (probe, rows) in [(211, 1), (212, 8), (213, 64)] {
                    let result = raw_session.projection_page([probe; 16], &[0, 1], None, rows);
                    eprintln!(
                        "native projection rows={rows}: {:?}",
                        result.map(|page| (page.rows.len(), page.next_after.is_some()))
                    );
                }
            }
            panic!(
                "canonical signed call: {:?}; effect count={}; elapsed={}ms",
                failure,
                effect_count(),
                when.elapsed().as_millis()
            )
        });
        if operation == "metric.calc" {
            let bytes: Vec<u8> = serde_json::from_value(result["payload"].clone()).unwrap();
            let answer: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(answer["mean"], 5);
            assert_eq!(answer["sample_count"], 3);
            #[cfg(feature = "r2d2-provider")]
            if let Some((bridge, _)) = &r2d2_bridge {
                assert_eq!(
                    answer["audit_head"],
                    bridge.lock().unwrap().governance().ledger().head_hash()
                );
            }
        } else if operation == "ai.infer" {
            let bytes: Vec<u8> = serde_json::from_value(result["payload"].clone()).unwrap();
            let infer: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(infer["metadata_digest"], m.metadata_digest().unwrap());
            assert_eq!(infer["tokens"], 2);
        } else {
            assert_eq!(result["payload"], json!([123, 125]));
        }
        expected_count += 1;
        assert_eq!(effect_count(), expected_count);
        #[cfg(feature = "r2d2-provider")]
        let metric_request = req.clone();
        let effect_ms = when.elapsed().as_millis();
        if phase == "effect-only" {
            println!("SIGNED-PLATFORM-R2D2-PERSISTENT-EFFECT-PASS effect={effect_ms}ms");
            continue;
        }
        let replay_start = Instant::now();
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/call", req, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(effect_count(), expected_count);
        #[cfg(feature = "r2d2-provider")]
        if let Some((bridge, grant_id)) = &r2d2_bridge {
            bridge.lock().unwrap().revoke_grant(grant_id);
            let next_nonce = [99; 16];
            let fresh_expiry = status["expires"].as_u64().unwrap().min(now() + 30) - 1;
            guard
                .insert(&mh_amf::grant_for(InvocationScope {
                    tenant: id(TENANT),
                    caller: id(&current().caller().unwrap()),
                    service: id(&m.service_id),
                    operation: Identifier::parse_operation(operation).unwrap(),
                    argument_digest: amf_contracts::sha256_digest(&payload),
                    expires_at_unix: fresh_expiry,
                    nonce: next_nonce,
                    policy_revision: 7,
                }))
                .unwrap();
            let mut revoked = metric_request;
            revoked["nonce"] = json!(next_nonce);
            revoked["expires"] = json!(fresh_expiry);
            assert!(matches!(
                gateway_call(&socket, &session_pin, "amf/call", revoked, session_expiry),
                Err(terminal_zhip::GatewayFailure::Denied)
            ));
            assert_eq!(effect_count(), expected_count);
            println!("R2D2-PLATFORM-INDEPENDENT-GOVERNANCE-REVOKED-PASS");
        }
        println!(
            "SIGNED-PLATFORM-FAMILY-{}-PASS effect={}ms replay-denied={}ms",
            i + 1,
            effect_ms,
            replay_start.elapsed().as_millis()
        );
    }
    #[cfg(feature = "native-auth")]
    if let Some(fixture) = native
        .as_ref()
        .filter(|_| phase == "full" || phase == "membership")
    {
        fixture.revoke_policy();
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/status",
                json!({}),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        fixture.renew_policy();
        assert!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/status",
                json!({}),
                session_expiry
            )
            .is_ok()
        );
        fixture.revoke_token();
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/status",
                json!({}),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(effect_count(), expected_count);
        println!("NATIVE-AUTH-MEMBERSHIP-AND-REVOCATION-PASS");
    }
    if owner_mode && !native_auth {
        let revoked = &manifests[0].manifest;
        let reader = port
            .publisher_trust(owner.verifying_key().to_bytes())
            .unwrap();
        assert!(reader.public_key(revoked).is_some());
        let key = publisher_record_key(revoked).unwrap();
        let exact = store.get(&key).unwrap().unwrap();
        store.compare_delete(&key, &exact).unwrap();
        assert!(reader.public_key(revoked).is_none());
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/status",
                json!({}),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(effect_count(), expected_count);
        println!("OWNER-PUBLISHER-PROVISIONING-AND-REVOCATION-PASS");
    }
    if let Some((stop, runner)) = manual {
        drop(stop);
        runner.join().unwrap();
    }
    assert_eq!(
        expected_count,
        if matches!(phase, "membership" | "budget-logout") {
            0
        } else if selected_family.is_some() {
            1
        } else {
            3
        }
    );
    println!("PLATFORM-SIGNED-CANONICAL-NATIVE-PASS phase={phase} effects={expected_count}");
}

struct ExactLocalPolicy(CanonicalInvocationScope, Arc<AtomicUsize>);
impl AmfEffectBoundary for ExactLocalPolicy {
    fn authorize_effect(
        &self,
        pin: &AmfCataloguePin,
        scope: &CanonicalInvocationScope,
        e: AmfEffect,
        at: u64,
    ) -> Result<(), AmfEffectDenial> {
        self.1.fetch_add(1, Ordering::SeqCst);
        if *scope == self.0
            && pin.tenant == TENANT
            && pin.app_router == ROUTER
            && pin.policy_revision == scope.policy_revision
            && e == AmfEffect::Write
            && at < scope.expires_at_unix
        {
            Ok(())
        } else {
            Err(AmfEffectDenial::Denied)
        }
    }
}

#[test]
#[ignore = "requires isolated native SSDB and the pinned read-only ARM64 local model artifacts"]
fn actual_platform_local_cpu_with_signed_manifest() {
    use zero_horizon_amf_upstream::{
        InferResult,
        local::{Host as LocalHost, LocalCpu},
    };
    use zero_workload::{WorkloadBinding, WorkloadRuntime};
    let root = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_ROOT").unwrap());
    let connection = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_CONNECTION").unwrap());
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("amf-platform-native.")
    );
    assert_eq!(
        fs::read_to_string(root.join("fixture-marker")).unwrap(),
        "AMF_PLATFORM_NATIVE_V1
"
    );
    assert!(
        connection
            .canonicalize()
            .unwrap()
            .starts_with(root.canonicalize().unwrap().join("db"))
    );
    let worker = PathBuf::from(std::env::var_os("AMF_PLATFORM_LAB_WORKER").unwrap());
    assert!(worker.is_absolute());
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&worker).unwrap())),
        std::env::var("AMF_PLATFORM_LAB_WORKER_SHA").unwrap()
    );
    let signed = signed_manifests()
        .into_iter()
        .find(|s| s.manifest.family == ConnectorFamily::AiProvider)
        .unwrap();
    let manifest = &signed.manifest;
    let metadata = manifest.metadata_digest().unwrap();
    assert_ne!(metadata, LocalCpu::metadata_digest());
    let store: Arc<dyn KvStore> =
        Arc::new(SsdbKvStore::open_table(&connection, "amf-platform-lab").unwrap());
    DurableServiceRegistry::from_store(store.clone())
        .register(
            &ServiceSpec {
                service_id: id("ai.local-inference"),
                kind: ServiceKind::Custom,
                tenant_id: id(TENANT),
                app_router_id: id(ROUTER),
                operations: vec!["ai.infer".into()],
                write_operations: vec!["ai.infer".into()],
                max_payload_bytes: 4096,
                max_result_bytes: 8192,
            },
            7,
        )
        .unwrap();
    DurableCatalogue::from_store(store.clone())
        .publish_metadata(&ServiceRecord {
            tenant: id(TENANT),
            service: id("ai.local-inference"),
            provider: id("ai.local-llm"),
            revision: 7,
            metadata_digest: metadata.clone(),
        })
        .unwrap();
    store
        .compare_put(
            &connector_record_key(TENANT, ROUTER, "ai.local-inference").unwrap(),
            None,
            &signed.encode().unwrap(),
        )
        .unwrap();
    let owner = SigningKey::from_bytes(&[93; 32]);
    let owner_record = PublisherAuthorization::for_manifest(
        manifest,
        SigningKey::from_bytes(&SIGNING).verifying_key().to_bytes(),
        manifest.issued_at_unix,
        manifest.expires_at_unix,
    )
    .unwrap();
    store
        .compare_put(
            &publisher_record_key(manifest).unwrap(),
            None,
            &owner_record.encode(owner.sign(&owner_record.signing_bytes()).to_bytes()),
        )
        .unwrap();
    #[cfg(feature = "r2d2-provider")]
    let composed = std::env::var("AMF_PLATFORM_R2D2").ok().as_deref() == Some("1");
    #[cfg(feature = "r2d2-provider")]
    let metric_fixture = if composed {
        let mut metric = signed.clone();
        metric.manifest.service_id = zero_horizon_r2d2_metric::SERVICE.into();
        metric.manifest.provider_id = "ai.r2d2".into();
        metric.manifest.operations =
            [(zero_horizon_r2d2_metric::OPERATION.into(), AmfEffect::Write)].into();
        metric.manifest.max_payload_bytes = 1024;
        metric.manifest.max_result_bytes = 1024;
        metric.signature = SigningKey::from_bytes(&SIGNING)
            .sign(&metric.manifest.signing_bytes().unwrap())
            .to_bytes();
        let m = &metric.manifest;
        DurableServiceRegistry::from_store(store.clone())
            .register(
                &ServiceSpec {
                    service_id: id(&m.service_id),
                    kind: ServiceKind::Custom,
                    tenant_id: id(TENANT),
                    app_router_id: id(ROUTER),
                    operations: m.operations.keys().cloned().collect(),
                    write_operations: m.operations.keys().cloned().collect(),
                    max_payload_bytes: 1024,
                    max_result_bytes: 1024,
                },
                7,
            )
            .unwrap();
        DurableCatalogue::from_store(store.clone())
            .publish_metadata(&ServiceRecord {
                tenant: id(TENANT),
                service: id(&m.service_id),
                provider: id(&m.provider_id),
                revision: 7,
                metadata_digest: m.metadata_digest().unwrap(),
            })
            .unwrap();
        store
            .compare_put(
                &connector_record_key(TENANT, ROUTER, &m.service_id).unwrap(),
                None,
                &metric.encode().unwrap(),
            )
            .unwrap();
        let auth = PublisherAuthorization::for_manifest(
            m,
            SigningKey::from_bytes(&SIGNING).verifying_key().to_bytes(),
            m.issued_at_unix,
            m.expires_at_unix,
        )
        .unwrap();
        store
            .compare_put(
                &publisher_record_key(m).unwrap(),
                None,
                &auth.encode(owner.sign(&auth.signing_bytes()).to_bytes()),
            )
            .unwrap();
        Some(metric)
    } else {
        None
    };
    let cpu_budget_gap = std::env::var("AMF_PLATFORM_CPU_BUDGET_GAP").as_deref() == Ok("1");
    let native_auth = std::env::var("AMF_PLATFORM_NATIVE_AUTH").ok().as_deref() == Some("1");
    if cpu_budget_gap {
        assert!(native_auth);
        assert_eq!(std::env::var("AMF_PLATFORM_AUTH_RACK").as_deref(), Ok("1"));
        assert_eq!(std::env::var("AMF_PLATFORM_ASYNC").as_deref(), Ok("1"));
        #[cfg(feature = "r2d2-provider")]
        panic!("CPU budget gap excludes R2D2");
    }
    #[cfg(not(feature = "native-auth"))]
    assert!(!native_auth);
    #[cfg(feature = "r2d2-provider")]
    assert!(
        !native_auth || !composed,
        "isolated native CPU fixture does not spend metric wakes"
    );
    #[cfg(feature = "native-auth")]
    let native = native_auth.then(|| native_auth_fixture::NativeFixture::new(&root));
    #[allow(unused_mut)]
    let mut session_identity: Arc<dyn Identity> = Arc::new(SessionAuthority);
    #[allow(unused_mut)]
    let mut session_pin = PIN;
    #[allow(unused_mut)]
    let mut session_expiry = now() + 120;
    #[cfg(feature = "native-auth")]
    if let Some(f) = &native {
        session_identity = f.identity.clone();
        session_pin = f.pin;
        session_expiry = f.expires;
    }
    let payload = json!({"prompt":"Once upon a time","max_tokens":8})
        .to_string()
        .into_bytes();
    let expires = now() + 45;
    let scope = CanonicalInvocationScope {
        tenant: TENANT.into(),
        caller: current().caller().unwrap(),
        service: "ai.local-inference".into(),
        operation: "ai.infer".into(),
        argument_digest: amf_contracts::sha256_digest(&payload),
        expires_at_unix: expires,
        nonce: [85; 16],
        policy_revision: 7,
    };
    LaboratoryGuard::from_store(store.clone())
        .insert(&mh_amf::grant_for(InvocationScope {
            tenant: id(TENANT),
            caller: id(&scope.caller),
            service: id(&scope.service),
            operation: Identifier::parse_operation(&scope.operation).unwrap(),
            argument_digest: scope.argument_digest.clone(),
            expires_at_unix: expires,
            nonce: scope.nonce,
            policy_revision: 7,
        }))
        .unwrap();
    let port = Arc::new(SsdbCanonicalAmfPort::open(&connection, "amf-platform-lab").unwrap());
    // Never modify the original pinned artifact. Use a disposable copy
    // to prove that owner readback checks current integrity, not a startup
    // Boolean, and restore the exact bytes before the actual inference.
    let original_model = PathBuf::from(std::env::var("LLM_LAB_MODEL").unwrap());
    let copied_model_dir = root.join("diagnostic-model");
    fs::create_dir(&copied_model_dir).unwrap();
    let copied_model = copied_model_dir.join(original_model.file_name().unwrap());
    fs::copy(&original_model, &copied_model).unwrap();
    let effect_policy_entries = Arc::new(AtomicUsize::new(0));
    let host = LocalHost {
        model: LocalCpu::open(
            std::env::var("LLM_LAB_BIN").unwrap(),
            copied_model.to_str().unwrap().to_owned(),
        )
        .unwrap(),
        runtime: WorkloadRuntime::host_os(7),
        binding: WorkloadBinding {
            tenant: TENANT.into(),
            app: APP.into(),
            publisher: PUBLISHER.into(),
            manifest_id: LocalCpu::metadata_digest(),
            manifest_version: "1".into(),
            provider: "ai.local-llm".into(),
            capability: "ai.local-inference".into(),
            policy_generation: 7,
            task_attempt: 1,
        },
        policy: Arc::new(ExactLocalPolicy(scope.clone(), effect_policy_entries.clone())),
    };
    #[cfg(feature = "r2d2-provider")]
    let mut metric_control = None;
    let publisher_trust = port
        .publisher_trust(owner.verifying_key().to_bytes())
        .unwrap();
    let fallback_observer: zero_horizon_amf_upstream::DenialObserver =
        Arc::new(|phase, denial| eprintln!("local canonical phase={phase} denial={denial:?}"));
    #[cfg(feature = "r2d2-provider")]
    let backend = {
        if let Some(metric) = metric_fixture {
            use mini_horizon_canonical_runtime::gateway::Observation;
            let mut adapter = port.build_adapter(60);
            let at = now();
            let pin = port
                .refresh_catalogue(&mut adapter, TENANT, ROUTER, 7, at, 60)
                .unwrap();
            let descriptors = adapter.discover(TENANT, ROUTER, at).unwrap();
            let mut bridge = r2d2_bridge::HBridge::new(b"disposable-composed-platform");
            bridge.register_worker(Box::new(r2d2_fabric::MetricCalcDroid::new(
                "meter", "node", 1,
            )));
            let grant = bridge
                .issue_grant(
                    &[r2d2_core::WorkerCapability::new(
                        zero_horizon_r2d2_metric::OPERATION,
                    )],
                    60,
                )
                .unwrap();
            let grant_id = grant.id.clone();
            let bridge = Arc::new(std::sync::Mutex::new(bridge));
            let metric_payload = br#"{"samples":[1,10,4]}"#.to_vec();
            for nonce in [[86; 16], [87; 16], [88; 16]] {
                LaboratoryGuard::from_store(store.clone())
                    .insert(&mh_amf::grant_for(InvocationScope {
                        tenant: id(TENANT),
                        caller: id(&current().caller().unwrap()),
                        service: id(zero_horizon_r2d2_metric::SERVICE),
                        operation: Identifier::parse_operation(zero_horizon_r2d2_metric::OPERATION)
                            .unwrap(),
                        argument_digest: amf_contracts::sha256_digest(&metric_payload),
                        expires_at_unix: expires,
                        nonce,
                        policy_revision: 7,
                    }))
                    .unwrap();
            }
            let binding = zero_horizon_r2d2_metric::SignedMetricBinding {
                owner: current(),
                session_pin,
                identity: session_identity.clone(),
                policy: Arc::new(Effect {
                    expected: current(),
                    manifests: vec![metric.clone()],
                    called: AtomicUsize::new(0),
                }),
                bridge: bridge.clone(),
                grant,
                manifest: metric.manifest,
                catalogue: Observation {
                    pin,
                    services: descriptors,
                },
            };
            metric_control = Some((bridge, grant_id, metric_payload));
            Arc::new(
                PlatformTerminalGateway::with_local_cpu_and_r2d2(
                    port,
                    zh_ids::TenantId::new(TENANT).unwrap(),
                    ROUTER.into(),
                    owner.verifying_key().to_bytes(),
                    zero_horizon_amf_upstream::platform::LocalCpuBinding { host, manifest },
                    binding,
                    Some(fallback_observer),
                )
                .unwrap(),
            )
        } else {
            Arc::new(
                PlatformTerminalGateway::with_local_cpu(
                    port,
                    zh_ids::TenantId::new(TENANT).unwrap(),
                    ROUTER.into(),
                    Arc::new(SessionAuthority),
                    publisher_trust,
                    zero_horizon_amf_upstream::platform::LocalCpuBinding { host, manifest },
                    Some(fallback_observer),
                )
                .unwrap(),
            )
        }
    };
    #[cfg(not(feature = "r2d2-provider"))]
    let backend = Arc::new(
        PlatformTerminalGateway::with_local_cpu(
            port,
            zh_ids::TenantId::new(TENANT).unwrap(),
            ROUTER.into(),
            session_identity.clone(),
            publisher_trust,
            zero_horizon_amf_upstream::platform::LocalCpuBinding { host, manifest },
            Some(fallback_observer),
        )
        .unwrap(),
    );
    let mut runtime = HostRuntime::create(
        root.join("platform"),
        &worker,
        [9; 32],
        zero_workload::OperatingMode::HostOs,
    )
    .unwrap();
    let tenant = zh_ids::TenantId::new(TENANT).unwrap();
    let app = zh_ids::ClientId::new(APP).unwrap();
    let publisher = zh_ids::PublisherId::new(PUBLISHER).unwrap();
    let signer = LocalEd25519Authority::from_seed([9; 32]);
    let enrollment = signer.sign_enrollment(&tenant, &app, &publisher, public_from_seed(&SEED));
    let identity = runtime
        .enroll_signed(
            &enrollment,
            platform_amf::CAPABILITY,
            platform_amf::OPERATION,
        )
        .unwrap();
    runtime
        .register_capability_provider(
            &tenant,
            platform_amf::CAPABILITY,
            platform_amf::PROVIDER,
            platform_amf::OPERATION,
        )
        .unwrap();
    let action = platform_amf::action_for(APP);
    runtime
        .register_action(
            &tenant,
            &app,
            &publisher,
            &action,
            platform_amf::CAPABILITY,
            None,
        )
        .unwrap();
    runtime
        .issue_grant(
            &identity,
            &action,
            platform_amf::CAPABILITY,
            platform_amf::OPERATION,
            None,
        )
        .unwrap();
    drop(runtime);
    let socket = root.join("platform.sock");
    let status_path = root.join("platform-status.json");
    let args = vec![
        "--mode=host-os".into(),
        "--platform-amf=enabled".into(),
        "--seed-byte=9".into(),
        "--data-dir".into(),
        root.join("platform").display().to_string(),
        "--socket".into(),
        socket.display().to_string(),
        "--worker".into(),
        worker.display().to_string(),
        "--status-file".into(),
        status_path.display().to_string(),
    ];
    let startup = std::thread::spawn(move || {
        zh_platform::runtime_startup::run_with_platform_amf(args, Some(backend))
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(bytes) = fs::read(&status_path) {
            let status: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status["platform_amf_state"], "bound");
            assert_eq!(status["fully_zero_activated"], false);
            break;
        }
        assert!(!startup.is_finished() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(25));
    }

    let owner_control = |change: Option<(&str, bool, u64)>| {
        use zh_platform::ipc_client::{OwnerIpcClient, empty_request};
        let mut cli = OwnerIpcClient::connect(&socket).unwrap();
        let mut req = empty_request(if change.is_some() {
            "local_amf_toggle"
        } else {
            "local_amf_status"
        });
        if let Some((target, enabled, revision)) = change {
            req.input =
                json!({"target":target,"enabled":enabled,"expected_revision":revision}).to_string();
        }
        let resp = cli.call(req).unwrap();
        resp.ok
            .then(|| serde_json::from_str::<Value>(&resp.body).unwrap())
    };
    let controls = owner_control(None).unwrap();
    assert_eq!(controls["local-llm"]["effective"], true);
    assert_eq!(controls["endpoint"]["effective"], true);
    assert_eq!(controls["anp_ready"], false);
    assert_eq!(controls["routing"]["mode"], "local_standalone");
    assert_eq!(controls["routing"]["remote_data_plane_ready"], false);
    assert!(controls["diagnostics"]["catalogue"].is_null());
    let model = &controls["diagnostics"]["local_llm"];
    assert_eq!(model["state"], "stopped");
    assert_eq!(model["artifact_integrity_verified"], true);
    let original_bytes = fs::read(&copied_model).unwrap();
    let mut altered = original_bytes.clone();
    altered[0] ^= 1;
    fs::write(&copied_model, altered).unwrap();
    let changed = owner_control(None).unwrap();
    assert_eq!(changed["diagnostics"]["local_llm"]["state"], "stopped");
    assert_eq!(
        changed["diagnostics"]["local_llm"]["artifact_integrity_verified"],
        false
    );
    fs::write(&copied_model, original_bytes).unwrap();
    assert_eq!(
        owner_control(None).unwrap()["diagnostics"]["local_llm"]["artifact_integrity_verified"],
        true
    );
    println!("LOCAL-RAW-PINNED-ARTIFACT-INTEGRITY-READBACK-PASS");
    assert_eq!(model["model_name"], "stories260K-f32.gguf");
    assert_eq!(model["context_tokens"], 512);
    assert_eq!(model["threads"], 1);
    assert_eq!(
        model["artifact_metadata_digest"],
        LocalCpu::metadata_digest()
    );
    #[cfg(feature = "r2d2-provider")]
    if composed {
        assert_eq!(controls["diagnostics"]["r2d2"]["mode"], "embedded");
        assert_eq!(
            controls["diagnostics"]["r2d2"]["qualification"],
            "deterministic_metric_only"
        );
    }

    let status = gateway_call(
        &socket,
        &session_pin,
        "amf/status",
        json!({}),
        session_expiry,
    )
    .unwrap();
    let catalogue = owner_control(None).unwrap()["diagnostics"]["catalogue"].clone();
    assert_eq!(catalogue["digest"], status["digest"]);
    assert_eq!(catalogue["revision"], status["revision"]);
    assert_eq!(catalogue["services"], status["services"]);
    assert_eq!(catalogue["within_observed_expiry"], true);
    assert!(catalogue.get("session_pin").is_none() && catalogue.get("payload").is_none());
    #[cfg(feature = "r2d2-provider")]
    if let Some((bridge, grant_id, metric_payload)) = &metric_control {
        assert_eq!(status["services"].as_array().unwrap().len(), 2);
        let metric_req = json!({"service":zero_horizon_r2d2_metric::SERVICE,"operation":zero_horizon_r2d2_metric::OPERATION,
            "payload":metric_payload,"nonce":([86u8;16]),"revision":7,"digest":status["digest"],"expires":expires});
        let mut crossed = metric_req.clone();
        crossed["operation"] = json!("ai.infer");
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/call", crossed, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        let metric_result = gateway_call(
            &socket,
            &session_pin,
            "amf/call",
            metric_req,
            session_expiry,
        )
        .unwrap();
        let metric_bytes: Vec<u8> =
            serde_json::from_value(metric_result["payload"].clone()).unwrap();
        let answer: Value = serde_json::from_slice(&metric_bytes).unwrap();
        assert_eq!(answer["mean"], 5);
        assert_eq!(bridge.lock().unwrap().fabric().total_executions(), 1);
        assert_eq!(controls["r2d2"]["effective"], true);
        let disabled = owner_control(Some(("r2d2", false, 1))).unwrap();
        assert_eq!(disabled["r2d2"]["effective"], false);
        assert_eq!(disabled["local-llm"]["effective"], true);
        let next = json!({"service":zero_horizon_r2d2_metric::SERVICE,"operation":zero_horizon_r2d2_metric::OPERATION,
            "payload":metric_payload,"nonce":([88u8;16]),"revision":7,"digest":status["digest"],"expires":expires});
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/call",
                next.clone(),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(bridge.lock().unwrap().fabric().total_executions(), 1);
        assert!(owner_control(Some(("r2d2", true, 1))).is_none());
        let reenabled = owner_control(Some(("r2d2", true, 2))).unwrap();
        assert_eq!(reenabled["r2d2"]["effective"], true);
        assert!(gateway_call(&socket, &session_pin, "amf/call", next, session_expiry).is_ok());
        assert_eq!(bridge.lock().unwrap().fabric().total_executions(), 2);
        bridge.lock().unwrap().revoke_grant(grant_id);
        let revoked = json!({"service":zero_horizon_r2d2_metric::SERVICE,"operation":zero_horizon_r2d2_metric::OPERATION,
            "payload":metric_payload,"nonce":([87u8;16]),"revision":7,"digest":status["digest"],"expires":expires});
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/call", revoked, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(bridge.lock().unwrap().fabric().total_executions(), 2);
        println!(
            "COMPOSED-R2D2-PASS native-disable-reenable-crossed-operation-and-revoked-grant-denied"
        );
    }
    let req = json!({"service":"ai.local-inference","operation":"ai.infer","payload":payload,"nonce":scope.nonce,"revision":7,"digest":status["digest"],"expires":expires});
    let asynchronous = std::env::var("AMF_PLATFORM_ASYNC").ok().as_deref() == Some("1");
    #[cfg(feature = "native-auth")]
    if cpu_budget_gap {
        let fixture = native.as_ref().expect("actual canonical native Auth");
        assert_eq!(effect_policy_entries.load(Ordering::SeqCst), 0);
        fixture.exhaust_member_wake_budget();
        // The request and session must still be current; a stale request is
        // not evidence of the required budget refusal.
        assert!(now() < expires && expires < session_expiry);
        assert!(now() < status["expires"].as_u64().unwrap());
        assert_eq!(
            gateway_call(&socket, &session_pin, "amf/submit", req.clone(), session_expiry)
                .unwrap()["state"], "pending"
        );
        let withheld = loop {
            assert!(now() < expires, "exact CPU attempt expired before readback");
            match gateway_call(&socket, &session_pin, "amf/result", req.clone(), session_expiry) {
                Ok(v) if v["state"] == "pending" => std::thread::sleep(Duration::from_millis(100)),
                Ok(v) => break v,
                Err(e) => panic!("owned CPU gap readback refused: {e:?}"),
            }
        };
        assert_eq!(withheld["state"], "outcome_withheld");
        assert!(withheld.get("result").is_none());
        // The existing provider boundary cannot spawn without this independent
        // policy check. Prove the exhausted identity never reached it.
        assert_eq!(effect_policy_entries.load(Ordering::SeqCst), 0);
        assert_eq!(owner_control(None).unwrap()["diagnostics"]["local_llm"]["state"], "stopped");
        use zh_platform::durable::{DurableStore, FileDurableStore};
        let store = FileDurableStore::open(root.join("platform/durable")).unwrap();
        let snapshot = store.get("runtime.snapshot").unwrap().unwrap();
        let snapshot: Value = serde_json::from_slice(&snapshot.payload).unwrap();
        let records = snapshot["owned_amf"].as_array().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["state"], "OutcomeWithheld");
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/submit", req, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        assert_eq!(effect_policy_entries.load(Ordering::SeqCst), 0);
        println!("E5-NATIVE-CPU-EXHAUSTED-WITHHELD-PASS no effect-policy entry, no result, replay denied");
        drop(startup);
        return;
    }
    let result = if asynchronous {
        let poll = |session: &[u8; 32], request: Value| {
            loop {
                assert!(now() < expires, "owned inference poll deadline");
                match gateway_call(
                    &socket,
                    session,
                    "amf/result",
                    request.clone(),
                    session_expiry,
                ) {
                    Ok(r) if r["state"] == "pending" => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    Ok(r) => break r,
                    // Only retrieve the same reserved result. Never retry an
                    // ambiguous effect request.
                    Err(terminal_zhip::GatewayFailure::Transport) => {
                        std::thread::sleep(Duration::from_millis(100))
                    }
                    Err(e) => panic!("owned result refused: {e:?}"),
                }
            }
        };
        assert_eq!(
            gateway_call(
                &socket,
                &[36; 32],
                "amf/submit",
                req.clone(),
                session_expiry
            )
            .unwrap()["state"],
            "pending"
        );
        assert_eq!(poll(&[36; 32], req.clone())["state"], "outcome_withheld");
        let started = Instant::now();
        assert_eq!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/submit",
                req.clone(),
                session_expiry
            )
            .unwrap()["state"],
            "pending"
        );
        let submitted = started.elapsed();
        assert!(
            submitted < Duration::from_secs(3),
            "submit blocked on effect: {submitted:?}"
        );
        // The exact wrong session cannot observe the valid owner's payload.
        let refused = poll(&[36; 32], req.clone());
        assert_eq!(refused["state"], "outcome_withheld");
        assert!(refused.get("result").is_none());
        let mut altered = req.clone();
        altered["payload"] = json!(b"wrong prompt".to_vec());
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/result", altered, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        let complete = poll(&session_pin, req.clone());
        assert_eq!(complete["state"], "complete");
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/submit",
                req.clone(),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        println!(
            "OWNED-ASYNC-SUBMIT-PASS submit={}ms result={}ms",
            submitted.as_millis(),
            started.elapsed().as_millis()
        );
        complete["result"].clone()
    } else {
        assert!(matches!(
            gateway_call(&socket, &[36; 32], "amf/call", req.clone(), session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        gateway_call(
            &socket,
            &session_pin,
            "amf/call",
            req.clone(),
            session_expiry,
        )
        .unwrap()
    };
    let bytes: Vec<u8> = serde_json::from_value(result["payload"].clone()).unwrap();
    let out: InferResult = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(out.metadata_digest, metadata);
    assert_eq!(out.nonce, scope.nonce);
    assert_eq!(out.request_digest, scope.argument_digest);
    assert!(!out.text.trim().is_empty() && (1..=8).contains(&out.tokens));
    let receipt = out.workload_receipt.as_ref().unwrap();
    assert!(receipt.verify_host_managed());
    assert_eq!(receipt.attempt, 1);
    assert!(matches!(
        gateway_call(
            &socket,
            &session_pin,
            "amf/call",
            req.clone(),
            session_expiry
        ),
        Err(terminal_zhip::GatewayFailure::Denied)
    ));
    // Read the existing runtime-owned verified durable snapshot independently
    // after the actual IPC response, not an in-memory test assertion.
    use zh_platform::durable::{DurableStore, FileDurableStore};
    let durable = FileDurableStore::open(root.join("platform/durable")).unwrap();
    let snapshot = durable.get("runtime.snapshot").unwrap().unwrap();
    let state: Value = serde_json::from_slice(&snapshot.payload).unwrap();
    let owned = state["owned_amf"].as_array().unwrap();
    // Exact metric effects now share the same durable nonce/custody ledger.
    // Two authorized metric results and one revoked metric attempt precede
    // the two CPU records; the crossed pair and disabled ingress reserve none.
    #[cfg(feature = "r2d2-provider")]
    let (metric_records, metric_withheld) = if composed { (3, 1) } else { (0, 0) };
    #[cfg(not(feature = "r2d2-provider"))]
    let (metric_records, metric_withheld) = (0, 0);
    assert_eq!(owned.len(), 2 + metric_records);
    assert_eq!(
        owned
            .iter()
            .filter(|r| r["state"] == "OutcomeWithheld")
            .count(),
        1 + metric_withheld
    );
    let expected = Sha256::digest(serde_json::to_string(&result).unwrap().as_bytes()).to_vec();
    assert_eq!(
        owned
            .iter()
            .filter(|r| r["state"]["ResultDigest"] == json!(expected))
            .count(),
        1
    );
    for record in owned {
        assert_eq!(record["tenant"], TENANT);
        assert_eq!(record["app"], APP);
        assert!(record.get("session_pin").is_none() && record.get("payload").is_none());
    }
    println!("OWNED-AI-DURABLE-RESULT-PASS one-digest-one-withheld-no-replay");
    assert_eq!(
        owner_control(None).unwrap()["diagnostics"]["local_llm"]["state"],
        "stopped"
    );

    #[cfg(feature = "r2d2-provider")]
    if composed && asynchronous {
        let status = owner_control(Some(("local-llm", false, 1))).unwrap();
        assert_eq!(status["local-llm"]["effective"], false);
        assert_eq!(status["r2d2"]["effective"], true);
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/result",
                req.clone(),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        let status = owner_control(Some(("local-llm", true, 2))).unwrap();
        assert_eq!(status["local-llm"]["effective"], true);
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/result",
                req.clone(),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        let global = owner_control(Some(("endpoint", false, 1))).unwrap();
        assert_eq!(global["endpoint"]["effective"], false);
        assert_eq!(global["local-llm"]["effective"], false);
        assert!(matches!(
            gateway_call(
                &socket,
                &session_pin,
                "amf/status",
                json!({}),
                session_expiry
            ),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        let global = owner_control(Some(("endpoint", true, 2))).unwrap();
        assert_eq!(global["local-llm"]["effective"], true);
        println!("NATIVE-AI-AND-AMF-CONTROLS-PASS independent-and-old-result-fenced");
    }

    #[cfg(feature = "native-auth")]
    if let Some(f) = &native {
        assert!(asynchronous, "native CPU qualification uses async");
        f.revoke_policy();
        assert!(matches!(
            gateway_call(&socket, &session_pin, "amf/result", req, session_expiry),
            Err(terminal_zhip::GatewayFailure::Denied)
        ));
        println!("OWNED-ASYNC-NATIVE-AUTH-POLICY-REVOKED-PASS");
    }

    // Failed authenticated catalogue discovery clears the observation. It
    // cannot leave a misleading current catalogue display in the owner panel.
    assert!(matches!(
        gateway_call(&socket, &[36; 32], "amf/status", json!({}), session_expiry),
        Err(terminal_zhip::GatewayFailure::Denied)
    ));
    assert!(owner_control(None).unwrap()["diagnostics"]["catalogue"].is_null());
    println!(
        "OWNER-AMF-AI-READBACK-PASS signed-catalogue-model-profile-revoked-observation-cleared"
    );
    println!(
        "PLATFORM-LOCAL-CPU-PASS bytes={} sampled={} receipt={} replay-denied",
        out.text.len(),
        out.tokens,
        hex::encode(receipt.execution)
    );
    drop(startup); // isolated test executable exits; no live process.
}
