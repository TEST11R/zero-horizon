//! Existing authenticated ZHIP only; independent effect in this test is a fixture.
mod common;
// Exact existing Terminal client source (not a surrogate protocol).
#[allow(dead_code, clippy::too_many_arguments)]
#[path = "../../../apps/arcum-terminal-v4/crates/arcum-zh-host/src/zhip.rs"]
mod terminal_zhip;
use common::*;
use mini_horizon_v2::auth::{LocalEd25519Authority, public_from_seed};
use mini_horizon_v2::bootstrap::VerifiedApp;
use mini_horizon_v2::contracts::{ClientId, PublisherId, TenantId};
use mini_horizon_v2::ipc::IpcServer;
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use mini_horizon_v2::platform_amf::{self, GatewayRequest, PlatformAmfGateway};
use serde_json::{Value, json};
use std::os::unix::net::UnixListener;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zero_workload::OperatingMode;

const APP: &str = "arcum.terminal.v4";
const PUB: &str = "arcum.official";
const SHIP: &str = "ship-a";
const PILOT: &str = "pilot-a";
const PIN: [u8; 32] = [33; 32];
const SEED: [u8; 32] = [67; 32];

#[derive(Default)]
struct OwnedGateway(AtomicUsize);
impl PlatformAmfGateway for OwnedGateway {
    fn request(&self, app: &VerifiedApp, r: &GatewayRequest) -> Option<Value> {
        if app.tenant.as_str() != TENANT
            || app.client.as_str() != APP
            || app.publisher.as_str() != PUB
            || r.session_pin != PIN
            || r.ship != SHIP
            || r.pilot != PILOT
        {
            return None;
        }
        self.0.fetch_add(1, Ordering::SeqCst);
        Some(json!({"method":r.method,"result":"synthetic platform destination"}))
    }
}
fn request(method: &str, pin: [u8; 32]) -> mini_horizon_v2::ipc::IpcRequest {
    let mut r = empty_request(platform_amf::IPC_OP);
    r.action = platform_amf::action_for(APP);
    r.capability = platform_amf::CAPABILITY.into();
    r.operation = platform_amf::OPERATION.into();
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 30;
    r.input = json!({"method":method, "session_pin":pin, "ship":SHIP, "pilot":PILOT,
        "expires":expires, "params": if method == "amf/status" { json!({}) } else { json!({"service":"fixture"}) }}).to_string();
    r
}
struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn owned_async_ingress_revocation_prevents_effect_and_result_release() {
    use platform_amf::{LiveIngress, OwnedCataloguePin, OwnedGatewayResult};
    struct Fenced {
        started: AtomicBool,
        release: AtomicBool,
        completed: AtomicBool,
        effects: AtomicUsize,
    }
    impl PlatformAmfGateway for Fenced {
        fn bound_ai_providers(&self) -> platform_amf::BoundAiProviders {
            platform_amf::BoundAiProviders {
                local_llm: true,
                r2d2: false,
            }
        }

        fn request(&self, _: &VerifiedApp, _: &GatewayRequest) -> Option<Value> {
            None
        }
        fn request_owned(
            &self,
            _: &VerifiedApp,
            _: &GatewayRequest,
            live: LiveIngress,
        ) -> Option<OwnedGatewayResult> {
            self.started.store(true, Ordering::SeqCst);
            let end = Instant::now() + Duration::from_secs(5);
            while !self.release.load(Ordering::SeqCst) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            let result = if live() && self.release.load(Ordering::SeqCst) {
                self.effects.fetch_add(1, Ordering::SeqCst);
                Some(OwnedGatewayResult {
                    value: json!({"payload":[42]}),
                    pin: OwnedCataloguePin {
                        tenant: TENANT.into(),
                        app_router: "router-a".into(),
                        generation: 7,
                        policy_revision: 7,
                        digest: "a".repeat(64),
                        expires_at_unix: u64::MAX,
                    },
                })
            } else {
                None
            };
            self.completed.store(true, Ordering::SeqCst);
            result
        }
        fn revalidate_owned_result(
            &self,
            _: &VerifiedApp,
            _: &GatewayRequest,
            _: &OwnedCataloguePin,
            live: LiveIngress,
        ) -> bool {
            live()
        }
    }
    for (revoke_before_effect, toggle_before_effect) in
        [(true, false), (false, false), (true, true)]
    {
        let scratch = Scratch(temp_dir("owned-amf-ingress-revoke"));
        let mut rt = open_runtime(&scratch.0, OperatingMode::HostOs);
        let tenant = TenantId::new(TENANT).unwrap();
        let publisher = PublisherId::new(PUB).unwrap();
        let client = ClientId::new(APP).unwrap();
        let signer = LocalEd25519Authority::from_seed(AUTH_SEED);
        let enroll = signer.sign_enrollment(&tenant, &client, &publisher, public_from_seed(&SEED));
        let identity = rt
            .enroll_signed(&enroll, platform_amf::CAPABILITY, platform_amf::OPERATION)
            .unwrap();
        rt.register_capability_provider(
            &tenant,
            platform_amf::CAPABILITY,
            platform_amf::PROVIDER,
            platform_amf::OPERATION,
        )
        .unwrap();
        let action = platform_amf::action_for(APP);
        rt.register_action(
            &tenant,
            &client,
            &publisher,
            &action,
            platform_amf::CAPABILITY,
            None,
        )
        .unwrap();
        let grant = rt
            .issue_grant(
                &identity,
                &action,
                platform_amf::CAPABILITY,
                platform_amf::OPERATION,
                None,
            )
            .unwrap();
        let gateway = Arc::new(Fenced {
            started: AtomicBool::new(false),
            release: AtomicBool::new(false),
            completed: AtomicBool::new(false),
            effects: AtomicUsize::new(0),
        });
        let socket = scratch.0.join("platform.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = IpcServer::new(rt).with_platform_amf(true, gateway.clone());
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server.serve_once(&mut stream).unwrap();
        });
        let mut client = IpcClient::connect(&socket, SEED, TENANT, APP, PUB).unwrap();
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 30;
        let params = json!({"service":"ai.local-inference","operation":"ai.infer","payload":[1,2,3],
            "revision":7,"digest":"a".repeat(64),"expires":expiry,"nonce":([13u8;16])});
        let make = |method: &str| {
            let mut r = request(method, PIN);
            r.input=json!({"method":method,"session_pin":PIN,"ship":SHIP,"pilot":PILOT,"expires":expiry,"params":params}).to_string();
            r
        };
        let submitted = client.call(make("amf/submit")).unwrap();
        assert!(submitted.ok, "submit refused: {}", submitted.error);
        let until = Instant::now() + Duration::from_secs(3);
        while !gateway.started.load(Ordering::SeqCst) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!client.call(request("amf/status", PIN)).unwrap().ok);
        let mut revoke = empty_request("revoke_grant");
        revoke.input = grant;
        if toggle_before_effect {
            for (enabled, expected_revision) in [(false, 1), (true, 2)] {
                let mut change = empty_request("local_amf_toggle");
                change.input=json!({"target":"local-llm","enabled":enabled,"expected_revision":expected_revision}).to_string();
                assert!(client.call(change).unwrap().ok);
            }
        } else if revoke_before_effect {
            assert!(client.call(revoke.clone()).unwrap().ok);
        }
        gateway.release.store(true, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(3);
        while !gateway.completed.load(Ordering::SeqCst) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        // Wait until the independent durable receipt is terminal, not just
        // until the fixture returned from the effect. This also prevents
        // cleanup while the detached worker is still writing the snapshot.
        use mini_horizon_v2::durable::{DurableStore, FileDurableStore};
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let state = FileDurableStore::open(scratch.0.join("durable"))
                .ok()
                .and_then(|s| s.get("runtime.snapshot").ok().flatten())
                .and_then(|r| serde_json::from_slice::<Value>(&r.payload).ok());
            if let Some(state) = state {
                let receipts = state["owned_amf"].as_array().unwrap();
                if let Some(r) = receipts.first() {
                    if r["state"] != "Pending" {
                        if revoke_before_effect {
                            assert_eq!(r["state"], "OutcomeWithheld");
                        } else {
                            assert!(r["state"]["ResultDigest"].is_array());
                        }
                        break;
                    }
                }
            }
            assert!(Instant::now() < until, "durable completion not visible");
            std::thread::sleep(Duration::from_millis(5));
        }
        if !revoke_before_effect {
            assert!(client.call(revoke).unwrap().ok);
        }
        assert!(!client.call(make("amf/result")).unwrap().ok);
        assert_eq!(
            gateway.effects.load(Ordering::SeqCst),
            if revoke_before_effect { 0 } else { 1 }
        );
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn existing_zhip_gateway_requires_owner_provisioning_app_mcp_and_current_platform_identity() {
    for scenario in [
        "allowed",
        "missing-grant",
        "disabled-app",
        "disabled-platform",
        "wrong-app",
        "wrong-provider",
    ] {
        let scratch = Scratch(temp_dir("platform-amf"));
        let mut rt = open_runtime(&scratch.0, OperatingMode::HostOs);
        let tenant = TenantId::new(TENANT).unwrap();
        let publisher = PublisherId::new(PUB).unwrap();
        let client = ClientId::new(APP).unwrap();
        let signer = LocalEd25519Authority::from_seed(AUTH_SEED);
        let enroll = signer.sign_enrollment(&tenant, &client, &publisher, public_from_seed(&SEED));
        let identity = rt
            .enroll_signed(&enroll, platform_amf::CAPABILITY, platform_amf::OPERATION)
            .unwrap();
        rt.register_capability_provider(
            &tenant,
            platform_amf::CAPABILITY,
            if scenario == "wrong-provider" {
                "fixture.other"
            } else {
                platform_amf::PROVIDER
            },
            platform_amf::OPERATION,
        )
        .unwrap();
        rt.register_action(
            &tenant,
            &client,
            &publisher,
            &platform_amf::action_for(APP),
            platform_amf::CAPABILITY,
            None,
        )
        .unwrap();
        if scenario != "missing-grant" {
            rt.issue_grant(
                &identity,
                &platform_amf::action_for(APP),
                platform_amf::CAPABILITY,
                platform_amf::OPERATION,
                None,
            )
            .unwrap();
        }
        if scenario == "disabled-app" {
            rt.set_app_mcp_enabled(&tenant, &client, false).unwrap();
        }
        let gateway = Arc::new(OwnedGateway::default());
        let socket = scratch.0.join("platform.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server =
            IpcServer::new(rt).with_platform_amf(scenario != "disabled-platform", gateway.clone());
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            server.serve_once(&mut stream).unwrap();
        });
        let mut client = IpcClient::connect(&socket, SEED, TENANT, APP, PUB).unwrap();
        let mut self_grant = request("amf/status", PIN);
        self_grant.op = "issue_grant".into();
        assert!(!client.call(self_grant).unwrap().ok);
        let mut fallback = request("amf/status", PIN);
        fallback.op = "invoke".into();
        assert!(!client.call(fallback).unwrap().ok);
        let mut wrong = request("amf/status", PIN);
        wrong.app = "app.other".into();
        assert!(!client.call(wrong).unwrap().ok);
        if scenario == "allowed" {
            assert!(!client.call(request("amf/status", [1; 32])).unwrap().ok);
            assert!(!client.call(request("tools/call", PIN)).unwrap().ok);
            let status = client.call(request("amf/status", PIN)).unwrap();
            assert!(status.ok, "status denied: {}", status.error);
            assert_eq!(
                serde_json::from_str::<Value>(&status.body).unwrap()["method"],
                "amf/status"
            );
            let response = client.call(request("amf/call", PIN)).unwrap();
            assert!(response.ok, "call denied: {}", response.error);
            assert_eq!(gateway.0.load(Ordering::SeqCst), 2);
        } else if scenario == "wrong-app" {
            let mut bad = request("amf/call", PIN);
            bad.tenant = "other.tenant".into();
            assert!(!client.call(bad).unwrap().ok);
            assert_eq!(gateway.0.load(Ordering::SeqCst), 0);
        } else {
            assert!(!client.call(request("amf/call", PIN)).unwrap().ok);
            assert_eq!(gateway.0.load(Ordering::SeqCst), 0);
        }
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn exact_terminal_client_and_second_app_share_one_platform_socket_without_sharing_grants() {
    const SECOND: &str = "arcum.sellxbuy";
    const SECOND_SEED: [u8; 32] = [68; 32];
    struct Shared(AtomicUsize);
    impl PlatformAmfGateway for Shared {
        fn request(&self, app: &VerifiedApp, request: &GatewayRequest) -> Option<Value> {
            let expected_pin = match app.client.as_str() {
                APP => PIN,
                SECOND => [34; 32],
                _ => return None,
            };
            if app.tenant.as_str() != TENANT
                || app.publisher.as_str() != PUB
                || request.session_pin != expected_pin
                || request.ship != SHIP
                || request.pilot != PILOT
            {
                return None;
            }
            self.0.fetch_add(1, Ordering::SeqCst);
            Some(json!({"client":app.client.as_str(),"method":request.method}))
        }
    }

    let scratch = Scratch(temp_dir("platform-amf-two-app"));
    let mut rt = open_runtime(&scratch.0, OperatingMode::HostOs);
    let tenant = TenantId::new(TENANT).unwrap();
    let publisher = PublisherId::new(PUB).unwrap();
    let signer = LocalEd25519Authority::from_seed(AUTH_SEED);
    rt.register_capability_provider(
        &tenant,
        platform_amf::CAPABILITY,
        "arcum.amf.native",
        platform_amf::OPERATION,
    )
    .unwrap();
    assert_ne!(
        platform_amf::action_for(APP),
        platform_amf::action_for(SECOND)
    );
    for (app, seed) in [(APP, SEED), (SECOND, SECOND_SEED)] {
        let client = ClientId::new(app).unwrap();
        let enroll = signer.sign_enrollment(&tenant, &client, &publisher, public_from_seed(&seed));
        let identity = rt
            .enroll_signed(&enroll, platform_amf::CAPABILITY, platform_amf::OPERATION)
            .unwrap();
        let action = platform_amf::action_for(app);
        rt.register_action(
            &tenant,
            &client,
            &publisher,
            &action,
            platform_amf::CAPABILITY,
            None,
        )
        .unwrap();
        rt.issue_grant(
            &identity,
            &action,
            platform_amf::CAPABILITY,
            platform_amf::OPERATION,
            None,
        )
        .unwrap();
    }
    let socket = scratch.0.join("platform.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let shared = Arc::new(Shared(AtomicUsize::new(0)));
    let server = IpcServer::new(rt).with_platform_amf(true, shared.clone());
    let worker = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            server.serve_once(&mut stream).unwrap();
        }
    });
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 30;
    let mut terminal =
        terminal_zhip::ZhipClient::connect_gateway(&socket, SEED, TENANT, APP, PUB).unwrap();
    let result = terminal
        .request_amf_checked(
            (TENANT, APP, PUB),
            terminal_zhip::GatewayEnvelope {
                session_pin: &PIN,
                ship: SHIP,
                pilot: PILOT,
                expires: expiry,
                method: "amf/call",
                params: json!({"service":"fixture"}),
            },
        )
        .unwrap();
    assert_eq!(result["client"], APP);
    drop(terminal);

    let mut second = IpcClient::connect(&socket, SECOND_SEED, TENANT, SECOND, PUB).unwrap();
    // The first app's action and pilot pin do not confer authority on the second.
    assert!(!second.call(request("amf/call", PIN)).unwrap().ok);
    let mut second_req = request("amf/call", PIN);
    second_req.action = platform_amf::action_for(SECOND);
    assert!(!second.call(second_req).unwrap().ok);
    let mut second_req = request("amf/call", [34; 32]);
    second_req.action = platform_amf::action_for(SECOND);
    let resp = second.call(second_req).unwrap();
    assert!(resp.ok, "second app denied: {}", resp.error);
    assert_eq!(
        serde_json::from_str::<Value>(&resp.body).unwrap()["client"],
        SECOND
    );
    assert_eq!(shared.0.load(Ordering::SeqCst), 2);
    drop(second);
    worker.join().unwrap();
}
