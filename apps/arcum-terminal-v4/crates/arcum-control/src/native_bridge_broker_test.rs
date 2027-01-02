//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! In-process handler regression only. No login, TLS, listener or provider.
use super::{BridgeCatalog, NativeBridge, VerifiedAccount, now};
use arcum_store::{
    mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    ship_authority::{
        MEMBERSHIP_TABLE,
        bootstrap::{Bootstrap, initialize_empty_ship_lab},
        connectors::ShipConnectorStore,
        enrollment::ShipEnrollmentStore,
        runtime_registry::ShipRuntimeRegistry,
    },
    vault::{TABLE, VaultKey, VaultStore, initialize_empty_vault_rack},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use libssdb::client::{Endpoint, Profile, provision_local, provision_local_with_profile};
use serde_json::{Value, json};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://127.0.0.1:39444";
const FIXTURE: &str = "synthetic-availability-only";

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn post(
    router: &Router,
    account: Option<&VerifiedAccount>,
    path: &str,
    body: Value,
    expected: StatusCode,
) -> Vec<u8> {
    let mut request = Request::post(path)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    if let Some(account) = account {
        request.extensions_mut().insert(account.clone());
    }
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), expected);
    let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
    assert!(!bytes.windows(FIXTURE.len()).any(|w| w == FIXTURE.as_bytes()));
    bytes.to_vec()
}


#[tokio::test]
#[ignore = "driven by the ssdb-grid broker_process_end_to_end rehearsal"]
async fn gateway_routes_use_real_lab_broker() {
    use arcum_domain::vault_custody::{
        VaultCustodyClient, VaultCustodyOutcome, VaultCustodyResponse,
        read_vault_custody_request, write_vault_custody_response,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let dir = PathBuf::from(std::env::var_os("T4_COORDINATION_DIR").expect("coordination directory"));
    let invoke = std::env::var("T4_GATEWAY_ACTION").unwrap() == "invoke";
    let publish = |name: &str, value: Value| {
        let tmp = dir.join(format!("{name}.tmp"));
        fs::write(&tmp, serde_json::to_vec(&value).unwrap()).unwrap();
        fs::rename(tmp, dir.join(name)).unwrap();
    };
    let path = dir.join("gateway");
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let root = Scratch(path);
    let ship = Uuid::new_v4();
    let master = Uuid::new_v4();
    let sc = provision_local(&root.0.join("ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
    let vc = provision_local_with_profile(
        &root.0.join("vault"),
        "vault",
        &[(TABLE, 6)],
        Profile::Vault,
    )
    .unwrap();
    let route = |conn: &std::path::Path, purpose, protection| RackRoute {
        scope: ScopeKey { tenant: ship, purpose, policy_revision: 1 },
        visibility: Visibility::Private,
        protection,
        identity: RackIdentity::from_endpoint(&Endpoint::read(conn).unwrap()),
    };
    let sr = route(&sc, Purpose::TenantAuthority, Protection::Protected);
    let vr = route(&vc, Purpose::TenantCritical, Protection::Critical);
    let routes = RouteRegistry::validate_bridge_lab(vec![sr, vr]).unwrap();
    let at = now().unwrap();
    initialize_empty_ship_lab(
        &routes,
        sr.scope,
        &sc,
        Bootstrap {
            master,
            membership: Uuid::new_v4(),
            visibility_grant: Uuid::new_v4(),
            reason: Uuid::new_v4(),
            now: at,
            visibility_expires: at + 3600,
        },
        true,
    )
    .unwrap();
    initialize_empty_vault_rack(&routes, vr.scope, &vc, true).unwrap();

    let vault = VaultStore::open_with_key(
        &routes,
        vr.scope,
        &vc,
        VaultKey::from_bytes([42; 32]).unwrap(),
    )
    .unwrap();
    let bridge = NativeBridge::new(
        ShipRuntimeRegistry::open(&routes, sr.scope, &sc).unwrap(),
        BridgeCatalog {
            types: Default::default(),
            relations: Default::default(),
            tools: vec![],
            issuers: vec![],
        },
    )
    .with_vault(vault)
    .with_connectors(ShipConnectorStore::open(&routes, sr.scope, &sc).unwrap())
    .with_install_tokens(
        ShipEnrollmentStore::open(&routes, sr.scope, &sc).unwrap(),
        ORIGIN.into(),
    );


    let socket = dir.join("broker.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
    let capture_dir = dir.clone();
    let interceptor = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let q = read_vault_custody_request(&mut s).unwrap();
        let tmp = capture_dir.join("captured.tmp");
        fs::write(&tmp, serde_json::to_vec(&q).unwrap()).unwrap();
        fs::rename(tmp, capture_dir.join("captured.json")).unwrap();
        let response = VaultCustodyResponse {
            version: 1,
            request: q.digest().unwrap(),
            outcome: VaultCustodyOutcome::Denied,
            provider_status: None,
            closure: None,
        };
        
        write_vault_custody_response(&mut s, &response).unwrap();
    });

    let expiry = at + 120;
    let amf: super::AmfUpstream = Arc::new(move |_, _, _, _, method, _| {
        assert_eq!(method, "amf/status", "lab request must not use generic provider calls");
        Ok(json!({
            "revision":7,"digest":"ab".repeat(32),"expires":expiry,
            "guard":"required_per_call","anp_ready":false,
            "services":[{"service":"fixture","provider":"ai.openai","operations":["health","ai.infer"]}]
        }))
    });
    let app = bridge.with_amf_upstream(amf)
        .with_lab_vault_custody(VaultCustodyClient::new(&socket).unwrap())
        .router();
    let account = VerifiedAccount::from_authenticated_account(master, at + 3600)
        .unwrap().with_session_pin([7; 32]).with_ships(ship, vec![ship]);
    let registration = json!({"provider":"open_ai","name":"Broker rehearsal",
        "expected_ship":ship,"expected_pilot":master,"secret_value":FIXTURE});
    let result = post(&app, Some(&account), "/v4/gateway/providers", registration, StatusCode::CREATED).await;
    let registered: Value = serde_json::from_slice(&result).unwrap();
    let id = registered["binding"]["id"].as_str().unwrap().to_string();

    let params = json!({
        "service":"fixture","operation":if invoke {"ai.infer"} else {"health"},
        "expires":at + 60,"revision":7,"digest":"ab".repeat(32),
        "nonce":vec![9u8;16],"payload":b"fixture".to_vec()
    });
    let route = if invoke {"/v4/gateway/invoke".to_string()} else {format!("/v4/gateway/providers/{id}/test")};
    let body = |p: &Value| if invoke {json!({"provider_id":id,"params":p})} else {json!({"probe":p})};
    post(&app, None, &route, body(&params), StatusCode::UNAUTHORIZED).await;
    // First request only captures the Gateway's wire format so the laboratory
    // approvers can sign exactly that request. The interceptor executes nothing.
    post(&app, Some(&account), &route, body(&params), StatusCode::FORBIDDEN).await;
    interceptor.join().unwrap();
    fs::remove_file(&socket).unwrap();
    // The ssdb-grid fixture waits for captured.json and starts after the
    // Gateway signals that its capture socket has been released.
    publish("released.json", json!({"released":true}));
    let start = Instant::now();
    while !dir.join("ready.json").exists() {
        assert!(start.elapsed() < Duration::from_secs(20), "broker did not become ready");
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut altered = params.clone();
    altered["payload"] = json!(b"changed".to_vec());
    altered["nonce"] = json!(vec![10u8;16]);
    post(&app, Some(&account), &route, body(&altered), StatusCode::FORBIDDEN).await;
    let success = post(&app, Some(&account), &route, body(&params), StatusCode::OK).await;
    assert_eq!(serde_json::from_slice::<Value>(&success).unwrap(),
        json!({"provider_status":204,"vault_closed":true}));
    post(&app, Some(&account), &route, body(&params), StatusCode::FORBIDDEN).await;
    assert!(!success.windows(27).any(|w| w == b"synthetic-worker-credential"));
    publish("done.json", json!({"ok":true}));
}
