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
async fn gateway_vault_availability_in_process() {
    let path = std::env::temp_dir().join(format!("gateway-vault-{}", Uuid::new_v4()));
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
    let app = NativeBridge::new(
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
    )
    .router();
    let account = VerifiedAccount::from_authenticated_account(master, at + 3600)
        .unwrap()
        .with_session_pin([7; 32])
        .with_ships(ship, vec![ship]);
    let registration = json!({"provider":"open_ai","name":"Availability fixture",
        "expected_ship":ship,"expected_pilot":master,"secret_value":FIXTURE});
    let providers = "/v4/gateway/providers";
    post(&app, None, providers, registration.clone(), StatusCode::UNAUTHORIZED).await;
    let result = post(&app, Some(&account), providers, registration, StatusCode::CREATED).await;
    let registered: Value = serde_json::from_slice(&result).unwrap();
    assert_eq!(registered["has_vault_secret"], true);
    let id = registered["binding"]["id"].as_str().unwrap();
    let test = format!("{providers}/{id}/test");
    let requests = [
        (test.as_str(), json!({})),
        ("/v4/gateway/invoke", json!({"provider_id":id,"params":{}})),
    ];
    let table = root.0.join("vault/apps/vault/tables/vault-v1.json");
    let original = fs::read(&table).unwrap();
    // Only this private bundled fixture is altered. The Rack is idle
    // between requests. Re-read the restored envelope through both routes.
    for fault in ["valid", "missing", "crossed", "tampered", "malformed", "restored"] {
        let mut doc: Value = serde_json::from_slice(&original).unwrap();
        let rows = doc["rows"].as_object_mut().unwrap();
        let index = rows
            .iter()
            .find(|(_, row)| row["values"][2]["Text"] == "SECRET_V1")
            .unwrap()
            .0
            .clone();
        if fault == "missing" {
            rows.remove(&index);
        } else if !matches!(fault, "valid" | "restored") {
            let field = &mut rows.get_mut(&index).unwrap()["values"][3]["Text"];
            let mut env: Value = serde_json::from_str(field.as_str().unwrap()).unwrap();
            match fault {
                "crossed" => env["metadata"]["ship_id"] = json!(Uuid::new_v4()),
                "tampered" => {
                    let mut bytes = hex::decode(env["ciphertext_hex"].as_str().unwrap()).unwrap();
                    bytes[0] ^= 1;
                    env["ciphertext_hex"] = json!(hex::encode(bytes));
                }
                "malformed" => env["tag_hex"] = json!("00"),
                _ => unreachable!(),
            }
            *field = Value::String(env.to_string());
        }
        let valid = matches!(fault, "valid" | "restored");
        if valid {
            fs::write(&table, &original).unwrap();
        } else {
            fs::write(&table, serde_json::to_vec(&doc).unwrap()).unwrap();
        }
        let status = if valid || fault == "malformed" {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::FORBIDDEN
        };
        for (path, body) in &requests {
            let raw = post(&app, Some(&account), path, body.clone(), status).await;
            if valid {
                let value: Value = serde_json::from_slice(&raw).unwrap();
                assert_eq!(value, json!({"outcome":"unavailable","retryable":false}));
            } else {
                assert!(raw.is_empty());
            }
        }
    }
    // Every authenticated Gateway test/invoke outcome is persisted without
    // request parameters or credential material. The unauthenticated
    // registration above creates no Gateway audit record.
    let membership = fs::read_to_string(
        root.0.join("ship/apps/ship/tables").join(format!("{MEMBERSHIP_TABLE}.json")),
    ).unwrap();
    let doc: Value = serde_json::from_str(&membership).unwrap();
    let mut logs: Vec<arcum_domain::connectors::ConnectorInvocationLog> = doc["rows"]
        .as_object().unwrap().values()
        .filter_map(|row| {
            let body = row["values"][2]["Text"].as_str()?;
            serde_json::from_str::<arcum_domain::connectors::ConnectorInvocationLog>(body).ok()
        }).collect();
    logs.sort_by(|a,b| a.tool_name.cmp(&b.tool_name));
    assert_eq!(logs.len(), 12);
    for tool in [
        "gateway.invoke.http_403",
        "gateway.invoke.http_503",
        "gateway.provider_test.http_403",
        "gateway.provider_test.http_503",
    ] {
        assert_eq!(logs.iter().filter(|l| l.tool_name == tool).count(), 3, "{tool}");
    }
    for log in &logs {
        assert_eq!(log.ship_id, ship);
        assert_eq!(log.pilot_id, master);
        assert_eq!(log.connector_id.to_string(), id);
        assert_eq!(log.request_count, 0);
    }
    assert!(!membership.contains(FIXTURE));
    post(&app, None, "/v4/gateway/invoke", json!({"provider_id":id,"params":{}}), StatusCode::UNAUTHORIZED).await;
    let reopened = ShipConnectorStore::open(&routes, sr.scope, &sc).unwrap();
    let ctx = ShipRuntimeRegistry::open(&routes, sr.scope, &sc).unwrap();
    let member = ctx.select_member(master).unwrap();
    assert_eq!(reopened.list_invocation_logs(&member, 100).unwrap().len(), 12);
}
