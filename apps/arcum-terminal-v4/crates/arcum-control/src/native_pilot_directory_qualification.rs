//! Actual native operator-session and Pilot-directory qualification without a
//! TCP listener. Synthetic test data only. AI work, NOT RELEASE, not
//! independently reviewed by a human specialist.
use super::*;
use arcum_domain::ship_invitation::InvitationRequest;
use arcum_store::{
    ENROLL_POLICY,
    mapper::{Protection, RackIdentity, ScopeKey, Visibility},
    ship_authority::{
        MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE, PilotMutation, ShipAuthorityReader,
        ShipAuthorityWriter, bootstrap::{Bootstrap, initialize_empty_ship_lab},
        invitation::ShipInvitationStore,
    },
};
use axum::{body::{Body, to_bytes}, http::Method};
use libssdb::client::Endpoint;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::{fs::{DirBuilderExt, OpenOptionsExt}, net::UnixStream},
    process::{Child, Command, Stdio},
};
use tower::ServiceExt;

const ORIGIN: &str = "https://terminal-directory-fixture.invalid";
const MASTER_TOKEN: [u8; 32] = [11; 32];
const CREW_TOKEN: [u8; 32] = [22; 32];
const FOREIGN_TOKEN: [u8; 32] = [33; 32];

struct Fixture {
    app: Router,
    _lab: Lab,
    ship: Uuid,
    master: Uuid,
    crew: Uuid,
    recipient: Uuid,
    invitation: Uuid,
    policy: u64,
}

struct Lab {
    engine: Option<Child>,
    root: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        if let Some(mut engine) = self.engine.take() {
            let _ = engine.kill();
            let _ = engine.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run(bin: &Path, args: &[&str]) {
    let result = Command::new(bin).args(args).output().unwrap();
    assert!(result.status.success(), "native fixture command failed: {}", args[0]);
}

fn fixture() -> Fixture {
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified engine"));
    let expected = std::env::var("ARCUM_SSDB_SHA256").expect("qualified engine SHA256");
    assert_eq!(format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())), expected);
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("private guarded lab directory"));
    let root = parent.join(format!("br-dir-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut lab = Lab { root: root.clone(), engine: None };
    let db = root.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec!["enroll".to_string(), dbs.into(), "ship".into(), "private".into()];
    args.extend(ENROLL_POLICY.iter().map(|(k,v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let conn = db.join("apps/ship/connection");
    let ep = Endpoint::read(&conn).unwrap();
    lab.engine = Some(Command::new(&bin).args(["serve", dbs])
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(root.join("engine.log")).unwrap()))
        .spawn().unwrap());
    let engine = lab.engine.as_mut().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while UnixStream::connect(&ep.socket).is_err() {
        assert!(engine.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(30));
    }
    let ship = Uuid::new_v4();
    let master = Uuid::new_v4();
    let crew = Uuid::new_v4();
    let recipient = Uuid::new_v4();
    let invitation = Uuid::new_v4();
    let scope = ScopeKey { tenant: ship, purpose: Purpose::TenantAuthority, policy_revision: 1 };
    let route = RackRoute {
        scope, visibility: Visibility::Private, protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(&ep),
    };
    let routes = RouteRegistry::validate(vec![route]).unwrap();
    let n = now().unwrap();
    initialize_empty_ship_lab(
        &routes, scope, &conn,
        Bootstrap {
            master, membership: Uuid::new_v4(), visibility_grant: Uuid::new_v4(),
            reason: Uuid::new_v4(), now: n, visibility_expires: n + 3600,
        },
        true,
    ).unwrap();
    let reader = ShipAuthorityReader::open(&routes, scope, &conn).unwrap();
    let ctx = reader.memberships(scope).unwrap().select(master).unwrap();
    let writer = ShipAuthorityWriter::open(&routes, scope, &conn).unwrap();
    let new_scope = writer.mutate(&ctx, Uuid::new_v4(),
        PilotMutation::Add { membership: Uuid::new_v4(), user: crew },
    ).unwrap().new_scope;
    drop((writer, reader));
    let routes = RouteRegistry::validate(vec![RackRoute { scope: new_scope, ..route }]).unwrap();
    let reader = ShipAuthorityReader::open(&routes, new_scope, &conn).unwrap();
    let ctx = reader.memberships(new_scope).unwrap().select(master).unwrap();
    let invites = ShipInvitationStore::open(&routes, new_scope, &conn).unwrap();
    invites.issue(&ctx, InvitationRequest {
        id: invitation, recipient, membership: Uuid::new_v4(), issued: n, expires: n+3600,
    }, &[91; 32]).unwrap();
    drop((reader, invites));
    let registry = ShipRuntimeRegistry::open(&routes, new_scope, &conn).unwrap();
    // Same private operator session representation as the existing login. The
    // fixture does not teach the application to mint, rotate or provision tokens.
    let path = root.join("operator-sessions.json");
    let foreign_ship = Uuid::new_v4();
    let records = [
        (master, ship, MASTER_TOKEN),
        (crew, ship, CREW_TOKEN),
        (Uuid::new_v4(), foreign_ship, FOREIGN_TOKEN),
    ];
    let sessions: Vec<_> = records.into_iter().map(|(user, ship, token)| json!({
        "user":user, "ship":ship, "hash":token_hash(&token),
        "expires": n+3600, "active":true,
    })).collect();
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    file.write_all(&serde_json::to_vec(&json!({"sessions":sessions})).unwrap()).unwrap();
    file.sync_all().unwrap();
    let auth = Arc::new(Auth {
        path, ship, origin: ORIGIN.into(), registry: registry.clone(),
        slots: Arc::new(tokio::sync::Semaphore::new(16)),
        login_slots: Arc::new(tokio::sync::Semaphore::new(4)),
    });
    let bridge = NativeBridge::new(registry, BridgeCatalog {
        types: HashSet::from([ResourceType { id:"server".into(), version:1 }]),
        relations: HashSet::new(), tools: vec![], issuers: vec![],
    });
    Fixture {
        app: operator_bridge_router(bridge, auth), _lab: lab, ship, master, crew,
        recipient, invitation, policy: new_scope.policy_revision,
    }
}

async fn login_cookie(app: &Router, token: [u8; 32]) -> Option<HeaderValue> {
    let response = app.clone().oneshot(Request::builder()
        .method(Method::POST).uri("/v4/session")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("token={}", hex::encode(token)))).unwrap()).await.unwrap();
    if response.status() != StatusCode::SEE_OTHER { return None; }
    let cookie = response.headers().get(header::SET_COOKIE)?.to_str().ok()?;
    assert!(cookie.contains("; Secure; HttpOnly; SameSite=Strict;"));
    cookie.split(';').next()?.parse().ok()
}
async fn directory(app: &Router, cookie: Option<&HeaderValue>, origin: &str, ship: Uuid, policy: u64) -> Response {
    let mut req = Request::builder().method(Method::POST).uri("/v4/ship/pilots/directory")
        .header(header::ORIGIN, origin).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie { req = req.header(header::COOKIE, cookie); }
    app.clone().oneshot(req.body(Body::from(json!({"ship":ship,"policy_revision":policy}).to_string()))
        .unwrap()).await.unwrap()
}

#[tokio::test]
async fn actual_native_operator_directory_router() {
    let f = fixture();
    let master = login_cookie(&f.app, MASTER_TOKEN).await.expect("existing operator login");
    let crew = login_cookie(&f.app, CREW_TOKEN).await.expect("existing Crew login");
    assert!(login_cookie(&f.app, FOREIGN_TOKEN).await.is_none());
    for (cookie, origin, ship, policy, expected) in [
        (None, ORIGIN, f.ship, f.policy, StatusCode::UNAUTHORIZED),
        (Some(&crew), ORIGIN, f.ship, f.policy, StatusCode::FORBIDDEN),
        (Some(&master), "https://foreign.invalid", f.ship, f.policy, StatusCode::FORBIDDEN),
        (Some(&master), ORIGIN, Uuid::new_v4(), f.policy, StatusCode::FORBIDDEN),
        (Some(&master), ORIGIN, f.ship, f.policy-1, StatusCode::FORBIDDEN),
    ] {
        assert_eq!(directory(&f.app, cookie, origin, ship, policy).await.status(), expected);
    }
    let response = directory(&f.app, Some(&master), ORIGIN, f.ship, f.policy).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let body = to_bytes(response.into_body(), 262144).await.unwrap();
    let view: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(view["ship"], json!(f.ship));
    assert_eq!(view["policy_revision"], f.policy);
    let pilots = view["pilots"].as_array().unwrap();
    assert_eq!(pilots.len(),2);
    assert!(pilots.iter().any(|m| m["user_id"] == json!(f.master) && m["role"] == "Master"));
    assert!(pilots.iter().any(|m| m["user_id"] == json!(f.crew) && m["role"] == "Crew"));
    let pending = view["pending"].as_array().unwrap();
    assert_eq!(pending.len(),1);
    assert_eq!(pending[0]["id"], json!(f.invitation));
    assert_eq!(pending[0]["recipient"], json!(f.recipient));
    assert!(pending[0].get("digest").is_none());
    assert!(pending[0].get("secret").is_none());
    let page = f.app.clone().oneshot(Request::builder().uri("/v4/bridge")
        .header(header::COOKIE, &master).body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert!(String::from_utf8(to_bytes(page.into_body(),262144).await.unwrap().to_vec())
        .unwrap().contains("id=\"pilot-directory\""));
}

async fn invitation_request(
    app: &Router, cookie: Option<&HeaderValue>, origin: &str, path: &str, body: Value,
) -> Response {
    let mut request = Request::builder().method(Method::POST).uri(path)
        .header(header::ORIGIN, origin).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie { request = request.header(header::COOKIE, cookie); }
    app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap()
}

#[tokio::test]
async fn actual_native_master_issues_once_and_revokes_invitation() {
    let f = fixture();
    let master = login_cookie(&f.app, MASTER_TOKEN).await.expect("existing Master login");
    let crew = login_cookie(&f.app, CREW_TOKEN).await.expect("existing Crew login");
    let issue = "/v4/ship/invitations/issue";
    let revoke = "/v4/ship/invitations/revoke";
    let id = Uuid::new_v4();
    let recipient = Uuid::new_v4();
    let body = json!({"ship":f.ship,"policy_revision":f.policy,
        "request":id,"recipient":recipient,"ttl_seconds":600});
    for (cookie, origin, expected) in [
        (None, ORIGIN, StatusCode::UNAUTHORIZED),
        (Some(&crew), ORIGIN, StatusCode::FORBIDDEN),
        (Some(&master), "https://foreign.invalid", StatusCode::FORBIDDEN),
    ] {
        assert_eq!(invitation_request(&f.app, cookie, origin, issue, body.clone()).await.status(), expected);
    }
    for (field, value, expected) in [
        ("ship", json!(Uuid::new_v4()), StatusCode::FORBIDDEN),
        ("policy_revision", json!(f.policy-1), StatusCode::FORBIDDEN),
        ("recipient", json!(f.crew), StatusCode::FORBIDDEN),
        ("ttl_seconds", json!(0), StatusCode::BAD_REQUEST),
        ("ttl_seconds", json!(86401), StatusCode::BAD_REQUEST),
    ] {
        let mut denied = body.clone();
        denied[field] = value;
        assert_eq!(invitation_request(&f.app, Some(&master), ORIGIN, issue, denied).await.status(), expected);
    }
    let response = invitation_request(&f.app, Some(&master), ORIGIN, issue, body.clone()).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    let issued: Value = serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(issued["invitation"]["id"], json!(id));
    assert_eq!(issued["invitation"]["recipient"], json!(recipient));
    assert_eq!(issued["invitation"]["issuer"], json!(f.master));
    assert_eq!(issued["invitation"]["state"], "Pending");
    assert_eq!(issued["session_issued"], false);
    assert!(issued["invitation"].get("digest").is_none());
    let secret = issued["secret"].as_str().unwrap();
    assert!(secret.len() == 64 && hex::decode(secret).is_ok() && secret != "00".repeat(32));
    let duplicate = invitation_request(&f.app, Some(&master), ORIGIN, issue, body).await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert!(!String::from_utf8_lossy(&to_bytes(duplicate.into_body(), 8192).await.unwrap()).contains(secret));
    let view = directory(&f.app, Some(&master), ORIGIN, f.ship, f.policy).await;
    let bytes = to_bytes(view.into_body(), 262144).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(secret));
    let view: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(view["pending"].as_array().unwrap().iter().any(|m| m["id"] == json!(id)));
    let revoke_body = json!({"ship":f.ship,"policy_revision":f.policy,
        "invitation":id,"request":Uuid::new_v4()});
    assert_eq!(invitation_request(&f.app, Some(&crew), ORIGIN, revoke, revoke_body.clone()).await.status(), StatusCode::FORBIDDEN);
    let response = invitation_request(&f.app, Some(&master), ORIGIN, revoke, revoke_body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains(secret));
    let revoked: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(revoked["state"], "Revoked");
    let view = directory(&f.app, Some(&master), ORIGIN, f.ship, f.policy).await;
    let view: Value = serde_json::from_slice(&to_bytes(view.into_body(), 262144).await.unwrap()).unwrap();
    assert!(!view["pending"].as_array().unwrap().iter().any(|m| m["id"] == json!(id)));
    assert_eq!(view["pilots"].as_array().unwrap().len(), 2);
}

/// Browser interception transports the real product router over private
/// subprocess pipes. It serves zero synthetic HTTP responses, no local TCP
/// server, no proxy to live services. Only the test's own native Unix RACK runs.
#[tokio::test]
#[ignore = "requires sandboxed Chromium and Python Playwright"]
async fn actual_native_operator_directory_chromium() {
    let f = fixture();
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../ui/server-components/native-pilot-directory-browser.py");
    let mut child = Command::new("timeout").args(["120s", "python3"])
        .arg(script).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let output = BufReader::new(child.stdout.take().unwrap());
    writeln!(input,"{}",json!({
        "ship":f.ship,"master":f.master,"crew":f.crew,"recipient":f.recipient,"policy":f.policy,
    })).unwrap();
    input.flush().unwrap();
    for line in output.lines() {
        let line = line.unwrap();
        assert!(line.len() <= 262144);
        let msg: Value = serde_json::from_str(&line).unwrap();
        let path = msg["path"].as_str().unwrap();
        assert!(path.starts_with('/') && !path.starts_with("//") && path.len() <= 2048);
        let method = msg["method"].as_str().unwrap();
        assert!(matches!(method, "GET" | "POST" | "HEAD"));
        if method == "POST" {
            assert!(matches!(path, "/v4/session" | "/v4/signout" | "/v4/ship/pilots/directory"));
        }
        let mut builder = Request::builder().uri(path).method(method);
        for (key, value) in msg["headers"].as_object().unwrap() {
            assert!(matches!(key.as_str(),"cookie"|"authorization"|"origin"|"content-type"|"accept"|"referer"));
            builder = builder.header(key.as_str(),value.as_str().unwrap());
        }
        let response = f.app.clone().oneshot(builder.body(Body::from(
            msg["body"].as_str().unwrap_or("").to_owned()
        )).unwrap()).await.unwrap();
        let (parts, body) = response.into_parts();
        let mut headers = serde_json::Map::new();
        for (name, value) in &parts.headers {
            if name != header::CONTENT_LENGTH {
                headers.insert(name.to_string(),json!(value.to_str().unwrap()));
            }
        }
        let body = String::from_utf8(to_bytes(body, 4*1024*1024).await.unwrap().to_vec()).unwrap();
        writeln!(input,"{}",json!({"status":parts.status.as_u16(),"headers":headers,"body":body})).unwrap();
        input.flush().unwrap();
    }
    assert!(child.wait().unwrap().success(), "actual Chromium directory qualification failed");
}
