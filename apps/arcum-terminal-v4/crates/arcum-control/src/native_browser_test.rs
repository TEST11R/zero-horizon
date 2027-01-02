
// AI work, NOT RELEASE, not independently reviewed by a human specialist.
use super::*;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node and Playwright; binds isolated loopback port 39446"]
async fn browser_account_signin_isolated_loopback() {
    use arcum_store::{
        account_store::{AccountStore, initialize_empty_accounts_rack, TABLE},
        mapper::{Protection, Visibility, RackIdentity},
        ship_authority::{MEMBERSHIP_TABLE, bootstrap::{Bootstrap, initialize_empty_ship_lab}},
    };
    use libssdb::client::{Endpoint, provision_local};

    let dir = std::env::temp_dir().join(format!("t4-browser-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    struct Lab(PathBuf);
    impl Drop for Lab {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
    }
    let _lab = Lab(dir.clone());
    let bind = std::env::var("T4_BROWSER_BIND").unwrap_or_else(|_| "127.0.0.1:39446".into());
    assert!(bind.parse::<SocketAddr>().unwrap().ip().is_loopback());
    let probe = std::net::TcpListener::bind(&bind).expect("isolated browser test port is busy");
    drop(probe);
    let origin = format!("https://{bind}");

    let ship = Uuid::new_v4();
    let platform = Uuid::new_v4();
    let master = Uuid::new_v4();
    let conn = provision_local(&dir.join("ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
    let account_conn = provision_local(&dir.join("accounts"), "accounts", &[(TABLE, 6)]).unwrap();
    let route = |tenant, purpose, path: &Path| RackRoute {
        scope: ScopeKey { tenant, purpose, policy_revision: 1 },
        visibility: Visibility::Private,
        protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(&Endpoint::read(path).unwrap()),
    };
    let sr = route(ship, Purpose::TenantAuthority, &conn);
    let ar = route(platform, Purpose::ZeroAppAccounts, &account_conn);
    let routes = RouteRegistry::validate_bridge_accounts_lab(vec![sr, ar]).unwrap();
    let at = now().unwrap();
    initialize_empty_ship_lab(&routes, sr.scope, &conn, Bootstrap {
        master, membership: Uuid::new_v4(), visibility_grant: Uuid::new_v4(),
        reason: Uuid::new_v4(), now: at, visibility_expires: at + 3600,
    }, true).unwrap();
    initialize_empty_accounts_rack(&routes, ar.scope, &account_conn, true, at).unwrap();

    let write = |path: &Path, value: &serde_json::Value| {
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true)
            .mode(0o600).open(path).unwrap();
        f.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    };
    let token = [21u8; 32];
    let sessions = dir.join("sessions.json");
    write(&sessions, &serde_json::json!({"sessions":[{
        "user":master,"ship":ship,"hash":token_hash(&token),"expires":at+3600,"active":true
    }]}));
    let config = dir.join("bridge.json");
    write(&config, &serde_json::json!({
        "bind":bind,"https_origin":origin,"route":sr,"connection":conn,"sessions":sessions,
        "types":[{"id":"host","version":1}],"relations":[],"tools":[],"issuers":[],
        "accounts":{"route":ar,"connection":account_conn}
    }));

    let accounts = AccountStore::open(&routes, ar.scope, &account_conn).unwrap();
    let mut report = Vec::new();
    let mut failed = false;
    for phase in 1..=3 {
        let server_config = config.clone();
        let server = tokio::spawn(async move { serve_native(&server_config).await });
        let start = Instant::now();
        loop {
            if std::net::TcpStream::connect(&bind).is_ok() { break; }
            if server.is_finished() {
                panic!("isolated native runtime stopped: {:?}", server.await);
            }
            assert!(start.elapsed() < Duration::from_secs(15), "isolated runtime did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let script = std::env::var("T4_BROWSER_SCRIPT")
            .unwrap_or_else(|_| format!("{}/../../tests/account_signin_browser.cjs", env!("CARGO_MANIFEST_DIR")));
        let tools = std::env::var("T4_BROWSER_TOOLS")
            .unwrap_or_else(|_| "/data/zeromium-build/grok-hourly/tools".into());
        let node = format!("{tools}/node/bin/node");
        let (d, b, o) = (dir.clone(), bind.clone(), origin.clone());
        let t = tools.clone();
        let mut child = tokio::task::spawn_blocking(move || {
            std::process::Command::new(node)
                .arg(script)
                .env("T4_PHASE", phase.to_string())
                .env("T4_STATE", d.join("browser-state.json"))
                .env("T4_BIND", b)
                .env("T4_ORIGIN", o)
                .env("T4_TOOLS", t)
                .env("PLAYWRIGHT_BROWSERS_PATH", format!("{tools}/ms-playwright"))
                .env("TMPDIR", &d)
                .env("HOME", &d)
                .output()
                .unwrap()
        });
        let mut upgraded = false;
        let mut upgrade_error = None;
        let output = loop {
            tokio::select! {
                output = &mut child => break output.unwrap(),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    let request = dir.join("upgrade-request");
                    if phase == 1 && !upgraded && request.exists() {
                        upgraded = true;
                        use arcum_domain::zero_app_client::{MembershipLevel, MembershipType};
                        let id: Uuid = fs::read_to_string(&request).unwrap().trim().parse().unwrap();
                        match accounts.set_membership_level(id, master, MembershipLevel::Lvl2, MembershipType::Subscription, now().unwrap()) {
                            Ok(_) => fs::write(dir.join("upgrade-done"), b"ok").unwrap(),
                            Err(e) => {
                                upgrade_error = Some(format!("{e:?}"));
                                fs::write(dir.join("upgrade-done"), b"failed").unwrap();
                            }
                        }
                    }
                }
            }
        };
        if let Some(e) = upgrade_error { eprintln!("fixture upgrade failed: {e}"); }
        print!("{}", String::from_utf8_lossy(&output.stdout));
        eprint!("{}", String::from_utf8_lossy(&output.stderr));
        server.abort();
        let _ = server.await;
        for _ in 0..100 {
            if let Ok(l) = std::net::TcpListener::bind(&bind) { drop(l); break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !output.status.success() {
            failed = true;
            break;
        }
        report.push(phase);
        if phase == 2 {
            let state: serde_json::Value =
                serde_json::from_slice(&fs::read(dir.join("browser-state.json")).unwrap()).unwrap();
            let id: Uuid = serde_json::from_value(state["crewId"].clone()).unwrap();
            accounts.ban_account(id, master, Some("synthetic browser test".into()), now().unwrap())
                .unwrap();
        }
    }
    assert!(!failed, "browser acceptance failed after phases {report:?}");
}
