//! Actual independent Auth process against stock Zero Horizon owner IPC.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use super::*;
use mini_horizon_canonical_runtime::auth_session::SESSION_ACTION;
use std::{
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    process::{Child, Command, Stdio},
};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
use zh_platform::ipc_client::{OwnerIpcClient, empty_request};

const AUTH_SHA: &str = "ddffdfaac49504ba8a27614df8a2bcbb0881a8011e8b0bc19831dece9846606b";
const AUD: &str = "https://terminal-lab.invalid/api";
const CALLBACK: &str = "https://terminal-lab.invalid/callback";
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn private(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
fn sha(path: &Path) -> String {
    let mut file = fs::File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut chunk = [0; 65536];
    loop {
        let n = file.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    format!("{:x}", hasher.finalize())
}
fn owner(socket: &Path, op: &str, value: Value) -> zh_platform::ipc::IpcResponse {
    let mut client = OwnerIpcClient::connect(socket).unwrap();
    let mut request = empty_request(op);
    request.input = value.to_string();
    client.call(request).unwrap()
}
struct Api {
    issuer: String,
    agent: ureq::Agent,
}
impl Api {
    fn new(issuer: String, der: &[u8]) -> Self {
        let anchor = Certificate::from_der(der).to_owned();
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .root_certs(RootCerts::new_with_certs(&[anchor]))
            .build();
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .proxy(None)
            .max_redirects(0)
            .max_idle_connections(0)
            .timeout_connect(Some(Duration::from_secs(3)))
            .timeout_global(Some(Duration::from_secs(10)))
            .tls_config(tls)
            .build();
        Self {
            issuer,
            agent: ureq::Agent::new_with_config(config),
        }
    }
    fn health(&self) -> Option<Value> {
        let mut reply = self
            .agent
            .get(format!("{}/health", self.issuer))
            .call()
            .ok()?;
        if reply.status() != 200 {
            return None;
        }
        let bytes = reply
            .body_mut()
            .with_config()
            .limit(32768)
            .read_to_vec()
            .ok()?;
        serde_json::from_slice(&bytes).ok()
    }
    fn post(&self, path: &str, body: Value, bearer: Option<&str>) -> Value {
        let mut req = self
            .agent
            .post(format!("{}{path}", self.issuer))
            .header("Content-Type", "application/json");
        if let Some(bearer) = bearer {
            req = req.header("Authorization", format!("Bearer {bearer}"));
        }
        let mut reply = req
            .send(body.to_string())
            .unwrap_or_else(|_| panic!("actual Auth POST refused: {path}"));
        assert_eq!(reply.status(), 200, "actual Auth POST status: {path}");
        let bytes = reply
            .body_mut()
            .with_config()
            .limit(32768)
            .read_to_vec()
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
    fn revoke_rule(&self, id: &str, bearer: &str) {
        let response = self
            .agent
            .delete(format!("{}/v1/policy/{id}", self.issuer))
            .header("Authorization", format!("Bearer {bearer}"))
            .call();
        assert!(
            response.is_ok_and(|r| r.status() == 200),
            "actual policy deletion refused"
        );
    }
}

pub(super) fn run(root: &Path, connection: &Path, worker: &Path, owner_key: [u8; 32]) {
    assert_eq!(
        fs::read_to_string(root.join("fixture-marker")).unwrap(),
        "AMF_PLATFORM_NATIVE_V1\n"
    );
    let auth_connection = PathBuf::from(
        std::env::var_os("AMF_PLATFORM_AUTH_CONNECTION").expect("independent Auth rack required"),
    )
    .canonicalize()
    .unwrap();
    assert!(auth_connection.starts_with(root.join("auth-db").canonicalize().unwrap()));
    assert!(!auth_connection.starts_with(root.join("db").canonicalize().unwrap()));
    let binary = PathBuf::from(
        std::env::var_os("AMF_PLATFORM_ACTUAL_AUTH_BIN")
            .expect("actual exact Auth binary required"),
    );
    assert!(binary.is_absolute() && binary.canonicalize().unwrap() == binary);
    assert_eq!(sha(&binary), AUTH_SHA);
    let trusted = root.join("real-auth");
    fs::DirBuilder::new().mode(0o700).create(&trusted).unwrap();
    let auth_data = trusted.join("auth-data");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&auth_data)
        .unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let anchor = trusted.join("auth.der");
    let key = trusted.join("auth.pkcs8");
    private(&anchor, certified.cert.der().as_ref());
    private(&key, &certified.key_pair.serialize_der());
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let issuer = format!("https://{address}");
    let mut auth = Process(
        Command::new(&binary)
            .env_clear()
            .env("ARCUM_BIND", address.to_string())
            .env("ARCUM_DATA", &auth_data)
            .env("ARCUM_ISSUER", &issuer)
            .env("ARCUM_TRUST_DOMAIN", "zero-auth-fixture.invalid")
            .env("ARCUM_HTTPS_CERT_DER", &anchor)
            .env("ARCUM_HTTPS_KEY_PKCS8", &key)
            .env("ARCUM_SSDB_CONNECTION", &auth_connection)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let api = Api::new(issuer.clone(), certified.cert.der().as_ref());
    let start = Instant::now();
    let health = loop {
        if let Some(health) = api.health() {
            break health;
        }
        assert!(
            auth.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20),
            "actual Auth did not start"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(health["storage"], "ssdb-grid");
    assert_eq!(health["bootstrapped"], false);
    let root_login = api.post(
        "/v1/bootstrap",
        json!({"name":"zero-root-lab","password":"Synthetic-zero-root-2026"}),
        None,
    );
    api.post("/v1/tenants",json!({"name":TENANT,"operator_name":"zero-operator-lab","password":"Synthetic-zero-operator-2026"}),Some(root_login["access_token"].as_str().unwrap()));
    let operator=api.post("/v1/login",json!({"tenant":TENANT,"name":"zero-operator-lab","password":"Synthetic-zero-operator-2026"}),None);
    let operator = operator["access_token"].as_str().unwrap();
    let member=api.post("/v1/principals",json!({"class":"human","name":"zero-member-lab","role":"member","password":"Synthetic-zero-member-2026","tools":[]}),Some(operator));
    let subject = member["principal"]["id"].as_str().unwrap();
    let login = api.post(
        "/v1/login",
        json!({"tenant":TENANT,"name":"zero-member-lab","password":"Synthetic-zero-member-2026"}),
        None,
    );
    let user_token = login["access_token"].as_str().unwrap();
    let registered = api.post(
        "/v1/oauth/register",
        json!({"name":"zero-terminal-client","redirect_uris":[CALLBACK],"public":true}),
        Some(operator),
    );
    let client = registered["client_id"].as_str().unwrap();
    let rule=api.post("/v1/policy",json!({"effect":"allow","principal":format!("id:{subject}"),"action":SESSION_ACTION,"resource":current().caller().unwrap()}),Some(operator));
    let config = trusted.join("platform.json");
    private(&config,&serde_json::to_vec(&json!({
        "tenant":TENANT,"router":ROUTER,"policy_revision":7,"table":"amf-platform-lab",
        "connection_file":connection.canonicalize().unwrap(),"publisher_owner_public_key":hex::encode(owner_key),
        "auth":{"issuer":issuer,"client_id":client,"redirect":CALLBACK,"audience":AUD,"trust_anchor_der_file":anchor}
    })).unwrap());
    let data = root.join("actual-external-platform");
    let mut runtime =
        HostRuntime::create(&data, worker, [9; 32], zero_workload::OperatingMode::HostOs).unwrap();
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
    let socket = root.join("actual-external-platform.sock");
    let status = root.join("actual-external-platform.json");
    let bin = env!("CARGO_BIN_EXE_mini-horizon-runtime-amf");
    assert!(
        Command::new(bin)
            .arg("--trusted-amf-config")
            .arg(&config)
            .arg("--check-amf")
            .status()
            .unwrap()
            .success()
    );
    let mut platform = Process(
        Command::new(bin)
            .arg("--trusted-amf-config")
            .arg(&config)
            .args([
                "--mode=host-os",
                "--platform-amf=enabled",
                "--seed-byte=9",
                "--data-dir",
            ])
            .arg(&data)
            .arg("--socket")
            .arg(&socket)
            .arg("--worker")
            .arg(worker)
            .arg("--status-file")
            .arg(&status)
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    loop {
        if let Ok(raw) = fs::read(&status) {
            let value: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(value["platform_amf_state"], "bound");
            assert_eq!(value["fully_zero_activated"], false);
            break;
        }
        assert!(
            platform.0.try_wait().unwrap().is_none() && started.elapsed() < Duration::from_secs(20),
            "platform not bound"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let login = |browser: [u8; 32]| {
        let start = owner(
            &socket,
            "local_amf_login_begin",
            json!({"browser":browser,"expected_revision":1,"ship":"ship-a","pilot":"pilot-a","expires":now()+120}),
        );
        assert!(start.ok, "actual owner login begin failed");
        let start: platform_amf::OwnerLoginStart = serde_json::from_str(&start.body).unwrap();
        let code=api.post("/v1/oauth/authorize",json!({"client_id":client,"redirect_uri":CALLBACK,"code_challenge":start.challenge,"scope":"openid","consent":true,"nonce":start.nonce,"resource":[AUD]}),Some(user_token));
        let code = code["code"].as_str().unwrap();
        let wrong = owner(
            &socket,
            "local_amf_login_finish",
            json!({"browser":browser,"expected_revision":1,"state":"x".repeat(43),"code":code}),
        );
        assert!(!wrong.ok, "wrong state admitted");
        let finish = owner(
            &socket,
            "local_amf_login_finish",
            json!({"browser":browser,"expected_revision":1,"state":start.state,"code":code}),
        );
        assert!(finish.ok, "actual canonical owner login completion refused");
        let session: platform_amf::OwnerLoginSession = serde_json::from_str(&finish.body).unwrap();
        assert_eq!(session.ship, "ship-a");
        assert_eq!(session.pilot, "pilot-a");
        session
    };
    let browser = [42; 32];
    let session = login(browser);
    let observation = gateway_call(
        &socket,
        &session.pin,
        "amf/status",
        json!({}),
        session.expires.min(now() + 30),
    )
    .expect("actual signed catalogue");
    assert_eq!(observation["anp_ready"], false);
    assert_eq!(observation["services"].as_array().unwrap().len(), 3);
    assert!(gateway_call(&socket, &[9; 32], "amf/status", json!({}), now() + 30).is_err());
    let logout = owner(
        &socket,
        "local_amf_login_logout",
        json!({"browser":browser,"expected_revision":1,"pin":session.pin}),
    );
    assert!(logout.ok);
    assert!(gateway_call(&socket, &session.pin, "amf/status", json!({}), now() + 30).is_err());
    let browser2 = [43; 32];
    let second = login(browser2);
    assert!(
        gateway_call(
            &socket,
            &second.pin,
            "amf/status",
            json!({}),
            second.expires.min(now() + 30)
        )
        .is_ok()
    );
    api.revoke_rule(rule["id"].as_str().unwrap(), operator);
    assert!(gateway_call(&socket, &second.pin, "amf/status", json!({}), now() + 30).is_err());
    let logout = owner(
        &socket,
        "local_amf_login_logout",
        json!({"browser":browser2,"expected_revision":1,"pin":second.pin}),
    );
    assert!(logout.ok);
    assert!(auth.0.try_wait().unwrap().is_none() && platform.0.try_wait().unwrap().is_none());
    println!(
        "ACTUAL-ZERO-INDEPENDENT-AUTH-IPC-PASS real native Auth and platform racks, owner login/relogin, signed catalogue, membership revoke and logout"
    );
}
