//! Disposable actual integrated executable, owner ZHIP and native SSDB
//! with a synthetic signed canonical HTTPS identity fixture. No live service.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    process::{Child, Command},
    sync::Mutex,
};
use zh_platform::ipc_client::{OwnerIpcClient, empty_request};

const AUD: &str = "https://terminal-lab.invalid/api";
const CLIENT: &str = "terminal-client";
const CALLBACK: &str = "https://terminal-lab.invalid/callback";
const ACCESS: &str = "synthetic-external-platform-access";
const CODE: &str = "synthetic-external-platform-code";

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct TlsFixture {
    issuer: String,
    anchor: Vec<u8>,
    challenge: Arc<Mutex<Option<(String, String)>>>,
    stop: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Drop for TlsFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
fn fixture() -> TlsFixture {
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let anchor = certified.cert.der().to_vec();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let issuer = format!("https://{}", listener.local_addr().unwrap());
    let server_issuer = issuer.clone();
    let challenge: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let context = challenge.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let thread = std::thread::spawn(move || {
        let signer = SigningKey::from_bytes(&[97; 32]);
        let config = Arc::new(config);
        let mut issued = false;
        let mut revoked = false;
        let deadline = Instant::now() + Duration::from_secs(90);
        while !stopping.load(Ordering::SeqCst) && Instant::now() < deadline {
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(_) => panic!("fixture TLS accept failed"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);
            let mut reader = BufReader::new(&mut tls);
            let mut path = String::new();
            reader.read_line(&mut path).unwrap();
            assert_eq!(
                reader
                    .get_ref()
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(rustls::NamedGroup::X25519MLKEM768)
            );
            let mut len = 0usize;
            let mut bearer = false;
            let mut resource = false;
            let mut total = path.len();
            loop {
                let mut header = String::new();
                let n = reader.read_line(&mut header).unwrap();
                assert!(n > 0);
                total += n;
                assert!(total <= 8192);
                if header == "\r\n" {
                    break;
                }
                let (key, value) = header.split_once(':').unwrap();
                match key.to_ascii_lowercase().as_str() {
                    "content-length" => len = value.trim().parse().unwrap(),
                    "authorization" => bearer = value.trim() == format!("Bearer {ACCESS}"),
                    "resource" => resource = value.trim() == AUD,
                    _ => {}
                }
            }
            assert!(len <= 4096);
            let mut bytes = vec![0; len];
            reader.read_exact(&mut bytes).unwrap();
            drop(reader);
            let req: Value = if len == 0 {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            let body = match path.trim_end() {
                "POST /v1/oauth/token HTTP/1.1" => {
                    assert!(!issued && !bearer && !resource);
                    issued = true;
                    assert_eq!(req["grant_type"], "authorization_code");
                    assert_eq!(req["code"], CODE);
                    assert_eq!(req["client_id"], CLIENT);
                    assert_eq!(req["redirect_uri"], CALLBACK);
                    assert_eq!(req["resource"], json!([AUD]));
                    let (nonce, challenge) = context.lock().unwrap().clone().unwrap();
                    assert_eq!(
                        URL_SAFE_NO_PAD.encode(Sha256::digest(
                            req["code_verifier"].as_str().unwrap().as_bytes()
                        )),
                        challenge
                    );
                    let at = now();
                    let head = URL_SAFE_NO_PAD.encode(
                        serde_json::to_vec(&json!({"alg":"EdDSA","typ":"JWT","kid":"current"}))
                            .unwrap(),
                    );
                    let claims=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"iss":server_issuer,"aud":CLIENT,"sub":"prn-external-fixture","nonce":nonce,"iat":at,"exp":at+120})).unwrap());
                    let input = format!("{head}.{claims}");
                    let jwt = format!(
                        "{input}.{}",
                        URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()).to_bytes())
                    );
                    json!({"access_token":ACCESS,"refresh_token":null,"expires_in":120,"token_type":"Bearer","scopes":["openid"],"principal_id":"prn-external-fixture","switch":"green","id_token":jwt,"resources":[AUD]})
                }
                "GET /.well-known/jwks.json HTTP/1.1" => {
                    assert!(issued && !bearer && !resource);
                    json!({"arcum_active_eddsa_kid":"current","keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"current","x":URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes())}]})
                }
                "POST /v1/authorize/current-membership HTTP/1.1" => {
                    assert!(issued && bearer && resource);
                    assert_eq!(
                        req,
                        json!({"tenant":TENANT,"subject":"prn-external-fixture","audience":AUD,"action":"terminal.session.resolve","resource":current().caller().unwrap()})
                    );
                    counted.fetch_add(1, Ordering::SeqCst);
                    json!({"decision":{"id":"current","effect":if revoked{"deny"}else{"allow"},"reason":"fixture","policy_version":"p1","action":"terminal.session.resolve","resource":current().caller().unwrap(),"tenant":TENANT,"obligations":[],"cache_ms":0},"expires_at_unix":now()+120})
                }
                "POST /v1/oauth/logout HTTP/1.1" => {
                    assert!(issued && !revoked && bearer && resource);
                    revoked = true;
                    json!({"status":"revoked"})
                }
                _ => panic!("unexpected fixture path"),
            };
            let body = serde_json::to_vec(&body).unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(head.as_bytes()).unwrap();
            tls.write_all(&body).unwrap();
            tls.flush().unwrap();
        }
        assert!(revoked);
    });
    TlsFixture {
        issuer,
        anchor,
        challenge,
        stop,
        calls,
        thread: Some(thread),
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
fn owner(socket: &Path, op: &str, value: Value) -> zh_platform::ipc::IpcResponse {
    let mut client = OwnerIpcClient::connect(socket).unwrap();
    let mut request = empty_request(op);
    request.input = value.to_string();
    client.call(request).unwrap()
}
pub(super) fn run(root: &Path, connection: &Path, worker: &Path, owner_key: [u8; 32]) {
    let fixture = fixture();
    let trusted = root.join("trusted-startup");
    fs::create_dir(&trusted).unwrap();
    fs::set_permissions(&trusted, fs::Permissions::from_mode(0o700)).unwrap();
    let config = trusted.join("config.json");
    let anchor = trusted.join("auth.der");
    private(&anchor, &fixture.anchor);
    let provisioning = json!({
        "tenant":TENANT,"router":ROUTER,"policy_revision":7,"table":"amf-platform-lab",
        "connection_file":connection.canonicalize().unwrap(),"publisher_owner_public_key":hex::encode(owner_key),
        "auth":{"issuer":fixture.issuer,"client_id":CLIENT,"redirect":CALLBACK,"audience":AUD,"trust_anchor_der_file":anchor}
    });
    private(&config, &serde_json::to_vec(&provisioning).unwrap());
    let data = root.join("external-platform");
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
    let socket = root.join("external-platform.sock");
    let status = root.join("external-platform-status.json");
    let bin = env!("CARGO_BIN_EXE_mini-horizon-runtime-amf");
    for (name, field, value) in [
        ("bad-revision.json", "policy_revision", json!(8)),
        (
            "bad-owner.json",
            "publisher_owner_public_key",
            json!(hex::encode(
                SigningKey::from_bytes(&[94; 32]).verifying_key().to_bytes()
            )),
        ),
    ] {
        let mut wrong = provisioning.clone();
        wrong[field] = value;
        let path = trusted.join(name);
        private(&path, &serde_json::to_vec(&wrong).unwrap());
        assert!(
            !Command::new(bin)
                .arg("--trusted-amf-config")
                .arg(path)
                .arg("--check-amf")
                .status()
                .unwrap()
                .success()
        );
    }

    assert!(
        Command::new(bin)
            .arg("--trusted-amf-config")
            .arg(&config)
            .arg("--check-amf")
            .status()
            .unwrap()
            .success()
    );
    let child = Command::new(bin)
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
        .unwrap();
    let mut child = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(raw) = fs::read(&status) {
            let value: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(value["platform_amf_state"], "bound");
            assert_eq!(value["fully_zero_activated"], false);
            break;
        }
        assert!(child.0.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(25));
    }
    let browser = [42u8; 32];
    let start = owner(
        &socket,
        "local_amf_login_begin",
        json!({"browser":browser,"expected_revision":1,"ship":"ship-a","pilot":"pilot-a","expires":now()+120}),
    );
    assert!(start.ok, "owner login begin refused");
    let start: platform_amf::OwnerLoginStart = serde_json::from_str(&start.body).unwrap();
    *fixture.challenge.lock().unwrap() = Some((start.nonce, start.challenge));
    let finish = owner(
        &socket,
        "local_amf_login_finish",
        json!({"browser":browser,"expected_revision":1,"state":start.state,"code":CODE}),
    );
    assert!(finish.ok, "owner login completion refused");
    let session: platform_amf::OwnerLoginSession = serde_json::from_str(&finish.body).unwrap();
    assert_eq!(session.ship, "ship-a");
    assert_eq!(session.pilot, "pilot-a");
    let response = gateway_call(
        &socket,
        &session.pin,
        "amf/status",
        json!({}),
        session.expires.min(now() + 60),
    )
    .expect("signed current catalogue");
    assert_eq!(response["anp_ready"], false);
    assert_eq!(response["services"].as_array().unwrap().len(), 3);
    assert!(fixture.calls.load(Ordering::SeqCst) >= 2);
    // A real native Guard grant cannot substitute for missing independent
    // destination authority in catalogue-only configured startup.
    let store: Arc<dyn KvStore> =
        Arc::new(SsdbKvStore::open_table(connection, "amf-platform-lab").unwrap());
    let guard = LaboratoryGuard::from_store(store);
    let payload = b"{}".to_vec();
    let expires = response["expires"]
        .as_u64()
        .unwrap()
        .min(session.expires)
        .min(now() + 30)
        - 1;
    let nonce = [84u8; 16];
    guard
        .insert(&mh_amf::grant_for(InvocationScope {
            tenant: id(TENANT),
            caller: id(&current().caller().unwrap()),
            service: id("inventory"),
            operation: Identifier::parse_operation("tools/call:lookup").unwrap(),
            argument_digest: amf_contracts::sha256_digest(&payload),
            expires_at_unix: expires,
            nonce,
            policy_revision: 7,
        }))
        .unwrap();
    assert!(
        gateway_call(
            &socket,
            &session.pin,
            "amf/call",
            json!({"service":"inventory",
        "operation":"tools/call:lookup","payload":payload,"revision":7,
        "digest":response["digest"],"nonce":nonce,"expires":expires}),
            session.expires.min(now() + 60)
        )
        .is_err()
    );
    let off = owner(
        &socket,
        "local_amf_toggle",
        json!({"target":"endpoint","enabled":false,"expected_revision":1}),
    );
    assert!(off.ok);
    assert!(gateway_call(&socket, &session.pin, "amf/status", json!({}), now() + 30).is_err());
    let on = owner(
        &socket,
        "local_amf_toggle",
        json!({"target":"endpoint","enabled":true,"expected_revision":2}),
    );
    assert!(on.ok);
    assert!(
        gateway_call(
            &socket,
            &session.pin,
            "amf/status",
            json!({}),
            session.expires.min(now() + 30)
        )
        .is_ok()
    );
    assert!(gateway_call(&socket, &[25; 32], "amf/status", json!({}), now() + 30).is_err());
    let logout = owner(
        &socket,
        "local_amf_login_logout",
        json!({"browser":browser,"expected_revision":1,"pin":session.pin}),
    );
    assert!(logout.ok, "canonical logout failed");
    assert!(gateway_call(&socket, &session.pin, "amf/status", json!({}), now() + 30).is_err());
    println!(
        "EXTERNAL-CANONICAL-STARTUP-IPC-PASS signed catalogue, hybrid TLS, owner login and logout; catalogue-only, no effect authority"
    );
}
