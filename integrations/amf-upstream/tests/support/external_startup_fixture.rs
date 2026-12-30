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
fn session_ttl() -> u64 {
    if std::env::var("AMF_PLATFORM_EXTERNAL_CPU").ok().as_deref() == Some("1")
        && std::env::var("AMF_PLATFORM_EXTERNAL_METRIC")
            .ok()
            .as_deref()
            == Some("1")
    {
        180
    } else {
        120
    }
}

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
    effect: Arc<Mutex<std::collections::BTreeMap<String, bool>>>,
    effect_calls: Arc<AtomicUsize>,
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
    let effect: Arc<Mutex<std::collections::BTreeMap<String, bool>>> =
        Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let effect_policy = effect.clone();
    let effect_calls = Arc::new(AtomicUsize::new(0));
    let counted_effect = effect_calls.clone();
    let thread = std::thread::spawn(move || {
        let signer = SigningKey::from_bytes(&[97; 32]);
        let config = Arc::new(config);
        let mut issued = false;
        let mut revoked = false;
        // The independent synthetic issuer must remain available until
        // the bounded harness completes, including revocation/cleanup under
        // slower native storage. Only this fixture process lifetime changes;
        // token, request and effect expiry/authority remain unchanged.
        let started = Instant::now();
        let deadline = started + Duration::from_secs(180);
        let mut ordinal = 0u32;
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
                    let claims=URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"iss":server_issuer,"aud":CLIENT,"sub":"prn-external-fixture","nonce":nonce,"iat":at,"exp":at+session_ttl()})).unwrap());
                    let input = format!("{head}.{claims}");
                    let jwt = format!(
                        "{input}.{}",
                        URL_SAFE_NO_PAD.encode(signer.sign(input.as_bytes()).to_bytes())
                    );
                    json!({"access_token":ACCESS,"refresh_token":null,"expires_in":session_ttl(),"token_type":"Bearer","scopes":["openid"],"principal_id":"prn-external-fixture","switch":"green","id_token":jwt,"resources":[AUD]})
                }
                "GET /.well-known/jwks.json HTTP/1.1" => {
                    assert!(issued && !bearer && !resource);
                    json!({"arcum_active_eddsa_kid":"current","keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":"current","x":URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes())}]})
                }
                "POST /v1/authorize/current-membership HTTP/1.1" => {
                    assert!(issued && bearer && resource);
                    assert_eq!(req["tenant"], TENANT);
                    assert_eq!(req["subject"], "prn-external-fixture");
                    assert_eq!(req["audience"], AUD);
                    let action = req["action"].as_str().unwrap();
                    let res = req["resource"].as_str().unwrap();
                    let allowed = if action == "terminal.session.resolve" {
                        assert_eq!(res, current().caller().unwrap());
                        counted.fetch_add(1, Ordering::SeqCst);
                        !revoked
                    } else {
                        assert_eq!(action, "amf.destination.write");
                        counted_effect.fetch_add(1, Ordering::SeqCst);
                        let policy = effect_policy.lock().unwrap();
                        let decision = !revoked && policy.get(res).copied() == Some(true);
                        eprintln!("synthetic destination authority allowed={decision}");
                        decision
                    };
                    json!({"decision":{"id":"current","effect":if allowed{"allow"}else{"deny"},"reason":"fixture","policy_version":"p1","action":action,"resource":res,"tenant":TENANT,"obligations":[],"cache_ms":0},"expires_at_unix":now()+session_ttl()})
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
            ordinal += 1;
            eprintln!(
                "synthetic issuer flushed response ordinal={ordinal} elapsed_seconds={}",
                started.elapsed().as_secs()
            );
        }
        assert!(
            revoked,
            "synthetic issuer stopped before logout (elapsed seconds={})",
            started.elapsed().as_secs()
        );
    });
    TlsFixture {
        issuer,
        anchor,
        challenge,
        stop,
        calls,
        effect,
        effect_calls,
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
    let cpu_mode = std::env::var("AMF_PLATFORM_EXTERNAL_CPU").ok().as_deref() == Some("1");
    let mut provisioning = json!({
        "tenant":TENANT,"router":ROUTER,"policy_revision":7,"table":"amf-platform-lab",
        "connection_file":connection.canonicalize().unwrap(),"publisher_owner_public_key":hex::encode(owner_key),
        "auth":{"issuer":fixture.issuer,"client_id":CLIENT,"redirect":CALLBACK,"audience":AUD,"trust_anchor_der_file":anchor}
    });
    if cpu_mode {
        provisioning["local_cpu"] = json!({
            "binary":PathBuf::from(std::env::var("LLM_LAB_BIN").unwrap()).canonicalize().unwrap(),
            "model":PathBuf::from(std::env::var("LLM_LAB_MODEL").unwrap()).canonicalize().unwrap()
        });
    }
    let metric_mode = std::env::var("AMF_PLATFORM_EXTERNAL_METRIC")
        .ok()
        .as_deref()
        == Some("1");
    #[cfg(feature = "r2d2-provider")]
    if metric_mode {
        let key = [37; 32];
        let key_file = trusted.join("r2d2.key");
        private(&key_file, &key);
        let mut g = r2d2_core::GovernanceAuthority::new(&key);
        g.register_identity("alpha");
        g.register_identity("omega");
        let grant = g
            .issue_grant(
                "omega",
                &[r2d2_core::WorkerCapability::new("metric.calc")],
                now(),
                120,
            )
            .unwrap();
        let state = r2d2_bridge::durable_metric::initial_metric_state(&key, &g, now()).unwrap();
        let mut native = zero_horizon_r2d2_metric::native_store::NativeMetricStore::open(
            connection,
            "r2d2-governance",
        )
        .unwrap();
        native.provision(&state).unwrap();
        provisioning["r2d2"] = json!({
            "connection_file":connection.canonicalize().unwrap(),"table":"r2d2-governance",
            "governance_key_file":key_file,"grant_id":grant.id,"ship":"ship-a","pilot":"pilot-a"
        });
    }
    #[cfg(not(feature = "r2d2-provider"))]
    assert!(!metric_mode);
    let explicit_modes = std::env::var("AMF_PLATFORM_EXPLICIT_MODES").ok().as_deref() == Some("1");
    if explicit_modes {
        provisioning["provider_modes"] = json!({
            "local_llm": if cpu_mode {json!({"mode":"local_zero_workload","context_tokens":512,"threads":1})} else {json!({"mode":"disabled"})},
            "r2d2": if metric_mode {json!({"mode":"embedded"})} else {json!({"mode":"disabled"})}
        });
        // Disabled means not bound at startup; invalid dormant artifact
        // paths must not be opened or silently used.
        if !cpu_mode {
            provisioning["local_cpu"] =
                json!({"binary":"/nonexistent/lab-model-bin","model":"/nonexistent/lab-model"});
        }
        if !metric_mode {
            provisioning["r2d2"] = json!({
                "connection_file":"/nonexistent/lab-r2d2.connection","table":"r2d2-governance",
                "governance_key_file":"/nonexistent/lab-r2d2.key","grant_id":"missing","ship":"ship-a","pilot":"pilot-a"
            });
        }
    }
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
    let selector = std::env::var("AMF_PLATFORM_PANEL_BROWSER").unwrap_or_default();
    let cpu_browser = selector == "cpu-only";
    let panel_browser = cpu_browser || selector == "1";
    let socket = if panel_browser {
        assert!(cpu_mode && metric_mode != cpu_browser);
        if cpu_browser {
            assert!(explicit_modes && !cfg!(feature = "r2d2-provider"));
        }
        root.join("mini-horizon.sock")
    } else {
        root.join("external-platform.sock")
    };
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
    if std::env::var("AMF_PLATFORM_STAGE_PREFS").as_deref() == Ok("1") {
        assert!(cpu_mode && metric_mode);
        let fabric_file = trusted.join("fabric-intent.json");
        let ai_file = trusted.join("ai-intent.json");
        let candidate = trusted.join("selected.candidate.json");
        let denied = trusted.join("denied.candidate.json");
        let config_bytes = fs::read(&config).unwrap();
        let fabric = json!({"endpoint":true,"master":"","anp":false,"profile":"local"});
        let model = Path::new(provisioning["local_cpu"]["model"].as_str().unwrap())
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let mut ai = json!({"model":model,"context":512,"threads":1,"target":"local",
            "r2d2":true,"mode":"embedded"});
        let stage = |output: &Path, digest: &str| {
            let fabric_sha = hex::encode(Sha256::digest(fs::read(&fabric_file).unwrap()));
            let ai_sha = hex::encode(Sha256::digest(fs::read(&ai_file).unwrap()));
            Command::new(bin)
                .arg("--trusted-amf-config")
                .arg(&config)
                .arg("--stage-amf-preferences")
                .arg(&fabric_file)
                .arg(&ai_file)
                .arg(digest)
                .arg(fabric_sha)
                .arg(ai_sha)
                .arg(output)
                .status()
                .unwrap()
                .success()
        };
        private(&fabric_file, &serde_json::to_vec(&fabric).unwrap());
        private(&ai_file, &serde_json::to_vec(&ai).unwrap());
        let expected = hex::encode(Sha256::digest(&config_bytes));
        assert!(!stage(&denied, &"a".repeat(64)));
        assert!(!denied.exists());
        ai["target"] = json!("remote");
        fs::write(&ai_file, serde_json::to_vec(&ai).unwrap()).unwrap();
        assert!(!stage(&denied, &expected));
        assert!(!denied.exists());
        ai["target"] = json!("local");
        fs::write(&ai_file, serde_json::to_vec(&ai).unwrap()).unwrap();
        assert!(stage(&candidate, &expected));
        let initial = fs::read(&candidate).unwrap();
        let value: Value = serde_json::from_slice(&initial).unwrap();
        assert_eq!(
            value["provider_modes"]["local_llm"],
            json!({"mode":"local_zero_workload","context_tokens":512,"threads":1})
        );
        assert_eq!(value["provider_modes"]["r2d2"], json!({"mode":"embedded"}));
        assert_eq!(value["auth"], provisioning["auth"]);
        assert_eq!(value["r2d2"], provisioning["r2d2"]);
        assert_eq!(fs::read(&config).unwrap(), config_bytes);
        assert!(!stage(&candidate, &expected));
        assert_eq!(fs::read(&candidate).unwrap(), initial);
        assert!(
            Command::new(bin)
                .arg("--trusted-amf-config")
                .arg(&candidate)
                .arg("--check-amf")
                .status()
                .unwrap()
                .success()
        );
        println!(
            "OWNER-PREFERENCES-STAGE-PASS actual signed startup preflight, pinned candidate, no overwrite or activation"
        );
    }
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
    if explicit_modes {
        let control = owner(&socket, "local_amf_status", json!({}));
        let status: Value = serde_json::from_str(&control.body).unwrap();
        assert_eq!(status["local-llm"]["bound"], cpu_mode);
        assert_eq!(status["r2d2"]["bound"], metric_mode);
        println!("EXPLICIT-OWNER-MODES-PASS actual bound CPU={cpu_mode} R2D2={metric_mode}");
    }
    let browser = [42u8; 32];
    let start = owner(
        &socket,
        "local_amf_login_begin",
        json!({"browser":browser,"expected_revision":1,"ship":"ship-a","pilot":"pilot-a","expires":now()+session_ttl()}),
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
    assert_eq!(
        response["services"].as_array().unwrap().len(),
        if metric_mode { 4 } else { 3 }
    );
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
    #[cfg(feature = "r2d2-provider")]
    if metric_mode {
        external_metric(&socket, &data, connection, &session, &fixture);
    }
    if cpu_mode {
        external_cpu(&socket, &data, connection, &session, &fixture);
    }
    if panel_browser {
        // Refresh an actual signed-in catalogue observation before opening
        // the separate owner-panel browser. The browser gets no login fixture,
        // SSDB handles, model paths, provider credentials or gateway session.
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
        let read = || {
            let reply = owner(&socket, "local_amf_status", json!({}));
            assert!(reply.ok);
            serde_json::from_str::<Value>(&reply.body).unwrap()
        };
        let before = read();
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/panel_owner_browser.py");
        let mut command = Command::new("timeout");
        command
            .env_clear()
            .args(["-k", "5", "90", "python3"])
            .arg(script)
            .arg(if cpu_browser { "--cpu-only" } else { "--native" })
            .env("AMF_PLATFORM_LAB_ROOT", root)
            .env("AMF_PLATFORM_PANEL_PID", child.0.id().to_string())
            .env(
                "AMF_PLATFORM_PANEL_CLI_SHA",
                std::env::var("AMF_PLATFORM_PANEL_CLI_SHA").unwrap(),
            );
        for key in ["PATH", "HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        assert!(command.status().unwrap().success(), "owner browser failed");
        assert!(child.0.try_wait().unwrap().is_none());
        let after = read();
        assert_eq!(after["anp_ready"], false);
        let targets: &[&str] = if cpu_browser {
            assert_eq!(before["r2d2"]["bound"], false);
            assert_eq!(after["r2d2"]["effective"], false);
            assert_eq!(after["r2d2"], before["r2d2"]);
            &["endpoint", "local-llm"]
        } else {
            &["endpoint", "local-llm", "r2d2"]
        };
        for &target in targets {
            assert_eq!(after[target]["bound"], true);
            assert_eq!(after[target]["effective"], true);
            assert_eq!(
                after[target]["revision"],
                before[target]["revision"].as_u64().unwrap() + 2
            );
        }
        if cpu_browser {
            println!("CPU-OWNER-BROWSER-PASS endpoint and CPU revision pairs, R2D2 unchanged");
        } else {
            println!("NATIVE-OWNER-BROWSER-PASS three independently verified revision pairs");
        }
    }
    let logout = owner(
        &socket,
        "local_amf_login_logout",
        json!({"browser":browser,"expected_revision":1,"pin":session.pin}),
    );
    assert!(logout.ok, "canonical logout failed");
    assert!(gateway_call(&socket, &session.pin, "amf/status", json!({}), now() + 30).is_err());
    if panel_browser {
        let reply = owner(&socket, "local_amf_status", json!({}));
        assert!(reply.ok);
        let value: Value = serde_json::from_str(&reply.body).unwrap();
        assert!(value["diagnostics"]["catalogue"].is_null());
        println!("NATIVE-OWNER-BROWSER-LOGOUT-PASS signed observation cleared");
    }
    println!(
        "EXTERNAL-CANONICAL-STARTUP-IPC-PASS signed catalogue, hybrid TLS, owner login and logout"
    );
}

pub(super) fn real_terminal_call(
    socket: &Path,
    data: &Path,
    session: &platform_amf::OwnerLoginSession,
    attempt: &Value,
    kind: &str,
) -> Option<Value> {
    let binary = PathBuf::from(std::env::var_os("AMF_PLATFORM_REAL_TERMINAL_TEST_BIN")?)
        .canonicalize()
        .unwrap();
    assert!(binary.is_file());
    assert!(matches!(kind, "cpu" | "metric"));
    let raw = fs::read(&binary).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("AMF_PLATFORM_REAL_TERMINAL_TEST_SHA").unwrap()
    );
    let root = data.parent().unwrap();
    assert_eq!(socket.parent(), Some(root));
    let socket_name = socket.file_name().and_then(|n| n.to_str()).unwrap();
    assert!(matches!(
        socket_name,
        "external-platform.sock" | "mini-horizon.sock"
    ));
    let input = root.join(format!(
        "trusted-startup/terminal-client-{kind}-request.json"
    ));
    private(
        &input,
        &serde_json::to_vec(
            &json!({"pin":session.pin,"expires":session.expires,"request":attempt,"socket":socket_name}),
        )
        .unwrap(),
    );
    assert!(
        Command::new(binary)
            .args([
                "host_run::platform_amf_outcome_tests::actual_zero_horizon_owned_ai_client",
                "--ignored",
                "--exact",
                "--nocapture"
            ])
            .env("ZH_AMF_CLIENT_FIXTURE_ROOT", root)
            .env("ZH_AMF_CLIENT_FIXTURE_KIND", kind)
            .status()
            .unwrap()
            .success()
    );
    Some(
        serde_json::from_slice(
            &fs::read(root.join(format!(
                "trusted-startup/terminal-client-{kind}-result.json"
            )))
            .unwrap(),
        )
        .unwrap(),
    )
}
fn external_cpu(
    socket: &Path,
    data: &Path,
    connection: &Path,
    session: &platform_amf::OwnerLoginSession,
    fixture: &TlsFixture,
) {
    use mini_horizon_canonical_runtime::external_destination::destination_policy_resource;
    use mini_horizon_v2::amf_adapter::{AmfCataloguePin, AmfEffect, CanonicalInvocationScope};
    use zh_platform::durable::{DurableStore, FileDurableStore};
    let status = gateway_call(
        socket,
        &session.pin,
        "amf/status",
        json!({}),
        session.expires.min(now() + 60),
    )
    .unwrap();
    let control = owner(socket, "local_amf_status", json!({}));
    let control: Value = serde_json::from_str(&control.body).unwrap();
    assert_eq!(control["local-llm"]["effective"], true);
    assert_eq!(
        control["r2d2"]["bound"],
        std::env::var("AMF_PLATFORM_EXTERNAL_METRIC")
            .ok()
            .as_deref()
            == Some("1")
    );
    let revision = status["revision"].as_u64().unwrap();
    let expires = status["expires"]
        .as_u64()
        .unwrap()
        .min(session.expires)
        .min(
            now()
                + if std::env::var("AMF_PLATFORM_EXTERNAL_METRIC")
                    .ok()
                    .as_deref()
                    == Some("1")
                {
                    55
                } else {
                    45
                },
        )
        - 1;
    let pin = AmfCataloguePin {
        tenant: TENANT.into(),
        app_router: ROUTER.into(),
        generation: revision,
        policy_revision: revision,
        digest: status["digest"].as_str().unwrap().into(),
        expires_at_unix: status["expires"].as_u64().unwrap(),
    };
    let payload = json!({"prompt":"Once upon a time","max_tokens":8})
        .to_string()
        .into_bytes();
    let store: Arc<dyn KvStore> =
        Arc::new(SsdbKvStore::open_table(connection, "amf-platform-lab").unwrap());
    let guard = LaboratoryGuard::from_store(store);
    let request = |nonce: [u8; 16]| {
        let scope = CanonicalInvocationScope {
            tenant: TENANT.into(),
            caller: current().caller().unwrap(),
            service: "ai.local-inference".into(),
            operation: "ai.infer".into(),
            argument_digest: amf_contracts::sha256_digest(&payload),
            expires_at_unix: expires,
            nonce,
            policy_revision: revision,
        };
        let policy = destination_policy_resource(&pin, &scope, AmfEffect::Write).unwrap();
        guard
            .insert(&mh_amf::grant_for(InvocationScope {
                tenant: id(TENANT),
                caller: id(&scope.caller),
                service: id(&scope.service),
                operation: Identifier::parse_operation(&scope.operation).unwrap(),
                argument_digest: scope.argument_digest.clone(),
                expires_at_unix: expires,
                nonce,
                policy_revision: revision,
            }))
            .unwrap();
        (
            json!({"service":scope.service,"operation":scope.operation,"payload":payload,"revision":revision,
            "digest":pin.digest,"nonce":nonce,"expires":expires}),
            policy.resource,
        )
    };
    let mode = std::env::var("AMF_PLATFORM_EXTERNAL_CPU_CASE").unwrap_or_else(|_| "allowed".into());
    assert!(matches!(mode.as_str(), "allowed" | "denied" | "revoked"));
    let (attempt, resource) = request([85; 16]);
    fixture
        .effect
        .lock()
        .unwrap()
        .insert(resource.clone(), mode != "denied");
    if mode == "allowed"
        && let Some(result) = real_terminal_call(socket, data, session, &attempt, "cpu")
    {
        let bytes: Vec<u8> = serde_json::from_value(result["payload"].clone()).unwrap();
        let output: zero_horizon_amf_upstream::InferResult =
            serde_json::from_slice(&bytes).unwrap();
        assert_eq!(output.tokens, 8);
        assert!(
            output
                .workload_receipt
                .as_ref()
                .is_some_and(|r| r.verify_host_managed())
        );
        assert!(
            gateway_call(socket, &session.pin, "amf/submit", attempt, session.expires).is_err()
        );
        println!(
            "ACTUAL-TERMINAL-TO-ZERO-LOCAL-CPU-PASS pinned model tokens={} bytes={} receipt, replay refused",
            output.tokens,
            output.text.len()
        );
        return;
    }
    let effect_before = fixture.effect_calls.load(Ordering::SeqCst);
    let submit_at = now();
    println!(
        "CPU synthetic submission window seconds={} prior destination decisions={}",
        expires.saturating_sub(submit_at),
        effect_before
    );

    let poll = |req: Value| {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            assert!(Instant::now() < deadline, "owned CPU result deadline");
            match gateway_call(
                socket,
                &session.pin,
                "amf/result",
                req.clone(),
                session.expires,
            ) {
                Ok(v) if v["state"] == "pending" => std::thread::sleep(Duration::from_millis(100)),
                other => break other,
            }
        }
    };
    assert_eq!(
        gateway_call(
            socket,
            &session.pin,
            "amf/submit",
            attempt.clone(),
            session.expires
        )
        .unwrap()["state"],
        "pending"
    );
    match mode.as_str() {
        "denied" => {
            let result = poll(attempt).unwrap();
            assert_eq!(result["state"], "outcome_withheld");
            assert!(result.get("result").is_none());
            assert!(fixture.effect_calls.load(Ordering::SeqCst) > 0);
            println!("EXTERNAL-LOCAL-CPU-DENIED-PASS independent destination policy denied");
        }
        "allowed" => {
            let result = poll(attempt.clone()).unwrap_or_else(|error| {
                eprintln!("CPU result refused: {:?}; membership decisions={}, destination decisions={}, remaining session seconds={}",
                    error, fixture.calls.load(Ordering::SeqCst),fixture.effect_calls.load(Ordering::SeqCst),session.expires.saturating_sub(now()));
                if let Ok(Some(snapshot))=FileDurableStore::open(data.join("durable")).and_then(|store|store.get("runtime.snapshot")) {
                    let state:Value=serde_json::from_slice(&snapshot.payload).unwrap();
                    if let Some(records)=state["owned_amf"].as_array(){
                        let pending=records.iter().filter(|r|r["state"]=="Pending").count();
                        let complete=records.iter().filter(|r|r["state"].get("ResultDigest").is_some()).count();
                        let withheld=records.iter().filter(|r|r["state"]=="OutcomeWithheld").count();
                        eprintln!("owned receipt counts: pending={pending} digests={complete} withheld={withheld}");
                    }
                }
                panic!("CPU result refused");
            });
            if result["state"] != "complete" {
                eprintln!(
                    "CPU withheld: elapsed={} remaining invocation={} remaining session={} destination decisions since submit={} membership decisions={}",
                    now().saturating_sub(submit_at),
                    expires.saturating_sub(now()),
                    session.expires.saturating_sub(now()),
                    fixture
                        .effect_calls
                        .load(Ordering::SeqCst)
                        .saturating_sub(effect_before),
                    fixture.calls.load(Ordering::SeqCst)
                );
            }
            assert_eq!(result["state"], "complete");
            let bytes: Vec<u8> =
                serde_json::from_value(result["result"]["payload"].clone()).unwrap();
            let output: zero_horizon_amf_upstream::InferResult =
                serde_json::from_slice(&bytes).unwrap();
            assert_eq!(output.tokens, 8);
            assert!(
                output
                    .workload_receipt
                    .as_ref()
                    .is_some_and(|r| r.verify_host_managed())
            );
            assert!(
                gateway_call(socket, &session.pin, "amf/submit", attempt, session.expires).is_err()
            );
            println!(
                "EXTERNAL-LOCAL-CPU-ALLOW-PASS actual pinned model tokens={} bytes={} receipt",
                output.tokens,
                output.text.len()
            );
        }
        "revoked" => {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                assert!(
                    Instant::now() < deadline,
                    "actual CPU completion digest deadline"
                );
                // The store keeps an in-memory snapshot; reopen to observe the
                // other process's committed result, without writing anything.
                if let Ok(Some(snapshot)) = FileDurableStore::open(data.join("durable"))
                    .and_then(|store| store.get("runtime.snapshot"))
                {
                    let state: Value = serde_json::from_slice(&snapshot.payload).unwrap();
                    if let Some(records) = state["owned_amf"].as_array() {
                        assert!(
                            !records.iter().any(|r| r["state"] == "OutcomeWithheld"),
                            "CPU outcome withheld before requested revocation"
                        );
                        if records
                            .iter()
                            .any(|r| r["state"].get("ResultDigest").is_some())
                        {
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            fixture.effect.lock().unwrap().insert(resource, false);
            match poll(attempt) {
                Err(terminal_zhip::GatewayFailure::Denied) => {}
                Ok(value) => {
                    assert_ne!(value["state"], "complete");
                    assert!(value.get("result").is_none());
                }
                Err(error) => panic!("unexpected result refusal: {error:?}"),
            }
            assert!(
                gateway_call(
                    socket,
                    &session.pin,
                    "amf/status",
                    json!({}),
                    session.expires.min(now() + 10)
                )
                .is_ok()
            );
            println!(
                "EXTERNAL-LOCAL-CPU-REVOKE-PASS actual digest persisted; independent destination revoked before disclosure; membership still current"
            );
        }
        _ => unreachable!(),
    }
}

#[cfg(feature = "r2d2-provider")]
fn external_metric(
    socket: &Path,
    data: &Path,
    connection: &Path,
    session: &platform_amf::OwnerLoginSession,
    fixture: &TlsFixture,
) {
    use mini_horizon_canonical_runtime::external_destination::destination_policy_resource;
    use mini_horizon_v2::amf_adapter::{AmfCataloguePin, AmfEffect, CanonicalInvocationScope};
    use r2d2_bridge::durable_metric::{MetricStore, revoke_metric_grant};
    use zh_platform::durable::{DurableStore, FileDurableStore};
    let mut native = zero_horizon_r2d2_metric::native_store::NativeMetricStore::open(
        connection,
        "r2d2-governance",
    )
    .unwrap();
    let before = native.current().unwrap();
    assert_eq!(before.version, 1);
    let status = gateway_call(
        socket,
        &session.pin,
        "amf/status",
        json!({}),
        session.expires,
    )
    .unwrap();
    let control = owner(socket, "local_amf_status", json!({}));
    let control: Value = serde_json::from_str(&control.body).unwrap();
    assert_eq!(control["r2d2"]["effective"], true);
    let revision = status["revision"].as_u64().unwrap();
    let expires = status["expires"]
        .as_u64()
        .unwrap()
        .min(session.expires)
        .min(now() + 45)
        - 1;
    let pin = AmfCataloguePin {
        tenant: TENANT.into(),
        app_router: ROUTER.into(),
        generation: revision,
        policy_revision: revision,
        digest: status["digest"].as_str().unwrap().into(),
        expires_at_unix: status["expires"].as_u64().unwrap(),
    };
    let payload = json!({"samples":[-3,9,6]}).to_string().into_bytes();
    let store: Arc<dyn KvStore> =
        Arc::new(SsdbKvStore::open_table(connection, "amf-platform-lab").unwrap());
    let guard = LaboratoryGuard::from_store(store);
    let scope = CanonicalInvocationScope {
        tenant: TENANT.into(),
        caller: current().caller().unwrap(),
        service: zero_horizon_r2d2_metric::SERVICE.into(),
        operation: zero_horizon_r2d2_metric::OPERATION.into(),
        argument_digest: amf_contracts::sha256_digest(&payload),
        expires_at_unix: expires,
        nonce: [88; 16],
        policy_revision: revision,
    };
    let resource = destination_policy_resource(&pin, &scope, AmfEffect::Write)
        .unwrap()
        .resource;
    guard
        .insert(&mh_amf::grant_for(InvocationScope {
            tenant: id(TENANT),
            caller: id(&scope.caller),
            service: id(&scope.service),
            operation: Identifier::parse_operation(&scope.operation).unwrap(),
            argument_digest: scope.argument_digest.clone(),
            expires_at_unix: expires,
            nonce: scope.nonce,
            policy_revision: revision,
        }))
        .unwrap();
    let attempt = json!({"service":scope.service,"operation":scope.operation,"payload":payload,"revision":revision,
        "digest":pin.digest,"nonce":scope.nonce,"expires":expires});
    let mode =
        std::env::var("AMF_PLATFORM_EXTERNAL_METRIC_CASE").unwrap_or_else(|_| "allowed".into());
    assert!(matches!(mode.as_str(), "allowed" | "denied" | "revoked"));
    fixture
        .effect
        .lock()
        .unwrap()
        .insert(resource, mode != "denied");
    if mode == "allowed"
        && let Some(result) = real_terminal_call(socket, data, session, &attempt, "metric")
    {
        let bytes: Vec<u8> = serde_json::from_value(result["payload"].clone()).unwrap();
        let answer = zero_horizon_r2d2_metric::check_answer(
            &payload,
            &bytes,
            &scope.caller,
            scope.nonce,
            expires,
            &pin,
        )
        .unwrap();
        assert_eq!(answer.mean, 4);
        assert_eq!(native.current().unwrap().version, 3);
        assert!(
            gateway_call(socket, &session.pin, "amf/submit", attempt, session.expires).is_err()
        );
        println!(
            "ACTUAL-TERMINAL-TO-ZERO-DURABLE-R2D2-PASS real host factory, real native mean4 and replay refusal"
        );
        return;
    }
    assert_eq!(
        gateway_call(
            socket,
            &session.pin,
            "amf/submit",
            attempt.clone(),
            session.expires
        )
        .unwrap()["state"],
        "pending"
    );
    if mode == "revoked" {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            assert!(
                Instant::now() < deadline,
                "actual durable metric result not persisted"
            );
            if let Ok(Some(snapshot)) = FileDurableStore::open(data.join("durable"))
                .and_then(|store| store.get("runtime.snapshot"))
            {
                let state: Value = serde_json::from_slice(&snapshot.payload).unwrap();
                if let Some(records) = state["owned_amf"].as_array() {
                    assert!(!records.iter().any(|r| r["state"] == "OutcomeWithheld"));
                    if records
                        .iter()
                        .any(|r| r["state"].get("ResultDigest").is_some())
                    {
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(native.current().unwrap().version, 3);
        revoke_metric_grant(&mut native, &[37; 32], now(), "grant-0001").unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(40);
    let result = loop {
        assert!(Instant::now() < deadline, "owned R2D2 result deadline");
        match gateway_call(
            socket,
            &session.pin,
            "amf/result",
            attempt.clone(),
            session.expires,
        ) {
            Ok(v) if v["state"] == "pending" => std::thread::sleep(Duration::from_millis(100)),
            other => break other,
        }
    };
    match mode.as_str() {
        "allowed" => {
            let result = result.unwrap();
            assert_eq!(result["state"], "complete");
            let bytes: Vec<u8> =
                serde_json::from_value(result["result"]["payload"].clone()).unwrap();
            let answer = zero_horizon_r2d2_metric::check_answer(
                &payload,
                &bytes,
                &scope.caller,
                scope.nonce,
                expires,
                &pin,
            )
            .unwrap();
            assert_eq!(answer.mean, 4);
            assert_eq!(native.current().unwrap().version, 3);
            assert!(
                gateway_call(socket, &session.pin, "amf/submit", attempt, session.expires).is_err()
            );
            println!(
                "EXTERNAL-DURABLE-R2D2-ALLOW-PASS actual native mean4, version3, exact result and replay refusal"
            );
        }
        "denied" => {
            let result = result.unwrap();
            assert_eq!(result["state"], "outcome_withheld");
            assert!(result.get("result").is_none());
            assert_eq!(native.current().unwrap(), before);
            println!(
                "EXTERNAL-DURABLE-R2D2-DENIED-PASS external policy refused; no native metric reservation"
            );
        }
        "revoked" => {
            match result {
                Err(terminal_zhip::GatewayFailure::Denied) => {}
                Ok(v) => {
                    assert_ne!(v["state"], "complete");
                    assert!(v.get("result").is_none());
                }
                Err(e) => panic!("unexpected R2D2 result refusal: {e:?}"),
            }
            assert_eq!(native.current().unwrap().version, 4);
            assert!(
                gateway_call(
                    socket,
                    &session.pin,
                    "amf/status",
                    json!({}),
                    session.expires
                )
                .is_ok()
            );
            println!(
                "EXTERNAL-DURABLE-R2D2-REVOKE-PASS was computed, native grant revoked before disclosure, membership still current"
            );
        }
        _ => unreachable!(),
    }
}
