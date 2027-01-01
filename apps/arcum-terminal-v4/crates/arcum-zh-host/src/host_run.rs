use crate::inspection_log::{FailureClass, InspectionLog};
use crate::provision::{load_keys, provision};
use crate::runtime::{
    invoke_system_status, signed_observation, HostConfig, HostFileRuntime, HostTerminalRuntime,
};
use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

fn env_or(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_owned())
}

/// A trusted, optional composition hook. This receives only the enrolled tenant
/// and Ship, not the host's signing keys, session token or workspace.
pub(crate) type HostAmfBuilder = Box<
    dyn FnOnce(&str, uuid::Uuid) -> Result<arcum_control::native_runtime::AmfFactory, String>
        + Send,
>;

// Only the bundled development store implements Terminal's pagination API.
// Reject native requests before any workspace, identity or key creation.
// The selected provision implementation owns the build-mode boundary.
// The embedded AMF and default public local build remain local-development
// only; the canonical build refuses that mode and never provisions locally.
fn check_store_mode(mode: Option<&std::ffi::OsStr>) -> Result<(), String> {
    if crate::provision::NATIVE_BUILD {
        return match mode.and_then(std::ffi::OsStr::to_str) {
            Some("native" | "ssdb-grid" | "native-preflight") => Ok(()),
            _ => Err(
                "canonical Terminal build requires explicit native mode; no local provisioning"
                    .into(),
            ),
        };
    }
    match mode.and_then(std::ffi::OsStr::to_str) {
        None if mode.is_none() => Ok(()),
        Some("local-development") => Ok(()),
        _ => Err(
            "Terminal store unavailable: native pagination and current recovery evidence required"
                .into(),
        ),
    }
}

#[test]
fn explicit_store_mode_cannot_cross_build_boundary() {
    if crate::provision::NATIVE_BUILD {
        for mode in ["local-development", "local", "", "unknown"] {
            assert!(check_store_mode(Some(mode.as_ref())).is_err());
        }
        assert!(check_store_mode(None).is_err());
        assert!(check_store_mode(Some("native-preflight".as_ref())).is_ok());
    } else {
        for mode in ["native", "ssdb-grid", "native-preflight", "", "local"] {
            assert!(check_store_mode(Some(mode.as_ref())).is_err());
        }
        assert!(check_store_mode(None).is_ok());
        assert!(check_store_mode(Some("local-development".as_ref())).is_ok());
    }
}

pub(crate) fn run(amf: Option<HostAmfBuilder>) -> Result<(), String> {
    let store_mode = env::var_os("ZH_T4_STORE_MODE");
    check_store_mode(store_mode.as_deref())?;
    let state = PathBuf::from(env_or("ZH_T4_STATE", "/var/lib/zero-horizon/terminal-v4"));
    if crate::provision::NATIVE_BUILD
        && store_mode.as_deref() == Some(std::ffi::OsStr::new("native-preflight"))
    {
        crate::provision::preflight(&state)?;
        eprintln!("native Terminal: ordinary recovery verified, critical authority still gated; no listener opened");
        return Ok(());
    }
    let user_bind = env_or("ZH_T4_USER_BIND", "127.0.0.1:18792");
    let admin_bind = env_or("ZH_T4_ADMIN_BIND", "127.0.0.1:18793");
    let user_origin = env_or("ZH_T4_USER_ORIGIN", "https://127.0.0.1:39444");
    let admin_origin = env_or("ZH_T4_ADMIN_ORIGIN", "https://127.0.0.1:39445");
    let socket = PathBuf::from(env_or(
        "ZH_T4_MH_SOCKET",
        "/run/zero-horizon/mini-horizon.sock",
    ));
    let seed_path = PathBuf::from(env_or(
        "ZH_T4_APP_SEED",
        "/var/lib/zero-horizon/apps/arcum.terminal.v4.seed",
    ));
    let workspace = PathBuf::from(env_or(
        "ZH_T4_WORKSPACE",
        "/var/lib/zero-horizon/workspaces/default",
    ));
    // Public authority key must come from trusted operator configuration, not
    // from the untrusted peer response. Absence leaves evidence unverified.
    let runtime_authority_pin = match env::var("ZH_T4_RUNTIME_PUBLIC_KEY_HEX") {
        Ok(value) => {
            let bytes: [u8; 32] = hex::decode(value)
                .map_err(|_| "invalid runtime public key")?
                .try_into()
                .map_err(|_| "invalid runtime public key length")?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes)
                .map_err(|_| "invalid runtime public key")?;
            Some(bytes)
        }
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err("invalid runtime public key configuration".into()),
    };
    if !crate::provision::NATIVE_BUILD {
        fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    }
    eprintln!("arcum-zh-host: provisioning {}", state.display());
    let ids = provision(&state, &user_origin, &admin_origin, &user_bind, &admin_bind)?;
    if crate::provision::NATIVE_BUILD {
        fs::create_dir_all(&workspace).map_err(|e| e.to_string())?;
    }
    eprintln!("arcum-zh-host: provisioned ship");
    let keys = load_keys(&state)?;
    wait_for_seed(&seed_path)?;
    let seed = load_seed(&seed_path)?;
    let resource = enrolled_resource(&state, &ids)?;
    eprintln!("arcum-zh-host: starting user/admin listeners");
    let cfg = HostConfig {
        resource: resource.clone(),
        connector: ids.connector,
        generation: ids.generation,
        host_identity: ids.host_identity,
        device: keys.device,
        issuer: keys.issuer,
        dispatch: keys.dispatch,
        socket,
        seed,
        tenant: env_or("ZH_TENANT", "default.tenant"),
        app: "arcum.terminal.v4".into(),
        publisher: "arcum.official".into(),
        workspace,
        runtime_authority_pin,
    };
    // Product mode is a client of the existing Zero Horizon runtime socket.
    // The older optional embedded host is retained only as explicit lab
    // evidence. Never let both paths be selected or silently fall back.
    let platform_client = match env::var("ZH_T4_AMF_PLATFORM_CLIENT") {
        Ok(value) if value == "true" => true,
        Ok(value) if value == "false" => false,
        Err(env::VarError::NotPresent) => false,
        _ => return Err("invalid AMF platform client configuration".into()),
    };
    let amf = match (platform_client, amf) {
        (true, Some(_)) => return Err("conflicting AMF upstream configuration".into()),
        (true, None) => Some(platform_amf_client(&cfg)),
        (false, Some(build)) => Some(build(&cfg.tenant, ids.ship)?),
        (false, None) => None,
    };
    let files = Arc::new(HostFileRuntime::new(cfg.clone()));
    let terminals = Arc::new(HostTerminalRuntime::new(cfg.clone()));
    let observe_cfg = cfg.clone();
    let observe_bind = user_bind.clone();
    thread::spawn(move || publish_observations(observe_cfg, observe_bind));
    let bridge = state.join("bridge.json");
    let admin = state.join("admin.json");
    let admin_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("admin runtime");
        rt.block_on(arcum_control::native_admin::serve_native_admin(&admin))
            .expect("native admin");
    });
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let bridge_result = match amf {
        Some(factory) => rt.block_on(arcum_control::native_runtime::serve_native_with_amf(
            &bridge,
            Some(files),
            Some(terminals),
            factory,
        )),
        None => rt.block_on(arcum_control::native_runtime::serve_native_with_runtimes(
            &bridge, files, terminals,
        )),
    };
    if let Err(err) = bridge_result {
        return Err(err.to_string());
    }
    let _ = admin_thread.join();
    Ok(())
}

fn platform_amf_client(cfg: &HostConfig) -> arcum_control::native_runtime::AmfFactory {
    platform_amf_client_for(
        cfg.socket.clone(),
        cfg.seed,
        cfg.tenant.clone(),
        cfg.app.clone(),
        cfg.publisher.clone(),
    )
}

fn platform_amf_client_for(
    socket: PathBuf,
    seed: [u8; 32],
    tenant: String,
    app: String,
    publisher: String,
) -> arcum_control::native_runtime::AmfFactory {
    use crate::zhip::{GatewayEnvelope, GatewayFailure, ZhipClient};
    use arcum_control::native_bridge::AmfUpstreamError as Failure;
    Box::new(move |resolve| {
        Arc::new(move |pin, ship, pilot, expires, method, params| {
            // Local verified session check, NOT a replacement for the platform's
            // independent identity resolution and exact canonical operation grant.
            let current = resolve(pin).ok_or(Failure::Denied)?;
            if current.0 != ship || current.1 != pilot || current.2 != expires {
                return Err(Failure::Denied);
            }
            // Both exact AI effects use Zero Horizon's existing owned async
            // custody. Never resubmit after a transport ambiguity and never
            // fall back to a synchronous AI effect or local connector.
            let service = params.get("service").and_then(serde_json::Value::as_str);
            let operation = params.get("operation").and_then(serde_json::Value::as_str);
            let ai_pair = matches!(
                (service, operation),
                (Some("ai.local-inference"), Some("ai.infer"))
                    | (Some("ai.distributed-intelligence"), Some("metric.calc"))
            );
            let ai_mentioned = matches!(
                service,
                Some("ai.local-inference" | "ai.distributed-intelligence")
            ) || matches!(operation, Some("ai.infer" | "metric.calc"));
            if method == "amf/call" && ai_mentioned && !ai_pair {
                return Err(Failure::InvalidRequest);
            }
            if method == "amf/call" && ai_pair {
                let deadline = params
                    .get("expires")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or(Failure::InvalidRequest)?
                    .min(expires);
                let now = || {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|t| t.as_secs())
                };
                if now().is_none_or(|t| t >= deadline) {
                    return Err(Failure::InvalidRequest);
                }
                let mut client =
                    ZhipClient::connect_gateway(&socket, seed, &tenant, &app, &publisher)
                        .map_err(|_| Failure::Unavailable)?;
                let submitted = client.request_amf_checked(
                    (&tenant, &app, &publisher),
                    GatewayEnvelope {
                        session_pin: pin,
                        ship,
                        pilot,
                        expires,
                        method: "amf/submit",
                        params: params.clone(),
                    },
                );
                drop(client);
                match submitted {
                    Ok(value) if value["state"] == "pending" => {}
                    Err(GatewayFailure::Invalid) => return Err(Failure::InvalidRequest),
                    Err(GatewayFailure::Denied) => return Err(Failure::Denied),
                    // Unknown submission outcome: only the exact readback may
                    // be retried, never the submission or old synchronous call.
                    Err(GatewayFailure::Transport | GatewayFailure::Response) => {}
                    Ok(_) => return Err(Failure::OutcomeUnknown),
                }
                while now().is_some_and(|t| t < deadline) {
                    if resolve(pin).as_ref() != Some(&current) {
                        return Err(Failure::OutcomeUnknown);
                    }
                    let result =
                        ZhipClient::connect_gateway(&socket, seed, &tenant, &app, &publisher)
                            .map_err(|_| GatewayFailure::Transport)
                            .and_then(|mut client| {
                                client.request_amf_checked(
                                    (&tenant, &app, &publisher),
                                    GatewayEnvelope {
                                        session_pin: pin,
                                        ship,
                                        pilot,
                                        expires,
                                        method: "amf/result",
                                        params: params.clone(),
                                    },
                                )
                            });
                    match result {
                        Ok(value) if value["state"] == "complete" => {
                            if resolve(pin).as_ref() != Some(&current)
                                || now().is_none_or(|t| t >= deadline)
                            {
                                return Err(Failure::OutcomeUnknown);
                            }
                            return value
                                .get("result")
                                .filter(|v| v.is_object())
                                .cloned()
                                .ok_or(Failure::OutcomeUnknown);
                        }
                        Ok(value) if value["state"] == "pending" => {}
                        Err(GatewayFailure::Transport) => {}
                        _ => return Err(Failure::OutcomeUnknown),
                    }
                    thread::sleep(Duration::from_millis(150));
                }
                return Err(Failure::OutcomeUnknown);
            }
            let uncertain = || {
                if method == "amf/call" {
                    Failure::OutcomeUnknown
                } else {
                    Failure::Unavailable
                }
            };
            let mut client = ZhipClient::connect_gateway(&socket, seed, &tenant, &app, &publisher)
                .map_err(|_| Failure::Unavailable)?;
            let value = client
                .request_amf_checked(
                    (&tenant, &app, &publisher),
                    GatewayEnvelope {
                        session_pin: pin,
                        ship,
                        pilot,
                        expires,
                        method,
                        params,
                    },
                )
                .map_err(|error| match error {
                    GatewayFailure::Invalid => Failure::InvalidRequest,
                    GatewayFailure::Denied => Failure::Denied,
                    GatewayFailure::Transport | GatewayFailure::Response => uncertain(),
                })?;
            // The effect may already have completed, but never disclose a result
            // to an expired or changed session or treat that as a safe retry.
            if resolve(pin).as_ref() != Some(&current) {
                return Err(uncertain());
            }
            Ok(value)
        })
    })
}

// IPC denial does not identify which policy or storage check failed. Keep
// the 15s cadence and every check; rate-limit only consecutive duplicate
// denial logs, without hiding unrelated inspection/signing failures.
fn publish_observations(cfg: HostConfig, bind: String) {
    let mut log = InspectionLog::default();
    loop {
        let sample = invoke_system_status(&cfg)
            .map_err(|error| {
                if error == "denied" {
                    FailureClass::Denied
                } else {
                    FailureClass::InspectionFailed
                }
            })
            .and_then(|status| {
                signed_observation(&cfg, &status).map_err(|_| FailureClass::SigningFailed)
            });
        match sample {
            Ok(observation) => {
                if let Some(suppressed) = log.signed_success() {
                    eprintln!("arcum-zh-host: system inspection recovered (signed sample, duplicate denials suppressed: {suppressed})");
                }
                if let Err(err) = post_observation(&bind, &observation) {
                    eprintln!("arcum-zh-host: observation publish: {err}");
                }
            }
            Err(class) => {
                if let Some(report) = log.failure(class, std::time::Instant::now()) {
                    let reason = match report.class {
                        FailureClass::Denied => "denied",
                        FailureClass::InspectionFailed => "inspection failed",
                        FailureClass::SigningFailed => "signing failed",
                    };
                    eprintln!("arcum-zh-host: system inspection: {reason} (no observation sent, duplicate denials suppressed: {})", report.suppressed);
                }
            }
        }
        thread::sleep(Duration::from_secs(15));
    }
}

fn post_observation(
    bind: &str,
    observation: &arcum_domain::server::Observation,
) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let body = serde_json::to_vec(observation).map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect(bind).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "POST /v4/observe HTTP/1.1\r\nHost: {bind}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.write_all(&body).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    if resp.starts_with("HTTP/1.1 204") || resp.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(resp
            .lines()
            .next()
            .unwrap_or("observe rejected")
            .to_string())
    }
}

fn wait_for_seed(path: &Path) -> Result<(), String> {
    for _ in 0..60 {
        if path.is_file() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(500));
    }
    Err(format!("app seed missing: {}", path.display()))
}

fn load_seed(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    if raw.len() != 32 {
        return Err("app seed must be 32 bytes".into());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&raw);
    Ok(seed)
}

fn enrolled_resource(
    state: &Path,
    ids: &crate::provision::HostIds,
) -> Result<arcum_domain::inventory::InventoryResource, String> {
    let _ = state;
    Ok(arcum_domain::inventory::InventoryResource {
        id: ids.resource,
        ship_id: ids.ship,
        resource_type: arcum_domain::inventory::ResourceType {
            id: "server".into(),
            version: 1,
        },
        name: "zero-horizon-local".into(),
        revision: ids.resource_revision.max(1),
    })
}

#[allow(dead_code)]
fn _bind_check(bind: &str) -> Option<SocketAddr> {
    bind.parse().ok()
}

#[cfg(test)]
mod platform_amf_outcome_tests {
    use super::*;
    use crate::zhip::{read_frame, write_frame};
    use arcum_control::native_bridge::AmfUpstreamError;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn both_ai_operations_submit_once_then_only_poll_exact_request_after_lost_reply() {
        for (index, (service, operation)) in [
            ("ai.local-inference", "ai.infer"),
            ("ai.distributed-intelligence", "metric.calc"),
        ]
        .into_iter()
        .enumerate()
        {
            let root = std::env::temp_dir()
                .join(format!("zhip-owned-product-{}-{index}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let socket = root.join("gateway.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let expires = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 15;
            let params = serde_json::json!({"service":service,"operation":operation,"expires":expires,"nonce":[8,9]});
            let expected = params.clone();
            let server = thread::spawn(move || {
                for i in 0..3 {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    write_frame(
                        &mut stream,
                        &serde_json::to_vec(
                            &serde_json::json!({"ok":true,"error":"","nonce":hex::encode([9;32])}),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                    let hs: serde_json::Value =
                        serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                    assert_eq!(hs["op"], "handshake");
                    write_frame(&mut stream, br#"{"ok":true,"error":""}"#).unwrap();
                    let wire: serde_json::Value =
                        serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                    let body: serde_json::Value =
                        serde_json::from_str(wire["input"].as_str().unwrap()).unwrap();
                    assert_eq!(
                        body["method"],
                        if i == 0 { "amf/submit" } else { "amf/result" }
                    );
                    assert_eq!(body["params"], expected);
                    if i == 0 {
                        continue;
                    } // effect may have been admitted, response lost
                    let payload = if i == 1 {
                        serde_json::json!({"state":"pending"})
                    } else {
                        serde_json::json!({"state":"complete","result":{"payload":[7]}})
                    };
                    write_frame(
                        &mut stream,
                        &serde_json::to_vec(
                            &serde_json::json!({"ok":true,"error":"","body":payload.to_string()}),
                        )
                        .unwrap(),
                    )
                    .unwrap();
                }
                listener.set_nonblocking(true).unwrap();
                assert!(
                    matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock)
                );
            });
            let resolver =
                Arc::new(move |_: &[u8; 32]| Some(("ship-a".into(), "pilot-a".into(), expires)));
            let factory = platform_amf_client_for(
                socket.clone(),
                [7; 32],
                "tenant-a".into(),
                "arcum.terminal.v4".into(),
                "arcum.official".into(),
            );
            let upstream = factory(resolver);
            assert_eq!(
                upstream(&[8; 32], "ship-a", "pilot-a", expires, "amf/call", params),
                Ok(serde_json::json!({"payload":[7]}))
            );
            server.join().unwrap();
            fs::remove_file(socket).unwrap();
            fs::remove_dir(root).unwrap();
        }
    }

    #[test]
    fn crossed_ai_operation_is_rejected_before_any_platform_connection() {
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 15;
        let factory = platform_amf_client_for(
            PathBuf::from("/nonexistent/synthetic-gateway.sock"),
            [7; 32],
            "tenant-a".into(),
            "arcum.terminal.v4".into(),
            "arcum.official".into(),
        );
        let resolver =
            Arc::new(move |_: &[u8; 32]| Some(("ship-a".into(), "pilot-a".into(), expires)));
        let upstream = factory(resolver);
        for (service, operation) in [
            ("ai.local-inference", "metric.calc"),
            ("inventory", "metric.calc"),
            ("ai.distributed-intelligence", "ai.infer"),
        ] {
            let params = serde_json::json!({"service":service,"operation":operation,"expires":expires,"nonce":[8,9]});
            assert!(matches!(
                upstream(&[8; 32], "ship-a", "pilot-a", expires, "amf/call", params),
                Err(AmfUpstreamError::InvalidRequest)
            ));
        }
    }

    #[test]
    #[ignore = "requires the disposable real integrated platform fixture"]
    fn actual_zero_horizon_owned_ai_client() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let root = PathBuf::from(std::env::var_os("ZH_AMF_CLIENT_FIXTURE_ROOT").unwrap())
            .canonicalize()
            .unwrap();
        assert_eq!(
            fs::read_to_string(root.join("fixture-marker")).unwrap(),
            "AMF_PLATFORM_NATIVE_V1\n"
        );
        let kind = std::env::var("ZH_AMF_CLIENT_FIXTURE_KIND").unwrap();
        let (service, operation) = match kind.as_str() {
            "metric" => ("ai.distributed-intelligence", "metric.calc"),
            "cpu" => ("ai.local-inference", "ai.infer"),
            _ => panic!("unknown owned AI fixture"),
        };
        let input = root.join(format!(
            "trusted-startup/terminal-client-{kind}-request.json"
        ));
        let meta = fs::symlink_metadata(&input).unwrap();
        assert!(meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o777 == 0o600);
        let raw = fs::read(&input).unwrap();
        assert!(raw.len() <= 32 * 1024);
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let pin: [u8; 32] = serde_json::from_value(v["pin"].clone()).unwrap();
        let expires = v["expires"].as_u64().unwrap();
        let request = v["request"].clone();
        assert_eq!(request["service"], service);
        assert_eq!(request["operation"], operation);
        // The combined browser fixture uses the panel's actual socket name.
        // Only the two exact disposable runtime names are accepted.
        let socket_name = v["socket"].as_str().unwrap();
        assert!(matches!(
            socket_name,
            "external-platform.sock" | "mini-horizon.sock"
        ));
        let socket = root.join(socket_name);
        let socket_meta = fs::symlink_metadata(&socket).unwrap();
        assert!(socket_meta.file_type().is_socket() && socket_meta.uid() == meta.uid());
        let factory = platform_amf_client_for(
            socket,
            [61; 32],
            "tenant-a".into(),
            "arcum.terminal.v4".into(),
            "arcum.official".into(),
        );
        let upstream = factory(Arc::new(move |seen: &[u8; 32]| {
            (*seen == pin).then(|| ("ship-a".into(), "pilot-a".into(), expires))
        }));
        let result = upstream(&pin, "ship-a", "pilot-a", expires, "amf/call", request)
            .expect("actual Terminal host refused owned AI call");
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let output = root.join(format!(
            "trusted-startup/terminal-client-{kind}-result.json"
        ));
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output)
            .unwrap();
        out.write_all(&serde_json::to_vec(&result).unwrap())
            .unwrap();
        out.sync_all().unwrap();
        println!("REAL-TERMINAL-OWNED-AI-CLIENT-PASS kind={kind}");
    }

    #[test]
    fn ordinary_factory_preserves_refusal_timeout_and_post_effect_session_loss() {
        for scenario in 0..3 {
            let root = std::env::temp_dir().join(format!(
                "zhip-product-outcome-{}-{scenario}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            let socket = root.join("gateway.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(8)))
                    .unwrap();
                write_frame(
                    &mut stream,
                    &serde_json::to_vec(
                        &serde_json::json!({"ok":true,"error":"","nonce":hex::encode([9;32])}),
                    )
                    .unwrap(),
                )
                .unwrap();
                let handshake: serde_json::Value =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(handshake["op"], "handshake");
                write_frame(&mut stream, br#"{"ok":true,"error":""}"#).unwrap();
                let wire: serde_json::Value =
                    serde_json::from_slice(&read_frame(&mut stream).unwrap()).unwrap();
                assert_eq!(wire["op"], "platform_amf_v1");
                assert_eq!(wire["idempotency_key"], 0);
                let body: serde_json::Value =
                    serde_json::from_str(wire["input"].as_str().unwrap()).unwrap();
                assert_eq!(body["method"], "amf/call");
                let effects = if scenario == 0 {
                    write_frame(&mut stream, br#"{"ok":false,"error":"denied"}"#).unwrap();
                    0
                } else if scenario == 1 {
                    // One counted synthetic effect; no response before the
                    // signed request's short deadline. Never retry this call.
                    thread::sleep(Duration::from_secs(4));
                    1
                } else {
                    write_frame(
                        &mut stream,
                        br#"{"ok":true,"error":"","body":"{\"payload\":[7]}"}"#,
                    )
                    .unwrap();
                    1
                };
                assert!(
                    read_frame(&mut stream).is_err(),
                    "no second request on original connection"
                );
                listener.set_nonblocking(true).unwrap();
                assert!(
                    matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock),
                    "no retry connection"
                );
                effects
            });
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let expires = now + 60;
            let checks = Arc::new(AtomicUsize::new(0));
            let resolver = Arc::new(move |_: &[u8; 32]| {
                let n = checks.fetch_add(1, Ordering::SeqCst);
                if scenario == 2 && n > 0 {
                    None
                } else {
                    Some(("ship-a".into(), "pilot-a".into(), expires))
                }
            });
            let factory = platform_amf_client_for(
                socket.clone(),
                [7; 32],
                "tenant-a".into(),
                "arcum.terminal.v4".into(),
                "arcum.official".into(),
            );
            let upstream = factory(resolver);
            let result = upstream(
                &[8; 32],
                "ship-a",
                "pilot-a",
                expires,
                "amf/call",
                serde_json::json!({"service":"fixture","expires":now+3}),
            );
            assert_eq!(
                result,
                Err(if scenario == 0 {
                    AmfUpstreamError::Denied
                } else {
                    AmfUpstreamError::OutcomeUnknown
                })
            );
            assert_eq!(server.join().unwrap(), if scenario == 0 { 0 } else { 1 });
            fs::remove_file(socket).unwrap();
            fs::remove_dir(root).unwrap();
        }
    }
}
