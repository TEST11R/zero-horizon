//! Durable Mini Horizon Host OS runtime with authenticated Unix-domain IPC.
//!
//! Startup mode is selected by `--mode auto|zero-os|host-os` (default `auto`):
//! `auto` activates full Zero OS mode only when a live CP167 broker socket is
//! reachable, otherwise it runs Host OS mode reported as NOT fully
//! Zero-activated. `zero-os` fails closed when the broker is missing.

use crate::auth::{LocalEd25519Authority, public_from_seed};
use crate::contracts::{ClientId, PublisherId, TenantId};
use crate::durable::DurableStore;
use crate::host_runtime::{HostRuntime, HostRuntimeError};
use crate::ipc::IpcServer;
use crate::operating_state::OperatingState;
use crate::platform_amf::PlatformAmfGateway;
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use zero_workload::activation::{ActivationDecision, RequestedMode, select_activation};
use zero_workload::contract::OperatingMode;

fn fixture_setup_runtime(runtime: &mut HostRuntime) -> Result<(), HostRuntimeError> {
    let tenant = TenantId::new("fixture.tenant").unwrap();
    let publisher = PublisherId::new("fixture.publisher").unwrap();
    let signer = LocalEd25519Authority::from_seed([9; 32]);
    runtime.register_capability_provider(
        &tenant,
        "arcum.host.arithmetic",
        "arcum.host.native",
        "checked-add",
    )?;
    for (app, seed) in [("app.terminal", [1u8; 32]), ("app.sellxbuy", [2u8; 32])] {
        let enrollment = signer.sign_enrollment(
            &tenant,
            &ClientId::new(app).unwrap(),
            &publisher,
            public_from_seed(&seed),
        );
        runtime.enroll_signed(&enrollment, "arcum.host.arithmetic", "checked-add")?;
        runtime.register_action(
            &tenant,
            &ClientId::new(app).unwrap(),
            &publisher,
            "sales.lead.qualify",
            "arcum.host.arithmetic",
            Some("module.lead.enrich"),
        )?;
    }
    let sample_publisher = PublisherId::new("example.publisher").unwrap();
    let sample = signer.sign_enrollment(
        &tenant,
        &ClientId::new("app.sample-app").unwrap(),
        &sample_publisher,
        public_from_seed(&[3u8; 32]),
    );
    runtime.enroll_signed(&sample, "arcum.host.arithmetic", "checked-add")?;
    let digest = [5; 32];
    let signature = runtime.auth().sign_package(&publisher, &digest);
    runtime.register_module(
        &tenant,
        &publisher,
        "module.lead.enrich",
        "sales.lead.qualify",
        "arcum.host.arithmetic",
        0,
        digest,
        signature,
    )?;
    Ok(())
}

const USAGE: &str = "usage: mini-horizon-runtime [--mode auto|zero-os|host-os] [--cp167-socket PATH] [--data-dir PATH] [--socket PATH] [--worker PATH] [--seed-file PATH] [--seed-byte N] [--status-file PATH] [--terminal-workspace PATH] [--terminal-peer-uid UID --terminal-peer-tenant ID] [--platform-amf disabled|enabled] [--fixture-setup]";

struct Options {
    data: PathBuf,
    socket: PathBuf,
    worker: PathBuf,
    seed_byte: Option<u8>,
    seed_file: Option<PathBuf>,
    status_file: Option<PathBuf>,
    terminal_workspace: Option<PathBuf>,
    terminal_peer_uid: Option<u32>,
    terminal_peer_tenant: Option<String>,
    cp167_socket: Option<PathBuf>,
    mode: RequestedMode,
    fixture_setup: bool,
    platform_amf: Option<bool>,
}

fn parse_options(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options {
        data: PathBuf::from("/tmp/mini-horizon-runtime"),
        socket: PathBuf::from("/tmp/mini-horizon-runtime.sock"),
        worker: env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(|parent| parent.join("zh-module-worker")))
            .unwrap_or_else(|| PathBuf::from("zh-module-worker")),
        seed_byte: None,
        seed_file: None,
        status_file: None,
        terminal_workspace: None,
        terminal_peer_uid: None,
        terminal_peer_tenant: None,
        cp167_socket: None,
        mode: RequestedMode::Auto,
        fixture_setup: false,
        platform_amf: None,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((flag, value)) if flag.starts_with("--") => {
                (flag.to_owned(), Some(value.to_owned()))
            }
            _ => (arg.clone(), None),
        };
        let mut value = || -> Result<String, String> {
            if let Some(value) = inline.clone() {
                return Ok(value);
            }
            args.next()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "--data-dir" => options.data = PathBuf::from(value()?),
            "--socket" => options.socket = PathBuf::from(value()?),
            "--worker" => options.worker = PathBuf::from(value()?),
            "--seed-file" => options.seed_file = Some(PathBuf::from(value()?)),
            "--status-file" => options.status_file = Some(PathBuf::from(value()?)),
            "--terminal-workspace" => options.terminal_workspace = Some(PathBuf::from(value()?)),
            "--terminal-peer-uid" => {
                options.terminal_peer_uid =
                    Some(value()?.parse().map_err(|_| "invalid terminal peer uid")?)
            }
            "--terminal-peer-tenant" => options.terminal_peer_tenant = Some(value()?),
            "--cp167-socket" => options.cp167_socket = Some(PathBuf::from(value()?)),
            "--seed-byte" => {
                if let Ok(value) = value()?.parse::<u8>() {
                    options.seed_byte = Some(value);
                }
            }
            "--mode" => {
                let raw = value()?;
                options.mode = RequestedMode::parse(&raw).ok_or_else(|| {
                    format!("invalid --mode {raw:?}; expected auto, zero-os or host-os")
                })?;
            }
            "--platform-amf" => {
                if options.platform_amf.is_some() {
                    return Err("duplicate --platform-amf selection".into());
                }
                options.platform_amf = Some(match value()?.as_str() {
                    "disabled" => false,
                    "enabled" => true,
                    _ => return Err("invalid --platform-amf; expected disabled or enabled".into()),
                });
            }
            "--fixture-setup" => options.fixture_setup = true,
            "--help" | "-h" => return Err(USAGE.to_owned()),
            _ => {}
        }
    }
    Ok(options)
}

/// Load a persistent 32-byte seed, creating it with 0600 permissions if missing.
fn load_or_create_seed(path: &Path) -> Result<[u8; 32], String> {
    match fs::read(path) {
        Ok(bytes) => bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("seed file {} must contain exactly 32 bytes", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("cannot create seed directory: {e}"))?;
                }
            }
            let mut seed = [0u8; 32];
            fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut seed))
                .map_err(|e| format!("cannot read random seed: {e}"))?;
            let mut open = fs::OpenOptions::new();
            open.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open.mode(0o600);
            }
            match open.open(path) {
                Ok(mut file) => {
                    file.write_all(&seed)
                        .and_then(|()| file.sync_all())
                        .map_err(|e| format!("cannot write seed file {}: {e}", path.display()))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                            .map_err(|e| format!("cannot set seed permissions: {e}"))?;
                    }
                    Ok(seed)
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    load_or_create_seed(path)
                }
                Err(error) => Err(format!(
                    "cannot create seed file {}: {error}",
                    path.display()
                )),
            }
        }
        Err(error) => Err(format!("cannot read seed file {}: {error}", path.display())),
    }
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

struct StatusReport<'a> {
    requested: RequestedMode,
    mode: &'a str,
    state: &'a str,
    detected: bool,
    cp167_socket: &'a Path,
    socket: &'a Path,
    data_dir: &'a Path,
    message: &'a str,
    operating_state: Option<&'a OperatingState>,
    platform_amf_state: &'static str,
}

fn write_status(path: &Path, report: &StatusReport<'_>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create status directory: {e}"))?;
        }
    }
    let operating_state = match report.operating_state {
        Some(state) => serde_json::json!({
            "substrate": state.substrate.as_str(),
            "activation_label": state.substrate.activation_label(),
            "local_role": state.local_role.name(),
            "local_group_id": state.local_role.binding().map(|binding| binding.group_id.as_str()),
            "local_pairing_verified_this_boot": state.local_pairing_verified_this_boot(),
            "local_group_authority_active": state.local_group_authority_active(),
            "arcum": state.effective_arcum_state().as_str(),
            "arcum_connection_verified_this_boot": state.arcum_connection_verified_this_boot(),
            "arcum_management_role": state.arcum_management_role().map(|role| role.as_str()),
            "global_management_authorized": state.global_management_authorized(),
            "arcum_managed_master_controls_enabled": state.arcum_managed_master_controls_enabled(),
            "arcum_menu_visibility": state.arcum_menu_visibility().as_str(),
            "revision": state.revision,
        }),
        None => serde_json::Value::Null,
    };
    let operating_state = serde_json::to_string(&operating_state)
        .map_err(|_| "cannot serialize operating state".to_owned())?;
    let json = format!(
        concat!(
            "{{\n",
            "  \"requested_mode\": \"{}\",\n",
            "  \"mode\": \"{}\",\n",
            "  \"activation_state\": \"{}\",\n",
            "  \"zero_os_detected\": {},\n",
            "  \"fully_zero_activated\": {},\n",
            "  \"live_zero_os_kernel_qualified\": false,\n",
            "  \"cp167_socket\": \"{}\",\n",
            "  \"socket\": \"{}\",\n",
            "  \"data_dir\": \"{}\",\n",
            "  \"pid\": {},\n",
            "  \"message\": \"{}\",\n",
            "  \"platform_amf_state\": \"{}\",\n",
            "  \"operating_state\": {}\n",
            "}}\n"
        ),
        report.requested.as_str(),
        report.mode,
        report.state,
        report.detected,
        false,
        json_escape(&report.cp167_socket.display().to_string()),
        json_escape(&report.socket.display().to_string()),
        json_escape(&report.data_dir.display().to_string()),
        std::process::id(),
        json_escape(report.message),
        report.platform_amf_state,
        operating_state,
    );
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json)
        .map_err(|e| format!("cannot write status file {}: {e}", path.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("cannot publish status file {}: {e}", path.display()))
}

fn fail(message: &str) -> ExitCode {
    eprintln!("mini-horizon-runtime: {message}");
    ExitCode::from(1)
}

/// Normal platform runtime entry point. Only the trusted process composition
/// can supply a backend; application requests and CLI flags cannot create one.
/// The same startup, durable store, single listener and peer checks are used
/// for both composed and stock runtime binaries.
pub fn run_with_platform_amf(
    args: impl IntoIterator<Item = String>,
    gateway: Option<Arc<dyn PlatformAmfGateway>>,
) -> ExitCode {
    run_composed(args, gateway, None)
}

/// Only a trusted process composition may supply the already authenticated
/// independent recovery store and current local identity pin. CLI options
/// alone cannot select this path or mint a replacement seed.
pub struct RecoveredRuntime {
    pub store: Box<dyn DurableStore + Send>,
    pub expected_local_public_key: [u8; 32],
}

pub fn run_with_platform_amf_and_recovered_store(
    args: impl IntoIterator<Item = String>,
    gateway: Option<Arc<dyn PlatformAmfGateway>>,
    recovered: RecoveredRuntime,
) -> ExitCode {
    run_composed(args, gateway, Some(recovered))
}

fn recovered_seed(path: &Path, expected: [u8; 32]) -> Result<[u8; 32], String> {
    let refuse = || "recovered runtime seed unavailable or not current".to_owned();
    let before = fs::symlink_metadata(path).map_err(|_| refuse())?;
    if !before.is_file() || before.len() != 32 {
        return Err(refuse());
    }
    let file = fs::File::open(path).map_err(|_| refuse())?;
    let opened = file.metadata().map_err(|_| refuse())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !opened.is_file()
            || opened.ino() != before.ino()
            || opened.dev() != before.dev()
            || opened.nlink() != 1
            || opened.mode() & 0o077 != 0
        {
            return Err(refuse());
        }
    }
    let mut bytes = Vec::new();
    file.take(33)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse())?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| refuse())?;
    if seed == [0; 32] || expected == [0; 32] || public_from_seed(&seed) != expected {
        return Err(refuse());
    }
    Ok(seed)
}

fn run_composed(
    args: impl IntoIterator<Item = String>,
    gateway: Option<Arc<dyn PlatformAmfGateway>>,
    recovered: Option<RecoveredRuntime>,
) -> ExitCode {
    let options = match parse_options(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };

    let gateway = match (options.platform_amf.unwrap_or(false), gateway) {
        (true, Some(gateway)) => Some(gateway),
        (true, None) => return fail("platform AMF enabled without trusted backend provisioning"),
        (false, _) => None,
    };
    let platform_amf_state = if gateway.is_some() {
        "bound"
    } else {
        "disabled"
    };

    if let Err(error) = crate::ipc::require_unused_socket_path(&options.socket) {
        return fail(&format!("IPC socket startup refused: {error}"));
    }

    let decision: ActivationDecision =
        match select_activation(options.mode, options.cp167_socket.as_deref()) {
            Ok(decision) => decision,
            Err(error) => {
                let message = error.to_string();
                eprintln!("mini-horizon-runtime: {message}");
                if let Some(status) = &options.status_file {
                    let _ = write_status(
                        status,
                        &StatusReport {
                            requested: options.mode,
                            mode: "none",
                            state: "failed_closed_zero_os_unavailable",
                            detected: false,
                            cp167_socket: &error.detection.socket,
                            socket: &options.socket,
                            data_dir: &options.data,
                            message: &message,
                            operating_state: None,
                            platform_amf_state: "not_active",
                        },
                    );
                }
                return ExitCode::from(3);
            }
        };
    let banner = decision.message();
    println!("zero-horizon activation: {banner}");

    let seed = if let Some(recovered) = recovered.as_ref() {
        if options.fixture_setup || options.seed_byte.is_some() {
            return fail("recovered runtime refuses fixture setup or replacement seed");
        }
        let Some(path) = options.seed_file.as_ref() else {
            return fail("recovered runtime requires existing seed file");
        };
        match recovered_seed(path, recovered.expected_local_public_key) {
            Ok(seed) => seed,
            Err(message) => return fail(&message),
        }
    } else if let Some(path) = &options.seed_file {
        match load_or_create_seed(path) {
            Ok(seed) => seed,
            Err(message) => return fail(&message),
        }
    } else {
        [options.seed_byte.unwrap_or(7); 32]
    };

    let runtime = match decision.mode {
        OperatingMode::HostOs => match recovered {
            Some(recovered) => HostRuntime::create_with_recovered_store(
                &options.data,
                &options.worker,
                seed,
                OperatingMode::HostOs,
                recovered.store,
            ),
            None => {
                HostRuntime::create(&options.data, &options.worker, seed, OperatingMode::HostOs)
            }
        },
        OperatingMode::ZeroNative => {
            return fail(
                "Zero-native startup is disabled: the authenticated owner-side CP167 proxy is not implemented; the plaintext harness transport is test-only",
            );
        }
    };
    let mut runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            // Zero-native binding failure is fail-closed: never retry as Host OS.
            return fail(&format!("runtime start failed: {error:?}"));
        }
    };
    if let Some(workspace) = options.terminal_workspace {
        if runtime.set_terminal_workspace(workspace).is_err() {
            return fail("invalid terminal workspace configuration");
        }
    }
    if runtime.mode() != decision.mode {
        return fail("runtime mode does not match activation decision");
    }
    if options.fixture_setup {
        if let Err(error) = fixture_setup_runtime(&mut runtime) {
            return fail(&format!("fixture setup failed: {error:?}"));
        }
    }
    let operating_state = runtime.operating_state().clone();
    let server = IpcServer::new(runtime);
    let server = match gateway {
        Some(gateway) => server.with_platform_amf(true, gateway),
        None => server,
    };
    let server = match (
        options.terminal_peer_uid,
        options.terminal_peer_tenant.as_deref(),
    ) {
        (None, None) => server,
        (Some(uid), Some(tenant)) => match server.with_terminal_peer(uid, tenant) {
            Ok(server) => server,
            Err(_) => return fail("invalid distinct Terminal peer configuration"),
        },
        _ => return fail("terminal peer uid and tenant must be configured together"),
    };
    let ready = || {
        if let Some(status) = &options.status_file {
            write_status(
                status,
                &StatusReport {
                    requested: options.mode,
                    mode: decision.mode_str(),
                    state: decision.state.as_str(),
                    detected: decision.detection.detected,
                    cp167_socket: &decision.detection.socket,
                    socket: &options.socket,
                    data_dir: &options.data,
                    message: &banner,
                    operating_state: Some(&operating_state),
                    platform_amf_state,
                },
            )
            .map_err(std::io::Error::other)?;
        }
        Ok(())
    };
    if let Err(error) = server.serve_with_ready(&options.socket, ready) {
        eprintln!("ipc serve failed: {error}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod platform_amf_startup_tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn platform_amf_selection_defaults_off_and_rejects_ambiguity() {
        assert_eq!(parse_options(args(&[])).unwrap().platform_amf, None);
        assert_eq!(
            parse_options(args(&["--platform-amf", "disabled"]))
                .unwrap()
                .platform_amf,
            Some(false)
        );
        assert_eq!(
            parse_options(args(&["--platform-amf=enabled"]))
                .unwrap()
                .platform_amf,
            Some(true)
        );
        assert!(parse_options(args(&["--platform-amf", "yes"])).is_err());
        assert!(
            parse_options(args(&[
                "--platform-amf",
                "enabled",
                "--platform-amf",
                "disabled"
            ]))
            .is_err()
        );
    }

    #[test]
    fn stock_runtime_refuses_enabled_amf_before_opening_any_path() {
        let root =
            std::env::temp_dir().join(format!("zh-amf-startup-denied-{}", std::process::id()));
        assert!(!root.exists());
        let data = root.join("state");
        let socket = root.join("runtime.sock");
        let status = root.join("status.json");
        let seed = root.join("seed");
        let exit = run_with_platform_amf(
            vec![
                "--platform-amf=enabled".into(),
                "--mode=host-os".into(),
                "--data-dir".into(),
                data.display().to_string(),
                "--socket".into(),
                socket.display().to_string(),
                "--status-file".into(),
                status.display().to_string(),
                "--seed-file".into(),
                seed.display().to_string(),
            ],
            None,
        );
        assert_eq!(exit, std::process::ExitCode::from(1));
        assert!(!root.exists());
    }

    #[test]
    fn recovered_runtime_never_creates_a_missing_seed_or_local_store() {
        let root =
            std::env::temp_dir().join(format!("zh-native-start-denied-{}", std::process::id()));
        assert!(!root.exists());
        let seed = root.join("seed");
        let data = root.join("state");
        let socket = root.join("runtime.sock");
        let exit = run_with_platform_amf_and_recovered_store(
            vec![
                "--mode=host-os".into(),
                "--seed-file".into(),
                seed.display().to_string(),
                "--data-dir".into(),
                data.display().to_string(),
                "--socket".into(),
                socket.display().to_string(),
            ],
            None,
            RecoveredRuntime {
                store: Box::new(crate::durable::MemoryDurableStore::default()),
                expected_local_public_key: public_from_seed(&[41; 32]),
            },
        );
        assert_eq!(exit, ExitCode::from(1));
        assert!(!root.exists());
    }
}
