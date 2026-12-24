//! CLI binary for manifest-driven app installation into Mini Horizon V2.

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
use mini_horizon_v2::app_install::{
    AppPackageManifest, InstallConfig, install_app_over_ipc, load_app_package, load_seed_file,
};
use mini_horizon_v2::host_runtime::ActionSummary;
use mini_horizon_v2::ipc_client::{IpcClient, empty_request};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut app_dir: Option<PathBuf> = None;
    let mut socket = PathBuf::from(
        env::var("ZERO_HORIZON_SOCKET")
            .unwrap_or_else(|_| "/run/zero-horizon/mini-horizon.sock".to_owned()),
    );
    let mut data_dir = PathBuf::from(
        env::var("ZERO_HORIZON_DATA_DIR").unwrap_or_else(|_| "/var/lib/zero-horizon".to_owned()),
    );
    let mut seed_file: Option<PathBuf> = None;
    let mut apps_dir: Option<PathBuf> = None;
    let mut tenant =
        env::var("ZERO_HORIZON_TENANT").unwrap_or_else(|_| "default.tenant".to_owned());
    let mut grant_actions = true;
    let mut json_out = false;
    let mut ensure = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(v) = args.next() {
                    socket = PathBuf::from(v);
                }
            }
            "--data-dir" => {
                if let Some(v) = args.next() {
                    data_dir = PathBuf::from(v);
                }
            }
            "--seed-file" => {
                if let Some(v) = args.next() {
                    seed_file = Some(PathBuf::from(v));
                }
            }
            "--apps-dir" => {
                if let Some(v) = args.next() {
                    apps_dir = Some(PathBuf::from(v));
                }
            }
            "--tenant" => {
                if let Some(v) = args.next() {
                    tenant = v;
                }
            }
            "--no-grant" => grant_actions = false,
            "--ensure-enrolled" => ensure = true,
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!(
                    "usage: mini-horizon-app-install <app-dir> [--socket PATH] [--data-dir PATH] [--seed-file PATH] [--apps-dir PATH] [--tenant ID] [--no-grant] [--json] [--ensure-enrolled]"
                );
                return ExitCode::SUCCESS;
            }
            other if !other.starts_with('-') && app_dir.is_none() => {
                app_dir = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("mini-horizon-app-install: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    let Some(app_dir) = app_dir else {
        eprintln!("mini-horizon-app-install: missing <app-dir>");
        return ExitCode::from(2);
    };

    let config = InstallConfig {
        app_dir,
        socket,
        seed_file: seed_file.unwrap_or_else(|| data_dir.join("runtime.seed")),
        apps_dir: apps_dir.unwrap_or_else(|| data_dir.join("apps")),
        tenant,
        grant_actions,
    };

    if ensure {
        match already_installed(&config) {
            Ok(true) => {
                println!(
                    "{}",
                    if json_out {
                        r#"{"already_enrolled":true}"#
                    } else {
                        "Already enrolled"
                    }
                );
                return ExitCode::SUCCESS;
            }
            Ok(false) => {}
            Err(()) => {
                eprintln!("existing app identity or registered actions could not be verified");
                return ExitCode::FAILURE;
            }
        }
    }
    match install_app_over_ipc(&config) {
        Ok(report) => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("Installed app into Mini Horizon V2:");
                println!("  tenant:      {}", report.tenant);
                println!("  app_id:      {}", report.app_id);
                println!("  publisher:   {}", report.publisher);
                println!("  version:     {}", report.version);
                println!("  mcp_enabled: {}", report.mcp_enabled);
                println!("  app_seed:    {}", report.app_seed_file);
                println!(
                    "  modules:     {}",
                    if report.registered_modules.is_empty() {
                        "(none)".to_owned()
                    } else {
                        report.registered_modules.join(", ")
                    }
                );
                println!(
                    "  actions:     {}",
                    if report.registered_actions.is_empty() {
                        "(none)".to_owned()
                    } else {
                        report.registered_actions.join(", ")
                    }
                );
                println!(
                    "  grants:      {}",
                    if report.granted_actions.is_empty() {
                        "(none)".to_owned()
                    } else {
                        report.granted_actions.join(", ")
                    }
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mini-horizon-app-install: {error}");
            ExitCode::from(1)
        }
    }
}

// A seed is only a reason to attempt an authenticated read. Never use an
// enrollment mutation to recover from a failed handshake or partial install.
fn already_installed(config: &InstallConfig) -> Result<bool, ()> {
    let package = load_app_package(&config.app_dir).map_err(|_| ())?;
    if package.app_id != "arcum.terminal.v4" || package.publisher != "arcum.official" {
        return Err(());
    }
    let path = config.apps_dir.join("arcum.terminal.v4.seed");
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Ok(m) if m.is_file() && m.len() == 32 => {}
        _ => return Err(()),
    }
    let seed = load_seed_file(&path).map_err(|_| ())?;
    let mut client = IpcClient::connect(
        &config.socket,
        seed,
        &config.tenant,
        &package.app_id,
        &package.publisher,
    )
    .map_err(|_| ())?;
    let result = client.call(empty_request("list_actions")).map_err(|_| ())?;
    if !result.ok {
        return Err(());
    }
    let rows: Vec<ActionSummary> = serde_json::from_str(&result.body).map_err(|_| ())?;
    if !matches_catalog(&config.tenant, &package, &rows) {
        return Err(());
    }
    Ok(true)
}

fn matches_catalog(tenant: &str, package: &AppPackageManifest, rows: &[ActionSummary]) -> bool {
    !rows.is_empty()
        && rows.len() == package.actions.len()
        && package.actions.iter().all(|action| {
            rows.iter()
                .filter(|row| {
                    row.tenant == tenant
                        && row.app == package.app_id
                        && row.publisher == package.publisher
                        && row.action == action.id
                        && row.capability == action.capability
                        && row.module == action.module
                })
                .count()
                == 1
        })
}

#[test]
fn terminal_catalog_requires_exact_identity_and_actions() {
    let package = load_app_package(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("apps/terminal-v4"),
    )
    .unwrap();
    let mut rows: Vec<_> = package
        .actions
        .iter()
        .map(|a| ActionSummary {
            tenant: "default.tenant".into(),
            app: package.app_id.clone(),
            publisher: package.publisher.clone(),
            action: a.id.clone(),
            capability: a.capability.clone(),
            module: a.module.clone(),
            operation: "invoke".into(),
            revision: 1,
            mcp_enabled: false,
        })
        .collect();
    assert!(matches_catalog("default.tenant", &package, &rows));
    assert!(!matches_catalog("other", &package, &rows));
    assert!(!matches_catalog("default.tenant", &package, &rows[1..]));
    rows[0].publisher = "other".into();
    assert!(!matches_catalog("default.tenant", &package, &rows));
    rows[0] = rows[1].clone();
    assert!(!matches_catalog("default.tenant", &package, &rows));
}
