//! CLI binary for manifest-driven app installation into Mini Horizon V2.

use mini_horizon_v2::app_install::{InstallConfig, install_app_over_ipc};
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
        env::var("ZERO_HORIZON_DATA_DIR")
            .unwrap_or_else(|_| "/var/lib/zero-horizon".to_owned()),
    );
    let mut seed_file: Option<PathBuf> = None;
    let mut apps_dir: Option<PathBuf> = None;
    let mut tenant = env::var("ZERO_HORIZON_TENANT").unwrap_or_else(|_| "default.tenant".to_owned());
    let mut grant_actions = true;
    let mut json_out = false;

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
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!(
                    "usage: mini-horizon-app-install <app-dir> [--socket PATH] [--data-dir PATH] [--seed-file PATH] [--apps-dir PATH] [--tenant ID] [--no-grant] [--json]"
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
