//! Native Mini Horizon V2 MCP JSON-RPC 2.0 server binary.
//!
//! Supports `stdio` (default) and optional `--http <host:port>` with optional
//! `--bearer-token-file <path>`. Respects `--disabled` and
//! `ZERO_HORIZON_MCP_ENABLED=false` by failing closed (exit code 4).

use mini_horizon_v2::mcp::{McpConfig, parse_enabled_flag, serve_http, serve_stdio};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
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
    let mut app_filter: Option<String> = None;
    let mut publisher: Option<String> = None;
    let mut app_seed_file: Option<PathBuf> = None;
    let mut http_bind: Option<String> = None;
    let mut bearer_token_file: Option<PathBuf> = None;
    let mut enabled = env::var("ZERO_HORIZON_MCP_ENABLED")
        .map(|v| parse_enabled_flag(&v))
        .unwrap_or(true);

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
            "--app" => app_filter = args.next(),
            "--publisher" => publisher = args.next(),
            "--app-seed-file" => app_seed_file = args.next().map(PathBuf::from),
            "--http" => http_bind = args.next(),
            "--bearer-token-file" => bearer_token_file = args.next().map(PathBuf::from),
            "--disabled" => enabled = false,
            "--enabled" => enabled = true,
            "-h" | "--help" => {
                println!(
                    "usage: mini-horizon-mcp [--socket PATH] [--data-dir PATH] [--seed-file PATH] [--apps-dir PATH] [--tenant ID] [--app APP_ID] [--publisher PUB] [--app-seed-file PATH] [--http HOST:PORT] [--bearer-token-file PATH] [--disabled]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("mini-horizon-mcp: unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if !enabled {
        eprintln!(
            "mini-horizon-mcp: MCP server is disabled (ZERO_HORIZON_MCP_ENABLED=false or --disabled); refusing to serve"
        );
        return ExitCode::from(4);
    }

    let bearer_token = match bearer_token_file {
        Some(path) => match fs::read_to_string(&path) {
            Ok(raw) => {
                let trimmed = raw.trim().to_owned();
                if trimmed.is_empty() {
                    eprintln!("mini-horizon-mcp: bearer token file is empty");
                    return ExitCode::from(2);
                }
                Some(trimmed)
            }
            Err(error) => {
                eprintln!(
                    "mini-horizon-mcp: failed to read bearer token file {}: {error}",
                    path.display()
                );
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let config = McpConfig {
        enabled,
        socket,
        tenant,
        seed_file: seed_file.unwrap_or_else(|| data_dir.join("runtime.seed")),
        apps_dir: apps_dir.unwrap_or_else(|| data_dir.join("apps")),
        app_filter,
        publisher,
        app_seed_file,
        bearer_token,
    };

    let result = if let Some(bind) = http_bind {
        serve_http(&config, &bind)
    } else {
        serve_stdio(&config)
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mini-horizon-mcp: {error}");
            ExitCode::from(1)
        }
    }
}
