//! Standalone native host entry point. Configuration checking is the only
//! supported operation until authentic authority and recovery are composed.

use std::io;
use std::process::ExitCode;

use mini_horizon_v2::host_startup::{HostStartupConfig, HostStartupError};

fn usage() -> ExitCode {
    eprintln!("usage: mini-horizon-host check-config | check-config-pinned SHA256");
    ExitCode::from(2)
}

fn config_error(error: HostStartupError) -> ExitCode {
    let message = match error {
        HostStartupError::ConfigRead => "cannot read host configuration",
        HostStartupError::ConfigTooLarge => "host configuration too large",
        HostStartupError::InvalidConfig => "invalid host configuration",
        HostStartupError::InvalidConfigDigest => "invalid configuration digest pin",
        HostStartupError::ConfigDigestMismatch => "configuration digest mismatch",
        HostStartupError::UnknownCpuAvailability => "native CPU availability unknown",
        HostStartupError::InsufficientCpuAvailability => "configured CPU slots are unavailable",
    };
    eprintln!("{message}");
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("check-config-pinned") => {
            let Some(pin) = args.next() else {
                return usage();
            };
            let Some(pin) = pin.to_str().filter(|_| args.next().is_none()) else {
                return usage();
            };
            return match HostStartupConfig::read_pinned(io::stdin().lock(), pin) {
                Ok(_) => {
                    println!("configuration-syntax-valid digest_match=true service_started=false");
                    ExitCode::SUCCESS
                }
                Err(error) => config_error(error),
            };
        }
        Some("check-config") if args.next().is_none() => {}
        _ => return usage(),
    }

    let result = HostStartupConfig::read(io::stdin().lock()).and_then(HostStartupConfig::prepare);
    match result {
        Ok(host) => {
            let usage = host.usage();
            println!(
                "configuration-valid mode=native cpu_slots={} memory_bytes={} storage_bytes={} service_started=false",
                usage.cpu_limit.unwrap(),
                usage.memory_limit_bytes.unwrap(),
                usage.storage_limit_bytes.unwrap()
            );
            ExitCode::SUCCESS
        }
        Err(error) => config_error(error),
    }
}
