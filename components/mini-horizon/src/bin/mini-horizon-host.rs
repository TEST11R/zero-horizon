//! Standalone native host entry point. Configuration checking is the only
//! supported operation until authentic authority and recovery are composed.

use std::io;
use std::process::ExitCode;

use mini_horizon_v2::host_startup::{HostStartupConfig, HostStartupError};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("check-config")) || args.next().is_some()
    {
        eprintln!("usage: mini-horizon-host check-config < host.conf");
        return ExitCode::from(2);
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
        Err(error) => {
            let message = match error {
                HostStartupError::ConfigRead => "cannot read host configuration",
                HostStartupError::ConfigTooLarge => "host configuration too large",
                HostStartupError::InvalidConfig => "invalid host configuration",
                HostStartupError::UnknownCpuAvailability => "native CPU availability unknown",
                HostStartupError::InsufficientCpuAvailability => {
                    "configured CPU slots are unavailable"
                }
            };
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}
