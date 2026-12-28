//! Same native Zero Horizon runtime, with an explicitly provisioned
//! canonical external Auth and AMF backend. No additional service listener.
use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--trusted-amf-config") {
        eprintln!(
            "usage: mini-horizon-runtime-amf --trusted-amf-config PRIVATE_FILE [--check-amf | existing runtime arguments with --platform-amf enabled]"
        );
        return ExitCode::from(2);
    }
    let Some(path) = args.next().map(PathBuf::from) else {
        return ExitCode::from(2);
    };
    let args: Vec<String> = args.collect();
    let check = args.as_slice() == ["--check-amf"];
    let enabled = args
        .windows(2)
        .any(|w| w[0] == "--platform-amf" && w[1] == "enabled")
        || args.iter().any(|a| a == "--platform-amf=enabled");
    if !check && !enabled {
        eprintln!("explicit platform AMF enable selection required");
        return ExitCode::from(2);
    }
    let gateway = match zero_horizon_amf_upstream::startup::prepare(&path) {
        Ok(gateway) => gateway,
        Err(error) => {
            eprintln!("platform AMF startup refused: {error}");
            return ExitCode::from(1);
        }
    };
    if check {
        println!(
            "Canonical AMF catalogue and external Auth configuration preflight passed; no authenticated session or effect qualified."
        );
        return ExitCode::SUCCESS;
    }
    zh_platform::runtime_startup::run_with_platform_amf(args, Some(gateway))
}
