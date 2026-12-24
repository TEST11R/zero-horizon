//! Durable Mini Horizon Host OS runtime with authenticated Unix-domain IPC.

use mini_horizon_v2::auth::{LocalEd25519Authority, public_from_seed};
use mini_horizon_v2::contracts::{ClientId, PublisherId, TenantId};
use mini_horizon_v2::host_runtime::{HostRuntime, HostRuntimeError};
use mini_horizon_v2::ipc::IpcServer;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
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

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let mut data = PathBuf::from("/tmp/mini-horizon-runtime");
    let mut socket = PathBuf::from("/tmp/mini-horizon-runtime.sock");
    let mut worker = env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|parent| parent.join("zh-module-worker")))
        .unwrap_or_else(|| PathBuf::from("zh-module-worker"));
    let mut seed = [7u8; 32];
    let mut fixture_setup = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data = PathBuf::from(args.next().unwrap_or_default()),
            "--socket" => socket = PathBuf::from(args.next().unwrap_or_default()),
            "--worker" => worker = PathBuf::from(args.next().unwrap_or_default()),
            "--seed-byte" => {
                if let Some(value) = args.next().and_then(|value| value.parse::<u8>().ok()) {
                    seed = [value; 32];
                }
            }
            "--fixture-setup" => fixture_setup = true,
            _ => {}
        }
    }
    let mut runtime = match HostRuntime::create(&data, &worker, seed, OperatingMode::HostOs) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("runtime start failed: {error:?}");
            return ExitCode::from(1);
        }
    };
    if fixture_setup {
        if let Err(error) = fixture_setup_runtime(&mut runtime) {
            eprintln!("fixture setup failed: {error:?}");
            return ExitCode::from(1);
        }
    }
    let server = IpcServer::new(runtime);
    if let Err(error) = server.serve(&socket) {
        eprintln!("ipc serve failed: {error}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
