//! Launch real Arcum Terminal V4 User and Admin surfaces for Zero Horizon.
mod host_run;
mod inspection_log;
mod offline_account_copy;
#[cfg(not(feature = "native-grid"))]
mod provision;
#[cfg(feature = "native-grid")]
#[path = "provision_native.rs"]
mod provision;
mod runtime;
mod zhip;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = if let Some(command) = args.first() {
        if command == "legacy-account-copy" {
            offline_account_copy::run(&args[1..])
        } else {
            Err("unknown host command".into())
        }
    } else {
        host_run::run(None)
    };
    if let Err(err) = result {
        eprintln!("arcum-zh-host: {err}");
        std::process::exit(1);
    }
}
