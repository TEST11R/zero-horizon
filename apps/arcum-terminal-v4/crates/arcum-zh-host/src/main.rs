//! Launch real Arcum Terminal V4 User and Admin surfaces for Zero Horizon.
mod host_run;
#[cfg(not(feature = "native-grid"))]
mod provision;
#[cfg(feature = "native-grid")]
#[path = "provision_native.rs"]
mod provision;
mod runtime;
mod zhip;

fn main() {
    if let Err(err) = host_run::run(None) {
        eprintln!("arcum-zh-host: {err}");
        std::process::exit(1);
    }
}
