//! Launch real Arcum Terminal V4 User and Admin surfaces for Zero Horizon.
mod host_run;
mod provision;
mod runtime;
mod zhip;

fn main() {
    if let Err(err) = host_run::run(None) {
        eprintln!("arcum-zh-host: {err}");
        std::process::exit(1);
    }
}
