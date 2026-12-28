//! Stock runtime has no trusted canonical AMF backend provisioned.
fn main() -> std::process::ExitCode {
    mini_horizon_v2::runtime_startup::run_with_platform_amf(std::env::args().skip(1), None)
}
