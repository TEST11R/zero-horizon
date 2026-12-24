//! Isolated Work Module / provider worker. Writes a result file in the
//! per-task working directory. Not a privileged runtime.

use std::env;
use std::fs;
use std::thread;
use std::time::Duration;

fn main() {
    let mut args = env::args().skip(1);
    let mut patch = 0u32;
    let mut sleep_ms = 0u64;
    let mut crash = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--patch" => {
                patch = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
            }
            "--sleep-ms" => {
                sleep_ms = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
            }
            "--crash" => crash = true,
            _ => {}
        }
    }
    if crash {
        std::process::abort();
    }
    if sleep_ms > 0 {
        thread::sleep(Duration::from_millis(sleep_ms));
    }
    let cwd = env::current_dir().unwrap_or_else(|_| env::temp_dir());
    let body = format!("ok patch={patch}\n");
    let _ = fs::write(cwd.join("result"), body.as_bytes());
    let _ = fs::write(cwd.join("ready"), b"ready");
    std::process::exit(0);
}
