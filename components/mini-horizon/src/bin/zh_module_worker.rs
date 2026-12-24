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
    let mut terminal_op = None;
    let mut host_reap = false;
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
            "--terminal-op" => terminal_op = args.next(),
            "--host-reap" => host_reap = true,
            _ => {}
        }
    }
    if crash {
        std::process::abort();
    }
    let cwd = env::current_dir().unwrap_or_else(|_| env::temp_dir());
    let input_path = cwd.join("input");
    if let Some(expected) = terminal_op {
        // The runtime-selected helper operation must agree with the exact
        // payload, even at the worker boundary. No generic input activates it.
        #[derive(serde::Deserialize)]
        struct Input {
            zh_op: String,
        }
        let valid = fs::read(&input_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Input>(&bytes).ok())
            .is_some_and(|input| input.zh_op == expected);
        if !valid {
            std::process::exit(1);
        }
        let Some(helper) = t4_helper() else {
            std::process::exit(1);
        };
        // Adopt orphaned children within this wrapper's own process tree.
        // A normal wrapper success must not precede their observed exits.
        // This is Host OS lifecycle hygiene, not a containment attestation.
        if host_reap && !enable_child_reaping() {
            std::process::exit(1);
        }
        let status = std::process::Command::new(helper)
            .current_dir(&cwd)
            .status();
        // Zero-native execution keeps its pre-existing authority path.
        let all_reaped = !host_reap || reap_adopted_children(Duration::from_secs(2));
        match status {
            Ok(code) if code.success() && all_reaped => std::process::exit(0),
            _ => std::process::exit(1),
        }
    }
    if sleep_ms > 0 {
        thread::sleep(Duration::from_millis(sleep_ms));
    }
    let body = format!("ok patch={patch}\n");
    let _ = fs::write(cwd.join("result"), body.as_bytes());
    let _ = fs::write(cwd.join("ready"), b"ready");
    std::process::exit(0);
}

fn t4_helper() -> Option<std::path::PathBuf> {
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("zh-t4-worker");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn enable_child_reaping() -> bool {
    use rustix::process::{child_subreaper, getpid, set_child_subreaper};
    set_child_subreaper(Some(getpid())).is_ok() && child_subreaper().is_ok_and(|v| v.is_some())
}

#[cfg(not(target_os = "linux"))]
fn enable_child_reaping() -> bool {
    false
}

#[cfg(target_os = "linux")]
fn reap_adopted_children(timeout: Duration) -> bool {
    use rustix::io::Errno;
    use rustix::process::{WaitOptions, wait};
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some(_)) => {}
            // ECHILD is kernel-observed absence of waitable children in this
            // subreaper, rather than an application-supplied ready marker.
            Err(Errno::CHILD) => return true,
            Err(Errno::INTR) | Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn reap_adopted_children(_timeout: Duration) -> bool {
    false
}
