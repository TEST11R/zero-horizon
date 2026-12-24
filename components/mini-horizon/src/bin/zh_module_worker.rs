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
        let status = std::process::Command::new(helper)
            .current_dir(&cwd)
            .status();
        match status {
            Ok(code) if code.success() => std::process::exit(0),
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
