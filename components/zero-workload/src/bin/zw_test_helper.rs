//! Harmless helper for Host OS backend tests. Not a production workload.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

fn main() {
    let mut args = env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    match mode.as_str() {
        "exit" => {
            let code = args
                .next()
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(0);
            std::process::exit(code);
        }
        "crash" => {
            std::process::abort();
        }
        "sleep" => {
            let millis = args
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(1_000);
            thread::sleep(Duration::from_millis(millis));
        }
        "hang" => loop {
            thread::sleep(Duration::from_secs(60));
        },
        "uid" => {
            println!("{}", current_uid());
        }
        "env" => {
            let key = args.next().unwrap_or_default();
            match env::var(&key) {
                Ok(value) => println!("{value}"),
                Err(_) => std::process::exit(3),
            }
        }
        "fds" => {
            let extra = extra_fds();
            println!("{extra}");
            if extra != 0 {
                std::process::exit(4);
            }
        }
        "write" => {
            let path = args.next().expect("path");
            let contents = args.next().unwrap_or_default();
            fs::write(path, contents).expect("write");
        }
        "nnp" => {
            let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
            let enabled = status
                .lines()
                .any(|line| line == "NoNewPrivs:\t1" || line == "NoNewPrivs: 1");
            println!("{}", u8::from(enabled));
            if !enabled {
                std::process::exit(5);
            }
        }
        _ => {
            let _ = writeln!(io::stderr(), "unknown helper mode");
            std::process::exit(2);
        }
    }
}

fn current_uid() -> u32 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|value| value.parse().ok())
            })
        })
        .unwrap_or(u32::MAX)
}

fn extra_fds() -> usize {
    fs::read_dir("/proc/self/fd")
        .map(|dir| {
            dir.filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .parse::<i32>()
                        .map(|fd| fd > 2)
                        .unwrap_or(false)
                })
                .count()
                .saturating_sub(1) // the read_dir fd itself
        })
        .unwrap_or(usize::MAX)
}
