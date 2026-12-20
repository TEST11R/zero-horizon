//! A disposable SDK client process used by the file-backed V2 test.
//! Stdout carries one pilot payload. There is no endpoint or credential.

use mini_horizon_v2::{host_request::CheckedAddRequest, tasks::CheckedAdd};
use std::{
    io::{Write, stdout},
    num::NonZeroU64,
    process::ExitCode,
};

fn request() -> Option<CheckedAddRequest> {
    let mut args = std::env::args_os().skip(1);
    let request_id = args.next()?.to_str()?.parse::<NonZeroU64>().ok()?;
    let left = args.next()?.to_str()?.parse::<u64>().ok()?;
    let right = args.next()?.to_str()?.parse::<u64>().ok()?;
    if args.next().is_some() {
        return None;
    }
    Some(CheckedAddRequest {
        request_id,
        operands: CheckedAdd { left, right },
    })
}

fn main() -> ExitCode {
    let Some(request) = request() else {
        return ExitCode::from(2);
    };
    #[cfg(target_os = "linux")]
    if std::env::var_os("V2_FIXTURE_WAIT_FOR_EOF").is_some() {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        let mut out = stdout().lock();
        if out
            .write_all(&request.encode())
            .and_then(|_| out.flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
        let input = std::io::stdin();
        let mut fds = [PollFd::new(&input, PollFlags::IN)];
        let limit = Timespec {
            tv_sec: 8,
            tv_nsec: 0,
        };
        return match poll(&mut fds, Some(&limit)) {
            Ok(1) if fds[0].revents().contains(PollFlags::HUP) => ExitCode::SUCCESS,
            _ => ExitCode::FAILURE,
        };
    }
    match stdout().lock().write_all(&request.encode()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
