//! Disposable Rust peer used by the Python-template cross-language test.
//! It exercises the checked-in Mini Horizon V2 peer parser and reply type;
//! it is not a long-running production host or an authorization service.

use mini_horizon_v2::{
    host_request::{CheckedAddReply, linux_peer::receive_pilot_request},
    native_host::connected_peer::ExpectedPeer,
};
use std::{
    env, fs,
    io::{self, Write},
    num::NonZeroU32,
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::ExitCode,
    time::{Duration, Instant},
};

fn parse_peer(pid: &str, uid: &str, gid: &str) -> io::Result<ExpectedPeer> {
    let parse = |raw: &str| {
        raw.parse::<u32>()
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid peer credential"))
    };
    Ok(ExpectedPeer {
        pid: parse(pid)?,
        uid: parse(uid)?,
        gid: parse(gid)?,
    })
}

fn serve(path: PathBuf, peer: ExpectedPeer) -> io::Result<()> {
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    println!("READY");
    io::stdout().flush()?;

    let (stream, _) = listener.accept()?;
    let reply_stream: UnixStream = stream.try_clone()?;
    let request = receive_pilot_request(stream, peer, Instant::now() + Duration::from_secs(5))
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Rust peer rejected Python request",
            )
        })?;
    let value = request
        .operands
        .left
        .checked_add(request.operands.right)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "checked-add overflow"))?;
    let reply = CheckedAddReply {
        request_id: request.request_id,
        value,
    }
    .encode();
    let mut writer = reply_stream;
    writer.write_all(&reply)?;
    writer.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 4 {
        eprintln!("usage: checked_add_python_peer SOCKET_PATH CLIENT_PID CLIENT_UID CLIENT_GID");
        return ExitCode::from(2);
    }
    let path = PathBuf::from(&args[0]);
    let Some(pid) = args[1].to_str() else {
        return ExitCode::from(2);
    };
    let Some(uid) = args[2].to_str() else {
        return ExitCode::from(2);
    };
    let Some(gid) = args[3].to_str() else {
        return ExitCode::from(2);
    };
    let peer = match parse_peer(pid, uid, gid) {
        Ok(peer) => peer,
        Err(error) => {
            eprintln!("invalid expected peer: {error}");
            return ExitCode::from(2);
        }
    };
    match serve(path.clone(), peer) {
        Ok(()) => {
            let _ = fs::remove_file(path);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("checked-add peer failed: {error}");
            let _ = fs::remove_file(path);
            ExitCode::from(1)
        }
    }
}
