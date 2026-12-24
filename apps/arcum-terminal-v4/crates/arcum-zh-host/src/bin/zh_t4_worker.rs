//! Zero Workload worker for Terminal V4 file, PTY and system actions.
//! Invoked by zh-module-worker inside the per-task work directory.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const PROTECTED: &[&str] = &[
    "/home/ubuntu/zeromium-owner-keys",
    "/www",
    "/etc/shadow",
    "/etc/gshadow",
    "/data/gpt-zero",
    "/data/zero-horizon",
    "/data/zero-app",
    "/var/lib/sentinelx",
];

fn main() {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let input = fs::read(cwd.join("input")).unwrap_or_default();
    let result = match execute(&cwd, &input) {
        Ok(value) => value,
        Err(err) => json!({"ok": false, "error": err}),
    };
    let _ = fs::write(cwd.join("result"), result.to_string());
    let _ = fs::write(cwd.join("ready"), b"ready");
    if result.get("stay").and_then(Value::as_bool) == Some(true) {
        serve_pty(&cwd);
    }
}

fn execute(cwd: &Path, input: &[u8]) -> Result<Value, String> {
    if input.is_empty() {
        return Ok(json!({"ok": true, "output": "ok"}));
    }
    let req: Value = serde_json::from_slice(input).map_err(|e| e.to_string())?;
    let op = req.get("zh_op").and_then(Value::as_str).unwrap_or("");
    let workspace = PathBuf::from(
        req.get("workspace")
            .and_then(Value::as_str)
            .ok_or("workspace required")?,
    );
    ensure_workspace(&workspace)?;
    match op {
        "file.list" => file_list(&workspace, req.get("path").and_then(Value::as_str), req.get("max_entries").and_then(Value::as_u64).unwrap_or(32) as u32),
        "file.stat" => file_stat(&workspace, req.get("path").and_then(Value::as_str).ok_or("path")?),
        "file.read" => file_read(
            &workspace,
            req.get("path").and_then(Value::as_str).ok_or("path")?,
            req.get("offset").and_then(Value::as_u64).unwrap_or(0),
            req.get("length").and_then(Value::as_u64).unwrap_or(32768) as usize,
        ),
        "file.write" => file_write(
            &workspace,
            req.get("path").and_then(Value::as_str).ok_or("path")?,
            &decode_hex(req.get("payload_hex").and_then(Value::as_str).unwrap_or(""))?,
            false,
            None,
        ),
        "file.replace" => file_write(
            &workspace,
            req.get("path").and_then(Value::as_str).ok_or("path")?,
            &decode_hex(req.get("payload_hex").and_then(Value::as_str).unwrap_or(""))?,
            true,
            req.get("expected_digest").and_then(Value::as_str),
        ),
        "file.mkdir" => file_mkdir(&workspace, req.get("path").and_then(Value::as_str).ok_or("path")?),
        "file.delete" => file_delete(
            &workspace,
            req.get("path").and_then(Value::as_str).ok_or("path")?,
            req.get("expected_digest").and_then(Value::as_str),
        ),
        "file.move" => file_move(
            &workspace,
            req.get("from").and_then(Value::as_str).ok_or("from")?,
            req.get("to").and_then(Value::as_str).ok_or("to")?,
        ),
        "shell.exec" => shell_exec(
            &workspace,
            req.get("command").and_then(Value::as_str).unwrap_or("true"),
        ),
        "system.status" => system_status(),
        "pty.open" => pty_open(
            cwd,
            &workspace,
            req.get("cols").and_then(Value::as_u64).unwrap_or(80) as u16,
            req.get("rows").and_then(Value::as_u64).unwrap_or(24) as u16,
        ),
        _ => Err(format!("unsupported zh_op {op}")),
    }
}

fn ensure_workspace(root: &Path) -> Result<(), String> {
    if !root.is_absolute() {
        return Err("workspace must be absolute".into());
    }
    check_location(root)?;
    let mut dir = directory(Path::new("/"))?;
    for component in root.components() {
        if let Component::Normal(name) = component {
            let path = pinned(&dir).join(name);
            create_if_missing(&path)?;
            dir = directory(&path)?;
        }
    }
    dir.set_permissions(fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn create_if_missing(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn check_location(path: &Path) -> Result<(), String> {
    if path == Path::new("/") || PROTECTED.iter().any(|p| path.starts_with(p))
        || path.components().any(|c| c == Component::ParentDir) {
        return Err("protected path denied".into());
    }
    Ok(())
}

fn directory(path: &Path) -> Result<File, String> {
    OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path).map_err(|e| e.to_string())
}

// Keep the parent descriptor alive through the final syscall. Never re-walk
// user-controlled ancestors after checking them.
fn pinned(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

fn resolve(root: &Path, rel: &str, create_parents: bool) -> Result<(File, PathBuf), String> {
    let mut parent = directory(root)?;
    let mut location = fs::canonicalize(pinned(&parent)).map_err(|e| e.to_string())?;
    check_location(&location)?;
    let mut parts = Vec::new();
    for part in Path::new(rel.trim().trim_start_matches('/')).components() {
        match part {
            Component::Normal(name) => {
                location.push(name);
                check_location(&location)?;
                parts.push(name);
            }
            Component::CurDir => (),
            _ => return Err("path escapes workspace".into()),
        }
    }
    let leaf = parts.pop().ok_or("workspace root denied")?;
    for name in parts {
        let path = pinned(&parent).join(name);
        if create_parents {
            create_if_missing(&path)?;
        }
        parent = directory(&path)?;
    }
    let target = pinned(&parent).join(leaf);
    match fs::symlink_metadata(&target) {
        Ok(m) if m.is_dir() || (m.is_file() && m.nlink() == 1) => (),
        Ok(_) => return Err("unsupported workspace entry".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    Ok((parent, target))
}

fn regular(path: &Path, writable: bool) -> Result<File, String> {
    let file = OpenOptions::new().read(true).write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err("single-link regular file required".into());
    }
    Ok(file)
}

fn file_list(root: &Path, path: Option<&str>, max_entries: u32) -> Result<Value, String> {
    let path = path.unwrap_or("").trim().trim_start_matches('/');
    let handle = if path.is_empty() || path == "." {
        directory(root)?
    } else {
        let (_parent, target) = resolve(root, path, false)?;
        directory(&target)?
    };
    let dir = pinned(&handle);
    let mut names = Vec::new();
    let mut entries = Vec::new();
    let mut truncated = false;
    let mut omitted = false;
    for (i, entry) in fs::read_dir(&dir).map_err(|e| e.to_string())?.enumerate() {
        if i >= 256 || names.len() >= max_entries as usize {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        match name.to_str() {
            Some(n) if n.len() <= 255 && !n.chars().any(char::is_control) => {
                let kind = entry.file_type().map_err(|e| e.to_string())?;
                let kind = if kind.is_symlink() {
                    "symlink"
                } else if kind.is_dir() {
                    "directory"
                } else if kind.is_file() {
                    "file"
                } else {
                    "other"
                };
                names.push(n.to_owned());
                entries.push(json!({"name": n, "kind": kind}));
            }
            _ => omitted = true,
        }
    }
    names.sort();
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let body = json!({"names": names, "entries": entries, "truncated": truncated, "omitted_names": omitted});
    Ok(json!({"ok": true, "bytes_hex": hex::encode(serde_json::to_vec(&body).unwrap())}))
}

fn file_stat(root: &Path, path: &str) -> Result<Value, String> {
    let (_parent, target) = resolve(root, path, false)?;
    let m = fs::symlink_metadata(&target).map_err(|e| e.to_string())?;
    if !m.is_file() {
        return Err("not a file".into());
    }
    let identity = file_identity(&m);
    let body = json!({
        "size_bytes": m.len(),
        "modified_unix_seconds": mtime(&m),
        "identity": identity,
    });
    Ok(json!({"ok": true, "bytes_hex": hex::encode(serde_json::to_vec(&body).unwrap())}))
}

fn file_read(root: &Path, path: &str, offset: u64, length: usize) -> Result<Value, String> {
    let (_parent, target) = resolve(root, path, false)?;
    let mut f = regular(&target, false)?;
    use std::io::{Seek, SeekFrom};
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = vec![0; length.min(32768)];
    let n = f.read(&mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    Ok(json!({"ok": true, "bytes_hex": hex::encode(buf)}))
}

fn file_write(
    root: &Path,
    path: &str,
    payload: &[u8],
    replace: bool,
    expected: Option<&str>,
) -> Result<Value, String> {
    if payload.len() > 2048 {
        return Err("payload too large".into());
    }
    let (_parent, target) = resolve(root, path, !replace)?;
    let mut file = if replace {
        let mut file = regular(&target, true)?;
        verify_digest(&mut file, expected)?;
        file.set_len(0).map_err(|e| e.to_string())?;
        file
    } else {
        OpenOptions::new().write(true).create_new(true).mode(0o600).open(target).map_err(|e| e.to_string())?
    };
    file.write_all(payload).map_err(|e| e.to_string())?;
    let body = if replace {
        json!({"replaced": true, "size_bytes": payload.len()})
    } else {
        json!({"created": true, "size_bytes": payload.len()})
    };
    Ok(json!({"ok": true, "bytes_hex": hex::encode(serde_json::to_vec(&body).unwrap())}))
}

fn file_mkdir(root: &Path, path: &str) -> Result<Value, String> {
    let (_parent, target) = resolve(root, path, false)?;
    fs::create_dir(&target).map_err(|e| e.to_string())?;
    directory(&target)?.set_permissions(fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "bytes_hex": hex::encode(br#"{"created":true}"#)}))
}

fn file_delete(root: &Path, path: &str, expected: Option<&str>) -> Result<Value, String> {
    let (_parent, target) = resolve(root, path, false)?;
    if fs::symlink_metadata(&target).map_err(|e| e.to_string())?.is_dir() {
        fs::remove_dir(&target).map_err(|e| e.to_string())?;
    } else {
        verify_digest(&mut regular(&target, false)?, expected)?;
        fs::remove_file(&target).map_err(|e| e.to_string())?;
    }
    Ok(json!({"ok": true, "bytes_hex": hex::encode(br#"{"removed":true}"#)}))
}

fn file_move(root: &Path, from: &str, to: &str) -> Result<Value, String> {
    let (_source, src) = resolve(root, from, false)?;
    let (_destination, dst) = resolve(root, to, false)?;
    if dst.exists() {
        return Err("destination exists".into());
    }
    fs::rename(&src, &dst).map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "bytes_hex": hex::encode(br#"{"moved":true}"#)}))
}

fn shell_exec(root: &Path, command: &str) -> Result<Value, String> {
    if command.len() > 512 {
        return Err("command too long".into());
    }
    let output = Command::new("/bin/bash")
        .arg("-lc")
        .arg(command)
        .current_dir(root)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "ok": output.status.success(),
        "exit_code": output.status.code(),
        "stdout": String::from_utf8_lossy(&output.stdout),
        "stderr": String::from_utf8_lossy(&output.stderr),
    }))
}

fn meminfo_kib(mem: &str, key: &str) -> u64 {
    for line in mem.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn system_status() -> Result<Value, String> {
    let uptime = fs::read_to_string("/proc/uptime").unwrap_or_default();
    let uptime_seconds = uptime
        .split_whitespace()
        .next()
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0) as u64;
    let mem = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let memory_total_bytes = meminfo_kib(&mem, "MemTotal:").saturating_mul(1024);
    let memory_available_bytes = meminfo_kib(&mem, "MemAvailable:").saturating_mul(1024);
    let stat = fs::read_to_string("/proc/stat").unwrap_or_default();
    let mut cpu_total_ticks = 0u64;
    let mut cpu_idle_ticks = 0u64;
    if let Some(line) = stat.lines().next() {
        let nums: Vec<u64> = line
            .split_whitespace()
            .skip(1)
            .filter_map(|v| v.parse().ok())
            .collect();
        cpu_total_ticks = nums.iter().copied().sum();
        cpu_idle_ticks = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
    }
    if cpu_total_ticks == 0 {
        cpu_total_ticks = 1;
    }
    let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let loads: Vec<u64> = load
        .split_whitespace()
        .take(3)
        .map(|v| (v.parse::<f64>().unwrap_or(0.0) * 1000.0) as u64)
        .collect();
    let logical_cpu_count = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(1)
        .max(1);
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "linux".into())
        .trim()
        .chars()
        .take(160)
        .collect::<String>();
    let architecture = std::env::consts::ARCH.to_string();
    let body = json!({
        "uptime_seconds": uptime_seconds,
        "logical_cpu_count": logical_cpu_count,
        "memory_total_bytes": memory_total_bytes.max(1),
        "memory_available_bytes": memory_available_bytes.min(memory_total_bytes.max(1)),
        "cpu_total_ticks": cpu_total_ticks,
        "cpu_idle_ticks": cpu_idle_ticks.min(cpu_total_ticks),
        "load_milli": [
            loads.first().copied().unwrap_or(0),
            loads.get(1).copied().unwrap_or(0),
            loads.get(2).copied().unwrap_or(0)
        ],
        "kernel": kernel,
        "architecture": architecture,
        "memory_available_kib": memory_available_bytes / 1024
    });
    Ok(json!({"ok": true, "bytes_hex": hex::encode(serde_json::to_vec(&body).unwrap()), "system": body}))
}

fn pty_open(cwd: &Path, workspace: &Path, cols: u16, rows: u16) -> Result<Value, String> {
    if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
        return Err("invalid terminal size".into());
    }
    let sock = cwd.join("pty.sock");
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    let start = || -> Result<_, String> {
        fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-l");
        spawn_session(cmd, workspace, cols, rows)
    };
    let (master_file, child) = start().inspect_err(|_| {
        let _ = fs::remove_file(&sock);
    })?;
    // Stash handles in files the serve loop reopens via inherited process state.
    PTY.with(|slot| {
        *slot.borrow_mut() = Some(PtyState {
            master: master_file,
            child,
            listener,
        });
    });
    Ok(json!({"ok": true, "stay": true, "socket": sock}))
}

fn spawn_session(
    mut cmd: Command,
    workspace: &Path,
    cols: u16,
    rows: u16,
) -> Result<(File, std::process::Child), String> {
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let master_file = unsafe { File::from_raw_fd(master) };
    let slave_file = unsafe { File::from_raw_fd(slave) };
    cmd.current_dir(workspace)
        .stdin(Stdio::from(
            slave_file.try_clone().map_err(|e| e.to_string())?,
        ))
        .stdout(Stdio::from(
            slave_file.try_clone().map_err(|e| e.to_string())?,
        ))
        .stderr(Stdio::from(slave_file));
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if unsafe { libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    set_nonblock(master).map_err(|e| e.to_string())?;
    let child = cmd.spawn().map_err(|e| e.to_string())?;
    Ok((master_file, child))
}

fn reap_session(child: &mut std::process::Child) -> std::io::Result<()> {
    if child.try_wait()?.is_none() {
        child.kill()?;
        child.wait()?;
    }
    Ok(())
}

struct PtyState {
    master: File,
    child: std::process::Child,
    listener: UnixListener,
}

thread_local! {
    static PTY: std::cell::RefCell<Option<PtyState>> = const { std::cell::RefCell::new(None) };
}

fn serve_pty(cwd: &Path) {
    let Some(mut state) = PTY.with(|slot| slot.borrow_mut().take()) else {
        return;
    };

    let deadline = Instant::now() + Duration::from_secs(120);
    let mut stream: Option<UnixStream> = None;
    let mut pending = Vec::new();
    let mut buf = [0u8; 4096];
    let mut acknowledge = false;
    'session: while Instant::now() < deadline {
        if stream.is_none() {
            match state.listener.accept() {
                Ok((s, _)) => {
                    if s.set_nonblocking(true).is_err() {
                        break;
                    }
                    stream = Some(s);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if let Some(s) = stream.as_mut() {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => pending.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            while pending.len() >= 5 {
                let kind = pending[0];
                let len = u32::from_be_bytes(pending[1..5].try_into().unwrap()) as usize;
                if !matches!((kind, len), (1, 1..=8192) | (2, 4) | (3, 0)) {
                    break 'session;
                }
                if pending.len() < 5 + len {
                    break;
                }
                let payload = pending[5..5 + len].to_vec();
                pending.drain(..5 + len);
                match kind {
                    1 => {
                        if state.master.write_all(&payload).is_err() {
                            break 'session;
                        }
                    }
                    2 if payload.len() == 4 => {
                        let cols = u16::from_be_bytes([payload[0], payload[1]]);
                        let rows = u16::from_be_bytes([payload[2], payload[3]]);
                        let size = libc::winsize {
                            ws_row: rows,
                            ws_col: cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        };
                        unsafe {
                            libc::ioctl(state.master.as_raw_fd(), libc::TIOCSWINSZ, &size);
                        }
                    }
                    3 => {
                        acknowledge = true;
                        break 'session;
                    }
                    _ => break 'session,
                }
            }
            match state.master.read(&mut buf) {
                Ok(0) => {
                    acknowledge = true;
                    break;
                }
                Ok(n) => {
                    if write_pty_frame(s, 4, &buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) if e.raw_os_error() == Some(libc::EIO) => {
                    acknowledge = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if let Ok(Some(_)) = state.child.try_wait() {
            acknowledge = true;
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    drop(state.listener);
    drop(state.master);
    let reaped = reap_session(&mut state.child);
    let removed = fs::remove_file(cwd.join("pty.sock"));
    if acknowledge && reaped.is_ok() && removed.is_ok() {
        if let Some(mut s) = stream {
            let _ = write_pty_frame(&mut s, 5, &[]);
        }
    }
}

fn write_pty_frame(stream: &mut UnixStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = [0u8; 5];
    header[0] = kind;
    header[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)?;
    stream.flush()
}

fn set_nonblock(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn verify_digest(file: &mut File, expected: Option<&str>) -> Result<(), String> {
    use std::io::Seek;
    if let Some(expected) = expected {
        let mut hash = Sha256::new();
        std::io::copy(file, &mut hash).map_err(|e| e.to_string())?;
        let digest = hash.finalize();
        if hex::encode(digest) != expected
            && serde_json::from_str::<[u8; 32]>(expected).ok().as_ref().map(|v| v.as_slice()) != Some(&digest[..]) {
            return Err("digest mismatch".into());
        }
        file.rewind().map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(s).map_err(|e| e.to_string())
}

fn mtime(m: &fs::Metadata) -> i64 {
    use std::os::unix::fs::MetadataExt;
    m.mtime()
}

fn file_identity(m: &fs::Metadata) -> [u8; 32] {
    use std::os::unix::fs::MetadataExt;
    let mut identity = b"arcum/file-identity/v1\0".to_vec();
    for field in [
        m.dev().to_be_bytes(),
        m.ino().to_be_bytes(),
        m.len().to_be_bytes(),
        m.mtime().to_be_bytes(),
        m.mtime_nsec().to_be_bytes(),
        m.ctime().to_be_bytes(),
        m.ctime_nsec().to_be_bytes(),
    ] {
        identity.extend_from_slice(&field);
    }
    Sha256::digest(&identity).into()
}

#[allow(dead_code)]
fn _keep_open_options() {
    let _ = OpenOptions::new().write(true).mode(0o600);
}

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
#[cfg(test)]
mod lifecycle {
    use super::*;

    fn completed(bytes: &[u8], cycle: u32) -> bool {
        let expected = format!("result-{}", 97000 + cycle);
        bytes
            .split(|b| *b == b'\n')
            .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == expected.as_bytes())
    }

    #[test]
    fn twenty_owned_sessions() {
        let workspace = std::env::temp_dir().join(format!("zh-pty-{}", rand::random::<u128>()));
        fs::create_dir(&workspace).unwrap();
        let mut slowest = Duration::ZERO;
        for cycle in 1..=20 {
            let mut command = Command::new("/bin/bash");
            command
                .env_clear()
                .env("HOME", &workspace)
                .env("HISTFILE", "/dev/null")
                .args([
                    "--noprofile",
                    "--norc",
                    "-c",
                    "read -r n && printf 'result-%d\\n' \"$((97000+n))\"; read -r end",
                ]);
            let (mut master, mut child) = spawn_session(command, &workspace, 80, 24).unwrap();
            let pid = child.id() as i32;
            let owned =
                unsafe { libc::getsid(pid) == pid && libc::tcgetsid(master.as_raw_fd()) == pid };
            let input = format!("{cycle}\n");
            assert!(!completed(input.as_bytes(), cycle));
            assert!(!completed(
                format!("result-{}\r\n", 96999 + cycle).as_bytes(),
                cycle
            ));
            let start = Instant::now();
            let mut output = Vec::new();
            let mut buf = [0; 512];
            let wrote = master.write_all(input.as_bytes()).is_ok();
            while wrote && start.elapsed() < Duration::from_secs(1) && output.len() < 4096 {
                match master.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => output.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(_) => break,
                }
                if completed(&output, cycle) {
                    break;
                }
            }
            let elapsed = start.elapsed();
            drop(master);
            reap_session(&mut child).unwrap();
            assert!(owned && completed(&output, cycle), "cycle {cycle}");
            assert!(elapsed < Duration::from_secs(1));
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            assert_eq!(fs::read_dir(&workspace).unwrap().count(), 0);
            slowest = slowest.max(elapsed);
        }
        fs::remove_dir(workspace).unwrap();
        eprintln!("20 cycles, slowest operation {slowest:?}");
    }
}
