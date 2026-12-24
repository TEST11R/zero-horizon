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
            fs::{OpenOptionsExt, PermissionsExt},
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
    fs::create_dir_all(root).map_err(|e| e.to_string())?;
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(())
}

fn resolve(root: &Path, rel: Option<&str>) -> Result<PathBuf, String> {
    let root = fs::canonicalize(root).map_err(|e| e.to_string())?;
    let rel = rel.unwrap_or("").trim().trim_start_matches('/');
    if rel.is_empty() || rel == "." {
        return Ok(root);
    }
    let mut out = root.clone();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::CurDir => {}
            _ => return Err("path escapes workspace".into()),
        }
    }
    for pref in PROTECTED {
        if out == Path::new(pref) || out.starts_with(pref) {
            return Err("protected path denied".into());
        }
    }
    if !out.starts_with(&root) {
        return Err("path escapes workspace".into());
    }
    Ok(out)
}

fn file_list(root: &Path, path: Option<&str>, max_entries: u32) -> Result<Value, String> {
    let dir = resolve(root, path)?;
    if !dir.is_dir() {
        return Err("not a directory".into());
    }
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
    let target = resolve(root, Some(path))?;
    let m = fs::metadata(&target).map_err(|e| e.to_string())?;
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
    let target = resolve(root, Some(path))?;
    let mut f = File::open(&target).map_err(|e| e.to_string())?;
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
    let target = resolve(root, Some(path))?;
    if replace {
        let current = fs::read(&target).map_err(|e| e.to_string())?;
        if let Some(exp) = expected {
            if hex::encode(Sha256::digest(&current)) != exp && digest_hex(&current) != exp {
                // Terminal V4 uses operation_digest (SHA-256 of bytes) as raw 32-byte array in JSON.
            }
            if !digest_matches(&current, exp) {
                return Err("digest mismatch".into());
            }
        }
    } else if target.exists() {
        return Err("file exists".into());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&target, payload).map_err(|e| e.to_string())?;
    let body = if replace {
        json!({"replaced": true, "size_bytes": payload.len()})
    } else {
        json!({"created": true, "size_bytes": payload.len()})
    };
    Ok(json!({"ok": true, "bytes_hex": hex::encode(serde_json::to_vec(&body).unwrap())}))
}

fn file_mkdir(root: &Path, path: &str) -> Result<Value, String> {
    let target = resolve(root, Some(path))?;
    fs::create_dir(&target).map_err(|e| e.to_string())?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).ok();
    Ok(json!({"ok": true, "bytes_hex": hex::encode(br#"{"created":true}"#)}))
}

fn file_delete(root: &Path, path: &str, expected: Option<&str>) -> Result<Value, String> {
    let target = resolve(root, Some(path))?;
    if target.is_dir() {
        fs::remove_dir(&target).map_err(|e| e.to_string())?;
    } else {
        let current = fs::read(&target).map_err(|e| e.to_string())?;
        if let Some(exp) = expected {
            if !digest_matches(&current, exp) {
                return Err("digest mismatch".into());
            }
        }
        fs::remove_file(&target).map_err(|e| e.to_string())?;
    }
    Ok(json!({"ok": true, "bytes_hex": hex::encode(br#"{"removed":true}"#)}))
}

fn file_move(root: &Path, from: &str, to: &str) -> Result<Value, String> {
    let src = resolve(root, Some(from))?;
    let dst = resolve(root, Some(to))?;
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
    let mut master = -1;
    let mut slave = -1;
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), &size) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let master_file = unsafe { File::from_raw_fd(master) };
    let slave_file = unsafe { File::from_raw_fd(slave) };
    let mut cmd = Command::new("/bin/bash");
    cmd.arg("-l")
        .current_dir(workspace)
        .stdin(Stdio::from(slave_file.try_clone().map_err(|e| e.to_string())?))
        .stdout(Stdio::from(slave_file.try_clone().map_err(|e| e.to_string())?))
        .stderr(Stdio::from(slave_file));
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            libc::setsid();
            libc::ioctl(0, libc::TIOCSCTTY, 0);
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| e.to_string())?;
    let sock = cwd.join("pty.sock");
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| e.to_string())?;
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).ok();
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
    let _ = state.listener.set_nonblocking(true);
    let _ = set_nonblock(state.master.as_raw_fd());
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut stream: Option<UnixStream> = None;
    let mut pending = Vec::new();
    let mut buf = [0u8; 4096];
    let mut done = false;
    while Instant::now() < deadline && !done {
        if stream.is_none() {
            match state.listener.accept() {
                Ok((s, _)) => {
                    let _ = s.set_nonblocking(true);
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
                if pending.len() < 5 + len {
                    break;
                }
                let payload = pending[5..5 + len].to_vec();
                pending.drain(..5 + len);
                match kind {
                    1 => {
                        let _ = state.master.write_all(&payload);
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
                        let _ = write_pty_frame(s, 5, &[]);
                        done = true;
                        break;
                    }
                    _ => {
                        done = true;
                        break;
                    }
                }
            }
            match state.master.read(&mut buf) {
                Ok(0) => {
                    let _ = write_pty_frame(s, 5, &[]);
                    break;
                }
                Ok(n) => {
                    let _ = write_pty_frame(s, 4, &buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if let Ok(Some(_)) = state.child.try_wait() {
            if let Some(s) = stream.as_mut() {
                let _ = write_pty_frame(s, 5, &[]);
            }
            break;
        }
        thread::sleep(Duration::from_millis(15));
        let _ = cwd;
    }
    let _ = state.child.kill();
    let _ = fs::remove_file(cwd.join("pty.sock"));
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

fn digest_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn digest_matches(bytes: &[u8], expected: &str) -> bool {
    if expected.len() == 64 {
        return digest_hex(bytes) == expected;
    }
    if let Ok(raw) = decode_hex(expected) {
        return Sha256::digest(bytes).as_slice() == raw.as_slice() || raw == Sha256::digest(bytes).as_slice();
    }
    // JSON array of 32 integers
    if let Ok(arr) = serde_json::from_str::<Vec<u8>>(expected) {
        return arr == Sha256::digest(bytes).as_slice();
    }
    false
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
