//! Minimal native enrollment client. Never opens an SSDB connection.
//! HTTP transport uses system curl with verified HTTPS, no redirects or proxy
//! overrides, bounded frames, no token in child command line.
use arcum_domain::{enrollment::ClaimReceipt, generate_connector_key, parse_token, sign_connector};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "enrollment refused or uncertain",
    )
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn dir(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || uid() == 0 {
        return Err(bad());
    }
    if !path.exists() {
        let mut b = fs::DirBuilder::new();
        b.mode(0o700);
        b.create(path)?;
    }
    if path.canonicalize()? != path {
        return Err(bad());
    }
    for p in path.ancestors() {
        let m = fs::symlink_metadata(p)?;
        if !m.is_dir() || (m.uid() != uid() && m.uid() != 0) || m.mode() & 0o022 != 0 {
            return Err(bad());
        }
    }
    let m = fs::metadata(path)?;
    if m.uid() != uid() || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    Ok(())
}
fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != uid()
        || m.mode() & 0o077 != 0
        || m.len() > max as u64
    {
        return Err(bad());
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut b)?;
    if b.len() > max {
        return Err(bad());
    }
    Ok(b)
}
fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    File::open(path.parent().ok_or_else(bad)?)?.sync_all()
}
fn key(path: &Path) -> io::Result<SigningKey> {
    let p = path.join("device.key");
    match read(&p, 32) {
        Ok(bytes) => Ok(SigningKey::from_bytes(
            &bytes.try_into().map_err(|_| bad())?,
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let k = generate_connector_key();
            create(&p, &k.to_bytes())?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}
fn origin(s: &str) -> bool {
    let Some(host) = s.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}
const MAX_REPLY: usize = 8192;
const STATUS_TRAILER: usize = 4;

// curl appends exactly one newline and three status digits. No server body or
// token is included in errors; transport uncertainty never becomes success.
fn checked_response(mut bytes: Vec<u8>, transfer_ok: bool, endpoint: &str) -> io::Result<Vec<u8>> {
    if bytes.len() < STATUS_TRAILER || bytes.len() > MAX_REPLY + STATUS_TRAILER {
        return Err(bad());
    }
    let split = bytes.len() - STATUS_TRAILER;
    let trailer = &bytes[split..];
    if trailer[0] != b'\n' || !trailer[1..].iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let code = u16::from(trailer[1] - b'0') * 100
        + u16::from(trailer[2] - b'0') * 10
        + u16::from(trailer[3] - b'0');
    let expected = match endpoint {
        "claim" | "phase8-exchange" | "phase8-status" => Some(200),
        "observe" | "heartbeat" => Some(204),
        "agent-event" => Some(202),
        // No remote workload binding is qualified yet. Never treat a
        // response to a readiness probe as authorization or work.
        "agent-poll" => None,
        _ => return Err(bad()),
    };
    if !transfer_ok || expected != Some(code) {
        let message = match code {
            403 => "Bridge refused request (HTTP 403)",
            409 => "Bridge reported conflict (HTTP 409)",
            429 => "Bridge rate limited request (HTTP 429)",
            503 => "Bridge unavailable (HTTP 503)",
            300..=399 => "Bridge redirect refused",
            _ => "HTTPS request failed or uncertain",
        };
        return Err(io::Error::new(io::ErrorKind::InvalidData, message));
    }
    bytes.truncate(split);
    if (matches!(endpoint, "observe" | "heartbeat" | "agent-event") && !bytes.is_empty())
        || (matches!(endpoint, "claim" | "phase8-exchange" | "phase8-status") && bytes.is_empty())
    {
        return Err(bad());
    }
    Ok(bytes)
}

fn post(url: &str, endpoint: &str, data: &Value) -> io::Result<Vec<u8>> {
    if !origin(url)
        || !matches!(
            endpoint,
            "claim" | "observe" | "heartbeat" | "phase8-exchange" | "phase8-status" | "agent-event"
        )
    {
        return Err(bad());
    }
    let mut c = Command::new("/usr/bin/curl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .args([
            "--disable",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--silent",
            "--fail",
            "--write-out",
            "\n%{http_code}",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--max-filesize",
            "8192",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ])
        .arg(match endpoint {
            "observe" => format!("{url}/v4/observe"),
            "phase8-exchange" => format!("{url}/v4/enroll/exchange"),
            "phase8-status" => format!("{url}/v4/enroll/exchange-status"),
            "heartbeat" => format!("{url}/v4/agent/heartbeat"),
            "agent-event" => format!("{url}/v4/agent/events"),
            _ => format!("{url}/v4/enrollment/{endpoint}"),
        })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let b = serde_json::to_vec(data).map_err(|_| bad())?;
        c.stdin.take().ok_or_else(bad)?.write_all(&b)?;
        let mut bytes = Vec::new();
        c.stdout
            .take()
            .ok_or_else(bad)?
            .take((MAX_REPLY + STATUS_TRAILER + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_REPLY + STATUS_TRAILER {
            return Err(bad());
        }
        checked_response(bytes, c.wait()?.success(), endpoint)
    })();
    if result.is_err() {
        let _ = c.kill();
        let _ = c.wait();
    }
    result
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    #[serde(default)]
    phase8: bool,
    origin: String,
    ticket: Uuid,
    name: String,
    existing_resource: Option<Uuid>,
    request: Uuid,
    generation_id: Uuid,
    connector: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    origin: String,
    ship: Uuid,
    resource: Uuid,
    receipt: ClaimReceipt,
    #[serde(default)]
    expires_at: Option<u64>,
}
fn enroll(path: &Path, url: &str, k: &SigningKey, phase8: bool) -> io::Result<()> {
    use arcum_domain::enrollment::{InstallClaim, InstallReceipt};
    if !origin(url) {
        return Err(bad());
    }
    let mut token = String::new();
    io::stdin().take(103).read_to_string(&mut token)?;
    let token = token.strip_suffix('\n').unwrap_or(&token);
    let (id, _) = parse_token(token).ok_or_else(bad)?;
    let public = k.verifying_key().to_bytes();
    let existing: Option<Enrollment> = match read(&path.join("enrolled.json"), 4096) {
        Ok(b) => Some(serde_json::from_slice(&b).map_err(|_| bad())?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if existing
        .as_ref()
        .is_some_and(|e| e.origin != url || e.receipt.public_key != public)
    {
        return Err(bad());
    }
    let existing_resource = existing.as_ref().map(|e| e.resource);
    let p = path.join(format!("install-pending-{id}.json"));
    let (pending, newly_created): (Pending, bool) = match read(&p, 4096) {
        Ok(b) => (serde_json::from_slice(&b).map_err(|_| bad())?, false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut buf = [0u8; 256];
            if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
                return Err(bad());
            }
            let name = std::ffi::CStr::from_bytes_until_nul(&buf)
                .map_err(|_| bad())?
                .to_str()
                .map_err(|_| bad())?
                .to_owned();
            let connector = if phase8 {
                existing
                    .as_ref()
                    .map(|e| e.receipt.connector)
                    .unwrap_or_else(Uuid::new_v4)
            } else {
                Uuid::new_v4()
            };
            let pnd = Pending {
                phase8,
                origin: url.into(),
                ticket: id,
                name,
                existing_resource,
                request: Uuid::new_v4(),
                generation_id: Uuid::new_v4(),
                connector,
            };
            create(&p, &serde_json::to_vec(&pnd).map_err(|_| bad())?)?;
            (pnd, true)
        }
        Err(e) => return Err(e),
    };
    if pending.origin != url || pending.ticket != id || pending.phase8 != phase8 {
        return Err(bad());
    }
    if existing_resource != pending.existing_resource
        && !existing
            .as_ref()
            .is_some_and(|e| e.receipt.request == pending.request)
    {
        return Err(bad());
    }
    let mut q = InstallClaim {
        token: token.into(),
        name: pending.name,
        existing_resource: pending.existing_resource,
        request: pending.request,
        generation_id: pending.generation_id,
        connector: pending.connector,
        public_key: public,
        signature: vec![],
    };
    q.signature = sign_connector(k, &q.signing_bytes().ok_or_else(bad)?).to_vec();
    let r: InstallReceipt = serde_json::from_slice(&post(
        url,
        if phase8 {
            if newly_created {
                "phase8-exchange"
            } else {
                "phase8-status"
            }
        } else {
            "claim"
        },
        &serde_json::to_value(&q).map_err(|_| bad())?,
    )?)
    .map_err(|_| bad())?;
    if r.receipt.request != q.request
        || r.receipt.generation_id != q.generation_id
        || r.receipt.connector != q.connector
        || r.receipt.public_key != public
        || !r.receipt.ceiling.valid()
        || (phase8 && !r.receipt.ceiling.read_only)
        || r.expires_at <= now()?
        || r.ship.is_nil()
        || r.resource.is_nil()
        || existing_resource.is_some_and(|id| id != r.resource)
    {
        return Err(bad());
    }
    // An identical receipt from the control plane proves this token still
    // owns the active generation. Never trust a local token cache alone.
    if existing.as_ref().is_some_and(|e| {
        e.ship == r.ship
            && e.resource == r.resource
            && e.receipt == r.receipt
            && e.expires_at == Some(r.expires_at)
    }) {
        println!("This system is already enrolled in this Ship.");
        return Ok(());
    }
    if existing
        .as_ref()
        .is_some_and(|e| e.ship != r.ship || r.receipt.generation <= e.receipt.generation)
    {
        return Err(bad());
    }
    let replaced = existing.is_some();
    let record = Enrollment {
        origin: url.into(),
        ship: r.ship,
        resource: r.resource,
        receipt: r.receipt,
        expires_at: Some(r.expires_at),
    };
    let tmp = path.join(format!("receipt-{}.json", Uuid::new_v4()));
    create(&tmp, &serde_json::to_vec(&record).map_err(|_| bad())?)?;
    fs::rename(&tmp, path.join("enrolled.json"))?;
    File::open(path)?.sync_all()?;
    if replaced {
        println!("Previous enrollment authority revoked; new token applied.");
    }
    println!(
        "Enrolled {} · generation {} · expires {} · capabilities {:?}",
        record.resource,
        record.receipt.generation,
        r.expires_at,
        record.receipt.ceiling.capabilities
    );
    Ok(())
}
fn observe(path: &Path, k: &SigningKey, heartbeat: bool) -> io::Result<()> {
    use arcum_domain::server::{Observation, ServerMetrics};
    let e: Enrollment =
        serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?).map_err(|_| bad())?;
    if e.expires_at.is_some_and(|t| now().is_ok_and(|n| n >= t))
        || !e
            .receipt
            .ceiling
            .capabilities
            .contains(&arcum_domain::execution_authority::Capability::InventoryRead)
        || e.receipt.public_key != k.verifying_key().to_bytes()
    {
        return Err(bad());
    }
    let mut u = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    if unsafe { libc::uname(u.as_mut_ptr()) } != 0 {
        return Err(bad());
    }
    let u = unsafe { u.assume_init() };
    let str_of = |s: &[libc::c_char]| -> io::Result<String> {
        let b: Vec<u8> = s.iter().map(|v| *v as u8).collect();
        Ok(std::ffi::CStr::from_bytes_until_nul(&b)
            .map_err(|_| bad())?
            .to_str()
            .map_err(|_| bad())?
            .to_owned())
    };
    let metrics: ServerMetrics =
        serde_json::from_slice(&arcum_connector::server::metrics().map_err(|_| bad())?)
            .map_err(|_| bad())?;
    let mut o = Observation {
        ship: e.ship,
        resource: e.resource,
        connector: e.receipt.connector,
        generation: e.receipt.generation,
        observed_at: now()?,
        kernel: format!("{} {}", str_of(&u.sysname)?, str_of(&u.release)?),
        architecture: str_of(&u.machine)?,
        metrics,
        signature: vec![],
    };
    o.signature = sign_connector(k, &o.signing_bytes().ok_or_else(bad)?).to_vec();
    let generation = o.generation;
    if heartbeat {
        use arcum_domain::server::{AgentHeartbeat, DiskMetrics};
        // Fixed root filesystem only. This never runs a caller-supplied
        // path, shell command, or privileged filesystem operation.
        let mut stats = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: fixed valid C string, writable statvfs output, checked
        // successful initialization before reading the struct.
        if unsafe { libc::statvfs(c"/".as_ptr(), stats.as_mut_ptr()) } != 0 {
            return Err(bad());
        }
        let stats = unsafe { stats.assume_init() };
        let total = u64::try_from(u128::from(stats.f_blocks) * u128::from(stats.f_frsize))
            .map_err(|_| bad())?;
        let available = u64::try_from(u128::from(stats.f_bavail) * u128::from(stats.f_frsize))
            .map_err(|_| bad())?;
        let mut h = AgentHeartbeat {
            observation: o,
            disk: DiskMetrics {
                total_bytes: total,
                available_bytes: available,
            },
            signature: vec![],
        };
        h.signature = sign_connector(k, &h.signing_bytes().ok_or_else(bad)?).to_vec();
        post(
            &e.origin,
            "heartbeat",
            &serde_json::to_value(&h).map_err(|_| bad())?,
        )?;
    } else {
        post(
            &e.origin,
            "observe",
            &serde_json::to_value(&o).map_err(|_| bad())?,
        )?;
    }
    println!("Observation delivered for generation {}", generation);
    Ok(())
}
fn event_kind(name: &str) -> Option<(arcum_domain::server::AgentEventKind, &'static str)> {
    use arcum_domain::server::AgentEventKind;
    match name {
        "online" => Some((AgentEventKind::Online, "agent.online")),
        "offline" => Some((AgentEventKind::Offline, "agent.offline")),
        "started" => Some((AgentEventKind::Audit, "agent.started")),
        _ => None,
    }
}

// Explicit signed device lifecycle evidence, not a workload request or job
// closure. Only fixed codes are accepted and no arbitrary shell or payload
// is read. An uncertain HTTP result is never automatically replayed.
fn agent_event(path: &Path, k: &SigningKey, name: &str) -> io::Result<()> {
    use arcum_domain::{execution_authority::Capability, server::AgentAuditEvent};
    let (kind, code) = event_kind(name).ok_or_else(bad)?;
    let e: Enrollment =
        serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?).map_err(|_| bad())?;
    let at = now()?;
    if !e.receipt.ceiling.valid()
        || !e.receipt.ceiling.read_only
        || !e
            .receipt
            .ceiling
            .capabilities
            .contains(&Capability::InventoryRead)
        || e.expires_at.is_none_or(|expiry| expiry <= at)
        || e.receipt.public_key != k.verifying_key().to_bytes()
    {
        return Err(bad());
    }
    let mut event = AgentAuditEvent {
        id: Uuid::new_v4(),
        ship: e.ship,
        resource: e.resource,
        connector: e.receipt.connector,
        generation: e.receipt.generation,
        observed_at: at,
        kind,
        code: code.into(),
        detail_digest: None,
        signature: vec![],
    };
    event.signature = sign_connector(k, &event.signing_bytes().ok_or_else(bad)?).to_vec();
    post(
        &e.origin,
        "agent-event",
        &serde_json::json!({"kind":"audit","event":event}),
    )?;
    println!(
        "Signed agent event accepted for generation {}",
        e.receipt.generation
    );
    Ok(())
}

// One explicit availability probe using the enrolled device's existing
// signed scope. No commands, leases, returned payload or automatic retry.
fn probe_uplink(path: &Path, k: &SigningKey) -> io::Result<()> {
    use arcum_domain::{execution_authority::Capability, server::AgentPoll};
    let e: Enrollment =
        serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?).map_err(|_| bad())?;
    let at = now()?;
    if !origin(&e.origin)
        || !e.receipt.ceiling.valid()
        || !e.receipt.ceiling.read_only
        || !e
            .receipt
            .ceiling
            .capabilities
            .contains(&Capability::InventoryRead)
        || e.expires_at.is_none_or(|expiry| expiry <= at)
        || e.receipt.public_key != k.verifying_key().to_bytes()
    {
        return Err(bad());
    }
    let mut proof = AgentPoll {
        id: Uuid::new_v4(),
        ship: e.ship,
        resource: e.resource,
        connector: e.receipt.connector,
        generation: e.receipt.generation,
        observed_at: at,
        signature: vec![],
    };
    proof.signature = sign_connector(k, &proof.signing_bytes().ok_or_else(bad)?).to_vec();
    // Every interpolated query field is a UUID, integer or lowercase hex.
    // Supply the fixed HTTPS URL through curl's stdin config rather than
    // exposing the ephemeral signed query in a child process argument.
    let url = format!(
        "{}/v4/agent/ws?id={}&ship={}&resource={}&connector={}&generation={}&observed_at={}&signature={}",
        e.origin,
        proof.id,
        proof.ship,
        proof.resource,
        proof.connector,
        proof.generation,
        proof.observed_at,
        hex::encode(&proof.signature)
    );
    let mut c = Command::new("/usr/bin/curl")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .args([
            "--disable",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--silent",
            "--fail",
            "--write-out",
            "\n%{http_code}",
            "--connect-timeout",
            "5",
            "--max-time",
            "20",
            "--max-filesize",
            "8192",
            "--globoff",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let config = format!("url = \"{url}\"\n");
        c.stdin
            .take()
            .ok_or_else(bad)?
            .write_all(config.as_bytes())?;
        let mut bytes = Vec::new();
        c.stdout
            .take()
            .ok_or_else(bad)?
            .take((MAX_REPLY + STATUS_TRAILER + 1) as u64)
            .read_to_end(&mut bytes)?;
        checked_response(bytes, c.wait()?.success(), "agent-poll").map(|_| ())
    })();
    if result.is_err() {
        let _ = c.kill();
        let _ = c.wait();
    }
    result
}

const MAX_AGENT_BINARY: usize = 64 * 1024 * 1024;

fn artifact_sha(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}
fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Explicit update of the already-enrolled user-owned connector. The signed
/// installer pins the downloaded image. Check that exact image, original
/// origin/key/ceiling and current heartbeat before atomic replacement.
/// No re-enrollment, key mutation, automatic rollback or privilege change.
fn update_self(path: &Path, url: &str, expected: &str, key: &SigningKey) -> io::Result<()> {
    if !origin(url) || !valid_sha(expected) {
        return Err(bad());
    }
    let candidate = read(&std::env::current_exe()?, MAX_AGENT_BINARY)?;
    if artifact_sha(&candidate) != expected {
        return Err(bad());
    }
    let original_state = read(&path.join("enrolled.json"), 4096)?;
    let e: Enrollment = serde_json::from_slice(&original_state).map_err(|_| bad())?;
    let at = now()?;
    if e.origin != url
        || e.receipt.public_key != key.verifying_key().to_bytes()
        || !e.receipt.ceiling.valid()
        || !e.receipt.ceiling.read_only
        || e.expires_at.is_none_or(|expiry| at >= expiry)
    {
        return Err(bad());
    }
    let binary = path.join("arcum-enroll");
    let old = read(&binary, MAX_AGENT_BINARY)?;
    // Exact current authority must accept the candidate's device identity.
    observe(path, key, true)?;
    if artifact_sha(&old) == expected {
        println!("Current signed agent is already installed.");
        return Ok(());
    }
    // One bounded offline rollback image; no overwrite of existing custody.
    let rollback = path.join("arcum-enroll.rollback");
    match read(&rollback, MAX_AGENT_BINARY) {
        Ok(retained) if retained == old => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Existing offline rollback retained; archive it before updating.",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => create(&rollback, &old)?,
        Err(e) => return Err(e),
    }
    let staged = path.join(format!("agent-update-{}", Uuid::new_v4()));
    let result = (|| {
        create(&staged, &candidate)?;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o700))?;
        File::open(&staged)?.sync_all()?;
        if read(&path.join("enrolled.json"), 4096)? != original_state
            || read(&binary, MAX_AGENT_BINARY)? != old
            || read(&rollback, MAX_AGENT_BINARY)? != old
        {
            return Err(bad());
        }
        fs::rename(&staged, &binary)?;
        File::open(path)?.sync_all()?;
        if artifact_sha(&read(&binary, MAX_AGENT_BINARY)?) != expected {
            return Err(bad());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result?;
    println!(
        "Signed agent updated; enrollment unchanged. Previous image retained offline for authorized recovery."
    );
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        return Err(bad());
    }
    let path = PathBuf::from(&args[1]);
    let enrolling = matches!(args[0].as_str(), "enroll" | "enroll-phase8");
    if !enrolling && !path.exists() {
        return Err(bad());
    }
    dir(&path)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.join("enroll.lock"))?;
    use std::os::fd::AsRawFd;
    let m = lock.metadata()?;
    if !m.is_file() || m.uid() != uid() || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(bad());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(bad());
    }
    let k = if enrolling {
        key(&path)?
    } else {
        SigningKey::from_bytes(
            &read(&path.join("device.key"), 32)?
                .try_into()
                .map_err(|_| bad())?,
        )
    };
    match args.as_slice() {
        [cmd, _, url] if cmd == "enroll" => enroll(&path, url, &k, false),
        [cmd, _, url] if cmd == "enroll-phase8" => enroll(&path, url, &k, true),
        [cmd, _] if cmd == "observe" => observe(&path, &k, false),
        [cmd, _] if cmd == "heartbeat" => observe(&path, &k, true),
        [cmd, _, name] if cmd == "agent-event" => agent_event(&path, &k, name),
        [cmd, _] if cmd == "probe-uplink" => probe_uplink(&path, &k),
        [cmd, _, url, expected] if cmd == "update-self" => update_self(&path, url, expected, &k),
        [cmd, _] if cmd == "status" => {
            let e: Enrollment = serde_json::from_slice(&read(&path.join("enrolled.json"), 4096)?)
                .map_err(|_| bad())?;
            if e.receipt.public_key != k.verifying_key().to_bytes() {
                return Err(bad());
            }
            let state = match e.expires_at {
                Some(t) if now()? >= t => "Expired",
                Some(_) => "Recorded",
                None => "Legacy",
            };
            println!(
                "{state} enrollment: resource {} · generation {} · read_only={} · expires_at={:?} · capabilities={:?}",
                e.resource,
                e.receipt.generation,
                e.receipt.ceiling.read_only,
                e.expires_at,
                e.receipt.ceiling.capabilities
            );
            Ok(())
        }
        _ => Err(bad()),
    }
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("arcum-enroll: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod response_tests {
    use super::*;

    #[test]
    fn exact_success_status_and_body() {
        assert_eq!(
            checked_response(b"{ok}\n200".to_vec(), true, "claim").unwrap(),
            b"{ok}"
        );
        assert!(
            checked_response(b"\n204".to_vec(), true, "observe")
                .unwrap()
                .is_empty()
        );
        assert!(checked_response(b"\n200".to_vec(), true, "claim").is_err());
        assert!(checked_response(b"body\n204".to_vec(), true, "observe").is_err());
        assert!(checked_response(b"\n200".to_vec(), true, "observe").is_err());
    }

    #[test]
    fn redirects_failed_transfers_and_invalid_trailers_fail_closed() {
        for frame in [b"\n302".as_slice(), b"\n307", b"\n000", b"\n20x", b"204"] {
            assert!(checked_response(frame.to_vec(), true, "observe").is_err());
        }
        assert!(checked_response(b"\n204".to_vec(), false, "observe").is_err());
        assert!(checked_response(b"\n204".to_vec(), true, "other").is_err());
        let mut oversized = vec![b'x'; MAX_REPLY + 1];
        oversized.extend_from_slice(b"\n200");
        assert!(checked_response(oversized, true, "claim").is_err());
    }

    #[test]
    fn safe_status_diagnostics_never_include_body() {
        let e = checked_response(b"secret-body\n503".to_vec(), false, "observe").unwrap_err();
        assert_eq!(e.to_string(), "Bridge unavailable (HTTP 503)");
        let e = checked_response(b"secret-body\n403".to_vec(), false, "claim").unwrap_err();
        assert_eq!(e.to_string(), "Bridge refused request (HTTP 403)");
    }
    #[test]
    fn signed_agent_events_require_exact_fixed_code_and_empty_202() {
        for name in ["online", "offline", "started"] {
            assert!(event_kind(name).is_some());
        }
        assert!(event_kind("arbitrary.command").is_none());
        assert!(
            checked_response(b"\n202".to_vec(), true, "agent-event")
                .unwrap()
                .is_empty()
        );
        assert!(checked_response(b"body\n202".to_vec(), true, "agent-event").is_err());
        assert!(checked_response(b"\n204".to_vec(), true, "agent-event").is_err());
    }
    #[test]
    fn uplink_probe_never_treats_a_reply_as_work_or_authority() {
        for frame in [
            b"\n200".as_slice(),
            b"\n204",
            b"body\n200",
            b"\n302",
            b"\n403",
            b"\n503",
        ] {
            assert!(checked_response(frame.to_vec(), true, "agent-poll").is_err());
        }
        assert_eq!(
            checked_response(b"private-response\n503".to_vec(), false, "agent-poll")
                .unwrap_err()
                .to_string(),
            "Bridge unavailable (HTTP 503)"
        );
    }
    #[test]
    fn update_hash_is_exact_sha256_and_lowercase() {
        assert_eq!(
            artifact_sha(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(valid_sha(&"ab".repeat(32)));
        assert!(!valid_sha(&"AB".repeat(32)));
        assert!(!valid_sha("bad"));
    }
}
