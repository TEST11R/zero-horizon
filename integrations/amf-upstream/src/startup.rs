//! Trusted Host OS startup composition of the existing Zero Horizon runtime.
//! This is not a second issuer, listener, router, Guard or provider. The
//! owner-provisioned private descriptor must already refer to an enrolled
//! canonical SSDB table and independently trusted publisher authority.
use crate::platform::PlatformTerminalGateway;
use mini_horizon_canonical_runtime::{
    SsdbCanonicalAmfPort, auth_login::LoginConfig, gateway::ConnectorCatalogue,
};
use serde::Deserialize;
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zh_platform::{auth::hex_decode, contracts::TenantId, platform_amf::PlatformAmfGateway};

const MAX_CONFIG: usize = 16 * 1024;
const MAX_ANCHOR: usize = 32 * 1024;
const MAX_CONNECTION: u64 = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    provider_modes: ProviderModes,
    tenant: String,
    router: String,
    policy_revision: u64,
    table: String,
    connection_file: PathBuf,
    publisher_owner_public_key: String,
    auth: AuthConfig,
    #[serde(default)]
    local_cpu: Option<LocalCpuConfig>,
    #[serde(default)]
    r2d2: Option<R2d2Config>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct R2d2Config {
    connection_file: PathBuf,
    table: String,
    governance_key_file: PathBuf,
    grant_id: String,
    ship: String,
    pilot: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalCpuConfig {
    binary: PathBuf,
    model: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConfig {
    issuer: String,
    client_id: String,
    redirect: String,
    audience: String,
    trust_anchor_der_file: PathBuf,
}

// Omission preserves existing installations. Once supplied, both provider
// decisions are mandatory. Null, unknown fields and remote targets fail closed.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderModes {
    local_llm: CpuMode,
    r2d2: MetricMode,
}

#[derive(Default, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum CpuMode {
    #[default]
    #[serde(skip)]
    Legacy,
    Disabled {},
    LocalZeroWorkload {
        context_tokens: u32,
        threads: u32,
    },
}

#[derive(Default, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum MetricMode {
    #[default]
    #[serde(skip)]
    Legacy,
    Disabled {},
    Embedded {},
}

fn decode_config(raw: &[u8]) -> Result<Config, &'static str> {
    let mut config: Config =
        serde_json::from_slice(raw).map_err(|_| "invalid trusted platform configuration")?;
    match config.provider_modes.local_llm {
        CpuMode::Legacy => {}
        CpuMode::Disabled {} => config.local_cpu = None,
        CpuMode::LocalZeroWorkload {
            context_tokens: 512,
            threads: 1,
        } if config.local_cpu.is_some() => {}
        CpuMode::LocalZeroWorkload { .. } => {
            return Err("local CPU requires pinned artifacts, context 512 and one thread");
        }
    }
    match config.provider_modes.r2d2 {
        MetricMode::Legacy => {}
        MetricMode::Disabled {} => config.r2d2 = None,
        MetricMode::Embedded {} if config.r2d2.is_some() && cfg!(feature = "r2d2-provider") => {}
        MetricMode::Embedded {} => {
            return Err("embedded metric requires governance configuration and provider build");
        }
    }
    Ok(config)
}

#[cfg(test)]
mod provider_mode_tests {
    use super::*;
    use serde_json::json;

    fn base() -> serde_json::Value {
        json!({"tenant":"lab","router":"lab","policy_revision":1,"table":"lab","connection_file":"unused",
        "publisher_owner_public_key":"unused","auth":{"issuer":"lab","client_id":"lab","redirect":"lab","audience":"lab","trust_anchor_der_file":"unused"},
        "local_cpu":{"binary":"unused","model":"unused"},
        "r2d2":{"connection_file":"unused","table":"lab","governance_key_file":"unused","grant_id":"lab","ship":"lab","pilot":"lab"}})
    }
    #[test]
    fn omission_and_explicit_selection() {
        let mut v = base();
        let read = |v: &serde_json::Value| decode_config(v.to_string().as_bytes());
        let c = read(&v).unwrap();
        assert!(c.local_cpu.is_some() && c.r2d2.is_some());
        v["provider_modes"] = json!({"local_llm":{"mode":"disabled"},"r2d2":{"mode":"disabled"}});
        let c = read(&v).unwrap();
        assert!(c.local_cpu.is_none() && c.r2d2.is_none());
        v["provider_modes"]["local_llm"] =
            json!({"mode":"local_zero_workload","context_tokens":512,"threads":1});
        let c = read(&v).unwrap();
        assert!(c.local_cpu.is_some() && c.r2d2.is_none());
        v["provider_modes"]["r2d2"] = json!({"mode":"embedded"});
        assert_eq!(read(&v).is_ok(), cfg!(feature = "r2d2-provider"));
        v["r2d2"] = json!(null);
        assert!(read(&v).is_err());
        v["provider_modes"]["r2d2"] = json!({"mode":"disabled"});
        v["local_cpu"] = json!(null);
        assert!(read(&v).is_err());
    }
    #[test]
    fn stage_only_exact_pinned_local_modes() {
        let mut cfg = base();
        cfg["local_cpu"]["model"] = json!("/owner/models/lab.gguf");
        let fabric = json!({"endpoint":true,"master":"","anp":false,"profile":"local"});
        let ai = json!({"model":"lab.gguf","context":512,"threads":1,"target":"local","r2d2":false,"mode":"embedded"});
        let stage = |cfg: &serde_json::Value, f: &serde_json::Value, a: &serde_json::Value| {
            candidate_preferences(
                cfg.to_string().as_bytes(),
                f.to_string().as_bytes(),
                a.to_string().as_bytes(),
            )
        };
        let candidate: serde_json::Value =
            serde_json::from_slice(&stage(&cfg, &fabric, &ai).unwrap()).unwrap();
        let mut expected = cfg.clone();
        expected["provider_modes"] = json!({"local_llm":{"mode":"local_zero_workload","context_tokens":512,"threads":1},"r2d2":{"mode":"disabled"}});
        assert_eq!(candidate, expected);
        for (key, value) in [
            ("model", json!("other.gguf")),
            ("model", json!("../lab.gguf")),
            ("context", json!(513)),
            ("threads", json!(2)),
            ("target", json!("remote")),
            ("mode", json!("standalone")),
        ] {
            let mut bad = ai.clone();
            bad[key] = value;
            assert!(stage(&cfg, &fabric, &bad).is_err(), "{key}");
        }
        for (key, value) in [
            ("endpoint", json!(false)),
            ("master", json!("master.invalid")),
            ("profile", json!("peer")),
            ("profile", json!("federated")),
            ("anp", json!(true)),
        ] {
            let mut bad = fabric.clone();
            bad[key] = value;
            assert!(stage(&cfg, &bad, &ai).is_err(), "{key}");
        }
        let mut bad = ai.clone();
        bad["credential"] = json!("synthetic");
        assert!(stage(&cfg, &fabric, &bad).is_err());
        let mut metric = ai.clone();
        metric["r2d2"] = json!(true);
        assert_eq!(
            stage(&cfg, &fabric, &metric).is_ok(),
            cfg!(feature = "r2d2-provider")
        );
        let mut no_model = ai.clone();
        no_model["model"] = json!("");
        let dormant: serde_json::Value =
            serde_json::from_slice(&stage(&cfg, &fabric, &no_model).unwrap()).unwrap();
        assert_eq!(dormant["local_cpu"], cfg["local_cpu"]);
        assert_eq!(dormant["auth"], cfg["auth"]);
        assert_eq!(dormant["provider_modes"]["local_llm"]["mode"], "disabled");
        cfg["local_cpu"] = json!(null);
        assert!(stage(&cfg, &fabric, &ai).is_err());
    }

    #[test]
    fn invalid_modes_never_inherit() {
        let mut v = base();
        for mode in [
            json!(null),
            json!({}),
            json!({"r2d2":{"mode":"disabled"}}),
            json!({"local_llm":{"mode":"disabled"},"r2d2":{"mode":"remote"}}),
            json!({"local_llm":{"mode":"legacy"},"r2d2":{"mode":"disabled"}}),
            json!({"local_llm":{"mode":"disabled","ready":true},"r2d2":{"mode":"disabled"}}),
            json!({"local_llm":{"mode":"local_zero_workload","context_tokens":128,"threads":1},"r2d2":{"mode":"disabled"}}),
            json!({"local_llm":{"mode":"local_zero_workload","context_tokens":512,"threads":2},"r2d2":{"mode":"disabled"}}),
        ] {
            v["provider_modes"] = mode;
            assert!(decode_config(v.to_string().as_bytes()).is_err());
        }
    }
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
        && a.uid() == b.uid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
}

struct PrivateFile {
    file: File,
    path: PathBuf,
    initial: Metadata,
}
impl PrivateFile {
    fn open(path: &Path, max: u64) -> Result<Self, &'static str> {
        Self::open_with_empty(path, max, false)
    }
    fn open_with_empty(path: &Path, max: u64, allow_empty: bool) -> Result<Self, &'static str> {
        let uid = rustix::process::geteuid().as_raw();
        if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
            return Err("trusted provisioning path denied");
        }
        let parent = path.parent().ok_or("trusted provisioning path denied")?;
        let scope = fs::symlink_metadata(parent)
            .map_err(|_| "trusted provisioning directory unavailable")?;
        if !scope.is_dir() || scope.uid() != uid || scope.mode() & 0o7777 != 0o700 {
            return Err("trusted provisioning requires an owner-private directory");
        }
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC
                | rustix::fs::OFlags::NONBLOCK,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| "trusted provisioning file unavailable")?;
        let file = File::from(fd);
        let initial = file
            .metadata()
            .map_err(|_| "trusted provisioning metadata unavailable")?;
        if !initial.is_file()
            || initial.uid() != uid
            || initial.mode() & 0o7777 != 0o600
            || initial.nlink() != 1
            || (!allow_empty && initial.len() == 0)
            || initial.len() > max
        {
            return Err("trusted provisioning file identity or size denied");
        }
        let held = Self {
            file,
            path: path.to_owned(),
            initial,
        };
        if !held.unchanged() {
            return Err("trusted provisioning file changed");
        }
        Ok(held)
    }
    fn unchanged(&self) -> bool {
        self.file
            .metadata()
            .ok()
            .zip(fs::symlink_metadata(&self.path).ok())
            .is_some_and(|(held, named)| {
                same_file(&self.initial, &held) && same_file(&held, &named)
            })
    }
    fn read(mut self, max: usize) -> Result<Vec<u8>, &'static str> {
        let mut raw = Vec::new();
        (&mut self.file)
            .take(max as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| "trusted provisioning read failed")?;
        if raw.len() > max || raw.len() as u64 != self.initial.len() || !self.unchanged() {
            return Err("trusted provisioning file changed or oversized");
        }
        Ok(raw)
    }
}

/// Build the existing platform-owned gateway before opening the runtime
/// socket. A failed preflight never falls back to a second authority.
pub fn prepare(config_file: &Path) -> Result<Arc<dyn PlatformAmfGateway>, &'static str> {
    let raw = PrivateFile::open(config_file, MAX_CONFIG as u64)?.read(MAX_CONFIG)?;
    prepare_config(decode_config(&raw)?)
}

fn prepare_config(config: Config) -> Result<Arc<dyn PlatformAmfGateway>, &'static str> {
    let tenant = TenantId::new(&config.tenant).map_err(|_| "invalid trusted tenant")?;
    amf_contracts::Identifier::parse(&config.router).map_err(|_| "invalid trusted router")?;
    if config.policy_revision == 0
        || config.table.is_empty()
        || config.table.len() > 64
        || !config
            .table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("invalid trusted catalogue configuration");
    }
    let owner: [u8; 32] = hex_decode(&config.publisher_owner_public_key)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or("invalid publisher owner public key")?;
    if owner == [0; 32] {
        return Err("invalid publisher owner public key");
    }
    let descriptor = PrivateFile::open(&config.connection_file, MAX_CONNECTION)?;
    let anchor = PrivateFile::open(&config.auth.trust_anchor_der_file, MAX_ANCHOR as u64)?
        .read(MAX_ANCHOR)?;
    let port = Arc::new(
        SsdbCanonicalAmfPort::open(&config.connection_file, &config.table)
            .map_err(|_| "canonical AMF storage unavailable")?,
    );
    if !descriptor.unchanged() {
        return Err("canonical AMF descriptor changed");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock unavailable")?
        .as_secs();
    let expiry = now.checked_add(60).ok_or("clock unavailable")?;
    // Current native catalogue availability is a preflight, not a signed
    // session observation or authorization. Every real discovery and effect
    // still requires the independently signed current catalogue and Guard.
    let mut snapshot = port
        .load_catalogue_snapshot(&config.tenant, &config.router, 1, now, expiry)
        .map_err(|_| "canonical AMF catalogue unavailable")?;
    if snapshot.policy_revision != config.policy_revision {
        return Err("canonical AMF policy revision differs from trusted provisioning");
    }
    // Match Node::refresh and Node::verify_connectors: current canonical
    // metadata, exact signed manifest, independent current publisher record.
    // This still is not a signed-in session or an invocation grant.
    snapshot.generation = snapshot.policy_revision;
    let mut adapter = port.build_adapter(60);
    adapter
        .publish_catalogue(snapshot, now)
        .map_err(|_| "canonical AMF catalogue rejected")?;
    let trust = port
        .publisher_trust(owner)
        .map_err(|_| "publisher authority unavailable")?;
    let custody = port
        .connector_catalogue(trust)
        .map_err(|_| "connector custody unavailable")?;
    let mut cpu_manifest = None;
    #[cfg(feature = "r2d2-provider")]
    let mut metric_manifest = None;
    for service in adapter
        .discover(&config.tenant, &config.router, now)
        .map_err(|_| "canonical AMF catalogue rejected")?
    {
        let signed = custody
            .current(&config.tenant, &config.router, &service.service_id)
            .ok_or("signed connector unavailable")?;
        adapter
            .verify_connector_metadata(&signed, custody.as_ref(), now)
            .map_err(|_| "current connector signature or publisher authority refused")?;
        if service.service_id == "ai.local-inference" {
            cpu_manifest = Some(signed.manifest.clone());
        }
        #[cfg(feature = "r2d2-provider")]
        if service.service_id == zero_horizon_r2d2_metric::SERVICE {
            metric_manifest = Some(signed.manifest);
        }
    }
    let login = LoginConfig {
        issuer: config.auth.issuer,
        client_id: config.auth.client_id,
        redirect: config.auth.redirect,
        audience: config.auth.audience,
        tenant: config.tenant,
        router: config.router.clone(),
    };
    let cpu = if let Some(cpu) = config.local_cpu {
        let manifest = cpu_manifest
            .as_ref()
            .ok_or("signed local CPU connector unavailable")?;
        // The trusted launcher fixes both paths; the workload's existing
        // pinned artifact and runtime checks are repeated before execution.
        if !cpu.binary.is_absolute()
            || !cpu.model.is_absolute()
            || fs::canonicalize(&cpu.binary).ok().as_ref() != Some(&cpu.binary)
            || fs::canonicalize(&cpu.model).ok().as_ref() != Some(&cpu.model)
        {
            return Err("pinned local CPU artifact path denied");
        }
        let model = crate::local::LocalCpu::open(
            cpu.binary
                .to_str()
                .ok_or("invalid CPU artifact path")?
                .to_owned(),
            cpu.model
                .to_str()
                .ok_or("invalid CPU model path")?
                .to_owned(),
        )
        .map_err(|_| "pinned local CPU artifact qualification refused")?;
        Some(crate::platform::ExternalLocalCpuBinding { model, manifest })
    } else {
        None
    };
    #[cfg(feature = "r2d2-provider")]
    if let Some(metric) = config.r2d2 {
        use zero_horizon_r2d2_metric::{
            durable_destination::NativeMetricAuthority, native_store::NativeMetricStore,
        };
        let manifest = metric_manifest
            .as_ref()
            .ok_or("signed R2D2 connector unavailable")?;
        if metric.table == config.table
            || metric.table.is_empty()
            || metric.table.len() > 64
            || !metric
                .table
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
            || metric.grant_id.is_empty()
            || metric.grant_id.len() > 128
        {
            return Err("invalid independent R2D2 governance provisioning");
        }
        let descriptor = PrivateFile::open(&metric.connection_file, MAX_CONNECTION)?;
        let key = PrivateFile::open(&metric.governance_key_file, 128)?.read(128)?;
        if key.len() < 32 {
            return Err("invalid R2D2 governance key");
        }
        let store = NativeMetricStore::open(&metric.connection_file, &metric.table)
            .map_err(|_| "independent R2D2 native store unavailable")?;
        if !descriptor.unchanged() {
            return Err("R2D2 descriptor changed");
        }
        let caller = mini_horizon_canonical_runtime::gateway::Principal {
            tenant: tenant.as_str().to_owned(),
            router: config.router.clone(),
            ship: metric.ship,
            pilot: metric.pilot,
            expires: expiry,
        }
        .caller()
        .map_err(|_| "invalid R2D2 owner scope")?;
        let gateway = PlatformTerminalGateway::with_external_durable_metric(
            port,
            tenant,
            config.router,
            login,
            &anchor,
            owner,
            crate::platform::ExternalDurableMetricBinding {
                cpu,
                authority: NativeMetricAuthority {
                    store,
                    governance_key: key,
                    grant_id: metric.grant_id,
                    caller,
                },
                manifest,
            },
        )
        .map_err(|_| "trusted R2D2 platform composition refused")?;
        return Ok(Arc::new(gateway));
    }
    #[cfg(not(feature = "r2d2-provider"))]
    if let Some(metric) = config.r2d2 {
        let _ = (
            metric.connection_file,
            metric.table,
            metric.governance_key_file,
            metric.grant_id,
            metric.ship,
            metric.pilot,
        );
        return Err("R2D2 provider not compiled");
    }
    let gateway = if let Some(cpu) = cpu {
        PlatformTerminalGateway::with_external_local_cpu(
            port,
            tenant,
            config.router,
            login,
            &anchor,
            owner,
            cpu,
        )
    } else {
        PlatformTerminalGateway::with_external_login(
            port,
            tenant,
            config.router,
            login,
            &anchor,
            owner,
            None,
        )
    }
    .map_err(|_| "trusted platform AMF composition refused")?;
    Ok(Arc::new(gateway))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn only_owner_private_regular_provisioning_files() {
        let root =
            std::env::temp_dir().join(format!("zh-provision-fixture-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let file = root.join("config");
        fs::write(&file, b"synthetic").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            PrivateFile::open(&file, 16).unwrap().read(16).unwrap(),
            b"synthetic"
        );
        assert!(PrivateFile::open(&file, 3).is_err());
        let link = root.join("link");
        symlink(&file, &link).unwrap();
        assert!(PrivateFile::open(&link, 16).is_err());
        fs::remove_file(link).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(PrivateFile::open(&file, 16).is_err());
        fs::remove_file(file).unwrap();
        let candidate = root.join("safe.candidate.json");
        write_new_candidate(&candidate, b"synthetic").unwrap();
        assert_eq!(fs::metadata(&candidate).unwrap().mode() & 0o777, 0o600);
        let digest = amf_contracts::sha256_digest(b"synthetic");
        assert_eq!(
            read_expected(&candidate, 16, &digest).unwrap(),
            b"synthetic"
        );
        assert!(read_expected(&candidate, 16, &"a".repeat(64)).is_err());
        assert!(write_new_candidate(&candidate, b"replacement").is_err());
        assert_eq!(fs::read(&candidate).unwrap(), b"synthetic");
        assert!(write_new_candidate(&root.join("not-candidate.json"), b"synthetic").is_err());
        fs::remove_file(candidate).unwrap();
        fs::remove_dir(root).unwrap();
    }
}

const MAX_INTENT: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FabricIntent {
    endpoint: bool,
    master: String,
    anp: bool,
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AiIntent {
    model: String,
    context: u32,
    threads: u32,
    target: String,
    r2d2: bool,
    mode: String,
}

/// The panel's intents never supply executable paths, credentials, grants,
/// revisions, or remote authority. Only the already trusted local modes may
/// be selected, and only the pinned model filename is selectable.
fn candidate_preferences(
    raw_config: &[u8],
    fabric: &[u8],
    ai: &[u8],
) -> Result<Vec<u8>, &'static str> {
    // Parse the original strict typed configuration first: a Value alone
    // could silently collapse duplicate fields.
    decode_config(raw_config)?;
    let fabric: FabricIntent =
        serde_json::from_slice(fabric).map_err(|_| "invalid fabric preferences")?;
    let ai: AiIntent = serde_json::from_slice(ai).map_err(|_| "invalid AI preferences")?;
    if !fabric.endpoint || !fabric.master.is_empty() || fabric.anp || fabric.profile != "local" {
        return Err(
            "endpoint enable and local standalone are required for startup staging; use native owner controls for endpoint disable",
        );
    }
    if ai.target != "local"
        || ai.mode != "embedded"
        || !(512..=131072).contains(&ai.context)
        || !(1..=256).contains(&ai.threads)
    {
        return Err("unsupported AI preference; remote and standalone modes remain closed");
    }
    let mut candidate: serde_json::Value =
        serde_json::from_slice(raw_config).map_err(|_| "invalid trusted platform configuration")?;
    let local = if ai.model.is_empty() {
        serde_json::json!({"mode":"disabled"})
    } else {
        let pinned = candidate["local_cpu"]["model"]
            .as_str()
            .and_then(|s| Path::new(s).file_name())
            .and_then(|n| n.to_str())
            .ok_or("trusted model absent")?;
        if ai.model != pinned
            || !ai.model.ends_with(".gguf")
            || ai.model.contains(['/', '\\'])
            || ai.context != 512
            || ai.threads != 1
        {
            return Err("requested model or limits differ from the pinned local runtime");
        }
        serde_json::json!({"mode":"local_zero_workload","context_tokens":512,"threads":1})
    };
    let metric = if ai.r2d2 {
        serde_json::json!({"mode":"embedded"})
    } else {
        serde_json::json!({"mode":"disabled"})
    };
    candidate["provider_modes"] = serde_json::json!({"local_llm":local,"r2d2":metric});
    let bytes = serde_json::to_vec_pretty(&candidate).map_err(|_| "candidate encoding failed")?;
    if bytes.len() > MAX_CONFIG {
        return Err("candidate exceeds trusted configuration limit");
    }
    decode_config(&bytes)?;
    Ok(bytes)
}

fn read_expected(path: &Path, max: usize, digest: &str) -> Result<Vec<u8>, &'static str> {
    let raw = PrivateFile::open(path, max as u64)?.read(max)?;
    if digest.len() != 64 || amf_contracts::sha256_digest(&raw) != digest {
        return Err("owner input digest mismatch");
    }
    Ok(raw)
}

// Native state is selected only by an owner-pinned private configuration.
// These are distinct, already enrolled Racks of the same canonical engine;
// no schema, key, data or witness is created during startup.
#[cfg(feature = "native-durable")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRecoveryMount {
    connection_file: PathBuf,
    connection_sha256: String,
    table: String,
}
#[cfg(feature = "native-durable")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ColdReadPaceConfig {
    max_requests_per_window: u16,
    window_seconds: u16,
}
#[cfg(feature = "native-durable")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRecoveryConfig {
    format: String,
    publisher: String,
    enrollment_generation: u64,
    local_public_key: String,
    data: NativeRecoveryMount,
    witness: NativeRecoveryMount,
    #[serde(default)]
    cold_read_pace: Option<ColdReadPaceConfig>,
}

#[cfg(feature = "native-durable")]
fn open_recovery_mount(
    mount: &NativeRecoveryMount,
) -> Result<(libssdb::client::Session, libssdb::client::Endpoint), &'static str> {
    use libssdb::client::{Endpoint, Session};
    let descriptor = PrivateFile::open(&mount.connection_file, MAX_CONNECTION)?;
    let raw = descriptor.read(MAX_CONNECTION as usize)?;
    if mount.connection_sha256.len() != 64
        || amf_contracts::sha256_digest(&raw) != mount.connection_sha256
    {
        return Err("native recovery descriptor digest refused");
    }
    let ep =
        Endpoint::read(&mount.connection_file).map_err(|_| "native recovery descriptor refused")?;
    let key = PrivateFile::open(&ep.key, 32)?;
    if key.initial.len() != 32 {
        return Err("native recovery key refused");
    }
    let opened =
        Session::open(&mount.connection_file).map_err(|_| "native recovery session refused")?;
    if opened.endpoint() != &ep
        || !key.unchanged()
        || read_expected(
            &mount.connection_file,
            MAX_CONNECTION as usize,
            &mount.connection_sha256,
        )? != raw
    {
        return Err("native recovery descriptor or key changed");
    }
    let bound = opened
        .bind(&mount.table)
        .map_err(|_| "native recovery table refused")?;
    let pinned = bound.endpoint().clone();
    Ok((bound, pinned))
}

#[cfg(feature = "native-durable")]
pub fn prepare_recovered_runtime(
    path: &Path,
    expected_digest: &str,
) -> Result<zh_platform::runtime_startup::RecoveredRuntime, &'static str> {
    use crate::native_snapshot::{
        ColdReadPace, NativeRuntimeDurable, NativeSnapshot, NativeWitnessStore,
    };
    let raw = read_expected(path, MAX_CONFIG, expected_digest)?;
    let config: NativeRecoveryConfig =
        serde_json::from_slice(&raw).map_err(|_| "invalid native recovery configuration")?;
    if config.format != "zh-native-durable-v1"
        || config.publisher.is_empty()
        || config.enrollment_generation == 0
        || config.data.connection_file == config.witness.connection_file
    {
        return Err("native recovery scope refused");
    }
    let local_public_key: [u8; 32] = hex_decode(&config.local_public_key)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or("invalid recovered local key pin")?;
    if local_public_key == [0; 32] {
        return Err("invalid recovered local key pin");
    }
    let pace = config
        .cold_read_pace
        .map(|p| ColdReadPace::new(p.max_requests_per_window, p.window_seconds))
        .transpose()
        .map_err(|_| "native recovery pacing refused")?;
    let (data, data_pin) = open_recovery_mount(&config.data)?;
    let (witness, witness_pin) = open_recovery_mount(&config.witness)?;
    let native =
        NativeSnapshot::new(data, &data_pin).map_err(|_| "native snapshot scope refused")?;
    let authority = NativeWitnessStore::new(
        witness,
        &witness_pin,
        config.publisher.clone(),
        config.enrollment_generation,
    )
    .map_err(|_| "native witness scope refused")?;
    let store = NativeRuntimeDurable::open_paired_with_cold_read_pace(
        native,
        authority,
        config.publisher,
        config.enrollment_generation,
        pace,
    )
    .map_err(|_| "native recovery witness or snapshot refused")?;
    Ok(zh_platform::runtime_startup::RecoveredRuntime {
        store: Box::new(store),
        expected_local_public_key: local_public_key,
    })
}

#[cfg(feature = "native-durable")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialNativeImportConfig {
    format: String,
    recovery_config_sha256: String,
    source_backup_directory: PathBuf,
    snapshot_sha256: String,
    floor_sha256: String,
    empty_log_sha256: String,
    max_steps: u16,
    steps_per_window: u8,
    window_seconds: u16,
    permit_finalize: bool,
}
#[cfg(feature = "native-durable")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeImportOutcome {
    Staged { observed_chunks: usize, ready: bool },
    Published { revision: u64, sequence: u64 },
}

/// Explicit offline migration only. No listener, no new witness or grant,
/// no write to the original backup, no automatic retry on refusal.
#[cfg(feature = "native-durable")]
pub fn import_checkpointed_native(
    recovery_path: &Path,
    recovery_digest: &str,
    source_path: &Path,
    source_digest: &str,
    finalize: bool,
) -> Result<NativeImportOutcome, &'static str> {
    use crate::native_snapshot::{ImportProgress, NativeSnapshot, NativeWitnessStore};
    use zh_platform::durable::{
        MAX_PAYLOAD_BYTES, SsdbWitnessPublisher, recover_checkpointed_runtime_record,
    };
    let raw = read_expected(source_path, MAX_CONFIG, source_digest)?;
    let plan: InitialNativeImportConfig =
        serde_json::from_slice(&raw).map_err(|_| "invalid native import configuration")?;
    if plan.format != "zh-native-initial-import-v1"
        || plan.recovery_config_sha256 != recovery_digest
        || !(1..=4096).contains(&plan.max_steps)
        || !(1..=4).contains(&plan.steps_per_window)
        || !(61..=120).contains(&plan.window_seconds)
        || (finalize && !plan.permit_finalize)
    {
        return Err("native import plan refused");
    }
    // The source is an authenticated checkpointed backup, not a serving data
    // directory. The exact frame, floor and zero-length append log are pinned.
    let root = &plan.source_backup_directory;
    let snapshot = read_expected(
        &root.join("snapshot"),
        MAX_PAYLOAD_BYTES + 56,
        &plan.snapshot_sha256,
    )?;
    let floor = read_expected(&root.join("floor"), 64, &plan.floor_sha256)?;
    let log = PrivateFile::open_with_empty(&root.join("append.log"), 0, true)?.read(0)?;
    if amf_contracts::sha256_digest(&log) != plan.empty_log_sha256 {
        return Err("native import log digest refused");
    }
    let record = recover_checkpointed_runtime_record(&snapshot, &floor, &log)
        .map_err(|_| "native import checkpoint refused")?;
    drop(snapshot);
    let raw = read_expected(recovery_path, MAX_CONFIG, recovery_digest)?;
    let config: NativeRecoveryConfig =
        serde_json::from_slice(&raw).map_err(|_| "invalid native recovery configuration")?;
    if config.format != "zh-native-durable-v1"
        || config.publisher.is_empty()
        || config.enrollment_generation == 0
        || config.data.connection_file == config.witness.connection_file
    {
        return Err("native import target scope refused");
    }
    let local_public_key: [u8; 32] = hex_decode(&config.local_public_key)
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or("native import local key pin refused")?;
    if local_public_key == [0; 32] {
        return Err("native import local key pin refused");
    }
    let (data, data_pin) = open_recovery_mount(&config.data)?;
    let (witness, witness_pin) = open_recovery_mount(&config.witness)?;
    let native =
        NativeSnapshot::new(data, &data_pin).map_err(|_| "native import target scope refused")?;
    let authority = NativeWitnessStore::new(
        witness,
        &witness_pin,
        config.publisher,
        config.enrollment_generation,
    )
    .map_err(|_| "native import witness scope refused")?;
    let current = authority
        .read_witness()
        .map_err(|_| "native import source authority unavailable")?
        .ok_or("native import source authority missing")?;
    let mut import = native
        .begin_initial_import(&authority, &record, current)
        .map_err(|_| "native import source or target refused")?;
    let mut count = 0;
    let mut ready = false;
    let mut recent = std::collections::VecDeque::<std::time::Instant>::new();
    let window = std::time::Duration::from_secs(u64::from(plan.window_seconds));
    for _ in 0..plan.max_steps {
        loop {
            let now = std::time::Instant::now();
            while recent
                .front()
                .is_some_and(|v| now.duration_since(*v) >= window)
            {
                recent.pop_front();
            }
            if recent.len() < usize::from(plan.steps_per_window) {
                recent.push_back(now);
                break;
            }
            let first = *recent.front().ok_or("native import pacing refused")?;
            std::thread::sleep(window.saturating_sub(now.duration_since(first)));
        }
        match import
            .advance()
            .map_err(|_| "native import step refused; close and explicitly reconcile")?
        {
            ImportProgress::Observed { chunks } | ImportProgress::Staged { chunks } => {
                count = chunks
            }
            ImportProgress::Ready => {
                ready = true;
                count = import.verified_chunks();
                break;
            }
        }
    }
    if ready && finalize {
        let witness = import
            .finish()
            .map_err(|_| "native initial publication refused; do not retry automatically")?;
        Ok(NativeImportOutcome::Published {
            revision: witness.revision,
            sequence: witness.sequence,
        })
    } else {
        Ok(NativeImportOutcome::Staged {
            observed_chunks: count,
            ready,
        })
    }
}

fn write_new_candidate(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    use std::io::Write;
    let parent = path.parent().ok_or("candidate path refused")?;
    let name = path.file_name().ok_or("candidate path refused")?;
    if !parent.is_absolute()
        || fs::canonicalize(parent).ok().as_deref() != Some(parent)
        || !name
            .to_str()
            .is_some_and(|name| name.ends_with(".candidate.json"))
    {
        return Err(
            "candidate must have an absolute owner-private directory and .candidate.json suffix",
        );
    }
    let dir = rustix::fs::open(
        parent,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| "candidate directory unavailable")?;
    let dir = File::from(dir);
    let meta = dir
        .metadata()
        .map_err(|_| "candidate directory unavailable")?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err("candidate directory must be owner-private");
    }
    let file = rustix::fs::openat(
        &dir,
        name,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .map_err(|_| "candidate destination already exists or unavailable")?;
    let mut file = File::from(file);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| dir.sync_all())
        .map_err(|_| "candidate persistence uncertain; do not activate")?;
    Ok(())
}

/// Explicit owner-local staging, not panel authority or service activation.
/// Input files are private and pinned by their exact owner-observed digests.
/// A fresh candidate must pass the same canonical startup preflight before
/// it can be written. No listener, login, grant or workload is created.
pub fn stage_preferences(
    config: &Path,
    fabric: &Path,
    ai: &Path,
    config_digest: &str,
    fabric_digest: &str,
    ai_digest: &str,
    output: &Path,
) -> Result<String, &'static str> {
    let raw_config = read_expected(config, MAX_CONFIG, config_digest)?;
    let raw_fabric = read_expected(fabric, MAX_INTENT, fabric_digest)?;
    let raw_ai = read_expected(ai, MAX_INTENT, ai_digest)?;
    let candidate = candidate_preferences(&raw_config, &raw_fabric, &raw_ai)?;
    // Reuse exactly the actual trusted startup path, without serving.
    drop(prepare_config(decode_config(&candidate)?)?);
    // Never silently stage on top of changed input files.
    read_expected(config, MAX_CONFIG, config_digest)?;
    read_expected(fabric, MAX_INTENT, fabric_digest)?;
    read_expected(ai, MAX_INTENT, ai_digest)?;
    write_new_candidate(output, &candidate)?;
    Ok(amf_contracts::sha256_digest(&candidate))
}
