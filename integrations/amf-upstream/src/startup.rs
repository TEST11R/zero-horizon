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
            || initial.len() == 0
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
    let config = decode_config(&raw)?;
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
        fs::remove_dir(root).unwrap();
    }
}
