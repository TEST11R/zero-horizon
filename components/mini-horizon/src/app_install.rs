//! Manifest-driven application installation into Mini Horizon V2 over ZHIP IPC.
//!
//! Reads the local template descriptors (`app.manifest.toml`,
//! `actions/action-catalog.toml`, `work-modules/module-catalog.toml`),
//! ensures a persistent 0600 Ed25519 app seed exists, signs the enrollment with
//! the runtime's local authority key, enrolls the app, registers its Work
//! Modules and Actions, and optionally issues grants.

use crate::auth::{LocalEd25519Authority, hex_encode, public_from_seed};
use crate::contracts::{ClientId, PublisherId, TenantId};
use crate::ipc::{IpcRequest, IpcResponse, read_frame, write_frame};
use crate::ipc_client::{IpcClient, empty_request};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AppInstallError {
    Io(String),
    Manifest(String),
    Ipc(String),
    Denied(String),
}

impl std::fmt::Display for AppInstallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::Manifest(msg) => write!(f, "manifest error: {msg}"),
            Self::Ipc(msg) => write!(f, "ipc error: {msg}"),
            Self::Denied(msg) => write!(f, "denied: {msg}"),
        }
    }
}

impl std::error::Error for AppInstallError {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppActionSpec {
    pub id: String,
    pub version: String,
    pub capability: String,
    pub operations: Vec<String>,
    pub module: Option<String>,
    pub handler: String,
    pub description: String,
    pub mcp_exposed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppModuleSpec {
    pub id: String,
    pub version: String,
    pub exported_actions: Vec<String>,
    pub required_capabilities: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppPackageManifest {
    pub app_id: String,
    pub app_name: String,
    pub publisher: String,
    pub version: String,
    pub runtime: String,
    pub mcp_enabled: bool,
    pub mcp_expose_actions: bool,
    pub actions: Vec<AppActionSpec>,
    pub modules: Vec<AppModuleSpec>,
}

#[derive(Clone, Debug)]
pub struct InstallConfig {
    pub app_dir: PathBuf,
    pub socket: PathBuf,
    pub seed_file: PathBuf,
    pub apps_dir: PathBuf,
    pub tenant: String,
    pub grant_actions: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallReport {
    pub tenant: String,
    pub app_id: String,
    pub publisher: String,
    pub version: String,
    pub mcp_enabled: bool,
    pub app_seed_file: String,
    pub app_public_key: String,
    pub registered_modules: Vec<String>,
    pub registered_actions: Vec<String>,
    pub granted_actions: Vec<String>,
}

pub fn load_app_package(app_dir: &Path) -> Result<AppPackageManifest, AppInstallError> {
    let manifest_path = app_dir.join("app.manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| AppInstallError::Io(format!("{}: {e}", manifest_path.display())))?;
    let (sections, _) = parse_simple_toml(&manifest_text)?;

    let app_sec = sections
        .get("app")
        .ok_or_else(|| AppInstallError::Manifest("missing [app] section".to_owned()))?;
    let app_id = require_str(app_sec, "id", "app.manifest.toml")?;
    let app_name = get_str(app_sec, "name").unwrap_or_else(|| app_id.clone());
    let publisher = require_str(app_sec, "publisher", "app.manifest.toml")?;
    let version = get_str(app_sec, "version").unwrap_or_else(|| "0.1.0".to_owned());
    let runtime = get_str(app_sec, "runtime").unwrap_or_else(|| "rust".to_owned());

    let mcp_sec = sections.get("mcp");
    let mcp_enabled = mcp_sec
        .and_then(|sec| get_bool(sec, "enabled"))
        .unwrap_or(true);
    let mcp_expose_actions = mcp_sec
        .and_then(|sec| get_bool(sec, "expose_actions"))
        .unwrap_or(true);

    let action_path = app_dir.join("actions").join("action-catalog.toml");
    let actions = if action_path.is_file() {
        let text = fs::read_to_string(&action_path)
            .map_err(|e| AppInstallError::Io(format!("{}: {e}", action_path.display())))?;
        let (_, arrays) = parse_simple_toml(&text)?;
        let mut parsed = Vec::new();
        for item in arrays.get("actions").cloned().unwrap_or_default() {
            let id = require_str(&item, "id", "action-catalog.toml")?;
            let capability = require_str(&item, "capability", "action-catalog.toml")?;
            let operations = get_str_list(&item, "operations");
            let operations = if operations.is_empty() {
                vec!["invoke".to_owned()]
            } else {
                operations
            };
            let module = get_str(&item, "module").filter(|m| !m.is_empty());
            let handler = get_str(&item, "handler").unwrap_or_else(|| "invoke".to_owned());
            let act_version = get_str(&item, "version").unwrap_or_else(|| version.clone());
            let description = get_str(&item, "description").unwrap_or_default();
            let mcp_exposed = get_bool(&item, "mcp_exposed").unwrap_or(true);
            parsed.push(AppActionSpec {
                id,
                version: act_version,
                capability,
                operations,
                module,
                handler,
                description,
                mcp_exposed,
            });
        }
        parsed
    } else {
        Vec::new()
    };

    let module_path = app_dir.join("work-modules").join("module-catalog.toml");
    let modules = if module_path.is_file() {
        let text = fs::read_to_string(&module_path)
            .map_err(|e| AppInstallError::Io(format!("{}: {e}", module_path.display())))?;
        let (_, arrays) = parse_simple_toml(&text)?;
        let mut parsed = Vec::new();
        for item in arrays.get("modules").cloned().unwrap_or_default() {
            let id = require_str(&item, "id", "module-catalog.toml")?;
            let mod_version = get_str(&item, "version").unwrap_or_else(|| version.clone());
            let exported_actions = get_str_list(&item, "exported_actions");
            let required_capabilities = get_str_list(&item, "required_capabilities");
            parsed.push(AppModuleSpec {
                id,
                version: mod_version,
                exported_actions,
                required_capabilities,
            });
        }
        parsed
    } else {
        Vec::new()
    };

    Ok(AppPackageManifest {
        app_id,
        app_name,
        publisher,
        version,
        runtime,
        mcp_enabled,
        mcp_expose_actions,
        actions,
        modules,
    })
}

pub fn load_seed_file(path: &Path) -> Result<[u8; 32], AppInstallError> {
    let bytes = fs::read(path)
        .map_err(|e| AppInstallError::Io(format!("read seed {}: {e}", path.display())))?;
    if bytes.len() != 32 {
        return Err(AppInstallError::Manifest(format!(
            "seed {} must be 32 bytes (got {})",
            path.display(),
            bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

pub fn load_or_create_seed_file(path: &Path) -> Result<[u8; 32], AppInstallError> {
    if path.exists() {
        return load_seed_file(path);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppInstallError::Io(format!("create dir {}: {e}", parent.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut seed = [0u8; 32];
    let mut urandom = fs::File::open("/dev/urandom")
        .map_err(|e| AppInstallError::Io(format!("open /dev/urandom: {e}")))?;
    urandom
        .read_exact(&mut seed)
        .map_err(|e| AppInstallError::Io(format!("read /dev/urandom: {e}")))?;
    fs::write(path, seed)
        .map_err(|e| AppInstallError::Io(format!("write seed {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| AppInstallError::Io(format!("chmod 0600 {}: {e}", path.display())))?;
    }
    Ok(seed)
}

pub fn install_app_over_ipc(config: &InstallConfig) -> Result<InstallReport, AppInstallError> {
    let package = load_app_package(&config.app_dir)?;
    let authority_seed = load_seed_file(&config.seed_file)?;
    let authority = LocalEd25519Authority::from_seed(authority_seed);

    let tenant_id = TenantId::new(&config.tenant)
        .map_err(|_| AppInstallError::Manifest(format!("invalid tenant id: {}", config.tenant)))?;
    let client_id = ClientId::new(&package.app_id)
        .map_err(|_| AppInstallError::Manifest(format!("invalid app id: {}", package.app_id)))?;
    let publisher_id = PublisherId::new(&package.publisher).map_err(|_| {
        AppInstallError::Manifest(format!("invalid publisher id: {}", package.publisher))
    })?;

    let app_seed_path = config.apps_dir.join(format!("{}.seed", package.app_id));
    let app_seed = load_or_create_seed_file(&app_seed_path)?;
    let app_pubkey = public_from_seed(&app_seed);

    let primary_capability = package
        .actions
        .first()
        .map(|a| a.capability.as_str())
        .or_else(|| {
            package
                .modules
                .first()
                .and_then(|m| m.required_capabilities.first().map(String::as_str))
        })
        .unwrap_or("arcum.host.arithmetic");
    let primary_operation = package
        .actions
        .first()
        .and_then(|a| a.operations.first().map(String::as_str))
        .unwrap_or("invoke");

    let effective_mcp_enabled = package.mcp_enabled && package.mcp_expose_actions;
    let enrollment = authority.sign_enrollment(&tenant_id, &client_id, &publisher_id, app_pubkey);

    // Step 1: Enroll app via signed enrollment over ZHIP IPC.
    {
        let mut stream = UnixStream::connect(&config.socket).map_err(|e| {
            AppInstallError::Ipc(format!("connect {}: {e}", config.socket.display()))
        })?;
        let challenge: IpcResponse = serde_json::from_slice(
            &read_frame(&mut stream).map_err(|e| AppInstallError::Ipc(e.to_string()))?,
        )
        .map_err(|e| AppInstallError::Ipc(format!("bad challenge: {e}")))?;
        if !challenge.ok {
            return Err(AppInstallError::Denied(challenge.error));
        }

        let enroll_req = IpcRequest {
            op: "enroll_app".to_owned(),
            tenant: config.tenant.clone(),
            app: package.app_id.clone(),
            publisher: package.publisher.clone(),
            action: String::new(),
            module: String::new(),
            capability: primary_capability.to_owned(),
            operation: primary_operation.to_owned(),
            idempotency_key: 0,
            task_id: 0,
            input: format!("mcp_enabled={effective_mcp_enabled}"),
            signature: hex_encode(&enrollment.signature),
            public_key: hex_encode(&app_pubkey),
            patch: 0,
            digest: String::new(),
            package_signature: String::new(),
            group_id: String::new(),
            member_node_id: String::new(),
            pairing_revision: 0,
            expires_unix_ms: 0,
        };
        let encoded =
            serde_json::to_vec(&enroll_req).map_err(|e| AppInstallError::Ipc(e.to_string()))?;
        write_frame(&mut stream, &encoded).map_err(|e| AppInstallError::Ipc(e.to_string()))?;
        let resp: IpcResponse = serde_json::from_slice(
            &read_frame(&mut stream).map_err(|e| AppInstallError::Ipc(e.to_string()))?,
        )
        .map_err(|e| AppInstallError::Ipc(format!("bad enroll response: {e}")))?;
        if !resp.ok {
            return Err(AppInstallError::Denied(format!(
                "enroll_app failed: {}",
                resp.error
            )));
        }
    }

    // Step 2: Connect as the enrolled app and register declared Work Modules and Actions.
    let mut client = IpcClient::connect(
        &config.socket,
        app_seed,
        &config.tenant,
        &package.app_id,
        &package.publisher,
    )
    .map_err(|e| AppInstallError::Ipc(format!("app handshake failed: {e}")))?;

    let mut registered_modules = Vec::new();
    for module in &package.modules {
        let exported_action = module
            .exported_actions
            .first()
            .cloned()
            .or_else(|| {
                package
                    .actions
                    .iter()
                    .find(|a| a.module.as_deref() == Some(module.id.as_str()))
                    .map(|a| a.id.clone())
            })
            .unwrap_or_else(|| "example.action".to_owned());
        let capability = module
            .required_capabilities
            .first()
            .cloned()
            .unwrap_or_else(|| primary_capability.to_owned());
        let mut hasher = Sha256::new();
        hasher.update(package.app_id.as_bytes());
        hasher.update(b":");
        hasher.update(module.id.as_bytes());
        hasher.update(b":");
        hasher.update(module.version.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let pkg_sig = authority.sign_package(&publisher_id, &digest);

        let mut req = empty_request("register_module");
        req.module = module.id.clone();
        req.action = exported_action;
        req.capability = capability;
        req.patch = parse_patch(&module.version);
        req.digest = hex_encode(&digest);
        req.package_signature = hex_encode(&pkg_sig);
        let resp = client
            .call(req)
            .map_err(|e| AppInstallError::Ipc(format!("register_module {}: {e}", module.id)))?;
        if !resp.ok {
            return Err(AppInstallError::Denied(format!(
                "register_module {} failed: {}",
                module.id, resp.error
            )));
        }
        registered_modules.push(module.id.clone());
    }

    let mut registered_actions = Vec::new();
    let mut granted_actions = Vec::new();
    for action in &package.actions {
        let mut req = empty_request("register_action");
        req.action = action.id.clone();
        req.capability = action.capability.clone();
        req.module = action.module.clone().unwrap_or_default();
        let resp = client
            .call(req)
            .map_err(|e| AppInstallError::Ipc(format!("register_action {}: {e}", action.id)))?;
        if !resp.ok {
            return Err(AppInstallError::Denied(format!(
                "register_action {} failed: {}",
                action.id, resp.error
            )));
        }
        registered_actions.push(action.id.clone());

        if config.grant_actions {
            let op = action
                .operations
                .first()
                .map(String::as_str)
                .unwrap_or(primary_operation);
            let mut grant_req = empty_request("issue_grant");
            grant_req.action = action.id.clone();
            grant_req.capability = action.capability.clone();
            grant_req.operation = op.to_owned();
            grant_req.module = action.module.clone().unwrap_or_default();
            let resp = client
                .call(grant_req)
                .map_err(|e| AppInstallError::Ipc(format!("issue_grant {}: {e}", action.id)))?;
            if !resp.ok {
                return Err(AppInstallError::Denied(format!(
                    "issue_grant {} failed: {}",
                    action.id, resp.error
                )));
            }
            granted_actions.push(action.id.clone());
        }
    }

    Ok(InstallReport {
        tenant: config.tenant.clone(),
        app_id: package.app_id,
        publisher: package.publisher,
        version: package.version,
        mcp_enabled: effective_mcp_enabled,
        app_seed_file: app_seed_path.display().to_string(),
        app_public_key: hex_encode(&app_pubkey),
        registered_modules,
        registered_actions,
        granted_actions,
    })
}

fn parse_patch(version: &str) -> u32 {
    version
        .split('.')
        .nth(2)
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
enum TomlVal {
    Str(String),
    Bool(bool),
    List(Vec<String>),
}

type TomlTable = BTreeMap<String, TomlVal>;
type ParsedToml = (
    BTreeMap<String, TomlTable>,
    BTreeMap<String, Vec<TomlTable>>,
);

fn parse_simple_toml(input: &str) -> Result<ParsedToml, AppInstallError> {
    let mut sections: BTreeMap<String, TomlTable> = BTreeMap::new();
    let mut arrays: BTreeMap<String, Vec<TomlTable>> = BTreeMap::new();
    let mut current_section: Option<String> = None;
    let mut current_array: Option<String> = None;

    for raw_line in input.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            let name = line[2..line.len() - 2].trim().to_owned();
            arrays
                .entry(name.clone())
                .or_default()
                .push(BTreeMap::new());
            current_array = Some(name);
            current_section = None;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_owned();
            sections.entry(name.clone()).or_default();
            current_section = Some(name);
            current_array = None;
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key_raw.trim().to_owned();
        let val = parse_toml_value(val_raw.trim())?;
        if let Some(arr_name) = &current_array {
            if let Some(last) = arrays.get_mut(arr_name).and_then(|v| v.last_mut()) {
                last.insert(key, val);
            }
        } else if let Some(sec_name) = &current_section {
            if let Some(sec) = sections.get_mut(sec_name) {
                sec.insert(key, val);
            }
        }
    }
    Ok((sections, arrays))
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_value(raw: &str) -> Result<TomlVal, AppInstallError> {
    if raw == "true" {
        return Ok(TomlVal::Bool(true));
    }
    if raw == "false" {
        return Ok(TomlVal::Bool(false));
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        let parsed: String = serde_json::from_str(raw)
            .map_err(|e| AppInstallError::Manifest(format!("invalid string {raw}: {e}")))?;
        return Ok(TomlVal::Str(parsed));
    }
    if raw.starts_with('[') && raw.ends_with(']') {
        let inner = raw[1..raw.len() - 1].trim();
        if inner.is_empty() {
            return Ok(TomlVal::List(Vec::new()));
        }
        let parsed: Vec<String> = serde_json::from_str(raw)
            .map_err(|e| AppInstallError::Manifest(format!("invalid list {raw}: {e}")))?;
        return Ok(TomlVal::List(parsed));
    }
    Ok(TomlVal::Str(raw.to_owned()))
}

fn get_str(table: &TomlTable, key: &str) -> Option<String> {
    match table.get(key) {
        Some(TomlVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn require_str(table: &TomlTable, key: &str, file: &str) -> Result<String, AppInstallError> {
    get_str(table, key)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppInstallError::Manifest(format!("missing '{key}' in {file}")))
}

fn get_bool(table: &TomlTable, key: &str) -> Option<bool> {
    match table.get(key) {
        Some(TomlVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn get_str_list(table: &TomlTable, key: &str) -> Vec<String> {
    match table.get(key) {
        Some(TomlVal::List(items)) => items.clone(),
        _ => Vec::new(),
    }
}
