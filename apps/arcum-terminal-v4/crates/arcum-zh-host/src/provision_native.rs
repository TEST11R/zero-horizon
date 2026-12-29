//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Canonical native recovery admission. Never invokes the local provisioning
//! implementation, generates keys, writes configurations or opens a listener.
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use std::{env, path::Path};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const NATIVE_BUILD: bool = true;
use zh_terminal_native::{
    open_ordinary_recovery, owner_private_pinned, Current, OrdinaryRecoveryWitness,
};

/// Native recovery intentionally requires every exact existing identity;
/// the legacy local default cannot invent a missing host binding.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIds {
    pub ship: Uuid,
    pub master: Uuid,
    pub membership: Uuid,
    pub visibility_grant: Uuid,
    pub reason: Uuid,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub connector: Uuid,
    pub generation: u64,
    pub host_identity: [u8; 32],
    pub issuer: Uuid,
    pub files_read_tool: Uuid,
    pub files_write_tool: Uuid,
    pub terminal_tool: Uuid,
    pub files_read_grant: Uuid,
    pub files_write_grant: Uuid,
    pub terminal_grant: Uuid,
    pub platform: Uuid,
    pub operator: Uuid,
    pub admin_grant: Uuid,
}
impl HostIds {
    fn validate(&self) -> Result<(), String> {
        if self.generation == 0
            || self.resource_revision == 0
            || self.host_identity == [0; 32]
            || [
                self.ship,
                self.master,
                self.membership,
                self.visibility_grant,
                self.reason,
                self.resource,
                self.connector,
                self.issuer,
                self.files_read_tool,
                self.files_write_tool,
                self.terminal_tool,
                self.files_read_grant,
                self.files_write_grant,
                self.terminal_grant,
                self.platform,
                self.operator,
                self.admin_grant,
            ]
            .iter()
            .any(Uuid::is_nil)
        {
            return Err("native Terminal identity refused".into());
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct HostKeys {
    pub device: SigningKey,
    pub issuer: SigningKey,
    pub dispatch: SigningKey,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyPins {
    device: [u8; 32],
    issuer: [u8; 32],
    dispatch: [u8; 32],
    admin: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    format: String,
    current: Current,
    ordinary: OrdinaryRecoveryWitness,
    keys: KeyPins,
    #[serde(default)]
    migration: Option<zh_terminal_native::migration::report::Audit>,
}
fn read_plan() -> Result<Plan, String> {
    let path = env::var("ZH_T4_NATIVE_RECOVERY_CONFIG")
        .map_err(|_| "native Terminal recovery config required")?;
    let sha = env::var("ZH_T4_NATIVE_RECOVERY_SHA256")
        .map_err(|_| "independent native Terminal config digest required")?;
    let pin: [u8; 32] = hex::decode(sha)
        .map_err(|_| "native Terminal config digest refused")?
        .try_into()
        .map_err(|_| "native Terminal config digest refused")?;
    if pin == [0; 32] {
        return Err("native Terminal config digest refused".into());
    }
    let bytes = owner_private_pinned(Path::new(&path), pin, 262144)
        .map_err(|_| "native Terminal config refused")?;
    let plan: Plan =
        serde_json::from_slice(&bytes).map_err(|_| "native Terminal config refused")?;
    if plan.format != "zh-terminal-native-recovery-v1" {
        return Err("native Terminal config format refused".into());
    }
    Ok(plan)
}
fn key(state: &Path, name: &str, pin: [u8; 32]) -> Result<SigningKey, String> {
    let raw = Zeroizing::new(
        owner_private_pinned(&state.join(name), pin, 32)
            .map_err(|_| "existing native Terminal signing key refused")?,
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    if raw.len() != 32 || raw.iter().all(|b| *b == 0) {
        return Err("existing native Terminal signing key refused".into());
    }
    seed.copy_from_slice(&raw);
    Ok(SigningKey::from_bytes(&seed))
}
fn keys(state: &Path, pins: &KeyPins) -> Result<HostKeys, String> {
    // Admin's existing key is also independently pinned even though the
    // common host passes only device, issuer and dispatch into workloads.
    let _admin = key(state, "admin.seed", pins.admin)?;
    Ok(HostKeys {
        device: key(state, "device.seed", pins.device)?,
        issuer: key(state, "issuer.seed", pins.issuer)?,
        dispatch: key(state, "dispatch.seed", pins.dispatch)?,
    })
}
pub fn load_keys(state: &Path) -> Result<HostKeys, String> {
    let plan = read_plan()?;
    keys(state, &plan.keys)
}
/// Opens only the exact current ordinary placements. There is no mutation,
/// no locally provisioned fallback, and no authority to serve or release a
/// critical credential from this result.
pub fn preflight(state: &Path) -> Result<HostIds, String> {
    let plan = read_plan()?;
    let raw = owner_private_pinned(&state.join("ids.json"), plan.current.ids, 262144)
        .map_err(|_| "native Terminal identity refused")?;
    let ids: HostIds =
        serde_json::from_slice(&raw).map_err(|_| "native Terminal identity refused")?;
    ids.validate()?;
    if ids.generation != plan.current.generation {
        return Err("native Terminal identity generation refused".into());
    }
    let _keys = keys(state, &plan.keys)?;
    let ordinary = open_ordinary_recovery(state, &plan.current, &plan.ordinary, || {
        *Uuid::new_v4().as_bytes()
    })
    .map_err(|_| "native Terminal ordinary recovery refused")?;
    if let Some(audit) = &plan.migration {
        if env::var("ZH_T4_STORE_MODE").as_deref() != Ok("native-preflight") {
            return Err("migration evidence is preflight-only".into());
        }
        let digest = env::var("ZH_T4_NATIVE_RECOVERY_SHA256").map_err(|_| "missing plan pin")?;
        let report = audit
            .inspect(state, &plan.current, &plan.ordinary, &ordinary, || {
                *Uuid::new_v4().as_bytes()
            })
            .map_err(|_| "migration proof refused: check freshness, complete coverage, source pins and native read authority")?;
        // Reopen the exact independently pinned plan before disclosing metadata.
        read_plan()?;
        audit.check_time().map_err(|_| "expired migration proof")?;
        println!("{}", serde_json::json!({
            "format":"zh-terminal-migration-report-v1",
            "provenance":"operator-pinned recovery plan, independent signature not assessed",
            "plan_sha256":digest, "activation_authorized":false,
            "vault":"closed", "ordinary":&report
        }));
        if !report.all_exact {
            return Err("migration incomplete: inspect ordinary table outcomes; do not activate".into());
        }
    }
    Ok(ids)
}
/// Full serving is intentionally not admitted by ordinary recovery alone.
/// Until the canonical independent GUARDIAN critical release path is
/// qualified, the native host cannot substitute its historic local vault.
pub fn provision(
    state: &Path,
    _user_origin: &str,
    _admin_origin: &str,
    _user_bind: &str,
    _admin_bind: &str,
) -> Result<HostIds, String> {
    let _ = preflight(state)?;
    Err("native Terminal ordinary recovery verified; critical Vault authority not qualified; no listener opened".into())
}
