//! Idempotent local provisioning for a fresh Zero Horizon VPS.

use arcum_domain::{
    administration::{Action, Grant as AdminGrant, Module},
    common_authority::{Issuer, Target},
    enrollment::InstallClaim,
    execution_authority::{Capability, Mode},
    inventory::ResourceType,
    typed_read::{OperationKind, ReadTool},
};
use arcum_store::{
    commercial::initialize_empty_lab_rack,
    mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    ship_authority::{
        access::{GrantManager, GrantRequest, ShipAccessStore},
        bootstrap::{initialize_empty_ship_lab, Bootstrap},
        enrollment::ShipEnrollmentStore,
        operating_policy::ShipPolicyStore,
        runtime_registry::{RegistryGrant, RuntimeBinding, ShipRuntimeRegistry},
        ShipAuthorityReader,
    },
};
use ed25519_dalek::{Signer, SigningKey};
use libssdb::client::{Endpoint, provision_local};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

// Historic local-only installations retain their original binding until an
// authorized re-enrollment, never silently migrate an existing grant.
fn legacy_host_identity() -> [u8; 32] {
    [0x5a; 32]
}

fn local_host_identity(
    ship: Uuid,
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    device_key: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"zh-local-host-identity-v1");
    hash.update(ship.as_bytes());
    hash.update(resource.as_bytes());
    hash.update(connector.as_bytes());
    hash.update(generation.to_be_bytes());
    hash.update(device_key);
    hash.finalize().into()
}

const HOST_FACTS_GRANT: Uuid = Uuid::from_u128(0x5555_5555_5555_4555_8555_5555_5555_5555);

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    #[serde(default = "legacy_host_identity")]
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

#[derive(Clone)]
pub struct HostKeys {
    pub device: SigningKey,
    pub issuer: SigningKey,
    pub dispatch: SigningKey,
    pub admin: SigningKey,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1)
}

fn chmod_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        chmod_dir(parent)?;
    }
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

fn ensure_observation_master(path: &Path, master: Uuid) -> Result<(), String> {
    let mut value: serde_json::Value =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if value.get("observation_master").and_then(|v| v.as_str()) == Some(&master.to_string()) {
        return Ok(());
    }
    value["observation_master"] = serde_json::json!(master);
    write_private(path, value.to_string().as_bytes()).map_err(|e| e.to_string())
}

fn load_or_create_key(path: &Path) -> std::io::Result<SigningKey> {
    if path.exists() {
        let raw = fs::read(path)?;
        if raw.len() != 32 {
            return Err(std::io::Error::other("invalid key length"));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(SigningKey::from_bytes(&seed));
    }
    let key = arcum_domain::generate_connector_key();
    write_private(path, &key.to_bytes())?;
    Ok(key)
}

fn route_for(connection: &Path, tenant: Uuid, purpose: Purpose) -> Result<RackRoute, String> {
    let endpoint = Endpoint::read(connection).map_err(|e| e.to_string())?;
    Ok(RackRoute {
        scope: ScopeKey {
            tenant,
            purpose,
            policy_revision: 1,
        },
        visibility: Visibility::Private,
        protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(&endpoint),
    })
}

fn issue_session(path: &Path, user: Uuid, ship: Uuid, token_path: &Path) -> Result<String, String> {
    let mut raw = [0u8; 32];
    getrandom(&mut raw)?;
    if raw == [0; 32] {
        raw[0] = 1;
    }
    let token = hex::encode(raw);
    write_private(token_path, format!("{token}\n").as_bytes()).map_err(|e| e.to_string())?;
    let hash = Sha256::digest(raw);
    let sessions = serde_json::json!({
        "sessions": [{
            "user": user,
            "ship": ship,
            "hash": hash.to_vec(),
            "expires": now() + 30 * 86400,
            "active": true
        }]
    });
    write_private(path, sessions.to_string().as_bytes()).map_err(|e| e.to_string())?;
    Ok(token)
}

fn issue_admin_session(
    path: &Path,
    operator: Uuid,
    grant: Uuid,
    token_path: &Path,
) -> Result<String, String> {
    let mut raw = [0u8; 32];
    getrandom(&mut raw)?;
    if raw == [0; 32] {
        raw[0] = 1;
    }
    let token = hex::encode(raw);
    write_private(token_path, format!("{token}\n").as_bytes()).map_err(|e| e.to_string())?;
    let hash = Sha256::digest(raw);
    let sessions = serde_json::json!({
        "sessions": [{
            "operator": operator,
            "hash": hash.to_vec(),
            "expires": now() + 30 * 86400,
            "active": true,
            "grants": [grant]
        }]
    });
    write_private(path, sessions.to_string().as_bytes()).map_err(|e| e.to_string())?;
    Ok(token)
}

fn getrandom(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| e.to_string())
}

pub fn catalog(ids: &HostIds, keys: &HostKeys) -> serde_json::Value {
    let server = ResourceType {
        id: "server".into(),
        version: 1,
    };
    let adapter = Uuid::from_u128(0x1111_1111_1111_4111_8111_1111_1111_1111);
    serde_json::json!({
        "types": [server],
        "relations": [],
        "tools": [
            ReadTool { id: ids.files_read_tool, resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::DirectoryList, active: true },
            ReadTool { id: Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2221), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileRead, active: true },
            ReadTool { id: Uuid::from_u128(0x2222_2222_2222_4222_8222_2222_2222_2222), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileStat, active: true },
            ReadTool { id: ids.files_write_tool, resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileCreate, active: true },
            ReadTool { id: Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3331), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::DirectoryCreate, active: true },
            ReadTool { id: Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3332), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileMove, active: true },
            ReadTool { id: Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3333), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileReplace, active: true },
            ReadTool { id: Uuid::from_u128(0x3333_3333_3333_4333_8333_3333_3333_3334), resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::FileRemove, active: true },
            ReadTool { id: ids.terminal_tool, resource_type: server.clone(), version: 1, adapter, adapter_version: 1, kind: OperationKind::TerminalOpen, active: true },
            ReadTool { id: Uuid::from_u128(0x4444_4444_4444_4444_8444_4444_4444_4444), resource_type: server, version: 1, adapter, adapter_version: 1, kind: OperationKind::HostFacts, active: true },
        ],
        "issuers": [Issuer {
            id: ids.issuer,
            ship: ids.ship,
            generation: 1,
            public_key: keys.issuer.verifying_key().to_bytes(),
            expires: now() + 30 * 86400,
            active: true,
        }],
    })
}

pub fn provision(state: &Path, user_origin: &str, admin_origin: &str, user_bind: &str, admin_bind: &str) -> Result<HostIds, String> {
    chmod_dir(state).map_err(|e| e.to_string())?;
    let ids_path = state.join("ids.json");
    if ids_path.exists() && state.join("bridge.json").exists() {
        let ids: HostIds = serde_json::from_slice(&fs::read(&ids_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        // New-format state must have a consistent persisted local identity.
        // Legacy absence remains readable; never invent a new binding on reopen.
        let identity_path = state.join("host-identity");
        match fs::read(identity_path) {
            Ok(saved) if saved.as_slice() == ids.host_identity => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && ids.host_identity == legacy_host_identity() => {}

            _ => return Err("local host identity missing or mismatched".into()),
        }
        ensure_observation_master(&state.join("bridge.json"), ids.master)?;
        migrate_local_admin_directory(state, &ids)?;
        return Ok(ids);
    }

    let keys = HostKeys {
        device: load_or_create_key(&state.join("device.seed")).map_err(|e| e.to_string())?,
        issuer: load_or_create_key(&state.join("issuer.seed")).map_err(|e| e.to_string())?,
        dispatch: load_or_create_key(&state.join("dispatch.seed")).map_err(|e| e.to_string())?,
        admin: load_or_create_key(&state.join("admin.seed")).map_err(|e| e.to_string())?,
    };

    let mut ids = HostIds {
        ship: Uuid::new_v4(),
        master: Uuid::new_v4(),
        membership: Uuid::new_v4(),
        visibility_grant: Uuid::new_v4(),
        reason: Uuid::new_v4(),
        resource: Uuid::nil(),
        resource_revision: 1,
        connector: Uuid::nil(),
        generation: 0,
        host_identity: [0; 32],
        issuer: Uuid::new_v4(),
        files_read_tool: Uuid::new_v4(),
        files_write_tool: Uuid::new_v4(),
        terminal_tool: Uuid::new_v4(),
        files_read_grant: Uuid::new_v4(),
        files_write_grant: Uuid::new_v4(),
        terminal_grant: Uuid::new_v4(),
        platform: Uuid::new_v4(),
        operator: Uuid::new_v4(),
        admin_grant: Uuid::new_v4(),
    };

    let ship_conn = provision_local(
        &state.join("db-ship"),
        "ship",
        &[("ship-memberships", 6)],
    )
    .map_err(|e| e.to_string())?;
    let commercial_conn = provision_local(
        &state.join("db-commercial"),
        "commercial",
        &[("commercial-v1", 6)],
    )
    .map_err(|e| e.to_string())?;
    let admin_conn = provision_local(
        &state.join("db-admin"),
        "admin",
        &[("commercial-v1", 6)],
    )
    .map_err(|e| e.to_string())?;

    let ship_route = route_for(&ship_conn, ids.ship, Purpose::TenantAuthority)?;
    let registry = RouteRegistry::validate(vec![ship_route]).map_err(|e| format!("{e:?}"))?;
    initialize_empty_ship_lab(
        &registry,
        ship_route.scope,
        &ship_conn,
        Bootstrap {
            master: ids.master,
            membership: ids.membership,
            visibility_grant: ids.visibility_grant,
            reason: ids.reason,
            now: now(),
            visibility_expires: now() + 30 * 86400,
        },
        true,
    )
    .map_err(|e| format!("ship bootstrap: {e:?}"))?;

    let commercial_route = route_for(&commercial_conn, ids.ship, Purpose::ShipCommercial)?;
    let commercial_registry =
        RouteRegistry::validate_commercial_lab(vec![commercial_route]).map_err(|e| format!("{e:?}"))?;
    initialize_empty_lab_rack(&commercial_registry, commercial_route.scope, &commercial_conn, true)
        .map_err(|e| format!("commercial bootstrap: {e:?}"))?;

    let ctx = ShipAuthorityReader::open(&registry, ship_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?
        .memberships(ship_route.scope)
        .map_err(|e| format!("{e:?}"))?
        .select(ids.master)
        .map_err(|_| "master membership missing".to_string())?;

    let policy = ShipPolicyStore::open(&registry, ship_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?;
    let fence = policy.load(&ctx).map_err(|e| format!("{e:?}"))?.1;
    let ready = policy
        .set_mode(&ctx, fence, Uuid::new_v4(), Mode::Ready, Uuid::new_v4(), true, now())
        .map_err(|e| format!("ready mode: {e:?}"))?;
    let mut live_route = ship_route;
    live_route.scope = ready.scope;
    let live_registry = RouteRegistry::validate(vec![live_route]).map_err(|e| format!("{e:?}"))?;
    let ctx = ShipAuthorityReader::open(&live_registry, live_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?
        .memberships(live_route.scope)
        .map_err(|e| format!("{e:?}"))?
        .select(ids.master)
        .map_err(|_| "master membership missing after READY".to_string())?;

    let enrollment = ShipEnrollmentStore::open(&live_registry, live_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?;
    let token = enrollment
        .issue_install(&ctx, None, true, true, now() + 30 * 86400, now())
        .map_err(|e| format!("install token: {e:?}"))?;
    let mut claim = InstallClaim {
        token,
        name: "zero-horizon-local".into(),
        existing_resource: None,
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: keys.device.verifying_key().to_bytes(),
        signature: Vec::new(),
    };
    claim.signature = arcum_domain::sign_connector(
        &keys.device,
        &claim.signing_bytes().ok_or("claim signing bytes")?,
    )
    .to_vec();
    let receipt = enrollment
        .redeem_install(claim, now())
        .map_err(|e| format!("redeem install: {e:?}"))?;
    ids.resource = receipt.resource;
    ids.connector = receipt.receipt.connector;
    ids.generation = receipt.receipt.generation;

    let runtime = ShipRuntimeRegistry::open(&live_registry, live_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?;
    let catalog_value = catalog(&ids, &keys);
    let types: Vec<ResourceType> = serde_json::from_value(catalog_value["types"].clone()).unwrap();
    let tools: Vec<ReadTool> = serde_json::from_value(catalog_value["tools"].clone()).unwrap();
    let issuers: Vec<Issuer> = serde_json::from_value(catalog_value["issuers"].clone()).unwrap();
    let type_set = types.iter().cloned().collect();
    let relations = Default::default();
    let cat = arcum_store::ship_authority::runtime_registry::Catalog {
        types: &type_set,
        relations: &relations,
        tools: &tools,
        issuers: &issuers,
    };
    let (inventory, fence) = runtime
        .inventory_snapshot(&ctx, &cat)
        .map_err(|e| format!("{e:?}"))?;
    let resource = inventory
        .into_iter()
        .find(|r| r.record.id == ids.resource)
        .ok_or("enrolled resource missing")?
        .record;
    ids.resource_revision = resource.revision;
    ids.host_identity = local_host_identity(
        ids.ship,
        ids.resource,
        ids.connector,
        ids.generation,
        keys.device.verifying_key().to_bytes(),
    );
    let host_identity = ids.host_identity;
    let registry_grant = RegistryGrant {
        id: Uuid::new_v4(),
        ship: ids.ship,
        membership: ctx.membership_id(),
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(ids.resource),
        revision: 1,
        expires: now() + 30 * 86400,
        active: true,
    };
    runtime
        .put_binding(
            &ctx,
            fence,
            &registry_grant,
            &cat,
            Uuid::new_v4(),
            RuntimeBinding {
                id: Uuid::new_v4(),
                ship: ids.ship,
                resource: ids.resource,
                revision: 1,
                resource_revision: resource.revision,
                connector: ids.connector,
                generation: ids.generation,
                host_identity,
                issuer: issuers[0].clone(),
                active: true,
                policies: vec![
                    policy_for(ids.ship, ids.resource, Capability::FilesRead, ctx.policy_revision()),
                    policy_for(ids.ship, ids.resource, Capability::FilesWrite, ctx.policy_revision()),
                    policy_for(ids.ship, ids.resource, Capability::TerminalOpen, ctx.policy_revision()),
                    policy_for(ids.ship, ids.resource, Capability::InventoryRead, ctx.policy_revision()),
                ],
            },
            None,
            now(),
        )
        .map_err(|e| format!("binding: {e:?}"))?;

    let access = ShipAccessStore::open(&live_registry, live_route.scope, &ship_conn)
        .map_err(|e| format!("{e:?}"))?;
    for (grant_id, capability) in [
        (ids.files_read_grant, Capability::FilesRead),
        (ids.files_write_grant, Capability::FilesWrite),
        (ids.terminal_grant, Capability::TerminalOpen),
        (HOST_FACTS_GRANT, Capability::InventoryRead),
    ] {
        let manager = GrantManager {
            id: Uuid::new_v4(),
            ship: ids.ship,
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
            revision: 1,
            target: Target::Ship,
            capabilities: vec![capability],
            expires: now() + 30 * 86400,
            active: true,
        };
        access
            .issue_member_grant(
                &ctx,
                access.authority_fence(&ctx).map_err(|e| format!("{e:?}"))?,
                &manager,
                &[resource.clone()],
                Uuid::new_v4(),
                GrantRequest {
                    id: grant_id,
                    user: ids.master,
                    target: Target::Resource(ids.resource),
                    capability,
                    expires: now() + 29 * 86400,
                },
                now(),
            )
            .map_err(|e| format!("grant {capability:?}: {e:?}"))?;
    }

    let sessions = state.join("auth/sessions.json");
    chmod_dir(&state.join("auth")).map_err(|e| e.to_string())?;
    issue_session(&sessions, ids.master, ids.ship, &state.join("user.token"))?;

    let bridge = serde_json::json!({
        "bind": user_bind,
        "https_origin": user_origin,
        "route": live_route,
        "connection": ship_conn,
        "sessions": sessions,
        "types": catalog_value["types"],
        "relations": catalog_value["relations"],
        "tools": catalog_value["tools"],
        "issuers": catalog_value["issuers"],
        "observation_master": ids.master,
    });
    write_private(&state.join("bridge.json"), bridge.to_string().as_bytes()).map_err(|e| e.to_string())?;

    let admin_route = route_for(&admin_conn, ids.platform, Purpose::Platform)?;
    let admin_registry =
        RouteRegistry::validate_admin_lab(vec![admin_route]).map_err(|e| format!("{e:?}"))?;
    initialize_empty_lab_rack(&admin_registry, admin_route.scope, &admin_conn, true)
        .map_err(|e| format!("admin bootstrap: {e:?}"))?;
    let admin_grant = AdminGrant {
        id: ids.admin_grant,
        operator: ids.operator,
        platform: ids.platform,
        module: Module::ShipManager,
        action: Action::Read,
        // Ship Manager reads directory metadata for this exact Ship.
        subject: ids.ship,
        object: ids.ship,
        revision: 1,
        policy_revision: 1,
        expires: now() + 30 * 86400,
        active: true,
    };
    let admin_read_grant = admin_grant.clone();
    let signature = keys.admin.sign(&admin_grant.signing_bytes()).to_bytes();
    let admin_auth = arcum_store::commercial::administration::AdminAuthority::open(
        &admin_registry,
        admin_route.scope,
        &admin_conn,
        keys.admin.verifying_key().to_bytes(),
    )
    .map_err(|e| format!("admin authority: {e:?}"))?;
    admin_auth
        .install_grant(admin_grant, signature, now())
        .map_err(|e| format!("admin grant: {e:?}"))?;
    // The local Ship and its signed connector enrollment were created above.
    record_local_admin_directory(&admin_auth, &keys.admin, &admin_read_grant, now())?;
    let admin_sessions = state.join("auth/admin-sessions.json");
    issue_admin_session(
        &admin_sessions,
        ids.operator,
        ids.admin_grant,
        &state.join("admin.token"),
    )?;
    let admin = serde_json::json!({
        "bind": admin_bind,
        "https_origin": admin_origin,
        "authority": { "route": admin_route, "connection": admin_conn },
        "issuer": keys.admin.verifying_key().to_bytes(),
        "sessions": admin_sessions,
        "sources": []
    });
    write_private(&state.join("admin.json"), admin.to_string().as_bytes()).map_err(|e| e.to_string())?;
    write_private(&state.join("host-identity"), &ids.host_identity).map_err(|e| e.to_string())?;
    write_private(&ids_path, serde_json::to_vec_pretty(&ids).unwrap().as_slice())
        .map_err(|e| e.to_string())?;
    Ok(ids)
}

type LocalAdminAuthority = arcum_store::commercial::administration::AdminAuthority;

fn store_admin_grant(
    auth: &LocalAdminAuthority,
    key: &SigningKey,
    grant: &AdminGrant,
    n: u64,
) -> Result<(), String> {
    auth.install_grant(grant.clone(), key.sign(&grant.signing_bytes()).to_bytes(), n)
        .map_err(|e| format!("admin grant: {e:?}"))
}

fn revoke_admin_grant(
    auth: &LocalAdminAuthority,
    key: &SigningKey,
    grant: &AdminGrant,
    n: u64,
) -> Result<(), String> {
    let mut revoked = grant.clone();
    revoked.revision = revoked.revision.checked_add(1).ok_or("admin grant revision overflow")?;
    revoked.active = false;
    store_admin_grant(auth, key, &revoked, n)
}

// Offline provisioning records only directory metadata for the locally enrolled
// Ship. The temporary recording grant is never attached to a browser session.
fn record_local_admin_directory(
    auth: &LocalAdminAuthority,
    key: &SigningKey,
    read: &AdminGrant,
    n: u64,
) -> Result<(), String> {
    let mut record = read.clone();
    record.id = Uuid::new_v4();
    record.action = Action::Record;
    record.subject = read.subject;
    record.object = read.subject;
    record.revision = 1;
    record.active = true;
    store_admin_grant(auth, key, &record, n)?;
    let result = auth
        .authorize(record.operator, record.id, n)
        .and_then(|permit| {
            auth.directory(
                &permit,
                arcum_store::commercial::administration::ShipDirectory {
                    ship: read.subject,
                    active: true,
                    provider: false,
                    revision: 1,
                    verified_at: n,
                },
                true,
                n,
            )
        })
        .map_err(|e| format!("admin directory: {e:?}"));
    let revoked = revoke_admin_grant(auth, key, &record, n);
    result?;
    revoked
}

fn migrated_admin_grant_id(original: Uuid) -> Uuid {
    let mut hash = Sha256::new();
    hash.update(b"zh-local-admin-ship-directory-v1\0");
    hash.update(original.as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Uuid::from_bytes(bytes)
}

fn read_admin_json(path: &Path) -> Result<serde_json::Value, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err("admin migration requires regular state files".into());
    }
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

fn replace_admin_sessions(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_file_name(format!(".admin-sessions-{}.tmp", Uuid::new_v4()));
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(value.to_string().as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Some(parent) = path.parent() {
            fs::File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| e.to_string())
}

// Upgrade only the exact legacy grant issued by earlier local provisioning.
// Signed grants cannot change object in place. Preserve expiry and never
// restore revoked, expired, inactive, or removed operator access.
fn migrate_local_admin_directory(state: &Path, ids: &HostIds) -> Result<(), String> {
    let admin_path = state.join("admin.json");
    match fs::symlink_metadata(&admin_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    let admin = read_admin_json(&admin_path)?;
    let route: RackRoute = serde_json::from_value(admin["authority"]["route"].clone())
        .map_err(|e| e.to_string())?;
    let connection = admin["authority"]["connection"]
        .as_str()
        .ok_or("admin connection missing")?;
    let issuer: [u8; 32] =
        serde_json::from_value(admin["issuer"].clone()).map_err(|e| e.to_string())?;
    if route.scope.tenant != ids.platform || route.scope.purpose != Purpose::Platform {
        return Err("admin migration authority mismatch".into());
    }
    let registry = RouteRegistry::validate_admin_lab(vec![route])
        .map_err(|e| format!("admin migration route: {e:?}"))?;
    let auth = LocalAdminAuthority::open(&registry, route.scope, Path::new(connection), issuer)
        .map_err(|e| format!("admin migration authority: {e:?}"))?;
    let n = now();
    let Some(old) = auth
        .stored_grant(ids.admin_grant)
        .map_err(|e| format!("admin migration grant: {e:?}"))?
    else {
        return Ok(());
    };
    if !old.active
        || n >= old.expires
        || old.operator != ids.operator
        || old.platform != ids.platform
        || old.module != Module::ShipManager
        || old.action != Action::Read
        || old.subject != ids.ship
        || old.object != ids.resource
        || old.revision != 1
        || old.policy_revision != route.scope.policy_revision
    {
        return Ok(());
    }

    let raw = fs::read(state.join("admin.seed")).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = raw.try_into().map_err(|_| "invalid admin key length")?;
    let key = SigningKey::from_bytes(&seed);
    if key.verifying_key().to_bytes() != issuer {
        return Err("admin migration issuer mismatch".into());
    }

    let mut replacement = old.clone();
    replacement.id = migrated_admin_grant_id(old.id);
    replacement.object = ids.ship;
    let existing = auth
        .stored_grant(replacement.id)
        .map_err(|e| format!("admin migration grant: {e:?}"))?;
    if let Some(g) = &existing {
        if g != &replacement {
            // A revoked or otherwise changed replacement is never reissued.
            return Ok(());
        }
    }

    let sessions_path = Path::new(
        admin["sessions"]
            .as_str()
            .ok_or("admin sessions path missing")?,
    );
    let mut sessions = read_admin_json(sessions_path)?;
    let list = sessions["sessions"]
        .as_array_mut()
        .ok_or("admin sessions missing")?;
    let old_id = serde_json::json!(old.id);
    let new_id = serde_json::json!(replacement.id);
    let mut changed = false;
    let mut eligible = false;
    for session in list {
        if session["operator"] != serde_json::json!(ids.operator)
            || session["active"] != serde_json::json!(true)
            || session["expires"].as_u64().is_none_or(|e| e <= n)
        {
            continue;
        }
        let grants = session["grants"]
            .as_array_mut()
            .ok_or("admin session grants missing")?;
        if grants.contains(&old_id) {
            eligible = true;
            changed = true;
            if grants.contains(&new_id) {
                grants.retain(|g| g != &old_id);
            } else {
                for g in grants.iter_mut() {
                    if *g == old_id {
                        *g = new_id.clone();
                    }
                }
            }
        } else if grants.contains(&new_id) {
            // Resume an interrupted migration after the session was updated.
            eligible = true;
        }
    }
    if !eligible {
        return Ok(());
    }

    let bridge = read_admin_json(&state.join("bridge.json"))?;
    let ship_route: RackRoute =
        serde_json::from_value(bridge["route"].clone()).map_err(|e| e.to_string())?;
    if ship_route.scope.tenant != ids.ship
        || ship_route.scope.purpose != Purpose::TenantAuthority
    {
        return Err("admin migration ship mismatch".into());
    }
    let ship_connection = bridge["connection"]
        .as_str()
        .ok_or("ship connection missing")?;
    let ship_registry = RouteRegistry::validate(vec![ship_route])
        .map_err(|e| format!("admin migration ship route: {e:?}"))?;
    ShipAuthorityReader::open(&ship_registry, ship_route.scope, Path::new(ship_connection))
        .and_then(|r| r.memberships(ship_route.scope))
        .map_err(|e| format!("admin migration ship: {e:?}"))?
        .select(ids.master)
        .map_err(|_| "admin migration: active local master membership missing".to_string())?;

    if existing.is_none() {
        store_admin_grant(&auth, &key, &replacement, n)?;
    }
    let permit = auth
        .authorize(ids.operator, replacement.id, n)
        .map_err(|e| format!("admin migration read grant: {e:?}"))?;
    match auth.read_directory(&permit, n) {
        Ok(_) => {}
        Err(arcum_store::StoreError::Missing) => {
            record_local_admin_directory(&auth, &key, &replacement, n)?;
        }
        Err(e) => return Err(format!("admin migration directory: {e:?}")),
    }
    if changed {
        replace_admin_sessions(sessions_path, &sessions)?;
    }
    revoke_admin_grant(&auth, &key, &old, n)?;
    eprintln!("arcum-zh-host: migrated local Admin directory and read grant");
    Ok(())
}

fn policy_for(
    ship: Uuid,
    resource: Uuid,
    capability: Capability,
    policy_revision: u64,
) -> arcum_domain::common_authority::ExecutionPolicy {
    arcum_domain::common_authority::ExecutionPolicy {
        ship,
        resource,
        capability,
        revision: 1,
        policy_revision,
        max_lease_seconds: 120,
        concurrency_limit: 8,
        maintenance_allowed: false,
        active: true,
    }
}

pub fn load_keys(state: &Path) -> Result<HostKeys, String> {
    Ok(HostKeys {
        device: load_or_create_key(&state.join("device.seed")).map_err(|e| e.to_string())?,
        issuer: load_or_create_key(&state.join("issuer.seed")).map_err(|e| e.to_string())?,
        dispatch: load_or_create_key(&state.join("dispatch.seed")).map_err(|e| e.to_string())?,
        admin: load_or_create_key(&state.join("admin.seed")).map_err(|e| e.to_string())?,
    })
}

#[cfg(test)]
mod tests {
    // AI work, NOT RELEASE, not independently reviewed by a human specialist.
    use super::*;
    use arcum_store::ship_authority::workspace::Availability;

    struct Lab(std::path::PathBuf);
    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn with_provisioned_host(
        check: impl FnOnce(
            &HostIds,
            &ShipRuntimeRegistry,
            &arcum_store::ship_authority::runtime_registry::Catalog<'_>,
            &Path,
        ),
    ) {
        let path = std::env::temp_dir().join(format!("zh-host-facts-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let lab = Lab(path);
        let init = || {
            provision(
                &lab.0,
                "https://127.0.0.1:39444",
                "https://127.0.0.1:39445",
                "127.0.0.1:18792",
                "127.0.0.1:18793",
            )
            .unwrap()
        };
        let ids = init();
        let reopened = init();
        assert_eq!(reopened.resource, ids.resource);
        assert_eq!(reopened.host_identity, ids.host_identity);
        assert_ne!(ids.host_identity, legacy_host_identity());
        assert_eq!(fs::read(lab.0.join("host-identity")).unwrap(), ids.host_identity);
        let bridge: serde_json::Value =
            serde_json::from_slice(&fs::read(lab.0.join("bridge.json")).unwrap()).unwrap();
        let route: RackRoute = serde_json::from_value(bridge["route"].clone()).unwrap();
        let registry = RouteRegistry::validate(vec![route]).unwrap();
        let runtime = ShipRuntimeRegistry::open(
            &registry,
            route.scope,
            Path::new(bridge["connection"].as_str().unwrap()),
        )
        .unwrap();
        let tools: Vec<ReadTool> = serde_json::from_value(bridge["tools"].clone()).unwrap();
        let issuers: Vec<Issuer> = serde_json::from_value(bridge["issuers"].clone()).unwrap();
        let cat = arcum_store::ship_authority::runtime_registry::Catalog {
            types: &serde_json::from_value(bridge["types"].clone()).unwrap(),
            relations: &Default::default(),
            tools: &tools,
            issuers: &issuers,
        };
        check(&ids, &runtime, &cat, &lab.0);
    }

    #[test]
    fn admin_directory_is_provisioned_and_legacy_grant_migrates_once() {
        with_provisioned_host(|ids, _, _, state| {
            let admin = read_admin_json(&state.join("admin.json")).unwrap();
            let route: RackRoute =
                serde_json::from_value(admin["authority"]["route"].clone()).unwrap();
            let registry = RouteRegistry::validate_admin_lab(vec![route]).unwrap();
            let keys = load_keys(state).unwrap();
            let auth = LocalAdminAuthority::open(
                &registry,
                route.scope,
                Path::new(admin["authority"]["connection"].as_str().unwrap()),
                keys.admin.verifying_key().to_bytes(),
            )
            .unwrap();
            let n = now();
            let permit = auth.authorize(ids.operator, ids.admin_grant, n).unwrap();
            assert_eq!(permit.grant().object, ids.ship);
            let directory = auth.read_directory(&permit, n).unwrap();
            assert_eq!(directory.ship, ids.ship);
            assert!(directory.active);
            assert!(!directory.provider);
            assert_eq!(directory.revision, 1);

            // Recreate the legacy grant shape in a separate fresh installation.
            let legacy_path = state.join("legacy");
            fs::create_dir(&legacy_path).unwrap();
            let legacy = provision(
                &legacy_path,
                "https://127.0.0.1:39444",
                "https://127.0.0.1:39445",
                "127.0.0.1:18792",
                "127.0.0.1:18793",
            )
            .unwrap();
            let legacy_admin = read_admin_json(&legacy_path.join("admin.json")).unwrap();
            let legacy_route: RackRoute =
                serde_json::from_value(legacy_admin["authority"]["route"].clone()).unwrap();
            let legacy_registry =
                RouteRegistry::validate_admin_lab(vec![legacy_route]).unwrap();
            let legacy_keys = load_keys(&legacy_path).unwrap();
            let legacy_auth = LocalAdminAuthority::open(
                &legacy_registry,
                legacy_route.scope,
                Path::new(legacy_admin["authority"]["connection"].as_str().unwrap()),
                legacy_keys.admin.verifying_key().to_bytes(),
            )
            .unwrap();

            let mut old = legacy_auth.stored_grant(legacy.admin_grant).unwrap().unwrap();
            old.id = Uuid::new_v4();
            old.object = legacy.resource;
            store_admin_grant(&legacy_auth, &legacy_keys.admin, &old, n).unwrap();
            assert!(matches!(
                legacy_auth.authorize(legacy.operator, old.id, n).and_then(|p| legacy_auth.read_directory(&p, n)),
                Err(arcum_store::StoreError::Denied)
            ));
            let mut legacy_ids = legacy.clone();
            legacy_ids.admin_grant = old.id;
            let sessions_path = legacy_path.join("auth/admin-sessions.json");
            let mut sessions = read_admin_json(&sessions_path).unwrap();
            sessions["sessions"][0]["grants"] = serde_json::json!([old.id]);
            replace_admin_sessions(&sessions_path, &sessions).unwrap();

            let mut inactive = sessions.clone();
            inactive["sessions"][0]["active"] = serde_json::json!(false);
            replace_admin_sessions(&sessions_path, &inactive).unwrap();
            migrate_local_admin_directory(&legacy_path, &legacy_ids).unwrap();
            assert_eq!(read_admin_json(&sessions_path).unwrap(), inactive);
            assert!(legacy_auth
                .stored_grant(migrated_admin_grant_id(old.id))
                .unwrap()
                .is_none());

            replace_admin_sessions(&sessions_path, &sessions).unwrap();
            migrate_local_admin_directory(&legacy_path, &legacy_ids).unwrap();
            let new_id = migrated_admin_grant_id(old.id);
            let migrated = legacy_auth.authorize(legacy.operator, new_id, now()).unwrap();
            assert_eq!(migrated.grant().expires, old.expires);
            assert_eq!(
                legacy_auth.read_directory(&migrated, now()).unwrap().ship,
                legacy.ship
            );
            assert!(!legacy_auth.stored_grant(old.id).unwrap().unwrap().active);
            let after = read_admin_json(&sessions_path).unwrap();
            assert_eq!(after["sessions"][0]["grants"], serde_json::json!([new_id]));
            assert_eq!(after["sessions"][0]["hash"], sessions["sessions"][0]["hash"]);
            migrate_local_admin_directory(&legacy_path, &legacy_ids).unwrap();
            assert_eq!(read_admin_json(&sessions_path).unwrap(), after);

            revoke_admin_grant(&legacy_auth, &legacy_keys.admin, migrated.grant(), now()).unwrap();
            migrate_local_admin_directory(&legacy_path, &legacy_ids).unwrap();
            assert!(legacy_auth.authorize(legacy.operator, new_id, now()).is_err());
        });
    }

    #[test]
    fn local_identity_binds_exact_enrollment_and_generation() {
        let ship = Uuid::new_v4(); let resource = Uuid::new_v4(); let connector = Uuid::new_v4();
        let identity = local_host_identity(ship, resource, connector, 1, [1; 32]);
        assert_eq!(identity, local_host_identity(ship, resource, connector, 1, [1; 32]));
        assert_ne!(identity, local_host_identity(ship, resource, connector, 2, [1; 32]));
        assert_ne!(identity, local_host_identity(ship, resource, connector, 1, [2; 32]));
        assert_ne!(identity, local_host_identity(ship, resource, Uuid::new_v4(), 1, [1; 32]));
    }

    #[test]
    fn local_identity_reopen_is_legacy_compatible_and_rejects_mismatch() {
        let path = std::env::temp_dir().join(format!("zh-host-identity-{}", Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        let lab = Lab(path);
        let mut raw = serde_json::Map::new();
        for name in ["ship", "master", "membership", "visibility_grant", "reason", "resource", "connector", "issuer", "files_read_tool", "files_write_tool", "terminal_tool", "files_read_grant", "files_write_grant", "terminal_grant", "platform", "operator", "admin_grant"] {
            raw.insert(name.into(), serde_json::json!(Uuid::new_v4()));
        }
        raw.insert("resource_revision".into(), serde_json::json!(1));
        raw.insert("generation".into(), serde_json::json!(1));
        let ids_path = lab.0.join("ids.json");
        let bridge_path = lab.0.join("bridge.json");
        let identity_path = lab.0.join("host-identity");
        let legacy = serde_json::to_vec(&raw).unwrap();
        fs::write(&ids_path, &legacy).unwrap();
        fs::write(&bridge_path, serde_json::to_vec(&serde_json::json!({"observation_master":raw["master"]})).unwrap()).unwrap();
        let reopen = || provision(&lab.0, "https://127.0.0.1:39444", "https://127.0.0.1:39445", "127.0.0.1:18792", "127.0.0.1:18793");
        assert_eq!(reopen().unwrap().host_identity, legacy_host_identity());
        assert_eq!(fs::read(&ids_path).unwrap(), legacy);
        assert!(!identity_path.exists());
        raw.insert("host_identity".into(), serde_json::to_value([9u8; 32]).unwrap());
        let current = serde_json::to_vec(&raw).unwrap();
        fs::write(&ids_path, &current).unwrap();
        assert!(reopen().is_err());
        fs::write(&identity_path, [8u8; 32]).unwrap();
        assert!(reopen().is_err());
        assert_eq!(fs::read(&ids_path).unwrap(), current);
        fs::write(&identity_path, [9u8; 32]).unwrap();
        assert_eq!(reopen().unwrap().host_identity, [9u8; 32]);
    }

    #[test]
    fn unconfirmed_console_claim_survives_reopen() {
        use arcum_domain::{execution_authority::Lease, typed_read::ReadRequest};
        use arcum_store::ship_authority::{
            leases::{outcome_signing_bytes, OutcomeEvidence, Phase},
            runtime_registry::{observation_bytes, HostObservation, ReadQuery},
        };
        use std::os::unix::fs::MetadataExt;
        fn size(path: &Path) -> (u64, u64) {
            let meta = fs::symlink_metadata(path).unwrap();
            if meta.is_dir() {
                return fs::read_dir(path)
                    .unwrap()
                    .map(|e| size(&e.unwrap().path()))
                    .fold((0, 0), |(a, b), (x, y)| (a + x, b + y));
            }
            (meta.len(), meta.blocks() * 512)
        }
        with_provisioned_host(|ids, runtime, cat, state| {
            let keys = load_keys(state).unwrap();
            let ctx = runtime.select_member(ids.master).unwrap();
            let at = now();
            let observation = HostObservation {
                id: Uuid::new_v4(),
                ship: ids.ship,
                resource: ids.resource,
                connector: ids.connector,
                generation: ids.generation,
                host_identity: ids.host_identity,
                observed_at: at,
                expires: at + 120,
            };
            let sig = keys
                .device
                .sign(&observation_bytes(&observation))
                .to_bytes();
            let mut query = ReadQuery {
                resource: ids.resource,
                tool: ids.terminal_tool,
                grant: ids.terminal_grant,
                job: Uuid::new_v4(),
                operation: &ReadRequest::TerminalOpen { cols: 80, rows: 24 },
                observation: &observation,
                observation_signature: &sig,
                independent_host_identity: observation.host_identity,
                allocation: None,
                now: at,
            };
            let initial = size(state);
            let resolved = runtime.resolve_operation(&ctx, cat, &query).unwrap();
            let (_, signature) = resolved
                .admit_member_signed::<arcum_store::StoreError>(&ctx, |current, issued_at| {
                    let lease = Lease {
                        binding: current.binding.clone(),
                        nonce: Uuid::new_v4(),
                        issued_at,
                        expires_at: current
                            .valid_until
                            .min(observation.expires)
                            .min(issued_at + current.max_lease_seconds.min(120)),
                    };
                    let signature = keys.issuer.sign(&lease.signing_bytes()).to_bytes();
                    Ok((lease, signature))
                })
                .unwrap();
            query.now = now();
            let dispatch = runtime
                .resolve_operation(&ctx, cat, &query)
                .unwrap()
                .claim_member(&ctx, Uuid::new_v4(), &signature)
                .unwrap();
            let (job, fence) = runtime
                .lease_store()
                .inspect(&ctx, query.job, false)
                .unwrap();
            assert_eq!(job.phase, Phase::DispatchClaimed);
            let evidence = OutcomeEvidence {
                ship: ids.ship,
                job: query.job,
                nonce: job.lease.nonce,
                connector: ids.connector,
                generation: ids.generation,
                job_revision: job.revision,
                operation_digest: job.lease.binding.operation_digest,
                phase: Phase::Succeeded,
                observed_at: now(),
                digest: arcum_domain::execution_authority::operation_digest(b"terminal-closed"),
            };
            let report = keys
                .device
                .sign(&outcome_signing_bytes(&evidence))
                .to_bytes();
            assert!(runtime
                .lease_store()
                .confirm_outcome(fence, Uuid::new_v4(), &evidence, &report, false, now())
                .is_err());
            let bridge: serde_json::Value =
                serde_json::from_slice(&fs::read(state.join("bridge.json")).unwrap()).unwrap();
            let route: RackRoute = serde_json::from_value(bridge["route"].clone()).unwrap();
            let registry = RouteRegistry::validate(vec![route]).unwrap();
            let claimed = size(state);
            for _ in 0..20 {
                let fresh = ShipRuntimeRegistry::open(
                    &registry,
                    route.scope,
                    Path::new(bridge["connection"].as_str().unwrap()),
                )
                .unwrap();
                let member = fresh.select_member(ids.master).unwrap();
                query.now = now();
                let resolved = fresh.resolve_operation(&member, cat, &query).unwrap();
                resolved
                    .authorize_claimed_member_terminal(
                        &member,
                        &dispatch,
                        &signature,
                        &keys.device.verifying_key().to_bytes(),
                    )
                    .unwrap();
                assert!(resolved
                    .authorize_claimed_member_terminal(
                        &member,
                        &dispatch,
                        &signature,
                        &keys.issuer.verifying_key().to_bytes()
                    )
                    .is_err());
                assert_eq!(
                    fresh
                        .lease_store()
                        .inspect(&member, query.job, false)
                        .unwrap(),
                    (job.clone(), fence)
                );
                assert_eq!(size(state), claimed);
            }
            eprintln!("apparent/allocated bytes before {initial:?}, claimed {claimed:?}, after 20 reopens {:?}",size(state));
        });
    }

    #[test]
    fn host_facts_requires_current_scoped_policy() {
        with_provisioned_host(|ids, runtime, cat, state| {
            let tools = cat.tools.to_vec();
            let view = runtime
                .workspace_for_member(ids.master, cat, HOST_FACTS_GRANT, ids.resource, now())
                .unwrap();
            let facts = view
                .tools
                .iter()
                .find(|t| t.operation == OperationKind::HostFacts)
                .unwrap();
            assert!(
                matches!(facts.availability, Availability::Candidate),
                "{:?}",
                facts.availability
            );
            assert_eq!(facts.capability, Capability::InventoryRead);
            assert_eq!(facts.grants, vec![HOST_FACTS_GRANT]);
            use arcum_store::ship_authority::runtime_registry::{
                observation_bytes, HostObservation, ReadQuery,
            };
            let at = now();
            let observation = HostObservation {
                id: Uuid::new_v4(),
                ship: ids.ship,
                resource: ids.resource,
                connector: ids.connector,
                generation: ids.generation,
                host_identity: ids.host_identity,
                observed_at: at,
                expires: at + 90,
            };
            let sig = load_keys(state)
                .unwrap()
                .device
                .sign(&observation_bytes(&observation))
                .to_bytes();
            let mut query = ReadQuery {
                resource: ids.resource,
                tool: facts.id,
                grant: HOST_FACTS_GRANT,
                job: Uuid::new_v4(),
                operation: &arcum_domain::typed_read::ReadRequest::HostFacts,
                observation: &observation,
                observation_signature: &sig,
                independent_host_identity: ids.host_identity,
                allocation: None,
                now: at,
            };
            let ctx = runtime.select_member(ids.master).unwrap();
            let resolved = runtime.resolve_read(&ctx, cat, &query).unwrap();
            assert!(resolved.prepare_member(&ctx).is_ok());
            // A later catalog change must not extend the fourth slot to metrics.
            let mut expanded = tools.clone();
            let mut metrics = tools.iter().find(|t| t.id == facts.id).unwrap().clone();
            metrics.id = Uuid::new_v4();
            metrics.kind = OperationKind::ServerMetrics;
            expanded.push(metrics);
            let wider = arcum_store::ship_authority::runtime_registry::Catalog {
                tools: &expanded,
                ..*cat
            };
            assert!(runtime.resolve_read(&ctx, &wider, &query).is_err());
            query.independent_host_identity = [0x33; 32];
            assert!(runtime.resolve_read(&ctx, cat, &query).is_err());
            assert!(view
                .tools
                .iter()
                .all(|tool| matches!(tool.availability, Availability::Candidate)));
            assert!(runtime
                .workspace_for_member(ids.master, cat, ids.terminal_grant, ids.resource, now())
                .is_err());
            assert!(runtime
                .workspace_for_member(Uuid::new_v4(), cat, HOST_FACTS_GRANT, ids.resource, now())
                .is_err());
        });
    }

    #[test]
    fn host_facts_upgrade_and_rollback_require_fresh_authority() {
        use arcum_store::ship_authority::runtime_registry::HostFactsChange;
        with_provisioned_host(|ids, runtime, cat, _| {
            let ctx = runtime.select_member(ids.master).unwrap();
            let view = || {
                runtime
                    .workspace_for_member(ids.master, cat, HOST_FACTS_GRANT, ids.resource, now())
                    .unwrap()
            };
            let initial = view();
            // Synthetic trusted grant exists only in this disposable test.
            let grant = RegistryGrant {
                id: Uuid::new_v4(),
                ship: ids.ship,
                membership: ctx.membership_id(),
                membership_revision: ctx.membership_revision(),
                policy_revision: ctx.policy_revision(),
                resource: Some(ids.resource),
                revision: 1,
                expires: now() + 600,
                active: true,
            };
            let apply = |g: &RegistryGrant, c| runtime.reconcile_host_facts(&ctx, g, cat, c);
            let rollback = HostFactsChange {
                request: Uuid::new_v4(),
                resource: ids.resource,
                connector: ids.connector,
                generation: ids.generation,
                revision: 1,
                fence: initial.fence,
                inventory_grant: HOST_FACTS_GRANT,
                enable: false,
            };
            assert!(apply(&grant, rollback).unwrap());
            let legacy = view();
            assert!(legacy
                .tools
                .iter()
                .any(|t| t.operation == OperationKind::HostFacts
                    && matches!(t.availability, Availability::PolicyBlocked)));
            let upgrade = HostFactsChange {
                request: Uuid::new_v4(),
                revision: 2,
                fence: legacy.fence,
                enable: true,
                ..rollback
            };
            for denied in [
                RegistryGrant {
                    active: false,
                    ..grant.clone()
                },
                RegistryGrant {
                    expires: now(),
                    ..grant.clone()
                },
                RegistryGrant {
                    resource: None,
                    ..grant.clone()
                },
                RegistryGrant {
                    resource: Some(Uuid::new_v4()),
                    ..grant.clone()
                },
                RegistryGrant {
                    ship: Uuid::new_v4(),
                    ..grant.clone()
                },
                RegistryGrant {
                    membership: Uuid::new_v4(),
                    ..grant.clone()
                },
                RegistryGrant {
                    policy_revision: grant.policy_revision + 1,
                    ..grant.clone()
                },
            ] {
                assert!(apply(&denied, upgrade).is_err());
            }
            for denied in [
                HostFactsChange {
                    fence: initial.fence,
                    ..upgrade
                },
                HostFactsChange {
                    revision: 1,
                    ..upgrade
                },
                HostFactsChange {
                    generation: ids.generation + 1,
                    ..upgrade
                },
                HostFactsChange {
                    connector: Uuid::new_v4(),
                    ..upgrade
                },
                HostFactsChange {
                    inventory_grant: ids.terminal_grant,
                    ..upgrade
                },
                HostFactsChange {
                    request: rollback.request,
                    ..upgrade
                },
            ] {
                assert!(apply(&grant, denied).is_err());
            }
            assert_eq!(view().fence, legacy.fence);
            assert!(apply(&grant, upgrade).unwrap());
            let restored = view();
            assert!(restored
                .tools
                .iter()
                .all(|t| matches!(t.availability, Availability::Candidate)));
            assert_eq!(
                serde_json::to_value(&initial.tools).unwrap(),
                serde_json::to_value(&restored.tools).unwrap()
            );
            let again = HostFactsChange {
                revision: 3,
                fence: restored.fence,
                ..upgrade
            };
            assert!(apply(&grant, again).is_err());
            assert!(!apply(
                &grant,
                HostFactsChange {
                    request: Uuid::new_v4(),
                    ..again
                }
            )
            .unwrap());
            assert_eq!(view().fence, restored.fence);
        });
    }
}
