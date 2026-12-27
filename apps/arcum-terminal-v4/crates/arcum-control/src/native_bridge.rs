//! Native Bridge read routes. Deliberately separate from the legacy router:
//! mount only behind qualified account-authentication middleware. Account
//! identity is an in-process extension, never a header or query parameter.
use arcum_domain::{
    common_authority::{Issuer, Target},
    execution_authority::{operation_digest, Capability},
    inventory::{InventoryResource, RelationRule, ResourceRelation, ResourceType},
    ship::{PilotKind, ShipContext, ShipRole},
    typed_read::{ReadRequest, ReadTool, MAX_FILE_CREATE},
};
use arcum_store::{
    commercial::ship::ShipCommercial,
    ship_authority::{
        leases::JobSummary,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
        workspace::Workspace,
    },
    StoreError,
};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// Construct only after independent account identity verification. The
/// legacy tenant bearer must not be converted into this extension.
#[derive(Clone)]
pub struct VerifiedAccount {
    user: Uuid,
    expires: u64,
    session_pin: Option<[u8; 32]>,
    active_ship_id: Option<Uuid>,
    ships: Arc<[Uuid]>,
}
impl VerifiedAccount {
    pub(crate) fn with_session_pin(mut self, pin: [u8; 32]) -> Self {
        self.session_pin = Some(pin);
        self
    }
    pub(crate) fn with_ships(mut self, active_ship_id: Uuid, ships: Vec<Uuid>) -> Self {
        self.active_ship_id = Some(active_ship_id);
        self.ships = ships.into();
        self
    }
    pub(crate) fn user(&self) -> Uuid {
        self.user
    }
    pub(crate) fn expires(&self) -> u64 {
        self.expires
    }
    pub(crate) fn active_ship_id(&self) -> Option<Uuid> {
        self.active_ship_id
    }
    pub(crate) fn ships(&self) -> &[Uuid] {
        &self.ships
    }
    pub fn from_authenticated_account(user: Uuid, expires: u64) -> Option<Self> {
        if user.is_nil() || expires == 0 {
            None
        } else {
            Some(Self {
                user,
                expires,
                session_pin: None,
                active_ship_id: None,
                ships: Arc::from([]),
            })
        }
    }
}
pub struct BridgeCatalog {
    pub types: HashSet<ResourceType>,
    pub relations: HashSet<RelationRule>,
    pub tools: Vec<ReadTool>,
    pub issuers: Vec<Issuer>,
}
struct FileAccess {
    runtime: arcum_infra::Compatibility<Arc<dyn crate::native_files::FileRuntime>>,
    origin: String,
    slots: Arc<tokio::sync::Semaphore>,
}

const FILE_OPERATION_SLOTS: usize = 4;

pub struct NativeBridge {
    registry: ShipRuntimeRegistry,
    catalog: BridgeCatalog,
    commercial: Option<ShipCommercial>,
    vault: Option<arcum_store::vault::VaultStore>,
    radio: Option<arcum_store::radio::RadioStore>,
    connectors: Option<arcum_store::ship_authority::connectors::ShipConnectorStore>,
    observations: Option<Arc<crate::native_observation::Hub>>,
    files: Option<FileAccess>,
    terminals: Option<Arc<TerminalAccess>>,
    install_tokens: Option<(
        arcum_store::ship_authority::enrollment::ShipEnrollmentStore,
        String,
    )>,
}
impl NativeBridge {
    pub fn new(registry: ShipRuntimeRegistry, catalog: BridgeCatalog) -> Self {
        Self {
            registry,
            catalog,
            commercial: None,
            vault: None,
            radio: None,
            connectors: None,
            observations: None,
            files: None,
            terminals: None,
            install_tokens: None,
        }
    }
    pub fn with_commercial(mut self, commercial: ShipCommercial) -> Self {
        self.commercial = Some(commercial);
        self
    }
    pub fn with_vault(mut self, vault: arcum_store::vault::VaultStore) -> Self {
        self.vault = Some(vault);
        self
    }
    pub fn with_radio(mut self, radio: arcum_store::radio::RadioStore) -> Self {
        self.radio = Some(radio);
        self
    }
    pub fn with_connectors(
        mut self,
        connectors: arcum_store::ship_authority::connectors::ShipConnectorStore,
    ) -> Self {
        self.connectors = Some(connectors);
        self
    }
    pub(crate) fn with_observations(
        mut self,
        hub: Option<Arc<crate::native_observation::Hub>>,
    ) -> Self {
        self.observations = hub;
        self
    }
    pub(crate) fn with_install_tokens(
        mut self,
        store: arcum_store::ship_authority::enrollment::ShipEnrollmentStore,
        origin: String,
    ) -> Self {
        self.install_tokens = Some((store, origin));
        self
    }
    /// Mount only a separately provisioned FileRuntime at this listener's
    /// configured HTTPS origin. Enrollment issuance is separate authority.
    pub fn with_file_runtime(
        mut self,
        runtime: Arc<dyn crate::native_files::FileRuntime>,
        origin: String,
    ) -> std::io::Result<Self> {
        if !crate::native_runtime::valid_origin(&origin) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let runtime = arcum_infra::Compatibility::select(
            arcum_infra::RuntimePath::V4Compatibility,
            arcum_infra::v1::VERSION,
            runtime,
        )
        .map_err(|_| std::io::ErrorKind::Unsupported)?;
        self.files = Some(FileAccess {
            runtime,
            origin,
            slots: Arc::new(tokio::sync::Semaphore::new(FILE_OPERATION_SLOTS)),
        });
        Ok(self)
    }
    pub fn with_terminal_runtime(
        mut self,
        runtime: Arc<dyn crate::native_terminal::TerminalRuntime>,
        origin: String,
    ) -> std::io::Result<Self> {
        if !crate::native_runtime::valid_origin(&origin) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        self.terminals = Some(Arc::new(TerminalAccess {
            runtime,
            origin,
            slots: Arc::new(tokio::sync::Semaphore::new(TERMINAL_SLOTS)),
            sessions: std::sync::Mutex::new(std::collections::HashMap::new()),
        }));
        Ok(self)
    }
    fn catalog(&self) -> Catalog<'_> {
        Catalog {
            types: &self.catalog.types,
            relations: &self.catalog.relations,
            tools: &self.catalog.tools,
            issuers: &self.catalog.issuers,
        }
    }
    /// No legacy fallback. Missing verified account extension fails closed.
    pub fn router(self) -> Router {
        Router::new()
            .route("/v4/bridge", get(bridge_page))
            .route("/v4/console-assets/{name}", get(terminal_asset))
            .route(
                "/v4/ship/console/open",
                post(terminal_open).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route(
                "/v4/ship/console/exchange",
                post(terminal_exchange).layer(axum::extract::DefaultBodyLimit::max(65536)),
            )
            .route(
                "/v4/ship/console/close",
                post(terminal_close).layer(axum::extract::DefaultBodyLimit::max(512)),
            )
            .route("/v4/bridge.js", get(bridge_script))
            .route("/v4/bridge.css", get(bridge_style))
            .route("/v4/server-files.js", get(file_script))
            .route(
                "/v4/ship/files",
                post(files).layer(axum::extract::DefaultBodyLimit::max(16384)),
            )
            .route(
                "/v4/ship/files/copy",
                post(copy_file).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/ship/files/move",
                post(move_resource_file).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route("/v4/ship/bootstrap", get(bootstrap))
            .route("/v4/ship/grants", get(grants))
            .route(
                "/v4/ship/install-token",
                post(install_token).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route("/v4/ship/jobs", get(jobs))
            .route("/v4/ship", get(ship))
            .route("/v4/ship/inventory", get(inventory))
            .route("/v4/ship/workspace", get(workspace))
            .route("/v4/ship/entitlements", get(entitlements))
            .route("/v4/ship/connector-templates", get(connector_templates))
            .route(
                "/v4/ship/connectors",
                get(list_connectors)
                    .post(create_connector)
                    .layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/ship/connectors/{id}/tools",
                get(list_connector_tools)
                    .post(create_connector_tool)
                    .layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/mcp",
                get(mcp_discovery)
                    .post(mcp_rpc)
                    .layer(axum::extract::DefaultBodyLimit::max(65536)),
            )
            .route(
                "/v4/ship/connector-grants",
                get(list_connector_grants)
                    .post(upsert_connector_grant)
                    .layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route("/v4/ship/mcp/logs", get(list_mcp_logs))
            .route(
                "/v4/radio/timeline",
                get(list_radio_timeline)
                    .post(create_radio_timeline_post)
                    .layer(axum::extract::DefaultBodyLimit::max(16384)),
            )
            .route(
                "/v4/radio/chats",
                get(list_radio_chats)
                    .post(create_radio_chat_message)
                    .layer(axum::extract::DefaultBodyLimit::max(16384)),
            )
            .route(
                "/v4/radio/inbox",
                get(list_radio_inbox)
                    .post(create_radio_inbox_item)
                    .layer(axum::extract::DefaultBodyLimit::max(16384)),
            )
            .route("/v4/radio/inbox/{id}/read", post(mark_radio_inbox_read))
            .route(
                "/v4/ship/blobs",
                get(list_ship_blobs)
                    .post(create_ship_blob)
                    .layer(axum::extract::DefaultBodyLimit::max(12 * 1024 * 1024)),
            )
            .route("/v4/ship/blobs/{id}", get(get_ship_blob))
            .route("/v4/terminal/orders", get(orders))
            .with_state(Arc::new(self))
    }
}
#[derive(Serialize)]
struct ShipView {
    ship: Uuid,
    active_ship_id: Uuid,
    ships: Vec<Uuid>,
    pilot_id: Uuid,
    pilot_kind: PilotKind,
    role: ShipRole,
    mode: &'static str,
    membership_revision: u64,
    policy_revision: u64,
}

fn account_ships(a: &VerifiedAccount, current: Uuid) -> Vec<Uuid> {
    let mut ships: Vec<Uuid> = Vec::new();
    if let Some(active) = a.active_ship_id() {
        if !active.is_nil() {
            ships.push(active);
        }
    }
    if !ships.contains(&current) {
        ships.push(current);
    }
    for &id in a.ships() {
        if !id.is_nil() && !ships.contains(&id) {
            ships.push(id);
        }
    }
    ships
}
#[derive(Serialize)]
struct InventoryView {
    ship: Uuid,
    fence: u64,
    resources: Vec<InventoryResource>,
    relations: Vec<ResourceRelation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryQuery {
    grant: Uuid,
}
fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|x| x.as_secs())
}
fn account(extension: Option<Extension<VerifiedAccount>>) -> Result<VerifiedAccount, StatusCode> {
    let Extension(a) = extension.ok_or(StatusCode::UNAUTHORIZED)?;
    if now().is_none_or(|n| n >= a.expires) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(a)
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Missing | StoreError::Denied => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
fn private<T: Serialize>(data: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(data)).into_response()
}
async fn ship(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let (ctx, mode) = state
            .registry
            .member_operating_mode(a.user)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let ships = account_ships(&a, ctx.ship_id());
        Ok::<_, StatusCode>(ShipView {
            ship: ctx.ship_id(),
            active_ship_id: ctx.ship_id(),
            ships,
            pilot_id: ctx.user_id(),
            pilot_kind: ctx.pilot_kind(),
            role: ctx.role(),
            mode,
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn inventory(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(q): Query<InventoryQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    if q.grant.is_nil() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (resources, relations, fence, ship) = state
            .registry
            .visible_inventory_for_member(a.user, &state.catalog(), q.grant, n)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(InventoryView {
            ship,
            fence,
            resources,
            relations,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Serialize)]
struct GrantView {
    id: Uuid,
    target: Target,
    capability: Capability,
    expires: u64,
}
#[derive(Serialize)]
struct GrantsView {
    ship: Uuid,
    fence: u64,
    grants: Vec<GrantView>,
}
#[derive(Serialize)]
struct JobsView {
    ship: Uuid,
    fence: u64,
    jobs: Vec<JobSummary>,
}
#[derive(Serialize)]
struct BootstrapView {
    #[serde(flatten)]
    ship: ShipView,
    fence: u64,
    grants: Vec<GrantView>,
}
async fn bootstrap(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let started = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if started >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (ctx, mode, grants, fence) = state
            .registry
            .member_bootstrap(a.user, started)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let ships = account_ships(&a, ctx.ship_id());
        Ok::<_, StatusCode>(BootstrapView {
            ship: ShipView {
                ship: ctx.ship_id(),
                active_ship_id: ctx.ship_id(),
                ships,
                pilot_id: ctx.user_id(),
                pilot_kind: ctx.pilot_kind(),
                role: ctx.role(),
                mode,
                membership_revision: ctx.membership_revision(),
                policy_revision: ctx.policy_revision(),
            },
            fence,
            grants: grants
                .into_iter()
                .filter(|g| ended < g.expires)
                .map(|g| GrantView {
                    id: g.id,
                    target: g.target,
                    capability: g.capability,
                    expires: g.expires,
                })
                .collect(),
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn grants(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let (grants, fence, ship) = state
            .registry
            .access_store()
            .own_grants_for_member(a.user, n)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let grants = grants
            .into_iter()
            .filter(|g| ended < g.expires)
            .map(|g| GrantView {
                id: g.id,
                target: g.target,
                capability: g.capability,
                expires: g.expires,
            })
            .collect();
        Ok::<_, StatusCode>(GrantsView {
            ship,
            fence,
            grants,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
async fn jobs(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let (jobs, fence) = state
            .registry
            .lease_store()
            .own_jobs(&ctx)
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(JobsView {
            ship: ctx.ship_id(),
            fence,
            jobs,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}
fn asset(content_type: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE,content_type),
        (header::CACHE_CONTROL,"private, no-store"),
        (header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        (header::X_CONTENT_TYPE_OPTIONS,"nosniff"),
        (header::REFERRER_POLICY,"same-origin")],body).into_response()
}
async fn bridge_page(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/html; charset=utf-8",
        include_str!("native_bridge_assets/bridge.html"),
    ))
}
async fn bridge_script(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/javascript; charset=utf-8",
        include_str!("native_bridge_assets/bridge.js"),
    ))
}
async fn bridge_style(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/css; charset=utf-8",
        include_str!("native_bridge_assets/bridge.css"),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceQuery {
    grant: Uuid,
    resource: Uuid,
}
async fn workspace(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(q): Query<WorkspaceQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    if q.grant.is_nil() || q.resource.is_nil() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = tokio::task::spawn_blocking(move || {
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let v = state
            .registry
            .workspace_for_member(a.user, &state.catalog(), q.grant, q.resource, n)
            .map_err(status)?;
        let ended = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if ended >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if ended >= v.visibility_expires
            || v.tools
                .iter()
                .any(|t| t.valid_until.is_some_and(|e| ended >= e))
        {
            return Err(StatusCode::CONFLICT);
        }
        let observation = state.observations.as_ref().and_then(|hub| {
            use arcum_infra::v1::{DeviceScope, Telemetry};
            let server = v.server.as_ref()?;
            let scope = DeviceScope {
                ship: v.resource.ship_id.as_u128().try_into().ok()?,
                resource: v.resource.id.as_u128().try_into().ok()?,
                device: server.connector?.as_u128().try_into().ok()?,
                generation: server.generation?.try_into().ok()?,
            };
            hub.telemetry_at(ended).latest_sample(scope).ok().flatten()
        });
        #[derive(Serialize)]
        struct View {
            #[serde(flatten)]
            workspace: arcum_store::ship_authority::workspace::Workspace,
            observation: Option<crate::native_observation::Sample>,
            file_manager: bool,
            terminal_ready: bool,
        }
        let file_manager = state
            .files
            .as_ref()
            .is_some_and(|files| files.runtime.provider().available(&v.resource))
            && v.tools.iter().any(|t| {
                crate::native_files::is_file_operation(t.operation)
                    && matches!(
                        t.availability,
                        arcum_store::ship_authority::workspace::Availability::Candidate
                    )
            });
        let terminal_ready = state
            .terminals
            .as_ref()
            .is_some_and(|t| t.runtime.available(&v.resource))
            && v.tools.iter().any(|t| {
                t.operation == arcum_domain::typed_read::OperationKind::TerminalOpen
                    && matches!(
                        t.availability,
                        arcum_store::ship_authority::workspace::Availability::Candidate
                    )
            });
        Ok::<_, StatusCode>(View {
            file_manager,
            terminal_ready,
            workspace: v,
            observation,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}


#[derive(Serialize)]
struct ConnectorTemplatesView {
    templates: Vec<arcum_domain::connectors::ConnectorTemplate>,
}

#[derive(Serialize)]
struct ConnectorItemView {
    #[serde(flatten)]
    connector: arcum_domain::connectors::ConnectorRecord,
    secret: Option<arcum_domain::connectors::SecretMetadata>,
    tool_count: usize,
}

#[derive(Serialize)]
struct ConnectorsListView {
    ship: Uuid,
    vault_ready: bool,
    connectors: Vec<ConnectorItemView>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateConnectorRequest {
    name: String,
    template_id: Option<String>,
    provider: Option<String>,
    transport: Option<arcum_domain::connectors::ConnectorTransport>,
    endpoint_url: String,
    secret_value: Option<String>,
    secret_label: Option<String>,
    secret_kind: Option<arcum_domain::connectors::SecretKind>,
}

#[derive(Serialize)]
struct ConnectorToolsView {
    ship: Uuid,
    connector_id: Uuid,
    tools: Vec<arcum_domain::connectors::DynamicToolRecord>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateDynamicToolRequest {
    name: String,
    kind: arcum_domain::connectors::DynamicToolKind,
    #[serde(default)]
    description: String,
    #[serde(default = "default_tool_schema")]
    input_schema: serde_json::Value,
}

fn default_tool_schema() -> serde_json::Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

async fn connector_templates(
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let _ = account(auth)?;
    Ok(private(ConnectorTemplatesView {
        templates: arcum_domain::connectors::builtin_connector_templates(),
    }))
}

async fn list_connectors(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let list = store.list_connectors(&ctx).map_err(status)?;
        let ids: Vec<Uuid> = list.iter().map(|c| c.id).collect();
        let counts = store.count_tools_by_connector(&ctx, &ids).map_err(status)?;
        let mut items = Vec::with_capacity(list.len());
        for c in list {
            let secret = match (c.secret_ref_id, state.vault.as_ref()) {
                (Some(sid), Some(vault)) => vault
                    .get_secret_metadata(ctx.ship_id(), sid)
                    .map_err(status)?,
                _ => None,
            };
            let tool_count = counts.get(&c.id).copied().unwrap_or(0);
            items.push(ConnectorItemView {
                connector: c,
                secret,
                tool_count,
            });
        }
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ConnectorsListView {
            ship: ctx.ship_id(),
            vault_ready: state.vault.is_some(),
            connectors: items,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn create_connector(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<CreateConnectorRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if ctx.role() != ShipRole::Master {
            return Err(StatusCode::FORBIDDEN);
        }
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let current_ent = if let Some(c) = state.commercial.as_ref() {
            match c.check_inventory_allowance(1) {
                Ok(ent) => Some(ent),
                Err(StoreError::Denied) => {
                    return Ok::<_, StatusCode>((
                        StatusCode::FORBIDDEN,
                        serde_json::json!({
                            "error": "inventory_limit_exceeded",
                            "message": "Ship inventory limit reached; upgrade subscription plan to add more connectors"
                        }),
                    ));
                }
                Err(err) => return Err(status(err)),
            }
        } else {
            None
        };

        let (source, provider, transport, default_secret_kind) =
            if let Some(tid) = req.template_id.as_deref().filter(|s| !s.trim().is_empty()) {
                let tpl = arcum_domain::connectors::find_connector_template(tid)
                    .ok_or(StatusCode::BAD_REQUEST)?;
                (
                    arcum_domain::connectors::ConnectorSource::Template {
                        template_id: tpl.template_id,
                    },
                    req.provider
                        .filter(|p| !p.trim().is_empty())
                        .unwrap_or(tpl.provider),
                    req.transport.unwrap_or(tpl.transport),
                    tpl.required_secret_kind
                        .unwrap_or(arcum_domain::connectors::SecretKind::ApiKey),
                )
            } else {
                let provider = req
                    .provider
                    .filter(|p| !p.trim().is_empty())
                    .ok_or(StatusCode::BAD_REQUEST)?;
                let transport = req.transport.ok_or(StatusCode::BAD_REQUEST)?;
                (
                    arcum_domain::connectors::ConnectorSource::Custom,
                    provider,
                    transport,
                    arcum_domain::connectors::SecretKind::ApiKey,
                )
            };

        let mut secret_meta = None;
        let mut secret_ref_id = None;
        if let Some(raw_secret) = req.secret_value.as_deref().filter(|s| !s.is_empty()) {
            let vault = state
                .vault
                .as_ref()
                .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            let label = req
                .secret_label
                .filter(|l| !l.trim().is_empty())
                .unwrap_or_else(|| format!("{} credential", req.name.trim()));
            let kind = req.secret_kind.unwrap_or(default_secret_kind);
            let meta = vault
                .put_secret(ctx.ship_id(), label, kind, raw_secret.as_bytes(), n)
                .map_err(status)?;
            secret_ref_id = Some(meta.secret_id);
            secret_meta = Some(meta);
        }

        let record = arcum_domain::connectors::ConnectorRecord {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            name: req.name.trim().to_string(),
            source,
            provider: provider.trim().to_string(),
            transport,
            endpoint_url: req.endpoint_url.trim().to_string(),
            secret_ref_id,
            enabled: true,
            created_at: n,
            updated_at: n,
        };
        if record.validate().is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let saved = store.create_connector(&ctx, &record).map_err(status)?;
        if let (Some(c), Some(ent)) = (state.commercial.as_ref(), current_ent) {
            let _ = c.set_inventory_used(ent.inventory_used.saturating_add(1), n);
        }
        let item = ConnectorItemView {
            connector: saved,
            secret: secret_meta,
            tool_count: 0,
        };
        Ok::<_, StatusCode>((
            StatusCode::CREATED,
            serde_json::to_value(item).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        ))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    let mut r = (result.0, Json(result.1)).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(r)
}

async fn list_connector_tools(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(connector_id): axum::extract::Path<Uuid>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if store
            .get_connector(&ctx, connector_id)
            .map_err(status)?
            .is_none()
        {
            return Err(StatusCode::NOT_FOUND);
        }
        let tools = store.list_tools(&ctx, connector_id).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ConnectorToolsView {
            ship: ctx.ship_id(),
            connector_id,
            tools,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn create_connector_tool(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(connector_id): axum::extract::Path<Uuid>,
    Json(req): Json<CreateDynamicToolRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if ctx.role() != ShipRole::Master {
            return Err(StatusCode::FORBIDDEN);
        }
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if store
            .get_connector(&ctx, connector_id)
            .map_err(status)?
            .is_none()
        {
            return Err(StatusCode::NOT_FOUND);
        }
        let tool = arcum_domain::connectors::DynamicToolRecord {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            connector_id,
            name: req.name.trim().to_string(),
            kind: req.kind,
            description: req.description.trim().to_string(),
            input_schema: req.input_schema,
            enabled: true,
            created_at: n,
        };
        if tool.validate().is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let saved = store.register_tool(&ctx, &tool).map_err(status)?;
        Ok::<_, StatusCode>((
            StatusCode::CREATED,
            serde_json::to_value(saved).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        ))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    let mut r = (result.0, Json(result.1)).into_response();
    r.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(r)
}


#[derive(Serialize)]
struct McpDiscoveryView {
    #[serde(rename = "protocolVersion")]
    protocol_version: &'static str,
    #[serde(rename = "serverInfo")]
    server_info: serde_json::Value,
    ship_id: Uuid,
    pilot_id: Uuid,
    pilot_kind: arcum_domain::ship::PilotKind,
    role: ShipRole,
    capabilities: serde_json::Value,
    connector_count: usize,
    tool_count: usize,
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: serde_json::Value,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Serialize)]
struct ConnectorGrantsView {
    ship: Uuid,
    grants: Vec<arcum_domain::connectors::ConnectorPilotGrant>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpsertConnectorGrantRequest {
    pilot_id: Uuid,
    connector_id: Uuid,
    #[serde(default)]
    allowed_tools: Vec<String>,
    #[serde(default)]
    rate_limit_per_min: u32,
    #[serde(default)]
    token_limit_monthly: u64,
    #[serde(default)]
    spend_limit_cents_monthly: u64,
    #[serde(default)]
    expires_at: u64,
    #[serde(default = "default_true")]
    active: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
struct McpLogsView {
    ship: Uuid,
    logs: Vec<arcum_domain::connectors::ConnectorInvocationLog>,
}

fn jsonrpc_ok(id: serde_json::Value, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_err(
    id: serde_json::Value,
    code: i64,
    message: impl Into<String>,
    data: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut err = serde_json::json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

fn builtin_ship_mcp_tools() -> Vec<serde_json::Value> {
    vec![
        serde_json::json!({
            "name": "ship/status",
            "description": "Return active Ship identity, Pilot rank/kind, and connector/vault readiness.",
            "inputSchema": { "type": "object", "properties": {} },
            "builtin": true
        }),
        serde_json::json!({
            "name": "ship/connectors",
            "description": "List enabled connectors registered on the active Ship (non-secret metadata only).",
            "inputSchema": { "type": "object", "properties": {} },
            "builtin": true
        }),
        serde_json::json!({
            "name": "ship/entitlements",
            "description": "Read the active Ship subscription plan, cloud storage/inventory quotas, and executor tier from db-commercial.",
            "inputSchema": { "type": "object", "properties": {} },
            "builtin": true
        }),
    ]
}

async fn mcp_discovery(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let conns: Vec<_> = store
            .list_connectors(&ctx)
            .map_err(status)?
            .into_iter()
            .filter(|c| c.enabled)
            .collect();
        let mut dynamic_tools = 0usize;
        for c in &conns {
            let tools = store.list_tools(&ctx, c.id).map_err(status)?;
            dynamic_tools += tools.into_iter().filter(|t| t.enabled).count();
        }
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(McpDiscoveryView {
            protocol_version: "2025-03-26",
            server_info: serde_json::json!({
                "name": "arcum-terminal-v4-bridge",
                "version": "4.0.0"
            }),
            ship_id: ctx.ship_id(),
            pilot_id: ctx.user_id(),
            pilot_kind: ctx.pilot_kind(),
            role: ctx.role(),
            capabilities: serde_json::json!({
                "tools": { "listChanged": true }
            }),
            connector_count: conns.len(),
            tool_count: dynamic_tools + 3,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn mcp_rpc(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let payload = tokio::task::spawn_blocking(move || {
        let store = state
            .connectors
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if req.jsonrpc != "2.0" {
            return Ok::<_, StatusCode>(jsonrpc_err(
                req.id,
                -32600,
                "Invalid Request: jsonrpc must be 2.0",
                None,
            ));
        }

        match req.method.as_str() {
            "initialize" => Ok(jsonrpc_ok(
                req.id,
                serde_json::json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": {
                        "name": "arcum-terminal-v4-bridge",
                        "version": "4.0.0"
                    },
                    "ship_id": ctx.ship_id(),
                    "pilot_id": ctx.user_id(),
                    "pilot_kind": ctx.pilot_kind(),
                    "role": ctx.role()
                }),
            )),
            "ping" => Ok(jsonrpc_ok(req.id, serde_json::json!({}))),
            "tools/list" => {
                let mut tools = builtin_ship_mcp_tools();
                let conns = store.list_connectors(&ctx).map_err(status)?;
                for c in conns.into_iter().filter(|c| c.enabled) {
                    let list = store.list_tools(&ctx, c.id).map_err(status)?;
                    for t in list.into_iter().filter(|t| t.enabled) {
                        tools.push(serde_json::json!({
                            "name": format!("{}/{}", c.name, t.name),
                            "tool_name": t.name,
                            "connector_id": c.id,
                            "connector_name": c.name,
                            "kind": t.kind,
                            "description": t.description,
                            "inputSchema": t.input_schema
                        }));
                    }
                }
                Ok(jsonrpc_ok(req.id, serde_json::json!({ "tools": tools })))
            }
            "tools/call" => {
                let started = std::time::Instant::now();
                let Some(raw_name) = req.params.get("name").and_then(|v| v.as_str()) else {
                    return Ok(jsonrpc_err(
                        req.id,
                        -32602,
                        "Invalid params: missing tool name",
                        None,
                    ));
                };
                let arguments = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({}));

                // Built-in Ship discovery tools
                if matches!(
                    raw_name,
                    "ship/status" | "ship/connectors" | "ship/entitlements"
                ) {
                    let structured = match raw_name {
                        "ship/status" => {
                            let conns = store.list_connectors(&ctx).map_err(status)?;
                            serde_json::json!({
                                "ship_id": ctx.ship_id(),
                                "pilot_id": ctx.user_id(),
                                "pilot_kind": ctx.pilot_kind(),
                                "role": ctx.role(),
                                "vault_ready": state.vault.is_some(),
                                "commercial_ready": state.commercial.is_some(),
                                "connector_count": conns.iter().filter(|c| c.enabled).count()
                            })
                        }
                        "ship/connectors" => {
                            let conns: Vec<_> = store
                                .list_connectors(&ctx)
                                .map_err(status)?
                                .into_iter()
                                .filter(|c| c.enabled)
                                .map(|c| {
                                    serde_json::json!({
                                        "id": c.id,
                                        "name": c.name,
                                        "provider": c.provider,
                                        "transport": c.transport,
                                        "endpoint_url": c.endpoint_url,
                                        "has_vault_secret": c.secret_ref_id.is_some()
                                    })
                                })
                                .collect();
                            serde_json::json!({ "ship_id": ctx.ship_id(), "connectors": conns })
                        }
                        "ship/entitlements" => {
                            if let Some(c) = state.commercial.as_ref() {
                                let ent = c.read_entitlements(&ctx).map_err(status)?;
                                serde_json::to_value(ent)
                                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                            } else {
                                serde_json::json!({ "available": false })
                            }
                        }
                        _ => unreachable!(),
                    };
                    let latency_ms = started.elapsed().as_millis() as u64;
                    let log = arcum_domain::connectors::ConnectorInvocationLog {
                        id: Uuid::new_v4(),
                        ship_id: ctx.ship_id(),
                        pilot_id: ctx.user_id(),
                        pilot_kind: ctx.pilot_kind(),
                        connector_id: Uuid::nil(),
                        tool_name: raw_name.to_string(),
                        status: "ok".into(),
                        latency_ms,
                        request_count: 1,
                        tokens_used: 0,
                        spend_cents: 0,
                        created_at: n,
                    };
                    let _ = store.record_invocation_log(&ctx, &log);
                    let text = serde_json::to_string(&structured)
                        .unwrap_or_else(|_| "{}".to_string());
                    return Ok(jsonrpc_ok(
                        req.id,
                        serde_json::json!({
                            "content": [{ "type": "text", "text": text }],
                            "structuredContent": structured,
                            "_meta": {
                                "metering": {
                                    "log_id": log.id,
                                    "request_count": 1,
                                    "tokens_used": 0,
                                    "spend_cents": 0,
                                    "latency_ms": latency_ms
                                }
                            }
                        }),
                    ));
                }

                // Dynamic connector tool lookup
                let req_connector_id = req
                    .params
                    .get("connector_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| Uuid::parse_str(s).ok());
                let est_tokens = req
                    .params
                    .get("estimated_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let est_spend = req
                    .params
                    .get("estimated_spend_cents")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);

                let conns = store.list_connectors(&ctx).map_err(status)?;
                let mut matched = None;
                for c in conns.into_iter().filter(|c| c.enabled) {
                    if let Some(cid) = req_connector_id {
                        if c.id != cid {
                            continue;
                        }
                    }
                    let list = store.list_tools(&ctx, c.id).map_err(status)?;
                    for t in list.into_iter().filter(|t| t.enabled) {
                        let qualified = format!("{}/{}", c.name, t.name);
                        if raw_name == qualified || raw_name == t.name {
                            matched = Some((c.clone(), t));
                            break;
                        }
                    }
                    if matched.is_some() {
                        break;
                    }
                }
                let Some((conn, tool)) = matched else {
                    return Ok(jsonrpc_err(
                        req.id,
                        -32602,
                        format!("Unknown or disabled tool: {raw_name}"),
                        None,
                    ));
                };

                let commercial_limits = if let Some(c) = state.commercial.as_ref() {
                    c.read_entitlements(&ctx)
                        .ok()
                        .map(|e| (e.connector_request_limit_monthly, e.ai_token_limit_monthly))
                } else {
                    None
                };

                match store
                    .authorize_connector_invocation(
                        &ctx,
                        conn.id,
                        &tool.name,
                        est_tokens,
                        est_spend,
                        commercial_limits,
                        n,
                    )
                    .map_err(status)?
                {
                    Ok(()) => {}
                    Err(denial) => {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        let log = arcum_domain::connectors::ConnectorInvocationLog {
                            id: Uuid::new_v4(),
                            ship_id: ctx.ship_id(),
                            pilot_id: ctx.user_id(),
                            pilot_kind: ctx.pilot_kind(),
                            connector_id: conn.id,
                            tool_name: tool.name.clone(),
                            status: denial.status_str().into(),
                            latency_ms,
                            request_count: 1,
                            tokens_used: 0,
                            spend_cents: 0,
                            created_at: n,
                        };
                        let _ = store.record_invocation_log(&ctx, &log);
                        let code = match denial {
                            arcum_domain::connectors::ConnectorGrantDenial::RateLimited => -32029,
                            arcum_domain::connectors::ConnectorGrantDenial::NoActiveGrant
                            | arcum_domain::connectors::ConnectorGrantDenial::ToolNotAllowed => {
                                -32001
                            }
                            _ => -32002,
                        };
                        return Ok(jsonrpc_err(
                            req.id,
                            code,
                            format!("Invocation blocked: {}", denial.status_str()),
                            Some(serde_json::json!({
                                "reason": denial,
                                "connector_id": conn.id,
                                "tool_name": tool.name
                            })),
                        ));
                    }
                }

                // Resolve vaulted secret inside runtime ONLY; never echo or log secret bytes.
                let mut vault_secret_resolved = false;
                if let Some(secret_id) = conn.secret_ref_id {
                    let Some(vault) = state.vault.as_ref() else {
                        let latency_ms = started.elapsed().as_millis() as u64;
                        let log = arcum_domain::connectors::ConnectorInvocationLog {
                            id: Uuid::new_v4(),
                            ship_id: ctx.ship_id(),
                            pilot_id: ctx.user_id(),
                            pilot_kind: ctx.pilot_kind(),
                            connector_id: conn.id,
                            tool_name: tool.name.clone(),
                            status: "error".into(),
                            latency_ms,
                            request_count: 1,
                            tokens_used: 0,
                            spend_cents: 0,
                            created_at: n,
                        };
                        let _ = store.record_invocation_log(&ctx, &log);
                        return Ok(jsonrpc_err(
                            req.id,
                            -32003,
                            "Vault unavailable for connector credential resolution",
                            None,
                        ));
                    };
                    match vault.resolve_secret(ctx.ship_id(), secret_id) {
                        Ok(secret_bytes) => {
                            let non_empty = !secret_bytes.is_empty();
                            drop(secret_bytes);
                            vault_secret_resolved = non_empty;
                        }
                        Err(_) => {
                            let latency_ms = started.elapsed().as_millis() as u64;
                            let log = arcum_domain::connectors::ConnectorInvocationLog {
                                id: Uuid::new_v4(),
                                ship_id: ctx.ship_id(),
                                pilot_id: ctx.user_id(),
                                pilot_kind: ctx.pilot_kind(),
                                connector_id: conn.id,
                                tool_name: tool.name.clone(),
                                status: "error".into(),
                                latency_ms,
                                request_count: 1,
                                tokens_used: 0,
                                spend_cents: 0,
                                created_at: n,
                            };
                            let _ = store.record_invocation_log(&ctx, &log);
                            return Ok(jsonrpc_err(
                                req.id,
                                -32003,
                                "Vault secret resolution failed",
                                None,
                            ));
                        }
                    }
                }

                let latency_ms = started.elapsed().as_millis() as u64;
                let log = arcum_domain::connectors::ConnectorInvocationLog {
                    id: Uuid::new_v4(),
                    ship_id: ctx.ship_id(),
                    pilot_id: ctx.user_id(),
                    pilot_kind: ctx.pilot_kind(),
                    connector_id: conn.id,
                    tool_name: tool.name.clone(),
                    status: "ok".into(),
                    latency_ms,
                    request_count: 1,
                    tokens_used: est_tokens,
                    spend_cents: est_spend,
                    created_at: n,
                };
                store.record_invocation_log(&ctx, &log).map_err(status)?;

                let structured = serde_json::json!({
                    "dispatched": true,
                    "connector_id": conn.id,
                    "connector_name": conn.name,
                    "provider": conn.provider,
                    "transport": conn.transport,
                    "endpoint_url": conn.endpoint_url,
                    "tool_name": tool.name,
                    "kind": tool.kind,
                    "vault_secret_resolved": vault_secret_resolved,
                    "arguments": arguments
                });
                let text = format!(
                    "Dispatched {}/{} via {} (vault_secret_resolved={})",
                    conn.name, tool.name, conn.provider, vault_secret_resolved
                );
                Ok(jsonrpc_ok(
                    req.id,
                    serde_json::json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": structured,
                        "_meta": {
                            "metering": {
                                "log_id": log.id,
                                "request_count": log.request_count,
                                "tokens^Ç§¶)Þ—kºwµçvó¾}o+^±Ì¹±•¸ ¤€ø5a}%1}IQ…ÌÕÍ¥é”ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéAe1=}Q==}1I¤ì(€€€€€€€ô(€€€€€€€¥˜É•µ½Ù…°(€€€€€€€€€€€€¹…Í}É•˜ ¤(€€€€€€€€€€€€¹¥Í}Í½µ•}…¹¡ð¡|°|°Í¹…ÁÍ¡½Ð¥ðÍ¹…ÁÍ¡½Ð¹Í¥é•}‰åÑ•Ì€„ôÉ•…¹‰åÑ•Ì¹±•¸ ¤…ÌÔØÐ¤(€€€€€€€ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€ô(€€€€€€€±•Ð‘•ÍÑ¥¹…Ñ¥½¸€ôÉ•…Ñ”¡É•…¹‰åÑ•Ì¤ì(€€€€€€€±•Ð‘•ÍÑ¥¹…Ñ¥½¹}ÕÉÉ•¹Ð€ô(€€€€€€€€€€€…ÕÑ¡½É¥é•}™¥±” ™‰É¥‘”°…½Õ¹Ð¹±½¹” ¤°€™‘•ÍÑ¥¹…Ñ¥½¸°MÑ…ÑÕÍ½‘”èé=I	%8¤üì(€€€€€€€¥˜€…‘•ÍÑ¥¹…Ñ¥½¹}‰•™½É”¹µ…Ñ¡•Ì ™‘•ÍÑ¥¹…Ñ¥½¹}ÕÉÉ•¹Ð¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€ô(€€€€€€€±•ÐÝÉ¥ÑÑ•¸€ôÉÕ¹}™¥±” ™‰É¥‘”°…½Õ¹Ð¹±½¹” ¤°€™‘•ÍÑ¥¹…Ñ¥½¸°€™‘•ÍÑ¥¹…Ñ¥½¹}ÕÉÉ•¹Ð¤üì(€€€€€€€±•ÐµÕÐÉ•ÍÁ½¹Í”€ôÍ•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€‰½Á¥•‘}‰åÑ•Ìˆè‘•ÍÑ¥¹…Ñ¥½¸¹Á…å±½…¹±•¸ ¤°(€€€€€€€€€€€€‰Í½ÕÉ•}©½ˆˆèÉ•…¹©½ˆ°(€€€€€€€€€€€€‰‘•ÍÑ¥¹…Ñ¥½¹}©½ˆˆèÝÉ¥ÑÑ•¸¹©½ˆ°(€€€€€€€ô¤ì(€€€€€€€¥˜±•ÐM½µ” ¡µÕÐÉ•µ½Ù…°°½É¥¥¹…°°Í¹…ÁÍ¡½Ð¤¤€ôÉ•µ½Ù…°ì(€€€€€€€€€€€É•µ½Ù…°¹½Á•É…Ñ¥½¸€ôI•…‘I•ÅÕ•ÍÐèé¥±•I•µ½Ù”ì(€€€€€€€€€€€€€€€Á…Ñ èÉ•ÅÕ•ÍÐ¹Í½ÕÉ”¹Á…Ñ °(€€€€€€€€€€€€€€€•áÁ•Ñ•‘}‘¥•ÍÐè½Á•É…Ñ¥½¹}‘¥•ÍÐ ™‘•ÍÑ¥¹…Ñ¥½¸¹Á…å±½…¤°(€€€€€€€€€€€€€€€•áÁ•Ñ•‘}¥‘•¹Ñ¥ÑäèM½µ”¡Í¹…ÁÍ¡½Ð¹¥‘•¹Ñ¥Ñä¤°(€€€€€€€€€€€ôì(€€€€€€€€€€€±•ÐÕÉÉ•¹Ð€ô…ÕÑ¡½É¥é•}™¥±” ™‰É¥‘”°…½Õ¹Ð¹±½¹” ¤°€™É•µ½Ù…°°MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€€€€€€€€€±•ÐÉ•µ½Ù•€ôµ…Ñ ÕÉÉ•¹Ðì(€€€€€€€€€€€€€€€=¬¡ÕÉÉ•¹Ð¤¥˜½É¥¥¹…°¹µ…Ñ¡•Ì ™ÕÉÉ•¹Ð¤€ôøì(€€€€€€€€€€€€€€€€€€€€¼¼M½ÕÉ”…ÕÑ¡½É¥é…Ñ¥½¸µ…ä¡…Ù”Ñ…­•¸±½¹œ•¹½Õ ™½ÈÑ¡”(€€€€€€€€€€€€€€€€€€€€¼¼‘•ÍÑ¥¹…Ñ¥½¸‰¥¹‘¥¹œ½ÈÉ…¹ÐÑ¼¡…¹”¸I•™ÕÍ”É•µ½Ù…°(€€€€€€€€€€€€€€€€€€€€¼¼‰•™½É”‘¥ÍÁ…Ñ ¥˜Ñ¡…Ð…ÕÑ¡½É¥Ñä¹¼±½¹•Èµ…Ñ¡•Ì¸(€€€€€€€€€€€€€€€€€€€É•µ½Ù•}…™Ñ•É}‘•ÍÑ¥¹…Ñ¥½¹}É•¡•¬ (€€€€€€€€€€€€€€€€€€€€€€€ñðì(€€€€€€€€€€€€€€€€€€€€€€€€€€€±•ÐÕ…É€ô…ÕÑ¡½É¥é•}™¥±” (€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€™‰É¥‘”°(€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€…½Õ¹Ð¹±½¹” ¤°(€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€™‘•ÍÑ¥¹…Ñ¥½¸°(€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé=91%P°(€€€€€€€€€€€€€€€€€€€€€€€€€€€€¤üì(€€€€€€€€€€€€€€€€€€€€€€€€€€€¥˜€…‘•ÍÑ¥¹…Ñ¥½¹}ÕÉÉ•¹Ð¹µ…Ñ¡•Ì ™Õ…É¤ì(€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€€€€€€€€€€€€€€€€€€€€€ô(€€€€€€€€€€€€€€€€€€€€€€€€€€€=¬  ¤¤(€€€€€€€€€€€€€€€€€€€€€€€ô°(€€€€€€€€€€€€€€€€€€€€€€€ñðÉÕ¹}™¥±” ™‰É¥‘”°…½Õ¹Ð¹±½¹” ¤°€™É•µ½Ù…°°€™ÕÉÉ•¹Ð¤¹½¬ ¤°(€€€€€€€€€€€€€€€€€€€€¤ü(€€€€€€€€€€€€€€€ô(€€€€€€€€€€€€€€€|€ôø9½¹”°(€€€€€€€€€€€ôì(€€€€€€€€€€€±•Ð‘•ÍÑ¥¹…Ñ¥½¹}…™Ñ•È€ô(€€€€€€€€€€€€€€€…ÕÑ¡½É¥é•}™¥±” ™‰É¥‘”°…½Õ¹Ð¹±½¹” ¤°€™‘•ÍÑ¥¹…Ñ¥½¸°MÑ…ÑÕÍ½‘”èé=91%P¤üì(€€€€€€€€€€€¥˜€…‘•ÍÑ¥¹…Ñ¥½¹}ÕÉÉ•¹Ð¹µ…Ñ¡•Ì ™‘•ÍÑ¥¹…Ñ¥½¹}…™Ñ•È¤ì(€€€€€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€€€€€ô(€€€€€€€€€€€É•ÍÁ½¹Í•l‰Í½ÕÉ•}É•µ½Ù…°‰t€ôÍ•É‘•}©Í½¸èé©Í½¸„¡¥˜É•µ½Ù•¹¥Í}Í½µ” ¤ì(€€€€€€€€€€€€€€€€‰½¹™¥Éµ•ˆ(€€€€€€€€€€€ô•±Í”ì(€€€€€€€€€€€€€€€€‰Õ¹½¹™¥Éµ•ˆ(€€€€€€€€€€€ô¤ì(€€€€€€€€€€€¥˜±•ÐM½µ”¡½µÁ±•Ñ•¤€ôÉ•µ½Ù•ì(€€€€€€€€€€€€€€€É•ÍÁ½¹Í•l‰É•µ½Ù…±}©½ˆ‰t€ôÍ•É‘•}©Í½¸èé©Í½¸„¡½µÁ±•Ñ•¹©½ˆ¤ì(€€€€€€€€€€€ô(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø¡É•ÍÁ½¹Í”¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡ÁÉ¥Ù…Ñ”¡É•ÍÁ½¹Í”¤¤)ô((m™œ¡Ñ•ÍÐ¥t(mÑ•ÍÑt)™¸™¥±•}ÉÕ¹Ñ¥µ•}½É¥¥¹}¥Í}•á…Ñ}…¹‘}Í¥¹±” ¤ì(€€€ÕÍ”…áÕ´èé¡ÑÑÀèé!•…‘•ÉY…±Õ”ì(€€€±•Ð•áÁ•Ñ•€ô€‰¡ÑÑÁÌè¼½±…ˆ¹•á…µÁ±”èàÐÐÌˆì(€€€…ÍÍ•ÉÐ„¡É…Ñ”èé¹…Ñ¥Ù•}ÉÕ¹Ñ¥µ”èéÙ…±¥‘}½É¥¥¸¡•áÁ•Ñ•¤¤ì(€€€±•ÐµÕÐ¡Ì€ô!•…‘•É5…Àèé¹•Ü ¤ì(€€€…ÍÍ•ÉÐ„ …Í…µ•}™¥±•}½É¥¥¸ ™¡Ì°•áÁ•Ñ•¤¤ì(€€€¡Ì¹¥¹Í•ÉÐ¡¡•…‘•Èèé=I%%8°!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰¹Õ±°ˆ¤¤ì(€€€…ÍÍ•ÉÐ„ …Í…µ•}™¥±•}½É¥¥¸ ™¡Ì°•áÁ•Ñ•¤¤ì(€€€¡Ì¹¥¹Í•ÉÐ (€€€€€€€¡•…‘•Èèé=I%%8°(€€€€€€€!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰¡ÑÑÁÌè¼½½Ñ¡•È¹•á…µÁ±”èàÐÐÌˆ¤°(€€€€¤ì(€€€…ÍÍ•ÉÐ„ …Í…µ•}™¥±•}½É¥¥¸ ™¡Ì°•áÁ•Ñ•¤¤ì(€€€¡Ì¹¥¹Í•ÉÐ (€€€€€€€¡•…‘•Èèé=I%%8°(€€€€€€€!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰¡ÑÑÁÌè¼½±…ˆ¹•á…µÁ±”èàÐÐÌˆ¤°(€€€€¤ì(€€€…ÍÍ•ÉÐ„¡Í…µ•}™¥±•}½É¥¥¸ ™¡Ì°•áÁ•Ñ•¤¤ì(€€€¡Ì¹…ÁÁ•¹ (€€€€€€€¡•…‘•Èèé=I%%8°(€€€€€€€!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰¡ÑÑÁÌè¼½±…ˆ¹•á…µÁ±”èàÐÐÌˆ¤°(€€€€¤ì(€€€…ÍÍ•ÉÐ„ …Í…µ•}™¥±•}½É¥¥¸ ™¡Ì°•áÁ•Ñ•¤¤ì)ô((m™œ¡Ñ•ÍÐ¥t(mÑ•ÍÑt)™¸™¥±•}½ÕÑÁÕÑ}É•ÅÕ¥É•Í}ÕÉÉ•¹Ñ}•á…Ñ}Ñ½½±}…¹‘}‘•Ù¥” ¤ì(€€€ÕÍ”…ÉÕµ}‘½µ…¥¸èéì(€€€€€€€•á•ÕÑ¥½¹}…ÕÑ¡½É¥Ñäèé…Á…‰¥±¥Ñä°(€€€€€€€¥¹Ù•¹Ñ½Éäèéí%¹Ù•¹Ñ½ÉåI•Í½ÕÉ”°I•Í½ÕÉ•QåÁ•ô°(€€€€€€€ÑåÁ•‘}É•…èéíI•…‘-¥¹°I•…‘I•ÅÕ•ÍÑô°(€€€ôì(€€€ÕÍ”…ÉÕµ}ÍÑ½É”èéÍ¡¥Á}…ÕÑ¡½É¥Ñäèéì(€€€€€€€Í•ÉÙ•ÈèéM•ÉÙ•ÉY¥•Ü°(€€€€€€€Ý½É­ÍÁ…”èéíÙ…¥±…‰¥±¥Ñä°Q½½±Y¥•Ü°]½É­ÍÁ…•ô°(€€€ôì((€€€±•ÐµÕÐÉ•ÅÕ•ÍÐ€ô¥±•	½‘äì(€€€€€€€É•Í½ÕÉ”èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€Ù¥Í¥‰¥±¥ÑäèUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€Ñ½½°èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€É…¹ÐèUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€½Á•É…Ñ¥½¸èI•…‘I•ÅÕ•ÍÐèé¥É•Ñ½Éå1¥ÍÐì(€€€€€€€€€€€Á…Ñ è9½¹”°(€€€€€€€€€€€µ…á}•¹ÑÉ¥•Ìè€à°(€€€€€€€ô°(€€€€€€€Á…å±½…èY•Œèé¹•Ü ¤°(€€€ôì(€€€±•Ð½¹¹•Ñ½È€ôUÕ¥èé¹•Ý}ØÐ ¤ì(€€€±•ÐµÕÐÙ¥•Ü€ô]½É­ÍÁ…”ì(€€€€€€€É•Í½ÕÉ”è%¹Ù•¹Ñ½ÉåI•Í½ÕÉ”ì(€€€€€€€€€€€¥èÉ•ÅÕ•ÍÐ¹É•Í½ÕÉ”°(€€€€€€€€€€€Í¡¥Á}¥èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€€€€€É•Í½ÕÉ•}ÑåÁ”èI•Í½ÕÉ•QåÁ”ì(€€€€€€€€€€€€€€€¥è€‰Í•ÉÙ•Èˆ¹¥¹Ñ¼ ¤°(€€€€€€€€€€€€€€€Ù•ÉÍ¥½¸è€Ä°(€€€€€€€€€€€ô°(€€€€€€€€€€€¹…µ”è€‰™¥áÑÕÉ”ˆ¹¥¹Ñ¼ ¤°(€€€€€€€€€€€É•Ù¥Í¥½¸è€Ä°(€€€€€€€ô°(€€€€€€€™•¹”è€Ð°(€€€€€€€½É¥¥¸è€‰‰É½Õ¡Ñ}¥¸ˆ°(€€€€€€€µ½‘”è€‰É•…‘äˆ°(€€€€€€€Ù¥Í¥‰¥±¥Ñå}•áÁ¥É•Ìè€ÈÀÀ°(€€€€€€€Ñ½½±ÌèÙ•Œ…mQ½½±Y¥•Üì(€€€€€€€€€€€¥èÉ•ÅÕ•ÍÐ¹Ñ½½°°(€€€€€€€€€€€Ù•ÉÍ¥½¸è€È°(€€€€€€€€€€€½Á•É…Ñ¥½¸èI•…‘-¥¹èé¥É•Ñ½Éå1¥ÍÐ°(€€€€€€€€€€€…Á…‰¥±¥Ñäè…Á…‰¥±¥Ñäèé¥±•ÍI•…°(€€€€€€€€€€€É…¹ÑÌèÙ•Œ…mÉ•ÅÕ•ÍÐ¹É…¹Ñt°(€€€€€€€€€€€…Ù…¥±…‰¥±¥ÑäèÙ…¥±…‰¥±¥Ñäèé…¹‘¥‘…Ñ”°(€€€€€€€€€€€Ù…±¥‘}Õ¹Ñ¥°èM½µ” ÄäÀ¤°(€€€€€€€õt°(€€€€€€€Í•ÉÙ•ÈèM½µ”¡M•ÉÙ•ÉY¥•Üì(€€€€€€€€€€€•¹É½±±µ•¹Ðè€‰•¹É½±±•ˆ°(€€€€€€€€€€€‰¥¹‘¥¹œè€‰‰½Õ¹ˆ°(€€€€€€€€€€€•¹•É…Ñ¥½¸èM½µ” Ü¤°(€€€€€€€€€€€½¹¹•Ñ½ÈèM½µ”¡½¹¹•Ñ½È¤°(€€€€€€€€€€€•áÁ¥É•Í}…ÐèM½µ” ÈÄÀ¤°(€€€€€€€€€€€…Á…‰¥±¥Ñ¥•ÌèY•Œèé¹•Ü ¤°(€€€€€€€€€€€‘•Ñ…¥±Ìè9½¹”°(€€€€€€€€€€€Í¥¹…°è€‰™¥áÑÕÉ”ˆ°(€€€€€€€ô¤°(€€€ôì(€€€…ÍÍ•ÉÑ}•Ä„¡™¥±•}‘•Ù¥” ™Ù¥•Ü¤°M½µ” ¡½¹¹•Ñ½È°€Ü¤¤¤ì(€€€…ÍÍ•ÉÑ}•Ä„¡™¥±•}Ñ½½±}Ù•ÉÍ¥½¸ ™Ù¥•Ü°€™É•ÅÕ•ÍÐ°€Äàä¤°M½µ” È¤¤ì(€€€…ÍÍ•ÉÑ}•Ä„¡™¥±•}Ñ½½±}Ù•ÉÍ¥½¸ ™Ù¥•Ü°€™É•ÅÕ•ÍÐ°€ÄäÀ¤°9½¹”¤ì(€€€É•ÅÕ•ÍÐ¹½Á•É…Ñ¥½¸€ôI•…‘I•ÅÕ•ÍÐèé¥±•MÑ…Ðì(€€€€€€€Á…Ñ è€‰™¥áÑÕÉ”ˆ¹¥¹Ñ¼ ¤°(€€€ôì(€€€…ÍÍ•ÉÑ}•Ä„¡™¥±•}Ñ½½±}Ù•ÉÍ¥½¸ ™Ù¥•Ü°€™É•ÅÕ•ÍÐ°€Äàä¤°9½¹”¤ì(€€€É•ÅÕ•ÍÐ¹½Á•É…Ñ¥½¸€ôI•…‘I•ÅÕ•ÍÐèé¥É•Ñ½Éå1¥ÍÐì(€€€€€€€Á…Ñ è9½¹”°(€€€€€€€µ…á}•¹ÑÉ¥•Ìè€à°(€€€ôì(€€€Ù¥•Ü¹Í•ÉÙ•È¹…Í}µÕÐ ¤¹Õ¹ÝÉ…À ¤¹•áÁ¥É•Í}…Ð€ôM½µ” Äàä¤ì(€€€…ÍÍ•ÉÑ}•Ä„¡™¥±•}Ñ½½±}Ù•ÉÍ¥½¸ ™Ù¥•Ü°€™É•ÅÕ•ÍÐ°€Äàä¤°9½¹”¤ì(€€€Ù¥•Ü¹Í•ÉÙ•È¹…Í}µÕÐ ¤¹Õ¹ÝÉ…À ¤¹½¹¹•Ñ½È€ôM½µ”¡UÕ¥èé¹•Ý}ØÐ ¤¤ì(€€€…ÍÍ•ÉÑ}¹”„¡™¥±•}‘•Ù¥” ™Ù¥•Ü¤°M½µ” ¡½¹¹•Ñ½È°€Ü¤¤¤ì)ô((¼¼	½Õ¹‘•‰É½ÝÍ•ÈÍ•ÍÍ¥½¹Ìì½¹±äÑÉÕÍÑ•ÉÕ¹Ñ¥µ”½µÁ½Í¥Ñ¥½¸…¸µ½Õ¹ÐÑ¡•´¸)½¹ÍÐQI5%91}M1=QLèÕÍ¥é”€ô€àì)ÍÑÉÕÐQ•Éµ¥¹…±¹ÑÉäì(€€€½Ý¹•ÈèUÕ¥°(€€€…½Õ¹Ñ}•áÁ¥É•ÌèÔØÐ°(€€€Í•ÍÍ¥½¹}Á¥¸èmÔàì€ÌÉt°(€€€•áÁ¥É•ÌèÔØÐ°(€€€…¹•±±•èÉŒñÍÑèéÍå¹Œèé…Ñ½µ¥ŒèéÑ½µ¥	½½°ø°(€€€Í•ÍÍ¥½¸èÍÑèéÍå¹Œèé5ÕÑ•àñÉ…Ñ”èé¹…Ñ¥Ù•}Ñ•Éµ¥¹…°èéM•ÍÍ¥½¸ø°(€€€}Í±½ÐèÑ½­¥¼èéÍå¹Œèé=Ý¹•‘M•µ…Á¡½É•A•Éµ¥Ð°)ô)ÍÑÉÕÐQ•Éµ¥¹…±•ÍÌì(€€€ÉÕ¹Ñ¥µ”èÉŒñ‘å¸É…Ñ”èé¹…Ñ¥Ù•}Ñ•Éµ¥¹…°èéQ•Éµ¥¹…±IÕ¹Ñ¥µ”ø°(€€€½É¥¥¸èMÑÉ¥¹œ°(€€€Í±½ÑÌèÉŒñÑ½­¥¼èéÍå¹ŒèéM•µ…Á¡½É”ø°(€€€Í•ÍÍ¥½¹ÌèÍÑèéÍå¹Œèé5ÕÑ•àñÍÑèé½±±•Ñ¥½¹Ìèé!…Í¡5…ÀñUÕ¥°ÉŒñQ•Éµ¥¹…±¹ÑÉäøøø°)ô(¼¼•Ñ… •á…Ñ±äÑ¡”•¹ÑÉäÑ¡…ÐÝ…Ì©ÕÍÐ…ÕÑ¡•¹Ñ¥…Ñ•¸½¹ÕÉÉ•¹Ð±½Í”(¼¼½È•áÁ¥Éäµ…ä¡…Ù”É•µ½Ù•¥Ð…±É•…‘äì¹•Ù•ÈÑ…­”„‘¥™™•É•¹Ð•¹ÑÉä¸)™¸‘•Ñ…¡}•á…ÐñPø (€€€•¹ÑÉ¥•Ìè€™ÍÑèéÍå¹Œèé5ÕÑ•àñÍÑèé½±±•Ñ¥½¹Ìèé!…Í¡5…ÀñUÕ¥°ÉŒñPøøø°(€€€¥èUÕ¥°(€€€•áÁ•Ñ•è€™ÉŒñPø°(¤€´ø=ÁÑ¥½¸ñÉŒñPøøì(€€€±•ÐµÕÐ•¹ÑÉ¥•Ì€ô•¹ÑÉ¥•Ì¹±½¬ ¤¹½¬ ¤üì(€€€¥˜€…•¹ÑÉ¥•Ì(€€€€€€€€¹•Ð ™¥¤(€€€€€€€€¹¥Í}Í½µ•}…¹¡ñ•¹ÑÉåðÉŒèéÁÑÉ}•Ä¡•¹ÑÉä°•áÁ•Ñ•¤¤(€€€ì(€€€€€€€É•ÑÕÉ¸9½¹”ì(€€€ô(€€€•¹ÑÉ¥•Ì¹É•µ½Ù” ™¥¤)ô(((¼¼€´´´´A¡…Í”€ÔèI…‘¥¼€¡Q¥µ•±¥¹”°¡…ÑÌ°%¹‰½à¤€˜½¹Ñ•¹Ðµ‘‘É•ÍÍ•±½Õ	±½‰Ì€´´´´((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐI…‘¥½Q¥µ•±¥¹•EÕ•Éäì(€€€Í½Á”è=ÁÑ¥½¸ñ…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéI…‘¥½M½Á”ø°)ô((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐÉ•…Ñ•I…‘¥½A½ÍÑI•ÅÕ•ÍÐì(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€Í½Á”è…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéI…‘¥½M½Á”°(€€€‰½‘äèMÑÉ¥¹œ°(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘ÌèY•ŒñUÕ¥ø°)ô((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐI…‘¥½¡…ÑÍEÕ•Éäì(€€€¡…¹¹•°è=ÁÑ¥½¸ñMÑÉ¥¹œø°)ô((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐÉ•…Ñ•I…‘¥½¡…ÑI•ÅÕ•ÍÐì(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€¡…¹¹•°èMÑÉ¥¹œ°(€€€‰½‘äèMÑÉ¥¹œ°(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘ÌèY•ŒñUÕ¥ø°)ô((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐÉ•…Ñ•I…‘¥½%¹‰½áI•ÅÕ•ÍÐì(€€€É•¥Á¥•¹Ñ}Á¥±½Ñ}¥è=ÁÑ¥½¸ñUÕ¥ø°(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€­¥¹è…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èé%¹‰½á%Ñ•µ-¥¹°(€€€ÍÕ‰©•ÐèMÑÉ¥¹œ°(€€€‰½‘äèMÑÉ¥¹œ°)ô((m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐÉ•…Ñ•	±½‰I•ÅÕ•ÍÐì(€€€™¥±•¹…µ”èMÑÉ¥¹œ°(€€€€mÍ•É‘”¡‘•™…Õ±Ð€ô€‰‘•™…Õ±Ñ}‰±½‰}½¹Ñ•¹Ñ}ÑåÁ”ˆ¥t(€€€½¹Ñ•¹Ñ}ÑåÁ”èMÑÉ¥¹œ°(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€½¹Ñ•¹Ñ}‰…Í”ØÐè=ÁÑ¥½¸ñMÑÉ¥¹œø°(€€€€mÍ•É‘”¡‘•™…Õ±Ð¥t(€€€Ñ•áÐè=ÁÑ¥½¸ñMÑÉ¥¹œø°)ô()™¸‘•™…Õ±Ñ}‰±½‰}½¹Ñ•¹Ñ}ÑåÁ” ¤€´øMÑÉ¥¹œì(€€€€‰…ÁÁ±¥…Ñ¥½¸½½Ñ•ÐµÍÑÉ•…´ˆ¹Ñ½}ÍÑÉ¥¹œ ¤)ô()™¸‘•½‘•}‰…Í”ØÑ}ÍÑ¡¥¹ÁÕÐè€™ÍÑÈ¤€´øI•ÍÕ±ÐñY•ŒñÔàø°€ ¤øì(€€€±•Ð±•…¹•èY•ŒñÔàø€ô¥¹ÁÕÐ(€€€€€€€€¹‰åÑ•Ì ¤(€€€€€€€€¹™¥±Ñ•È¡ñ‰ð€…ˆ¹¥Í}…Í¥¥}Ý¡¥Ñ•ÍÁ…” ¤¤(€€€€€€€€¹½±±•Ð ¤ì(€€€¥˜±•…¹•¹±•¸ ¤€”€Ð€„ô€Àì(€€€€€€€É•ÑÕÉ¸ÉÈ  ¤¤ì(€€€ô(€€€±•ÐÙ…°€ôñˆèÔáð€´øI•ÍÕ±ÐñÔà°€ ¤øì(€€€€€€€µ…Ñ ˆì(€€€€€€€€€€€ˆœ¸¸õˆhœ€ôø=¬¡ˆ€´ˆœ¤°(€€€€€€€€€€€ˆ„œ¸¸õˆèœ€ôø=¬¡ˆ€´ˆ„œ€¬€ÈØ¤°(€€€€€€€€€€€ˆœÀœ¸¸õˆœäœ€ôø=¬¡ˆ€´ˆœÀœ€¬€ÔÈ¤°(€€€€€€€€€€€ˆœ¬œ€ôø=¬ ØÈ¤°(€€€€€€€€€€€ˆœ¼œ€ôø=¬ ØÌ¤°(€€€€€€€€€€€|€ôøÉÈ  ¤¤°(€€€€€€€ô(€€€ôì(€€€±•ÐµÕÐ½ÕÐ€ôY•ŒèéÝ¥Ñ¡}…Á…¥Ñä ¡±•…¹•¹±•¸ ¤€¼€Ð¤€¨€Ì¤ì(€€€™½È€¡¥‘à°¡Õ¹¬¤¥¸±•…¹•¹¡Õ¹­Í}•á…Ð Ð¤¹•¹Õµ•É…Ñ” ¤ì(€€€€€€€±•Ð¥Í}±…ÍÐ€ô€¡¥‘à€¬€Ä¤€¨€Ð€ôô±•…¹•¹±•¸ ¤ì(€€€€€€€±•Ð„€ôÙ…°¡¡Õ¹­lÁt¤üì(€€€€€€€±•Ðˆ€ôÙ…°¡¡Õ¹­lÅt¤üì(€€€€€€€¥˜¡Õ¹­lÉt€ôôˆœôœì(€€€€€€€€€€€¥˜€…¥Í}±…ÍÐñð¡Õ¹­lÍt€„ôˆœôœì(€€€€€€€€€€€€€€€É•ÑÕÉ¸ÉÈ  ¤¤ì(€€€€€€€€€€€ô(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡„€ðð€È¤ð€¡ˆ€øø€Ð¤¤ì(€€€€€€€ô•±Í”¥˜¡Õ¹­lÍt€ôôˆœôœì(€€€€€€€€€€€¥˜€…¥Í}±…ÍÐì(€€€€€€€€€€€€€€€É•ÑÕÉ¸ÉÈ  ¤¤ì(€€€€€€€€€€€ô(€€€€€€€€€€€±•ÐŒ€ôÙ…°¡¡Õ¹­lÉt¤üì(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡„€ðð€È¤ð€¡ˆ€øø€Ð¤¤ì(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡ˆ€ðð€Ð¤ð€¡Œ€øø€È¤¤ì(€€€€€€€ô•±Í”ì(€€€€€€€€€€€±•ÐŒ€ôÙ…°¡¡Õ¹­lÉt¤üì(€€€€€€€€€€€±•Ð€ôÙ…°¡¡Õ¹­lÍt¤üì(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡„€ðð€È¤ð€¡ˆ€øø€Ð¤¤ì(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡ˆ€ðð€Ð¤ð€¡Œ€øø€È¤¤ì(€€€€€€€€€€€½ÕÐ¹ÁÕÍ  ¡Œ€ðð€Ø¤ð¤ì(€€€€€€€ô(€€€ô(€€€=¬¡½ÕÐ¤)ô()™¸É…‘¥½}©Í½¹}É•ÍÁ½¹Í”¡½‘”èMÑ…ÑÕÍ½‘”°‰½‘äèÍ•É‘•}©Í½¸èéY…±Õ”¤€´øI•ÍÁ½¹Í”ì(€€€€ (€€€€€€€½‘”°(€€€€€€€l¡¡•…‘•Èèé!}=9QI=0°€‰¹¼µÍÑ½É”ˆ¥t°(€€€€€€€)Í½¸¡‰½‘ä¤°(€€€€¤(€€€€€€€€¹¥¹Ñ½}É•ÍÁ½¹Í” ¤)ô()…Íå¹Œ™¸±¥ÍÑ}É…‘¥½}Ñ¥µ•±¥¹” (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€EÕ•Éä¡ÅÕ•Éä¤èEÕ•ÉäñI…‘¥½Q¥µ•±¥¹•EÕ•Éäø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•ÐÁ½ÍÑÌ€ôÉ…‘¥¼¹±¥ÍÑ}Á½ÍÑÌ¡ÅÕ•Éä¹Í½Á”¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø¡Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€‰Í¡¥ÀˆèÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€€‰Á¥±½Ñ}¥ˆèÑà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€€‰Á½ÍÑÌˆèÁ½ÍÑÌ°(€€€€€€€ô¤¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡ÁÉ¥Ù…Ñ”¡É•ÍÕ±Ð¤¤)ô()…Íå¹Œ™¸É•…Ñ•}É…‘¥½}Ñ¥µ•±¥¹•}Á½ÍÐ (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€)Í½¸¡É•Ä¤è)Í½¸ñÉ•…Ñ•I…‘¥½A½ÍÑI•ÅÕ•ÍÐø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¸€ô¹½Ü ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€¥˜¸€øô„¹•áÁ¥É•Ìì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€±•ÐÁ½ÍÐ€ô…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéI…‘¥½A½ÍÐì(€€€€€€€€€€€¥èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€€€€€Í¡¥Á}¥èÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€…ÕÑ¡½É}Á¥±½Ñ}¥èÑà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€…ÕÑ¡½É}­¥¹èÑà¹Á¥±½Ñ}­¥¹ ¤°(€€€€€€€€€€€Í½Á”èÉ•Ä¹Í½Á”°(€€€€€€€€€€€‰½‘äèÉ•Ä¹‰½‘ä¹ÑÉ¥´ ¤¹Ñ½}ÍÑÉ¥¹œ ¤°(€€€€€€€€€€€…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘ÌèÉ•Ä¹…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘Ì°(€€€€€€€€€€€É•…Ñ•‘}…Ðè¸°(€€€€€€€ôì(€€€€€€€µ…Ñ É…‘¥¼¹É•…Ñ•}Á½ÍÐ¡Á½ÍÐ¤ì(€€€€€€€€€€€=¬¡Í…Ù•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéIQ°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èéÑ½}Ù…±Õ”¡Í…Ù•¤¹Õ¹ÝÉ…Á}½É}•±Í”¡ñ}ðÍ•É‘•}©Í½¸èé©Í½¸„¡íô¤¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé5¥ÍÍ¥¹œ¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰…ÑÑ…¡µ•¹Ñ}¹½Ñ}™½Õ¹ˆ°€‰µ•ÍÍ…”ˆè€‰=¹”½Èµ½É”…ÑÑ…¡µ•¹Ð‰±½ˆ%Ì‘¼¹½Ð•á¥ÍÐ½¸Ñ¡¥ÌM¡¥À¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰¥¹Ù…±¥‘}Á½ÍÐˆ°€‰µ•ÍÍ…”ˆè€‰A½ÍÐ‰½‘ä¥Ì•µÁÑä°Ñ½¼±½¹œ°½È¥¹Ù…±¥¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡”¤€ôøÉÈ¡ÍÑ…ÑÕÌ¡”¤¤°(€€€€€€€ô(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡É•ÍÕ±Ð¤)ô()…Íå¹Œ™¸±¥ÍÑ}É…‘¥½}¡…ÑÌ (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€EÕ•Éä¡ÅÕ•Éä¤èEÕ•ÉäñI…‘¥½¡…ÑÍEÕ•Éäø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¡…¹¹•°€ôÅÕ•Éä(€€€€€€€€€€€€¹¡…¹¹•°(€€€€€€€€€€€€¹…Í}‘•É•˜ ¤(€€€€€€€€€€€€¹µ…À¡…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èé¹½Éµ…±¥é•}¡…¹¹•°¤ì(€€€€€€€±•Ðµ•ÍÍ…•Ì€ôÉ…‘¥¼(€€€€€€€€€€€€¹±¥ÍÑ}¡…Ñ}µ•ÍÍ…•Ì¡¡…¹¹•°¹…Í}‘•É•˜ ¤¤(€€€€€€€€€€€€¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø¡Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€‰Í¡¥ÀˆèÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€€‰¡…¹¹•°ˆè¡…¹¹•°¹Õ¹ÝÉ…Á}½É}•±Í”¡ñð…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéU1Q}!Q}!990¹Ñ½}ÍÑÉ¥¹œ ¤¤°(€€€€€€€€€€€€‰µ•ÍÍ…•Ìˆèµ•ÍÍ…•Ì°(€€€€€€€ô¤¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡ÁÉ¥Ù…Ñ”¡É•ÍÕ±Ð¤¤)ô()…Íå¹Œ™¸É•…Ñ•}É…‘¥½}¡…Ñ}µ•ÍÍ…” (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€)Í½¸¡É•Ä¤è)Í½¸ñÉ•…Ñ•I…‘¥½¡…ÑI•ÅÕ•ÍÐø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¸€ô¹½Ü ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€¥˜¸€øô„¹•áÁ¥É•Ìì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€±•ÐµÍœ€ô…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéI…‘¥½¡…Ñ5•ÍÍ…”ì(€€€€€€€€€€€¥èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€€€€€Í¡¥Á}¥èÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€¡…¹¹•°è…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èé¹½Éµ…±¥é•}¡…¹¹•° ™É•Ä¹¡…¹¹•°¤°(€€€€€€€€€€€Í•¹‘•É}Á¥±½Ñ}¥èÑà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€Í•¹‘•É}­¥¹èÑà¹Á¥±½Ñ}­¥¹ ¤°(€€€€€€€€€€€‰½‘äèÉ•Ä¹‰½‘ä¹ÑÉ¥´ ¤¹Ñ½}ÍÑÉ¥¹œ ¤°(€€€€€€€€€€€…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘ÌèÉ•Ä¹…ÑÑ…¡µ•¹Ñ}‰±½‰}¥‘Ì°(€€€€€€€€€€€É•…Ñ•‘}…Ðè¸°(€€€€€€€ôì(€€€€€€€µ…Ñ É…‘¥¼¹É•…Ñ•}¡…Ñ}µ•ÍÍ…”¡µÍœ¤ì(€€€€€€€€€€€=¬¡Í…Ù•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéIQ°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èéÑ½}Ù…±Õ”¡Í…Ù•¤¹Õ¹ÝÉ…Á}½É}•±Í”¡ñ}ðÍ•É‘•}©Í½¸èé©Í½¸„¡íô¤¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé5¥ÍÍ¥¹œ¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰…ÑÑ…¡µ•¹Ñ}¹½Ñ}™½Õ¹ˆ°€‰µ•ÍÍ…”ˆè€‰=¹”½Èµ½É”…ÑÑ…¡µ•¹Ð‰±½ˆ%Ì‘¼¹½Ð•á¥ÍÐ½¸Ñ¡¥ÌM¡¥À¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰¥¹Ù…±¥‘}¡…Ðˆ°€‰µ•ÍÍ…”ˆè€‰¡…¹¹•°½Èµ•ÍÍ…”‰½‘ä¥Ì¥¹Ù…±¥¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡”¤€ôøÉÈ¡ÍÑ…ÑÕÌ¡”¤¤°(€€€€€€€ô(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡É•ÍÕ±Ð¤)ô()…Íå¹Œ™¸±¥ÍÑ}É…‘¥½}¥¹‰½à (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¥Ñ•µÌ€ôÉ…‘¥¼¹±¥ÍÑ}¥¹‰½á}¥Ñ•µÌ¡Ñà¹ÕÍ•É}¥ ¤¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•ÐÕ¹É•…‘}½Õ¹Ð€ô¥Ñ•µÌ¹¥Ñ•È ¤¹™¥±Ñ•È¡ñ¥ð€…¤¹É•…¤¹½Õ¹Ð ¤ì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø¡Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€‰Í¡¥ÀˆèÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€€‰Á¥±½Ñ}¥ˆèÑà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€€‰Õ¹É•…‘}½Õ¹ÐˆèÕ¹É•…‘}½Õ¹Ð°(€€€€€€€€€€€€‰¥Ñ•µÌˆè¥Ñ•µÌ°(€€€€€€€ô¤¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡ÁÉ¥Ù…Ñ”¡É•ÍÕ±Ð¤¤)ô()…Íå¹Œ™¸É•…Ñ•}É…‘¥½}¥¹‰½á}¥Ñ•´ (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€)Í½¸¡É•Ä¤è)Í½¸ñÉ•…Ñ•I…‘¥½%¹‰½áI•ÅÕ•ÍÐø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¸€ô¹½Ü ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€¥˜¸€øô„¹•áÁ¥É•Ìì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€±•ÐÉ•¥Á¥•¹Ð€ôÉ•Ä¹É•¥Á¥•¹Ñ}Á¥±½Ñ}¥¹Õ¹ÝÉ…Á}½É}•±Í”¡ñðÑà¹ÕÍ•É}¥ ¤¤ì(€€€€€€€€¼¼	¥¹É•¥Á¥•¹ÑÌÑ¼„ÕÉÉ•¹Ñ±ä•¹É½±±•µ•µ‰•È½˜Ñ¡¥ÌM¡¥À¸(€€€€€€€¥˜ÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡É•¥Á¥•¹Ð¤¹¥Í}•ÉÈ ¤ì(€€€€€€€€€€€É•ÑÕÉ¸=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰É•¥Á¥•¹Ñ}¹½Ñ}½¹}Í¡¥Àˆ°€‰µ•ÍÍ…”ˆè€‰Q¡”É•¥Á¥•¹Ð¥Ì¹½Ð„µ•µ‰•È½˜Ñ¡¥ÌM¡¥À¸ˆô¤°(€€€€€€€€€€€€¤¤ì(€€€€€€€ô(€€€€€€€±•Ð¥Ñ•´€ô…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èéI…‘¥½%¹‰½á%Ñ•´ì(€€€€€€€€€€€¥èUÕ¥èé¹•Ý}ØÐ ¤°(€€€€€€€€€€€É•¥Á¥•¹Ñ}Á¥±½Ñ}¥èÉ•¥Á¥•¹Ð°(€€€€€€€€€€€Í¡¥Á}¥èÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€­¥¹èÉ•Ä¹­¥¹°(€€€€€€€€€€€Í•¹‘•É}Á¥±½Ñ}¥èÑà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€ÍÕ‰©•ÐèÉ•Ä¹ÍÕ‰©•Ð¹ÑÉ¥´ ¤¹Ñ½}ÍÑÉ¥¹œ ¤°(€€€€€€€€€€€‰½‘äèÉ•Ä¹‰½‘ä¹ÑÉ¥´ ¤¹Ñ½}ÍÑÉ¥¹œ ¤°(€€€€€€€€€€€É•…è™…±Í”°(€€€€€€€€€€€É•…Ñ•‘}…Ðè¸°(€€€€€€€ôì(€€€€€€€µ…Ñ É…‘¥¼¹É•…Ñ•}¥¹‰½á}¥Ñ•´¡¥Ñ•´¤ì(€€€€€€€€€€€=¬¡Í…Ù•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéIQ°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èéÑ½}Ù…±Õ”¡Í…Ù•¤¹Õ¹ÝÉ…Á}½É}•±Í”¡ñ}ðÍ•É‘•}©Í½¸èé©Í½¸„¡íô¤¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰¥¹Ù…±¥‘}¥¹‰½á}¥Ñ•´ˆ°€‰µ•ÍÍ…”ˆè€‰MÕ‰©•Ð°‰½‘ä°½ÈÉ•¥Á¥•¹Ð¥Ì¥¹Ù…±¥¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡”¤€ôøÉÈ¡ÍÑ…ÑÕÌ¡”¤¤°(€€€€€€€ô(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡É•ÍÕ±Ð¤)ô()…Íå¹Œ™¸µ…É­}É…‘¥½}¥¹‰½á}É•… (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€…áÕ´èé•áÑÉ…ÐèéA…Ñ ¡¥¤è…áÕ´èé•áÑÉ…ÐèéA…Ñ ñUÕ¥ø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€µ…Ñ É…‘¥¼¹µ…É­}¥¹‰½á}É•…¡¥°Ñà¹ÕÍ•É}¥ ¤¤ì(€€€€€€€€€€€=¬¡Í…Ù•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé=,°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èéÑ½}Ù…±Õ”¡Í…Ù•¤¹Õ¹ÝÉ…Á}½É}•±Í”¡ñ}ðÍ•É‘•}©Í½¸èé©Í½¸„¡íô¤¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé5¥ÍÍ¥¹œ¤€ôøÉÈ¡MÑ…ÑÕÍ½‘”èé9=Q}=U9¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôøÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤°(€€€€€€€€€€€ÉÈ¡”¤€ôøÉÈ¡ÍÑ…ÑÕÌ¡”¤¤°(€€€€€€€ô(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡É•ÍÕ±Ð¤)ô()…Íå¹Œ™¸±¥ÍÑ}Í¡¥Á}‰±½‰Ì (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð‰±½‰Ì€ôÉ…‘¥¼¹±¥ÍÑ}‰±½‰Ì ¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð•¹Ñ¥Ñ±•µ•¹ÑÌ€ôÍÑ…Ñ”(€€€€€€€€€€€€¹½µµ•É¥…°(€€€€€€€€€€€€¹…Í}É•˜ ¤(€€€€€€€€€€€€¹…¹‘}Ñ¡•¸¡ñðŒ¹•Ñ}•¹Ñ¥Ñ±•µ•¹ÑÌ ¤¹½¬ ¤¹™±…ÑÑ•¸ ¤¤ì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø¡Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€‰Í¡¥ÀˆèÑà¹Í¡¥Á}¥ ¤°(€€€€€€€€€€€€‰‰±½‰Ìˆè‰±½‰Ì°(€€€€€€€€€€€€‰±½Õ‘}ÍÑ½É…•}ÕÍ•‘}‰åÑ•Ìˆè•¹Ñ¥Ñ±•µ•¹ÑÌ¹…Í}É•˜ ¤¹µ…À¡ñ•ð”¹±½Õ‘}ÍÑ½É…•}ÕÍ•‘}‰åÑ•Ì¤¹Õ¹ÝÉ…Á}½È À¤°(€€€€€€€€€€€€‰±½Õ‘}ÍÑ½É…•}ÅÕ½Ñ…}‰åÑ•Ìˆè•¹Ñ¥Ñ±•µ•¹ÑÌ¹…Í}É•˜ ¤¹µ…À¡ñ•ð”¹±½Õ‘}ÍÑ½É…•}ÅÕ½Ñ…}‰åÑ•Ì¤¹Õ¹ÝÉ…Á}½È À¤°(€€€€€€€€€€€€‰Á±…¹}Ñ¥•Èˆè•¹Ñ¥Ñ±•µ•¹ÑÌ¹…Í}É•˜ ¤¹µ…À¡ñ•ð”¹Á±…¹}Ñ¥•È¤°(€€€€€€€ô¤¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡ÁÉ¥Ù…Ñ”¡É•ÍÕ±Ð¤¤)ô()…Íå¹Œ™¸•Ñ}Í¡¥Á}‰±½ˆ (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€…áÕ´èé•áÑÉ…ÐèéA…Ñ ¡¥¤è…áÕ´èé•áÑÉ…ÐèéA…Ñ ñUÕ¥ø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•Ð€¡É•½É°‰åÑ•Ì¤€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€¥˜¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô„¹•áÁ¥É•Ì¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€±•Ð€¡É•½É°‰åÑ•Ì¤€ôµ…Ñ É…‘¥¼¹É•…‘}‰±½ˆ¡¥¤ì(€€€€€€€€€€€=¬¡É•ÍÕ±Ð¤€ôøÉ•ÍÕ±Ð°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé5¥ÍÍ¥¹œ¤€ôøÉ•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé9=Q}=U9¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôøÉ•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤°(€€€€€€€€€€€ÉÈ¡•ÉÉ½È¤€ôøÉ•ÑÕÉ¸ÉÈ¡ÍÑ…ÑÕÌ¡•ÉÉ½È¤¤°(€€€€€€€ôì(€€€€€€€¥˜É•½É¹Í¡¥Á}¥€„ôÑà¹Í¡¥Á}¥ ¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€€€€€ô(€€€€€€€=¬èèñ|°MÑ…ÑÕÍ½‘”ø ¡É•½É°‰åÑ•Ì¤¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì((€€€±•ÐµÕÐÉ•ÍÁ½¹Í”€ôI•ÍÁ½¹Í”èé¹•Ü¡…áÕ´èé‰½‘äèé	½‘äèé™É½´¡‰åÑ•Ì¤¤ì(€€€€©É•ÍÁ½¹Í”¹ÍÑ…ÑÕÍ}µÕÐ ¤€ôMÑ…ÑÕÍ½‘”èé=,ì(€€€É•ÍÁ½¹Í”¹¡•…‘•ÉÍ}µÕÐ ¤¹¥¹Í•ÉÐ (€€€€€€€¡•…‘•Èèé=9Q9Q}QeA°(€€€€€€€…áÕ´èé¡ÑÑÀèé!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰…ÁÁ±¥…Ñ¥½¸½½Ñ•ÐµÍÑÉ•…´ˆ¤°(€€€€¤ì(€€€É•ÍÁ½¹Í”¹¡•…‘•ÉÍ}µÕÐ ¤¹¥¹Í•ÉÐ (€€€€€€€¡•…‘•Èèé!}=9QI=0°(€€€€€€€…áÕ´èé¡ÑÑÀèé!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰ÁÉ¥Ù…Ñ”°¹¼µÍÑ½É”ˆ¤°(€€€€¤ì(€€€É•ÍÁ½¹Í”¹¡•…‘•ÉÍ}µÕÐ ¤¹¥¹Í•ÉÐ (€€€€€€€€‰àµ½¹Ñ•¹ÐµÑåÁ”µ½ÁÑ¥½¹Ìˆ°(€€€€€€€…áÕ´èé¡ÑÑÀèé!•…‘•ÉY…±Õ”èé™É½µ}ÍÑ…Ñ¥Œ ‰¹½Í¹¥™˜ˆ¤°(€€€€¤ì(€€€É•ÍÁ½¹Í”¹¡•…‘•ÉÍ}µÕÐ ¤¹¥¹Í•ÉÐ (€€€€€€€¡•…‘•Èèé=9Q9Q}19Q °(€€€€€€€…áÕ´èé¡ÑÑÀèé!•…‘•ÉY…±Õ”èé™É½µ}ÍÑÈ ™É•½É¹Í¥é•}‰åÑ•Ì¹Ñ½}ÍÑÉ¥¹œ ¤¤(€€€€€€€€€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èé%9QI91}MIYI}II=H¤ü°(€€€€¤ì(€€€=¬¡É•ÍÁ½¹Í”¤)ô()…Íå¹Œ™¸É•…Ñ•}Í¡¥Á}‰±½ˆ (€€€MÑ…Ñ”¡ÍÑ…Ñ”¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€)Í½¸¡É•Ä¤è)Í½¸ñÉ•…Ñ•	±½‰I•ÅÕ•ÍÐø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐÉ…‘¥¼€ôÍÑ…Ñ”¹É…‘¥¼¹…Í}É•˜ ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•Ð½µµ•É¥…°€ôÍÑ…Ñ”(€€€€€€€€€€€€¹½µµ•É¥…°(€€€€€€€€€€€€¹…Í}É•˜ ¤(€€€€€€€€€€€€¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€±•ÐÑà€ôÍÑ…Ñ”¹É•¥ÍÑÉä¹Í•±•Ñ}µ•µ‰•È¡„¹ÕÍ•È¤¹µ…Á}•ÉÈ¡ÍÑ…ÑÕÌ¤üì(€€€€€€€±•Ð¸€ô¹½Ü ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€¥˜¸€øô„¹•áÁ¥É•Ìì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èéU9UQ!=I%i¤ì(€€€€€€€ô(€€€€€€€±•Ð‰åÑ•Ì€ôµ…Ñ €¡É•Ä¹½¹Ñ•¹Ñ}‰…Í”ØÐ°É•Ä¹Ñ•áÐ¤ì(€€€€€€€€€€€€¡M½µ”¡ˆØÐ¤°|¤€ôøµ…Ñ ‘•½‘•}‰…Í”ØÑ}ÍÑ ™ˆØÐ¤ì(€€€€€€€€€€€€€€€=¬¡ˆ¤€ôøˆ°(€€€€€€€€€€€€€€€ÉÈ  ¤¤€ôøì(€€€€€€€€€€€€€€€€€€€É•ÑÕÉ¸=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰¥¹Ù…±¥‘}‰…Í”ØÐˆ°€‰µ•ÍÍ…”ˆè€‰½¹Ñ•¹Ñ}‰…Í”ØÐ¥Ì¹½ÐÙ…±¥‰…Í”ØÐ¸ˆô¤°(€€€€€€€€€€€€€€€€€€€€¤¤ì(€€€€€€€€€€€€€€€ô(€€€€€€€€€€€ô°(€€€€€€€€€€€€¡9½¹”°M½µ”¡ÑáÐ¤¤€ôøÑáÐ¹¥¹Ñ½}‰åÑ•Ì ¤°(€€€€€€€€€€€€¡9½¹”°9½¹”¤€ôøì(€€€€€€€€€€€€€€€É•ÑÕÉ¸=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé	}IEUMP°(€€€€€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰µ¥ÍÍ¥¹}½¹Ñ•¹Ðˆ°€‰µ•ÍÍ…”ˆè€‰AÉ½Ù¥‘”½¹Ñ•¹Ñ}‰…Í”ØÐ½ÈÑ•áÐ¸ˆô¤°(€€€€€€€€€€€€€€€€¤¤ì(€€€€€€€€€€€ô(€€€€€€€ôì(€€€€€€€¥˜‰åÑ•Ì¹±•¸ ¤€ø…ÉÕµ}‘½µ…¥¸èéÉ…‘¥¼èé5a}	1=	}	eQLì(€€€€€€€€€€€É•ÑÕÉ¸=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéAe1=}Q==}1I°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰‰±½‰}Ñ½½}±…É”ˆ°€‰µ•ÍÍ…”ˆè€‰	±½ˆ•á••‘ÌÍ¥¹±”µÕÁ±½…Í¥é”±¥µ¥Ð¸ˆô¤°(€€€€€€€€€€€€¤¤ì(€€€€€€€ô(€€€€€€€€¼¼I…‘¥½MÑ½É”Á•É™½ÉµÌÑ¡”…ÕÑ¡½É¥Ñ…Ñ¥Ù”LÅÕ½Ñ„É•Í•ÉÙ…Ñ¥½¸½¹±ä(€€€€€€€€¼¼…™Ñ•È¡•­¥¹œÝ¡•Ñ¡•ÈÑ¡”Í…µ”½¹Ñ•¹Ð¥Ì…±É•…‘äÁÉ•Í•¹Ð¸(€€€€€€€µ…Ñ É…‘¥¼¹ÁÕÑ}‰±½ˆ (€€€€€€€€€€€½µµ•É¥…°°(€€€€€€€€€€€Ñà¹ÕÍ•É}¥ ¤°(€€€€€€€€€€€É•Ä¹™¥±•¹…µ”°(€€€€€€€€€€€É•Ä¹½¹Ñ•¹Ñ}ÑåÁ”°(€€€€€€€€€€€€™‰åÑ•Ì°(€€€€€€€€€€€¸°(€€€€€€€€¤ì(€€€€€€€€€€€=¬ ¡‰±½ˆ°‘•‘ÕÁ±¥…Ñ•¤¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéIQ°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€€€€€€€€€‰‰±½ˆˆè‰±½ˆ°(€€€€€€€€€€€€€€€€€€€€‰‘•‘ÕÁ±¥…Ñ•ˆè‘•‘ÕÁ±¥…Ñ•°(€€€€€€€€€€€€€€€ô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé•¹¥•¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èé=I	%8°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì(€€€€€€€€€€€€€€€€€€€€‰•ÉÉ½Èˆè€‰±½Õ‘}ÍÑ½É…•}ÅÕ½Ñ…}•á••‘•ˆ°(€€€€€€€€€€€€€€€€€€€€‰µ•ÍÍ…”ˆè€‰	±½ˆÕÁ±½…É•©•Ñ•‰äÅÕ½Ñ„½ÈÙ…±¥‘…Ñ¥½¸¸ˆ(€€€€€€€€€€€€€€€ô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡MÑ½É•ÉÉ½Èèé1¥µ¥Ð¤€ôø=¬¡É…‘¥½}©Í½¹}É•ÍÁ½¹Í” (€€€€€€€€€€€€€€€MÑ…ÑÕÍ½‘”èéAe1=}Q==}1I°(€€€€€€€€€€€€€€€Í•É‘•}©Í½¸èé©Í½¸„¡ì€‰•ÉÉ½Èˆè€‰‰±½‰}Ñ½½}±…É”ˆ°€‰µ•ÍÍ…”ˆè€‰	±½ˆ•á••‘ÌÍÑ½É…”±¥µ¥Ð¸ˆô¤°(€€€€€€€€€€€€¤¤°(€€€€€€€€€€€ÉÈ¡”¤€ôøÉÈ¡ÍÑ…ÑÕÌ¡”¤¤°(€€€€€€€ô(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€=¬¡É•ÍÕ±Ð¤)ô(((m™œ¡Ñ•ÍÐ¥t(mÑ•ÍÑt)™¸É…•™Õ±}‘•Ñ…¡µ•¹Ñ}¥Í}•á…Ñ}…¹‘}ÁÉ•Í•ÉÙ•Í}¥¹™±¥¡Ñ}½Ý¹•ÉÍ¡¥À ¤ì(€€€±•Ð¥€ôUÕ¥èé¹•Ý}ØÐ ¤ì(€€€±•Ð•¹ÑÉä€ôÉŒèé¹•Ü ÅÔà¤ì(€€€±•ÐÝÉ½¹œ€ôÉŒèé¹•Ü ÉÔà¤ì(€€€±•Ðµ…À€ôÍÑèéÍå¹Œèé5ÕÑ•àèé¹•Ü¡ÍÑèé½±±•Ñ¥½¹Ìèé!…Í¡5…Àèé™É½´¡l¡¥°ÉŒèé±½¹” ™•¹ÑÉä¤¥t¤¤ì(€€€…ÍÍ•ÉÐ„¡‘•Ñ…¡}•á…Ð ™µ…À°¥°€™ÝÉ½¹œ¤¹¥Í}¹½¹” ¤¤ì(€€€±•Ð‘•Ñ…¡•€ô‘•Ñ…¡}•á…Ð ™µ…À°¥°€™•¹ÑÉä¤¹Õ¹ÝÉ…À ¤ì(€€€…ÍÍ•ÉÐ„¡ÉŒèéÁÑÉ}•Ä ™‘•Ñ…¡•°€™•¹ÑÉä¤¤ì(€€€…ÍÍ•ÉÐ„¡‘•Ñ…¡}•á…Ð ™µ…À°¥°€™•¹ÑÉä¤¹¥Í}¹½¹” ¤¤ì(€€€€¼¼Q¡”‘•Ñ…¡•½Ý¹•È­••ÁÌ¥ÑÌ±½…°Á•Éµ¥Ð½ÑÉ…¹ÍÁ½ÉÐ…±¥Ù”Õ¹Ñ¥°Ñ¡”(€€€€¼¼‰½Õ¹‘•±½Í”…ÑÑ•µÁÐ•¹‘Ì¸I•µ½Ù¥¹œ„µ…À•¹ÑÉä¥Ì¹½ÐÝ½É­•ÈÁÉ½½˜¸(€€€…ÍÍ•ÉÑ}•Ä„¡ÉŒèéÍÑÉ½¹}½Õ¹Ð ™•¹ÑÉä¤°€È¤ì)ô()¥µÁ°Q•Éµ¥¹…±•ÍÌì(€€€™¸É•µ½Ù” ™Í•±˜°¥èUÕ¥¤ì(€€€€€€€±•Ð•¹ÑÉä€ô¥˜±•Ð=¬¡µÕÐÍ•ÍÍ¥½¹Ì¤€ôÍ•±˜¹Í•ÍÍ¥½¹Ì¹±½¬ ¤ì(€€€€€€€€€€€Í•ÍÍ¥½¹Ì¹É•µ½Ù” ™¥¤(€€€€€€€ô•±Í”ì(€€€€€€€€€€€9½¹”(€€€€€€€ôì(€€€€€€€¥˜±•ÐM½µ”¡•¹ÑÉä¤€ô•¹ÑÉäì(€€€€€€€€€€€•¹ÑÉä(€€€€€€€€€€€€€€€€¹…¹•±±•(€€€€€€€€€€€€€€€€¹ÍÑ½É”¡ÑÉÕ”°ÍÑèéÍå¹Œèé…Ñ½µ¥Œèé=É‘•É¥¹œèéI•±•…Í”¤ì(€€€€€€€€€€€€¼¼1½…°…¹•±±…Ñ¥½¸É•±•…Í•Ì½¹±äÑ¡”‰É½ÝÍ•ÈÁ•Éµ¥Ð¸9•¥Ñ¡•È(€€€€€€€€€€€€¼¼‘¥Í½¹¹•Ð¹½È•áÁ¥ÉäÁÉ½Ù•ÌÑ¡”ÍÕÁ•ÉÙ¥Í½ÈÉ•…Á•Ñ¡”Ý½É­•È¸(€€€€€€€ô(€€€ô)ô)™¸Ñ•Éµ¥¹…±}•ÉÉ½È¡”èÉ…Ñ”èé¹…Ñ¥Ù•}‘•±¥Ù•Éäèé•±¥Ù•ÉåÉÉ½È¤€´øMÑ…ÑÕÍ½‘”ì(€€€µ…Ñ ”ì(€€€€€€€É…Ñ”èé¹…Ñ¥Ù•}‘•±¥Ù•Éäèé•±¥Ù•ÉåÉÉ½Èèé±…¥´¡”¤€ôøÍÑ…ÑÕÌ¡”¤°(€€€€€€€É…Ñ”èé¹…Ñ¥Ù•}‘•±¥Ù•Éäèé•±¥Ù•ÉåÉÉ½Èèé±½¬€ôøMÑ…ÑÕÍ½‘”èé=91%P°(€€€€€€€|€ôøMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1°(€€€ô)ô(m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐ½¹Í½±•=Á•¸ì(€€€É•Í½ÕÉ”èUÕ¥°(€€€Ù¥Í¥‰¥±¥ÑäèUÕ¥°(€€€Ñ½½°èUÕ¥°(€€€É…¹ÐèUÕ¥°(€€€½±ÌèÔÄØ°(€€€É½ÝÌèÔÄØ°)ô)…Íå¹Œ™¸Ñ•Éµ¥¹…±}½Á•¸ (€€€MÑ…Ñ”¡Ì¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€¡•…‘•ÉÌè!•…‘•É5…À°(€€€)Í½¸¡Ä¤è)Í½¸ñ½¹Í½±•=Á•¸ø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÍ•ÍÍ¥½¹}Á¥¸€ô„¹Í•ÍÍ¥½¹}Á¥¸¹½­}½È¡MÑ…ÑÕÍ½‘”èé=I	%8¤üì(€€€±•ÐÐ€ôÌ¹Ñ•Éµ¥¹…±Ì¹±½¹” ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€¥˜€…Í…µ•}™¥±•}½É¥¥¸ ™¡•…‘•ÉÌ°€™Ð¹½É¥¥¸¤ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€ô(€€€¥˜mÄ¹É•Í½ÕÉ”°Ä¹Ù¥Í¥‰¥±¥Ñä°Ä¹Ñ½½°°Ä¹É…¹Ñt(€€€€€€€€¹¥Ñ•È ¤(€€€€€€€€¹…¹ä¡UÕ¥èé¥Í}¹¥°¤(€€€€€€€ñð€„ Ä¸¸ôÔÀÀ¤¹½¹Ñ…¥¹Ì ™Ä¹½±Ì¤(€€€€€€€ñð€„ Ä¸¸ôÈÀÀ¤¹½¹Ñ…¥¹Ì ™Ä¹É½ÝÌ¤(€€€ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé	}IEUMP¤ì(€€€ô(€€€±•ÐÍ±½Ð€ôÐ(€€€€€€€€¹Í±½ÑÌ(€€€€€€€€¹±½¹” ¤(€€€€€€€€¹ÑÉå}…ÅÕ¥É•}½Ý¹• ¤(€€€€€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€±•ÐÉÕ¹Ñ¥µ”€ôÐ¹ÉÕ¹Ñ¥µ”¹±½¹” ¤ì(€€€±•ÐÍ•ÍÍ¥½¸€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€É…Ñ”èé¹…Ñ¥Ù•}Ñ•Éµ¥¹…°èéM•ÍÍ¥½¸èé½Á•¸ (€€€€€€€€€€€ÉÕ¹Ñ¥µ”¹…Í}É•˜ ¤°(€€€€€€€€€€€€™Ì¹É•¥ÍÑÉä°(€€€€€€€€€€€€™Ì¹…Ñ…±½œ ¤°(€€€€€€€€€€€É…Ñ”èé¹…Ñ¥Ù•}Ñ•Éµ¥¹…°èé=Á•¹I•ÅÕ•ÍÐì(€€€€€€€€€€€€€€€ÕÍ•Èè„¹ÕÍ•È°(€€€€€€€€€€€€€€€…½Õ¹Ñ}•áÁ¥É•Ìè„¹•áÁ¥É•Ì°(€€€€€€€€€€€€€€€É•Í½ÕÉ”èÄ¹É•Í½ÕÉ”°(€€€€€€€€€€€€€€€Ù¥Í¥‰¥±¥ÑäèÄ¹Ù¥Í¥‰¥±¥Ñä°(€€€€€€€€€€€€€€€Ñ½½°èÄ¹Ñ½½°°(€€€€€€€€€€€€€€€É…¹ÐèÄ¹É…¹Ð°(€€€€€€€€€€€€€€€½±ÌèÄ¹½±Ì°(€€€€€€€€€€€€€€€É½ÝÌèÄ¹É½ÝÌ°(€€€€€€€€€€€ô°(€€€€€€€€¤(€€€€€€€€¹µ…Á}•ÉÈ¡Ñ•Éµ¥¹…±}•ÉÉ½È¤(€€€ô¤(€€€€¹…Ý…¥Ð(€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üüì(€€€±•Ð¥€ôUÕ¥èé¹•Ý}ØÐ ¤ì(€€€±•Ð•áÁ¥É•Ì€ôÍ•ÍÍ¥½¸¹•áÁ¥É•Ì ¤ì(€€€±•Ð‘•±…ä€ô•áÁ¥É•Ì(€€€€€€€€¹¡•­•‘}ÍÕˆ¡¹½Ü ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤ü¤(€€€€€€€€¹™¥±Ñ•È¡ñáð€©à€ø€À¤(€€€€€€€€¹½­}½È¡MÑ…ÑÕÍ½‘”èé=91%P¤üì(€€€±•Ð…¹•±±•€ôÍ•ÍÍ¥½¸¹…¹•±}¡…¹‘±” ¤ì(€€€±•Ð•¹ÑÉä€ôÉŒèé¹•Ü¡Q•Éµ¥¹…±¹ÑÉäì(€€€€€€€½Ý¹•Èè„¹ÕÍ•È°(€€€€€€€…½Õ¹Ñ}•áÁ¥É•Ìè„¹•áÁ¥É•Ì°(€€€€€€€Í•ÍÍ¥½¹}Á¥¸°(€€€€€€€•áÁ¥É•Ì°(€€€€€€€…¹•±±•°(€€€€€€€Í•ÍÍ¥½¸èÍÑèéÍå¹Œèé5ÕÑ•àèé¹•Ü¡Í•ÍÍ¥½¸¤°(€€€€€€€}Í±½ÐèÍ±½Ð°(€€€ô¤ì(€€€ì(€€€€€€€±•ÐµÕÐÍ•ÍÍ¥½¹Ì€ôÐ(€€€€€€€€€€€€¹Í•ÍÍ¥½¹Ì(€€€€€€€€€€€€¹±½¬ ¤(€€€€€€€€€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€€€€€¥˜Í•ÍÍ¥½¹Ì¹½¹Ñ…¥¹Í}­•ä ™¥¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€ô(€€€€€€€Í•ÍÍ¥½¹Ì¹¥¹Í•ÉÐ¡¥°•¹ÑÉä¤ì(€€€ô(€€€±•ÐÝ•…¬€ôÉŒèé‘½Ý¹É…‘” ™Ð¤ì(€€€Ñ½­¥¼èéÍÁ…Ý¸¡…Íå¹Œµ½Ù”ì(€€€€€€€Ñ½­¥¼èéÑ¥µ”èéÍ±••À¡ÍÑèéÑ¥µ”èéÕÉ…Ñ¥½¸èé™É½µ}Í•Ì¡‘•±…ä¤¤¹…Ý…¥Ðì(€€€€€€€¥˜±•ÐM½µ”¡Ð¤€ôÝ•…¬¹ÕÁÉ…‘” ¤ì(€€€€€€€€€€€Ð¹É•µ½Ù”¡¥¤ì(€€€€€€€ô(€€€ô¤ì(€€€=¬¡ÁÉ¥Ù…Ñ”¡Í•É‘•}©Í½¸èé©Í½¸„¡ì‰Í•ÍÍ¥½¸ˆé¥°‰•áÁ¥É•Ìˆé•áÁ¥É•Íô¤¤¤)ô(m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡Ñ…œ€ô€‰ÑåÁ”ˆ°É•¹…µ•}…±°€ô€‰Í¹…­•}…Í”ˆ°‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)•¹Õ´½¹Í½±•%¹ÁÕÐì(€€€%¹ÁÕÐì‰åÑ•ÌèY•ŒñÔàøô°(€€€I•Í¥é”ì½±ÌèÔÄØ°É½ÝÌèÔÄØô°)ô(m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐ½¹Í½±•á¡…¹”ì(€€€Í•ÍÍ¥½¸èUÕ¥°(€€€¥¹ÁÕÐè=ÁÑ¥½¸ñ½¹Í½±•%¹ÁÕÐø°)ô(m‘•É¥Ù”¡•Í•É¥…±¥é”¥t(mÍ•É‘”¡‘•¹å}Õ¹­¹½Ý¹}™¥•±‘Ì¥t)ÍÑÉÕÐ½¹Í½±•±½Í”ì(€€€Í•ÍÍ¥½¸èUÕ¥°)ô)™¸Ñ•Éµ¥¹…±}•¹ÑÉä (€€€Ðè€™Q•Éµ¥¹…±•ÍÌ°(€€€„èY•É¥™¥•‘½Õ¹Ð°(€€€¥èUÕ¥°(¤€´øI•ÍÕ±ÐñÉŒñQ•Éµ¥¹…±¹ÑÉäø°MÑ…ÑÕÍ½‘”øì(€€€±•Ð•¹ÑÉä€ôÐ(€€€€€€€€¹Í•ÍÍ¥½¹Ì(€€€€€€€€¹±½¬ ¤(€€€€€€€€¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤ü(€€€€€€€€¹•Ð ™¥¤(€€€€€€€€¹±½¹• ¤(€€€€€€€€¹½­}½È¡MÑ…ÑÕÍ½‘”èé=91%P¤üì(€€€¥˜•¹ÑÉä¹½Ý¹•È€„ô„¹ÕÍ•È(€€€€€€€ñð•¹ÑÉä¹…½Õ¹Ñ}•áÁ¥É•Ì€„ô„¹•áÁ¥É•Ì(€€€€€€€ñð„¹Í•ÍÍ¥½¹}Á¥¸€„ôM½µ”¡•¹ÑÉä¹Í•ÍÍ¥½¹}Á¥¸¤(€€€ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€ô(€€€¥˜•¹ÑÉä¹…¹•±±•¹±½…¡ÍÑèéÍå¹Œèé…Ñ½µ¥Œèé=É‘•É¥¹œèéÅÕ¥É”¤(€€€€€€€ñð¹½Ü ¤¹¥Í}¹½¹•}½È¡ñ¹ð¸€øô•¹ÑÉä¹•áÁ¥É•Ì¤(€€€ì(€€€€€€€Ð¹É•µ½Ù”¡¥¤ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€ô(€€€=¬¡•¹ÑÉä¤)ô)…Íå¹Œ™¸Ñ•Éµ¥¹…±}•á¡…¹” (€€€MÑ…Ñ”¡Ì¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€¡•…‘•ÉÌè!•…‘•É5…À°(€€€)Í½¸¡Ä¤è)Í½¸ñ½¹Í½±•á¡…¹”ø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€ÕÍ”…ÉÕµ}‘½µ…¥¸èéÑ•Éµ¥¹…±}Ý¥É”èéí¥É•Ñ¥½¸°É…µ•ôì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÐ€ôÌ¹Ñ•Éµ¥¹…±Ì¹±½¹” ¤¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€¥˜€…Í…µ•}™¥±•}½É¥¥¸ ™¡•…‘•ÉÌ°€™Ð¹½É¥¥¸¤ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€ô(€€€±•Ð•¹ÑÉä€ôÑ•Éµ¥¹…±}•¹ÑÉä ™Ð°„¹±½¹” ¤°Ä¹Í•ÍÍ¥½¸¤üì(€€€±•Ð¥¹ÁÕÐ€ôÄ¹¥¹ÁÕÐ¹µ…À¡ñÙðµ…Ñ Øì(€€€€€€€½¹Í½±•%¹ÁÕÐèé%¹ÁÕÐì‰åÑ•Ìô€ôøÉ…µ”èé%¹ÁÕÐ¡‰åÑ•Ì¤°(€€€€€€€½¹Í½±•%¹ÁÕÐèéI•Í¥é”ì½±Ì°É½ÝÌô€ôøÉ…µ”èéI•Í¥é”ì½±Ì°É½ÝÌô°(€€€ô¤ì(€€€¥˜¥¹ÁÕÐ(€€€€€€€€¹…Í}É•˜ ¤(€€€€€€€€¹¥Í}Í½µ•}…¹¡ñÙðØ¹Ù…±¥‘…Ñ”¡¥É•Ñ¥½¸èéQ½½¹¹•Ñ½È¤¹¥Í}•ÉÈ ¤¤(€€€ì(€€€€€€€Ð¹É•µ½Ù”¡Ä¹Í•ÍÍ¥½¸¤ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé	}IEUMP¤ì(€€€ô(€€€±•ÐÉ•ÍÕ±Ð€ôÑ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€±•ÐµÕÐÍ•ÍÍ¥½¸€ô•¹ÑÉä¹Í•ÍÍ¥½¸¹ÑÉå}±½¬ ¤¹µ…Á}•ÉÈ¡ñ}ðMÑ…ÑÕÍ½‘”èé=91%P¤üì(€€€€€€€¥˜•¹ÑÉä¹…¹•±±•¹±½…¡ÍÑèéÍå¹Œèé…Ñ½µ¥Œèé=É‘•É¥¹œèéÅÕ¥É”¤ì(€€€€€€€€€€€Í•ÍÍ¥½¸¹±½Í” ¤ì(€€€€€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=91%P¤ì(€€€€€€€ô(€€€€€€€Í•ÍÍ¥½¸(€€€€€€€€€€€€¹•á¡…¹” ™Ì¹É•¥ÍÑÉä°€™Ì¹…Ñ…±½œ ¤°„¹ÕÍ•È°„¹•áÁ¥É•Ì°¥¹ÁÕÐ¹…Í}É•˜ ¤¤(€€€€€€€€€€€€¹µ…Á}•ÉÈ¡Ñ•Éµ¥¹…±}•ÉÉ½È¤(€€€ô¤(€€€€¹…Ý…¥Ðì(€€€µ…Ñ É•ÍÕ±Ðì(€€€€€€€=¬¡=¬¡M½µ”¡É…µ”èé=ÕÑÁÕÐ¡‰åÑ•Ì¤¤¤¤€ôøì(€€€€€€€€€€€=¬¡ÁÉ¥Ù…Ñ”¡Í•É‘•}©Í½¸èé©Í½¸„¡ì‰‰åÑ•Ìˆé‰åÑ•Ì°‰±½Í•ˆé™…±Í•ô¤¤¤(€€€€€€€ô(€€€€€€€=¬¡=¬¡9½¹”¤¤€ôø=¬¡ÁÉ¥Ù…Ñ”¡Í•É‘•}©Í½¸èé©Í½¸„¡ì‰‰åÑ•Ìˆémt°‰±½Í•ˆé™…±Í•ô¤¤¤°(€€€€€€€=¬¡=¬¡M½µ”¡É…µ”èé±½Í•¤¤¤€ôøì(€€€€€€€€€€€Ð¹É•µ½Ù”¡Ä¹Í•ÍÍ¥½¸¤ì(€€€€€€€€€€€=¬¡ÁÉ¥Ù…Ñ”¡Í•É‘•}©Í½¸èé©Í½¸„¡ì‰‰åÑ•Ìˆémt°‰±½Í•ˆéÑÉÕ•ô¤¤¤(€€€€€€€ô(€€€€€€€=¬¡ÉÈ¡”¤¤€ôøì(€€€€€€€€€€€Ð¹É•µ½Ù”¡Ä¹Í•ÍÍ¥½¸¤ì(€€€€€€€€€€€ÉÈ¡”¤(€€€€€€€ô(€€€€€€€|€ôøì(€€€€€€€€€€€Ð¹É•µ½Ù”¡Ä¹Í•ÍÍ¥½¸¤ì(€€€€€€€€€€€ÉÈ¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤(€€€€€€€ô(€€€ô)ô)…Íå¹Œ™¸Ñ•Éµ¥¹…±}±½Í” (€€€MÑ…Ñ”¡Ì¤èMÑ…Ñ”ñÉŒñ9…Ñ¥Ù•	É¥‘”øø°(€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€¡•…‘•ÉÌè!•…‘•É5…À°(€€€)Í½¸¡Ä¤è)Í½¸ñ½¹Í½±•±½Í”ø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€±•Ð„€ô…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•ÐÐ€ôÌ(€€€€€€€€¹Ñ•Éµ¥¹…±Ì(€€€€€€€€¹…Í}É•˜ ¤(€€€€€€€€¹½­}½È¡MÑ…ÑÕÍ½‘”èéMIY%}U9Y%1	1¤üì(€€€¥˜€…Í…µ•}™¥±•}½É¥¥¸ ™¡•…‘•ÉÌ°€™Ð¹½É¥¥¸¤ì(€€€€€€€É•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé=I	%8¤ì(€€€ô(€€€±•Ð•¹ÑÉä€ôÑ•Éµ¥¹…±}•¹ÑÉä¡Ð°„¹±½¹” ¤°Ä¹Í•ÍÍ¥½¸¤üì(€€€±•Ð•¹ÑÉä€ô‘•Ñ…¡}•á…Ð ™Ð¹Í•ÍÍ¥½¹Ì°Ä¹Í•ÍÍ¥½¸°€™•¹ÑÉä¤¹½­}½È¡MÑ…ÑÕÍ½‘”èé=91%P¤üì(€€€€¼¼MÑ½À…•ÁÑ¥¹œ¹•Ü‰É½ÝÍ•È•á¡…¹•Ì°‰ÕÐ­••ÀÑ¡”±½…°Á•Éµ¥Ð…¹(€€€€¼¼ÑÉ…¹ÍÁ½ÉÐ…±¥Ù”™½È½¹”‰½Õ¹‘•°ÕÉÉ•¹Ñ±ä…ÕÑ¡½É¥é•±½Í”…ÑÑ•µÁÐ¸(€€€€¼¼‘É½ÁÁ•!QQ@É•ÅÕ•ÍÐ‘½•Ì¹½Ð…¹•°Ñ¡”‰±½­¥¹œ±•…¹ÕÀÑ…Í¬¸(€€€Ñ½­¥¼èéÑ…Í¬èéÍÁ…Ý¹}‰±½­¥¹œ¡µ½Ù”ñðì(€€€€€€€¥˜±•Ð=¬¡µÕÐÍ•ÍÍ¥½¸¤€ô•¹ÑÉä¹Í•ÍÍ¥½¸¹ÑÉå}±½¬ ¤ì(€€€€€€€€€€€±•Ð|€ôÍ•ÍÍ¥½¸¹•á¡…¹” (€€€€€€€€€€€€€€€€™Ì¹É•¥ÍÑÉä°(€€€€€€€€€€€€€€€€™Ì¹…Ñ…±½œ ¤°(€€€€€€€€€€€€€€€„¹ÕÍ•È°(€€€€€€€€€€€€€€€„¹•áÁ¥É•Ì°(€€€€€€€€€€€€€€€M½µ” ™…ÉÕµ}‘½µ…¥¸èéÑ•Éµ¥¹…±}Ý¥É”èéÉ…µ”èé±½Í”¤°(€€€€€€€€€€€€¤ì(€€€€€€€€€€€Í•ÍÍ¥½¸¹±½Í” ¤ì(€€€€€€€ô•±Í”ì(€€€€€€€€€€€€¼¼¸¥¸µ™±¥¡Ð•á¡…¹”½Ý¹ÌÑ¡”ÑÉ…¹ÍÁ½ÉÐìÉ•Ù½­”¥ÑÌ±½…°(€€€€€€€€€€€€¼¼½¹Ñ¥¹Õ…Ñ¥½¸¥¹ÍÑ•…½˜½µÁ•Ñ¥¹œ½ÈÉ•Á±…å¥¹œÑ¡”±½Í”¸(€€€€€€€€€€€•¹ÑÉä(€€€€€€€€€€€€€€€€¹…¹•±±•(€€€€€€€€€€€€€€€€¹ÍÑ½É”¡ÑÉÕ”°ÍÑèéÍå¹Œèé…Ñ½µ¥Œèé=É‘•É¥¹œèéI•±•…Í”¤ì(€€€€€€€ô(€€€ô¤ì(€€€€¼¼1½…°‘¥Í½¹¹•Ñ¥½¸½¹±ä¸Ù•¸„É•…°Ý½É­•È…¬¥Ì¹½Ð¥¹‘•Á•¹‘•¹Ð(€€€€¼¼‘•Í•¹‘…¹Ð±½ÍÕÉ”…¹µÕÍÐ¹•Ù•ÈÉ•±•…Í”Ñ¡”¹…Ñ¥Ù”Q•Éµ¥¹…°±•…Í”¸(€€€=¬¡ÁÉ¥Ù…Ñ”¡Í•É‘•}©Í½¸èé©Í½¸„¡ì‰‘¥Í½¹¹•Ñ•ˆéÑÉÕ•ô¤¤¤)ô)…Íå¹Œ™¸Ñ•Éµ¥¹…±}…ÍÍ•Ð (€€€…ÕÑ è=ÁÑ¥½¸ñáÑ•¹Í¥½¸ñY•É¥™¥•‘½Õ¹Ðøø°(€€€…áÕ´èé•áÑÉ…ÐèéA…Ñ ¡¹…µ”¤è…áÕ´èé•áÑÉ…ÐèéA…Ñ ñMÑÉ¥¹œø°(¤€´øI•ÍÕ±ÐñI•ÍÁ½¹Í”°MÑ…ÑÕÍ½‘”øì(€€€…½Õ¹Ð¡…ÕÑ ¤üì(€€€±•Ð€¡µ¥µ”°‰½‘ä¤€ôµ…Ñ ¹…µ”¹…Í}ÍÑÈ ¤ì(€€€€€€€€‰áÑ•É´¹ÍÌˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½ÍÌì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½áÑ•É´¹ÍÌˆ¤°(€€€€€€€€¤°(€€€€€€€€‰áÑ•É´¹µ©Ìˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½©…Ù…ÍÉ¥ÁÐì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½áÑ•É´¹µ©Ìˆ¤°(€€€€€€€€¤°(€€€€€€€€‰…‘‘½¸µ™¥Ð¹µ©Ìˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½©…Ù…ÍÉ¥ÁÐì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½…‘‘½¸µ™¥Ð¹µ©Ìˆ¤°(€€€€€€€€¤°(€€€€€€€€‰Ñ•Éµ¥¹…°¹µ©Ìˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½©…Ù…ÍÉ¥ÁÐì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½Ñ•Éµ¥¹…°¹µ©Ìˆ¤°(€€€€€€€€¤°(€€€€€€€€‰Ñ•Éµ¥¹…°µÝ¥É”¹µ©Ìˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½©…Ù…ÍÉ¥ÁÐì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½Ñ•Éµ¥¹…°µÝ¥É”¹µ©Ìˆ¤°(€€€€€€€€¤°(€€€€€€€€‰Ñ•Éµ¥¹…°µ±¥•¹Ð¹µ©Ìˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½©…Ù…ÍÉ¥ÁÐì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½Ñ•Éµ¥¹…°µ±¥•¹Ð¹µ©Ìˆ¤°(€€€€€€€€¤°(€€€€€€€€‰áÑ•É´¹1%9Mˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½Á±…¥¸ì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½áÑ•É´¹1%9Mˆ¤°(€€€€€€€€¤°(€€€€€€€€‰…‘‘½¸µ™¥Ð¹1%9Mˆ€ôø€ (€€€€€€€€€€€€‰Ñ•áÐ½Á±…¥¸ì¡…ÉÍ•ÐõÕÑ˜´àˆ°(€€€€€€€€€€€¥¹±Õ‘•}ÍÑÈ„ ‰¹…Ñ¥Ù•}‰É¥‘•}…ÍÍ•ÑÌ½½¹Í½±”½…‘‘½¸µ™¥Ð¹1%9Mˆ¤°(€€€€€€€€¤°(€€€€€€€|€ôøÉ•ÑÕÉ¸ÉÈ¡MÑ…ÑÕÍ½‘”èé9=Q}=U9¤°(€€€ôì(€€€=¬¡…ÍÍ•Ð¡µ¥µ”°‰½‘ä¤¤)ô