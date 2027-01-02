//! Native Bridge read routes. Deliberately separate from the legacy router:
//! mount only behind qualified account-authentication middleware. Account
//! identity is an in-process extension, never a header or query parameter.
use arcum_domain::{
    common_authority::{Issuer, Target},
    execution_authority::{Capability, operation_digest},
    inventory::{InventoryResource, RelationRule, ResourceRelation, ResourceType},
    ship::{PilotKind, ShipContext, ShipRole},
    typed_read::{MAX_FILE_CREATE, ReadRequest, ReadTool},
};
use arcum_store::{
    StoreError,
    commercial::ship::ShipCommercial,
    ship_authority::{
        leases::JobSummary,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
        workspace::Workspace,
    },
};
use axum::{
    Extension, Json, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[path = "native_bridge_automation.rs"]
mod automation;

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
    pub(crate) fn session_pin(&self) -> Option<&[u8; 32]> {
        self.session_pin.as_ref()
    }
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

/// Trusted host composition only. Session pins never come from JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AmfUpstreamError {
    InvalidRequest,
    Denied,
    Unavailable,
    OutcomeUnknown,
}

pub type AmfUpstream = Arc<
    dyn Fn(
            &[u8; 32],
            &str,
            &str,
            u64,
            &str,
            serde_json::Value,
        ) -> Result<serde_json::Value, AmfUpstreamError>
        + Send
        + Sync,
>;

/// Explicit historical lab composition only. Its optional response cannot
/// prove whether a mutating request ran, so never classify None as a known
/// non-effect or retry it. The normal platform path returns typed outcomes.
pub type LegacyAmfUpstream = Arc<
    dyn Fn(&[u8; 32], &str, &str, u64, &str, serde_json::Value) -> Option<serde_json::Value>
        + Send
        + Sync,
>;

pub fn legacy_amf_upstream(upstream: LegacyAmfUpstream) -> AmfUpstream {
    Arc::new(move |pin, ship, pilot, expires, method, params| {
        upstream(pin, ship, pilot, expires, method, params).ok_or(if method == "amf/call" {
            AmfUpstreamError::OutcomeUnknown
        } else {
            AmfUpstreamError::Unavailable
        })
    })
}

fn amf_rpc(
    upstream: Option<&AmfUpstream>,
    pin: Option<&[u8; 32]>,
    ship: &str,
    pilot: &str,
    expires: u64,
    req: JsonRpcRequest,
) -> serde_json::Value {
    let Some((upstream, pin)) = upstream.zip(pin) else {
        return jsonrpc_err(req.id, -32003, "AMF unavailable", None);
    };
    match upstream(pin, ship, pilot, expires, &req.method, req.params) {
        Ok(result) => jsonrpc_ok(req.id, result),
        Err(AmfUpstreamError::InvalidRequest) => {
            jsonrpc_err(req.id, -32602, "Invalid AMF request", None)
        }
        Err(AmfUpstreamError::Denied) => jsonrpc_err(
            req.id,
            -32003,
            "AMF request refused; no result released",
            Some(serde_json::json!({"outcome":"refused","retryable":false})),
        ),
        Err(AmfUpstreamError::Unavailable) => jsonrpc_err(
            req.id,
            -32005,
            "AMF unavailable before submission or during discovery",
            Some(serde_json::json!({"outcome":"unavailable","retryable":false})),
        ),
        Err(AmfUpstreamError::OutcomeUnknown) => jsonrpc_err(
            req.id,
            -32004,
            "AMF operation outcome unknown; do not retry automatically",
            Some(serde_json::json!({"outcome":"unknown","retryable":false})),
        ),
    }
}

pub struct NativeBridge {
    #[cfg(unix)]
    vault_custody: Option<arcum_domain::vault_custody::VaultCustodyClient>,
    amf_upstream: Option<AmfUpstream>,
    registry: ShipRuntimeRegistry,
    catalog: BridgeCatalog,
    commercial: Option<ShipCommercial>,
    vault: Option<arcum_store::vault::VaultStore>,
    radio: Option<arcum_store::radio::RadioStore>,
    accounts: Option<Arc<crate::native_accounts::AccountService>>,
    account_first: bool,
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
    /// Explicitly configure a laboratory Vault custody broker at startup.
    /// The default is disabled; live runtime does not install this client.
    #[cfg(unix)]
    pub fn with_lab_vault_custody(
        mut self,
        client: arcum_domain::vault_custody::VaultCustodyClient,
    ) -> Self {
        self.vault_custody = Some(client);
        self
    }

    /// Install the trusted Zero Horizon consumer during startup only.
    pub fn with_amf_upstream(mut self, upstream: AmfUpstream) -> Self {
        self.amf_upstream = Some(upstream);
        self
    }

    pub fn new(registry: ShipRuntimeRegistry, catalog: BridgeCatalog) -> Self {
        Self {
            #[cfg(unix)]
            vault_custody: None,
            registry,
            catalog,
            commercial: None,
            vault: None,
            radio: None,
            accounts: None,
            account_first: false,
            connectors: None,
            amf_upstream: None,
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
    pub fn with_accounts(mut self, accounts: Arc<crate::native_accounts::AccountService>) -> Self {
        self.accounts = Some(accounts);
        self.account_first = true;
        self
    }
    pub(crate) fn take_accounts(&mut self) -> Option<Arc<crate::native_accounts::AccountService>> {
        self.accounts.take()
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
        let router = Router::new()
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
            .route(
                "/v4/enroll/tokens",
                post(phase8_install_token).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route("/v4/enroll/identity/{resource}",get(phase8_identity_view))
            .route("/v4/agent/audit", get(phase8_agent_audit_view))
            .route("/v4/enroll/renew-token",post(phase8_renew_token).layer(axum::extract::DefaultBodyLimit::max(1024)))
            .route(
                "/v4/enroll/revoke",
                post(phase8_revoke).layer(axum::extract::DefaultBodyLimit::max(1024)),
            )
            .route("/v4/ship/jobs", get(jobs))
            .route("/v4/ship", get(ship))
            .route("/v4/ship/inventory", get(inventory))
            .route("/v4/ship/workspace", get(workspace))
            .route("/v4/ship/entitlements", get(entitlements))
            .route("/v4/gateway/catalog", get(gateway::catalog))
            .route(
                "/v4/gateway/providers",
                post(gateway::register).layer(axum::extract::DefaultBodyLimit::max(8192)),
            )
            .route(
                "/v4/gateway/providers/{id}/test",
                post(gateway::test_provider).layer(axum::extract::DefaultBodyLimit::max(32768)),
            )
            .route(
                "/v4/gateway/invoke",
                post(gateway::invoke).layer(axum::extract::DefaultBodyLimit::max(65536)),
            )
            .route(
                "/v4/gateway/providers/{id}",
                axum::routing::delete(gateway::remove),
            )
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
            .route("/v4/connectors", get(list_connectors))
            .route("/v4/terminal/orders", get(orders));
        let accounts = self.accounts.clone();
        let state = Arc::new(self);
        let app = automation::routes(router)
            .route_layer(axum::middleware::from_fn(crate::pagination::paginate_lists))
            .route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                automation::record_existing_mutations,
            ))
            .with_state(state);
        if let Some(accounts) = accounts {
            app.merge(crate::native_accounts::user_router(accounts))
        } else {
            app
        }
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
    account_first: bool,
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
            account_first: state.account_first,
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

        // Separate upstream methods never fall through to local connector execution.
        if matches!(req.method.as_str(), "amf/status" | "amf/call") {
            let ship = ctx.ship_id();
            let pilot = ctx.user_id();
            if ship.is_nil()
                || pilot.is_nil()
                || a.active_ship_id != Some(ship)
                || !a.ships.contains(&ship)
                || a.user != pilot
            {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(amf_rpc(
                state.amf_upstream.as_ref(),
                a.session_pin.as_ref(),
                &ship.to_string(),
                &pilot.to_string(),
                a.expires,
                req,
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
                    let text =
                        serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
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

                // Phase 6: AI Pilot destructive or mutating connector tools require Master approval.
                let mut ai_authorized_by = None;
                if ctx.pilot_kind() == PilotKind::AiAgent {
                    let lower = tool.name.to_ascii_lowercase();
                    let risky = [
                        "delete",
                        "remove",
                        "destroy",
                        "drop",
                        "write",
                        "update",
                        "create",
                        "deploy",
                        "mutate",
                        "disable",
                        "revoke",
                        "terminate",
                        "restart",
                        "stop",
                        "exec",
                        "transfer",
                        "purge",
                        "kill",
                    ]
                    .iter()
                    .any(|word| lower.contains(word));
                    if risky {
                        let approval_id = match req.params.get("approval_id") {
                            None | Some(serde_json::Value::Null) => None,
                            Some(v) => match v.as_str().and_then(|x| Uuid::parse_str(x).ok()) {
                                Some(id) => Some(id),
                                None => {
                                    return Ok(jsonrpc_err(
                                        req.id,
                                        -32602,
                                        "Invalid approval_id",
                                        None,
                                    ));
                                }
                            },
                        };
                        let payload = serde_json::json!({
                            "connector_id": conn.id,
                            "tool_id": tool.id,
                            "tool_name": tool.name,
                            "arguments": arguments,
                        });
                        match automation::gate_ai(
                            &state,
                            &ctx,
                            "connector.mutate",
                            &format!("{}/{}", conn.name, tool.name),
                            payload,
                            approval_id,
                            n,
                        ) {
                            Ok(master) => ai_authorized_by = master,
                            Err(data) => {
                                return Ok(jsonrpc_err(
                                    req.id,
                                    -32003,
                                    "Master approval required",
                                    Some(data),
                                ));
                            }
                        }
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
                    "acted_by_pilot_id": ctx.user_id(),
                    "authorized_by_master_id": ai_authorized_by,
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
                                "tokens_used": log.tokens_used,
                                "spend_cents": log.spend_cents,
                                "latency_ms": log.latency_ms
                            }
                        }
                    }),
                ))
            }
            _ => Ok(jsonrpc_err(
                req.id,
                -32601,
                format!("Method not found: {}", req.method),
                None,
            )),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(payload))
}

async fn list_connector_grants(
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
        let grants = store.list_pilot_grants(&ctx).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ConnectorGrantsView {
            ship: ctx.ship_id(),
            grants,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn upsert_connector_grant(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<UpsertConnectorGrantRequest>,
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
        let cleaned_tools: Vec<String> = req
            .allowed_tools
            .into_iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        let grant = arcum_domain::connectors::ConnectorPilotGrant {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            pilot_id: req.pilot_id,
            connector_id: req.connector_id,
            allowed_tools: cleaned_tools,
            rate_limit_per_min: req.rate_limit_per_min,
            token_limit_monthly: req.token_limit_monthly,
            spend_limit_cents_monthly: req.spend_limit_cents_monthly,
            expires_at: req.expires_at,
            active: req.active,
            created_at: n,
            updated_at: n,
        };
        if grant.validate().is_err() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let saved = store.upsert_pilot_grant(&ctx, &grant).map_err(status)?;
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

async fn list_mcp_logs(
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
        let logs = store.list_invocation_logs(&ctx, 0).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(McpLogsView {
            ship: ctx.ship_id(),
            logs,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn entitlements(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let c = state
            .commercial
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let ent = c.read_entitlements(&ctx).map_err(status)?;
        // Revalidate membership after crossing the distinct commercial RACK.
        if state.registry.select_member(a.user).map_err(status)? != ctx {
            return Err(StatusCode::CONFLICT);
        }
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(ent)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Serialize)]
struct OrdersView {
    ship: Uuid,
    orders: Vec<arcum_store::commercial::ship::orders::OrderSummary>,
}
async fn orders(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let c = state
            .commercial
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let orders = c.own_orders(&ctx).map_err(status)?;
        // Revalidate membership after crossing the distinct commercial RACK.
        if state.registry.select_member(a.user).map_err(status)? != ctx {
            return Err(StatusCode::CONFLICT);
        }
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(OrdersView {
            ship: ctx.ship_id(),
            orders,
        })
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallTokenRequest {
    resource: Option<Uuid>,
    read: bool,
    write: bool,
    expires_at: u64,
}
async fn install_token(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<InstallTokenRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let (store, origin) = s
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || origins.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = store.clone();
    let result = tokio::task::spawn_blocking(move || {
        let ctx = s.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if q.resource.is_none() {
            if let Some(c) = s.commercial.as_ref() {
                if let Err(err) = c.check_inventory_allowance(1) {
                    if matches!(err, StoreError::Denied) {
                        return Ok::<_, StatusCode>((
                            StatusCode::FORBIDDEN,
                            serde_json::json!({
                                "error": "inventory_limit_exceeded",
                                "message": "Ship inventory limit reached; upgrade subscription plan to enroll more resources"
                            }),
                        ));
                    }
                    return Err(status(err));
                }
            }
        }
        let token = store
            .issue_install(&ctx, q.resource, q.read, q.write, q.expires_at, n)
            .map_err(status)?;
        Ok::<_, StatusCode>((
            StatusCode::OK,
            serde_json::json!({"token":token,"expires_at":q.expires_at}),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8TokenRequest {
    expected_ship: Option<Uuid>,
    count: u16,
    expires_at: u64,
}
async fn phase8_install_token(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<Phase8TokenRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let (store, origin) = s
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || origins.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = store.clone();
    let result=tokio::task::spawn_blocking(move||{
        let ctx=s.registry.select_member(a.user).map_err(status)?;
        let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n>=a.expires{return Err(StatusCode::UNAUTHORIZED);}
        if q.expected_ship.is_some_and(|id|id!=ctx.ship_id()){return Err(StatusCode::CONFLICT);}
        if !arcum_store::ship_authority::enrollment::phase8_token_bounds(q.count,q.expires_at,n){
            return Err(StatusCode::BAD_REQUEST);
        }
        if let Some(c)=s.commercial.as_ref(){c.check_inventory_allowance(u32::from(q.count)).map_err(status)?;}
        let token=store.issue_phase8_install(&ctx,q.count,q.expires_at,n).map_err(status)?;
        Ok::<_,StatusCode>(serde_json::json!({"token":token,"count":q.count,"expires_at":q.expires_at,"initial_permissions":"read-only"}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    let mut response = Json(result).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8RenewRequest{
    expected_ship:Uuid,
    resource:Uuid,
    generation:Uuid,
    expires_at:u64,
}
async fn phase8_renew_token(
    State(s):State<Arc<NativeBridge>>,
    auth:Option<Extension<VerifiedAccount>>,
    headers:HeaderMap,
    Json(q):Json<Phase8RenewRequest>,
)->Result<Response,StatusCode>{
    let a=account(auth)?;
    let (store,origin)=s.install_tokens.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut origins=headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v|v.to_str().ok())!=Some(origin.as_str())||origins.next().is_some(){return Err(StatusCode::FORBIDDEN);}
    let store=store.clone();
    let result=tokio::task::spawn_blocking(move||{
        let ctx=s.registry.select_member(a.user).map_err(status)?;
        let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n>=a.expires || a.active_ship_id!=Some(ctx.ship_id()) || !a.ships.contains(&ctx.ship_id()){
            return Err(StatusCode::FORBIDDEN);
        }
        if q.expected_ship!=ctx.ship_id(){return Err(StatusCode::CONFLICT);}
        let token=store.issue_phase8_renewal(&ctx,q.resource,q.generation,q.expires_at,n).map_err(status)?;
        Ok::<_,StatusCode>(serde_json::json!({"token":token,"count":1,"expires_at":q.expires_at,"initial_permissions":"read-only","renewal":true}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    let mut response=Json(result).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn phase8_identity_view(
    State(s):State<Arc<NativeBridge>>,
    auth:Option<Extension<VerifiedAccount>>,
    axum::extract::Path(resource):axum::extract::Path<Uuid>,
)->Result<Response,StatusCode>{
    let a=account(auth)?;
    let store=s.install_tokens.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?.0.clone();
    let view=tokio::task::spawn_blocking(move||{
        let ctx=s.registry.select_member(a.user).map_err(status)?;
        let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n>=a.expires || a.active_ship_id!=Some(ctx.ship_id()) || !a.ships.contains(&ctx.ship_id()) {
            return Err(StatusCode::FORBIDDEN);
        }
        store.phase8_identity_view(&ctx,resource,n).map_err(status)
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    let mut response=Json(view).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));
    Ok(response)
}

// The Master reads only recent audit metadata for the current Ship.
// Signed self-reported evidence is not independent workload closure or
// authority. Never expose raw signatures or secret-bearing payloads.
async fn phase8_agent_audit_view(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a=account(auth)?;
    let view=tokio::task::spawn_blocking(move || {
        let ctx=s.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n>=a.expires)
            || a.active_ship_id!=Some(ctx.ship_id()) || !a.ships.contains(&ctx.ship_id())
            || ctx.role()!=ShipRole::Master
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let events=s.registry.list_agent_audit(&ctx).map_err(status)?;
        let current=s.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n>=a.expires) || current!=ctx {
            return Err(StatusCode::FORBIDDEN);
        }
        let visible: Vec<_>=events.into_iter().map(|e|serde_json::json!({
            "id":e.id,"resource":e.resource,"connector":e.connector,
            "generation":e.generation,"observed_at":e.observed_at,"kind":e.kind,"code":e.code
        })).collect();
        Ok::<_,StatusCode>(serde_json::json!({"ship":ctx.ship_id(),"events":visible,
            "source":"signed_device_self_report","closure_authority":false}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    let mut response=Json(view).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL,header::HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8RevokeRequest {
    resource: Uuid,
    generation: Uuid,
    request: Uuid,
}
async fn phase8_revoke(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<Phase8RevokeRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let (store, origin) = s
        .install_tokens
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let mut origins = headers.get_all(header::ORIGIN).iter();
    if origins.next().and_then(|v| v.to_str().ok()) != Some(origin.as_str())
        || origins.next().is_some()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let store = store.clone();
    tokio::task::spawn_blocking(move || {
        let ctx = s.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        store
            .revoke_phase8_install(&ctx, q.resource, q.generation, q.request, n)
            .map_err(status)?;
        Ok::<_, StatusCode>(())
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn file_script(auth: Option<Extension<VerifiedAccount>>) -> Result<Response, StatusCode> {
    account(auth)?;
    Ok(asset(
        "text/javascript; charset=utf-8",
        include_str!("native_bridge_assets/server-files.js"),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBody {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    operation: arcum_domain::typed_read::ReadRequest,
    #[serde(default)]
    payload: Vec<u8>,
}
fn same_file_origin(headers: &HeaderMap, expected: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    origins
        .next()
        .and_then(|v| v.to_str().ok())
        .is_some_and(|got| crate::native_runtime::origin_allowed(got, expected))
        && origins.next().is_none()
}

fn file_device(
    workspace: &arcum_store::ship_authority::workspace::Workspace,
) -> Option<(Uuid, u64)> {
    let server = workspace.server.as_ref()?;
    Some((server.connector?, server.generation?))
}

fn file_tool_version(
    workspace: &arcum_store::ship_authority::workspace::Workspace,
    request: &FileBody,
    checked: u64,
) -> Option<u64> {
    use arcum_store::ship_authority::workspace::Availability;
    if checked >= workspace.visibility_expires
        || workspace
            .server
            .as_ref()
            .and_then(|server| server.expires_at)
            .is_some_and(|expires| checked >= expires)
    {
        return None;
    }
    workspace.tools.iter().find_map(|tool| {
        (tool.id == request.tool
            && tool.operation == request.operation.kind()
            && tool.grants.contains(&request.grant)
            && matches!(tool.availability, Availability::Candidate)
            && tool.valid_until.is_some_and(|expires| checked < expires))
        .then_some(tool.version)
    })
}

struct FileAuthorization {
    context: ShipContext,
    workspace: Workspace,
    device: (Uuid, u64),
    tool_version: u64,
}

fn authorize_file(
    bridge: &NativeBridge,
    account: VerifiedAccount,
    request: &FileBody,
    unavailable: StatusCode,
) -> Result<FileAuthorization, StatusCode> {
    let started = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if started >= account.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let (context, workspace) = bridge
        .registry
        .workspace_with_member(
            account.user,
            &bridge.catalog(),
            request.visibility,
            request.resource,
            started,
        )
        .map_err(status)?;
    let checked = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if checked >= account.expires {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let tool_version = file_tool_version(&workspace, request, checked).ok_or(unavailable)?;
    let device = file_device(&workspace).ok_or(unavailable)?;
    Ok(FileAuthorization {
        context,
        workspace,
        device,
        tool_version,
    })
}

impl FileAuthorization {
    fn matches(&self, other: &Self) -> bool {
        self.context == other.context
            && self.workspace.resource == other.workspace.resource
            && self.device == other.device
            && self.tool_version == other.tool_version
    }
}

fn run_file(
    bridge: &NativeBridge,
    account: VerifiedAccount,
    request: &FileBody,
    before: &FileAuthorization,
) -> Result<crate::native_files::CompletedFile, StatusCode> {
    let runtime = bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let output = crate::native_files::execute_with_job(
        runtime.runtime.provider().as_ref(),
        &bridge.registry,
        &bridge.catalog(),
        &before.context,
        crate::native_files::Request {
            resource: &before.workspace.resource,
            tool: request.tool,
            grant: request.grant,
            operation: &request.operation,
            payload: &request.payload,
            account_expires: account.expires,
            visibility_expires: before.workspace.visibility_expires,
        },
    )
    .map_err(|error| match error {
        crate::native_delivery::DeliveryError::Claim(error) => status(error),
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    // A completed native operation does not authorize disclosure by itself.
    let after = authorize_file(bridge, account, request, StatusCode::CONFLICT)?;
    if !before.matches(&after) {
        return Err(StatusCode::CONFLICT);
    }
    Ok(output)
}

fn admit_file_worker(
    bridge: &NativeBridge,
    headers: &HeaderMap,
) -> Result<tokio::sync::OwnedSemaphorePermit, StatusCode> {
    let mount = bridge
        .files
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(headers, &mount.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    Arc::clone(&mount.slots)
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn files(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<FileBody>,
) -> Result<Response, StatusCode> {
    let account = account(auth)?;
    let permit = admit_file_worker(&bridge, &headers)?;
    let completed = tokio::task::spawn_blocking(move || {
        // Keep the slot until native processing ends, even if HTTP disconnects.
        let _permit = permit;
        let before = authorize_file(&bridge, account.clone(), &request, StatusCode::FORBIDDEN)?;
        run_file(&bridge, account.clone(), &request, &before)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(serde_json::json!({"bytes":completed.bytes})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyFileBody {
    source: CopyEndpoint,
    destination: CopyEndpoint,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CopyEndpoint {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileGrant {
    tool: Uuid,
    grant: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveFileBody {
    source: CopyEndpoint,
    destination: CopyEndpoint,
    stat: FileGrant,
    remove: FileGrant,
}

#[derive(Deserialize)]
struct MoveSourceStat {
    identity: [u8; 32],
    size_bytes: u64,
}

impl CopyEndpoint {
    fn request(&self, operation: ReadRequest, payload: Vec<u8>) -> FileBody {
        FileBody {
            resource: self.resource,
            visibility: self.visibility,
            tool: self.tool,
            grant: self.grant,
            operation,
            payload,
        }
    }

    fn request_with_grant(&self, grant: FileGrant, operation: ReadRequest) -> FileBody {
        let mut request = self.request(operation, Vec::new());
        request.tool = grant.tool;
        request.grant = grant.grant;
        request
    }
}

async fn copy_file(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<CopyFileBody>,
) -> Result<Response, StatusCode> {
    transfer_file(bridge, account(auth)?, headers, request, None).await
}

async fn move_resource_file(
    State(bridge): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(request): Json<MoveFileBody>,
) -> Result<Response, StatusCode> {
    transfer_file(
        bridge,
        account(auth)?,
        headers,
        CopyFileBody {
            source: request.source,
            destination: request.destination,
        },
        Some((request.stat, request.remove)),
    )
    .await
}

// Separate the destination recheck from source dispatch so a failed
// recheck cannot accidentally become an unconfirmed removal attempt.
fn remove_after_destination_recheck<T>(
    recheck: impl FnOnce() -> Result<(), StatusCode>,
    remove: impl FnOnce() -> Option<T>,
) -> Result<Option<T>, StatusCode> {
    recheck()?;
    Ok(remove())
}

#[cfg(test)]
#[test]
fn move_removal_requires_fresh_destination_before_dispatch() {
    for status in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::CONFLICT,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        assert_eq!(
            remove_after_destination_recheck(
                || Err(status),
                || -> Option<()> { panic!("source removal dispatched after destination denial") }
            ),
            Err(status)
        );
    }
    let checked = std::cell::Cell::new(false);
    assert_eq!(
        remove_after_destination_recheck(
            || {
                checked.set(true);
                Ok(())
            },
            || {
                assert!(checked.get());
                Some(7)
            },
        ),
        Ok(Some(7))
    );
    assert_eq!(
        remove_after_destination_recheck(|| Ok(()), || None::<()>),
        Ok(None)
    );
}

async fn transfer_file(
    bridge: Arc<NativeBridge>,
    account: VerifiedAccount,
    headers: HeaderMap,
    request: CopyFileBody,
    move_grants: Option<(FileGrant, FileGrant)>,
) -> Result<Response, StatusCode> {
    let permit = admit_file_worker(&bridge, &headers)?;
    if request.source.resource == request.destination.resource {
        return Err(StatusCode::BAD_REQUEST);
    }
    let response = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let source = request.source.request(
            ReadRequest::FileRead {
                path: request.source.path.clone(),
                offset: 0,
                length: MAX_FILE_CREATE + 1,
            },
            Vec::new(),
        );
        let create = |payload: Vec<u8>| {
            request.destination.request(
                ReadRequest::FileCreate {
                    path: request.destination.path.clone(),
                    length: payload.len() as u32,
                    content_digest: operation_digest(&payload),
                },
                payload,
            )
        };
        let empty = create(Vec::new());
        for request in [&source, &empty] {
            request
                .operation
                .validate_payload(&request.payload)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
        }
        let destination_before =
            authorize_file(&bridge, account.clone(), &empty, StatusCode::FORBIDDEN)?;
        let source_before =
            authorize_file(&bridge, account.clone(), &source, StatusCode::FORBIDDEN)?;
        if source_before.context != destination_before.context {
            return Err(StatusCode::CONFLICT);
        }

        let removal = if let Some((stat_grant, remove_grant)) = move_grants {
            let stat = request.source.request_with_grant(
                stat_grant,
                ReadRequest::FileStat {
                    path: request.source.path.clone(),
                },
            );
            let stat_before =
                authorize_file(&bridge, account.clone(), &stat, StatusCode::FORBIDDEN)?;
            if stat_before.context != source_before.context
                || stat_before.device != source_before.device
                || stat_before.workspace.resource != source_before.workspace.resource
            {
                return Err(StatusCode::CONFLICT);
            }
            let stat = run_file(&bridge, account.clone(), &stat, &stat_before)?;
            let snapshot: MoveSourceStat =
                serde_json::from_slice(&stat.bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if snapshot.identity == [0; 32] {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            if snapshot.size_bytes > u64::from(MAX_FILE_CREATE) {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            let remove = request.source.request_with_grant(
                remove_grant,
                ReadRequest::FileRemove {
                    path: request.source.path.clone(),
                    expected_digest: operation_digest(&[]),
                    expected_identity: Some(snapshot.identity),
                },
            );
            let remove_before =
                authorize_file(&bridge, account.clone(), &remove, StatusCode::FORBIDDEN)?;
            if remove_before.context != source_before.context
                || remove_before.device != source_before.device
                || remove_before.workspace.resource != source_before.workspace.resource
            {
                return Err(StatusCode::CONFLICT);
            }
            Some((remove, remove_before, snapshot))
        } else {
            None
        };

        let read = run_file(&bridge, account.clone(), &source, &source_before)?;
        if read.bytes.len() > MAX_FILE_CREATE as usize {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if removal
            .as_ref()
            .is_some_and(|(_, _, snapshot)| snapshot.size_bytes != read.bytes.len() as u64)
        {
            return Err(StatusCode::CONFLICT);
        }
        let destination = create(read.bytes);
        let destination_current = authorize_file(
            &bridge,
            account.clone(),
            &destination,
            StatusCode::FORBIDDEN,
        )?;
        if !destination_before.matches(&destination_current) {
            return Err(StatusCode::CONFLICT);
        }
        let written = run_file(&bridge, account.clone(), &destination, &destination_current)?;
        let mut response = serde_json::json!({
            "copied_bytes": destination.payload.len(),
            "source_job": read.job,
            "destination_job": written.job,
        });
        if let Some((mut removal, original, snapshot)) = removal {
            removal.operation = ReadRequest::FileRemove {
                path: request.source.path,
                expected_digest: operation_digest(&destination.payload),
                expected_identity: Some(snapshot.identity),
            };
            let current = authorize_file(&bridge, account.clone(), &removal, StatusCode::FORBIDDEN);
            let removed = match current {
                Ok(current) if original.matches(&current) => {
                    // Source authorization may have taken long enough for the
                    // destination binding or grant to change. Refuse removal
                    // before dispatch if that authority no longer matches.
                    remove_after_destination_recheck(
                        || {
                            let guard = authorize_file(
                                &bridge,
                                account.clone(),
                                &destination,
                                StatusCode::CONFLICT,
                            )?;
                            if !destination_current.matches(&guard) {
                                return Err(StatusCode::CONFLICT);
                            }
                            Ok(())
                        },
                        || run_file(&bridge, account.clone(), &removal, &current).ok(),
                    )?
                }
                _ => None,
            };
            let destination_after =
                authorize_file(&bridge, account.clone(), &destination, StatusCode::CONFLICT)?;
            if !destination_current.matches(&destination_after) {
                return Err(StatusCode::CONFLICT);
            }
            response["source_removal"] = serde_json::json!(if removed.is_some() {
                "confirmed"
            } else {
                "unconfirmed"
            });
            if let Some(completed) = removed {
                response["removal_job"] = serde_json::json!(completed.job);
            }
        }
        Ok::<_, StatusCode>(response)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(response))
}

#[cfg(test)]
#[test]
fn file_runtime_origin_is_exact_and_single() {
    use axum::http::HeaderValue;
    let expected = "https://lab.example:8443";
    assert!(crate::native_runtime::valid_origin(expected));
    let mut hs = HeaderMap::new();
    assert!(!same_file_origin(&hs, expected));
    hs.insert(header::ORIGIN, HeaderValue::from_static("null"));
    assert!(!same_file_origin(&hs, expected));
    hs.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://other.example:8443"),
    );
    assert!(!same_file_origin(&hs, expected));
    hs.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://lab.example:8443"),
    );
    assert!(same_file_origin(&hs, expected));
    hs.append(
        header::ORIGIN,
        HeaderValue::from_static("https://lab.example:8443"),
    );
    assert!(!same_file_origin(&hs, expected));
}

#[cfg(test)]
#[test]
fn file_output_requires_current_exact_tool_and_device() {
    use arcum_domain::{
        execution_authority::Capability,
        inventory::{InventoryResource, ResourceType},
        typed_read::{ReadKind, ReadRequest},
    };
    use arcum_store::ship_authority::{
        server::ServerView,
        workspace::{Availability, ToolView, Workspace},
    };

    let mut request = FileBody {
        resource: Uuid::new_v4(),
        visibility: Uuid::new_v4(),
        tool: Uuid::new_v4(),
        grant: Uuid::new_v4(),
        operation: ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        },
        payload: Vec::new(),
    };
    let connector = Uuid::new_v4();
    let mut view = Workspace {
        resource: InventoryResource {
            id: request.resource,
            ship_id: Uuid::new_v4(),
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
            name: "fixture".into(),
            revision: 1,
        },
        fence: 4,
        origin: "brought_in",
        mode: "ready",
        visibility_expires: 200,
        tools: vec![ToolView {
            id: request.tool,
            version: 2,
            operation: ReadKind::DirectoryList,
            capability: Capability::FilesRead,
            grants: vec![request.grant],
            availability: Availability::Candidate,
            valid_until: Some(190),
        }],
        server: Some(ServerView {
            enrollment: "enrolled",
            binding: "bound",
            generation: Some(7),
            connector: Some(connector),
            expires_at: Some(210),
            capabilities: Vec::new(),
            details: None,
            signal: "fixture",
        }),
    };
    assert_eq!(file_device(&view), Some((connector, 7)));
    assert_eq!(file_tool_version(&view, &request, 189), Some(2));
    assert_eq!(file_tool_version(&view, &request, 190), None);
    request.operation = ReadRequest::FileStat {
        path: "fixture".into(),
    };
    assert_eq!(file_tool_version(&view, &request, 189), None);
    request.operation = ReadRequest::DirectoryList {
        path: None,
        max_entries: 8,
    };
    view.server.as_mut().unwrap().expires_at = Some(189);
    assert_eq!(file_tool_version(&view, &request, 189), None);
    view.server.as_mut().unwrap().connector = Some(Uuid::new_v4());
    assert_ne!(file_device(&view), Some((connector, 7)));
}

// Bounded browser sessions; only trusted runtime composition can mount them.
const TERMINAL_SLOTS: usize = 8;
struct TerminalEntry {
    owner: Uuid,
    account_expires: u64,
    session_pin: [u8; 32],
    expires: u64,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
    session: std::sync::Mutex<crate::native_terminal::Session>,
    _slot: tokio::sync::OwnedSemaphorePermit,
}
struct TerminalAccess {
    runtime: Arc<dyn crate::native_terminal::TerminalRuntime>,
    origin: String,
    slots: Arc<tokio::sync::Semaphore>,
    sessions: std::sync::Mutex<std::collections::HashMap<Uuid, Arc<TerminalEntry>>>,
}
// Detach exactly the entry that was just authenticated. A concurrent close
// or expiry may have removed it already; never take a different entry.
fn detach_exact<T>(
    entries: &std::sync::Mutex<std::collections::HashMap<Uuid, Arc<T>>>,
    id: Uuid,
    expected: &Arc<T>,
) -> Option<Arc<T>> {
    let mut entries = entries.lock().ok()?;
    if !entries
        .get(&id)
        .is_some_and(|entry| Arc::ptr_eq(entry, expected))
    {
        return None;
    }
    entries.remove(&id)
}

// ---- Phase 5: Radio (Timeline, Chats, Inbox) & Content-Addressed Cloud Blobs ----

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioTimelineQuery {
    scope: Option<arcum_domain::radio::RadioScope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRadioPostRequest {
    #[serde(default)]
    scope: arcum_domain::radio::RadioScope,
    body: String,
    #[serde(default)]
    attachment_blob_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioChatsQuery {
    channel: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRadioChatRequest {
    #[serde(default)]
    channel: String,
    body: String,
    #[serde(default)]
    attachment_blob_ids: Vec<Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRadioInboxRequest {
    recipient_pilot_id: Option<Uuid>,
    #[serde(default)]
    kind: arcum_domain::radio::InboxItemKind,
    subject: String,
    body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBlobRequest {
    filename: String,
    #[serde(default = "default_blob_content_type")]
    content_type: String,
    #[serde(default)]
    content_base64: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

fn default_blob_content_type() -> String {
    "application/octet-stream".to_string()
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, ()> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.len() % 4 != 0 {
        return Err(());
    }
    let val = |b: u8| -> Result<u8, ()> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(()),
        }
    };
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == cleaned.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(());
            }
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn radio_json_response(code: StatusCode, body: serde_json::Value) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

async fn list_radio_timeline(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(query): Query<RadioTimelineQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state
            .radio
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let posts = radio.list_posts(query.scope).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(serde_json::json!({
            "ship": ctx.ship_id(),
            "pilot_id": ctx.user_id(),
            "posts": posts,
        }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn create_radio_timeline_post(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<CreateRadioPostRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let post = arcum_domain::radio::RadioPost {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            author_pilot_id: ctx.user_id(),
            author_kind: ctx.pilot_kind(),
            scope: req.scope,
            body: req.body.trim().to_string(),
            attachment_blob_ids: req.attachment_blob_ids,
            created_at: n,
        };
        match radio.create_post(post) {
            Ok(saved) => Ok(radio_json_response(
                StatusCode::CREATED,
                serde_json::to_value(saved).unwrap_or_else(|_| serde_json::json!({})),
            )),
            Err(StoreError::Missing) => Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "attachment_not_found", "message": "One or more attachment blob IDs do not exist on this Ship." }),
            )),
            Err(StoreError::Denied) => Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "invalid_post", "message": "Post body is empty, too long, or invalid." }),
            )),
            Err(e) => Err(status(e)),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(result)
}

async fn list_radio_chats(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Query(query): Query<RadioChatsQuery>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let channel = query
            .channel
            .as_deref()
            .map(arcum_domain::radio::normalize_channel);
        let messages = radio
            .list_chat_messages(channel.as_deref())
            .map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(serde_json::json!({
            "ship": ctx.ship_id(),
            "channel": channel.unwrap_or_else(|| arcum_domain::radio::DEFAULT_CHAT_CHANNEL.to_string()),
            "messages": messages,
        }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn create_radio_chat_message(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<CreateRadioChatRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let msg = arcum_domain::radio::RadioChatMessage {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            channel: arcum_domain::radio::normalize_channel(&req.channel),
            sender_pilot_id: ctx.user_id(),
            sender_kind: ctx.pilot_kind(),
            body: req.body.trim().to_string(),
            attachment_blob_ids: req.attachment_blob_ids,
            created_at: n,
        };
        match radio.create_chat_message(msg) {
            Ok(saved) => Ok(radio_json_response(
                StatusCode::CREATED,
                serde_json::to_value(saved).unwrap_or_else(|_| serde_json::json!({})),
            )),
            Err(StoreError::Missing) => Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "attachment_not_found", "message": "One or more attachment blob IDs do not exist on this Ship." }),
            )),
            Err(StoreError::Denied) => Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "invalid_chat", "message": "Channel or message body is invalid." }),
            )),
            Err(e) => Err(status(e)),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(result)
}

async fn list_radio_inbox(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state
            .radio
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let items = radio.list_inbox_items(ctx.user_id()).map_err(status)?;
        let unread_count = items.iter().filter(|i| !i.read).count();
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(serde_json::json!({
            "ship": ctx.ship_id(),
            "pilot_id": ctx.user_id(),
            "unread_count": unread_count,
            "items": items,
        }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn create_radio_inbox_item(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<CreateRadioInboxRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let recipient = req.recipient_pilot_id.unwrap_or_else(|| ctx.user_id());
        // Bind recipients to a currently enrolled member of this Ship.
        if state.registry.select_member(recipient).is_err() {
            return Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "recipient_not_on_ship", "message": "The recipient is not a member of this Ship." }),
            ));
        }
        let item = arcum_domain::radio::RadioInboxItem {
            id: Uuid::new_v4(),
            recipient_pilot_id: recipient,
            ship_id: ctx.ship_id(),
            kind: req.kind,
            sender_pilot_id: ctx.user_id(),
            subject: req.subject.trim().to_string(),
            body: req.body.trim().to_string(),
            read: false,
            created_at: n,
        };
        match radio.create_inbox_item(item) {
            Ok(saved) => Ok(radio_json_response(
                StatusCode::CREATED,
                serde_json::to_value(saved).unwrap_or_else(|_| serde_json::json!({})),
            )),
            Err(StoreError::Denied) => Ok(radio_json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "invalid_inbox_item", "message": "Subject, body, or recipient is invalid." }),
            )),
            Err(e) => Err(status(e)),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(result)
}

async fn mark_radio_inbox_read(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state
            .radio
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        match radio.mark_inbox_read(id, ctx.user_id()) {
            Ok(saved) => Ok(radio_json_response(
                StatusCode::OK,
                serde_json::to_value(saved).unwrap_or_else(|_| serde_json::json!({})),
            )),
            Err(StoreError::Missing) => Err(StatusCode::NOT_FOUND),
            Err(StoreError::Denied) => Err(StatusCode::FORBIDDEN),
            Err(e) => Err(status(e)),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(result)
}

async fn list_ship_blobs(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let blobs = radio.list_blobs().map_err(status)?;
        let entitlements = state
            .commercial
            .as_ref()
            .and_then(|c| c.get_entitlements().ok().flatten());
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok::<_, StatusCode>(serde_json::json!({
            "ship": ctx.ship_id(),
            "blobs": blobs,
            "cloud_storage_used_bytes": entitlements.as_ref().map(|e| e.cloud_storage_used_bytes).unwrap_or(0),
            "cloud_storage_quota_bytes": entitlements.as_ref().map(|e| e.cloud_storage_quota_bytes).unwrap_or(0),
            "plan_tier": entitlements.as_ref().map(|e| e.plan_tier),
        }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(result))
}

async fn get_ship_blob(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let (record, bytes) = tokio::task::spawn_blocking(move || {
        let radio = state
            .radio
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        if now().is_none_or(|n| n >= a.expires) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let (record, bytes) = match radio.read_blob(id) {
            Ok(result) => result,
            Err(StoreError::Missing) => return Err(StatusCode::NOT_FOUND),
            Err(StoreError::Denied) => return Err(StatusCode::FORBIDDEN),
            Err(error) => return Err(status(error)),
        };
        if record.ship_id != ctx.ship_id() {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok::<_, StatusCode>((record, bytes))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;

    let mut response = Response::new(axum::body::Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        axum::http::HeaderValue::from_str(&record.size_bytes.to_string())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
    );
    Ok(response)
}

async fn create_ship_blob(
    State(state): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    Json(req): Json<CreateBlobRequest>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let result = tokio::task::spawn_blocking(move || {
        let radio = state.radio.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let commercial = state
            .commercial
            .as_ref()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let ctx = state.registry.select_member(a.user).map_err(status)?;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if n >= a.expires {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let bytes = match (req.content_base64, req.text) {
            (Some(b64), _) => match decode_base64_std(&b64) {
                Ok(b) => b,
                Err(()) => {
                    return Ok(radio_json_response(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "error": "invalid_base64", "message": "content_base64 is not valid base64." }),
                    ));
                }
            },
            (None, Some(txt)) => txt.into_bytes(),
            (None, None) => {
                return Ok(radio_json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": "missing_content", "message": "Provide content_base64 or text." }),
                ));
            }
        };
        if bytes.len() > arcum_domain::radio::MAX_BLOB_BYTES {
            return Ok(radio_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "error": "blob_too_large", "message": "Blob exceeds single-upload size limit." }),
            ));
        }
        // RadioStore performs the authoritative CAS quota reservation only
        // after checking whether the same content is already present.
        match radio.put_blob(
            commercial,
            ctx.user_id(),
            req.filename,
            req.content_type,
            &bytes,
            n,
        ) {
            Ok((blob, deduplicated)) => Ok(radio_json_response(
                StatusCode::CREATED,
                serde_json::json!({
                    "blob": blob,
                    "deduplicated": deduplicated,
                }),
            )),
            Err(StoreError::Denied) => Ok(radio_json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "error": "cloud_storage_quota_exceeded",
                    "message": "Blob upload rejected by quota or validation."
                }),
            )),
            Err(StoreError::Limit) => Ok(radio_json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                serde_json::json!({ "error": "blob_too_large", "message": "Blob exceeds storage limit." }),
            )),
            Err(e) => Err(status(e)),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(result)
}

#[cfg(test)]
#[test]
fn graceful_detachment_is_exact_and_preserves_inflight_ownership() {
    let id = Uuid::new_v4();
    let entry = Arc::new(1u8);
    let wrong = Arc::new(2u8);
    let map = std::sync::Mutex::new(std::collections::HashMap::from([(id, Arc::clone(&entry))]));
    assert!(detach_exact(&map, id, &wrong).is_none());
    let detached = detach_exact(&map, id, &entry).unwrap();
    assert!(Arc::ptr_eq(&detached, &entry));
    assert!(detach_exact(&map, id, &entry).is_none());
    // The detached owner keeps its local permit/transport alive until the
    // bounded close attempt ends. Removing a map entry is not worker proof.
    assert_eq!(Arc::strong_count(&entry), 2);
}

impl TerminalAccess {
    fn remove(&self, id: Uuid) {
        let entry = if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(&id)
        } else {
            None
        };
        if let Some(entry) = entry {
            entry
                .cancelled
                .store(true, std::sync::atomic::Ordering::Release);
            // Local cancellation releases only the browser permit. Neither
            // disconnect nor expiry proves the supervisor reaped the worker.
        }
    }
}
fn terminal_error(e: crate::native_delivery::DeliveryError) -> StatusCode {
    match e {
        crate::native_delivery::DeliveryError::Claim(e) => status(e),
        crate::native_delivery::DeliveryError::Clock => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleOpen {
    resource: Uuid,
    visibility: Uuid,
    tool: Uuid,
    grant: Uuid,
    cols: u16,
    rows: u16,
}
async fn terminal_open(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleOpen>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let session_pin = a.session_pin.ok_or(StatusCode::FORBIDDEN)?;
    let t = s.terminals.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    if [q.resource, q.visibility, q.tool, q.grant]
        .iter()
        .any(Uuid::is_nil)
        || !(1..=500).contains(&q.cols)
        || !(1..=200).contains(&q.rows)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let slot = t
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let runtime = t.runtime.clone();
    let session = tokio::task::spawn_blocking(move || {
        crate::native_terminal::Session::open(
            runtime.as_ref(),
            &s.registry,
            &s.catalog(),
            crate::native_terminal::OpenRequest {
                user: a.user,
                account_expires: a.expires,
                resource: q.resource,
                visibility: q.visibility,
                tool: q.tool,
                grant: q.grant,
                cols: q.cols,
                rows: q.rows,
            },
        )
        .map_err(terminal_error)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    let id = Uuid::new_v4();
    let expires = session.expires();
    let delay = expires
        .checked_sub(now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?)
        .filter(|x| *x > 0)
        .ok_or(StatusCode::CONFLICT)?;
    let cancelled = session.cancel_handle();
    let entry = Arc::new(TerminalEntry {
        owner: a.user,
        account_expires: a.expires,
        session_pin,
        expires,
        cancelled,
        session: std::sync::Mutex::new(session),
        _slot: slot,
    });
    {
        let mut sessions = t
            .sessions
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if sessions.contains_key(&id) {
            return Err(StatusCode::CONFLICT);
        }
        sessions.insert(id, entry);
    }
    let weak = Arc::downgrade(&t);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        if let Some(t) = weak.upgrade() {
            t.remove(id);
        }
    });
    Ok(private(serde_json::json!({"session":id,"expires":expires})))
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum ConsoleInput {
    Input { bytes: Vec<u8> },
    Resize { cols: u16, rows: u16 },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleExchange {
    session: Uuid,
    input: Option<ConsoleInput>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsoleClose {
    session: Uuid,
}
fn terminal_entry(
    t: &TerminalAccess,
    a: VerifiedAccount,
    id: Uuid,
) -> Result<Arc<TerminalEntry>, StatusCode> {
    let entry = t
        .sessions
        .lock()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .get(&id)
        .cloned()
        .ok_or(StatusCode::CONFLICT)?;
    if entry.owner != a.user
        || entry.account_expires != a.expires
        || a.session_pin != Some(entry.session_pin)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if entry.cancelled.load(std::sync::atomic::Ordering::Acquire)
        || now().is_none_or(|n| n >= entry.expires)
    {
        t.remove(id);
        return Err(StatusCode::CONFLICT);
    }
    Ok(entry)
}
async fn terminal_exchange(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleExchange>,
) -> Result<Response, StatusCode> {
    use arcum_domain::terminal_wire::{Direction, Frame};
    let a = account(auth)?;
    let t = s.terminals.clone().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let entry = terminal_entry(&t, a.clone(), q.session)?;
    let input = q.input.map(|v| match v {
        ConsoleInput::Input { bytes } => Frame::Input(bytes),
        ConsoleInput::Resize { cols, rows } => Frame::Resize { cols, rows },
    });
    if input
        .as_ref()
        .is_some_and(|v| v.validate(Direction::ToConnector).is_err())
    {
        t.remove(q.session);
        return Err(StatusCode::BAD_REQUEST);
    }
    let result = tokio::task::spawn_blocking(move || {
        let mut session = entry.session.try_lock().map_err(|_| StatusCode::CONFLICT)?;
        if entry.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            session.close();
            return Err(StatusCode::CONFLICT);
        }
        session
            .exchange(&s.registry, &s.catalog(), a.user, a.expires, input.as_ref())
            .map_err(terminal_error)
    })
    .await;
    match result {
        Ok(Ok(Some(Frame::Output(bytes)))) => {
            Ok(private(serde_json::json!({"bytes":bytes,"closed":false})))
        }
        Ok(Ok(None)) => Ok(private(serde_json::json!({"bytes":[],"closed":false}))),
        Ok(Ok(Some(Frame::Closed))) => {
            t.remove(q.session);
            Ok(private(serde_json::json!({"bytes":[],"closed":true})))
        }
        Ok(Err(e)) => {
            t.remove(q.session);
            Err(e)
        }
        _ => {
            t.remove(q.session);
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}
async fn terminal_close(
    State(s): State<Arc<NativeBridge>>,
    auth: Option<Extension<VerifiedAccount>>,
    headers: HeaderMap,
    Json(q): Json<ConsoleClose>,
) -> Result<Response, StatusCode> {
    let a = account(auth)?;
    let t = s
        .terminals
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !same_file_origin(&headers, &t.origin) {
        return Err(StatusCode::FORBIDDEN);
    }
    let entry = terminal_entry(t, a.clone(), q.session)?;
    let entry = detach_exact(&t.sessions, q.session, &entry).ok_or(StatusCode::CONFLICT)?;
    // Stop accepting new browser exchanges, but keep the local permit and
    // transport alive for one bounded, currently authorized close attempt.
    // A dropped HTTP request does not cancel the blocking cleanup task.
    tokio::task::spawn_blocking(move || {
        if let Ok(mut session) = entry.session.try_lock() {
            let _ = session.exchange(
                &s.registry,
                &s.catalog(),
                a.user,
                a.expires,
                Some(&arcum_domain::terminal_wire::Frame::Close),
            );
            session.close();
        } else {
            // An in-flight exchange owns the transport; revoke its local
            // continuation instead of competing or replaying the close.
            entry
                .cancelled
                .store(true, std::sync::atomic::Ordering::Release);
        }
    });
    // Local disconnection only. Even a real worker ack is not independent
    // descendant closure and must never release the native Terminal lease.
    Ok(private(serde_json::json!({"disconnected":true})))
}
async fn terminal_asset(
    auth: Option<Extension<VerifiedAccount>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<Response, StatusCode> {
    account(auth)?;
    let (mime, body) = match name.as_str() {
        "xterm.css" => (
            "text/css; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.css"),
        ),
        "xterm.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.mjs"),
        ),
        "addon-fit.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/addon-fit.mjs"),
        ),
        "terminal.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal.mjs"),
        ),
        "terminal-wire.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal-wire.mjs"),
        ),
        "terminal-client.mjs" => (
            "text/javascript; charset=utf-8",
            include_str!("native_bridge_assets/console/terminal-client.mjs"),
        ),
        "xterm.LICENSE" => (
            "text/plain; charset=utf-8",
            include_str!("native_bridge_assets/console/xterm.LICENSE"),
        ),
        "addon-fit.LICENSE" => (
            "text/plain; charset=utf-8",
            include_str!("native_bridge_assets/console/addon-fit.LICENSE"),
        ),
        _ => return Err(StatusCode::NOT_FOUND),
    };
    Ok(asset(mime, body))
}

#[cfg(test)]
mod amf_upstream_tests {
    use super::*;

    #[test]
    fn upstream_needs_both_host_binding_and_session_and_denies_without_fallback() {
        let req = || JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: serde_json::json!(17),
            method: "amf/call".into(),
            params: serde_json::json!({"pilot":"untrusted"}),
        };
        let deny: AmfUpstream = Arc::new(|pin, ship, pilot, expiry, method, _| {
            assert_eq!(pin, &[1; 32]);
            assert_eq!(
                (ship, pilot, expiry, method),
                ("ship", "pilot", 22, "amf/call")
            );
            Err(AmfUpstreamError::Denied)
        });
        for (hook, pin) in [
            (None, Some(&[1; 32])),
            (Some(&deny), None),
            (Some(&deny), Some(&[1; 32])),
        ] {
            let response = amf_rpc(hook, pin, "ship", "pilot", 22, req());
            assert_eq!(response["id"], 17);
            assert_eq!(response["error"]["code"], -32003);
            assert!(response.get("result").is_none());
        }
    }

    #[test]
    fn typed_amf_outcomes_are_distinct_and_never_offer_retry() {
        for (error, code, label) in [
            (AmfUpstreamError::Denied, -32003, "refused"),
            (AmfUpstreamError::Unavailable, -32005, "unavailable"),
            (AmfUpstreamError::OutcomeUnknown, -32004, "unknown"),
        ] {
            let hook: AmfUpstream = Arc::new(move |_, _, _, _, _, _| Err(error));
            let response = amf_rpc(
                Some(&hook),
                Some(&[1; 32]),
                "ship",
                "pilot",
                22,
                JsonRpcRequest {
                    jsonrpc: "2.0".into(),
                    id: serde_json::json!(17),
                    method: "amf/call".into(),
                    params: serde_json::json!({}),
                },
            );
            assert_eq!(response["error"]["code"], code);
            assert_eq!(response["error"]["data"]["outcome"], label);
            assert_eq!(response["error"]["data"]["retryable"], false);
            assert!(response.get("result").is_none());
        }
        let legacy: LegacyAmfUpstream = Arc::new(|_, _, _, _, _, _| None);
        let hook = legacy_amf_upstream(legacy);
        assert_eq!(
            hook(&[1; 32], "s", "p", 22, "amf/call", serde_json::json!({})),
            Err(AmfUpstreamError::OutcomeUnknown)
        );
    }
}

#[path = "native_bridge_gateway.rs"]
mod gateway;

#[cfg(all(test, unix, not(feature = "native-grid")))]
#[path = "native_bridge_vault_test.rs"]
mod vault_route_tests;

#[cfg(all(test, unix, not(feature = "native-grid")))]
#[path = "native_bridge_broker_test.rs"]
mod broker_route_tests;
