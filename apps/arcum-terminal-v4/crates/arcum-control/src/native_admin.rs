//! Independent native Administration listener (lab-only).
//! No Bridge membership or legacy platform token is accepted. The trusted
//! operator session file binds an account to exact native grant IDs; grant
//! signatures and revisions are checked on each data request.
use crate::native_runtime::{now, read_private, valid_origin};
use arcum_domain::{
    administration::{Action, Grant, Module},
    same_hash, token_hash,
};
use arcum_store::{
    commercial::{
        accounting::Ledger,
        administration::{AdminAuthority, AuditStore, Cases, EvidenceStore, Permit},
        capacity::CapacityWriter,
        ship::ShipCommercial,
    },
    mapper::{Purpose, RackRoute},
    route_registry::RouteRegistry,
    StoreError,
};
use axum::{
    extract::{DefaultBodyLimit, Query, State, Request},
    middleware::{self, Next},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Form, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    route: RackRoute,
    connection: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddr,
    https_origin: String,
    authority: Source,
    issuer: [u8; 32],
    sessions: PathBuf,
    sources: Vec<Source>,
    accounts: Option<Source>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    operator: Uuid,
    hash: [u8; 32],
    expires: u64,
    active: bool,
    grants: Vec<Uuid>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sessions {
    sessions: Vec<Session>,
}
enum Data {
    Provider(Uuid, CapacityWriter),
    ShipCommercial(Uuid, ShipCommercial),
    Evidence(EvidenceStore),
    Cases(Cases),
    Accounting(Ledger),
    Audit(AuditStore),
}
struct Admin {
    auth: AdminAuthority,
    sources: Vec<Data>,
    sessions: PathBuf,
    origin: String,
    slots: Arc<tokio::sync::Semaphore>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native Administration configuration",
    )
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Denied => StatusCode::FORBIDDEN,
        StoreError::Missing => StatusCode::NOT_FOUND,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
fn parse_token(token: &str) -> Option<Vec<u8>> {
    if token.len() != 64 {
        return None;
    }
    let raw = hex::decode(token).ok()?;
    if raw.len() != 32 || raw.iter().all(|b| *b == 0) {
        return None;
    }
    Some(raw)
}
fn credential(headers: &HeaderMap) -> Option<Vec<u8>> {
    let mut tokens = Vec::new();
    for h in headers.get_all(header::AUTHORIZATION) {
        tokens.push(h.to_str().ok()?.strip_prefix("Bearer ")?.to_owned());
    }
    for h in headers.get_all(header::COOKIE) {
        for cookie in h.to_str().ok()?.split(';') {
            if let Some((k, v)) = cookie.trim().split_once('=') {
                if k == "__Host-arcum-admin-v4" {
                    tokens.push(v.to_owned());
                }
            }
        }
    }
    if tokens.len() != 1 {
        return None;
    }
    parse_token(&tokens[0])
}
fn sessions(path: &Path) -> io::Result<Sessions> {
    let file: Sessions = read_private(path, 262144)?;
    let mut hashes = HashSet::new();
    if file.sessions.len() > 1024 {
        return Err(bad());
    }
    for s in &file.sessions {
        let unique: HashSet<_> = s.grants.iter().collect();
        if s.operator.is_nil()
            || s.hash == [0; 32]
            || !hashes.insert(s.hash)
            || s.expires == 0
            || s.grants.len() > 64
            || unique.len() != s.grants.len()
            || s.grants.iter().any(|g| g.is_nil())
        {
            return Err(bad());
        }
    }
    Ok(file)
}
fn authenticate(state: &Admin, raw: &[u8], n: u64) -> Result<Session, StatusCode> {
    let hash = token_hash(raw);
    let file = sessions(&state.sessions).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    file.sessions
        .into_iter()
        .find(|s| same_hash(&s.hash, &hash) && s.active && n < s.expires)
        .ok_or(StatusCode::UNAUTHORIZED)
}
fn current_session(
    state: &Admin,
    raw: &[u8],
    previous: &Session,
    n: u64,
) -> Result<(), StatusCode> {
    let s = authenticate(state, raw, n)?;
    if s.operator != previous.operator
        || s.expires != previous.expires
        || s.grants != previous.grants
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(())
}
fn origin(headers: &HeaderMap, state: &Admin) -> bool {
    origin_headers_allowed(headers, &state.origin)
}
fn origin_headers_allowed(headers: &HeaderMap, expected: &str) -> bool {
    // Reject duplicate or non-text values rather than choosing one of them.
    fn single(headers: &HeaderMap, name: header::HeaderName) -> Result<Option<&str>, ()> {
        let mut values = headers.get_all(name).iter();
        let first = match values.next() {
            Some(v) => Some(v.to_str().map_err(|_| ())?),
            None => None,
        };
        if values.next().is_some() {
            return Err(());
        }
        Ok(first)
    }
    let Ok(got) = single(headers, header::ORIGIN) else {
        return false;
    };
    match got {
        None | Some("null") => (),
        Some(got) => return crate::native_runtime::origin_allowed(got, expected),
    }
    let Ok(site) = single(headers, header::HeaderName::from_static("sec-fetch-site")) else {
        return false;
    };
    let Ok(referer) = single(headers, header::REFERER) else {
        return false;
    };
    let referer_matches = |r: &str| {
        r == expected
            || r.strip_prefix(expected)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if let Some(site) = site {
        if site.eq_ignore_ascii_case("cross-site") || site.eq_ignore_ascii_case("same-site") {
            return false;
        }
        if site.eq_ignore_ascii_case("same-origin") {
            // Fetch Metadata can stand alone when Referrer-Policy suppresses
            // Referer, but a present Referer must not contradict it.
            return referer.is_none_or(referer_matches);
        }
    }
    referer.is_some_and(referer_matches)
}
fn private<T: Serialize>(value: T) -> Response {
    ([(header::CACHE_CONTROL, "private, no-store")], Json(value)).into_response()
}
fn asset(mime: &'static str, body: &'static str) -> Response {
    ([(header::CONTENT_TYPE,mime),(header::CACHE_CONTROL,"private, no-store"),
        (header::CONTENT_SECURITY_POLICY,"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        (header::REFERRER_POLICY,"same-origin"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],body).into_response()
}
async fn login_page() -> Response {
    asset(
        "text/html; charset=utf-8",
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Arcum Administration</title><h1>Platform Administration</h1><p>Separate operator session required.</p><form method="post" action="/v4/admin/session"><label>Operator token <input name="token" type="password" required minlength="64" maxlength="64" autocomplete="off"></label><button>Sign in</button></form></html>"#,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
}
async fn login(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
    Form(login): Form<Login>,
) -> Response {
    if !origin(&headers, &state) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(raw) = parse_token(&login.token) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let mut found = false;
        for id in &s.grants {
            match state.auth.authorize(s.operator, *id, n) {
                Ok(p) if p.grant().action == Action::Read => {
                    found = true;
                    break;
                }
                Ok(_) | Err(StoreError::Denied) => (),
                Err(e) => return Err(status(e)),
            }
        }
        if !found {
            return Err(StatusCode::FORBIDDEN);
        }
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        Ok::<_, StatusCode>(s.expires - end)
    })
    .await;
    let ttl = match result {
        Ok(Ok(ttl)) => ttl,
        Ok(Err(e)) => return e.into_response(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let cookie = format!(
        "__Host-arcum-admin-v4={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        login.token,
        ttl.min(3600)
    );
    let Ok(value) = HeaderValue::from_str(&cookie) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/v4/admin"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
    )
        .into_response();
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}
async fn signout(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    if !origin(&headers, &state) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::SET_COOKIE,
                "__Host-arcum-admin-v4=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        ],
    )
        .into_response()
}
async fn page() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_str!("native_admin_assets/admin.html"),
    )
}
async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("native_admin_assets/admin.js"),
    )
}
async fn style() -> Response {
    asset(
        "text/css; charset=utf-8",
        include_str!("native_admin_assets/admin.css"),
    )
}
#[derive(Serialize)]
struct GrantView {
    id: Uuid,
    module: Module,
    subject: Uuid,
    object: Uuid,
    expires: u64,
}
async fn modules(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let mut grants = Vec::new();
        for id in &s.grants {
            match state.auth.authorize(s.operator, *id, n) {
                Ok(p) if p.grant().action == Action::Read => {
                    let g = p.grant();
                    grants.push(GrantView {
                        id: g.id,
                        module: g.module,
                        subject: g.subject,
                        object: g.object,
                        expires: g.expires,
                    });
                }
                Ok(_) | Err(StoreError::Denied) => (),
                Err(e) => return Err(status(e)),
            }
        }
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        grants.retain(|g| end < g.expires);
        Ok::<_, StatusCode>(grants)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}
fn source(state: &Admin, p: &Permit, n: u64) -> Result<Value, StoreError> {
    let g = p.grant();
    let to_json = |r: Result<Value, serde_json::Error>| r.map_err(|_| StoreError::Decode);
    if g.module == Module::ShipManager {
        let dir = state.auth.read_directory(p, n)?;
        let pilots = state.auth.list_ship_pilots(p, n)?;
        let mut entitlements = None;
        for data in &state.sources {
            if let Data::ShipCommercial(ship_id, store) = data {
                if *ship_id == dir.ship {
                    entitlements = store.get_entitlements()?;
                    break;
                }
            }
        }
        return Ok(json!({
            "ship": dir.ship,
            "active": dir.active,
            "provider": dir.provider,
            "revision": dir.revision,
            "verified_at": dir.verified_at,
            "pilots": pilots,
            "entitlements": entitlements,
        }));
    }
    for data in &state.sources {
        let value = match (g.module, data) {
            (Module::ProviderManager, Data::Provider(id, s)) if *id == g.subject => {
                serde_json::to_value(s.admin_pool(&state.auth, p, n)?)
            }
            (Module::Verification, Data::Evidence(s)) => {
                serde_json::to_value(s.read_verification(&state.auth, p, n)?)
            }
            (Module::Metering, Data::Evidence(s)) => {
                serde_json::to_value(s.read_metering(&state.auth, p, n)?)
            }
            (Module::AntiCheat, Data::Cases(s)) => {
                serde_json::to_value(s.read_signal(&state.auth, p, n)?)
            }
            (Module::Disputes, Data::Cases(s)) => {
                let d = s.read_dispute(&state.auth, p, n)?;
                Ok(
                    json!({"id":d.id,"claimant":d.claimant_scope,"respondent":d.respondent_scope,"invoice":d.invoice,
                    "currency":d.currency,"contested_minor":d.contested_minor.to_string(),"state":d.state,
                    "reviewer":d.reviewer,"decision":d.decision,"revision":d.revision}),
                )
            }
            (Module::Billing, Data::Accounting(s)) => {
                serde_json::to_value(s.admin_billing(&state.auth, p, n)?)
            }
            (Module::Settlement, Data::Accounting(s)) => {
                serde_json::to_value(s.admin_settlement(&state.auth, p, n)?)
            }
            (Module::Audit, Data::Audit(s)) => serde_json::to_value(s.read(&state.auth, p, n)?),
            _ => continue,
        };
        return to_json(value);
    }
    Err(StoreError::Contract)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordQuery {
    grant: Uuid,
}
async fn pilots(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let mut all = Vec::new();
        for id in &s.grants {
            match state.auth.authorize(s.operator, *id, n) {
                Ok(p) if p.grant().action == Action::Read && p.grant().module == Module::ShipManager => {
                    let entries = state.auth.list_ship_pilots(&p, n).map_err(status)?;
                    all.extend(entries);
                }
                Ok(_) | Err(StoreError::Denied) => (),
                Err(e) => return Err(status(e)),
            }
        }
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        Ok::<_, StatusCode>(json!({ "pilots": all }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}

async fn entitlements(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s = authenticate(&state, &raw, n)?;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for id in &s.grants {
            match state.auth.authorize(s.operator, *id, n) {
                Ok(p)
                    if p.grant().action == Action::Read
                        && p.grant().module == Module::ShipManager =>
                {
                    let ship_id = p.grant().subject;
                    if !seen.insert(ship_id) {
                        continue;
                    }
                    for data in &state.sources {
                        if let Data::ShipCommercial(src_ship, store) = data {
                            if *src_ship == ship_id {
                                if let Some(ent) = store.get_entitlements().map_err(status)? {
                                    out.push(ent);
                                }
                                break;
                            }
                        }
                    }
                }
                Ok(_) | Err(StoreError::Denied) => (),
                Err(e) => return Err(status(e)),
            }
        }
        let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state, &raw, &s, end)?;
        Ok::<_, StatusCode>(json!({ "entitlements": out }))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}

async fn record(
    State(state): State<Arc<Admin>>,
    headers: HeaderMap,
    Query(q): Query<RecordQuery>,
) -> Result<Response, StatusCode> {
    let raw = credential(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let slot = state
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let view=tokio::task::spawn_blocking(move||{
        let _slot=slot;let n=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let s=authenticate(&state,&raw,n)?;
        if !s.grants.contains(&q.grant){return Err(StatusCode::FORBIDDEN);}
        let p=state.auth.authorize(s.operator,q.grant,n).map_err(status)?;
        if p.grant().action!=Action::Read{return Err(StatusCode::FORBIDDEN);}
        let value=source(&state,&p,n).map_err(status)?;
        let end=now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        current_session(&state,&raw,&s,end)?;
        state.auth.revalidate(&p,end).map_err(status)?;
        let g=p.grant();
        Ok::<_,StatusCode>(json!({"grant":g.id,"module":g.module,"subject":g.subject,"object":g.object,"expires":g.expires.min(s.expires),"record":value}))
    }).await.map_err(|_|StatusCode::SERVICE_UNAVAILABLE)??;
    Ok(private(view))
}
fn authority(cfg: &Config) -> io::Result<(AdminAuthority, RouteRegistry)> {
    let scope = cfg.authority.route.scope;
    if scope.purpose != Purpose::Platform || cfg.sources.len() > 32 {
        return Err(bad());
    }
    let mut routes = vec![cfg.authority.route];
    for s in &cfg.sources {
        let k = s.route.scope;
        if !matches!(
            k.purpose,
            Purpose::ProviderCapacity
                | Purpose::ShipCommercial
                | Purpose::PlatformVerification
                | Purpose::PlatformCases
                | Purpose::PlatformAccounting
                | Purpose::Audit
        ) || (!matches!(k.purpose, Purpose::ProviderCapacity | Purpose::ShipCommercial)
            && (k.tenant != scope.tenant || k.policy_revision != scope.policy_revision))
        {
            return Err(bad());
        }
        routes.push(s.route);
    }
    if let Some(accounts) = &cfg.accounts {
        let k = accounts.route.scope;
        if k.purpose != Purpose::ZeroAppAccounts || k.tenant != scope.tenant
            || k.policy_revision != scope.policy_revision
        {
            return Err(bad());
        }
        routes.push(accounts.route);
    }
    let registry = if cfg.accounts.is_some() {
        RouteRegistry::validate_admin_accounts_lab(routes)
    } else {
        RouteRegistry::validate_admin_lab(routes)
    }.map_err(|_| bad())?;
    let auth = AdminAuthority::open(&registry, scope, &cfg.authority.connection, cfg.issuer)
        .map_err(|_| bad())?;
    Ok((auth, registry))
}
/// Operator-only local import of a signed exact grant (or next revocation).
/// This is not an HTTP mutation endpoint; no private signing key is loaded.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantDocument {
    grant: Grant,
    signature: Vec<u8>,
}
pub fn import_grant(config: &Path, document: &Path) -> io::Result<()> {
    let cfg: Config = read_private(config, 262144)?;
    let (auth, _) = authority(&cfg)?;
    let d: GrantDocument = read_private(document, 16384)?;
    let sig = d.signature.as_slice().try_into().map_err(|_| bad())?;
    auth.install_grant(d.grant, sig, now().ok_or_else(bad)?)
        .map_err(|_| bad())
}
/// Bind each account action to an independently signed, exact-target platform
/// grant. Existing read-only ShipManager grants cannot authorize mutations.
fn account_action(path: &str, platform: Uuid) -> Option<(Action, Uuid)> {
    let rest = path.strip_prefix("/v4/admin/")?;
    let fields: Vec<_> = rest.split('/').collect();
    let target = |id: &str| Uuid::parse_str(id).ok().filter(|id| !id.is_nil());
    match fields.as_slice() {
        ["accounts", id, "ban"] => Some((Action::Record, target(id)?)),
        ["accounts", id, "unban"] => Some((Action::Approve, target(id)?)),
        ["accounts", id, "level"] => Some((Action::Reconcile, target(id)?)),
        ["hanger-applications"] => Some((Action::Read, platform)),
        ["hanger-applications", id, "review"] => Some((Action::Review, target(id)?)),
        ["registries", "inventory-types"] => Some((Action::Record, platform)),
        _ => None,
    }
}

async fn verify_account_admin(
    State((state, platform)): State<(Arc<Admin>, Uuid)>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some((action, target)) = account_action(req.uri().path(), platform) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if action != Action::Read && !origin(req.headers(), &state) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(raw) = credential(req.headers()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(slot) = state.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let checked = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let at = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let session = authenticate(&state, &raw, at)?;
        for id in &session.grants {
            let permit = match state.auth.authorize(session.operator, *id, at) {
                Ok(p) => p,
                Err(StoreError::Denied) => continue,
                Err(e) => return Err(status(e)),
            };
            let grant = permit.grant();
            if grant.module == Module::AccountManager && grant.action == action
                && grant.platform == platform && grant.subject == target && grant.object == target
            {
                let end = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
                current_session(&state, &raw, &session, end)?;
                let current = state.auth.authorize(session.operator, *id, end).map_err(status)?;
                if current.grant() != grant { return Err(StatusCode::CONFLICT); }
                return Ok(session.operator);
            }
        }
        Err(StatusCode::FORBIDDEN)
    }).await;
    match checked {
        Ok(Ok(admin_account_id)) => {
            req.extensions_mut().insert(crate::native_accounts::VerifiedAdmin { admin_account_id });
            next.run(req).await
        }
        Ok(Err(code)) => code.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

fn account_admin_router(service: Arc<crate::native_accounts::AccountService>, state: Arc<Admin>, platform: Uuid) -> Router {
    crate::native_accounts::admin_router(service)
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state((state, platform), verify_account_admin))
}

pub async fn serve_native_admin(path: &Path) -> io::Result<()> {
    let cfg: Config = read_private(path, 262144)?;
    if !cfg.bind.ip().is_loopback() || cfg.bind.port() == 0 || !valid_origin(&cfg.https_origin) {
        return Err(bad());
    }
    sessions(&cfg.sessions)?;
    let (auth, registry) = authority(&cfg)?;
    let accounts = cfg.accounts.as_ref().map(|a| {
        arcum_store::account_store::AccountStore::open(&registry, a.route.scope, &a.connection)
            .map(|store| Arc::new(crate::native_accounts::AccountService::new(store, cfg.https_origin.clone())))
    }).transpose().map_err(|_| bad())?;
    let platform = cfg.authority.route.scope.tenant;
    let mut sources = Vec::new();
    for s in cfg.sources {
        let k = s.route.scope;
        let d = match k.purpose {
            Purpose::ProviderCapacity => Data::Provider(
                k.tenant,
                CapacityWriter::open(&registry, k, &s.connection).map_err(|_| bad())?,
            ),
            Purpose::ShipCommercial => Data::ShipCommercial(
                k.tenant,
                ShipCommercial::open(&registry, k, &s.connection).map_err(|_| bad())?,
            ),
            Purpose::PlatformVerification => {
                Data::Evidence(EvidenceStore::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::PlatformCases => {
                Data::Cases(Cases::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::PlatformAccounting => {
                Data::Accounting(Ledger::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            Purpose::Audit => {
                Data::Audit(AuditStore::open(&registry, k, &s.connection).map_err(|_| bad())?)
            }
            _ => return Err(bad()),
        };
        sources.push(d);
    }
    let state = Arc::new(Admin {
        auth,
        sources,
        sessions: cfg.sessions,
        origin: cfg.https_origin,
        slots: Arc::new(tokio::sync::Semaphore::new(8)),
    });
    let app = Router::new()
        .route("/", get(login_page))
        .route(
            "/v4/admin/session",
            post(login).layer(DefaultBodyLimit::max(512)),
        )
        .route("/v4/admin/signout", post(signout))
        .route("/v4/admin", get(page))
        .route("/v4/admin.js", get(script))
        .route("/v4/admin.css", get(style))
        .route("/v4/admin/modules", get(modules))
        .route("/v4/admin/record", get(record))
        .route("/v4/admin/pilots", get(pilots))
        .route("/v4/admin/entitlements", get(entitlements))
        .with_state(state.clone());
    let app = match accounts {
        Some(service) => app.merge(account_admin_router(service, state, platform)),
        None => app,
    };
    axum::serve(tokio::net::TcpListener::bind(cfg.bind).await?, app).await
}

#[cfg(test)]
mod admin_origin_tests {
    use super::*;

    const EXPECTED: &str = "https://163.192.119.64:39445";

    fn check(values: &[(&str, &str)]) -> bool {
        let mut headers = HeaderMap::new();
        for (name, value) in values {
            headers.append(
                header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        origin_headers_allowed(&headers, EXPECTED)
    }

    #[cfg(not(feature = "native-grid"))]
    #[tokio::test]
    async fn actual_account_admin_router_requires_exact_signed_grant() {
        use arcum_store::{
            account_store::{AccountStore, initialize_empty_accounts_rack, TABLE},
            commercial::initialize_empty_lab_rack,
            mapper::{Protection, Visibility, ScopeKey, RackIdentity},
        };
        use libssdb::client::{provision_local, Endpoint};
        use ed25519_dalek::{Signer, SigningKey};
        use std::{fs, os::unix::fs::PermissionsExt};
        use axum::body::Body;
        use tower::ServiceExt;
        let dir = std::env::temp_dir().join(format!("t4-admin-account-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        struct Lab(PathBuf);
        impl Drop for Lab { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        let _lab = Lab(dir.clone());
        let platform = Uuid::new_v4();
        let operator = Uuid::new_v4();
        let conn = provision_local(&dir.join("admin"), "admin", &[("commercial-v1", 6)]).unwrap();
        let acc_conn = provision_local(&dir.join("accounts"), "accounts", &[(TABLE, 6)]).unwrap();
        let route = |purpose, path: &Path| RackRoute {
            scope: ScopeKey { tenant: platform, purpose, policy_revision: 1 },
            visibility: Visibility::Private, protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&Endpoint::read(path).unwrap()),
        };
        let admin = route(Purpose::Platform, &conn);
        let accounts = route(Purpose::ZeroAppAccounts, &acc_conn);
        let registry = RouteRegistry::validate_admin_accounts_lab(vec![admin, accounts]).unwrap();
        initialize_empty_lab_rack(&registry, admin.scope, &conn, true).unwrap();
        let at = now().unwrap();
        initialize_empty_accounts_rack(&registry, accounts.scope, &acc_conn, true, at).unwrap();
        let key = SigningKey::from_bytes(&[9; 32]); // Synthetic fixture only.
        let auth = AdminAuthority::open(&registry, admin.scope, &conn, key.verifying_key().to_bytes()).unwrap();
        let read = Grant { id: Uuid::new_v4(), operator, platform,
            module: Module::ShipManager, action: Action::Read, subject: platform, object: platform,
            revision: 1, policy_revision: 1, expires: at + 3600, active: true };
        let account_read = Grant { id: Uuid::new_v4(), module: Module::AccountManager, ..read.clone() };
        let target = Uuid::new_v4();
        let ban = Grant { id: Uuid::new_v4(), module: Module::AccountManager,
            action: Action::Record, subject: target, object: target, ..read.clone() };
        for grant in [&read, &account_read, &ban] {
            auth.install_grant(grant.clone(), key.sign(&grant.signing_bytes()).to_bytes(), at).unwrap();
        }
        let token = [11u8; 32];
        let path = dir.join("sessions.json");
        let save = |grants: Vec<Uuid>| {
            fs::write(&path, json!({ "sessions": [{ "operator": operator, "hash": token_hash(&token),
                "expires": at + 3600, "active": true, "grants": grants }] }).to_string()).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        save(vec![read.id]);
        let state = Arc::new(Admin { auth, sources: Vec::new(), sessions: path.clone(),
            origin: EXPECTED.into(), slots: Arc::new(tokio::sync::Semaphore::new(1)) });
        let store = AccountStore::open(&registry, accounts.scope, &acc_conn).unwrap();
        use arcum_domain::zero_app_client::{AccountKind, AccountStatus, MembershipType, MembershipLevel};
        store.register_account(target, AccountKind::Human, "fixture-ban-target", "Fixture only",
            "Synthetic-Fixture-Password-123", MembershipType::Subscription,
            MembershipLevel::Lvl1, at).unwrap();
        let service = Arc::new(crate::native_accounts::AccountService::new(store.clone(), EXPECTED.into()));
        let app = account_admin_router(service, state, platform);
        let req = |credential: bool| {
            let mut builder = Request::builder().uri("/v4/admin/hanger-applications");
            if credential { builder = builder.header(header::AUTHORIZATION, format!("Bearer {}", hex::encode(token))); }
            builder.body(Body::empty()).unwrap()
        };
        let anon = app.clone().oneshot(req(false)).await.unwrap();
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
        let wrong = app.clone().oneshot(req(true)).await.unwrap();
        assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
        save(vec![read.id, account_read.id]);
        let good = app.clone().oneshot(req(true)).await.unwrap();
        assert_eq!(good.status(), StatusCode::OK);
        let wrong_action = app.clone().oneshot(Request::builder().method("POST")
            .uri(format!("/v4/admin/accounts/{platform}/ban"))
            .header(header::AUTHORIZATION, format!("Bearer {}", hex::encode(token)))
            .header(header::ORIGIN, EXPECTED)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}")).unwrap()).await.unwrap();
        assert_eq!(wrong_action.status(), StatusCode::FORBIDDEN);
        save(vec![read.id, account_read.id, ban.id]);
        let mutation = |id| Request::builder().method("POST")
            .uri(format!("/v4/admin/accounts/{id}/ban"))
            .header(header::AUTHORIZATION, format!("Bearer {}", hex::encode(token)))
            .header(header::ORIGIN, EXPECTED)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({"reason":"fixture only"}).to_string())).unwrap();
        let crossed = app.clone().oneshot(mutation(platform)).await.unwrap();
        assert_eq!(crossed.status(), StatusCode::FORBIDDEN);
        assert_eq!(store.get_account(target).unwrap().unwrap().status, AccountStatus::Active);
        let exact = app.clone().oneshot(mutation(target)).await.unwrap();
        assert_eq!(exact.status(), StatusCode::OK);
        let banned = store.get_account(target).unwrap().unwrap();
        assert_eq!(banned.status, AccountStatus::Banned);
        assert_eq!(banned.banned_by, Some(operator));
    }

    #[test]
    fn accepts_same_origin_and_verified_fallbacks() {
        assert!(check(&[("origin", EXPECTED)]));
        assert!(check(&[
            ("origin", "null"),
            ("sec-fetch-site", "same-origin")
        ]));
        assert!(check(&[("sec-fetch-site", "Same-Origin")]));
        assert!(!check(&[
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
            ("referer", "https://evil.example/")
        ]));
        assert!(check(&[("origin", "null"), ("referer", EXPECTED)]));
        assert!(check(&[("referer", "https://163.192.119.64:39445/")]));
    }

    #[test]
    fn rejects_cross_origin_and_missing_evidence() {
        assert!(!check(&[]));
        assert!(!check(&[("origin", "null")]));
        assert!(!check(&[("origin", "")]));
        for other in ["https://163.192.119.64:39443", "https://evil.example"] {
            assert!(!check(&[
                ("origin", other),
                ("sec-fetch-site", "same-origin"),
                ("referer", "https://163.192.119.64:39445/")
            ]));
        }
        for site in ["cross-site", "same-site", "CROSS-SITE"] {
            assert!(!check(&[("origin", "null"), ("sec-fetch-site", site)]));
            assert!(!check(&[
                ("sec-fetch-site", site),
                ("referer", "https://163.192.119.64:39445/")
            ]));
        }
        for referer in [
            "https://163.192.119.64:39445.evil.example/",
            "https://163.192.119.64:394450/",
            "https://163.192.119.64:39443/",
        ] {
            assert!(!check(&[("referer", referer)]));
        }
        assert!(!check(&[("origin", EXPECTED), ("origin", EXPECTED)]));
        assert!(!check(&[
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-site", "same-origin")
        ]));
    }

    #[tokio::test]
    async fn login_page_uses_same_origin_referrer_policy() {
        let response = login_page().await;
        assert_eq!(response.headers()[header::REFERRER_POLICY], "same-origin");
    }
}
