//! Native HTTP routes for the shared Zero App Client account layer:
//! - User routes: register, login with credentials (keeping operator token login intact),
//!   view own level & derived role, create Ship, invite / accept / assign / revoke Crew,
//!   view registries, and submit Hanger applications.
//! - Admin routes: ban / unban account, set membership level, review / approve / reject
//!   Hanger applications (only approval creates a Hanger), and add extendable inventory types.
//!
//! Uses the same HTTPS Origin/CSRF and `__Host-arcum-v4-account` cookie / Bearer patterns as
//! `native_runtime.rs` and `native_admin.rs`.

use crate::native_runtime::now;
use arcum_domain::{
    entitlements::Lvl4StorageConfig,
    hanger::SellerEligibilityMethod,
    ship::{derive_ship_type, ShipTypeConfig},
    zero_app_client::{AccountKind, MembershipLevel, MembershipType},
};
use arcum_store::{
    account_store::{AccountStore, HangerReviewDecision, DEFAULT_SESSION_TTL_SECS},
    StoreError,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

/// Trusted in-process Admin identity extension injected by Admin auth middleware.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedAdmin {
    pub admin_account_id: Uuid,
}

#[derive(Clone)]
pub struct AccountService {
    pub store: AccountStore,
    pub origin: String,
    pub ship_type_cfg: ShipTypeConfig,
    pub lvl4_storage_cfg: Lvl4StorageConfig,
}

impl AccountService {
    pub fn new(store: AccountStore, origin: String) -> Self {
        Self {
            store,
            origin,
            ship_type_cfg: ShipTypeConfig::default(),
            lvl4_storage_cfg: Lvl4StorageConfig::default(),
        }
    }
}

fn origin_ok(headers: &HeaderMap, expected_origin: &str) -> bool {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let value = origins.next();
    if origins.next().is_some() {
        return false;
    }
    if let Some(value) = value {
        let Ok(value) = value.to_str() else { return false; };
        if value == expected_origin {
            return true;
        }
        if value != "null" {
            return false;
        }
    }
    let mut sites = headers.get_all("sec-fetch-site").iter();
    let valid = sites.next().and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("same-origin"));
    valid && sites.next().is_none()
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    let mut found = Vec::new();
    for h in headers.get_all(header::AUTHORIZATION) {
        if let Ok(s) = h.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ") {
                found.push(tok.trim().to_string());
            }
        }
    }
    for h in headers.get_all(header::COOKIE) {
        if let Ok(s) = h.to_str() {
            for part in s.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k == "__Host-arcum-v4-account" {
                        found.push(v.trim().to_string());
                    }
                }
            }
        }
    }
    if found.len() == 1 && found[0].len() == 64 {
        Some(found.remove(0))
    } else {
        None
    }
}

fn map_store_error(err: StoreError) -> (StatusCode, Json<serde_json::Value>) {
    let (code, msg) = match err {
        StoreError::Denied => (StatusCode::FORBIDDEN, "forbidden"),
        StoreError::Missing => (StatusCode::NOT_FOUND, "not found"),
        StoreError::Conflict => (StatusCode::CONFLICT, "conflict"),
        StoreError::Limit => (StatusCode::PAYLOAD_TOO_LARGE, "limit exceeded"),
        _ => (StatusCode::SERVICE_UNAVAILABLE, "store unavailable"),
    };
    (code, Json(json!({ "error": msg })))
}

fn current_unix_secs() -> Result<u64, (StatusCode, Json<serde_json::Value>)> {
    now().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "clock unavailable" })),
        )
    })
}

fn authenticate_user(
    svc: &AccountService,
    headers: &HeaderMap,
) -> Result<(arcum_domain::zero_app_client::Account, u64), (StatusCode, Json<serde_json::Value>)> {
    let n = current_unix_secs()?;
    let token = extract_token(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing or invalid session token" })),
        )
    })?;
    let (account, _sess) = svc.store.verify_session(&token, n).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid, expired, or banned account session" })),
        )
    })?;
    Ok((account, n))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    handle: String,
    display_name: String,
    password: String,
    #[serde(default = "default_human")]
    account_kind: AccountKind,
    #[serde(default)]
    membership_type: MembershipType,
}

fn default_human() -> AccountKind {
    AccountKind::Human
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRequest {
    handle: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateShipRequest {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteCrewRequest {
    #[serde(default)]
    invited_account_id: Option<Uuid>,
    #[serde(default)]
    invited_handle: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignCrewRequest {
    #[serde(default)]
    target_account_id: Option<Uuid>,
    #[serde(default)]
    target_handle: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeCrewRequest {
    #[serde(default)]
    target_account_id: Option<Uuid>,
    #[serde(default)]
    target_handle: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitHangerAppRequest {
    proposed_shop_name: String,
    eligibility_method: SellerEligibilityMethod,
    #[serde(default)]
    kyc_documents_ref: Option<Uuid>,
    #[serde(default)]
    jurisdiction: Option<String>,
    #[serde(default = "default_terms_v1")]
    seller_terms_version: u32,
}

fn default_terms_v1() -> u32 {
    1
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BanRequest {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetLevelRequest {
    membership_level: MembershipLevel,
    #[serde(default)]
    membership_type: MembershipType,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewHangerRequest {
    decision: String,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddInventoryTypeRequest {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Serialize)]
struct ShipSummary {
    ship: arcum_domain::ship::ShipRecord,
    role: arcum_domain::ship::ShipRole,
    ship_type: Option<arcum_domain::ship::ShipType>,
}

/// Public + authenticated user routes for the Zero App Client account layer.
pub fn user_router(service: Arc<AccountService>) -> Router {
    Router::new()
        .route("/v4/accounts/register", post(register))
        .route("/v4/accounts/login", post(login))
        .route("/v4/accounts/me", get(me))
        .route("/v4/accounts/ships", post(create_ship))
        .route("/v4/accounts/ships/{ship_id}/invites", post(invite_crew))
        .route("/v4/accounts/ships/{ship_id}/invites/{invitation_id}/revoke", post(revoke_invite))
        .route("/v4/accounts/invites/{invitation_id}/accept", post(accept_invite))
        .route("/v4/accounts/ships/{ship_id}/crew/assign", post(assign_crew))
        .route("/v4/accounts/ships/{ship_id}/crew/revoke", post(revoke_crew))
        .route("/v4/accounts/ships/{ship_id}/crew", get(ship_crew))
        .route("/v4/accounts/registries", get(registries))
        .route("/v4/accounts/hanger-applications", post(submit_hanger_application))
        .with_state(service)
}

/// Admin routes for banning accounts, managing levels, reviewing Hanger applications,
/// and extending the Inventory Type registry. Mount behind Admin auth that injects `VerifiedAdmin`.
pub fn admin_router(service: Arc<AccountService>) -> Router {
    Router::new()
        .route("/v4/admin/accounts/{account_id}/ban", post(admin_ban_account))
        .route("/v4/admin/accounts/{account_id}/unban", post(admin_unban_account))
        .route("/v4/admin/accounts/{account_id}/level", post(admin_set_level))
        .route("/v4/admin/hanger-applications", get(admin_list_hanger_apps))
        .route(
            "/v4/admin/hanger-applications/{application_id}/review",
            post(admin_review_hanger_app),
        )
        .route(
            "/v4/admin/registries/inventory-types",
            post(admin_add_inventory_type),
        )
        .with_state(service)
}

async fn register(
    State(svc): State<Arc<AccountService>>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let account = match svc.store.register_account(
        Uuid::new_v4(),
        req.account_kind,
        &req.handle,
        &req.display_name,
        &req.password,
        req.membership_type,
        MembershipLevel::Lvl1,
        n,
    ) {
        Ok(a) => a,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::CREATED,
        Json(json!({
            "account": account.public_view(svc.lvl4_storage_cfg),
            "role": "spectator"
        })),
    )
        .into_response()
}

async fn login(
    State(svc): State<Arc<AccountService>>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let (account, raw_token, session) = match svc.store.login_with_credentials(
        &req.handle,
        &req.password,
        DEFAULT_SESSION_TTL_SECS,
        n,
    ) {
        Ok(v) => v,
        Err(StoreError::Denied) => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "invalid credentials or account banned" })),
            )
                .into_response()
        }
        Err(e) => return map_store_error(e).into_response(),
    };
    let role = svc
        .store
        .derive_account_role(account.account_id)
        .unwrap_or(arcum_domain::zero_app_client::AccountRole::Spectator);
    let max_age = session.expires_at.saturating_sub(n).min(30 * 24 * 60 * 60);
    let cookie = format!(
        "__Host-arcum-v4-account={raw_token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}"
    );
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "account": account.public_view(svc.lvl4_storage_cfg),
            "role": role,
            "token": raw_token,
            "expires_at": session.expires_at
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

async fn me(State(svc): State<Arc<AccountService>>, headers: HeaderMap) -> Response {
    let (account, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let role = match svc.store.derive_account_role(account.account_id) {
        Ok(r) => r,
        Err(e) => return map_store_error(e).into_response(),
    };
    let ships_raw = match svc.store.list_account_ships(account.account_id) {
        Ok(s) => s,
        Err(e) => return map_store_error(e).into_response(),
    };
    let ships: Vec<ShipSummary> = ships_raw
        .into_iter()
        .map(|(ship, r)| ShipSummary {
            ship_type: derive_ship_type(
                ship.owned_server_count,
                ship.rented_server_count,
                svc.ship_type_cfg,
            ),
            ship,
            role: r,
        })
        .collect();
    let pending_invites = match svc.store.list_pending_invites_for_account(account.account_id, n) {
        Ok(invites) => invites,
        Err(e) => return map_store_error(e).into_response(),
    };

    (
        StatusCode::OK,
        Json(json!({
            "account": account.public_view(svc.lvl4_storage_cfg),
            "role": role,
            "ships": ships,
            "pending_invites": pending_invites
        })),
    )
        .into_response()
}

async fn create_ship(
    State(svc): State<Arc<AccountService>>,
    headers: HeaderMap,
    Json(req): Json<CreateShipRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (account, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (ship, membership) = match svc
        .store
        .create_ship(account.account_id, Uuid::new_v4(), &req.name, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    let ship_type = derive_ship_type(
        ship.owned_server_count,
        ship.rented_server_count,
        svc.ship_type_cfg,
    );
    (
        StatusCode::CREATED,
        Json(json!({
            "ship": ship,
            "membership": membership,
            "ship_type": ship_type
        })),
    )
        .into_response()
}

fn resolve_target_account_id(
    store: &AccountStore,
    id: Option<Uuid>,
    handle: Option<&str>,
) -> Result<Uuid, (StatusCode, Json<serde_json::Value>)> {
    if let Some(uid) = id {
        if handle.is_some() || uid.is_nil() {
            return Err((StatusCode::BAD_REQUEST, Json(json!({ "error": "supply one exact target" }))));
        }
        return Ok(uid);
    }
    if let Some(h) = handle {
        let acc = store
            .find_account_by_handle(h)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "error": "target account not found" })),
                )
            })?;
        return Ok(acc.account_id);
    }
    Err((
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "target account_id or handle required" })),
    ))
}

async fn invite_crew(
    State(svc): State<Arc<AccountService>>,
    Path(ship_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<InviteCrewRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (master, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let target_id = match resolve_target_account_id(
        &svc.store,
        req.invited_account_id,
        req.invited_handle.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let inv = match svc
        .store
        .invite_crew(ship_id, master.account_id, target_id, req.ttl_secs, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (StatusCode::CREATED, Json(json!({ "invitation": inv }))).into_response()
}

async fn revoke_invite(
    State(svc): State<Arc<AccountService>>,
    Path((ship_id, invitation_id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (master, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    match svc.store.revoke_invite(ship_id, master.account_id, invitation_id, n) {
        Ok(invitation) => (StatusCode::OK, Json(json!({ "invitation": invitation }))).into_response(),
        Err(e) => map_store_error(e).into_response(),
    }
}

async fn accept_invite(
    State(svc): State<Arc<AccountService>>,
    Path(invitation_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (actor, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (invitation, membership) = match svc
        .store
        .accept_invite(invitation_id, actor.account_id, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({ "invitation": invitation, "membership": membership })),
    )
        .into_response()
}

async fn assign_crew(
    State(svc): State<Arc<AccountService>>,
    Path(ship_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<AssignCrewRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (master, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let target_id = match resolve_target_account_id(
        &svc.store,
        req.target_account_id,
        req.target_handle.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let membership = match svc
        .store
        .assign_crew(ship_id, master.account_id, target_id, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (StatusCode::OK, Json(json!({ "membership": membership }))).into_response()
}

async fn revoke_crew(
    State(svc): State<Arc<AccountService>>,
    Path(ship_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<RevokeCrewRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (master, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let target_id = match resolve_target_account_id(
        &svc.store,
        req.target_account_id,
        req.target_handle.as_deref(),
    ) {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let membership = match svc
        .store
        .revoke_crew(ship_id, master.account_id, target_id, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (StatusCode::OK, Json(json!({ "membership": membership }))).into_response()
}

async fn ship_crew(
    State(svc): State<Arc<AccountService>>,
    Path(ship_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let (actor, _n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let view = match svc.store.current_crew_view(ship_id, actor.account_id) {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    let ship_type = derive_ship_type(
        view.ship.owned_server_count, view.ship.rented_server_count, svc.ship_type_cfg,
    );
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "ship": view.ship,
            "ship_type": ship_type,
            "viewer_role": view.viewer.role,
            "memberships": view.memberships,
            "invites": view.invites,
            "audit": view.audit
        })),
    ).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    resp
}

async fn registries(State(svc): State<Arc<AccountService>>) -> Response {
    let inventory_types = match svc.store.list_inventory_types() {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    let network_types = match svc.store.list_network_types() {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({
            "inventory_types": inventory_types,
            "network_types": network_types
        })),
    )
        .into_response()
}

async fn submit_hanger_application(
    State(svc): State<Arc<AccountService>>,
    headers: HeaderMap,
    Json(req): Json<SubmitHangerAppRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let (account, n) = match authenticate_user(&svc, &headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let app = match svc.store.submit_hanger_application(
        account.account_id,
        &req.proposed_shop_name,
        req.eligibility_method,
        req.kyc_documents_ref,
        req.jurisdiction,
        req.seller_terms_version,
        n,
    ) {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (StatusCode::CREATED, Json(json!({ "application": app }))).into_response()
}

// --- Admin Handlers ---

async fn admin_ban_account(
    State(svc): State<Arc<AccountService>>,
    Extension(admin): Extension<VerifiedAdmin>,
    Path(account_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<BanRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let acc = match svc
        .store
        .ban_account(account_id, admin.admin_account_id, req.reason, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({ "account": acc.public_view(svc.lvl4_storage_cfg) })),
    )
        .into_response()
}

async fn admin_unban_account(
    State(svc): State<Arc<AccountService>>,
    Extension(admin): Extension<VerifiedAdmin>,
    Path(account_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<BanRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let acc = match svc
        .store
        .unban_account(account_id, admin.admin_account_id, req.reason, n)
    {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({ "account": acc.public_view(svc.lvl4_storage_cfg) })),
    )
        .into_response()
}

async fn admin_set_level(
    State(svc): State<Arc<AccountService>>,
    Extension(admin): Extension<VerifiedAdmin>,
    Path(account_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<SetLevelRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let acc = match svc.store.set_membership_level(
        account_id,
        admin.admin_account_id,
        req.membership_level,
        req.membership_type,
        n,
    ) {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({ "account": acc.public_view(svc.lvl4_storage_cfg) })),
    )
        .into_response()
}

async fn admin_list_hanger_apps(
    State(svc): State<Arc<AccountService>>,
    Extension(_admin): Extension<VerifiedAdmin>,
) -> Response {
    let applications = match svc.store.list_hanger_applications() {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    let hangers = match svc.store.list_hangers() {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({ "applications": applications, "hangers": hangers })),
    )
        .into_response()
}

async fn admin_review_hanger_app(
    State(svc): State<Arc<AccountService>>,
    Extension(admin): Extension<VerifiedAdmin>,
    Path(application_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<ReviewHangerRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let decision = match req.decision.as_str() {
        "under_review" => HangerReviewDecision::UnderReview,
        "approve" | "approved" => HangerReviewDecision::Approve,
        "reject" | "rejected" => HangerReviewDecision::Reject,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "decision must be under_review, approve, or reject" })),
            )
                .into_response()
        }
    };
    let (application, audit, hanger) = match svc.store.review_hanger_application(
        application_id,
        admin.admin_account_id,
        decision,
        req.note,
        n,
    ) {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (
        StatusCode::OK,
        Json(json!({
            "application": application,
            "audit": audit,
            "hanger": hanger
        })),
    )
        .into_response()
}

async fn admin_add_inventory_type(
    State(svc): State<Arc<AccountService>>,
    Extension(admin): Extension<VerifiedAdmin>,
    headers: HeaderMap,
    Json(req): Json<AddInventoryTypeRequest>,
) -> Response {
    if !origin_ok(&headers, &svc.origin) {
        return (StatusCode::FORBIDDEN, Json(json!({ "error": "invalid origin" }))).into_response();
    }
    let n = match current_unix_secs() {
        Ok(n) => n,
        Err(e) => return e.into_response(),
    };
    let entry = match svc.store.add_inventory_type(
        &req.name,
        req.description,
        admin.admin_account_id,
        n,
    ) {
        Ok(v) => v,
        Err(e) => return map_store_error(e).into_response(),
    };
    (StatusCode::CREATED, Json(json!({ "inventory_type": entry }))).into_response()
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests {
    use super::*;
    use arcum_store::{
        account_store::{initialize_empty_accounts_rack, TABLE},
        mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility},
        route_registry::RouteRegistry,
    };
    use axum::{body::Body, http::Request};
    use libssdb::client::{provision_local, Endpoint};
    use tower::ServiceExt;

    const ORIGIN: &str = "https://163.192.119.64:39444";

    fn setup() -> (Arc<AccountService>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("arcum-acc-routes-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let conn = provision_local(&dir.join("db-accounts"), "accounts", &[(TABLE, 6)]).unwrap();
        let ep = Endpoint::read(&conn).unwrap();
        let scope = ScopeKey {
            tenant: Uuid::new_v4(),
            purpose: Purpose::ZeroAppAccounts,
            policy_revision: 1,
        };
        let route = RackRoute {
            scope,
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ep),
        };
        let reg = RouteRegistry::validate_accounts_lab(vec![route]).unwrap();
        initialize_empty_accounts_rack(&reg, scope, &conn, true, 1_700_000_000).unwrap();
        let store = AccountStore::open(&reg, scope, &conn).unwrap();
        (Arc::new(AccountService::new(store, ORIGIN.to_string())), dir)
    }

    async fn send_json(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        origin: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = if let Some(b) = body {
            req.header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string()))
                .unwrap()
        } else {
            req.body(Body::empty()).unwrap()
        };
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
        (status, val)
    }

    #[tokio::test]
    async fn full_account_ship_crew_ban_and_hanger_http_routes() {
        let (svc, dir) = setup();
        let user_app = user_router(svc.clone());
        let admin_id = Uuid::new_v4();
        let admin_app = admin_router(svc.clone()).layer(Extension(VerifiedAdmin {
            admin_account_id: admin_id,
        }));

        // CSRF / Origin check blocks foreign origin
        let (st, _) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/register",
            None,
            Some("https://evil.example"),
            Some(json!({
                "handle": "bad.origin",
                "display_name": "Bad",
                "password": "password123"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 1. Register Alice (Human, Lvl1 Spectator) & Bob (AI, Lvl1 Spectator)
        let (st, alice_reg) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/register",
            None,
            Some(ORIGIN),
            Some(json!({
                "handle": "alice",
                "display_name": "Alice Master",
                "password": "alice-password-1",
                "account_kind": "human"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let alice_id = alice_reg["account"]["account_id"].as_str().unwrap().to_string();
        assert_eq!(alice_reg["role"], "spectator");

        let (st, bob_reg) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/register",
            None,
            Some(ORIGIN),
            Some(json!({
                "handle": "bob.ai",
                "display_name": "Bob Agent",
                "password": "bob-password-1",
                "account_kind": "ai"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let bob_id = bob_reg["account"]["account_id"].as_str().unwrap().to_string();

        // 2. Login Alice & verify /v4/accounts/me shows Lvl1 Spectator
        let (st, alice_login) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/login",
            None,
            Some(ORIGIN),
            Some(json!({ "handle": "alice", "password": "alice-password-1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let alice_tok = alice_login["token"].as_str().unwrap().to_string();

        let (st, me_val) = send_json(&user_app, "GET", "/v4/accounts/me", Some(&alice_tok), None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(me_val["account"]["membership_level"], "lvl1");
        assert_eq!(me_val["account"]["can_create_ship"], false);
        assert_eq!(me_val["role"], "spectator");

        // 3. Lvl1 Spectator cannot create a Ship
        let (st, _) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/ships",
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "name": "Blocked Ship" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 4. Admin upgrades Alice to Lvl2 -> Alice creates Ship -> becomes Master
        let (st, _) = send_json(
            &admin_app,
            "POST",
            &format!("/v4/admin/accounts/{alice_id}/level"),
            None,
            Some(ORIGIN),
            Some(json!({ "membership_level": "lvl2", "membership_type": "subscription" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, ship_res) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/ships",
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "name": "USS Zero" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let ship_id = ship_res["ship"]["ship_id"].as_str().unwrap().to_string();
        assert_eq!(ship_res["membership"]["role"], "Master");

        // 5. Alice invites Bob by handle -> Bob logs in and accepts once
        let (st, inv_res) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/ships/{ship_id}/invites"),
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "invited_handle": "bob.ai", "ttl_secs": 3600 })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let inv_id = inv_res["invitation"]["invitation_id"].as_str().unwrap().to_string();

        let (st, bob_login) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/login",
            None,
            Some(ORIGIN),
            Some(json!({ "handle": "bob.ai", "password": "bob-password-1" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let bob_tok = bob_login["token"].as_str().unwrap().to_string();
        // Exact invitation revocation through the actual in-process router.
        let invite_uri = format!("/v4/accounts/ships/{ship_id}/invites");
        let (st, extra) = send_json(&user_app, "POST", &invite_uri,
            Some(&alice_tok), Some(ORIGIN),
            Some(json!({"invited_handle":"bob.ai","ttl_secs":3600}))).await;
        assert_eq!(st, StatusCode::CREATED);
        let extra = extra["invitation"]["invitation_id"].as_str().unwrap();
        let revoke_uri = format!("{invite_uri}/{extra}/revoke");
        assert_eq!(send_json(&user_app, "POST", &revoke_uri, None, Some(ORIGIN), None).await.0,
            StatusCode::UNAUTHORIZED);
        assert_eq!(send_json(&user_app, "POST", &revoke_uri, Some(&alice_tok), Some("https://evil.example"), None).await.0,
            StatusCode::FORBIDDEN);
        assert_eq!(send_json(&user_app, "POST", &revoke_uri, Some(&bob_tok), Some(ORIGIN), None).await.0,
            StatusCode::FORBIDDEN);
        let (st, revoked) = send_json(&user_app, "POST", &revoke_uri,
            Some(&alice_tok), Some(ORIGIN), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(revoked["invitation"]["state"], "revoked");
        assert_eq!(send_json(&user_app, "POST", &revoke_uri, Some(&alice_tok), Some(ORIGIN), None).await.0,
            StatusCode::FORBIDDEN);
        assert_eq!(send_json(&user_app, "POST", &format!("/v4/accounts/invites/{extra}/accept"),
            Some(&bob_tok), Some(ORIGIN), None).await.0, StatusCode::FORBIDDEN);
        let crew_uri = format!("/v4/accounts/ships/{ship_id}/crew");
        let (st, view) = send_json(&user_app, "GET", &crew_uri, Some(&alice_tok), None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(view["viewer_role"], "Master");
        assert!(view["audit"].as_array().unwrap().iter().any(|e|
            e["action"] == "invite_revoked" && e["invitation_id"] == extra));
        assert_eq!(send_json(&user_app, "GET", &crew_uri, Some(&bob_tok), None, None).await.0,
            StatusCode::FORBIDDEN);


        let (st, acc_res) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/invites/{inv_id}/accept"),
            Some(&bob_tok),
            Some(ORIGIN),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(acc_res["membership"]["role"], "Crew");
        assert_eq!(acc_res["membership"]["assigned_by"], alice_id);

        // One-use: re-accepting fails
        let (st, _) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/invites/{inv_id}/accept"),
            Some(&bob_tok),
            Some(ORIGIN),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 6. Revoke Crew works; revoking Master fails
        let (st, _) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/ships/{ship_id}/crew/revoke"),
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "target_handle": "alice" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        let (st, _) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/ships/{ship_id}/crew/revoke"),
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "target_handle": "bob.ai" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // Direct assign Crew works
        let (st, _) = send_json(
            &user_app,
            "POST",
            &format!("/v4/accounts/ships/{ship_id}/crew/assign"),
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({ "target_handle": "bob.ai" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 7. Admin bans Bob -> Bob's active token and future logins are rejected
        let (st, _) = send_json(
            &admin_app,
            "POST",
            &format!("/v4/admin/accounts/{bob_id}/ban"),
            None,
            Some(ORIGIN),
            Some(json!({ "reason": "policy violation" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _) = send_json(&user_app, "GET", "/v4/accounts/me", Some(&bob_tok), None, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, _) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/login",
            None,
            Some(ORIGIN),
            Some(json!({ "handle": "bob.ai", "password": "bob-password-1" })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 8. Hanger application -> Admin approval creates Hanger + audit
        let (st, app_res) = send_json(
            &user_app,
            "POST",
            "/v4/accounts/hanger-applications",
            Some(&alice_tok),
            Some(ORIGIN),
            Some(json!({
                "proposed_shop_name": "Alice Baremetal Shop",
                "eligibility_method": "seller_tc_accepted",
                "seller_terms_version": 1
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let app_id = app_res["application"]["application_id"].as_str().unwrap().to_string();

        let (st, rev_res) = send_json(
            &admin_app,
            "POST",
            &format!("/v4/admin/hanger-applications/{app_id}/review"),
            None,
            Some(ORIGIN),
            Some(json!({ "decision": "approve", "note": "manual check ok" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(rev_res["hanger"]["hanger_id"].is_string());
        assert_eq!(rev_res["audit"]["new_status"], "approved");

        // 9. Registries seeded + Admin adds custom inventory type
        let (st, reg_res) = send_json(&user_app, "GET", "/v4/accounts/registries", None, None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(reg_res["inventory_types"].as_array().unwrap().len(), 3);
        assert_eq!(reg_res["network_types"].as_array().unwrap().len(), 2);

        let (st, _) = send_json(
            &admin_app,
            "POST",
            "/v4/admin/registries/inventory-types",
            None,
            Some(ORIGIN),
            Some(json!({ "name": "ARM64 Edge", "description": "Edge ARM node" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
