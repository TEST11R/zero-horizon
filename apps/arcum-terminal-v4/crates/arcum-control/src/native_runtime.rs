//! Explicit native Bridge listener. A trusted local session issuer provisions
//! opaque account sessions; the listener never accepts legacy tenant roles.
//! The reverse proxy must provide HTTPS. Only loopback binding is supported.
use crate::native_bridge::{BridgeCatalog, NativeBridge, VerifiedAccount};
use arcum_domain::{
    common_authority::Issuer,
    inventory::{RelationKind, RelationRule, ResourceType},
    same_hash, token_hash,
    typed_read::ReadTool,
};
use arcum_infra::v1::Identity;
use arcum_store::{
    StoreError,
    commercial::ship::ShipCommercial,
    mapper::{Purpose, RackRoute, ScopeKey},
    route_registry::RouteRegistry,
    ship_authority::runtime_registry::ShipRuntimeRegistry,
};
use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    source: ResourceType,
    target: ResourceType,
    kind: RelationKind,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    bind: SocketAddr,
    https_origin: String,
    route: RackRoute,
    connection: PathBuf,
    sessions: PathBuf,
    types: Vec<ResourceType>,
    relations: Vec<Rule>,
    tools: Vec<ReadTool>,
    issuers: Vec<Issuer>,
    commercial: Option<CommercialConfig>,
    vault: Option<VaultConfig>,
    radio: Option<RadioConfig>,
    accounts: Option<AccountsConfig>,
    observation_master: Option<Uuid>,
    phase8_installer: Option<crate::native_phase8_installer::InstallerConfig>,
    #[serde(default)]
    lab_vault_broker_socket: Option<PathBuf>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommercialConfig {
    route: RackRoute,
    connection: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultConfig {
    route: RackRoute,
    connection: PathBuf,
    key_path: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountsConfig {
    route: RackRoute,
    connection: PathBuf,
    #[serde(default)]
    legacy_mapping_required: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RadioConfig {
    route: RackRoute,
    connection: PathBuf,
    blobs_dir: PathBuf,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRecord {
    user: Uuid,
    ship: Uuid,
    #[serde(default)]
    active_ship_id: Option<Uuid>,
    #[serde(default)]
    ship_ids: Vec<Uuid>,
    hash: [u8; 32],
    expires: u64,
    active: bool,
}
impl SessionRecord {
    fn allowed_ships(&self) -> Option<Vec<Uuid>> {
        if self.ship.is_nil() {
            return None;
        }
        let mut ships = Vec::new();
        if let Some(active) = self.active_ship_id {
            if active.is_nil() {
                return None;
            }
            ships.push(active);
        }
        if !ships.contains(&self.ship) {
            ships.push(self.ship);
        }
        for &id in &self.ship_ids {
            if id.is_nil() {
                return None;
            }
            if !ships.contains(&id) {
                ships.push(id);
            }
        }
        if ships.len() > 64 {
            return None;
        }
        Some(ships)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionFile {
    sessions: Vec<SessionRecord>,
}
/// Independent identity authority boundary for pre-member invitation
/// redemption. The verifier must establish a fresh canonical Auth Human
/// class, exact issuer/tenant/subject, and owner-approved subject→Terminal UUID
/// mapping bound to the already verified operator session and active Ship.
/// It is not a credential issuer, a request parser, or a local fallback.
/// No production verifier is configured by the current runtime.
#[derive(Clone)]
struct RecipientIdentityBinding {
    issuer: String,
    tenant: String,
    subject: String,
    class: String,
    recipient: Uuid,
    ship: Uuid,
    session_pin: [u8; 32],
    revision: u64,
    observed_at: u64,
    expires: u64,
}

trait RecipientIdentityVerifier: Send + Sync {
    fn verify_current(&self, pin: &[u8; 32], now: u64) -> Option<RecipientIdentityBinding>;
}

impl RecipientIdentityBinding {
    fn admits(&self, account: &VerifiedAccount, ship: Uuid, pin: &[u8; 32], at: u64) -> bool {
        let subject = self.subject.strip_prefix("prn_");
        self.class == "human"
            && valid_origin(&self.issuer)
            && !self.tenant.is_empty() && self.tenant.len() <= 128
            && self.tenant.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && subject.is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            && self.recipient == account.user() && !self.recipient.is_nil()
            && self.ship == ship && account.active_ship_id() == Some(ship)
            && self.revision > 0 && self.observed_at == at
            && at < self.expires && self.expires <= account.expires()
            && same_hash(&self.session_pin, pin)
    }

    fn same_binding(&self, other: &Self) -> bool {
        self.issuer == other.issuer && self.tenant == other.tenant
            && self.subject == other.subject && self.class == other.class
            && self.recipient == other.recipient && self.ship == other.ship
            && self.revision == other.revision && self.expires == other.expires
            && same_hash(&self.session_pin, &other.session_pin)
    }
}
struct Auth {
    path: PathBuf,
    ship: Uuid,
    origin: String,
    registry: ShipRuntimeRegistry,
    accounts: Option<arcum_store::account_store::AccountStore>,
    legacy_mapping_required: bool,
    recipient_verifier: Option<Arc<dyn RecipientIdentityVerifier>>,
    slots: Arc<tokio::sync::Semaphore>,
    login_slots: Arc<tokio::sync::Semaphore>,
}
fn bad() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native Bridge configuration",
    )
}
/// The trusted operator must own/control the full directory chain. Reject
/// symlinks, writable parents, non-private files and replacement during open.
pub(crate) fn read_private<T: serde::de::DeserializeOwned>(path: &Path, max: u64) -> io::Result<T> {
    serde_json::from_slice(&read_private_bytes(path, max)?).map_err(|_| bad())
}
pub(crate) fn read_private_bytes(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err(bad());
    }
    let parent = path.parent().ok_or_else(bad)?;
    let uid = rustix::process::geteuid().as_raw();
    for dir in parent.ancestors() {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.mode() & 0o022 != 0 || (m.uid() != 0 && m.uid() != uid) {
            return Err(bad());
        }
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != uid || m.mode() & 0o077 != 0 || m.len() > max {
        return Err(bad());
    }
    let f = File::open(path)?;
    let actual = f.metadata()?;
    if actual.dev() != m.dev()
        || actual.ino() != m.ino()
        || actual.mode() & 0o077 != 0
        || actual.uid() != uid
        || actual.nlink() != 1
    {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    f.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(bad());
    }
    Ok(bytes)
}
pub(crate) fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|n| n.as_secs())
}
fn parse_account_token(token: &str) -> Option<[u8; 32]> {
    let mut raw = [0; 32];
    hex::decode_to_slice(token, &mut raw).ok()?;
    (raw != [0; 32]).then_some(raw)
}

pub(crate) fn credential(req: &Request) -> Option<[u8; 32]> {
    let mut tokens = Vec::new();
    for h in req.headers().get_all(header::AUTHORIZATION) {
        tokens.push(h.to_str().ok()?.strip_prefix("Bearer ")?);
    }
    for h in req.headers().get_all(header::COOKIE) {
        for cookie in h.to_str().ok()?.split(';') {
            if let Some((k, v)) = cookie.trim().split_once('=') {
                if k == "__Host-arcum-v4" {
                    tokens.push(v);
                }
            }
        }
    }
    if tokens.len() != 1 {
        return None;
    }
    parse_account_token(tokens[0])
}

fn verify_sessions_for_ship(
    file: &SessionFile,
    ship: Uuid,
    raw: &[u8; 32],
    now: u64,
) -> io::Result<Option<VerifiedAccount>> {
    verify_session_pin(file, ship, &token_hash(raw), now)
}

fn verify_session_pin(
    file: &SessionFile,
    ship: Uuid,
    hash: &[u8; 32],
    now: u64,
) -> io::Result<Option<VerifiedAccount>> {
    if file.sessions.len() > 1024 || *hash == [0; 32] {
        return Err(bad());
    }
    let mut found = None;
    let mut hashes = HashSet::new();
    for s in &file.sessions {
        let Some(ships) = s.allowed_ships() else {
            return Err(bad());
        };
        if s.user.is_nil() || s.hash == [0; 32] || s.expires == 0 || !hashes.insert(s.hash) {
            return Err(bad());
        }
        if same_hash(&s.hash, hash) && s.active && now < s.expires && ships.contains(&ship) {
            found = VerifiedAccount::from_authenticated_account(s.user, s.expires)
                .map(|account| account.with_session_pin(*hash).with_ships(ship, ships));
        }
    }
    Ok(found)
}

impl Identity for Auth {
    type Evidence = [u8; 32];
    type Subject = Option<VerifiedAccount>;
    type Error = io::Error;

    fn verify_identity(&self, raw: &Self::Evidence) -> Result<Self::Subject, Self::Error> {
        let file: SessionFile = read_private(&self.path, 262144)?;
        let account = verify_sessions_for_ship(&file, self.ship, raw, now().ok_or_else(bad)?)?;
        if let (Some(current), Some(store)) = (&account, &self.accounts) {
            let migrated = store.legacy_mapping_present().map_err(|_| bad())?;
            if self.legacy_mapping_required && !migrated { return Ok(None); }
            if migrated {
                let member = match self.registry.select_member(current.user()) {
                    Ok(member) => member,
                    Err(StoreError::Denied | StoreError::Missing) => return Ok(None),
                    Err(_) => return Err(bad()),
                };
                match store.verify_mapped_operator(&member) {
                    Ok(()) => (),
                    Err(StoreError::Denied | StoreError::Missing) => return Ok(None),
                    Err(_) => return Err(bad()),
                }
            }
        }
        Ok(account)
    }
}
async fn authenticate(State(auth): State<Arc<Auth>>, mut req: Request, next: Next) -> Response {
    let Some(raw) = credential(&req) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Ok(permit) = auth.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        auth.verify_identity(&raw)
    })
    .await;
    match result {
        Ok(Ok(Some(account))) => {
            req.extensions_mut().insert(account);
            let mut response = next.run(req).await;
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("private, no-store"),
            );
            response
        }
        Ok(Ok(None)) => StatusCode::UNAUTHORIZED.into_response(),
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}
pub(crate) fn valid_origin(origin: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}
pub(crate) fn origin_allowed(got: &str, expected: &str) -> bool {
    if got == expected {
        return true;
    }
    let Some(expected_host) = expected.strip_prefix("https://") else {
        return false;
    };
    let Some(got_host) = got.strip_prefix("https://") else {
        return false;
    };
    let expected_port = expected_host.rsplit_once(':').map(|(_, p)| p);
    let (got_name, got_port) = match got_host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (got_host, None),
    };
    matches!(got_name, "localhost" | "127.0.0.1") && got_port == expected_port
}
fn origin_matches(headers: &HeaderMap, auth: &Auth) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    values
        .next()
        .and_then(|h| h.to_str().ok())
        .is_some_and(|got| origin_allowed(got, &auth.origin))
        && values.next().is_none()
}
// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// This is a readback of committed human admission, never an identity issuer.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HandoverQuery {
    ship: Uuid,
    policy_revision: u64,
    invitation: Uuid,
    request: Uuid,
}

fn handover_session(
    file: &SessionFile,
    ship: Uuid,
    account: &VerifiedAccount,
    at: u64,
) -> bool {
    let Some(pin) = account.session_pin() else {
        return false;
    };
    let Ok(Some(current)) = verify_session_pin(file, ship, pin, at) else {
        return false;
    };
    current.user() == account.user()
        && current.expires() == account.expires()
        && current.ships() == account.ships()
        && account.active_ship_id() == Some(ship)
        && file.sessions.iter().any(|entry| {
            same_hash(&entry.hash, pin) && entry.active_ship_id.unwrap_or(entry.ship) == ship
        })
}


// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// The request UUID is the immutable issuance ID. A lost response cannot
// retrieve or mint another secret for that ID. The invitation is not an
// account/session credential; independent recipient identity is still needed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueInvitation {
    ship: Uuid,
    policy_revision: u64,
    request: Uuid,
    recipient: Uuid,
    ttl_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInvitation {
    ship: Uuid,
    policy_revision: u64,
    invitation: Uuid,
    request: Uuid,
}

fn invitation_session(
    auth: &Auth,
    account: &VerifiedAccount,
    ship: Uuid,
    revision: u64,
) -> Result<(u64, arcum_domain::ship::ShipContext), StatusCode> {
    use arcum_domain::ship::{PilotKind, ShipRole};
    let file = read_private(&auth.path, 262144)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let at = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !handover_session(&file, ship, account, at) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let master = auth.registry.select_member(account.user())
        .map_err(|e| membership_login_status(&e))?;
    if master.ship_id() != ship || master.policy_revision() != revision
        || master.role() != ShipRole::Master || master.pilot_kind() != PilotKind::Human
    {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok((at, master))
}

fn invitation_status(error: &StoreError) -> StatusCode {
    if matches!(error, StoreError::Conflict) {
        StatusCode::CONFLICT
    } else {
        membership_login_status(error)
    }
}

async fn issue_invitation(
    State(auth): State<Arc<Auth>>,
    axum::Extension(account): axum::Extension<VerifiedAccount>,
    headers: HeaderMap,
    axum::Json(q): axum::Json<IssueInvitation>,
) -> Result<Response, StatusCode> {
    use arcum_domain::ship_invitation::{InvitationRequest, MAX_INVITATION_TTL};
    if q.ship != auth.ship || !origin_matches(&headers, &auth) {
        return Err(StatusCode::FORBIDDEN);
    }
    if q.request.is_nil() || q.recipient.is_nil()
        || q.ttl_seconds == 0 || q.ttl_seconds > MAX_INVITATION_TTL
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let permit = auth.slots.clone().try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (at, master) = invitation_session(&auth, &account, q.ship, q.policy_revision)?;
        if q.recipient == master.user_id() {
            return Err(StatusCode::FORBIDDEN);
        }
        let expires = at.checked_add(q.ttl_seconds).ok_or(StatusCode::BAD_REQUEST)?;
        let mut secret = [0u8; 32];
        File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut secret))
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if secret == [0; 32] {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let request = InvitationRequest {
            id: q.request,
            recipient: q.recipient,
            membership: Uuid::new_v4(),
            issued: at,
            expires,
        };
        let metadata = auth.registry.issue_human_invitation(&master, request, &secret)
            .map_err(|e| invitation_status(&e))?;
        // Never reveal the bearer if the session or Master fence changed
        // across the atomic commit. An orphaned committed intent can be
        // inspected and revoked, but its secret cannot be recovered.
        let (end, current) = invitation_session(&auth, &account, q.ship, q.policy_revision)?;
        if current != master || end < at || end >= expires {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok((StatusCode::CREATED, axum::Json(serde_json::json!({
            "invitation": metadata, "secret": hex::encode(secret), "session_issued": false
        }))).into_response())
    }).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

async fn revoke_invitation(
    State(auth): State<Arc<Auth>>,
    axum::Extension(account): axum::Extension<VerifiedAccount>,
    headers: HeaderMap,
    axum::Json(q): axum::Json<RevokeInvitation>,
) -> Result<Response, StatusCode> {
    if q.ship != auth.ship || !origin_matches(&headers, &auth) {
        return Err(StatusCode::FORBIDDEN);
    }
    if q.invitation.is_nil() || q.request.is_nil() || q.invitation == q.request {
        return Err(StatusCode::BAD_REQUEST);
    }
    let permit = auth.slots.clone().try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (at, master) = invitation_session(&auth, &account, q.ship, q.policy_revision)?;
        let metadata = auth.registry.revoke_human_invitation(&master, q.invitation, q.request, at)
            .map_err(|e| invitation_status(&e))?;
        let (end, current) = invitation_session(&auth, &account, q.ship, q.policy_revision)?;
        if current != master || end < at {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(axum::Json(metadata).into_response())
    }).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

/// Source-only recipient admission. Actual independent Human binding is
/// required; absence is not permission to derive identity from an invite.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemInvitation {
    ship: Uuid,
    policy_revision: u64,
    invitation: Uuid,
    request: Uuid,
    secret: String,
}

fn recipient_binding(
    auth: &Auth,
    account: &VerifiedAccount,
    ship: Uuid,
) -> Result<(u64, RecipientIdentityBinding), StatusCode> {
    let verifier = auth.recipient_verifier.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let file = read_private(&auth.path, 262144).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let at = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if !handover_session(&file, ship, account, at) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let pin = account.session_pin().ok_or(StatusCode::UNAUTHORIZED)?;
    let binding = verifier.verify_current(pin, at).ok_or(StatusCode::FORBIDDEN)?;
    if !binding.admits(account, ship, pin, at) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok((at, binding))
}

async fn redeem_invitation(
    State(auth): State<Arc<Auth>>,
    axum::Extension(account): axum::Extension<VerifiedAccount>,
    headers: HeaderMap,
    axum::Json(q): axum::Json<RedeemInvitation>,
) -> Result<Response, StatusCode> {
    if q.ship != auth.ship || !origin_matches(&headers, &auth) {
        return Err(StatusCode::FORBIDDEN);
    }
    if q.policy_revision == 0 || q.invitation.is_nil() || q.request.is_nil()
        || q.invitation == q.request || q.secret.len() != 64
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut secret = [0u8; 32];
    if hex::decode_to_slice(&q.secret, &mut secret).is_err() || secret == [0; 32] {
        return Err(StatusCode::BAD_REQUEST);
    }
    let permit = auth.slots.clone().try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let (start, first) = recipient_binding(&auth, &account, q.ship)?;
        // Fresh independent binding and original operator-session recheck
        // before the only durable attempt. The native CAS itself checks the
        // exact expected scope, issuer, single-use secret, expiry and replay.
        let (at, current) = recipient_binding(&auth, &account, q.ship)?;
        if at < start || !first.same_binding(&current) {
            return Err(StatusCode::FORBIDDEN);
        }
        let scope = ScopeKey { tenant: q.ship, purpose: Purpose::TenantAuthority,
            policy_revision: q.policy_revision };
        let receipt = auth.registry.redeem_human_invitation(
            scope, q.invitation, q.request, current.recipient, &secret, at,
        ).map_err(|e| invitation_status(&e))?;
        // Never retry an unknown committed result or authorize the new
        // scope with the old registry. If identity changes while committing,
        // withhold the receipt; owner reconciliation can recover the native
        // immutable intent independently. This is not cross-authority CAS.
        let (end, final_binding) = recipient_binding(&auth, &account, q.ship)?;
        if end < at || !current.same_binding(&final_binding) {
            return Err(StatusCode::FORBIDDEN);
        }
        if receipt.new_scope.tenant != q.ship
            || receipt.new_scope.purpose != Purpose::TenantAuthority
            || q.policy_revision.checked_add(1) != Some(receipt.new_scope.policy_revision)
            || receipt.invitation.id != q.invitation
            || receipt.invitation.recipient != current.recipient
            || receipt.invitation.state != arcum_domain::ship_invitation::InvitationState::Consumed
            || receipt.intent.request != q.request
            || receipt.intent.invitation != q.invitation
            || receipt.intent.actor != current.recipient
            || receipt.intent.committed_policy_revision != receipt.new_scope.policy_revision
            || receipt.intent.action != arcum_store::ship_authority::invitation::InvitationAction::Redeemed
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok((StatusCode::ACCEPTED, axum::Json(serde_json::json!({
            "ship":q.ship, "recipient":current.recipient, "invitation":q.invitation,
            "redemption":q.request, "policy_revision":receipt.new_scope.policy_revision,
            "route_reconciliation_required":true, "session_issued":false
        }))).into_response())
    }).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryQuery {
    ship: Uuid,
    policy_revision: u64,
}

async fn pilot_directory(
    State(auth): State<Arc<Auth>>,
    axum::Extension(account): axum::Extension<VerifiedAccount>,
    headers: HeaderMap,
    axum::Json(q): axum::Json<DirectoryQuery>,
) -> Result<Response, StatusCode> {
    if q.ship != auth.ship || !origin_matches(&headers, &auth) {
        return Err(StatusCode::FORBIDDEN);
    }
    let permit = auth.slots.clone().try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let check = || -> Result<u64, StatusCode> {
            let file = read_private(&auth.path, 262144)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let at = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            handover_session(&file, auth.ship, &account, at)
                .then_some(at).ok_or(StatusCode::UNAUTHORIZED)
        };
        let at = check()?;
        let master = auth.registry.select_member(account.user())
            .map_err(|e| membership_login_status(&e))?;
        if master.ship_id() != q.ship || master.policy_revision() != q.policy_revision {
            return Err(StatusCode::FORBIDDEN);
        }
        let mut view = auth.registry.pilot_directory(&master, at)
            .map_err(|e| membership_login_status(&e))?;
        let end = check()?;
        if end < at {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        view.pending.retain(|m| end < m.expires);
        Ok(axum::Json(view).into_response())
    }).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

async fn confirmed_handover(
    State(auth): State<Arc<Auth>>,
    axum::Extension(account): axum::Extension<VerifiedAccount>,
    headers: HeaderMap,
    axum::Json(q): axum::Json<HandoverQuery>,
) -> Result<Response, StatusCode> {
    use arcum_domain::ship::{PilotKind, ShipRole};
    if q.ship != auth.ship || !origin_matches(&headers, &auth) {
        return Err(StatusCode::FORBIDDEN);
    }
    let permit = auth.slots.clone().try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let revalidate = || -> Result<(), StatusCode> {
            let file = read_private(&auth.path, 262144)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let at = now().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
            handover_session(&file, auth.ship, &account, at)
                .then_some(()).ok_or(StatusCode::UNAUTHORIZED)
        };
        revalidate()?;
        let select = || auth.registry.select_member(account.user())
            .map_err(|e| membership_login_status(&e));
        let master = select()?;
        if master.ship_id() != auth.ship || master.role() != ShipRole::Master
            || master.pilot_kind() != PilotKind::Human
            || master.policy_revision() != q.policy_revision
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let crew = auth.registry.confirmed_human_admission(&master, q.invitation, q.request)
            .map_err(|e| membership_login_status(&e))?;
        if select()? != master {
            return Err(StatusCode::FORBIDDEN);
        }
        revalidate()?;
        Ok(axum::Json(serde_json::json!({
            "ship": crew.ship_id(), "pilot": crew.user_id(), "membership": crew.membership_id(),
            "policy_revision": crew.policy_revision(), "role": "Crew", "pilot_kind": "Human",
            "session_issued": false
        })).into_response())
    }).await.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

fn public_response(body: impl IntoResponse) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'sha256-JOuaoxYP5y0LQiWeCiQ9gGlClqJMUgXzcLt8jF8/MaI='; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            ),
            (header::REFERRER_POLICY, "same-origin"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}
fn login_document() -> &'static str {
    r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Arcum Terminal — Bridge</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.6 system-ui,sans-serif;background:radial-gradient(ellipse at 70% 15%,#222665,#090c20 65%);color:#b9f3fa}main{width:min(90vw,440px);border:1px solid #365c9f;border-radius:16px;padding:32px;background:linear-gradient(140deg,#111d44,#20194d);box-shadow:0 0 60px #22367466}.brand{color:#4af2df;letter-spacing:.14em;font-size:12px;font-weight:800}h1{font-size:32px;margin:12px 0}p,label{color:#abc2ed}input{width:100%;display:block;margin:8px 0 18px;padding:12px;border:1px solid #5375b9;border-radius:8px;background:#0d1738;color:#b9f3fa;font:inherit}button{width:100%;border:0;border-radius:8px;padding:12px;background:#4af2df;color:#09243a;font:inherit;font-weight:750;cursor:pointer}small{display:block;margin-top:18px;color:#cca0ff}input:focus-visible,button:focus-visible{outline:2px solid #cca0ff;outline-offset:3px}</style><main><div class="brand">△ ARCUM TERMINAL / V4</div><h1>Enter your Bridge</h1><p>Sign in to your real Ship account using the access token issued by your operator.</p><form method="post" action="/v4/session"><label>Account access token<input name="token" type="password" minlength="64" maxlength="64" required autocomplete="off"></label><button type="submit">Open Bridge ↗</button></form><small>Native account authentication · Private Ship workspace</small></main></html>"#
}
async fn login_page() -> Response {
    public_response(login_document())
}

/// Generic messages only: never display credential values, native identities
/// or internal engine diagnostics to an unauthenticated browser.
fn login_failure(status: StatusCode) -> Response {
    let message = match status {
        StatusCode::FORBIDDEN => "This sign-in is not authorized for the current Ship.",
        StatusCode::SERVICE_UNAVAILABLE => {
            "The native authority service is temporarily unavailable. Your access token was not reset. Try signing in again."
        }
        _ => "Sign-in was not accepted. Check your account access token and try again.",
    };
    let html = login_document().replace(
        "<form method=\"post\"",
        &format!("<p role=\"alert\">{message}</p><form method=\"post\""),
    );
    let mut response = public_response(html);
    *response.status_mut() = status;
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("3"));
    }
    response
}

fn membership_login_status(error: &StoreError) -> StatusCode {
    match error {
        StoreError::Missing | StoreError::Denied => StatusCode::FORBIDDEN,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

// Only the read-only member selection can be repeated, once, under the same
// bounded login permit. Every attempt performs a fresh native read and fence
// check; explicit membership denial is never retried. No mutating operation
// is retried and no cached membership can authorize a login.
fn select_login_member(
    mut check: impl FnMut() -> Result<(), StoreError>,
    pause: impl FnOnce(),
) -> Result<(), StoreError> {
    let start = Instant::now();
    match check() {
        Err(StoreError::Engine(_)) | Err(StoreError::Conflict)
            if start.elapsed() < Duration::from_secs(6) =>
        {
            pause();
            check()
        }
        result => result,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    token: String,
    invitation: Option<Uuid>,
    redemption: Option<Uuid>,
    policy_revision: Option<u64>,
}

impl Login {
    // Optional receipt pins constrain an existing operator login. They are
    // never identity evidence and a partial set cannot fall back to login.
    fn admission(&self) -> Result<Option<(Uuid, Uuid, u64)>, StatusCode> {
        match (self.invitation, self.redemption, self.policy_revision) {
            (None, None, None) => Ok(None),
            (Some(id), Some(request), Some(policy))
                if !id.is_nil() && !request.is_nil() && id != request && policy > 1 =>
            {
                Ok(Some((id, request, policy)))
            }
            _ => Err(StatusCode::FORBIDDEN),
        }
    }
}
async fn login(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    Form(login): Form<Login>,
) -> Response {
    if !origin_matches(&headers, &auth) {
        return login_failure(StatusCode::UNAUTHORIZED);
    }
    let Ok(admission) = login.admission() else {
        return login_failure(StatusCode::FORBIDDEN);
    };
    let Some(raw) = parse_account_token(&login.token) else {
        return login_failure(StatusCode::UNAUTHORIZED);
    };
    let Ok(permit) = auth.slots.clone().try_acquire_owned() else {
        return login_failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(login_permit) = auth.login_slots.clone().try_acquire_owned() else {
        return login_failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    let result = tokio::task::spawn_blocking(move || {
        let (_permit, _login_permit) = (permit, login_permit);
        let a = auth
            .verify_identity(&raw)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        select_login_member(
            || match admission {
                None => auth.registry.select_member(a.user()).map(|_| ()),
                Some((id, request, policy)) => {
                    let file = read_private(&auth.path, 262144).map_err(|_| StoreError::Denied)?;
                    if !handover_session(&file, auth.ship, &a, now().ok_or(StoreError::Denied)?) {
                        return Err(StoreError::Denied);
                    }
                    auth.registry.confirm_recipient_login(a.user(), id, request, policy)
                }
            },
            || std::thread::sleep(Duration::from_millis(500)),
        )
        .map_err(|e| membership_login_status(&e))?;
        // Re-read the private session after the native fence check; a token
        // revoked or replaced while that check ran cannot acquire a cookie.
        let current = auth
            .verify_identity(&raw)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        if current.user() != a.user() || current.expires() != a.expires() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        if admission.is_some() {
            let file = read_private(&auth.path, 262144)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if !handover_session(&file, auth.ship, &a, now().ok_or(StatusCode::UNAUTHORIZED)?) {
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
        Ok(current)
    })
    .await;
    let a = match result {
        Ok(Ok(account)) => account,
        Ok(Err(status)) => return login_failure(status),
        Err(_) => return login_failure(StatusCode::SERVICE_UNAVAILABLE),
    };
    let Some(n) = now() else {
        return login_failure(StatusCode::SERVICE_UNAVAILABLE);
    };
    if n >= a.expires() {
        return login_failure(StatusCode::UNAUTHORIZED);
    }
    let cookie = format!(
        "__Host-arcum-v4={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        login.token,
        (a.expires() - n).min(30 * 24 * 60 * 60)
    );
    let Ok(value) = HeaderValue::from_str(&cookie) else {
        return login_failure(StatusCode::UNAUTHORIZED);
    };
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/v4/bridge"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
    )
        .into_response();
    response.headers_mut().insert(header::SET_COOKIE, value);
    response
}
async fn signout(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    if !origin_matches(&headers, &auth) {
        return StatusCode::FORBIDDEN.into_response();
    }
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/"),
            (header::CACHE_CONTROL, "private, no-store"),
            (
                header::SET_COOKIE,
                "__Host-arcum-v4=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
            ),
        ],
    )
        .into_response()
}
async fn liveness() -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        "native-bridge process alive",
    )
        .into_response()
}
pub async fn serve_native(path: &Path) -> io::Result<()> {
    serve_native_inner(path, None, None, None).await
}

/// Entry point for a trusted deployment composition to mount a previously
/// qualified FileRuntime. The ordinary binary still fails closed on Files;
/// configuration JSON cannot construct channel or signer implementations.
pub async fn serve_native_with_file_runtime(
    path: &Path,
    runtime: Arc<dyn crate::native_files::FileRuntime>,
) -> io::Result<()> {
    serve_native_inner(path, Some(runtime), None, None).await
}

pub async fn serve_native_with_runtimes(
    path: &Path,
    files: Arc<dyn crate::native_files::FileRuntime>,
    terminals: Arc<dyn crate::native_terminal::TerminalRuntime>,
) -> io::Result<()> {
    serve_native_inner(path, Some(files), Some(terminals), None).await
}

/// Resolve only current authenticated host sessions and current registry members.
/// The callback is confined to trusted host composition, never an HTTP parameter.
pub type AmfSessionResolver = Arc<dyn Fn(&[u8; 32]) -> Option<(String, String, u64)> + Send + Sync>;
pub type AmfFactory =
    Box<dyn FnOnce(AmfSessionResolver) -> crate::native_bridge::AmfUpstream + Send>;

pub async fn serve_native_with_amf(
    path: &Path,
    files: Option<Arc<dyn crate::native_files::FileRuntime>>,
    terminals: Option<Arc<dyn crate::native_terminal::TerminalRuntime>>,
    factory: AmfFactory,
) -> io::Result<()> {
    serve_native_inner(path, files, terminals, Some(factory)).await
}

fn session_resolver(auth: Arc<Auth>) -> AmfSessionResolver {
    Arc::new(move |pin| {
        let file: SessionFile = read_private(&auth.path, 262144).ok()?;
        let account = verify_session_pin(&file, auth.ship, pin, now()?).ok()??;
        // A multi-Ship session can sign in to the bridge, but a different
        // active Ship must never authorize this upstream.
        let entry = file.sessions.iter().find(|s| same_hash(&s.hash, pin))?;
        if entry.active_ship_id.unwrap_or(entry.ship) != auth.ship {
            return None;
        }
        let member = auth.registry.select_member(account.user()).ok()?;
        if let Some(store) = &auth.accounts {
            let migrated = store.legacy_mapping_present().ok()?;
            if auth.legacy_mapping_required && !migrated { return None; }
            if migrated { store.verify_mapped_operator(&member).ok()?; }
        }
        if member.ship_id() != auth.ship
            || member.user_id() != account.user()
            || now()? >= account.expires()
        {
            return None;
        }
        Some((
            auth.ship.to_string(),
            member.user_id().to_string(),
            account.expires(),
        ))
    })
}

/// Shared exact native operator-session and read-only Bridge composition.
/// The production listener and isolated no-listener qualification use this router.
fn operator_bridge_router(mut bridge: NativeBridge, auth: Arc<Auth>) -> Router {
    let accounts = bridge.take_accounts();
    let app: Router = bridge
        .router()
        .route(
            "/v4/ship/pilots/directory",
            post(pilot_directory)
                .with_state(auth.clone())
                .layer(DefaultBodyLimit::max(256)),
        );
    // The account-first profile has exactly one invitation authority. Existing
    // native directory/audit reads remain available, but legacy bootstrap-token
    // invitation mutations cannot create a duplicate admission path.
    let app = if accounts.is_none() { app.route(
            "/v4/ship/invitations/issue",
            post(issue_invitation)
                .with_state(auth.clone())
                .layer(DefaultBodyLimit::max(512)),
        )
        .route(
            "/v4/ship/invitations/revoke",
            post(revoke_invitation)
                .with_state(auth.clone())
                .layer(DefaultBodyLimit::max(512)),
        )
        .route(
            "/v4/ship/invitations/redeem",
            post(redeem_invitation)
                .with_state(auth.clone())
                .layer(DefaultBodyLimit::max(512)),
        )
        .route(
            "/v4/ship/invitations/handover",
            post(confirmed_handover)
                .with_state(auth.clone())
                .layer(DefaultBodyLimit::max(1024)),
        ) } else { app };
    let app = app.layer(middleware::from_fn_with_state(auth.clone(), authenticate));
    let public = Router::new()
        .route("/", get(login_page))
        .route("/health", get(liveness))
        .route(
            "/v4/session",
            get(login_page)
                .post(login)
                .layer(DefaultBodyLimit::max(512)),
        )
        .route("/v4/signout", post(signout))
        .with_state(auth);
    let app = app.merge(public);
    match accounts {
        Some(service) => app.merge(crate::native_accounts::user_router(service)
            .layer(DefaultBodyLimit::max(4096))),
        None => app,
    }
}

#[cfg(unix)]
fn lab_vault_client(
    path: &Path,
    connection: &Path,
    socket: &Path,
) -> io::Result<arcum_domain::vault_custody::VaultCustodyClient> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let denied = || io::Error::new(
        io::ErrorKind::PermissionDenied,
        "laboratory Vault broker socket refused",
    );
    for p in [path, connection, socket] {
        if !p.is_absolute() {
            return Err(denied());
        }
        let actual = fs::canonicalize(p).map_err(|_| denied())?;
        for live in ["/var/lib/zero-horizon", "/var/lib/zero-ssdb"] {
            if p.starts_with(live) || actual.starts_with(live) {
                return Err(denied());
            }
        }
    }
    let parent = socket.parent().ok_or_else(denied)?;
    let d = fs::symlink_metadata(parent)?;
    let s = fs::symlink_metadata(socket)?;
    let uid = rustix::process::geteuid().as_raw();
    if !d.is_dir() || d.mode() & 0o077 != 0 || d.uid() != uid
        || fs::canonicalize(parent)? != parent
        || !s.file_type().is_socket() || s.mode() & 0o077 != 0 || s.uid() != uid
    {
        return Err(denied());
    }
    std::os::unix::net::UnixStream::connect(socket)?;
    arcum_domain::vault_custody::VaultCustodyClient::new(socket).map_err(|_| denied())
}

#[cfg(not(unix))]
fn lab_vault_client(
    _path: &Path,
    _connection: &Path,
    _socket: &Path,
) -> io::Result<arcum_domain::vault_custody::VaultCustodyClient> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Unix socket required"))
}

async fn serve_native_inner(
    path: &Path,
    file_runtime: Option<Arc<dyn crate::native_files::FileRuntime>>,
    terminal_runtime: Option<Arc<dyn crate::native_terminal::TerminalRuntime>>,
    amf_factory: Option<AmfFactory>,
) -> io::Result<()> {
    let cfg: Config = read_private(path, 262144)?;
    eprintln!("native bridge: config loaded");
    if !valid_origin(&cfg.https_origin)
        || !cfg.bind.ip().is_loopback()
        || cfg.bind.port() == 0
        || cfg.route.scope.purpose != Purpose::TenantAuthority
        || cfg.types.is_empty()
        || cfg.types.len() > 128
        || cfg.relations.len() > 256
        || cfg.tools.len() > 256
        || cfg.issuers.len() > 32
    {
        return Err(bad());
    }
    let scope = cfg.route.scope;
    let types: HashSet<_> = cfg.types.iter().cloned().collect();
    if types.len() != cfg.types.len()
        || types
            .iter()
            .any(|t| t.id.is_empty() || t.id.len() > 64 || t.version == 0)
    {
        return Err(bad());
    }
    let relations: HashSet<_> = cfg
        .relations
        .into_iter()
        .map(|r| RelationRule {
            source: r.source,
            target: r.target,
            kind: r.kind,
        })
        .collect();
    if relations
        .iter()
        .any(|r| !types.contains(&r.source) || !types.contains(&r.target))
    {
        return Err(bad());
    }
    let mut ids = HashSet::new();
    for tool in &cfg.tools {
        if !types.contains(&tool.resource_type)
            || tool.id.is_nil()
            || !ids.insert(tool.id)
            || tool.version == 0
            || tool.adapter.is_nil()
            || tool.adapter_version == 0
        {
            return Err(bad());
        }
    }
    ids.clear();
    for issuer in &cfg.issuers {
        if issuer.ship != scope.tenant
            || issuer.id.is_nil()
            || !ids.insert(issuer.id)
            || issuer.generation == 0
            || issuer.public_key == [0; 32]
        {
            return Err(bad());
        }
    }
    let mut descriptors = vec![cfg.route];
    if let Some(c) = &cfg.commercial {
        if c.route.scope.tenant != scope.tenant
            || c.route.scope.policy_revision != scope.policy_revision
            || c.route.scope.purpose != Purpose::ShipCommercial
        {
            return Err(bad());
        }
        descriptors.push(c.route);
    }
    if let Some(v) = &cfg.vault {
        if v.route.scope.tenant != scope.tenant
            || v.route.scope.policy_revision != scope.policy_revision
            || v.route.scope.purpose != Purpose::TenantCritical
        {
            return Err(bad());
        }
        descriptors.push(v.route);
    }
    if let Some(r) = &cfg.radio {
        if r.route.scope.tenant != scope.tenant
            || r.route.scope.policy_revision != scope.policy_revision
            || r.route.scope.purpose != Purpose::Radio
        {
            return Err(bad());
        }
        descriptors.push(r.route);
    }
    if let Some(a) = &cfg.accounts {
        if a.route.scope.purpose != Purpose::ZeroAppAccounts { return Err(bad()); }
        descriptors.push(a.route);
    }
    let routes = if cfg.accounts.is_some() {
        RouteRegistry::validate_bridge_accounts_lab(descriptors)
    } else if cfg.vault.is_some() || cfg.radio.is_some() {
        RouteRegistry::validate_bridge_lab(descriptors)
    } else if cfg.commercial.is_some() {
        RouteRegistry::validate_commercial_lab(descriptors)
    } else {
        RouteRegistry::validate(descriptors)
    }
    .map_err(|_| bad())?;
    let commercial = cfg
        .commercial
        .as_ref()
        .map(|c| ShipCommercial::open(&routes, c.route.scope, &c.connection))
        .transpose()
        .map_err(|_| bad())?;
    let vault = cfg
        .vault
        .as_ref()
        .map(|v| {
            arcum_store::vault::VaultStore::open(&routes, v.route.scope, &v.connection, &v.key_path)
        })
        .transpose()
        .map_err(|_| bad())?;
    let radio = cfg
        .radio
        .as_ref()
        .map(|r| {
            arcum_store::radio::RadioStore::open(
                &routes,
                r.route.scope,
                &r.connection,
                &r.blobs_dir,
            )
        })
        .transpose()
        .map_err(|_| bad())?;
    let accounts = cfg.accounts.as_ref().map(|a| {
        arcum_store::account_store::AccountStore::open(&routes, a.route.scope, &a.connection)
            .map(|store| Arc::new(crate::native_accounts::AccountService::new(store, cfg.https_origin.clone())))
    }).transpose().map_err(|_| bad())?;
    eprintln!("native bridge: opening registry");
    let registry = ShipRuntimeRegistry::open(&routes, scope, &cfg.connection).map_err(|_| bad())?;
    eprintln!("native bridge: registry open");
    let enrollment = arcum_store::ship_authority::enrollment::ShipEnrollmentStore::open(
        &routes,
        scope,
        &cfg.connection,
    )
    .map_err(|_| bad())?;
    let connectors = arcum_store::ship_authority::connectors::ShipConnectorStore::open(
        &routes,
        scope,
        &cfg.connection,
    )
    .map_err(|_| bad())?;
    let agent_routes = cfg
        .observation_master
        .map(|master| {
            let leases = arcum_store::ship_authority::leases::ShipLeaseStore::open(
                &routes,
                scope,
                &cfg.connection,
            )
            .map_err(|_| bad())?;
            Ok::<_, io::Error>(crate::native_agent::router(
                registry.clone(),
                leases,
                master,
                cfg.types.iter().cloned().collect(),
            ))
        })
        .transpose()?;
    let install_origin = cfg.https_origin.clone();
    let installer = cfg
        .phase8_installer
        .as_ref()
        .map(|c| crate::native_phase8_installer::Installer::load(c, &install_origin))
        .transpose()?;
    let legacy_mapping_required = cfg.accounts.as_ref().is_some_and(|a| a.legacy_mapping_required);
    if let Some(svc) = &accounts {
        if svc.store.legacy_mapping_present().map_err(|_| bad())? != legacy_mapping_required {
            return Err(bad());
        }
    }
    let auth = Arc::new(Auth {
        path: cfg.sessions,
        ship: scope.tenant,
        origin: cfg.https_origin,
        registry: registry.clone(),
        accounts: accounts.as_ref().map(|svc| svc.store.clone()),
        legacy_mapping_required,
        recipient_verifier: None,
        slots: Arc::new(tokio::sync::Semaphore::new(16)),
        login_slots: Arc::new(tokio::sync::Semaphore::new(1)),
    });
    // Validate the protected session store before opening the listener.
    auth.verify_identity(&[0; 32])?;
    let observations = cfg
        .observation_master
        .map(|master| {
            if master.is_nil() {
                return Err(bad());
            }
            Ok::<_, io::Error>(crate::native_observation::Hub::new(
                registry.clone(),
                master,
                types.clone(),
            ))
        })
        .transpose()?;
    let bridge = NativeBridge::new(
        registry,
        BridgeCatalog {
            types,
            relations,
            tools: cfg.tools,
            issuers: cfg.issuers,
        },
    );
    let bridge = match cfg.lab_vault_broker_socket.clone() {
        Some(socket) => bridge.with_lab_vault_custody(lab_vault_client(path, &cfg.connection, &socket)?),
        None => bridge,
    };
    let bridge = match commercial {
        Some(c) => bridge.with_commercial(c),
        None => bridge,
    };
    let bridge = match vault {
        Some(v) => bridge.with_vault(v),
        None => bridge,
    };
    let bridge = match radio {
        Some(r) => bridge.with_radio(r),
        None => bridge,
    };
    let bridge = match accounts {
        Some(a) => bridge.with_accounts(a),
        None => bridge,
    };
    let bridge = bridge.with_connectors(connectors);
    let bridge = match amf_factory {
        Some(factory) => bridge.with_amf_upstream(factory(session_resolver(auth.clone()))),
        None => bridge,
    };
    let bridge = match file_runtime {
        Some(runtime) => bridge.with_file_runtime(runtime, install_origin.clone())?,
        None => bridge,
    };
    let bridge = match terminal_runtime {
        Some(runtime) => bridge.with_terminal_runtime(runtime, install_origin.clone())?,
        None => bridge,
    };
    let bridge = bridge
        .with_observations(observations.clone())
        .with_install_tokens(enrollment.clone(), install_origin);
    let app = operator_bridge_router(bridge, auth)
        .merge(crate::native_enrollment::router(enrollment))
        .merge(crate::native_phase8_installer::router(installer));
    let app = match observations {
        Some(h) => app.merge(h.router()),
        None => app,
    };
    let app = match agent_routes {
        Some(routes) => app.merge(routes),
        None => app,
    };

    eprintln!("native bridge: binding {}", cfg.bind);
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    eprintln!("native bridge: listening");
    axum::serve(listener, app).await
}

#[cfg(test)]
mod login_reliability_tests {
    use super::*;

    #[test]
    fn invitation_login_requires_complete_pins_and_independent_token() {
        let mut login = Login {
            token: String::new(),
            invitation: None,
            redemption: None,
            policy_revision: None,
        };
        assert_eq!(login.admission(), Ok(None));
        login.invitation = Some(Uuid::new_v4());
        assert!(login.admission().is_err());
        login.redemption = login.invitation;
        login.policy_revision = Some(2);
        assert!(login.admission().is_err());
        login.redemption = Some(Uuid::new_v4());
        assert!(login.admission().unwrap().is_some());
        assert!(parse_account_token(&login.token).is_none());
        login.policy_revision = Some(1);
        assert!(login.admission().is_err());
    }

    #[cfg(not(feature = "native-grid"))]
    #[tokio::test]
    async fn actual_account_first_router_isolated_from_operator_token_routes() {
        use arcum_store::{
            account_store::{AccountStore, initialize_empty_accounts_rack, TABLE},
            mapper::{Protection, Visibility, RackIdentity},
            ship_authority::{MEMBERSHIP_TABLE, bootstrap::{Bootstrap, initialize_empty_ship_lab}},
        };
        use libssdb::client::{Endpoint, provision_local};
        use tower::ServiceExt;
        use axum::body::Body;

        let dir = std::env::temp_dir().join(format!("t4-account-composition-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        struct Lab(PathBuf);
        impl Drop for Lab {
            fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
        }
        let _lab = Lab(dir.clone());
        let ship = Uuid::new_v4();
        let platform = Uuid::new_v4();
        let conn = provision_local(&dir.join("ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
        let account_conn = provision_local(&dir.join("accounts"), "accounts", &[(TABLE, 6)]).unwrap();
        let route = |tenant, purpose, path: &Path| RackRoute {
            scope: ScopeKey { tenant, purpose, policy_revision: 1 },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&Endpoint::read(path).unwrap()),
        };
        let sr = route(ship, Purpose::TenantAuthority, &conn);
        let ar = route(platform, Purpose::ZeroAppAccounts, &account_conn);
        assert!(RouteRegistry::validate_radio_lab(vec![ar]).is_err());
        let routes = RouteRegistry::validate_bridge_accounts_lab(vec![sr, ar]).unwrap();
        let at = now().unwrap();
        initialize_empty_ship_lab(&routes, sr.scope, &conn, Bootstrap {
            master: Uuid::new_v4(), membership: Uuid::new_v4(), visibility_grant: Uuid::new_v4(),
            reason: Uuid::new_v4(), now: at, visibility_expires: at + 3600,
        }, true).unwrap();
        initialize_empty_accounts_rack(&routes, ar.scope, &account_conn, true, at).unwrap();
        let registry = ShipRuntimeRegistry::open(&routes, sr.scope, &conn).unwrap();
        let origin = "https://t4-account-fixture.invalid";
        let service = Arc::new(crate::native_accounts::AccountService::new(
            AccountStore::open(&routes, ar.scope, &account_conn).unwrap(), origin.into()));
        let bridge = NativeBridge::new(registry.clone(), BridgeCatalog {
            types: HashSet::new(), relations: HashSet::new(), tools: Vec::new(), issuers: Vec::new(),
        }).with_accounts(service);
        let auth = Arc::new(Auth {
            path: dir.join("nonexistent-operator-sessions.json"), ship, origin: origin.into(),
            registry, accounts: None, legacy_mapping_required: false, recipient_verifier: None,
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
            login_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        });
        let app = operator_bridge_router(bridge, auth);
        let request = |method: &str, uri: &str, payload: serde_json::Value| {
            Request::builder().method(method).uri(uri)
                .header(header::ORIGIN, origin).header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload.to_string())).unwrap()
        };
        let anonymous = app.clone().oneshot(request("GET", "/v4/accounts/me", serde_json::json!({}))).await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let register = app.clone().oneshot(request("POST", "/v4/accounts/register", serde_json::json!({
            "handle": "fixture-account", "display_name": "Fixture account", "password": "Synthetic-Fixture-Password-123"
        }))).await.unwrap();
        assert_eq!(register.status(), StatusCode::CREATED);
        let login = app.clone().oneshot(request("POST", "/v4/accounts/login", serde_json::json!({
            "handle": "fixture-account", "password": "Synthetic-Fixture-Password-123"
        }))).await.unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let cookie = login.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(cookie.starts_with("__Host-arcum-v4-account="));
        let cookie = cookie.split(';').next().unwrap();
        let me = app.clone().oneshot(Request::builder().uri("/v4/accounts/me")
            .header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(me.status(), StatusCode::OK);
        let bridge = app.clone().oneshot(Request::builder().uri("/v4/ship/bootstrap")
            .header(header::COOKIE, cookie).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(bridge.status(), StatusCode::UNAUTHORIZED);
        for path in ["/v4/ship/invitations/issue", "/v4/ship/invitations/revoke", "/v4/ship/invitations/redeem", "/v4/ship/invitations/handover"] {
            let response = app.clone().oneshot(request("POST", path, serde_json::json!({}))).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[cfg(not(feature = "native-grid"))]
    #[tokio::test]
    async fn legacy_operator_token_resolves_exact_mapped_account_and_current_master() {
        use arcum_domain::{ship::{ShipMembership,ShipRole,PilotKind},zero_app_client::{
            Account, AccountKind, AccountCredential, OperatorOnly, MembershipLevel, MembershipType, AccountStatus}};
        use arcum_store::{account_store::{AccountStore, initialize_empty_accounts_rack, TABLE, FENCE},
            mapper::{Protection, Visibility, RackIdentity},
            ship_authority::{MEMBERSHIP_TABLE, bootstrap::{Bootstrap, initialize_empty_ship_lab}}};
        use libssdb::client::{Endpoint, provision_local, Session, ScalarRef, Change, Operation};
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        use tower::ServiceExt;
        use axum::body::Body;
        use std::io::Write;
        let dir=std::env::temp_dir().join(format!("t4-mapped-login-{}",Uuid::new_v4()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        struct Lab(PathBuf);
        impl Drop for Lab{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
        let _lab=Lab(dir.clone());
        let ship=Uuid::new_v4(); let platform=Uuid::new_v4();
        let master=Uuid::new_v4(); let member_id=Uuid::new_v4();
        let ship_conn=provision_local(&dir.join("ship"),"ship",&[(MEMBERSHIP_TABLE,6)]).unwrap();
        let acc_conn=provision_local(&dir.join("accounts"),"accounts",&[(TABLE,6)]).unwrap();
        let route=|tenant,purpose,path:&Path| RackRoute{scope:ScopeKey{tenant,purpose,policy_revision:1},
            visibility:Visibility::Private,protection:Protection::Protected,
            identity:RackIdentity::from_endpoint(&Endpoint::read(path).unwrap())};
        let sr=route(ship,Purpose::TenantAuthority,&ship_conn);
        let ar=route(platform,Purpose::ZeroAppAccounts,&acc_conn);
        let routes=RouteRegistry::validate_bridge_accounts_lab(vec![sr,ar]).unwrap();
        let at=now().unwrap();
        initialize_empty_ship_lab(&routes,sr.scope,&ship_conn,Bootstrap{
            master,membership:member_id,visibility_grant:Uuid::new_v4(),reason:Uuid::new_v4(),
            now:at,visibility_expires:at+3600},true).unwrap();
        initialize_empty_accounts_rack(&routes,ar.scope,&acc_conn,true,at).unwrap();
        let store=AccountStore::open(&routes,ar.scope,&acc_conn).unwrap();
        // Synthetic row fixture representing the separate signed-copy
        // contract tested by arcum-store. Never called by production.
        let account=Account{account_id:master,account_kind:AccountKind::Human,
            handle:"legacy.fixture".into(),display_name:"Synthetic legacy".into(),
            credential:AccountCredential::Legacy(OperatorOnly::OperatorToken),
            membership_type:MembershipType::Subscription,membership_level:MembershipLevel::Lvl2,
            created_at:at,status:AccountStatus::Active,deleted_at:None,ban_reason:None,banned_by:None,banned_at:None,revision:1};
        let member=ShipMembership{id:member_id,user_id:master,ship_id:ship,role:ShipRole::Master,
            pilot_kind:PilotKind::Human,active:true,revision:1,assigned_by:None,assigned_by_kind:None};
        let owner=platform.to_string(); let account_key=format!("@account/{master}");
        let member_key=format!("@membership/{ship}/{master}");
        let receipt_key=format!("@legacy-copy/{platform}");
        let account_value=serde_json::to_string(&account).unwrap();
        let member_value=serde_json::to_string(&member).unwrap();
        let receipt_value=serde_json::to_string(&"a".repeat(64)).unwrap();
        let fence_values=[ScalarRef::Text(FENCE),ScalarRef::Text(&owner),ScalarRef::Text("FENCE"),
            ScalarRef::Text("10"),ScalarRef::Text("V1"),ScalarRef::Integer(1)];
        let account_values=[ScalarRef::Text(&account_key),ScalarRef::Text(&owner),ScalarRef::Text("ACCOUNT_V1"),
            ScalarRef::Text(&account_value),ScalarRef::Text("V1"),ScalarRef::Integer(1)];
        let member_values=[ScalarRef::Text(&member_key),ScalarRef::Text(&owner),ScalarRef::Text("MEMBERSHIP_V1"),
            ScalarRef::Text(&member_value),ScalarRef::Text("V1"),ScalarRef::Integer(1)];
        let receipt_values=[ScalarRef::Text(&receipt_key),ScalarRef::Text(&owner),ScalarRef::Text("LEGACY_COPY_V1"),
            ScalarRef::Text(&receipt_value),ScalarRef::Text("V1"),ScalarRef::Integer(1)];
        let table=Session::open(&acc_conn).unwrap().bind(TABLE).unwrap();
        table.submit(*Uuid::new_v4().as_bytes(),&Operation::Commit{changes:&[
            Change::Update{row:1,version:1,values:&fence_values},
            Change::Insert{row:7,values:&account_values},Change::Insert{row:8,values:&member_values},
            Change::Insert{row:9,values:&receipt_values}]}).unwrap();
        let token=[21u8;32]; // synthetic operator bearer preserved in its legacy realm
        let path=dir.join("operator-sessions.json");
        let before=serde_json::to_vec(&serde_json::json!({"sessions":[
            {"user":master,"ship":ship,"hash":token_hash(&token),"expires":at+3600,"active":true}]})).unwrap();
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap()
            .write_all(&before).unwrap();
        let registry=ShipRuntimeRegistry::open(&routes,sr.scope,&ship_conn).unwrap();
        let origin="https://t4-legacy-fixture.invalid";
        let auth=Arc::new(Auth{path:path.clone(),ship,origin:origin.into(),registry:registry.clone(),
            accounts:Some(store.clone()),legacy_mapping_required:true,recipient_verifier:None,
            slots:Arc::new(tokio::sync::Semaphore::new(2)),login_slots:Arc::new(tokio::sync::Semaphore::new(1))});
        let resolved=auth.verify_identity(&token).unwrap().unwrap();
        assert_eq!(resolved.user(),master);
        assert!(auth.verify_identity(&[22u8;32]).unwrap().is_none());
        let bridge=NativeBridge::new(registry,BridgeCatalog{types:HashSet::new(),relations:HashSet::new(),
            tools:Vec::new(),issuers:Vec::new()}).with_accounts(Arc::new(crate::native_accounts::AccountService::new(store.clone(),origin.into())));
        let app=operator_bridge_router(bridge,auth.clone());
        let login_request=|| Request::builder().method("POST").uri("/v4/session")
            .header(header::ORIGIN,origin).header(header::CONTENT_TYPE,"application/x-www-form-urlencoded")
            .body(Body::from(format!("token={}",hex::encode(token)))).unwrap();
        let login=app.clone().oneshot(login_request()).await.unwrap();
        assert_eq!(login.status(),StatusCode::SEE_OTHER);
        assert!(login.headers()[header::SET_COOKIE].to_str().unwrap().starts_with("__Host-arcum-v4="));
        assert_eq!(fs::read(&path).unwrap(),before);
        assert!(store.login_with_credentials("legacy.fixture",&hex::encode(token),10,at).is_err());
        store.ban_account(master,Uuid::new_v4(),Some("synthetic only".into()),at).unwrap();
        assert!(auth.verify_identity(&token).unwrap().is_none());
        assert_eq!(app.oneshot(login_request()).await.unwrap().status(),StatusCode::UNAUTHORIZED);
        assert_eq!(fs::read(&path).unwrap(),before);
    }

    #[test]
    fn native_identity_uses_one_exact_nonzero_account_token() {
        let token = "AB".repeat(32);
        assert_eq!(parse_account_token(&token), Some([0xab; 32]));
        assert_eq!(parse_account_token(&"00".repeat(32)), None);
        assert_eq!(parse_account_token(&"ab".repeat(31)), None);
        assert_eq!(parse_account_token(&"xy".repeat(32)), None);

        let mut request = Request::new(axum::body::Body::empty());
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        assert_eq!(credential(&request), Some([0xab; 32]));
        request.headers_mut().insert(
            header::COOKIE,
            format!("__Host-arcum-v4={token}").parse().unwrap(),
        );
        assert_eq!(credential(&request), None);
    }

    #[test]
    fn explicit_denial_is_not_a_service_outage_or_retried() {
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                Err(StoreError::Denied)
            },
            || panic!("must not retry explicit denial"),
        );
        assert!(matches!(result, Err(StoreError::Denied)));
        assert_eq!(attempts, 1);
        assert_eq!(
            membership_login_status(&StoreError::Denied),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn transient_read_failure_has_one_fresh_attempt_and_still_fails_closed() {
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(StoreError::Engine("unavailable".into()))
                } else {
                    Ok(())
                }
            },
            || {},
        );
        assert!(result.is_ok());
        assert_eq!(attempts, 2);
        let mut attempts = 0;
        let result = select_login_member(
            || {
                attempts += 1;
                Err(StoreError::Engine("unavailable".into()))
            },
            || {},
        );
        assert!(matches!(result, Err(StoreError::Engine(_))));
        assert_eq!(attempts, 2);
    }

    #[tokio::test]
    async fn login_error_has_private_accessible_html_and_retry_hint() {
        for (status, message) in [
            (StatusCode::UNAUTHORIZED, "Sign-in was not accepted"),
            (StatusCode::FORBIDDEN, "not authorized for the current Ship"),
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable"),
        ] {
            let response = login_failure(status);
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers()[header::CACHE_CONTROL],
                "private, no-store"
            );
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            assert_eq!(
                response.headers().get(header::RETRY_AFTER).is_some(),
                status == StatusCode::SERVICE_UNAVAILABLE
            );
            let body = axum::body::to_bytes(response.into_body(), 16384)
                .await
                .unwrap();
            let html = std::str::from_utf8(&body).unwrap();
            assert!(html.contains(message));
            assert!(html.contains("role=\"alert\""));
            assert!(html.contains("action=\"/v4/session\""));
        }
    }

    #[test]
    fn multi_ship_sessions_are_accepted_without_rejecting_other_ships() {
        let ship_a = Uuid::new_v4();
        let ship_b = Uuid::new_v4();
        let user_a = Uuid::new_v4();
        let user_b = Uuid::new_v4();
        let tok_a = [11u8; 32];
        let tok_b = [22u8; 32];
        let file: SessionFile = serde_json::from_value(serde_json::json!({
            "sessions": [
                {
                    "user": user_a,
                    "ship": ship_a,
                    "active_ship_id": ship_a,
                    "ship_ids": [ship_a, ship_b],
                    "hash": token_hash(&tok_a).to_vec(),
                    "expires": 9999999999u64,
                    "active": true
                },
                {
                    "user": user_b,
                    "ship": ship_b,
                    "hash": token_hash(&tok_b).to_vec(),
                    "expires": 9999999999u64,
                    "active": true
                }
            ]
        }))
        .unwrap();

        let acct_a = verify_sessions_for_ship(&file, ship_a, &tok_a, 1000)
            .unwrap()
            .expect("multi-ship session must authenticate on ship A");
        assert_eq!(acct_a.user(), user_a);
        assert_eq!(acct_a.active_ship_id(), Some(ship_a));
        assert_eq!(acct_a.ships(), &[ship_a, ship_b]);

        let acct_a_on_b = verify_sessions_for_ship(&file, ship_b, &tok_a, 1000)
            .unwrap()
            .expect("multi-ship session must also authenticate on ship B");
        assert_eq!(acct_a_on_b.active_ship_id(), Some(ship_b));
        assert!(handover_session(&file, ship_a, &acct_a, 1000));
        assert!(!handover_session(&file, ship_b, &acct_a_on_b, 1000));
        assert!(!handover_session(&file, ship_a, &acct_a, acct_a.expires()));
        let unpinned = VerifiedAccount::from_authenticated_account(user_a, acct_a.expires())
            .unwrap().with_ships(ship_a, vec![ship_a, ship_b]);
        assert!(!handover_session(&file, ship_a, &unpinned, 1000));

        let mut revoked: SessionFile = serde_json::from_value(serde_json::json!({
            "sessions": [{"user":user_a, "ship":ship_a, "ship_ids":[ship_b],
                "hash":token_hash(&tok_a).to_vec(), "expires":acct_a.expires(), "active":false}]
        })).unwrap();
        assert!(!handover_session(&revoked, ship_a, &acct_a, 1000));
        revoked.sessions[0].active = true;
        revoked.sessions[0].user = user_b;
        assert!(!handover_session(&revoked, ship_a, &acct_a, 1000));

        // Session for ship B only must return None (401) on ship A, not Err (503).
        assert!(
            verify_sessions_for_ship(&file, ship_a, &tok_b, 1000)
                .unwrap()
                .is_none()
        );
    }
}

#[cfg(all(test, feature = "live", feature = "native-grid"))]
#[path = "native_pilot_directory_qualification.rs"]
mod native_pilot_directory_qualification;

#[cfg(all(test, unix, not(feature = "native-grid")))]
#[path = "native_browser_test.rs"]
mod browser_tests;
