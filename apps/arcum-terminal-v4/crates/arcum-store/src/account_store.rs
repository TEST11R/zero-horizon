//! Isolated local SSDB store for the shared Zero App Client account layer:
//! Accounts (Human/AI, salted credentials, MembershipLevel Lvl1..4, ban status),
//! Account sessions, Ships (single Master), Crew invitations/assignments/revocations
//! with registrar audit, extendable Inventory/Network Type registries, and
//! Hanger Applications with manual Admin approval audit.

use crate::{
    mapper::{Protection, Purpose, RackIdentity, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    StoreError, LIST_LIMIT,
};
use arcum_domain::{
    hanger::{Hanger, HangerApplication, HangerApprovalAudit, SellerEligibilityMethod},
    inventory::{seed_inventory_types, seed_network_types, InventoryTypeEntry, NetworkTypeEntry},
    ship::{
        derive_ship_type, CrewAuditAction, CrewAuditEvent, CrewInvitation, CrewInviteFence,
        CrewMemberPin, InvitationState, PilotKind, ShipContext, ShipMembership, ShipMemberships,
        ShipRecord, ShipRole, ShipType, ShipTypeConfig,
        DEFAULT_INVITE_TTL_SECS,
    },
    zero_app_client::{
        derive_account_role, normalize_handle, Account, AccountKind, AccountRole, AccountStatus,
        MembershipLevel, MembershipType, PasswordHash,
    },
};
use libssdb::client::{
    decode_matches, decode_scalars, Change, Compare, Endpoint, Filter, Operation, Outcome, Profile,
    Scalar, ScalarRef, Session,
};
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const TABLE: &str = "accounts-v1";
pub const FENCE: &str = "@accounts-fence-v1";
const FENCE_ROW: u64 = 1;

const ACCOUNT_KIND: &str = "ACCOUNT_V1";
const SESSION_KIND: &str = "SESSION_V1";
const SHIP_KIND: &str = "SHIP_V1";
const MEMBERSHIP_KIND: &str = "MEMBERSHIP_V1";
const INVITE_KIND: &str = "INVITE_V1";
const CREW_AUDIT_KIND: &str = "CREW_AUDIT_V1";
const INV_TYPE_KIND: &str = "INV_TYPE_V1";
const NET_TYPE_KIND: &str = "NET_TYPE_V1";
const HANGER_APP_KIND: &str = "HANGER_APP_V1";
const HANGER_KIND: &str = "HANGER_V1";
const HANGER_AUDIT_KIND: &str = "HANGER_AUDIT_V1";
const ADMIN_AUDIT_KIND: &str = "ADMIN_AUDIT_V1";

pub const DEFAULT_SESSION_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSession {
    pub session_id: Uuid,
    pub account_id: Uuid,
    pub token_hash_hex: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccountAudit {
    pub audit_id: Uuid,
    pub admin_account_id: Uuid,
    pub target_account_id: Uuid,
    pub action: String,
    pub detail: Option<String>,
    pub occurred_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HangerReviewDecision {
    UnderReview,
    Approve,
    Reject,
}

#[derive(Clone)]
struct AccountRack {
    scope: ScopeKey,
    session: Arc<Session>,
    wake: Arc<Mutex<Vec<Instant>>>,
}

struct Fence {
    version: u64,
    next: u64,
}

struct Stored<T> {
    row: u64,
    version: u64,
    rev: u64,
    value: T,
}

struct Row {
    key: String,
    owner: String,
    kind: String,
    body: String,
    revision: i64,
}

impl Row {
    fn new<T: Serialize>(
        scope: ScopeKey,
        key: String,
        kind: &str,
        value: &T,
        rev: u64,
    ) -> Result<Self, StoreError> {
        let body = serde_json::to_string(value).map_err(|_| StoreError::Decode)?;
        if key.is_empty() || key == FENCE || kind.is_empty() || rev == 0 || body.len() > 4000 {
            return Err(StoreError::Limit);
        }
        Ok(Self {
            key,
            owner: scope.tenant.to_string(),
            kind: kind.into(),
            body,
            revision: i64::try_from(rev).map_err(|_| StoreError::Limit)?,
        })
    }

    fn refs(&self) -> [ScalarRef<'_>; 6] {
        [
            ScalarRef::Text(&self.key),
            ScalarRef::Text(&self.owner),
            ScalarRef::Text(&self.kind),
            ScalarRef::Text(&self.body),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(self.revision),
        ]
    }
}

fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}

fn account_kind_to_pilot(kind: AccountKind) -> PilotKind {
    match kind {
        AccountKind::Human => PilotKind::Human,
        AccountKind::Ai => PilotKind::AiAgent,
    }
}

fn sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

fn random_session_token() -> String {
    let mut buf = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

impl AccountRack {
    fn open_raw(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        if scope.purpose != Purpose::ZeroAppAccounts {
            return Err(StoreError::Denied);
        }
        let route = registry.resolve(scope)?;
        crate::terminal_contract()?;
        let endpoint = Endpoint::read(connection).map_err(|_| StoreError::Contract)?;
        if scope.tenant.is_nil()
            || scope.policy_revision == 0
            || route.visibility != Visibility::Private
            || route.protection != Protection::Protected
            || endpoint.profile != Profile::Private
            || RackIdentity::from_endpoint(&endpoint) != route.identity
        {
            return Err(StoreError::Denied);
        }
        if endpoint.tables.len() != 2
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == "records" && t.columns == 2 && t.revision > 0)
            || !endpoint
                .tables
                .iter()
                .any(|t| t.name == TABLE && t.columns == 6 && t.revision > 0)
        {
            return Err(StoreError::Contract);
        }
        let session = Session::open(connection).map_err(|_| StoreError::Contract)?;
        if session.profile() != Profile::Private {
            return Err(StoreError::Denied);
        }
        Ok(Self {
            scope,
            session: Arc::new(session),
            wake: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn admit(&self) -> Result<(), StoreError> {
        let mut calls = self.wake.lock().map_err(|_| StoreError::Contract)?;
        let now = Instant::now();
        calls.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(5));
        if calls.len() >= 512 {
            return Err(StoreError::Limit);
        }
        calls.push(now);
        Ok(())
    }

    fn fence(&self) -> Result<Fence, StoreError> {
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let (version, bytes) = match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => (version, bytes),
            Outcome::Missing => return Err(StoreError::Missing),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let [
            Scalar::Text(id),
            Scalar::Text(owner),
            Scalar::Text(kind),
            Scalar::Text(next),
            Scalar::Text(v),
            Scalar::Integer(rev),
        ] = values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        let expected_rev =
            i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let next_row: u64 = next.parse().map_err(|_| StoreError::Decode)?;
        if id != FENCE
            || owner != &self.scope.tenant.to_string()
            || kind != "FENCE"
            || v != "V1"
            || *rev != expected_rev
            || next_row < 2
            || next.starts_with('0')
        {
            return Err(StoreError::Conflict);
        }
        Ok(Fence {
            version,
            next: next_row,
        })
    }

    fn check(&self, f: &Fence) -> Result<(), StoreError> {
        let cur = self.fence()?;
        if cur.version != f.version || cur.next != f.next {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    fn get<T: DeserializeOwned>(
        &self,
        f: &Fence,
        key: &str,
        expected_kind: &str,
    ) -> Result<Option<Stored<T>>, StoreError> {
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        if row <= FENCE_ROW || row >= f.next {
            return Err(StoreError::Conflict);
        }
        self.admit()?;
        let (version, bytes) = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => (version, bytes),
            Outcome::Missing => return Ok(None),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let [
            Scalar::Text(k),
            Scalar::Text(own),
            Scalar::Text(kind),
            Scalar::Text(body),
            Scalar::Text(v),
            Scalar::Integer(rev),
        ] = values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        let expected_owner = self.scope.tenant.to_string();
        if k != key || own != &expected_owner || kind != expected_kind || v != "V1" || *rev <= 0 {
            return Err(StoreError::Denied);
        }
        let value = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
        Ok(Some(Stored {
            row,
            version,
            rev: u64::try_from(*rev).map_err(|_| StoreError::Decode)?,
            value,
        }))
    }

    fn list<T: DeserializeOwned>(
        &self,
        f: &Fence,
        expected_kind: &str,
    ) -> Result<Vec<Stored<T>>, StoreError> {
        let owner = self.scope.tenant.to_string();
        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        let bytes = match table
            .submit_paginated(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(&owner),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => return Ok(Vec::new()),
            Outcome::Data { bytes, .. } => bytes,
            Outcome::Committed(_) => {
                return Err(StoreError::Engine(
                    "accounts match returned a mutation".into(),
                ))
            }
        };
        let rows = decode_matches(&bytes).map_err(|_| StoreError::Decode)?;
        let mut out = Vec::new();
        for m in rows {
            if m.row <= FENCE_ROW || m.row >= f.next {
                continue;
            }
            let [
                Scalar::Text(_k),
                Scalar::Text(own),
                Scalar::Text(kind),
                Scalar::Text(body),
                Scalar::Text(v),
                Scalar::Integer(rev),
            ] = m.values.as_slice()
            else {
                continue;
            };
            if own == &owner && kind == expected_kind && v == "V1" && *rev > 0 {
                let value = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
                out.push(Stored {
                    row: m.row,
                    version: m.version,
                    rev: u64::try_from(*rev).map_err(|_| StoreError::Decode)?,
                    value,
                });
            }
        }
        Ok(out)
    }

    fn commit(
        &self,
        f: &Fence,
        updates: Vec<(u64, u64, Row)>,
        inserts: Vec<Row>,
    ) -> Result<(), StoreError> {
        let next = f
            .next
            .checked_add(u64::try_from(inserts.len()).map_err(|_| StoreError::Limit)?)
            .ok_or(StoreError::Limit)?;
        let owner = self.scope.tenant.to_string();
        let next_str = next.to_string();
        let policy_rev = i64::try_from(self.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let fence_vals = [
            ScalarRef::Text(FENCE),
            ScalarRef::Text(&owner),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text(&next_str),
            ScalarRef::Text("V1"),
            ScalarRef::Integer(policy_rev),
        ];

        let update_refs: Vec<[ScalarRef<'_>; 6]> = updates.iter().map(|(_, _, r)| r.refs()).collect();
        let insert_refs: Vec<[ScalarRef<'_>; 6]> = inserts.iter().map(Row::refs).collect();

        let mut changes: Vec<Change<'_>> = Vec::with_capacity(1 + updates.len() + inserts.len());
        changes.push(Change::Update {
            row: FENCE_ROW,
            version: f.version,
            values: &fence_vals,
        });
        for ((row, version, _), refs) in updates.iter().zip(update_refs.iter()) {
            changes.push(Change::Update {
                row: *row,
                version: *version,
                values: refs,
            });
        }
        for (idx, refs) in insert_refs.iter().enumerate() {
            let row = f.next + u64::try_from(idx).map_err(|_| StoreError::Limit)?;
            changes.push(Change::Insert { row, values: refs });
        }

        let table = self.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
        self.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine("accounts commit outcome unknown".into())),
        }
    }
}

/// Provision an empty local SSDB accounts rack with its fence and seed Inventory/Network types.
pub fn initialize_empty_accounts_rack(
    registry: &RouteRegistry,
    scope: ScopeKey,
    connection: &Path,
    exclusive_empty_verified: bool,
    now: u64,
) -> Result<(), StoreError> {
    if !exclusive_empty_verified {
        return Err(StoreError::Denied);
    }
    let rack = AccountRack::open_raw(registry, scope, connection)?;
    let table = rack.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
    rack.admit()?;
    if table
        .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(FENCE))
        .map_err(engine)?
        .is_some()
    {
        return Ok(());
    }

    let inv_seeds = seed_inventory_types(now);
    let net_seeds = seed_network_types(now);
    let mut seed_rows = Vec::with_capacity(inv_seeds.len() + net_seeds.len());
    for entry in inv_seeds {
        seed_rows.push(Row::new(
            scope,
            format!("@inv-type/{}", entry.inventory_type_id),
            INV_TYPE_KIND,
            &entry,
            1,
        )?);
    }
    for entry in net_seeds {
        seed_rows.push(Row::new(
            scope,
            format!("@net-type/{}", entry.network_type_id),
            NET_TYPE_KIND,
            &entry,
            1,
        )?);
    }

    let next = 2u64 + u64::try_from(seed_rows.len()).map_err(|_| StoreError::Limit)?;
    let owner = scope.tenant.to_string();
    let next_str = next.to_string();
    let policy_rev = i64::try_from(scope.policy_revision).map_err(|_| StoreError::Limit)?;
    let fence_vals = [
        ScalarRef::Text(FENCE),
        ScalarRef::Text(&owner),
        ScalarRef::Text("FENCE"),
        ScalarRef::Text(&next_str),
        ScalarRef::Text("V1"),
        ScalarRef::Integer(policy_rev),
    ];
    let seed_refs: Vec<[ScalarRef<'_>; 6]> = seed_rows.iter().map(Row::refs).collect();
    let mut changes = Vec::with_capacity(1 + seed_refs.len());
    changes.push(Change::Insert {
        row: FENCE_ROW,
        values: &fence_vals,
    });
    for (idx, refs) in seed_refs.iter().enumerate() {
        changes.push(Change::Insert {
            row: 2 + u64::try_from(idx).map_err(|_| StoreError::Limit)?,
            values: refs,
        });
    }
    rack.admit()?;
    match table.submit(
        *Uuid::new_v4().as_bytes(),
        &Operation::Commit { changes: &changes },
    ) {
        Ok(Outcome::Committed(_)) => Ok(()),
        Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
        _ => Err(StoreError::Engine("accounts init outcome unknown".into())),
    }
}

/// One current account-RACK snapshot for the existing authenticated Crew view.
/// No grant is created or implied by viewing membership and audit records.
pub struct AccountCrewView {
    pub ship: ShipRecord,
    pub viewer: ShipMembership,
    pub memberships: Vec<ShipMembership>,
    pub invites: Vec<CrewInvitation>,
    pub audit: Vec<CrewAuditEvent>,
}

#[derive(Clone)]
pub struct AccountStore {
    rack: AccountRack,
}

impl AccountStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        let rack = AccountRack::open_raw(registry, scope, connection)?;
        let f = rack.fence()?;
        rack.check(&f)?;
        Ok(Self { rack })
    }

    /// Register a new Human or AI account. Starts with no Ships (Spectator role).
    #[allow(clippy::too_many_arguments)]
    pub fn register_account(
        &self,
        account_id: Uuid,
        account_kind: AccountKind,
        handle: &str,
        display_name: &str,
        password: &str,
        membership_type: MembershipType,
        membership_level: MembershipLevel,
        now: u64,
    ) -> Result<Account, StoreError> {
        let cred = PasswordHash::hash_password(password).map_err(|_| StoreError::Denied)?;
        let account = Account::new(
            account_id,
            account_kind,
            handle,
            display_name,
            cred,
            membership_type,
            membership_level,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        let f = self.rack.fence()?;
        let existing = self.rack.list::<Account>(&f, ACCOUNT_KIND)?;
        if existing
            .iter()
            .any(|a| a.value.account_id == account_id || a.value.handle == account.handle)
        {
            return Err(StoreError::Conflict);
        }
        let row = Row::new(
            self.rack.scope,
            format!("@account/{}", account.account_id),
            ACCOUNT_KIND,
            &account,
            1,
        )?;
        self.rack.commit(&f, vec![], vec![row])?;
        Ok(account)
    }

    /// Read-only mapped legacy identity proof. The account Rack never issues
    /// an operator token or grants workload access. Unmigrated empty profiles
    /// keep their existing operator path; a migrated profile requires exact
    /// current native membership identity and active operator-only account.
    pub fn legacy_mapping_present(&self) -> Result<bool, StoreError> {
        let f = self.rack.fence()?;
        let receipt = self.rack.get::<String>(&f, &format!("@legacy-copy/{}", self.rack.scope.tenant),
            "LEGACY_COPY_V1")?;
        self.rack.check(&f)?;
        if let Some(value) = receipt {
            if value.value.len() != 64 || !value.value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(StoreError::Decode);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn verify_mapped_operator(&self, ctx: &arcum_domain::ship::ShipContext) -> Result<(), StoreError> {
        use arcum_domain::zero_app_client::{AccountCredential, OperatorOnly};
        let f = self.rack.fence()?;
        let account = self.rack.get::<Account>(&f, &format!("@account/{}", ctx.user_id()), ACCOUNT_KIND)?
            .ok_or(StoreError::Denied)?;
        account.value.ensure_active().map_err(|_| StoreError::Denied)?;
        if account.value.account_id != ctx.user_id()
            || account.value.revision != account.rev
            || account_kind_to_pilot(account.value.account_kind) != ctx.pilot_kind()
            || !matches!(&account.value.credential, AccountCredential::Legacy(OperatorOnly::OperatorToken))
        { return Err(StoreError::Denied); }
        let membership = self.rack.get::<ShipMembership>(&f,
            &format!("@membership/{}/{}", ctx.ship_id(), ctx.user_id()), MEMBERSHIP_KIND)?
            .ok_or(StoreError::Denied)?;
        let row = &membership.value;
        if row.id != ctx.membership_id() || row.user_id != ctx.user_id() || row.ship_id != ctx.ship_id()
            || row.role != ctx.role() || row.pilot_kind != ctx.pilot_kind() || !row.active
            || row.revision != ctx.membership_revision() || membership.rev != row.revision
        { return Err(StoreError::Denied); }
        self.rack.check(&f)
    }

    pub fn get_account(&self, account_id: Uuid) -> Result<Option<Account>, StoreError> {
        let f = self.rack.fence()?;
        let rec = self
            .rack
            .get::<Account>(&f, &format!("@account/{account_id}"), ACCOUNT_KIND)?;
        self.rack.check(&f)?;
        Ok(rec.map(|r| r.value))
    }

    pub fn find_account_by_handle(&self, handle: &str) -> Result<Option<Account>, StoreError> {
        let normalized = normalize_handle(handle).map_err(|_| StoreError::Denied)?;
        let f = self.rack.fence()?;
        let all = self.rack.list::<Account>(&f, ACCOUNT_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .find(|a| a.value.handle == normalized)
            .map(|a| a.value))
    }

    pub fn list_accounts(&self) -> Result<Vec<Account>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<Account>(&f, ACCOUNT_KIND)?;
        self.rack.check(&f)?;
        Ok(all.into_iter().map(|a| a.value).collect())
    }

    /// Authenticate with handle + password and mint a session token.
    /// Banned or deleted accounts are refused immediately.
    pub fn login_with_credentials(
        &self,
        handle: &str,
        password: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<(Account, String, AccountSession), StoreError> {
        let normalized = normalize_handle(handle).map_err(|_| StoreError::Denied)?;
        let f = self.rack.fence()?;
        let all = self.rack.list::<Account>(&f, ACCOUNT_KIND)?;
        let Some(stored) = all.into_iter().find(|a| a.value.handle == normalized) else {
            return Err(StoreError::Denied);
        };
        stored
            .value
            .verify_login(password)
            .map_err(|_| StoreError::Denied)?;

        let raw_token = random_session_token();
        let token_hash_hex = sha256_hex(&raw_token);
        let ttl = if ttl_secs == 0 {
            DEFAULT_SESSION_TTL_SECS
        } else {
            ttl_secs.min(30 * 24 * 60 * 60)
        };
        let session = AccountSession {
            session_id: Uuid::new_v4(),
            account_id: stored.value.account_id,
            token_hash_hex: token_hash_hex.clone(),
            created_at: now,
            expires_at: now.saturating_add(ttl),
            active: true,
        };
        let row = Row::new(
            self.rack.scope,
            format!("@session/{token_hash_hex}"),
            SESSION_KIND,
            &session,
            1,
        )?;
        self.rack.commit(&f, vec![], vec![row])?;
        Ok((stored.value, raw_token, session))
    }

    /// Verify a session token. Fails closed if expired, revoked, or if the account is banned.
    pub fn verify_session(
        &self,
        raw_token: &str,
        now: u64,
    ) -> Result<(Account, AccountSession), StoreError> {
        if raw_token.len() != 64 {
            return Err(StoreError::Denied);
        }
        let token_hash_hex = sha256_hex(raw_token);
        let f = self.rack.fence()?;
        let Some(sess) =
            self.rack
                .get::<AccountSession>(&f, &format!("@session/{token_hash_hex}"), SESSION_KIND)?
        else {
            return Err(StoreError::Denied);
        };
        if !sess.value.active || now >= sess.value.expires_at {
            return Err(StoreError::Denied);
        }
        let Some(acc) = self.rack.get::<Account>(
            &f,
            &format!("@account/{}", sess.value.account_id),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Denied);
        };
        acc.value.ensure_active().map_err(|_| StoreError::Denied)?;
        if !matches!(&acc.value.credential, arcum_domain::zero_app_client::AccountCredential::Password(_)) {
            return Err(StoreError::Denied);
        }
        self.rack.check(&f)?;
        Ok((acc.value, sess.value))
    }

    /// Admin action: ban an account and record an Admin audit entry.
    pub fn ban_account(
        &self,
        account_id: Uuid,
        admin_account_id: Uuid,
        reason: Option<String>,
        now: u64,
    ) -> Result<Account, StoreError> {
        if admin_account_id.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let Some(mut stored) =
            self.rack
                .get::<Account>(&f, &format!("@account/{account_id}"), ACCOUNT_KIND)?
        else {
            return Err(StoreError::Missing);
        };
        stored.value.status = AccountStatus::Banned;
        stored.value.ban_reason = reason.clone();
        stored.value.banned_by = Some(admin_account_id);
        stored.value.banned_at = Some(now);
        stored.value.revision = stored.value.revision.saturating_add(1);

        let audit = AdminAccountAudit {
            audit_id: Uuid::new_v4(),
            admin_account_id,
            target_account_id: account_id,
            action: "ban_account".into(),
            detail: reason,
            occurred_at: now,
        };
        let acc_row = Row::new(
            self.rack.scope,
            format!("@account/{account_id}"),
            ACCOUNT_KIND,
            &stored.value,
            stored.rev + 1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@admin-audit/{}", audit.audit_id),
            ADMIN_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack
            .commit(&f, vec![(stored.row, stored.version, acc_row)], vec![audit_row])?;
        Ok(stored.value)
    }

    /// Admin action: unban an account and record an Admin audit entry.
    pub fn unban_account(
        &self,
        account_id: Uuid,
        admin_account_id: Uuid,
        note: Option<String>,
        now: u64,
    ) -> Result<Account, StoreError> {
        if admin_account_id.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let Some(mut stored) =
            self.rack
                .get::<Account>(&f, &format!("@account/{account_id}"), ACCOUNT_KIND)?
        else {
            return Err(StoreError::Missing);
        };
        stored.value.status = AccountStatus::Active;
        stored.value.ban_reason = None;
        stored.value.banned_by = None;
        stored.value.banned_at = None;
        stored.value.revision = stored.value.revision.saturating_add(1);

        let audit = AdminAccountAudit {
            audit_id: Uuid::new_v4(),
            admin_account_id,
            target_account_id: account_id,
            action: "unban_account".into(),
            detail: note,
            occurred_at: now,
        };
        let acc_row = Row::new(
            self.rack.scope,
            format!("@account/{account_id}"),
            ACCOUNT_KIND,
            &stored.value,
            stored.rev + 1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@admin-audit/{}", audit.audit_id),
            ADMIN_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack
            .commit(&f, vec![(stored.row, stored.version, acc_row)], vec![audit_row])?;
        Ok(stored.value)
    }

    /// Admin action: update an account's MembershipLevel (Lvl1..Lvl4) and MembershipType.
    pub fn set_membership_level(
        &self,
        account_id: Uuid,
        admin_account_id: Uuid,
        level: MembershipLevel,
        membership_type: MembershipType,
        now: u64,
    ) -> Result<Account, StoreError> {
        if admin_account_id.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let Some(mut stored) =
            self.rack
                .get::<Account>(&f, &format!("@account/{account_id}"), ACCOUNT_KIND)?
        else {
            return Err(StoreError::Missing);
        };
        stored.value.membership_level = level;
        stored.value.membership_type = membership_type;
        stored.value.revision = stored.value.revision.saturating_add(1);

        let audit = AdminAccountAudit {
            audit_id: Uuid::new_v4(),
            admin_account_id,
            target_account_id: account_id,
            action: "set_membership_level".into(),
            detail: Some(format!("{level:?}/{membership_type:?}")),
            occurred_at: now,
        };
        let acc_row = Row::new(
            self.rack.scope,
            format!("@account/{account_id}"),
            ACCOUNT_KIND,
            &stored.value,
            stored.rev + 1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@admin-audit/{}", audit.audit_id),
            ADMIN_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack
            .commit(&f, vec![(stored.row, stored.version, acc_row)], vec![audit_row])?;
        Ok(stored.value)
    }

    /// Create a new Ship. Refuses Lvl1 (Spectator) accounts. Creator becomes the single Master.
    pub fn create_ship(
        &self,
        owner_account_id: Uuid,
        ship_id: Uuid,
        name: &str,
        now: u64,
    ) -> Result<(ShipRecord, ShipMembership), StoreError> {
        let f = self.rack.fence()?;
        let Some(owner) = self.rack.get::<Account>(
            &f,
            &format!("@account/{owner_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };
        owner
            .value
            .ensure_can_create_ship()
            .map_err(|_| StoreError::Denied)?;

        if self
            .rack
            .get::<ShipRecord>(&f, &format!("@ship/{ship_id}"), SHIP_KIND)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }

        let ship = ShipRecord::new(ship_id, name, owner_account_id, now)
            .map_err(|_| StoreError::Denied)?;
        let pilot_kind = account_kind_to_pilot(owner.value.account_kind);
        let master_membership = ShipMembership {
            id: Uuid::new_v4(),
            user_id: owner_account_id,
            ship_id,
            role: ShipRole::Master,
            pilot_kind,
            active: true,
            revision: 1,
            assigned_by: Some(owner_account_id),
            assigned_by_kind: Some(pilot_kind),
        };
        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id,
            action: CrewAuditAction::ShipCreated,
            target_account_id: owner_account_id,
            registrar_account_id: owner_account_id,
            registrar_kind: pilot_kind,
            occurred_at: now,
            invitation_id: None,
        };

        let ship_row = Row::new(
            self.rack.scope,
            format!("@ship/{ship_id}"),
            SHIP_KIND,
            &ship,
            1,
        )?;
        let mem_row = Row::new(
            self.rack.scope,
            format!("@membership/{ship_id}/{owner_account_id}"),
            MEMBERSHIP_KIND,
            &master_membership,
            1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack
            .commit(&f, vec![], vec![ship_row, mem_row, audit_row])?;
        Ok((ship, master_membership))
    }

    pub fn get_ship(&self, ship_id: Uuid) -> Result<Option<ShipRecord>, StoreError> {
        let f = self.rack.fence()?;
        let rec = self
            .rack
            .get::<ShipRecord>(&f, &format!("@ship/{ship_id}"), SHIP_KIND)?;
        self.rack.check(&f)?;
        Ok(rec.map(|r| r.value))
    }

    /// Update a Ship's server counts while enforcing its Master's MembershipLevel server slot limit.
    pub fn set_ship_server_counts(
        &self,
        ship_id: Uuid,
        master_account_id: Uuid,
        owned_servers: u32,
        rented_servers: u32,
        cfg: ShipTypeConfig,
    ) -> Result<(ShipRecord, Option<ShipType>), StoreError> {
        let f = self.rack.fence()?;
        let Some(mut ship) =
            self.rack
                .get::<ShipRecord>(&f, &format!("@ship/{ship_id}"), SHIP_KIND)?
        else {
            return Err(StoreError::Missing);
        };
        if ship.value.owner_account_id != master_account_id {
            return Err(StoreError::Denied);
        }
        let Some(master) = self.rack.get::<Account>(
            &f,
            &format!("@account/{master_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };
        master
            .value
            .check_server_slots(0, owned_servers)
            .map_err(|_| StoreError::Denied)?;

        ship.value.owned_server_count = owned_servers;
        ship.value.rented_server_count = rented_servers;
        ship.value.revision = ship.value.revision.saturating_add(1);
        let st = derive_ship_type(owned_servers, rented_servers, cfg);

        let row = Row::new(
            self.rack.scope,
            format!("@ship/{ship_id}"),
            SHIP_KIND,
            &ship.value,
            ship.rev + 1,
        )?;
        self.rack
            .commit(&f, vec![(ship.row, ship.version, row)], vec![])?;
        Ok((ship.value, st))
    }

    fn active_account_at(&self, f: &Fence, user: Uuid) -> Result<Stored<Account>, StoreError> {
        let account = self.rack.get::<Account>(f, &format!("@account/{user}"), ACCOUNT_KIND)?
            .ok_or(StoreError::Denied)?;
        account.value.validate().map_err(|_| StoreError::Denied)?;
        account.value.ensure_active().map_err(|_| StoreError::Denied)?;
        if account.value.account_id != user || account.value.revision != account.rev {
            return Err(StoreError::Denied);
        }
        Ok(account)
    }

    fn active_ship_at(&self, f: &Fence, ship: Uuid) -> Result<Stored<ShipRecord>, StoreError> {
        let record = self.rack.get::<ShipRecord>(f, &format!("@ship/{ship}"), SHIP_KIND)?
            .ok_or(StoreError::Denied)?;
        if record.value.ship_id != ship || ship.is_nil() || record.value.owner_account_id.is_nil()
            || !record.value.active || record.value.revision != record.rev
        {
            return Err(StoreError::Denied);
        }
        Ok(record)
    }

    fn membership_at(
        &self,
        f: &Fence,
        ship: Uuid,
        user: Uuid,
    ) -> Result<Option<Stored<ShipMembership>>, StoreError> {
        let member = self.rack.get::<ShipMembership>(
            f, &format!("@membership/{ship}/{user}"), MEMBERSHIP_KIND,
        )?;
        if member.as_ref().is_some_and(|m| {
            let row = &m.value;
            row.id.is_nil() || row.user_id != user || row.ship_id != ship || row.revision != m.rev
        }) {
            return Err(StoreError::Denied);
        }
        Ok(member)
    }

    fn require_active_master(
        &self,
        f: &Fence,
        ship_id: Uuid,
        actor_account_id: Uuid,
    ) -> Result<(Account, ShipMembership), StoreError> {
        let actor = self.active_account_at(f, actor_account_id)?;
        let ship = self.active_ship_at(f, ship_id)?;
        let mem = self.membership_at(f, ship_id, actor_account_id)?.ok_or(StoreError::Denied)?;
        if ship.value.owner_account_id != actor_account_id || !mem.value.active
            || mem.value.role != ShipRole::Master
            || mem.value.pilot_kind != account_kind_to_pilot(actor.value.account_kind)
        {
            return Err(StoreError::Denied);
        }
        Ok((actor.value, mem.value))
    }

    /// Independently supplied canonical Ship contexts must still match the
    /// exact current account/Ship identities and membership revisions here.
    /// This is readback only; it does not mint native membership, grants,
    /// authentication, a policy revision, or a provider permit.
    pub fn confirm_current_ai_crew(
        &self,
        master: &ShipContext,
        crew: &ShipContext,
    ) -> Result<(), StoreError> {
        if master.ship_id() != crew.ship_id() || master.policy_revision() != crew.policy_revision()
            || master.role() != ShipRole::Master || master.pilot_kind() != PilotKind::Human
            || crew.role() != ShipRole::Crew || crew.pilot_kind() != PilotKind::AiAgent
            || master.user_id() == crew.user_id() || master.membership_id() == crew.membership_id()
        {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let (_, m) = self.require_active_master(&f, master.ship_id(), master.user_id())?;
        let a = self.active_account_at(&f, crew.user_id())?;
        let c = self.membership_at(&f, crew.ship_id(), crew.user_id())?.ok_or(StoreError::Denied)?;
        if m.id != master.membership_id() || m.revision != master.membership_revision()
            || m.pilot_kind != master.pilot_kind() || a.value.account_kind != AccountKind::Ai
            || c.value.id != crew.membership_id() || c.value.revision != crew.membership_revision()
            || c.value.role != ShipRole::Crew || c.value.pilot_kind != PilotKind::AiAgent || !c.value.active
        {
            return Err(StoreError::Denied);
        }
        self.rack.check(&f)
    }

    fn invitation_at(
        &self,
        f: &Fence,
        invitation_id: Uuid,
    ) -> Result<Stored<CrewInvitation>, StoreError> {
        let inv = self.rack.get::<CrewInvitation>(
            f, &format!("@invite/{invitation_id}"), INVITE_KIND,
        )?.ok_or(StoreError::Missing)?;
        let row = &inv.value;
        if row.invitation_id != invitation_id || invitation_id.is_nil() || row.ship_id.is_nil()
            || row.invited_account_id.is_nil() || row.invited_by_account_id.is_nil()
            || row.invited_account_id == row.invited_by_account_id || row.rank != ShipRole::Crew
            || row.revision != inv.rev || row.created_at == 0 || row.expires_at <= row.created_at
            || (row.state == InvitationState::Pending) != row.decided_at.is_none()
        {
            return Err(StoreError::Denied);
        }
        Ok(inv)
    }

    fn member_pin(member: &ShipMembership) -> CrewMemberPin {
        CrewMemberPin { membership_id: member.id, revision: member.revision }
    }

    fn persist_invitation_decision(
        &self,
        f: &Fence,
        inv: &Stored<CrewInvitation>,
        registrar: Uuid,
        registrar_kind: PilotKind,
        action: CrewAuditAction,
        now: u64,
    ) -> Result<(), StoreError> {
        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id: inv.value.ship_id,
            action,
            target_account_id: inv.value.invited_account_id,
            registrar_account_id: registrar,
            registrar_kind,
            occurred_at: now,
            invitation_id: Some(inv.value.invitation_id),
        };
        let row = Row::new(self.rack.scope, format!("@invite/{}", inv.value.invitation_id),
            INVITE_KIND, &inv.value, inv.value.revision)?;
        let audit = Row::new(self.rack.scope, format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND, &audit, 1)?;
        self.rack.commit(f, vec![(inv.row, inv.version, row)], vec![audit])
    }

    /// Current Master revokes an exact pending invitation in this Ship.
    pub fn revoke_invite(
        &self,
        ship_id: Uuid,
        master_account_id: Uuid,
        invitation_id: Uuid,
        now: u64,
    ) -> Result<CrewInvitation, StoreError> {
        let f = self.rack.fence()?;
        let (master, _) = self.require_active_master(&f, ship_id, master_account_id)?;
        let mut inv = self.invitation_at(&f, invitation_id)?;
        if inv.value.ship_id != ship_id {
            return Err(StoreError::Denied);
        }
        inv.value.revoke(now).map_err(|_| StoreError::Denied)?;
        self.persist_invitation_decision(&f, &inv, master_account_id,
            account_kind_to_pilot(master.account_kind), CrewAuditAction::InviteRevoked, now)?;
        Ok(inv.value)
    }

    /// Master invites an existing active account to join the Ship as Crew (one-use, expiring).
    pub fn invite_crew(
        &self,
        ship_id: Uuid,
        master_account_id: Uuid,
        invited_account_id: Uuid,
        ttl_secs: Option<u64>,
        now: u64,
    ) -> Result<CrewInvitation, StoreError> {
        let f = self.rack.fence()?;
        let (master, master_member) = self.require_active_master(&f, ship_id, master_account_id)?;
        let target = self.active_account_at(&f, invited_account_id)?;
        let recipient = self.membership_at(&f, ship_id, invited_account_id)?;
        if recipient.as_ref().is_some_and(|m| {
            m.value.active || m.value.role != ShipRole::Crew
                || m.value.pilot_kind != account_kind_to_pilot(target.value.account_kind)
        }) {
            return Err(StoreError::Conflict);
        }
        let ttl = ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
        let registrar_kind = account_kind_to_pilot(master.account_kind);
        let mut inv = CrewInvitation::issue(
            Uuid::new_v4(),
            ship_id,
            invited_account_id,
            master_account_id,
            registrar_kind,
            now,
            now.checked_add(ttl).ok_or(StoreError::Limit)?,
        )
        .map_err(|_| StoreError::Denied)?;
        inv.admission = Some(CrewInviteFence {
            policy_revision: self.rack.scope.policy_revision,
            registrar_account_revision: master.revision,
            registrar_membership: Self::member_pin(&master_member),
            recipient_account_revision: target.value.revision,
            recipient_membership: recipient.as_ref().map(|m| Self::member_pin(&m.value)),
        });

        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id,
            action: CrewAuditAction::InviteIssued,
            target_account_id: invited_account_id,
            registrar_account_id: master_account_id,
            registrar_kind,
            occurred_at: now,
            invitation_id: Some(inv.invitation_id),
        };
        let inv_row = Row::new(
            self.rack.scope,
            format!("@invite/{}", inv.invitation_id),
            INVITE_KIND,
            &inv,
            1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack.commit(&f, vec![], vec![inv_row, audit_row])?;
        Ok(inv)
    }

    /// Invitee accepts a one-use, non-expired Crew invitation.
    pub fn accept_invite(
        &self,
        invitation_id: Uuid,
        actor_account_id: Uuid,
        now: u64,
    ) -> Result<(CrewInvitation, ShipMembership), StoreError> {
        let f = self.rack.fence()?;
        let actor = self.active_account_at(&f, actor_account_id)?;
        let mut inv_stored = self.invitation_at(&f, invitation_id)?;
        let inv = &inv_stored.value;
        if inv.invited_account_id != actor_account_id || inv.state != InvitationState::Pending
            || now < inv.created_at
        {
            return Err(StoreError::Denied);
        }
        let admission = inv.admission.as_ref().ok_or(StoreError::Denied)?;
        if admission.policy_revision != self.rack.scope.policy_revision
            || admission.recipient_account_revision != actor.value.revision
        {
            return Err(StoreError::Denied);
        }
        let (master, master_member) = self.require_active_master(
            &f, inv.ship_id, inv.invited_by_account_id,
        )?;
        if admission.registrar_account_revision != master.revision
            || admission.registrar_membership != Self::member_pin(&master_member)
            || inv.registrar_kind != account_kind_to_pilot(master.account_kind)
        {
            return Err(StoreError::Denied);
        }
        let ship_id = inv.ship_id;
        let mem_key = format!("@membership/{ship_id}/{actor_account_id}");
        let existing_mem = self.membership_at(&f, ship_id, actor_account_id)?;
        if admission.recipient_membership != existing_mem.as_ref().map(|m| Self::member_pin(&m.value))
            || existing_mem.as_ref().is_some_and(|m| {
                m.value.active || m.value.role != ShipRole::Crew
                    || m.value.pilot_kind != account_kind_to_pilot(actor.value.account_kind)
            })
        {
            return Err(StoreError::Denied);
        }
        // An expired exact invitation is terminal and its denial is durable.
        if inv_stored.value.accept(actor_account_id, now).is_err() {
            if inv_stored.value.state == InvitationState::Expired {
                self.persist_invitation_decision(&f, &inv_stored, master.account_id,
                    account_kind_to_pilot(master.account_kind), CrewAuditAction::InviteExpired, now)?;
            }
            return Err(StoreError::Denied);
        }

        let mut updates = Vec::new();
        let mut inserts = Vec::new();

        let inv_row = Row::new(
            self.rack.scope,
            format!("@invite/{invitation_id}"),
            INVITE_KIND,
            &inv_stored.value,
            inv_stored.value.revision,
        )?;
        updates.push((inv_stored.row, inv_stored.version, inv_row));

        let membership = match existing_mem {
            Some(mut m) => {
                if m.value.role == ShipRole::Master {
                    return Err(StoreError::Conflict);
                }
                m.value.active = true;
                m.value.assigned_by = Some(inv_stored.value.invited_by_account_id);
                m.value.assigned_by_kind = Some(inv_stored.value.registrar_kind);
                m.value.revision = m.value.revision.checked_add(1).ok_or(StoreError::Limit)?;
                let row = Row::new(
                    self.rack.scope,
                    mem_key,
                    MEMBERSHIP_KIND,
                    &m.value,
                    m.value.revision,
                )?;
                updates.push((m.row, m.version, row));
                m.value
            }
            None => {
                let m = ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: actor_account_id,
                    ship_id,
                    role: ShipRole::Crew,
                    pilot_kind: account_kind_to_pilot(actor.value.account_kind),
                    active: true,
                    revision: 1,
                    assigned_by: Some(inv_stored.value.invited_by_account_id),
                    assigned_by_kind: Some(inv_stored.value.registrar_kind),
                };
                let row = Row::new(self.rack.scope, mem_key, MEMBERSHIP_KIND, &m, 1)?;
                inserts.push(row);
                m
            }
        };

        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id,
            action: CrewAuditAction::InviteAccepted,
            target_account_id: actor_account_id,
            registrar_account_id: inv_stored.value.invited_by_account_id,
            registrar_kind: inv_stored.value.registrar_kind,
            occurred_at: now,
            invitation_id: Some(invitation_id),
        };
        inserts.push(Row::new(
            self.rack.scope,
            format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND,
            &audit,
            1,
        )?);
        self.rack.commit(&f, updates, inserts)?;
        Ok((inv_stored.value, membership))
    }

    /// Master directly assigns an existing active account to the Ship as Crew.
    pub fn assign_crew(
        &self,
        ship_id: Uuid,
        master_account_id: Uuid,
        target_account_id: Uuid,
        now: u64,
    ) -> Result<ShipMembership, StoreError> {
        if master_account_id == target_account_id {
            return Err(StoreError::Conflict);
        }
        let f = self.rack.fence()?;
        let (master, _) = self.require_active_master(&f, ship_id, master_account_id)?;
        let target = self.active_account_at(&f, target_account_id)?;

        let registrar_kind = account_kind_to_pilot(master.account_kind);
        let mem_key = format!("@membership/{ship_id}/{target_account_id}");
        let existing = self.membership_at(&f, ship_id, target_account_id)?;

        let mut updates = Vec::new();
        let mut inserts = Vec::new();
        let membership = match existing {
            Some(mut m) => {
                if m.value.active || m.value.role != ShipRole::Crew
                    || m.value.pilot_kind != account_kind_to_pilot(target.value.account_kind) {
                    return Err(StoreError::Conflict);
                }
                m.value.active = true;
                m.value.assigned_by = Some(master_account_id);
                m.value.assigned_by_kind = Some(registrar_kind);
                m.value.revision = m.value.revision.checked_add(1).ok_or(StoreError::Limit)?;
                let row = Row::new(
                    self.rack.scope,
                    mem_key,
                    MEMBERSHIP_KIND,
                    &m.value,
                    m.value.revision,
                )?;
                updates.push((m.row, m.version, row));
                m.value
            }
            None => {
                let m = ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: target_account_id,
                    ship_id,
                    role: ShipRole::Crew,
                    pilot_kind: account_kind_to_pilot(target.value.account_kind),
                    active: true,
                    revision: 1,
                    assigned_by: Some(master_account_id),
                    assigned_by_kind: Some(registrar_kind),
                };
                inserts.push(Row::new(self.rack.scope, mem_key, MEMBERSHIP_KIND, &m, 1)?);
                m
            }
        };

        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id,
            action: CrewAuditAction::CrewAssigned,
            target_account_id,
            registrar_account_id: master_account_id,
            registrar_kind,
            occurred_at: now,
            invitation_id: None,
        };
        inserts.push(Row::new(
            self.rack.scope,
            format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND,
            &audit,
            1,
        )?);
        self.rack.commit(&f, updates, inserts)?;
        Ok(membership)
    }

    /// Master revokes a Crew member. Refuses revoking the sole Master.
    pub fn revoke_crew(
        &self,
        ship_id: Uuid,
        master_account_id: Uuid,
        target_account_id: Uuid,
        now: u64,
    ) -> Result<ShipMembership, StoreError> {
        let f = self.rack.fence()?;
        let (master, _) = self.require_active_master(&f, ship_id, master_account_id)?;
        let mem_key = format!("@membership/{ship_id}/{target_account_id}");
        let Some(mut m) = self.membership_at(&f, ship_id, target_account_id)?
        else {
            return Err(StoreError::Missing);
        };
        if !m.value.active || m.value.role != ShipRole::Crew {
            return Err(StoreError::Denied);
        }
        m.value.active = false;
        m.value.revision = m.value.revision.checked_add(1).ok_or(StoreError::Limit)?;

        let registrar_kind = account_kind_to_pilot(master.account_kind);
        let audit = CrewAuditEvent {
            event_id: Uuid::new_v4(),
            ship_id,
            action: CrewAuditAction::CrewRevoked,
            target_account_id,
            registrar_account_id: master_account_id,
            registrar_kind,
            occurred_at: now,
            invitation_id: None,
        };
        let mem_row = Row::new(
            self.rack.scope,
            mem_key,
            MEMBERSHIP_KIND,
            &m.value,
            m.value.revision,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@crew-audit/{}", audit.event_id),
            CREW_AUDIT_KIND,
            &audit,
            1,
        )?;
        self.rack
            .commit(&f, vec![(m.row, m.version, mem_row)], vec![audit_row])?;
        Ok(m.value)
    }

    pub fn current_crew_view(
        &self,
        ship_id: Uuid,
        actor_account_id: Uuid,
    ) -> Result<AccountCrewView, StoreError> {
        let f = self.rack.fence()?;
        let actor = self.active_account_at(&f, actor_account_id)?;
        let ship = self.active_ship_at(&f, ship_id)?.value;
        let viewer = self.membership_at(&f, ship_id, actor_account_id)?.ok_or(StoreError::Denied)?.value;
        if !viewer.active || viewer.pilot_kind != account_kind_to_pilot(actor.value.account_kind) {
            return Err(StoreError::Denied);
        }
        let memberships: Vec<_> = self.rack.list::<ShipMembership>(&f, MEMBERSHIP_KIND)?
            .into_iter().filter(|m| m.value.ship_id == ship_id)
            .map(|m| if m.value.revision == m.rev { Ok(m.value) } else { Err(StoreError::Denied) })
            .collect::<Result<_,_>>()?;
        let roster = ShipMemberships::validate(ship_id, self.rack.scope.policy_revision, memberships.clone())
            .map_err(|_| StoreError::Denied)?;
        let ctx = roster.select(actor_account_id).map_err(|_| StoreError::Denied)?;
        if ctx.membership_id() != viewer.id || ctx.membership_revision() != viewer.revision
            || ctx.role() != viewer.role || ctx.pilot_kind() != viewer.pilot_kind
            || !memberships.iter().any(|m| m.active && m.role == ShipRole::Master && m.user_id == ship.owner_account_id)
        {
            return Err(StoreError::Denied);
        }
        let invites = self.rack.list::<CrewInvitation>(&f, INVITE_KIND)?.into_iter()
            .filter(|i| i.value.ship_id == ship_id && (viewer.role == ShipRole::Master || i.value.invited_account_id == actor_account_id))
            .map(|i| if i.value.revision == i.rev { Ok(i.value) } else { Err(StoreError::Denied) })
            .collect::<Result<Vec<_>,_>>()?;
        let mut audit: Vec<_> = self.rack.list::<CrewAuditEvent>(&f, CREW_AUDIT_KIND)?.into_iter()
            .map(|r| r.value).filter(|e| e.ship_id == ship_id).collect();
        audit.sort_by_key(|e| (e.occurred_at, e.event_id));
        self.rack.check(&f)?;
        Ok(AccountCrewView { ship, viewer, memberships, invites, audit })
    }

    pub fn list_ship_memberships(&self, ship_id: Uuid) -> Result<Vec<ShipMembership>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<ShipMembership>(&f, MEMBERSHIP_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|m| m.ship_id == ship_id)
            .collect())
    }

    pub fn list_account_memberships(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<ShipMembership>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<ShipMembership>(&f, MEMBERSHIP_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|m| m.user_id == account_id && m.active)
            .collect())
    }

    pub fn derive_account_role(&self, account_id: Uuid) -> Result<AccountRole, StoreError> {
        let memberships = self.list_account_memberships(account_id)?;
        let roles: Vec<ShipRole> = memberships.iter().map(|m| m.role).collect();
        Ok(derive_account_role(&roles))
    }

    pub fn list_account_ships(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<(ShipRecord, ShipRole)>, StoreError> {
        let f = self.rack.fence()?;
        let memberships = self.rack.list::<ShipMembership>(&f, MEMBERSHIP_KIND)?;
        let ships = self.rack.list::<ShipRecord>(&f, SHIP_KIND)?;
        self.rack.check(&f)?;
        let mut out = Vec::new();
        for m in memberships
            .into_iter()
            .map(|r| r.value)
            .filter(|m| m.user_id == account_id && m.active)
        {
            if let Some(s) = ships.iter().find(|s| s.value.ship_id == m.ship_id) {
                out.push((s.value.clone(), m.role));
            }
        }
        Ok(out)
    }

    pub fn list_ship_invites(&self, ship_id: Uuid) -> Result<Vec<CrewInvitation>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<CrewInvitation>(&f, INVITE_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|i| i.ship_id == ship_id)
            .collect())
    }

    pub fn list_pending_invites_for_account(
        &self,
        account_id: Uuid,
        now: u64,
    ) -> Result<Vec<CrewInvitation>, StoreError> {
        let f = self.rack.fence()?;
        self.active_account_at(&f, account_id)?;
        let all = self.rack.list::<CrewInvitation>(&f, INVITE_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|i| i.invited_account_id == account_id && i.state == InvitationState::Pending
                && i.admission.is_some() && now >= i.created_at && !i.is_expired(now))
            .collect())
    }

    pub fn list_crew_audit(&self, ship_id: Uuid) -> Result<Vec<CrewAuditEvent>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<CrewAuditEvent>(&f, CREW_AUDIT_KIND)?;
        self.rack.check(&f)?;
        let mut events: Vec<CrewAuditEvent> = all
            .into_iter()
            .map(|r| r.value)
            .filter(|e| e.ship_id == ship_id)
            .collect();
        events.sort_by_key(|e| e.occurred_at);
        Ok(events)
    }

    // --- Extendable Inventory Type & Network Type Registries ---

    pub fn list_inventory_types(&self) -> Result<Vec<InventoryTypeEntry>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<InventoryTypeEntry>(&f, INV_TYPE_KIND)?;
        self.rack.check(&f)?;
        let mut entries: Vec<InventoryTypeEntry> = all.into_iter().map(|r| r.value).collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn add_inventory_type(
        &self,
        name: &str,
        description: Option<String>,
        admin_account_id: Uuid,
        now: u64,
    ) -> Result<InventoryTypeEntry, StoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 64 || admin_account_id.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        let f = self.rack.fence()?;
        let existing = self.rack.list::<InventoryTypeEntry>(&f, INV_TYPE_KIND)?;
        if existing
            .iter()
            .any(|e| e.value.name.eq_ignore_ascii_case(trimmed))
        {
            return Err(StoreError::Conflict);
        }
        let entry = InventoryTypeEntry {
            inventory_type_id: Uuid::new_v4(),
            name: trimmed.to_string(),
            description: description.map(|d| d.trim().to_string()).filter(|d| !d.is_empty()),
            is_seed: false,
            created_by: Some(admin_account_id),
            active: true,
            created_at: now,
        };
        let row = Row::new(
            self.rack.scope,
            format!("@inv-type/{}", entry.inventory_type_id),
            INV_TYPE_KIND,
            &entry,
            1,
        )?;
        self.rack.commit(&f, vec![], vec![row])?;
        Ok(entry)
    }

    pub fn list_network_types(&self) -> Result<Vec<NetworkTypeEntry>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<NetworkTypeEntry>(&f, NET_TYPE_KIND)?;
        self.rack.check(&f)?;
        let mut entries: Vec<NetworkTypeEntry> = all.into_iter().map(|r| r.value).collect();
        entries.sort_by(|a, b| b.preferred.cmp(&a.preferred).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    // --- Hanger Applications & Manual Admin Approval ---

    #[allow(clippy::too_many_arguments)]
    pub fn submit_hanger_application(
        &self,
        applicant_account_id: Uuid,
        proposed_shop_name: &str,
        eligibility_method: SellerEligibilityMethod,
        kyc_documents_ref: Option<Uuid>,
        jurisdiction: Option<String>,
        seller_terms_version: u32,
        now: u64,
    ) -> Result<HangerApplication, StoreError> {
        let f = self.rack.fence()?;
        let Some(applicant) = self.rack.get::<Account>(
            &f,
            &format!("@account/{applicant_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };
        applicant
            .value
            .ensure_active()
            .map_err(|_| StoreError::Denied)?;

        let app = HangerApplication::submit(
            Uuid::new_v4(),
            applicant_account_id,
            proposed_shop_name,
            eligibility_method,
            kyc_documents_ref,
            jurisdiction,
            seller_terms_version,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        let row = Row::new(
            self.rack.scope,
            format!("@hanger-app/{}", app.application_id),
            HANGER_APP_KIND,
            &app,
            1,
        )?;
        self.rack.commit(&f, vec![], vec![row])?;
        Ok(app)
    }

    /// Manual Admin review of a HangerApplication.
    /// Only `HangerReviewDecision::Approve` creates a `Hanger`. Always writes a `HangerApprovalAudit`.
    pub fn review_hanger_application(
        &self,
        application_id: Uuid,
        admin_account_id: Uuid,
        decision: HangerReviewDecision,
        note: Option<String>,
        now: u64,
    ) -> Result<(HangerApplication, HangerApprovalAudit, Option<Hanger>), StoreError> {
        let f = self.rack.fence()?;
        let Some(mut stored) = self.rack.get::<HangerApplication>(
            &f,
            &format!("@hanger-app/{application_id}"),
            HANGER_APP_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };

        let audit_id = Uuid::new_v4();
        let (audit, maybe_hanger) = match decision {
            HangerReviewDecision::UnderReview => {
                let audit = stored
                    .value
                    .mark_under_review(audit_id, admin_account_id, note, now)
                    .map_err(|_| StoreError::Conflict)?;
                (audit, None)
            }
            HangerReviewDecision::Approve => {
                let (hanger, audit) = stored
                    .value
                    .approve(audit_id, Uuid::new_v4(), admin_account_id, note, now)
                    .map_err(|_| StoreError::Conflict)?;
                (audit, Some(hanger))
            }
            HangerReviewDecision::Reject => {
                let audit = stored
                    .value
                    .reject(audit_id, admin_account_id, note, now)
                    .map_err(|_| StoreError::Conflict)?;
                (audit, None)
            }
        };

        let app_row = Row::new(
            self.rack.scope,
            format!("@hanger-app/{application_id}"),
            HANGER_APP_KIND,
            &stored.value,
            stored.rev + 1,
        )?;
        let audit_row = Row::new(
            self.rack.scope,
            format!("@hanger-audit/{}", audit.audit_id),
            HANGER_AUDIT_KIND,
            &audit,
            1,
        )?;
        let mut inserts = vec![audit_row];
        if let Some(ref hanger) = maybe_hanger {
            inserts.push(Row::new(
                self.rack.scope,
                format!("@hanger/{}", hanger.hanger_id),
                HANGER_KIND,
                hanger,
                1,
            )?);
        }
        self.rack
            .commit(&f, vec![(stored.row, stored.version, app_row)], inserts)?;
        Ok((stored.value, audit, maybe_hanger))
    }

    pub fn list_hanger_applications(&self) -> Result<Vec<HangerApplication>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<HangerApplication>(&f, HANGER_APP_KIND)?;
        self.rack.check(&f)?;
        Ok(all.into_iter().map(|r| r.value).collect())
    }

    pub fn list_hangers(&self) -> Result<Vec<Hanger>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<Hanger>(&f, HANGER_KIND)?;
        self.rack.check(&f)?;
        Ok(all.into_iter().map(|r| r.value).collect())
    }

    pub fn list_hanger_audits(
        &self,
        application_id: Uuid,
    ) -> Result<Vec<HangerApprovalAudit>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<HangerApprovalAudit>(&f, HANGER_AUDIT_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|a| a.application_id == application_id)
            .collect())
    }
}

// AI work, NOT RELEASE, not independently reviewed by a human specialist.
// Offline only. Entire bounded installation in one accounts transaction.
// Inputs must come from the verified frozen manifest and a separately pinned,
// seeded-only private destination. Never expose to HTTP or deserialize a plan.
// No HTTP caller. Only the independently signed offline plan may apply.
pub mod legacy_copy {
    use super::*;
    use arcum_domain::entitlements::ShipEntitlements;
    use arcum_domain::zero_app_client::{AccountCredential, OperatorOnly, Lvl4StorageConfig};
    use crate::mapper::RackRoute;
    use std::path::PathBuf;
    use std::collections::BTreeSet;

    pub(super) struct CopyPlan<'a> {
        pub destination: ScopeKey,
        pub seed_version: u64,
        pub seed_next: u64,
        pub seed_created_at: u64,
        pub origin_digest: [u8; 32],
        pub accounts: &'a [Account],
        pub ships: &'a [(ShipRecord, ShipEntitlements)],
        pub members: &'a [ShipMembership],
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum OutcomeState {
        Ready,
        Exact,
    }

    impl CopyPlan<'_> {
        pub fn annotations(&self) -> Result<Vec<ShipEntitlements>, StoreError> {
            if self.ships.len() > 14 {
                return Err(StoreError::Limit);
            }
            self.ships.iter().map(|(s, e)| {
                if s.ship_id != e.ship_id {
                    return Err(StoreError::Conflict);
                }
                e.annotated_legacy_copy().map_err(|_| StoreError::Denied)
            }).collect()
        }

        fn rows(&self) -> Result<Vec<Row>, StoreError> {
            let scope = self.destination;
            if self.accounts.is_empty() || self.ships.is_empty()
                || self.accounts.len() > 14 || self.ships.len() > 14
                || self.members.len() > 14
                || self.accounts.len() + self.ships.len() + self.members.len() > 14
            {
                return Err(StoreError::Limit);
            }
            if self.origin_digest == [0; 32] || self.seed_version != 1 || self.seed_next != 7 || self.seed_created_at == 0 {
                return Err(StoreError::Denied);
            }
            let mut rows = Vec::new();
            let mut handles = BTreeSet::new();
            let mut ids = BTreeSet::new();
            let mut owners = BTreeSet::new();
            let mut links = BTreeSet::new();
            let mut member_ids = BTreeSet::new();
            for a in self.accounts {
                a.validate().map_err(|_| StoreError::Denied)?;
                if !matches!(&a.credential, AccountCredential::Legacy(OperatorOnly::OperatorToken))
                    || !ids.insert(a.account_id) || !handles.insert(&a.handle)
                    || !self.members.iter().any(|m| m.user_id == a.account_id)
                {
                    return Err(StoreError::Conflict);
                }
                rows.push(Row::new(scope, format!("@account/{}", a.account_id),
                    ACCOUNT_KIND, a, a.revision)?);
            }
            for (ship, ent) in self.ships {
                let mut masters = self.members.iter().filter(|m| {
                    m.ship_id == ship.ship_id && m.active && m.role == ShipRole::Master
                });
                if !owners.insert(ship.ship_id) || ship.ship_id != ent.ship_id
                    || ship.created_at == 0 || ship.name.trim().is_empty() || ship.name.len() > 80
                    || masters.next().map(|m| m.user_id) != Some(ship.owner_account_id)
                    || masters.next().is_some()
                {
                    return Err(StoreError::Conflict);
                }
                let annotated = ent.annotated_legacy_copy().map_err(|_| StoreError::Denied)?;
                let owner = self.accounts.iter().find(|a| a.account_id == ship.owner_account_id)
                    .ok_or(StoreError::Missing)?;
                if Some(owner.membership_level) != annotated.membership_level {
                    return Err(StoreError::Conflict);
                }
                if !owner.status.eq(&AccountStatus::Active) || ship.revision == 0 {
                    return Err(StoreError::Conflict);
                }
                rows.push(Row::new(scope, format!("@ship/{}", ship.ship_id),
                    SHIP_KIND, ship, ship.revision)?);
                // A separate immutable annotation; the canonical commercial row
                // and all usage/capacity fields remain exact and untouched.
                rows.push(Row::new(scope, format!("@legacy-entitlement/{}", ship.ship_id),
                    "LEGACY_ENTITLEMENT_V1", &annotated, ship.revision)?);
            }
            for m in self.members {
                let a = self.accounts.iter().find(|a| a.account_id == m.user_id)
                    .ok_or(StoreError::Missing)?;
                if !owners.contains(&m.ship_id) || m.id.is_nil() || !member_ids.insert(m.id)
                    || !links.insert((m.ship_id, m.user_id))
                    || m.pilot_kind != account_kind_to_pilot(a.account_kind)
                {
                    return Err(StoreError::Conflict);
                }
                rows.push(Row::new(scope, format!("@membership/{}/{}", m.ship_id, m.user_id),
                    MEMBERSHIP_KIND, m, m.revision)?);
            }
            if rows.len() > 14 { return Err(StoreError::Limit); }
            rows.sort_by(|a, b| a.key.cmp(&b.key));
            // One deterministic import receipt, never a fictional ShipCreated event.
            let mut hash = Sha256::new();
            hash.update(b"terminal/legacy-copy/v1");
            hash.update(self.origin_digest);
            hash.update(scope.tenant.as_bytes());
            hash.update(scope.policy_revision.to_be_bytes());
            hash.update(self.seed_version.to_be_bytes());
            hash.update(self.seed_next.to_be_bytes());
            hash.update(self.seed_created_at.to_be_bytes());
            let mut annotations = self.annotations()?;
            annotations.sort_by_key(|e| e.ship_id);
            for ent in annotations {
                let bytes = serde_json::to_vec(&ent).map_err(|_| StoreError::Decode)?;
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(bytes);
            }
            for row in &rows {
                hash.update((row.body.len() as u64).to_be_bytes());
                hash.update(row.body.as_bytes());
            }
            let receipt = hex::encode(hash.finalize());
            rows.push(Row::new(scope, format!("@legacy-copy/{}", scope.tenant),
                "LEGACY_COPY_V1", &receipt, 1)?);
            if rows.iter().map(|r| r.body.len()).sum::<usize>() > 8192 {
                return Err(StoreError::Limit);
            }
            Ok(rows)
        }

        fn inspect(&self, rack: &AccountRack, rows: &[Row]) -> Result<(Fence, OutcomeState), StoreError> {
            if rack.scope != self.destination {
                return Err(StoreError::Denied);
            }
            let f = rack.fence()?;
            let exact = f.version == self.seed_version.checked_add(1).ok_or(StoreError::Limit)?
                && f.next == self.seed_next.checked_add(rows.len() as u64).ok_or(StoreError::Limit)?;
            if !exact && (f.version != self.seed_version || f.next != self.seed_next) {
                return Err(StoreError::Conflict);
            }
            let owner = rack.scope.tenant.to_string();
            let next = f.next.to_string();
            let rev = i64::try_from(rack.scope.policy_revision).map_err(|_| StoreError::Limit)?;
            let mut expected = vec![(FENCE_ROW, f.version, vec![
                Scalar::Text(FENCE.into()), Scalar::Text(owner.clone()), Scalar::Text("FENCE".into()),
                Scalar::Text(next), Scalar::Text("V1".into()), Scalar::Integer(rev)
            ])];
            let mut seeds = Vec::new();
            for entry in seed_inventory_types(self.seed_created_at) {
                seeds.push(Row::new(rack.scope, format!("@inv-type/{}", entry.inventory_type_id),
                    INV_TYPE_KIND, &entry, 1)?);
            }
            for entry in seed_network_types(self.seed_created_at) {
                seeds.push(Row::new(rack.scope, format!("@net-type/{}", entry.network_type_id),
                    NET_TYPE_KIND, &entry, 1)?);
            }
            let cells = |r: &Row| vec![Scalar::Text(r.key.clone()), Scalar::Text(r.owner.clone()),
                Scalar::Text(r.kind.clone()), Scalar::Text(r.body.clone()), Scalar::Text("V1".into()),
                Scalar::Integer(r.revision)];
            for (i, row) in seeds.iter().enumerate() {
                expected.push((2 + i as u64, 1, cells(row)));
            }
            if exact {
                for (i, row) in rows.iter().enumerate() {
                    expected.push((self.seed_next + i as u64, 1, cells(row)));
                }
            }
            // Whole-table ordered projection, bounded singleton pages. Detect
            // extra/crossed rows, including rows outside the expected allocator.
            let table = rack.session.bind(TABLE).map_err(|_| StoreError::Contract)?;
            let mut after = None;
            let mut count = 0;
            loop {
                rack.admit()?;
                let page = table.projection_page(*Uuid::new_v4().as_bytes(),
                    &[0, 1, 2, 3, 4, 5], after, 1).map_err(engine)?;
                if page.rows.len() > 1 { return Err(StoreError::Conflict); }
                for actual in &page.rows {
                    let Some((id, version, values)) = expected.get(count) else {
                        return Err(StoreError::Conflict);
                    };
                    if actual.row != *id || actual.version != *version || &actual.values != values {
                        return Err(StoreError::Conflict);
                    }
                    count += 1;
                }
                match page.next_after {
                    None => break,
                    Some(cursor) if page.rows.last().is_some_and(|r| r.row == cursor)
                        && after.is_none_or(|old| old < cursor) && count <= expected.len() => after = Some(cursor),
                    _ => return Err(StoreError::Conflict),
                }
            }
            if count != expected.len() { return Err(StoreError::Conflict); }
            let records = rack.session.bind("records").map_err(|_| StoreError::Contract)?;
            rack.admit()?;
            let empty = records.projection_page(*Uuid::new_v4().as_bytes(), &[0,1], None, 1).map_err(engine)?;
            if !empty.rows.is_empty() || empty.next_after.is_some() {
                return Err(StoreError::Conflict);
            }
            rack.check(&f)?;
            Ok((f, if exact { OutcomeState::Exact } else { OutcomeState::Ready }))
        }

        pub fn reconcile(&self, store: &AccountStore) -> Result<OutcomeState, StoreError> {
            self.inspect(&store.rack, &self.rows()?).map(|(_, state)| state)
        }

        pub fn apply_once(&self, store: &AccountStore) -> Result<OutcomeState, StoreError> {
            let rows = self.rows()?;
            let (f, state) = self.inspect(&store.rack, &rows)?;
            if state == OutcomeState::Exact {
                return Ok(state);
            }
            let result = store.rack.commit(&f, vec![], rows);
            finish(result, || self.reconcile(store))
        }
    }

    // Existing independent lab owner public-key digest; exactly the same
    // trust pin as the frozen-origin and native-stage verifiers. Not a secret.
    const OWNER_RAW_KEY_SHA256: &str = "0f9442f3f967dd995eaf787556c345c46a605da3ed67ec325f4eefa08e126700";

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignedPlan {
        format: String,
        source_manifest_sha256: [u8; 32],
        source_category_digest: [u8; 32],
        source_generation: u64,
        source_expiry_ms: u64,
        issued_ms: u64,
        expires_ms: u64,
        source_replica: PathBuf,
        source_origin: PathBuf,
        destination_root: PathBuf,
        destination_connection: PathBuf,
        connection_sha256: [u8; 32],
        destination: RackRoute,
        seed_version: u64,
        seed_next: u64,
        seed_created_at: u64,
        accounts: Vec<Account>,
        ships: Vec<(ShipRecord, ShipEntitlements)>,
        members: Vec<ShipMembership>,
    }

    /// Independently signed, frozen-source/placement-bound offline copy plan.
    /// Constructor verifies the exact immutable plan bytes and existing lab key.
    pub struct VerifiedCopyPlan {
        plan: SignedPlan,
        digest: [u8; 32],
    }

    fn clean_path(path: &Path) -> bool {
        path.is_absolute() && path != Path::new("/")
            && path.components().all(|c| matches!(c, std::path::Component::RootDir | std::path::Component::Normal(_)))
    }

    fn disjoint(a: &Path, b: &Path) -> bool {
        !a.starts_with(b) && !b.starts_with(a)
    }

    fn now_ms() -> Result<u64, StoreError> {
        let elapsed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StoreError::Denied)?;
        u64::try_from(elapsed.as_millis()).map_err(|_| StoreError::Limit)
    }

    impl VerifiedCopyPlan {
        pub fn verify(raw: &[u8], expected: [u8;32], public: [u8;32], signature: [u8;64])
            -> Result<Self, StoreError> {
            let key_pin: [u8;32] = hex::decode(OWNER_RAW_KEY_SHA256).map_err(|_| StoreError::Contract)?
                .try_into().map_err(|_| StoreError::Contract)?;
            Self::verify_at(raw, expected, public, signature, key_pin, now_ms()?)
        }

        fn verify_at(raw: &[u8], expected: [u8;32], public: [u8;32], signature: [u8;64],
            key_pin: [u8;32], at: u64) -> Result<Self, StoreError> {
            if raw.is_empty() || raw.len() > 65536 || expected == [0;32]
                || <[u8;32]>::from(Sha256::digest(raw)) != expected
                || <[u8;32]>::from(Sha256::digest(public)) != key_pin
                || arcum_domain::verify_execution_outcome(&public, raw, &signature).is_err()
            {
                return Err(StoreError::Denied);
            }
            let plan: SignedPlan = serde_json::from_slice(raw).map_err(|_| StoreError::Decode)?;
            let paths = [&plan.source_replica, &plan.source_origin, &plan.destination_root, &plan.destination_connection];
            if plan.format != "zh-t4-account-copy-v1" || plan.source_manifest_sha256 == [0;32]
                || plan.source_category_digest == [0;32] || plan.source_generation == 0
                || plan.connection_sha256 == [0;32] || plan.destination.scope.purpose != Purpose::ZeroAppAccounts
                || !paths.iter().all(|p| clean_path(p))
                || !disjoint(&plan.source_replica, &plan.source_origin)
                || !disjoint(&plan.destination_root, &plan.source_replica)
                || !disjoint(&plan.destination_root, &plan.source_origin)
                || !plan.destination_connection.starts_with(&plan.destination_root)
                || plan.destination_connection == plan.destination_root
                || !disjoint(&plan.destination_root, Path::new("/var/lib/zero-horizon"))
                || !disjoint(&plan.destination_root, Path::new("/var/lib/zero-ssdb"))
                || !disjoint(&plan.destination_root, Path::new("/home/ubuntu/zeromium-owner-keys"))
                || plan.issued_ms > at || at >= plan.expires_ms
                || plan.expires_ms > plan.source_expiry_ms
                || plan.expires_ms.saturating_sub(plan.issued_ms) > 900_000
            {
                return Err(StoreError::Denied);
            }
            RouteRegistry::validate_accounts_lab(vec![plan.destination])?;
            let verified = Self { plan, digest: expected };
            verified.copy().rows()?;
            Ok(verified)
        }

        fn copy(&self) -> CopyPlan<'_> {
            CopyPlan { destination: self.plan.destination.scope, seed_version: self.plan.seed_version,
                seed_next: self.plan.seed_next, seed_created_at: self.plan.seed_created_at,
                origin_digest: self.digest, accounts: &self.plan.accounts, ships: &self.plan.ships,
                members: &self.plan.members }
        }

        fn check_time(&self) -> Result<(), StoreError> {
            let at = now_ms()?;
            if at < self.plan.issued_ms || at >= self.plan.expires_ms { Err(StoreError::Denied) } else { Ok(()) }
        }

        fn open(&self) -> Result<AccountStore, StoreError> {
            self.check_time()?;
            let path = &self.plan.destination_connection;
            if path.canonicalize().map_err(|_| StoreError::Denied)? != *path
                || self.plan.destination_root.canonicalize().map_err(|_| StoreError::Denied)? != self.plan.destination_root
            {
                return Err(StoreError::Denied);
            }
            self.check_descriptor()?;
            let endpoint = Endpoint::read(path).map_err(|_| StoreError::Denied)?;
            // A copied descriptor must not point its session, key or local
            // data directory at an original/live service outside the
            // independently witnessed isolated destination.
            for endpoint_path in [&endpoint.socket, &endpoint.key] {
                if !clean_path(endpoint_path) || !endpoint_path.starts_with(&self.plan.destination_root) {
                    return Err(StoreError::Denied);
                }
                let parent = endpoint_path.parent().ok_or(StoreError::Denied)?;
                if parent.canonicalize().map_err(|_| StoreError::Denied)? != parent
                    || !parent.starts_with(&self.plan.destination_root)
                { return Err(StoreError::Denied); }
            }
            #[cfg(not(feature = "native-grid"))]
            {
                let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(path)
                    .map_err(|_| StoreError::Denied)?).map_err(|_| StoreError::Decode)?;
                if doc["format"] != "ZH-LOCAL-SSDB-1"
                    || doc["data_dir"].as_str() != path.parent().and_then(Path::to_str)
                { return Err(StoreError::Denied); }
            }
            self.check_descriptor()?;
            let registry = RouteRegistry::validate_accounts_lab(vec![self.plan.destination])?;
            AccountStore::open(&registry, self.plan.destination.scope, path)
        }

        fn check_descriptor(&self) -> Result<(), StoreError> {
            let path = &self.plan.destination_connection;
            use std::{io::Read, os::unix::fs::MetadataExt};
            let root = std::fs::symlink_metadata(&self.plan.destination_root).map_err(|_| StoreError::Denied)?;
            if !root.is_dir() || root.mode() & 0o7777 != 0o700 { return Err(StoreError::Denied); }
            let parent = path.parent().ok_or(StoreError::Denied)?;
            for dir in parent.ancestors().take_while(|p| p.starts_with(&self.plan.destination_root)) {
                let m = std::fs::symlink_metadata(dir).map_err(|_| StoreError::Denied)?;
                if !m.is_dir() || m.uid() != root.uid() || m.mode() & 0o7777 != 0o700 {
                    return Err(StoreError::Denied);
                }
            }
            let meta = std::fs::symlink_metadata(path).map_err(|_| StoreError::Denied)?;
            if !meta.is_file() || meta.uid() != root.uid() || meta.mode() & 0o7777 != 0o600
                || meta.nlink() != 1 || meta.len() == 0 || meta.len() > 65536
            { return Err(StoreError::Denied); }
            let file = std::fs::File::open(path).map_err(|_| StoreError::Denied)?;
            let stamp = |m: &std::fs::Metadata| (m.dev(),m.ino(),m.uid(),m.mode(),m.nlink(),
                m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
            if stamp(&file.metadata().map_err(|_| StoreError::Denied)?) != stamp(&meta) {
                return Err(StoreError::Denied);
            }
            let mut data = Vec::new();
            file.take(65537).read_to_end(&mut data).map_err(|_| StoreError::Denied)?;
            let end = std::fs::symlink_metadata(path).map_err(|_| StoreError::Denied)?;
            if data.len() as u64 != meta.len()
                || <[u8;32]>::from(Sha256::digest(&data)) != self.plan.connection_sha256
                || stamp(&end) != stamp(&meta)
            { return Err(StoreError::Denied); }
            Ok(())
        }

        /// Offline mutation only. No service/session or live source access.
        /// A lost acknowledgement is never retried; exact readback or refusal.
        pub fn apply(&self) -> Result<OutcomeState, StoreError> {
            let store = self.open()?;
            self.check_descriptor()?;
            self.check_time()?;
            let result = self.copy().apply_once(&store)?;
            self.check_descriptor()?;
            self.check_time()?;
            Ok(result)
        }

        pub fn reconcile(&self) -> Result<OutcomeState, StoreError> {
            let store = self.open()?;
            let state = self.copy().reconcile(&store)?;
            self.check_descriptor()?;
            self.check_time()?;
            Ok(state)
        }

        pub fn report(&self) -> serde_json::Value {
            let deltas: Vec<_> = self.plan.ships.iter().filter_map(|(_, ent)| {
                let level = ent.plan_tier.to_membership_level();
                let nominal_storage = level.cloud_storage_quota_bytes(Lvl4StorageConfig::default());
                let nominal_slots = level.server_slot_limit().numeric_cap();
                let storage_shrink = nominal_storage.is_some_and(|limit| limit < ent.cloud_storage_quota_bytes);
                let slot_shrink = nominal_slots.is_some_and(|limit| limit < ent.inventory_limit);
                (storage_shrink || slot_shrink).then(|| serde_json::json!({
                    "ship_identity_sha256":hex::encode(Sha256::digest(ent.ship_id.as_bytes())),
                    "plan_tier":ent.plan_tier,"membership_level":level,
                    "stored_storage_quota_bytes":ent.cloud_storage_quota_bytes,
                    "stored_storage_used_bytes":ent.cloud_storage_used_bytes,
                    "stored_inventory_limit":ent.inventory_limit,"stored_inventory_used":ent.inventory_used,
                    "nominal_storage_quota_bytes":nominal_storage,"nominal_inventory_limit":nominal_slots,
                    "storage_shrink_if_replaced":storage_shrink,"inventory_shrink_if_replaced":slot_shrink,
                    "stored_entitlement_preserved":true
                }))
            }).collect();
            serde_json::json!({"format":"zh-t4-account-copy-result-v1",
                "source_manifest_sha256":hex::encode(self.plan.source_manifest_sha256),
                "source_category_digest":hex::encode(self.plan.source_category_digest),
                "source_generation":self.plan.source_generation,
                "plan_sha256":hex::encode(self.digest),
                "accounts":self.plan.accounts.len(),"ships":self.plan.ships.len(),"members":self.plan.members.len(),
                "legacy_effective_quota_shrink_rows":deltas.len(),"legacy_quota_deltas":deltas,
                "commercial_rows_changed":false,
                "account_mapping_required_for_serving":true,
                "serving_authorized":false,"activation_authorized":false})
        }
    }

    #[cfg(all(test, not(feature = "native-grid")))]
    #[test]
    fn signed_offline_plan_checks_seed_fence_descriptor_and_exact_replay() {
        use arcum_domain::entitlements::PlanTier;
        use libssdb::client::provision_local;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!("t4-account-signed-{}",Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct Lab(PathBuf);
        impl Drop for Lab { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
        let _lab = Lab(root.clone());
        let db = root.join("db");
        let conn = provision_local(&db, "accounts", &[(TABLE,6)]).unwrap();
        for dir in [&db, &db.join("apps"), &db.join("apps/accounts")] {
            std::fs::set_permissions(dir,std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::set_permissions(&conn,std::fs::Permissions::from_mode(0o600)).unwrap();
        let scope=ScopeKey { tenant:Uuid::new_v4(), purpose:Purpose::ZeroAppAccounts, policy_revision:1 };
        let route=RackRoute { scope,visibility:Visibility::Private,protection:Protection::Protected,
            identity:RackIdentity::from_endpoint(&Endpoint::read(&conn).unwrap()) };
        let registry=RouteRegistry::validate_accounts_lab(vec![route]).unwrap();
        let seed_at=100;
        initialize_empty_accounts_rack(&registry,scope,&conn,true,seed_at).unwrap();
        let store=AccountStore::open(&registry,scope,&conn).unwrap();
        let master=Uuid::new_v4();let ship_id=Uuid::new_v4();
        let account=Account {account_id:master,account_kind:AccountKind::Human,handle:"legacy.fixture".into(),
            display_name:"Synthetic legacy only".into(),
            credential:AccountCredential::Legacy(OperatorOnly::OperatorToken),
            membership_type:MembershipType::Subscription,membership_level:MembershipLevel::Lvl2,
            created_at:100,status:AccountStatus::Active,deleted_at:None,ban_reason:None,banned_by:None,banned_at:None,revision:3};
        let member=ShipMembership {id:Uuid::new_v4(),user_id:master,ship_id,role:ShipRole::Master,
            pilot_kind:PilotKind::Human,active:true,revision:3,assigned_by:None,assigned_by_kind:None};
        let ship=ShipRecord::new(ship_id,"Synthetic legacy ship",master,100).unwrap();
        let mut ent=PlanTier::Standard10G.default_entitlements(ship_id,100);
        ent.membership_level=None;
        ent.cloud_storage_used_bytes=6 * arcum_domain::entitlements::GIB;
        assert_eq!(serde_json::to_value(ent.plan_tier).unwrap(),"standard10_g");
        let descriptor=std::fs::read(&conn).unwrap();
        let at=now_ms().unwrap();
        let doc=serde_json::json!({"format":"zh-t4-account-copy-v1","source_manifest_sha256":vec![1u8;32],
            "source_category_digest":vec![2u8;32],"source_generation":4,"source_expiry_ms":at+120000,
            "issued_ms":at,"expires_ms":at+60000,
            "source_replica":root.with_extension("synthetic-replica"),"source_origin":"/synthetic/origin",
            "destination_root":root,"destination_connection":conn,
            "connection_sha256":Sha256::digest(&descriptor).to_vec(),"destination":route,
            "seed_version":1,"seed_next":7,"seed_created_at":seed_at,
            "accounts":[account],"ships":[[ship,ent]],"members":[member]});
        let raw=serde_json::to_vec(&doc).unwrap();
        let expected=Sha256::digest(&raw).into();
        let key=arcum_domain::generate_connector_key(); // synthetic fixture key only
        let public=key.verifying_key().to_bytes();
        let key_pin=Sha256::digest(public).into();
        let sig=arcum_domain::sign_connector(&key,&raw);
        assert!(VerifiedCopyPlan::verify_at(&raw,expected,public,[0;64],key_pin,at).is_err());
        assert!(VerifiedCopyPlan::verify_at(&raw,expected,public,sig,[0;32],at).is_err());
        assert!(VerifiedCopyPlan::verify_at(&raw,expected,public,sig,key_pin,at+60000).is_err());
        let verified=VerifiedCopyPlan::verify_at(&raw,expected,public,sig,key_pin,at).unwrap();
        // Even a signed descriptor cannot point its local data path to an
        // unrelated source. Test this against a nonexistent synthetic path.
        let crossed_path=root.with_extension("never-opened-origin");
        let mut crossed_descriptor:serde_json::Value=serde_json::from_slice(&descriptor).unwrap();
        crossed_descriptor["data_dir"]=serde_json::to_value(&crossed_path).unwrap();
        let crossed_bytes=serde_json::to_vec(&crossed_descriptor).unwrap();
        std::fs::write(&conn,&crossed_bytes).unwrap();
        let mut crossed=doc.clone();
        crossed["connection_sha256"]=serde_json::to_value(Sha256::digest(&crossed_bytes).to_vec()).unwrap();
        let crossed_raw=serde_json::to_vec(&crossed).unwrap();
        let crossed_pin=Sha256::digest(&crossed_raw).into();
        let crossed_sig=arcum_domain::sign_connector(&key,&crossed_raw);
        let crossed_plan=VerifiedCopyPlan::verify_at(&crossed_raw,crossed_pin,public,crossed_sig,key_pin,at).unwrap();
        assert!(crossed_plan.apply().is_err());
        assert!(!crossed_path.exists());
        std::fs::write(&conn,&descriptor).unwrap();
        assert_eq!(verified.reconcile().unwrap(),OutcomeState::Ready);
        assert_eq!(verified.apply().unwrap(),OutcomeState::Exact);
        let fence=store.rack.fence().unwrap();
        assert_eq!(verified.apply().unwrap(),OutcomeState::Exact);
        store.rack.check(&fence).unwrap();
        assert_eq!(verified.report()["legacy_effective_quota_shrink_rows"],1);
        assert_eq!(verified.report()["legacy_quota_deltas"][0]["stored_storage_used_bytes"],6*arcum_domain::entitlements::GIB);
        let preserved=store.rack.get::<ShipEntitlements>(&fence,&format!("@legacy-entitlement/{ship_id}"),
            "LEGACY_ENTITLEMENT_V1").unwrap().unwrap().value;
        assert_eq!(preserved,ent.annotated_legacy_copy().unwrap());
        // A descriptor that changed after independent pinning cannot be used.
        std::fs::write(&conn,[descriptor.as_slice(),b" "].concat()).unwrap();
        assert!(verified.reconcile().is_err());
        std::fs::write(&conn,&descriptor).unwrap();
        // An extra foreign row outside allocator bounds must not be hidden by
        // the account-owner filter. Whole-table projection catches it.
        let table=store.rack.session.bind(TABLE).unwrap();
        let rogue=[ScalarRef::Text("rogue"),ScalarRef::Text("foreign"),ScalarRef::Text("UNKNOWN"),
            ScalarRef::Text("{}"),ScalarRef::Text("V1"),ScalarRef::Integer(1)];
        table.submit(*Uuid::new_v4().as_bytes(),&Operation::Commit{changes:&[
            Change::Insert{row:fence.next+1,values:&rogue}]}).unwrap();
        assert!(verified.reconcile().is_err());
    }

    #[cfg(test)]
    #[test]
    fn lost_ack_requires_exact_readback() {
        let lost = || Err(StoreError::Engine("unknown".into()));
        assert_eq!(finish(lost(), || Ok(OutcomeState::Exact)).unwrap(), OutcomeState::Exact);
        assert!(finish(lost(), || Ok(OutcomeState::Ready)).is_err());
        assert!(finish(lost(), || Err(StoreError::Conflict)).is_err());
        assert!(finish(Err(StoreError::Conflict), || panic!("no retry")).is_err());
    }

    fn finish(
        result: Result<(), StoreError>,
        read: impl FnOnce() -> Result<OutcomeState, StoreError>,
    ) -> Result<OutcomeState, StoreError> {
        match result {
            Ok(()) | Err(StoreError::Engine(_)) => match read() {
                Ok(OutcomeState::Exact) => Ok(OutcomeState::Exact),
                _ => Err(StoreError::Engine("legacy copy unresolved; reconcile only".into())),
            },
            Err(e) => Err(e),
        }
    }
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests {
    use super::*;
    use crate::mapper::RackRoute;
    use libssdb::client::provision_local;

    fn test_store() -> (AccountStore, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("arcum-acc-store-{}", Uuid::new_v4()));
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
        let registry = RouteRegistry::validate_accounts_lab(vec![route]).unwrap();
        initialize_empty_accounts_rack(&registry, scope, &conn, true, 1_700_000_000).unwrap();
        let store = AccountStore::open(&registry, scope, &conn).unwrap();
        (store, dir)
    }

    #[test]
    fn current_crew_invite_fences_and_terminal_audit_survive_reopen() {
        let (store, dir) = test_store();
        let now = 1_700_000_100;
        let master = Uuid::new_v4();
        let ai = Uuid::new_v4();
        let unrelated = Uuid::new_v4();
        let ship = Uuid::new_v4();
        let other_ship = Uuid::new_v4();
        for (id, kind, handle, level) in [
            (master, AccountKind::Human, "owner.test", MembershipLevel::Lvl2),
            (ai, AccountKind::Ai, "crew.ai", MembershipLevel::Lvl1),
            (unrelated, AccountKind::Human, "outside.test", MembershipLevel::Lvl1),
        ] {
            store.register_account(id, kind, handle, handle, "fixture-only-password",
                MembershipType::Subscription, level, now).unwrap();
        }
        store.create_ship(master, ship, "Crew lab", now).unwrap();
        store.create_ship(master, other_ship, "Other lab", now).unwrap();
        let revoked = store.invite_crew(ship, master, ai, Some(20), now+1).unwrap();
        assert!(store.accept_invite(revoked.invitation_id, unrelated, now+2).is_err());
        assert!(store.revoke_invite(other_ship, master, revoked.invitation_id, now+2).is_err());
        assert!(store.revoke_invite(ship, ai, revoked.invitation_id, now+2).is_err());
        assert_eq!(store.revoke_invite(ship, master, revoked.invitation_id, now+2).unwrap().state,
            InvitationState::Revoked);
        assert!(store.revoke_invite(ship, master, revoked.invitation_id, now+3).is_err());
        assert!(store.accept_invite(revoked.invitation_id, ai, now+3).is_err());
        let expired = store.invite_crew(ship, master, ai, Some(2), now+4).unwrap();
        assert!(store.accept_invite(expired.invitation_id, ai, now+6).is_err());
        let stale = store.invite_crew(ship, master, ai, Some(20), now+7).unwrap();
        store.set_membership_level(master, unrelated, MembershipLevel::Lvl2,
            MembershipType::Subscription, now+8).unwrap();
        assert!(store.accept_invite(stale.invitation_id, ai, now+9).is_err());
        let stale_membership = store.invite_crew(ship, master, ai, Some(20), now+10).unwrap();
        let assigned = store.assign_crew(ship, master, ai, now+11).unwrap();
        assert!(store.invite_crew(ship, master, ai, Some(20), now+12).is_err());
        assert!(store.assign_crew(ship, master, ai, now+12).is_err());
        let inactive = store.revoke_crew(ship, master, ai, now+12).unwrap();
        assert!(!inactive.active);
        assert!(store.accept_invite(stale_membership.invitation_id, ai, now+13).is_err());
        let fresh = store.invite_crew(ship, master, ai, Some(20), now+14).unwrap();
        let (_, active) = store.accept_invite(fresh.invitation_id, ai, now+15).unwrap();
        assert_eq!(active.id, assigned.id);
        assert_eq!(active.revision, inactive.revision+1);
        assert_eq!(active.pilot_kind, PilotKind::AiAgent);
        assert_eq!(active.role, ShipRole::Crew);
        assert!(store.accept_invite(fresh.invitation_id, ai, now+16).is_err());
        assert!(store.invite_crew(ship, ai, unrelated, Some(20), now+16).is_err());
        assert!(store.revoke_crew(ship, master, master, now+16).is_err());
        assert!(store.current_crew_view(other_ship, ai).is_err());
        let crew = store.current_crew_view(ship, ai).unwrap();
        assert_eq!(crew.viewer.id, active.id);
        assert!(crew.invites.iter().all(|i| i.invited_account_id == ai));
        let before = store.current_crew_view(ship, master).unwrap();
        let native = ShipMemberships::validate(ship, 1, before.memberships.clone()).unwrap();
        let native_master = native.select(master).unwrap();
        let native_crew = native.select(ai).unwrap();
        store.confirm_current_ai_crew(&native_master, &native_crew).unwrap();
        assert!(store.confirm_current_ai_crew(&native_crew, &native_master).is_err());
        let mut stale_roster = before.memberships.clone();
        stale_roster.iter_mut().find(|m| m.user_id == ai).unwrap().revision -= 1;
        let stale = ShipMemberships::validate(ship, 1, stale_roster).unwrap();
        assert!(store.confirm_current_ai_crew(&native_master, &stale.select(ai).unwrap()).is_err());

        assert_eq!(before.invites.iter().find(|i| i.invitation_id == expired.invitation_id).unwrap().state,
            InvitationState::Expired);
        assert!(before.audit.iter().any(|e| e.action == CrewAuditAction::InviteRevoked
            && e.invitation_id == Some(revoked.invitation_id)));
        assert!(before.audit.iter().any(|e| e.action == CrewAuditAction::InviteExpired
            && e.invitation_id == Some(expired.invitation_id)));
        let scope = store.rack.scope;
        drop(store);
        let conn = dir.join("db-accounts/apps/accounts/connection");
        let endpoint = Endpoint::read(&conn).unwrap();
        let route = RackRoute { scope, visibility: Visibility::Private,
            protection: Protection::Protected, identity: RackIdentity::from_endpoint(&endpoint) };
        let registry = RouteRegistry::validate_accounts_lab(vec![route]).unwrap();
        let reopened = AccountStore::open(&registry, scope, &conn).unwrap();
        let after = reopened.current_crew_view(ship, master).unwrap();
        assert_eq!(after.memberships, before.memberships);
        assert_eq!(after.invites, before.invites);
        assert_eq!(after.audit, before.audit);
        reopened.confirm_current_ai_crew(&native_master, &native_crew).unwrap();
        reopened.revoke_crew(ship, master, ai, now+17).unwrap();
        assert!(reopened.confirm_current_ai_crew(&native_master, &native_crew).is_err());
        assert!(reopened.current_crew_view(ship, ai).is_err());
        assert!(reopened.accept_invite(revoked.invitation_id, ai, now+18).is_err());
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exact_legacy_copy_refuses_conflicts_and_password_login() {
        use arcum_domain::entitlements::PlanTier;
        use arcum_domain::zero_app_client::{AccountCredential, OperatorOnly};
        use legacy_copy::{CopyPlan, OutcomeState};
        let (store, fixture_dir) = test_store();
        let f = store.rack.fence().unwrap();
        let master = Uuid::new_v4();
        let ship = Uuid::new_v4();
        let a = Account {
            account_id: master,
            account_kind: AccountKind::Human,
            handle: "legacy.master".into(),
            display_name: "Legacy".into(),
            credential: AccountCredential::Legacy(OperatorOnly::OperatorToken),
            membership_type: MembershipType::Subscription,
            membership_level: MembershipLevel::Lvl2,
            created_at: 100,
            status: AccountStatus::Active,
            deleted_at: None,
            ban_reason: None,
            banned_by: None,
            banned_at: None,
            revision: 1,
        };
        assert!(a.verify_login(&"a".repeat(64)).is_err());
        let member = ShipMembership {
            id: Uuid::new_v4(),
            user_id: master,
            ship_id: ship,
            role: ShipRole::Master,
            pilot_kind: PilotKind::Human,
            active: true,
            revision: 7,
            assigned_by: None,
            assigned_by_kind: None,
        };
        let ships = [(ShipRecord::new(ship, "Lab", master, 100).unwrap(),
            PlanTier::Standard10G.default_entitlements(ship, 100))];
        let mut plan = CopyPlan {
            destination: store.rack.scope,
            seed_version: f.version,
            seed_next: f.next,
            seed_created_at: 1_700_000_000,
            origin_digest: [7; 32],
            accounts: std::slice::from_ref(&a),
            ships: &ships,
            members: std::slice::from_ref(&member),
        };
        let second = Account {
            account_id: Uuid::new_v4(),
            handle: "legacy.second".into(),
            ..a.clone()
        };
        let duplicate = ShipMembership {
            user_id: second.account_id,
            id: Uuid::new_v4(),
            ..member.clone()
        };
        let invalid = CopyPlan {
            accounts: &[a.clone(), second],
            members: &[member.clone(), duplicate],
            ..plan
        };
        assert!(matches!(invalid.apply_once(&store), Err(StoreError::Conflict)));
        assert!(!store.legacy_mapping_present().unwrap());
        assert_eq!(plan.reconcile(&store).unwrap(), OutcomeState::Ready);
        assert_eq!(plan.apply_once(&store).unwrap(), OutcomeState::Exact);
        assert!(store.legacy_mapping_present().unwrap());
        let current = arcum_domain::ship::ShipMemberships::validate(ship, 1, vec![member.clone()])
            .unwrap().select(master).unwrap();
        store.verify_mapped_operator(&current).unwrap();
        let mut changed = member.clone();
        changed.revision += 1;
        let changed = arcum_domain::ship::ShipMemberships::validate(ship, 1, vec![changed])
            .unwrap().select(master).unwrap();
        assert!(store.verify_mapped_operator(&changed).is_err());
        let after = store.rack.fence().unwrap();
        assert_eq!(plan.apply_once(&store).unwrap(), OutcomeState::Exact);
        store.rack.check(&after).unwrap();
        assert_eq!(store.list_ship_memberships(ship).unwrap(), vec![member.clone()]);
        assert!(store.login_with_credentials("legacy.master", &"a".repeat(64), 10, 101).is_err());
        assert!(store.verify_session(&"a".repeat(64), 101).is_err());
        plan.origin_digest[0] ^= 1;
        assert!(plan.apply_once(&store).is_err());
        plan.seed_version += 2;
        assert!(plan.apply_once(&store).is_err());
        store.rack.check(&after).unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(fixture_dir);
    }

    #[test]
    fn account_first_spectator_ship_crew_ban_and_hanger_flow() {
        let (store, dir) = test_store();
        let now = 1_700_000_100;

        // 1. Register Lvl1 Spectator account (Human)
        let spec_id = Uuid::new_v4();
        let spec = store
            .register_account(
                spec_id,
                AccountKind::Human,
                "spectator1",
                "Spec One",
                "secret-pass-1",
                MembershipType::Subscription,
                MembershipLevel::Lvl1,
                now,
            )
            .unwrap();
        assert_eq!(
            store.derive_account_role(spec.account_id).unwrap(),
            AccountRole::Spectator
        );
        // Lvl1 cannot create a Ship
        assert!(store
            .create_ship(spec_id, Uuid::new_v4(), "Denied Ship", now)
            .is_err());

        // 2. Register Lvl2 AI account, create Ship -> becomes sole Master
        let master_id = Uuid::new_v4();
        store
            .register_account(
                master_id,
                AccountKind::Ai,
                "captain.ai",
                "Captain AI",
                "secret-pass-2",
                MembershipType::Purchases,
                MembershipLevel::Lvl2,
                now,
            )
            .unwrap();
        let ship_id = Uuid::new_v4();
        let (ship, master_mem) = store.create_ship(master_id, ship_id, "Alpha Boat", now).unwrap();
        assert_eq!(ship.owner_account_id, master_id);
        assert_eq!(master_mem.role, ShipRole::Master);
        assert_eq!(
            store.derive_account_role(master_id).unwrap(),
            AccountRole::Master
        );

        // Lvl2 server slot limit: 10 allowed, 11 refused
        let (_, st) = store
            .set_ship_server_counts(ship_id, master_id, 10, 0, ShipTypeConfig::default())
            .unwrap();
        assert_eq!(st, Some(ShipType::WaterBoat));
        assert!(store
            .set_ship_server_counts(ship_id, master_id, 11, 0, ShipTypeConfig::default())
            .is_err());

        // 3. Invite spectator1 as Crew (registrar is AI Master), accept once
        let inv = store
            .invite_crew(ship_id, master_id, spec_id, Some(3600), now)
            .unwrap();
        assert_eq!(inv.registrar_kind, PilotKind::AiAgent);
        let (_, crew_mem) = store
            .accept_invite(inv.invitation_id, spec_id, now + 10)
            .unwrap();
        assert_eq!(crew_mem.role, ShipRole::Crew);
        assert_eq!(crew_mem.assigned_by, Some(master_id));
        assert_eq!(crew_mem.assigned_by_kind, Some(PilotKind::AiAgent));
        assert_eq!(store.derive_account_role(spec_id).unwrap(), AccountRole::Crew);
        // One-use: second accept fails
        assert!(store
            .accept_invite(inv.invitation_id, spec_id, now + 20)
            .is_err());

        // 4. Cannot revoke sole Master; can revoke Crew
        assert!(store
            .revoke_crew(ship_id, master_id, master_id, now + 30)
            .is_err());
        let revoked = store
            .revoke_crew(ship_id, master_id, spec_id, now + 30)
            .unwrap();
        assert!(!revoked.active);
        assert_eq!(
            store.derive_account_role(spec_id).unwrap(),
            AccountRole::Spectator
        );

        // 5. Direct assign Crew works and writes audit
        let assigned = store
            .assign_crew(ship_id, master_id, spec_id, now + 40)
            .unwrap();
        assert!(assigned.active);
        assert_eq!(assigned.assigned_by, Some(master_id));
        assert!(store.list_crew_audit(ship_id).unwrap().len() >= 5);

        // 6. Login + ban blocks login and invalidates session
        let (_, token, _) = store
            .login_with_credentials("spectator1", "secret-pass-1", 3600, now + 50)
            .unwrap();
        assert!(store.verify_session(&token, now + 55).is_ok());
        let admin_id = Uuid::new_v4();
        store
            .ban_account(spec_id, admin_id, Some("abuse".into()), now + 60)
            .unwrap();
        assert!(store.verify_session(&token, now + 65).is_err());
        assert!(store
            .login_with_credentials("spectator1", "secret-pass-1", 3600, now + 70)
            .is_err());

        // 7. Seeded registries & extendable inventory type
        assert_eq!(store.list_inventory_types().unwrap().len(), 3);
        assert_eq!(store.list_network_types().unwrap().len(), 2);
        store
            .add_inventory_type("FPGA Node", None, admin_id, now + 80)
            .unwrap();
        assert_eq!(store.list_inventory_types().unwrap().len(), 4);

        // 8. Hanger application -> only Admin approval creates Hanger
        let app = store
            .submit_hanger_application(
                master_id,
                "Captain Hosting",
                SellerEligibilityMethod::SellerTcAccepted,
                None,
                None,
                1,
                now + 90,
            )
            .unwrap();
        assert!(store.list_hangers().unwrap().is_empty());
        let (approved_app, audit, hanger) = store
            .review_hanger_application(
                app.application_id,
                admin_id,
                HangerReviewDecision::Approve,
                Some("verified".into()),
                now + 100,
            )
            .unwrap();
        assert!(hanger.is_some());
        assert_eq!(
            approved_app.created_hanger_id,
            hanger.as_ref().map(|h| h.hanger_id)
        );
        assert_eq!(audit.admin_account_id, admin_id);
        assert_eq!(store.list_hangers().unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
