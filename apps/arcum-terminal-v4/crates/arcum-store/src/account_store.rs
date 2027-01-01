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
        derive_ship_type, CrewAuditAction, CrewAuditEvent, CrewInvitation, InvitationState,
        PilotKind, ShipMembership, ShipRecord, ShipRole, ShipType, ShipTypeConfig,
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

    fn require_active_master(
        &self,
        f: &Fence,
        ship_id: Uuid,
        actor_account_id: Uuid,
    ) -> Result<(Account, ShipMembership), StoreError> {
        let Some(actor) = self.rack.get::<Account>(
            f,
            &format!("@account/{actor_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Denied);
        };
        actor.value.ensure_active().map_err(|_| StoreError::Denied)?;
        let Some(mem) = self.rack.get::<ShipMembership>(
            f,
            &format!("@membership/{ship_id}/{actor_account_id}"),
            MEMBERSHIP_KIND,
        )?
        else {
            return Err(StoreError::Denied);
        };
        if !mem.value.active || mem.value.role != ShipRole::Master {
            return Err(StoreError::Denied);
        }
        Ok((actor.value, mem.value))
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
        let (master, _) = self.require_active_master(&f, ship_id, master_account_id)?;
        let Some(target) = self.rack.get::<Account>(
            &f,
            &format!("@account/{invited_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };
        target.value.ensure_active().map_err(|_| StoreError::Denied)?;

        let ttl = ttl_secs.unwrap_or(DEFAULT_INVITE_TTL_SECS);
        let registrar_kind = account_kind_to_pilot(master.account_kind);
        let inv = CrewInvitation::issue(
            Uuid::new_v4(),
            ship_id,
            invited_account_id,
            master_account_id,
            registrar_kind,
            now,
            now.saturating_add(ttl),
        )
        .map_err(|_| StoreError::Denied)?;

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
        let Some(actor) = self.rack.get::<Account>(
            &f,
            &format!("@account/{actor_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Denied);
        };
        actor.value.ensure_active().map_err(|_| StoreError::Denied)?;

        let Some(mut inv_stored) = self.rack.get::<CrewInvitation>(
            &f,
            &format!("@invite/{invitation_id}"),
            INVITE_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };

        inv_stored
            .value
            .accept(actor_account_id, now)
            .map_err(|_| StoreError::Denied)?;

        let ship_id = inv_stored.value.ship_id;
        let mem_key = format!("@membership/{ship_id}/{actor_account_id}");
        let existing_mem = self
            .rack
            .get::<ShipMembership>(&f, &mem_key, MEMBERSHIP_KIND)?;

        let mut updates = Vec::new();
        let mut inserts = Vec::new();

        let inv_row = Row::new(
            self.rack.scope,
            format!("@invite/{invitation_id}"),
            INVITE_KIND,
            &inv_stored.value,
            inv_stored.rev + 1,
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
                m.value.revision = m.value.revision.saturating_add(1);
                let row = Row::new(
                    self.rack.scope,
                    mem_key,
                    MEMBERSHIP_KIND,
                    &m.value,
                    m.rev + 1,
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
        let Some(target) = self.rack.get::<Account>(
            &f,
            &format!("@account/{target_account_id}"),
            ACCOUNT_KIND,
        )?
        else {
            return Err(StoreError::Missing);
        };
        target.value.ensure_active().map_err(|_| StoreError::Denied)?;

        let registrar_kind = account_kind_to_pilot(master.account_kind);
        let mem_key = format!("@membership/{ship_id}/{target_account_id}");
        let existing = self
            .rack
            .get::<ShipMembership>(&f, &mem_key, MEMBERSHIP_KIND)?;

        let mut updates = Vec::new();
        let mut inserts = Vec::new();
        let membership = match existing {
            Some(mut m) => {
                if m.value.role == ShipRole::Master {
                    return Err(StoreError::Conflict);
                }
                m.value.active = true;
                m.value.assigned_by = Some(master_account_id);
                m.value.assigned_by_kind = Some(registrar_kind);
                m.value.revision = m.value.revision.saturating_add(1);
                let row = Row::new(
                    self.rack.scope,
                    mem_key,
                    MEMBERSHIP_KIND,
                    &m.value,
                    m.rev + 1,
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
        let Some(mut m) = self
            .rack
            .get::<ShipMembership>(&f, &mem_key, MEMBERSHIP_KIND)?
        else {
            return Err(StoreError::Missing);
        };
        if m.value.role == ShipRole::Master {
            return Err(StoreError::Denied);
        }
        m.value.active = false;
        m.value.revision = m.value.revision.saturating_add(1);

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
            m.rev + 1,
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
    ) -> Result<Vec<CrewInvitation>, StoreError> {
        let f = self.rack.fence()?;
        let all = self.rack.list::<CrewInvitation>(&f, INVITE_KIND)?;
        self.rack.check(&f)?;
        Ok(all
            .into_iter()
            .map(|r| r.value)
            .filter(|i| i.invited_account_id == account_id && i.state == InvitationState::Pending)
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
