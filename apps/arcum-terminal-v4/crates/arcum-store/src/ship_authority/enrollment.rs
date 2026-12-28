//! MAPT-022/023 native enrollment support rows in the lab authority table.
//! Ticket spend, old generation retirement, new generation, shared fence and
//! request intent are one atomic native Commit. Never persist raw bearer bytes.
//! This internal adapter does not expose a network enrollment endpoint.
use super::*;
use arcum_domain::{
    enrollment::{
        self, Ceiling, Claim, ClaimOutcome, ClaimReceipt, Generation, Ticket, TicketState,
    },
    inventory::InventoryResource,
};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct IssueGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub policy_revision: u64,
    pub ceiling: Ceiling,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
pub struct IssueRequest {
    pub ticket: Uuid,
    pub token_hash: [u8; 32],
    pub device_public_key: [u8; 32],
    pub expires: u64,
    pub ceiling: Ceiling,
}
struct Stored<T> {
    row: u64,
    version: u64,
    value: T,
}
struct Row {
    id: String,
    owner: String,
    body: String,
    kind: &'static str,
    state: &'static str,
    revision: i64,
}
impl Row {
    fn refs(&self) -> [ScalarRef<'_>; 6] {
        [
            ScalarRef::Text(&self.id),
            ScalarRef::Text(&self.owner),
            ScalarRef::Text(&self.body),
            ScalarRef::Text(self.kind),
            ScalarRef::Text(self.state),
            ScalarRef::Integer(self.revision),
        ]
    }
}
fn rev(n: u64) -> Result<i64, StoreError> {
    if n == 0 {
        return Err(StoreError::Decode);
    }
    i64::try_from(n).map_err(|_| StoreError::Limit)
}
fn encode<T: Serialize>(v: &T) -> Result<String, StoreError> {
    let s = serde_json::to_string(v).map_err(|_| StoreError::Decode)?;
    if s.len() > 4000 {
        return Err(StoreError::Limit);
    }
    Ok(s)
}
fn decode<T: DeserializeOwned>(
    values: &[Scalar],
    owner: &str,
    kind: &str,
) -> Result<(String, T, i64, String), StoreError> {
    let [
        Scalar::Text(id),
        Scalar::Text(own),
        Scalar::Text(body),
        Scalar::Text(k),
        Scalar::Text(state),
        Scalar::Integer(revision),
    ] = values
    else {
        return Err(StoreError::Decode);
    };
    if own != owner || k != kind || *revision <= 0 || body.len() > 4000 {
        return Err(StoreError::Denied);
    }
    let value = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
    Ok((id.clone(), value, *revision, state.clone()))
}
fn ticket_state(t: &Ticket) -> &'static str {
    match t.state {
        TicketState::Open => "OPEN",
        TicketState::Revoked => "REVOKED",
        TicketState::Spent(_) => "SPENT",
    }
}
fn ticket_row(t: &Ticket) -> Result<Row, StoreError> {
    Ok(Row {
        id: format!("@ticket/{}", t.id),
        owner: format!("@ticket/{}", t.ship),
        body: encode(t)?,
        kind: "TICKET_V1",
        state: ticket_state(t),
        revision: rev(t.revision)?,
    })
}
fn generation_owner(ship: Uuid, resource: Uuid) -> String {
    format!("@generation/{ship}/{resource}")
}
fn generation_row(g: &Generation) -> Result<Row, StoreError> {
    Ok(Row {
        id: format!("@generation/{}", g.id),
        owner: generation_owner(g.ship, g.resource),
        body: encode(g)?,
        kind: "GENERATION_V1",
        state: if g.active { "ACTIVE" } else { "RETIRED" },
        revision: rev(g.revision)?,
    })
}
fn fence_row(scope: ScopeKey, next: u64) -> Result<Row, StoreError> {
    Ok(Row {
        id: FENCE_ID.into(),
        owner: scope.tenant.to_string(),
        body: next.to_string(),
        kind: "FENCE",
        state: "ACTIVE",
        revision: rev(scope.policy_revision)?,
    })
}
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
fn domain_error(e: enrollment::Error) -> StoreError {
    match e {
        enrollment::Error::Stale | enrollment::Error::Conflict => StoreError::Conflict,
        enrollment::Error::Overflow => StoreError::Limit,
        enrollment::Error::Invalid => StoreError::Decode,
        _ => StoreError::Denied,
    }
}
#[derive(Clone)]
pub struct ShipEnrollmentStore(pub(super) ShipAuthorityReader);
impl ShipEnrollmentStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }
    fn ticket(&self, snap: &Snapshot, id: Uuid) -> Result<Option<Stored<Ticket>>, StoreError> {
        if id.is_nil() {
            return Err(StoreError::Denied);
        }
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let key = format!("@ticket/{id}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let (version, values) = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version != 0 => (
                version,
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
            ),
            _ => return Err(StoreError::Decode),
        };
        let ship = self.0.scope.tenant;
        let (stored, t, revision, state) =
            decode::<Ticket>(&values, &format!("@ticket/{ship}"), "TICKET_V1")?;
        if stored != key
            || t.id != id
            || t.ship != ship
            || t.resource.is_nil()
            || t.resource_revision == 0
            || t.device_public_key == [0; 32]
            || t.token_hash == [0; 32]
            || t.policy_revision == 0
            || t.expected_generation == Some(0)
            || !t.ceiling.valid()
            || rev(t.revision)? != revision
            || state != ticket_state(&t)
        {
            return Err(StoreError::Denied);
        }
        Ok(Some(Stored {
            row,
            version,
            value: t,
        }))
    }
    fn latest(
        &self,
        snap: &Snapshot,
        resource: Uuid,
    ) -> Result<Option<Stored<Generation>>, StoreError> {
        if resource.is_nil() {
            return Err(StoreError::Denied);
        }
        let ship = self.0.scope.tenant;
        let owner = generation_owner(ship, resource);
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        let rows = match table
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
            Outcome::Missing => Vec::new(),
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        let mut ids = HashSet::new();
        let mut generations = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            if row.version == 0 {
                return Err(StoreError::Decode);
            }
            let (id, g, revision, state) =
                decode::<Generation>(&row.values, &owner, "GENERATION_V1")?;
            if g.id.is_nil()
                || g.connector.is_nil()
                || g.ship != ship
                || g.resource != resource
                || id != format!("@generation/{}", g.id)
                || g.public_key == [0; 32]
                || !g.ceiling.valid()
                || rev(g.revision)? != revision
                || state != if g.active { "ACTIVE" } else { "RETIRED" }
                || !ids.insert(g.id)
            {
                return Err(StoreError::Denied);
            }
            generations.push(Stored {
                row: row.row,
                version: row.version,
                value: g,
            });
        }
        generations.sort_by_key(|g| g.value.generation);
        for (i, g) in generations.iter().enumerate() {
            if g.value.generation != i as u64 + 1 || (g.value.active && i + 1 != generations.len())
            {
                return Err(StoreError::Conflict);
            }
        }
        Ok(generations.pop())
    }
    fn recheck(&self, snap: &Snapshot) -> Result<(), StoreError> {
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version == snap.fence_version => {
                if decode_fence(
                    &decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
                    self.0.scope,
                )? != snap.next_row
                {
                    return Err(StoreError::Conflict);
                }
                Ok(())
            }
            _ => Err(StoreError::Conflict),
        }
    }
    fn commit(
        &self,
        snap: &Snapshot,
        next: u64,
        mut rows: Vec<(u64, Option<u64>, Row)>,
    ) -> Result<(), StoreError> {
        if next > crate::schema::MAX_STORED_ROWS + 1 {
            return Err(StoreError::Limit);
        }
        rows.push((
            FENCE_ROW,
            Some(snap.fence_version),
            fence_row(self.0.scope, next)?,
        ));
        rows.sort_by_key(|r| r.0);
        if rows.len() > 16 || rows.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(StoreError::Conflict);
        }
        let values: Vec<_> = rows.iter().map(|r| r.2.refs()).collect();
        let changes: Vec<_> = rows
            .iter()
            .zip(&values)
            .map(|((row, version, _), values)| match version {
                Some(version) => Change::Update {
                    row: *row,
                    version: *version,
                    values,
                },
                None => Change::Insert { row: *row, values },
            })
            .collect();
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(e) => Err(StoreError::Engine(format!(
                "enrollment commit unknown; reconcile before retry: {e}"
            ))),
            _ => Err(StoreError::Engine(
                "enrollment commit unknown; reconcile before retry".into(),
            )),
        }
    }
    /// Issue with a preauthorized device key. A trusted caller generates the
    /// random bearer and retains it privately until the ticket write confirms.
    /// Exact grant and resource records must be loaded against the same fence.
    pub fn issue(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        grant: &IssueGrant,
        resource: &InventoryResource,
        resource_active: bool,
        request: IssueRequest,
        now: u64,
    ) -> Result<Ticket, StoreError> {
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        if context.ship_id() != scope.tenant
            || resource.ship_id != scope.tenant
            || !resource_active
            || resource.id.is_nil()
            || resource.revision == 0
            || !grant.active
            || grant.id.is_nil()
            || grant.revision == 0
            || grant.ship != scope.tenant
            || grant.membership != context.membership_id()
            || grant.membership_revision != context.membership_revision()
            || grant.resource != resource.id
            || grant.resource_revision != resource.revision
            || grant.policy_revision != scope.policy_revision
            || request.ticket.is_nil()
            || request.token_hash == [0; 32]
            || request.device_public_key == [0; 32]
            || !grant.ceiling.contains(&request.ceiling)
            || request.expires <= now
            || request.expires > grant.expires
            || request.expires - now > arcum_domain::ENROLLMENT_TTL_SECS
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, resource.id)?;
        let ticket = Ticket {
            id: request.ticket,
            ship: scope.tenant,
            resource: resource.id,
            token_hash: request.token_hash,
            device_public_key: request.device_public_key,
            resource_revision: resource.revision,
            expires: request.expires,
            policy_revision: scope.policy_revision,
            revision: 1,
            expected_generation: latest.as_ref().map(|g| g.value.generation),
            ceiling: request.ceiling,
            state: TicketState::Open,
        };
        let row = snap.next_row;
        let next = row.checked_add(1).ok_or(StoreError::Limit)?;
        self.commit(&snap, next, vec![(row, None, ticket_row(&ticket)?)])?;
        Ok(ticket)
    }
    /// Reopen an issuance after a lost response, under the current Master.
    /// The token verifier is not a bearer and must never be returned to browsers.
    pub fn inspect_ticket(
        &self,
        context: &ShipContext,
        id: Uuid,
    ) -> Result<Option<Ticket>, StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self.ticket(&snap, id)?.map(|t| t.value);
        self.recheck(&snap)?;
        Ok(result)
    }
    /// Claim or reconcile the same signed request. Native uniqueness, ticket
    /// row version and the shared allocator fence reject concurrent claims.
    pub fn claim(
        &self,
        expected_fence: u64,
        resource: &InventoryResource,
        resource_active: bool,
        ticket_id: Uuid,
        secret: &[u8],
        request: &Claim,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<ClaimReceipt, StoreError> {
        let scope = self.0.scope;
        if resource.ship_id != scope.tenant || !resource_active {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(scope)?;
        if snap.fence_version != expected_fence {
            return Err(StoreError::Conflict);
        }
        let ticket = self.ticket(&snap, ticket_id)?.ok_or(StoreError::Denied)?;
        if ticket.value.resource != resource.id
            || ticket.value.resource_revision != resource.revision
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, resource.id)?;
        match enrollment::claim(
            &ticket.value,
            latest.as_ref().map(|g| &g.value),
            scope.policy_revision,
            secret,
            request,
            signature,
            now,
        )
        .map_err(domain_error)?
        {
            ClaimOutcome::AlreadyCommitted(receipt) => {
                self.recheck(&snap)?;
                Ok(receipt)
            }
            ClaimOutcome::Commit {
                spent_ticket,
                retired,
                active,
                receipt,
                ..
            } => {
                let row = snap.next_row;
                let intent_row = row.checked_add(1).ok_or(StoreError::Limit)?;
                let next = intent_row.checked_add(1).ok_or(StoreError::Limit)?;
                let mut changes = vec![
                    (ticket.row, Some(ticket.version), ticket_row(&spent_ticket)?),
                    (row, None, generation_row(&active)?),
                    (
                        intent_row,
                        None,
                        Row {
                            id: format!("@enroll-intent/{}", request.request),
                            owner: format!("@enroll-intent/{}", scope.tenant),
                            body: format!("{}:{}:{}", ticket_id, active.id, resource.id),
                            kind: "CLAIM_V1",
                            state: "COMMITTED",
                            revision: rev(active.generation)?,
                        },
                    ),
                ];
                match (latest, retired) {
                    (Some(old), Some(retired)) => {
                        changes.push((old.row, Some(old.version), generation_row(&retired)?))
                    }
                    (None, None) => (),
                    _ => return Err(StoreError::Conflict),
                }
                self.commit(&snap, next, changes)?;
                Ok(receipt)
            }
        }
    }
    /// Current generation is internal authority, not a client-provided claim.
    pub(super) fn active_generation(
        &self,
        snap: &Snapshot,
        resource: Uuid,
    ) -> Result<Option<Generation>, StoreError> {
        Ok(self.latest(snap, resource)?.map(|g| g.value).filter(|g| {
            g.active
                && g.expires_at.is_none_or(|e| {
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .is_ok_and(|n| n.as_secs() < e)
                })
        }))
    }
    pub fn current_generation(
        &self,
        context: &ShipContext,
        resource: Uuid,
    ) -> Result<(Option<Generation>, u64), StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        let result = self.active_generation(&snap, resource)?;
        self.recheck(&snap)?;
        Ok((result, snap.fence_version))
    }
}

/// Revocation is separately granted and names the precise ticket or generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeTarget {
    Ticket(Uuid),
    Generation(Uuid),
}
#[derive(Clone, Debug)]
pub struct RevokeGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub resource: Uuid,
    pub target: RevokeTarget,
    pub policy_revision: u64,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
impl ShipEnrollmentStore {
    /// Retire only the explicitly named generation or unspent ticket. Old
    /// generation numbers are never reused. A lost response requires lookup,
    /// not a new revocation request. Canonical audit projection is separate.
    pub fn revoke(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        grant: &RevokeGrant,
        now: u64,
    ) -> Result<(), StoreError> {
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        if expected_fence != snap.fence_version {
            return Err(StoreError::Conflict);
        }
        if request.is_nil()
            || !grant.active
            || grant.id.is_nil()
            || grant.resource.is_nil()
            || grant.revision == 0
            || grant.ship != scope.tenant
            || grant.membership != context.membership_id()
            || grant.membership_revision != context.membership_revision()
            || grant.policy_revision != scope.policy_revision
            || now >= grant.expires
        {
            return Err(StoreError::Denied);
        }
        let (row, version, value, target, kind) = match grant.target {
            RevokeTarget::Ticket(id) => {
                let stored = self.ticket(&snap, id)?.ok_or(StoreError::Denied)?;
                let mut t = stored.value;
                if t.resource != grant.resource || t.state != TicketState::Open {
                    return Err(StoreError::Denied);
                }
                t.state = TicketState::Revoked;
                t.revision = t.revision.checked_add(1).ok_or(StoreError::Limit)?;
                (
                    stored.row,
                    stored.version,
                    ticket_row(&t)?,
                    id,
                    "REVOKE_TICKET_V1",
                )
            }
            RevokeTarget::Generation(id) => {
                let stored = self
                    .latest(&snap, grant.resource)?
                    .ok_or(StoreError::Denied)?;
                let mut g = stored.value;
                if g.id != id || !g.active {
                    return Err(StoreError::Denied);
                }
                g.active = false;
                g.revision = g.revision.checked_add(1).ok_or(StoreError::Limit)?;
                (
                    stored.row,
                    stored.version,
                    generation_row(&g)?,
                    id,
                    "REVOKE_GENERATION_V1",
                )
            }
        };
        let intent = snap.next_row;
        let next = intent.checked_add(1).ok_or(StoreError::Limit)?;
        self.commit(
            &snap,
            next,
            vec![
                (row, Some(version), value),
                (
                    intent,
                    None,
                    Row {
                        id: format!("@enroll-intent/{request}"),
                        owner: format!("@enroll-intent/{}", scope.tenant),
                        body: format!("{}:{}:{}", context.user_id(), grant.resource, target),
                        kind,
                        state: "COMMITTED",
                        revision: rev(scope.policy_revision)?,
                    },
                ),
            ],
        )
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallToken {
    id: Uuid,
    ship: Uuid,
    resource: Uuid,
    hash: [u8; 32],
    issuer: Uuid,
    membership: Uuid,
    membership_revision: u64,
    policy_revision: u64,
    expires_at: u64,
    ceiling: Ceiling,
    expected_generation: Option<u64>,
    resource_revision: u64,
    spent: Option<arcum_domain::enrollment::InstallReceipt>,
    claim_digest: Option<[u8; 32]>,
}
impl ShipEnrollmentStore {
    /// An authenticated Master creates authority, not an Inventory record.
    /// Only a successfully redeemed installer token creates a new resource.
    pub fn issue_install(
        &self,
        ctx: &ShipContext,
        target: Option<Uuid>,
        read: bool,
        write: bool,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        use super::{
            access::{NativeRows, typed_row},
            runtime_registry::Resource,
        };
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        if expires_at <= now || expires_at > i64::MAX as u64 {
            return Err(StoreError::Denied);
        }
        let ceiling = Ceiling::from_permissions(read, write).ok_or(StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let resource = target.unwrap_or_else(Uuid::new_v4);
        let (expected_generation, resource_revision) = if target.is_some() {
            let (r, rev, state) = rows
                .read::<Resource>(
                    &snap,
                    &format!("@resource/{resource}"),
                    &format!("@resource/{}", scope.tenant),
                    "RESOURCE_V1",
                )?
                .ok_or(StoreError::Missing)?;
            if state != "ACTIVE"
                || !r.value.active
                || r.value.record.id != resource
                || r.value.record.ship_id != scope.tenant
                || r.value.record.resource_type.id != "server"
                || r.value.record.revision != rev
                || r.value.origin != super::runtime_registry::Origin::BroughtIn
            {
                return Err(StoreError::Denied);
            }
            let latest = self.latest(&snap, resource)?;
            if let Some(g) = &latest {
                if rows
                    .read::<Phase8Identity>(
                        &snap,
                        &format!("@phase8-connector/{}", g.value.connector),
                        &format!("@phase8-connector/{}", scope.tenant),
                        "PHASE8_IDENTITY_V1",
                    )?
                    .is_some()
                {
                    return Err(StoreError::Denied);
                }
            }
            (latest.map(|g| g.value.generation), rev)
        } else {
            (None, 1)
        };
        let id = Uuid::new_v4();
        let secret = arcum_domain::random_secret();
        let token = InstallToken {
            id,
            ship: scope.tenant,
            resource,
            hash: arcum_domain::token_hash(&secret),
            issuer: ctx.user_id(),
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
            expires_at,
            ceiling,
            expected_generation,
            resource_revision,
            spent: None,
            claim_digest: None,
        };
        rows.commit(
            &snap,
            vec![],
            vec![typed_row(
                format!("@install-token/{id}"),
                format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
                "OPEN",
                1,
                &token,
            )?],
        )?;
        Ok(arcum_domain::format_token(id, &secret))
    }
    pub fn redeem_install(
        &self,
        q: arcum_domain::enrollment::InstallClaim,
        now: u64,
    ) -> Result<arcum_domain::enrollment::InstallReceipt, StoreError> {
        use super::{
            access::{NativeRows, typed_row},
            runtime_registry::{Origin, Resource},
        };
        use arcum_domain::{
            enrollment::InstallReceipt,
            execution_authority::operation_digest,
            inventory::{InventoryResource, ResourceType},
        };
        let (id, secret) = arcum_domain::parse_token(&q.token).ok_or(StoreError::Denied)?;
        let bytes = q.signing_bytes().ok_or(StoreError::Denied)?;
        let sig: [u8; 64] = q
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        arcum_domain::verify_execution_outcome(&q.public_key, &bytes, &sig)
            .map_err(|_| StoreError::Denied)?;
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        let rows = NativeRows(self.0.clone());
        let (stored, rev, state) = rows
            .read::<InstallToken>(
                &snap,
                &format!("@install-token/{id}"),
                &format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
            )?
            .ok_or(StoreError::Denied)?;
        let mut t = stored.value;
        if q.existing_resource.is_some_and(|r| r != t.resource)
            || t.id != id
            || t.ship != scope.tenant
            || t.resource.is_nil()
            || t.expires_at <= now
            || t.policy_revision != scope.policy_revision
            || !t.ceiling.valid()
            || !arcum_domain::same_hash(&t.hash, &arcum_domain::token_hash(&secret))
        {
            return Err(StoreError::Denied);
        }
        let ctx = snap
            .domain
            .select(t.issuer)
            .map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&ctx)
            .map_err(|_| StoreError::Denied)?;
        if ctx.membership_id() != t.membership
            || ctx.membership_revision() != t.membership_revision
            || ctx.policy_revision() != t.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let latest = self.latest(&snap, t.resource)?;
        let digest = operation_digest(&bytes);
        if state == "REVOKED" {
            return Err(StoreError::Denied);
        }
        if let Some(receipt) = t.spent {
            if state != "SPENT"
                || rev != 2
                || t.claim_digest != Some(digest)
                || !latest.as_ref().is_some_and(|g| {
                    g.value.active
                        && g.value.id == receipt.receipt.generation_id
                        && g.value.generation == receipt.receipt.generation
                        && g.value.public_key == q.public_key
                        && g.value.expires_at == Some(t.expires_at)
                })
            {
                return Err(StoreError::Conflict);
            }
            rows.recheck(&snap)?;
            return Ok(receipt);
        }
        if state != "OPEN"
            || rev != 1
            || t.claim_digest.is_some()
            || latest.as_ref().map(|g| g.value.generation) != t.expected_generation
        {
            return Err(StoreError::Conflict);
        }
        let resource = t.resource;
        let existing = rows.read::<Resource>(
            &snap,
            &format!("@resource/{resource}"),
            &format!("@resource/{}", scope.tenant),
            "RESOURCE_V1",
        )?;
        let mut inserts = Vec::new();
        if let Some((r, rr, state)) = existing {
            if !r.value.active
                || state != "ACTIVE"
                || r.value.record.ship_id != scope.tenant
                || r.value.record.id != resource
                || r.value.record.resource_type.id != "server"
                || r.value.origin != Origin::BroughtIn
                || rr != t.resource_revision
            {
                return Err(StoreError::Denied);
            }
        } else {
            if t.expected_generation.is_some() || t.resource_revision != 1 {
                return Err(StoreError::Conflict);
            }
            let record = InventoryResource {
                id: resource,
                ship_id: scope.tenant,
                resource_type: ResourceType {
                    id: "server".into(),
                    version: 1,
                },
                name: q.name.clone(),
                revision: 1,
            };
            inserts.push(typed_row(
                format!("@resource/{resource}"),
                format!("@resource/{}", scope.tenant),
                "RESOURCE_V1",
                "ACTIVE",
                1,
                &Resource {
                    record,
                    origin: Origin::BroughtIn,
                    active: true,
                },
            )?);
        }
        let generation = t
            .expected_generation
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(StoreError::Limit)?;
        let active = Generation {
            id: q.generation_id,
            ship: scope.tenant,
            resource,
            connector: q.connector,
            public_key: q.public_key,
            generation,
            revision: 1,
            ceiling: t.ceiling.clone(),
            active: true,
            expires_at: Some(t.expires_at),
            install_token: Some(id),
        };
        let receipt = InstallReceipt {
            ship: scope.tenant,
            resource,
            expires_at: t.expires_at,
            receipt: ClaimReceipt {
                request: q.request,
                generation_id: q.generation_id,
                generation,
                connector: q.connector,
                public_key: q.public_key,
                ceiling: t.ceiling.clone(),
            },
        };
        let mut updates = Vec::new();
        if let Some(old) = latest {
            if old.value.id == active.id {
                return Err(StoreError::Conflict);
            }
            if old.value.active {
                // Retire authority and its issuing token in the same commit.
                // Older generations without a token link are invalidated by
                // retirement and cannot reconcile against the new generation.
                if let Some(prior_id) = old.value.install_token {
                    if prior_id == id {
                        return Err(StoreError::Conflict);
                    }
                    let (prior, prior_rev, prior_state) = rows
                        .read::<InstallToken>(
                            &snap,
                            &format!("@install-token/{prior_id}"),
                            &format!("@install-token/{}", scope.tenant),
                            "INSTALL_TOKEN_V1",
                        )?
                        .ok_or(StoreError::Conflict)?;
                    if prior_state != "SPENT"
                        || prior_rev != 2
                        || prior.value.id != prior_id
                        || prior.value.ship != scope.tenant
                        || prior.value.resource != resource
                        || !prior
                            .value
                            .spent
                            .as_ref()
                            .is_some_and(|r| r.receipt.generation_id == old.value.id)
                    {
                        return Err(StoreError::Conflict);
                    }
                    updates.push((
                        prior.row,
                        prior.version,
                        typed_row(
                            format!("@install-token/{prior_id}"),
                            format!("@install-token/{}", scope.tenant),
                            "INSTALL_TOKEN_V1",
                            "REVOKED",
                            3,
                            &prior.value,
                        )?,
                    ));
                }
                let mut retired = old.value;
                retired.active = false;
                retired.revision = retired.revision.checked_add(1).ok_or(StoreError::Limit)?;
                updates.push((
                    old.row,
                    old.version,
                    typed_row(
                        format!("@generation/{}", retired.id),
                        generation_owner(scope.tenant, resource),
                        "GENERATION_V1",
                        "RETIRED",
                        retired.revision,
                        &retired,
                    )?,
                ));
            }
        }
        t.spent = Some(receipt.clone());
        t.claim_digest = Some(digest);
        updates.push((
            stored.row,
            stored.version,
            typed_row(
                format!("@install-token/{id}"),
                format!("@install-token/{}", scope.tenant),
                "INSTALL_TOKEN_V1",
                "SPENT",
                2,
                &t,
            )?,
        ));
        inserts.push(typed_row(
            format!("@generation/{}", active.id),
            generation_owner(scope.tenant, resource),
            "GENERATION_V1",
            "ACTIVE",
            1,
            &active,
        )?);
        inserts.push(typed_row(
            format!("@enroll-intent/{}", q.request),
            format!("@enroll-intent/{}", scope.tenant),
            "INSTALL_CLAIM_V1",
            "COMMITTED",
            generation,
            &(id, resource, active.id),
        )?);
        rows.commit(&snap, updates, inserts)?;
        Ok(receipt)
    }
}

// Phase 8 token issuance is independent of the old one-resource installer
// ticket. One bounded token can exchange distinct signed keys, atomically
// spending one capacity unit with the actual Ship resource and generation.
pub const PHASE8_MAX_SERVERS: u16 = 100;
pub const PHASE8_MAX_TOKEN_TTL: u64 = 900;
pub const PHASE8_INITIAL_ACCESS_TTL: u64 = 30 * 86400;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8InstallToken {
    id: Uuid,
    ship: Uuid,
    hash: [u8; 32],
    issuer: Uuid,
    membership: Uuid,
    membership_revision: u64,
    policy_revision: u64,
    expires_at: u64,
    limit: u16,
    remaining: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    renewal: Option<Phase8Renewal>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8Renewal {
    resource: Uuid,
    generation: Uuid,
    connector: Uuid,
    public_key: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase8Identity {
    token: Uuid,
    ship: Uuid,
    resource: Uuid,
    generation: Uuid,
    connector: Uuid,
    public_key: [u8; 32],
    request: Uuid,
    claim_digest: [u8; 32],
    credential_expires: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Phase8IdentityView {
    pub ship: Uuid,
    pub resource: Uuid,
    pub generation_id: Uuid,
    pub generation: u64,
    pub active: bool,
    pub expires_at: u64,
    pub read_only: bool,
    pub expired: bool,
}

pub fn phase8_token_bounds(count: u16, expires_at: u64, now: u64) -> bool {
    (1..=PHASE8_MAX_SERVERS).contains(&count)
        && expires_at
            .checked_sub(now)
            .is_some_and(|ttl| ttl > 0 && ttl <= PHASE8_MAX_TOKEN_TTL)
        && now
            .checked_add(PHASE8_INITIAL_ACCESS_TTL)
            .is_some_and(|expiry| expiry <= i64::MAX as u64)
}

impl ShipEnrollmentStore {
    pub fn issue_phase8_install(
        &self,
        ctx: &ShipContext,
        count: u16,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        self.issue_phase8_token(ctx, count, expires_at, now, None)
    }
    /// Explicit Master grant for a new read-only credential of the same
    /// permanent resource, connector and device key. Revoked identities
    /// cannot be resurrected by renewal.
    pub fn issue_phase8_renewal(
        &self,
        ctx: &ShipContext,
        resource: Uuid,
        generation: Uuid,
        expires_at: u64,
        now: u64,
    ) -> Result<String, StoreError> {
        self.issue_phase8_token(ctx, 1, expires_at, now, Some((resource, generation)))
    }
    fn issue_phase8_token(
        &self,
        ctx: &ShipContext,
        count: u16,
        expires_at: u64,
        now: u64,
        target: Option<(Uuid, Uuid)>,
    ) -> Result<String, StoreError> {
        use super::access::{NativeRows, typed_row};
        if !phase8_token_bounds(count, expires_at, now) {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let renewal = if let Some((resource, generation)) = target {
            if count != 1 || resource.is_nil() || generation.is_nil() {
                return Err(StoreError::Denied);
            }
            let g = self
                .latest(&snap, resource)?
                .ok_or(StoreError::Denied)?
                .value;
            let identity = rows
                .read::<Phase8Identity>(
                    &snap,
                    &format!("@phase8-connector/{}", g.connector),
                    &format!("@phase8-connector/{}", scope.tenant),
                    "PHASE8_IDENTITY_V1",
                )?
                .ok_or(StoreError::Denied)?
                .0
                .value;
            if !g.active
                || !g.ceiling.read_only
                || g.id != generation
                || g.resource != resource
                || g.ship != scope.tenant
                || identity.resource != resource
                || identity.ship != scope.tenant
                || identity.generation != generation
                || identity.connector != g.connector
                || identity.public_key != g.public_key
                || g.expires_at != Some(identity.credential_expires)
            {
                return Err(StoreError::Denied);
            }
            Some(Phase8Renewal {
                resource,
                generation,
                connector: g.connector,
                public_key: g.public_key,
            })
        } else {
            None
        };
        let id = Uuid::new_v4();
        let secret = arcum_domain::random_secret();
        let token = Phase8InstallToken {
            id,
            ship: scope.tenant,
            hash: arcum_domain::token_hash(&secret),
            issuer: ctx.user_id(),
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: ctx.policy_revision(),
            expires_at,
            limit: count,
            remaining: count,
            renewal,
        };
        NativeRows(self.0.clone()).commit(
            &snap,
            vec![],
            vec![typed_row(
                format!("@phase8-token/{id}"),
                format!("@phase8-token/{}", scope.tenant),
                "PHASE8_TOKEN_V1",
                "OPEN",
                1,
                &token,
            )?],
        )?;
        Ok(arcum_domain::format_token(id, &secret))
    }

    /// The signed claim has its own key, connector and generation. A token
    /// never grants execution; each new generation has read-only access.
    /// The stable resource identity is durable, while the initial access
    /// credential has a distinct bounded, renewable 30-day lifetime.
    pub fn redeem_phase8_install(
        &self,
        q: arcum_domain::enrollment::InstallClaim,
        now: u64,
    ) -> Result<arcum_domain::enrollment::InstallReceipt, StoreError> {
        use super::{
            access::{NativeRows, typed_row},
            runtime_registry::{Origin, Resource},
        };
        use arcum_domain::{
            enrollment::InstallReceipt, execution_authority::operation_digest,
            inventory::ResourceType,
        };
        let (id, secret) = arcum_domain::parse_token(&q.token).ok_or(StoreError::Denied)?;
        let bytes = q.signing_bytes().ok_or(StoreError::Denied)?;
        let sig: [u8; 64] = q
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        arcum_domain::verify_execution_outcome(&q.public_key, &bytes, &sig)
            .map_err(|_| StoreError::Denied)?;
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        let rows = NativeRows(self.0.clone());
        let (stored, version, state) = rows
            .read::<Phase8InstallToken>(
                &snap,
                &format!("@phase8-token/{id}"),
                &format!("@phase8-token/{}", scope.tenant),
                "PHASE8_TOKEN_V1",
            )?
            .ok_or(StoreError::Denied)?;
        let mut token = stored.value;
        if token.id != id
            || token.ship != scope.tenant
            || token.policy_revision != scope.policy_revision
            || !phase8_token_bounds(token.limit, token.expires_at, now)
            || token.remaining == 0
            || token.remaining > token.limit
            || state != "OPEN"
            || version != (token.limit - token.remaining) as u64 + 1
            || !arcum_domain::same_hash(&token.hash, &arcum_domain::token_hash(&secret))
        {
            return Err(StoreError::Denied);
        }
        let ctx = snap
            .domain
            .select(token.issuer)
            .map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&ctx)
            .map_err(|_| StoreError::Denied)?;
        if ctx.membership_id() != token.membership
            || ctx.membership_revision() != token.membership_revision
            || ctx.policy_revision() != token.policy_revision
        {
            return Err(StoreError::Denied);
        }
        if let Some(renewal) = token.renewal.clone() {
            if token.limit != 1
                || token.remaining != 1
                || q.existing_resource != Some(renewal.resource)
                || q.connector != renewal.connector
                || q.public_key != renewal.public_key
            {
                return Err(StoreError::Denied);
            }
            let resource = renewal.resource;
            let old = self.latest(&snap, resource)?.ok_or(StoreError::Denied)?;
            let mut retired = old.value;
            if !retired.active
                || !retired.ceiling.read_only
                || retired.ship != scope.tenant
                || retired.resource != resource
                || retired.id != renewal.generation
                || retired.connector != renewal.connector
                || retired.public_key != renewal.public_key
                || q.generation_id == retired.id
            {
                return Err(StoreError::Denied);
            }
            let key_id = format!(
                "@phase8-key/{}",
                hex::encode(operation_digest(&q.public_key))
            );
            let key_owner = format!("@phase8-key/{}", scope.tenant);
            let connector_id = format!("@phase8-connector/{}", q.connector);
            let connector_owner = format!("@phase8-connector/{}", scope.tenant);
            let (key, key_rev, key_state) = rows
                .read::<Phase8Identity>(&snap, &key_id, &key_owner, "PHASE8_IDENTITY_V1")?
                .ok_or(StoreError::Denied)?;
            let (conn, conn_rev, conn_state) = rows
                .read::<Phase8Identity>(
                    &snap,
                    &connector_id,
                    &connector_owner,
                    "PHASE8_IDENTITY_V1",
                )?
                .ok_or(StoreError::Denied)?;
            if key.value != conn.value
                || key_rev != conn_rev
                || key_state != "ACTIVE"
                || conn_state != "ACTIVE"
                || key.value.ship != scope.tenant
                || key.value.resource != resource
                || key.value.generation != retired.id
                || key.value.connector != retired.connector
                || key.value.public_key != retired.public_key
                || retired.expires_at != Some(key.value.credential_expires)
            {
                return Err(StoreError::Denied);
            }
            let intent_key = format!("@enroll-intent/{}", q.request);
            let intent_owner = format!("@enroll-intent/{}", scope.tenant);
            if rows
                .read::<(Uuid, Uuid, Uuid)>(&snap, &intent_key, &intent_owner, "INSTALL_CLAIM_V1")?
                .is_some()
                || rows
                    .read::<Generation>(
                        &snap,
                        &format!("@generation/{}", q.generation_id),
                        &generation_owner(scope.tenant, resource),
                        "GENERATION_V1",
                    )?
                    .is_some()
            {
                return Err(StoreError::Conflict);
            }
            let credential_expires = now
                .checked_add(PHASE8_INITIAL_ACCESS_TTL)
                .filter(|n| *n <= i64::MAX as u64)
                .ok_or(StoreError::Limit)?;
            let active = Generation {
                id: q.generation_id,
                ship: scope.tenant,
                resource,
                connector: q.connector,
                public_key: q.public_key,
                generation: retired.generation.checked_add(1).ok_or(StoreError::Limit)?,
                revision: 1,
                ceiling: retired.ceiling.clone(),
                active: true,
                expires_at: Some(credential_expires),
                install_token: None,
            };
            retired.active = false;
            retired.revision = retired.revision.checked_add(1).ok_or(StoreError::Limit)?;
            let identity = Phase8Identity {
                token: id,
                ship: scope.tenant,
                resource,
                generation: active.id,
                connector: q.connector,
                public_key: q.public_key,
                request: q.request,
                claim_digest: operation_digest(&bytes),
                credential_expires,
            };
            token.remaining = 0;
            let next_rev = key_rev.checked_add(1).ok_or(StoreError::Limit)?;
            let (event_reuse, event_row) = super::automation::prepare_enrollment_event(
                &self.0,
                &snap,
                &ctx,
                q.request,
                resource,
                q.connector,
                active.id,
                now,
                super::automation::EnrollmentEventKind::Renewed,
            )?;
            let mut updates = vec![
                (
                    stored.row,
                    stored.version,
                    typed_row(
                        format!("@phase8-token/{id}"),
                        format!("@phase8-token/{}", scope.tenant),
                        "PHASE8_TOKEN_V1",
                        "SPENT",
                        version.checked_add(1).ok_or(StoreError::Limit)?,
                        &token,
                    )?,
                ),
                (
                    old.row,
                    old.version,
                    typed_row(
                        format!("@generation/{}", retired.id),
                        generation_owner(scope.tenant, resource),
                        "GENERATION_V1",
                        "RETIRED",
                        retired.revision,
                        &retired,
                    )?,
                ),
                (
                    key.row,
                    key.version,
                    typed_row(
                        key_id,
                        key_owner,
                        "PHASE8_IDENTITY_V1",
                        "ACTIVE",
                        next_rev,
                        &identity,
                    )?,
                ),
                (
                    conn.row,
                    conn.version,
                    typed_row(
                        connector_id,
                        connector_owner,
                        "PHASE8_IDENTITY_V1",
                        "ACTIVE",
                        next_rev,
                        &identity,
                    )?,
                ),
            ];
            let mut inserts = vec![
                typed_row(
                    format!("@generation/{}", active.id),
                    generation_owner(scope.tenant, resource),
                    "GENERATION_V1",
                    "ACTIVE",
                    1,
                    &active,
                )?,
                typed_row(
                    intent_key,
                    intent_owner,
                    "INSTALL_CLAIM_V1",
                    "COMMITTED",
                    1,
                    &(id, resource, active.id),
                )?,
            ];
            if let Some((row, version)) = event_reuse {
                updates.push((row, version, event_row));
            } else {
                inserts.push(event_row);
            }
            rows.commit(&snap, updates, inserts)?;
            return Ok(InstallReceipt {
                ship: scope.tenant,
                resource,
                expires_at: credential_expires,
                receipt: ClaimReceipt {
                    request: q.request,
                    generation_id: active.id,
                    generation: active.generation,
                    connector: active.connector,
                    public_key: active.public_key,
                    ceiling: active.ceiling,
                },
            });
        }
        if q.existing_resource.is_some() {
            return Err(StoreError::Denied);
        }
        let key_id = format!(
            "@phase8-key/{}",
            hex::encode(operation_digest(&q.public_key))
        );
        let key_owner = format!("@phase8-key/{}", scope.tenant);
        let connector_id = format!("@phase8-connector/{}", q.connector);
        let connector_owner = format!("@phase8-connector/{}", scope.tenant);
        if rows
            .read::<Phase8Identity>(&snap, &key_id, &key_owner, "PHASE8_IDENTITY_V1")?
            .is_some()
            || rows
                .read::<Phase8Identity>(
                    &snap,
                    &connector_id,
                    &connector_owner,
                    "PHASE8_IDENTITY_V1",
                )?
                .is_some()
        {
            return Err(StoreError::Conflict);
        }
        // The local adapter does not enforce logical column uniqueness.
        // Read the immutable claim intent under the same allocator CAS fence.
        let intent_key = format!("@enroll-intent/{}", q.request);
        let intent_owner = format!("@enroll-intent/{}", scope.tenant);
        if rows
            .read::<(Uuid, Uuid, Uuid)>(&snap, &intent_key, &intent_owner, "INSTALL_CLAIM_V1")?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let resource = Uuid::new_v4();
        let credential_expires = now
            .checked_add(PHASE8_INITIAL_ACCESS_TTL)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or(StoreError::Limit)?;
        let ceiling = Ceiling::from_permissions(true, false).ok_or(StoreError::Contract)?;
        let identity = Phase8Identity {
            token: id,
            ship: scope.tenant,
            resource,
            generation: q.generation_id,
            connector: q.connector,
            public_key: q.public_key,
            request: q.request,
            claim_digest: operation_digest(&bytes),
            credential_expires,
        };
        let active = Generation {
            id: q.generation_id,
            ship: scope.tenant,
            resource,
            connector: q.connector,
            public_key: q.public_key,
            generation: 1,
            revision: 1,
            ceiling: ceiling.clone(),
            active: true,
            expires_at: Some(credential_expires),
            install_token: None,
        };
        let receipt = InstallReceipt {
            ship: scope.tenant,
            resource,
            expires_at: credential_expires,
            receipt: ClaimReceipt {
                request: q.request,
                generation_id: q.generation_id,
                generation: 1,
                connector: q.connector,
                public_key: q.public_key,
                ceiling,
            },
        };
        let record = InventoryResource {
            id: resource,
            ship_id: scope.tenant,
            resource_type: ResourceType {
                id: "server".into(),
                version: 1,
            },
            name: q.name,
            revision: 1,
        };
        token.remaining -= 1;
        let (event_reuse, event_row) = super::automation::prepare_enrollment_event(
            &self.0,
            &snap,
            &ctx,
            q.request,
            resource,
            q.connector,
            active.id,
            now,
            super::automation::EnrollmentEventKind::Enrolled,
        )?;
        let mut updates = vec![(
            stored.row,
            stored.version,
            typed_row(
                format!("@phase8-token/{id}"),
                format!("@phase8-token/{}", scope.tenant),
                "PHASE8_TOKEN_V1",
                if token.remaining == 0 {
                    "SPENT"
                } else {
                    "OPEN"
                },
                version.checked_add(1).ok_or(StoreError::Limit)?,
                &token,
            )?,
        )];
        let mut inserts = vec![
            typed_row(
                format!("@resource/{resource}"),
                format!("@resource/{}", scope.tenant),
                "RESOURCE_V1",
                "ACTIVE",
                1,
                &Resource {
                    record,
                    origin: Origin::BroughtIn,
                    active: true,
                },
            )?,
            typed_row(
                format!("@generation/{}", active.id),
                generation_owner(scope.tenant, resource),
                "GENERATION_V1",
                "ACTIVE",
                1,
                &active,
            )?,
            typed_row(
                key_id,
                key_owner,
                "PHASE8_IDENTITY_V1",
                "ACTIVE",
                1,
                &identity,
            )?,
            typed_row(
                connector_id,
                connector_owner,
                "PHASE8_IDENTITY_V1",
                "ACTIVE",
                1,
                &identity,
            )?,
            typed_row(
                intent_key,
                intent_owner,
                "INSTALL_CLAIM_V1",
                "COMMITTED",
                1,
                &(id, resource, active.id),
            )?,
        ];
        if let Some((row, version)) = event_reuse {
            updates.push((row, version, event_row));
        } else {
            inserts.push(event_row);
        }
        rows.commit(&snap, updates, inserts)?;
        Ok(receipt)
    }

    /// Exact signed readback only after an uncertain exchange. Never consumes
    /// another capacity unit, creates a resource, or restores revoked authority.
    pub fn phase8_install_receipt(
        &self,
        q: arcum_domain::enrollment::InstallClaim,
        now: u64,
    ) -> Result<arcum_domain::enrollment::InstallReceipt, StoreError> {
        use super::access::NativeRows;
        use arcum_domain::{enrollment::InstallReceipt, execution_authority::operation_digest};
        let (id, secret) = arcum_domain::parse_token(&q.token).ok_or(StoreError::Denied)?;
        let bytes = q.signing_bytes().ok_or(StoreError::Denied)?;
        let signature: [u8; 64] = q
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::Denied)?;
        arcum_domain::verify_execution_outcome(&q.public_key, &bytes, &signature)
            .map_err(|_| StoreError::Denied)?;
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        let rows = NativeRows(self.0.clone());
        let token = rows
            .read::<Phase8InstallToken>(
                &snap,
                &format!("@phase8-token/{id}"),
                &format!("@phase8-token/{}", scope.tenant),
                "PHASE8_TOKEN_V1",
            )?
            .ok_or(StoreError::Denied)?
            .0
            .value;
        if token.id != id
            || q.existing_resource != token.renewal.as_ref().map(|r| r.resource)
            || token.ship != scope.tenant
            || token.expires_at <= now
            || token.policy_revision != scope.policy_revision
            || !arcum_domain::same_hash(&token.hash, &arcum_domain::token_hash(&secret))
        {
            return Err(StoreError::Denied);
        }
        let ctx = snap
            .domain
            .select(token.issuer)
            .map_err(|_| StoreError::Denied)?;
        snap.domain
            .require_master(&ctx)
            .map_err(|_| StoreError::Denied)?;
        if ctx.membership_id() != token.membership
            || ctx.membership_revision() != token.membership_revision
            || ctx.policy_revision() != token.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let identity = rows
            .read::<Phase8Identity>(
                &snap,
                &format!(
                    "@phase8-key/{}",
                    hex::encode(operation_digest(&q.public_key))
                ),
                &format!("@phase8-key/{}", scope.tenant),
                "PHASE8_IDENTITY_V1",
            )?
            .ok_or(StoreError::Denied)?
            .0
            .value;
        if identity.token != id
            || identity.ship != scope.tenant
            || identity.public_key != q.public_key
            || identity.generation != q.generation_id
            || identity.connector != q.connector
            || identity.request != q.request
            || identity.claim_digest != operation_digest(&bytes)
            || identity.credential_expires <= now
        {
            return Err(StoreError::Denied);
        }
        let connector = rows
            .read::<Phase8Identity>(
                &snap,
                &format!("@phase8-connector/{}", q.connector),
                &format!("@phase8-connector/{}", scope.tenant),
                "PHASE8_IDENTITY_V1",
            )?
            .ok_or(StoreError::Denied)?
            .0
            .value;
        if connector != identity {
            return Err(StoreError::Denied);
        }
        let g = self
            .active_generation(&snap, identity.resource)?
            .ok_or(StoreError::Denied)?;
        if g.id != identity.generation
            || g.generation == 0
            || g.connector != identity.connector
            || g.public_key != identity.public_key
            || g.expires_at != Some(identity.credential_expires)
            || !g.ceiling.read_only
        {
            return Err(StoreError::Denied);
        }
        rows.recheck(&snap)?;
        Ok(InstallReceipt {
            ship: scope.tenant,
            resource: identity.resource,
            expires_at: identity.credential_expires,
            receipt: ClaimReceipt {
                request: q.request,
                generation_id: g.id,
                generation: g.generation,
                connector: g.connector,
                public_key: g.public_key,
                ceiling: g.ceiling,
            },
        })
    }

    /// Current metadata for the exact Phase 8 identity, no key or token.
    pub fn phase8_identity_view(
        &self,
        ctx: &ShipContext,
        resource: Uuid,
        now: u64,
    ) -> Result<Phase8IdentityView, StoreError> {
        use super::access::NativeRows;
        if resource.is_nil() || now == 0 {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let g = self
            .latest(&snap, resource)?
            .ok_or(StoreError::Missing)?
            .value;
        let identity = rows
            .read::<Phase8Identity>(
                &snap,
                &format!("@phase8-connector/{}", g.connector),
                &format!("@phase8-connector/{}", scope.tenant),
                "PHASE8_IDENTITY_V1",
            )?
            .ok_or(StoreError::Missing)?
            .0
            .value;
        if g.resource != resource
            || g.ship != scope.tenant
            || identity.ship != scope.tenant
            || identity.resource != resource
            || identity.generation != g.id
            || identity.connector != g.connector
            || identity.public_key != g.public_key
            || g.expires_at != Some(identity.credential_expires)
            || !g.ceiling.read_only
        {
            return Err(StoreError::Denied);
        }
        rows.recheck(&snap)?;
        Ok(Phase8IdentityView {
            ship: scope.tenant,
            resource,
            generation_id: g.id,
            generation: g.generation,
            active: g.active,
            expires_at: identity.credential_expires,
            read_only: true,
            expired: now >= identity.credential_expires,
        })
    }

    /// Explicit current Master revocation of a precise Phase 8 identity.
    /// No grant or generation is inferred from a caller's requested Ship.
    pub fn revoke_phase8_install(
        &self,
        ctx: &ShipContext,
        resource: Uuid,
        generation: Uuid,
        request: Uuid,
        now: u64,
    ) -> Result<(), StoreError> {
        use super::access::{NativeRows, typed_row};
        if [resource, generation, request].iter().any(Uuid::is_nil) || now == 0 {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let stored = self.latest(&snap, resource)?.ok_or(StoreError::Denied)?;
        let mut g = stored.value;
        if g.id != generation || g.resource != resource || g.ship != scope.tenant || !g.active {
            return Err(StoreError::Denied);
        }
        let identity = rows
            .read::<Phase8Identity>(
                &snap,
                &format!("@phase8-connector/{}", g.connector),
                &format!("@phase8-connector/{}", scope.tenant),
                "PHASE8_IDENTITY_V1",
            )?
            .ok_or(StoreError::Denied)?
            .0
            .value;
        if identity.resource != resource
            || identity.generation != generation
            || identity.ship != scope.tenant
            || identity.public_key != g.public_key
        {
            return Err(StoreError::Denied);
        }
        let intent_key = format!("@enroll-intent/{request}");
        let intent_owner = format!("@enroll-intent/{}", scope.tenant);
        if rows
            .read::<(Uuid, Uuid, Uuid)>(&snap, &intent_key, &intent_owner, "REVOKE_GENERATION_V1")?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let (event_reuse, event_row) = super::automation::prepare_enrollment_event(
            &self.0,
            &snap,
            ctx,
            request,
            resource,
            g.connector,
            generation,
            now,
            super::automation::EnrollmentEventKind::Revoked,
        )?;
        g.active = false;
        g.revision = g.revision.checked_add(1).ok_or(StoreError::Limit)?;
        let mut updates = vec![(
            stored.row,
            stored.version,
            typed_row(
                format!("@generation/{}", g.id),
                generation_owner(scope.tenant, resource),
                "GENERATION_V1",
                "RETIRED",
                g.revision,
                &g,
            )?,
        )];
        let mut inserts = vec![typed_row(
            intent_key,
            intent_owner,
            "REVOKE_GENERATION_V1",
            "COMMITTED",
            scope.policy_revision,
            &(ctx.user_id(), resource, generation),
        )?];
        if let Some((row, version)) = event_reuse {
            updates.push((row, version, event_row));
        } else {
            inserts.push(event_row);
        }
        rows.commit(&snap, updates, inserts)
    }
}
#[cfg(test)]
mod phase8_bounds_tests {
    use super::*;
    #[test]
    fn bulk_bound_and_token_expiry_are_independent() {
        let now = 1000;
        assert!(phase8_token_bounds(1, now + 1, now));
        assert!(phase8_token_bounds(100, now + 900, now));
        assert!(!phase8_token_bounds(0, now + 1, now));
        assert!(!phase8_token_bounds(101, now + 1, now));
        assert!(!phase8_token_bounds(1, now, now));
        assert!(!phase8_token_bounds(1, now + 901, now));
        assert!(!phase8_token_bounds(1, u64::MAX, u64::MAX - 1));
    }
}
