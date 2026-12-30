//! Phase 6 records in the existing db-ship membership table.
//! Separate owner namespaces keep existing membership and inventory rows unchanged.
use super::*;
use crate::{radio::RadioStore, vault::VaultStore};
use arcum_domain::{
    automation::*,
    connectors::SecretKind,
    entitlements::{ExecutorMode, ShipEntitlements},
    radio::{InboxItemKind, RadioInboxItem},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::HashMap;

const RETAIN_LOGS: usize = 100;

#[derive(Clone, Copy)]
pub(super) enum EnrollmentEventKind {
    Enrolled,
    Revoked,
    Renewed,
}
/// Prepare the normal bounded Ship event row for inclusion in the exact
/// enrollment or revocation transaction. Preserve the current log sequence
/// and native allocator fence; receipt reconciliation never appends.
pub(super) fn prepare_enrollment_event(
    reader: &ShipAuthorityReader,
    snap: &Snapshot,
    ctx: &ShipContext,
    request: Uuid,
    resource: Uuid,
    connector: Uuid,
    generation: Uuid,
    now: u64,
    event_kind: EnrollmentEventKind,
) -> std::result::Result<(Option<(u64, u64)>, super::access::Row), StoreError> {
    if !is_master(ctx) || ctx.ship_id() != reader.scope.tenant || request.is_nil() || now == 0 {
        return Err(StoreError::Denied);
    }
    let (topic, summary, source) = match event_kind {
        EnrollmentEventKind::Enrolled => (
            "server.enrolled",
            "Signed device enrolled under Master-issued token",
            "signed_device_claim",
        ),
        EnrollmentEventKind::Renewed => (
            "server.enrollment_renewed",
            "Signed device renewed its read-only generation under Master-issued token",
            "signed_device_renewal",
        ),
        EnrollmentEventKind::Revoked => (
            "server.enrollment_revoked",
            "Master revoked exact enrolled device generation",
            "master_revocation",
        ),
    };
    let event = ShipEvent {
        id: request,
        ship_id: ctx.ship_id(),
        topic: topic.into(),
        actor_pilot_id: ctx.user_id(),
        actor_kind: ctx.pilot_kind(),
        authorized_by_master_id: Some(ctx.user_id()),
        summary: summary.into(),
        payload_json: json!({"source":source,"resource_id":resource,
            "connector_id":connector,"generation_id":generation,"read_only":true}),
        created_at: now,
    };
    prepare_master_event(reader, snap, ctx, &event)
}

/// Reserve the canonical bounded Activity row under the same native fence as
/// a Master-authorized operation. The caller includes this returned row in its
/// atomic write alongside the operation's immutable intent.
pub(super) fn prepare_master_event(
    reader: &ShipAuthorityReader,
    snap: &Snapshot,
    ctx: &ShipContext,
    event: &ShipEvent,
) -> std::result::Result<(Option<(u64, u64)>, super::access::Row), StoreError> {
    use super::access::{NativeRows, typed_row};
    if !is_master(ctx)
        || snap.domain.require_master(ctx).is_err()
        || ctx.ship_id() != reader.scope.tenant
        || event.ship_id != ctx.ship_id()
        || event.authorized_by_master_id != Some(ctx.user_id())
        || event.id.is_nil()
        || event.actor_pilot_id.is_nil()
        || event.created_at == 0
        || !valid_topic(&event.topic)
        || !valid_text(&event.summary, 300)
    {
        return Err(StoreError::Denied);
    }
    let request = event.id;
    let owner = format!("@ship-event/{}", ctx.ship_id());
    let rows = NativeRows(reader.clone()).list::<ShipEvent>(snap, &owner, "SHIP_EVENT_V1")?;
    if rows.len() > RETAIN_LOGS {
        return Err(StoreError::Decode);
    }
    let mut seen = std::collections::HashSet::new();
    let mut oldest = None;
    let mut max_seq = 0u64;
    for (key, stored, rev, state) in &rows {
        let seq = state
            .strip_prefix("SEQ:")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .ok_or(StoreError::Decode)?;
        if key != &format!("@ship-event/{}", stored.value.id)
            || stored.value.ship_id != ctx.ship_id()
            || !seen.insert(seq)
        {
            return Err(StoreError::Decode);
        }
        if stored.value.id == request {
            return Err(StoreError::Conflict);
        }
        max_seq = max_seq.max(seq);
        if oldest.is_none_or(|(n, _, _, _)| seq < n) {
            oldest = Some((seq, stored.row, stored.version, *rev));
        }
    }
    let seq = max_seq.checked_add(1).ok_or(StoreError::Limit)?;
    let (reuse, rev) = if rows.len() == RETAIN_LOGS {
        let (_, row, version, rev) = oldest.ok_or(StoreError::Decode)?;
        (
            Some((row, version)),
            rev.checked_add(1).ok_or(StoreError::Limit)?,
        )
    } else {
        (None, 1)
    };
    let row = typed_row(
        format!("@ship-event/{request}"),
        owner,
        "SHIP_EVENT_V1",
        "ACTIVE",
        rev,
        event,
    )?
    .with_event_sequence(seq)?;
    Ok((reuse, row))
}

#[derive(Debug)]
pub enum AutomationError {
    Store(StoreError),
    Invalid(&'static str),
    Level3Required,
    Expired,
}
impl From<StoreError> for AutomationError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}
pub type Result<T> = std::result::Result<T, AutomationError>;

pub trait AutomationRecord: Serialize + DeserializeOwned + Clone {
    const KIND: &'static str;
    const PREFIX: &'static str;
    fn id(&self) -> Uuid;
    fn ship(&self) -> Option<Uuid>;
    fn created(&self) -> u64;
}

macro_rules! record {
    ($t:ty, $kind:literal, $prefix:literal, $ship:expr) => {
        impl AutomationRecord for $t {
            const KIND: &'static str = $kind;
            const PREFIX: &'static str = $prefix;
            fn id(&self) -> Uuid {
                self.id
            }
            fn ship(&self) -> Option<Uuid> {
                let f: fn(&Self) -> Option<Uuid> = $ship;
                f(self)
            }
            fn created(&self) -> u64 {
                self.created_at
            }
        }
    };
}
record!(ShipEvent, "SHIP_EVENT_V1", "@ship-event", |r| Some(
    r.ship_id
));
record!(
    WebhookSubscription,
    "WEBHOOK_SUBSCRIPTION_V1",
    "@webhook",
    |r| Some(r.ship_id)
);
record!(
    WebhookDelivery,
    "WEBHOOK_DELIVERY_V1",
    "@webhook-delivery",
    |_| None
);
record!(ApprovalRequest, "APPROVAL_REQUEST_V1", "@approval", |r| {
    Some(r.ship_id)
});
record!(
    ServerTransferJob,
    "SERVER_TRANSFER_V1",
    "@server-transfer",
    |r| Some(r.ship_id)
);

#[derive(Clone)]
struct Entry {
    row: u64,
    id: String,
    owner: String,
    body: String,
    kind: String,
    state: String,
    revision: i64,
    original: Option<u64>,
    removed: bool,
    dirty: bool,
}

pub struct Tx<'a> {
    reader: &'a ShipAuthorityReader,
    table: Session,
    snap: Snapshot,
    entries: HashMap<&'static str, Vec<Entry>>,
    next_row: u64,
}

fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
pub struct ShipAutomationStore(ShipAuthorityReader);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransferServer {
    pub id: Uuid,
    pub name: String,
    pub address: Option<String>,
}
use serde::Deserialize;

#[derive(Clone, Debug)]
pub struct TransferInput {
    pub source_server_id: Uuid,
    pub dest_server_id: Uuid,
    pub source_path: String,
    pub dest_path: String,
    pub executor_mode: ExecutorMode,
    pub simulate_ai: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TransferOutcome {
    pub transfer: ServerTransferJob,
    pub approval: Option<ApprovalRequest>,
    pub events: Vec<ShipEvent>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApprovalOutcome {
    pub approval: ApprovalRequest,
    pub transfer: Option<ServerTransferJob>,
    pub events: Vec<ShipEvent>,
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn is_master(ctx: &ShipContext) -> bool {
    ctx.role() == ShipRole::Master && ctx.pilot_kind() == PilotKind::Human
}

impl Tx<'_> {
    fn owner(&self, prefix: &str) -> String {
        format!("{prefix}/{}", self.reader.scope.tenant)
    }

    fn query(
        &self,
        owner: &str,
    ) -> std::result::Result<Vec<libssdb::client::MatchRow>, StoreError> {
        self.reader.admit()?;
        match self
            .table
            .submit_paginated(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 1,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(owner),
                    },
                    limit: LIST_LIMIT,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => Ok(Vec::new()),
            Outcome::Data { bytes, .. } => decode_matches(&bytes).map_err(|_| StoreError::Decode),
            _ => Err(StoreError::Decode),
        }
    }

    fn load<T: AutomationRecord>(&mut self) -> Result<()> {
        if self.entries.contains_key(T::KIND) {
            return Ok(());
        }
        let owner = self.owner(T::PREFIX);
        let rows = self.query(&owner)?;
        let mut entries = Vec::new();
        for r in rows {
            validate_intent_row(r.row, self.snap.next_row)?;
            let [
                Scalar::Text(id),
                Scalar::Text(own),
                Scalar::Text(body),
                Scalar::Text(kind),
                Scalar::Text(state),
                Scalar::Integer(revision),
            ] = r.values.as_slice()
            else {
                return Err(StoreError::Decode.into());
            };
            if own != &owner || kind != T::KIND || *revision <= 0 {
                return Err(StoreError::Denied.into());
            }
            let value: T = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
            if id != &format!("{}/{}", T::PREFIX, value.id())
                || value.ship().is_some_and(|s| s != self.reader.scope.tenant)
            {
                return Err(StoreError::Denied.into());
            }
            entries.push(Entry {
                row: r.row,
                id: id.clone(),
                owner: own.clone(),
                body: body.clone(),
                kind: kind.clone(),
                state: state.clone(),
                revision: *revision,
                original: Some(r.version),
                removed: false,
                dirty: false,
            });
        }
        self.entries.insert(T::KIND, entries);
        Ok(())
    }

    pub fn list<T: AutomationRecord>(&mut self) -> Result<Vec<T>> {
        self.load::<T>()?;
        let mut out = Vec::new();
        for e in &self.entries[T::KIND] {
            if !e.removed {
                let v: T = serde_json::from_str(&e.body).map_err(|_| StoreError::Decode)?;
                out.push((e.row, v));
            }
        }
        out.sort_by(|a, b| b.1.created().cmp(&a.1.created()).then(b.0.cmp(&a.0)));
        Ok(out.into_iter().map(|(_, v)| v).collect())
    }

    pub fn get<T: AutomationRecord>(&mut self, id: Uuid) -> Result<T> {
        self.list::<T>()?
            .into_iter()
            .find(|v| v.id() == id)
            .ok_or_else(|| StoreError::Missing.into())
    }

    fn put<T: AutomationRecord>(&mut self, v: &T, recycle: bool) -> Result<()> {
        self.load::<T>()?;
        if v.id().is_nil() || v.ship().is_some_and(|s| s != self.reader.scope.tenant) {
            return Err(StoreError::Denied.into());
        }
        let body = serde_json::to_string(v).map_err(|_| StoreError::Decode)?;
        if body.len() > 4000 {
            return Err(AutomationError::Invalid("record payload is too large"));
        }
        let id = format!("{}/{}", T::PREFIX, v.id());
        let owner = self.owner(T::PREFIX);

        // Recycled log rows are ordered by an internal monotonically increasing sequence
        // stored in the row state column, so retention remains correct across reuse.
        let entries = self.entries.get_mut(T::KIND).unwrap();
        if let Some(e) = entries.iter_mut().find(|e| !e.removed && e.id == id) {
            e.body = body;
            e.revision += 1;
            e.dirty = true;
            return Ok(());
        }
        let live = entries.iter().filter(|e| !e.removed).count();
        if recycle {
            let seq = entries
                .iter()
                .filter_map(|e| {
                    e.state
                        .strip_prefix("SEQ:")
                        .and_then(|s| s.parse::<u64>().ok())
                })
                .max()
                .unwrap_or(0)
                + 1;
            if live >= RETAIN_LOGS {
                let idx = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| !e.removed && e.original.is_some() && !e.dirty)
                    .min_by_key(|(_, e)| {
                        e.state
                            .strip_prefix("SEQ:")
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0)
                    })
                    .map(|(i, _)| i)
                    .ok_or(StoreError::Limit)?;
                let e = &mut entries[idx];
                e.id = id;
                e.body = body;
                e.state = format!("SEQ:{seq}");
                e.revision += 1;
                e.dirty = true;
                return Ok(());
            }
            if self.next_row > crate::schema::MAX_STORED_ROWS {
                return Err(StoreError::Limit.into());
            }
            let row = self.next_row;
            self.next_row += 1;
            entries.push(Entry {
                row,
                id,
                owner,
                body,
                kind: T::KIND.into(),
                state: format!("SEQ:{seq}"),
                revision: 1,
                original: None,
                removed: false,
                dirty: true,
            });
            return Ok(());
        }

        // Reuse rows freed by deleted webhooks.
        if let Some(e) = entries
            .iter_mut()
            .find(|e| e.removed && e.original.is_some())
        {
            e.id = id;
            e.body = body;
            e.removed = false;
            e.dirty = true;
            e.revision += 1;
            return Ok(());
        }
        if self.next_row > crate::schema::MAX_STORED_ROWS {
            return Err(StoreError::Limit.into());
        }
        let row = self.next_row;
        self.next_row += 1;
        entries.push(Entry {
            row,
            id,
            owner,
            body,
            kind: T::KIND.into(),
            state: "ACTIVE".into(),
            revision: 1,
            original: None,
            removed: false,
            dirty: true,
        });
        Ok(())
    }

    fn remove<T: AutomationRecord>(&mut self, id: Uuid) -> Result<()> {
        self.load::<T>()?;
        let key = format!("{}/{}", T::PREFIX, id);
        let e = self
            .entries
            .get_mut(T::KIND)
            .unwrap()
            .iter_mut()
            .find(|e| !e.removed && e.id == key)
            .ok_or(StoreError::Missing)?;
        e.removed = true;
        e.dirty = true;
        Ok(())
    }

    fn event(
        &mut self,
        topic: &str,
        actor: Uuid,
        kind: PilotKind,
        master: Option<Uuid>,
        summary: &str,
        payload: Value,
        now: u64,
    ) -> Result<ShipEvent> {
        let e = ShipEvent {
            id: Uuid::new_v4(),
            ship_id: self.reader.scope.tenant,
            topic: topic.into(),
            actor_pilot_id: actor,
            actor_kind: kind,
            authorized_by_master_id: master,
            summary: truncate(summary, 300),
            payload_json: payload,
            created_at: now,
        };
        if !valid_topic(&e.topic) || now == 0 {
            return Err(AutomationError::Invalid("invalid event"));
        }
        self.put(&e, true)?;
        Ok(e)
    }

    fn master(&self) -> Result<ShipMembership> {
        self.snap
            .members
            .iter()
            .map(|m| &m.member)
            .find(|m| m.active && m.role == ShipRole::Master)
            .cloned()
            .ok_or_else(|| StoreError::Denied.into())
    }

    fn servers(&self) -> Result<Vec<TransferServer>> {
        let ship = self.reader.scope.tenant;
        let mut out = Vec::new();
        for (prefix, kind) in [("@resource", "RESOURCE_V1"), ("@connector", "CONNECTOR_V1")] {
            let owner = format!("{prefix}/{ship}");
            for r in self.query(&owner)? {
                validate_intent_row(r.row, self.snap.next_row)?;
                let [
                    Scalar::Text(_),
                    Scalar::Text(_),
                    Scalar::Text(body),
                    Scalar::Text(k),
                    Scalar::Text(state),
                    _,
                ] = r.values.as_slice()
                else {
                    return Err(StoreError::Decode.into());
                };
                if k != kind || state != "ACTIVE" {
                    continue;
                }
                let v: Value = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
                if kind == "RESOURCE_V1" {
                    let rec = &v["record"];
                    if v["active"] == true
                        && rec["ship_id"] == json!(ship)
                        && rec["resource_type"]["id"] == "server"
                    {
                        if let Some(id) = rec["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                            out.push(TransferServer {
                                id,
                                name: rec["name"].as_str().unwrap_or("server").into(),
                                address: None,
                            });
                        }
                    }
                } else if v["ship_id"] == json!(ship)
                    && v["enabled"] == true
                    && matches!(v["transport"].as_str(), Some("ssh") | Some("native_server"))
                {
                    if let Some(id) = v["id"].as_str().and_then(|s| Uuid::parse_str(s).ok()) {
                        let endpoint = v["endpoint_url"].as_str().unwrap_or("");
                        let rest = endpoint.split_once("://").map(|x| x.1).unwrap_or(endpoint);
                        let authority = rest.split('/').next().unwrap_or("");
                        let host = authority.rsplit('@').next().unwrap_or("");
                        out.push(TransferServer {
                            id,
                            name: v["name"].as_str().unwrap_or("server").into(),
                            address: if host.is_empty() {
                                None
                            } else {
                                Some(truncate(host, 120))
                            },
                        });
                    }
                }
            }
        }
        Ok(out)
    }
}

impl ShipAutomationStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> std::result::Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }

    fn begin(&self, ctx: &ShipContext) -> Result<Tx<'_>> {
        if ctx.ship_id() != self.0.scope.tenant {
            return Err(StoreError::Denied.into());
        }
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let next_row = snap.next_row;
        Ok(Tx {
            reader: &self.0,
            table,
            snap,
            entries: HashMap::new(),
            next_row,
        })
    }

    fn read<R>(&self, ctx: &ShipContext, f: impl FnOnce(&mut Tx<'_>) -> Result<R>) -> Result<R> {
        let _g = lock();
        let mut tx = self.begin(ctx)?;
        f(&mut tx)
    }

    fn write<R>(&self, ctx: &ShipContext, f: impl FnOnce(&mut Tx<'_>) -> Result<R>) -> Result<R> {
        let _g = lock();
        let mut tx = self.begin(ctx)?;
        let result = f(&mut tx)?;
        let mut changed: Vec<Entry> = tx
            .entries
            .values()
            .flatten()
            .filter(|e| e.dirty)
            .cloned()
            .collect();
        if changed.is_empty() {
            return Ok(result);
        }
        changed.sort_by_key(|e| e.row);
        let ship = self.0.scope.tenant.to_string();
        let next = tx.next_row.to_string();
        let policy = i64::try_from(self.0.scope.policy_revision).map_err(|_| StoreError::Limit)?;
        let fence = [
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship),
            ScalarRef::Text(&next),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(policy),
        ];
        let refs: Vec<[ScalarRef<'_>; 6]> = changed
            .iter()
            .map(|e| {
                [
                    ScalarRef::Text(&e.id),
                    ScalarRef::Text(&e.owner),
                    ScalarRef::Text(&e.body),
                    ScalarRef::Text(&e.kind),
                    ScalarRef::Text(&e.state),
                    ScalarRef::Integer(e.revision),
                ]
            })
            .collect();
        let mut changes = vec![Change::Update {
            row: FENCE_ROW,
            version: tx.snap.fence_version,
            values: &fence,
        }];
        for (e, r) in changed.iter().zip(refs.iter()) {
            match (e.original, e.removed) {
                (Some(version), true) => changes.push(Change::Remove {
                    row: e.row,
                    version,
                }),
                (Some(version), false) => changes.push(Change::Update {
                    row: e.row,
                    version,
                    values: r,
                }),
                (None, false) => changes.push(Change::Insert {
                    row: e.row,
                    values: r,
                }),
                (None, true) => {}
            }
        }
        if changes.len() > 16 {
            return Err(StoreError::Limit.into());
        }
        self.0.admit()?;
        match tx.table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(result),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict.into()),
            _ => Err(StoreError::Engine("automation commit outcome unknown".into()).into()),
        }
    }

    pub fn append_event(
        &self,
        ctx: &ShipContext,
        topic: &str,
        summary: &str,
        payload: Value,
        now: u64,
    ) -> Result<ShipEvent> {
        self.write(ctx, |tx| {
            let master = is_master(ctx).then(|| ctx.user_id());
            tx.event(
                topic,
                ctx.user_id(),
                ctx.pilot_kind(),
                master,
                summary,
                payload,
                now,
            )
        })
    }

    pub fn list_events(&self, ctx: &ShipContext, limit: usize) -> Result<Vec<ShipEvent>> {
        self.read(ctx, |tx| {
            tx.load::<ShipEvent>()?;
            let mut rows: Vec<(u64, ShipEvent)> = Vec::new();
            for e in &tx.entries[ShipEvent::KIND] {
                if e.removed {
                    continue;
                }
                let v: ShipEvent = serde_json::from_str(&e.body).map_err(|_| StoreError::Decode)?;
                if is_master(ctx) || v.actor_pilot_id == ctx.user_id() {
                    let seq = e
                        .state
                        .strip_prefix("SEQ:")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    rows.push((seq, v));
                }
            }
            rows.sort_by(|a, b| b.0.cmp(&a.0));
            Ok(rows
                .into_iter()
                .take(limit.min(RETAIN_LOGS))
                .map(|x| x.1)
                .collect())
        })
    }

    pub fn list_webhooks(&self, ctx: &ShipContext) -> Result<Vec<WebhookSubscription>> {
        require_human_master(ctx)?;
        self.read(ctx, |tx| tx.list())
    }

    pub fn create_webhook(
        &self,
        ctx: &ShipContext,
        vault: Option<&VaultStore>,
        mut subscription: WebhookSubscription,
        new_secret: Option<&[u8]>,
    ) -> Result<(WebhookSubscription, ShipEvent)> {
        require_human_master(ctx)?;
        if subscription.ship_id != ctx.ship_id() {
            return Err(StoreError::Denied.into());
        }
        if new_secret.is_some() && subscription.secret_ref.is_some() {
            return Err(AutomationError::Invalid(
                "provide either a new signing secret or an existing vault reference",
            ));
        }
        if !subscription.validate() {
            return Err(AutomationError::Invalid(
                "invalid webhook name, URL, or topics",
            ));
        }
        if let Some(secret) = new_secret {
            if secret.len() < 16 || secret.len() > 512 {
                return Err(AutomationError::Invalid(
                    "webhook signing secret must be between 16 and 512 bytes",
                ));
            }
        }
        if let Some(id) = subscription.secret_ref {
            check_webhook_secret(vault, ctx.ship_id(), id)?;
        }
        self.write(ctx, |tx| {
            if tx.list::<WebhookSubscription>()?.len() >= 20 {
                return Err(AutomationError::Invalid(
                    "a Ship can have at most 20 webhook subscriptions",
                ));
            }
            if let Some(secret) = new_secret {
                let v = vault.ok_or(StoreError::Vault)?;
                let label = truncate(&format!("Webhook {}", subscription.name), 120);
                let meta = v.put_secret(
                    ctx.ship_id(),
                    label,
                    SecretKind::WebhookSecret,
                    secret,
                    subscription.created_at,
                )?;
                subscription.secret_ref = Some(meta.secret_id);
            }
            tx.put(&subscription, false)?;
            let e = tx.event(
                "webhook.created",
                ctx.user_id(),
                ctx.pilot_kind(),
                Some(ctx.user_id()),
                &format!("Webhook subscription created: {}", subscription.name),
                json!({"subscription_id": subscription.id}),
                subscription.created_at,
            )?;
            Ok((subscription.clone(), e))
        })
    }

    pub fn update_webhook(
        &self,
        ctx: &ShipContext,
        vault: Option<&VaultStore>,
        subscription: WebhookSubscription,
        now: u64,
    ) -> Result<(WebhookSubscription, ShipEvent)> {
        require_human_master(ctx)?;
        if !subscription.validate() || subscription.ship_id != ctx.ship_id() {
            return Err(AutomationError::Invalid("invalid webhook subscription"));
        }
        if let Some(id) = subscription.secret_ref {
            check_webhook_secret(vault, ctx.ship_id(), id)?;
        }
        self.write(ctx, |tx| {
            let old: WebhookSubscription = tx.get(subscription.id)?;
            let mut next = subscription.clone();
            next.created_at = old.created_at;
            tx.put(&next, false)?;
            let e = tx.event(
                "webhook.updated",
                ctx.user_id(),
                ctx.pilot_kind(),
                Some(ctx.user_id()),
                &format!(
                    "Webhook {} {}",
                    next.name,
                    if next.enabled { "enabled" } else { "disabled" }
                ),
                json!({"subscription_id": next.id, "enabled": next.enabled}),
                now,
            )?;
            Ok((next, e))
        })
    }

    pub fn toggle_webhook(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        enabled: Option<bool>,
        now: u64,
    ) -> Result<(WebhookSubscription, ShipEvent)> {
        require_human_master(ctx)?;
        self.write(ctx, |tx| {
            let mut w: WebhookSubscription = tx.get(id)?;
            w.enabled = enabled.unwrap_or(!w.enabled);
            tx.put(&w, false)?;
            let e = tx.event(
                "webhook.toggled",
                ctx.user_id(),
                ctx.pilot_kind(),
                Some(ctx.user_id()),
                &format!(
                    "Webhook {} {}",
                    w.name,
                    if w.enabled { "enabled" } else { "disabled" }
                ),
                json!({"subscription_id": w.id, "enabled": w.enabled}),
                now,
            )?;
            Ok((w, e))
        })
    }

    pub fn delete_webhook(&self, ctx: &ShipContext, id: Uuid, now: u64) -> Result<ShipEvent> {
        require_human_master(ctx)?;
        self.write(ctx, |tx| {
            let w: WebhookSubscription = tx.get(id)?;
            tx.remove::<WebhookSubscription>(id)?;
            tx.event(
                "webhook.deleted",
                ctx.user_id(),
                ctx.pilot_kind(),
                Some(ctx.user_id()),
                &format!("Webhook subscription deleted: {}", w.name),
                json!({"subscription_id": id}),
                now,
            )
        })
    }

    pub fn record_delivery(
        &self,
        ctx: &ShipContext,
        delivery: &WebhookDelivery,
    ) -> Result<WebhookDelivery> {
        self.write(ctx, |tx| {
            let existing = tx
                .list::<WebhookDelivery>()?
                .into_iter()
                .find(|d| d.id == delivery.id);
            if let Some(old) = existing {
                if old.subscription_id != delivery.subscription_id
                    || old.event_id != delivery.event_id
                {
                    return Err(StoreError::Conflict.into());
                }
            } else {
                let _: WebhookSubscription = tx.get(delivery.subscription_id)?;
            }
            tx.put(delivery, true)?;
            Ok(delivery.clone())
        })
    }

    pub fn list_deliveries(&self, ctx: &ShipContext) -> Result<Vec<WebhookDelivery>> {
        require_human_master(ctx)?;
        self.read(ctx, |tx| tx.list())
    }

    /// Background delivery rechecks that the subscription still exists and is enabled.
    pub fn delivery_subscription(
        &self,
        ctx: &ShipContext,
        id: Uuid,
    ) -> Result<Option<WebhookSubscription>> {
        self.read(ctx, |tx| {
            Ok(tx
                .list::<WebhookSubscription>()?
                .into_iter()
                .find(|w| w.id == id && w.enabled))
        })
    }

    pub fn matching_webhooks(
        &self,
        ctx: &ShipContext,
        topic: &str,
    ) -> Result<Vec<WebhookSubscription>> {
        self.read(ctx, |tx| {
            Ok(tx
                .list::<WebhookSubscription>()?
                .into_iter()
                .filter(|w| w.matches(topic))
                .collect())
        })
    }

    pub fn create_approval(
        &self,
        ctx: &ShipContext,
        radio: &RadioStore,
        action_kind: &str,
        target_summary: &str,
        payload: Value,
        simulate_ai: bool,
        now: u64,
    ) -> Result<(ApprovalRequest, ShipEvent)> {
        if simulate_ai {
            require_human_master(ctx)?;
        }
        if !valid_topic(action_kind) || !valid_text(target_summary, 300) || now == 0 {
            return Err(AutomationError::Invalid(
                "invalid approval action or target summary",
            ));
        }
        if radio.ship_id() != ctx.ship_id() {
            return Err(StoreError::Denied.into());
        }
        let kind = if simulate_ai {
            PilotKind::AiAgent
        } else {
            ctx.pilot_kind()
        };
        let mut payload = payload;
        if simulate_ai {
            payload = json!({"simulated": true, "request": payload});
        }
        let approval = ApprovalRequest {
            id: Uuid::new_v4(),
            ship_id: ctx.ship_id(),
            requested_by_pilot_id: ctx.user_id(),
            requested_by_kind: kind,
            action_kind: action_kind.into(),
            target_summary: target_summary.trim().into(),
            payload_json: payload,
            status: ApprovalStatus::Pending,
            decided_by_master_id: None,
            decision_note: None,
            created_at: now,
            decided_at: None,
            acted_by_pilot_id: Some(ctx.user_id()),
            authorized_by_master_id: None,
        };
        let event = self.write(ctx, |tx| {
            tx.put(&approval, false)?;
            let master = tx.master()?;
            notify_master(radio, &approval, master.user_id)?;
            tx.event(
                "approval.requested",
                approval.requested_by_pilot_id,
                kind,
                None,
                &format!(
                    "Master approval requested: {} — {}",
                    approval.action_kind, approval.target_summary
                ),
                json!({"approval_id": approval.id, "action_kind": approval.action_kind}),
                now,
            )
        })?;
        Ok((approval, event))
    }

    pub fn list_approvals(&self, ctx: &ShipContext, now: u64) -> Result<Vec<ApprovalRequest>> {
        let all: Vec<ApprovalRequest> = self.read(ctx, |tx| tx.list())?;
        let expired = all.iter().any(|a| {
            a.status == ApprovalStatus::Pending
                && now >= a.created_at.saturating_add(APPROVAL_TTL_SECONDS)
        });
        let mut all = if expired {
            self.write(ctx, |tx| {
                let mut list: Vec<ApprovalRequest> = tx.list()?;
                let mut changed = 0;
                for a in &mut list {
                    if changed < 5
                        && a.status == ApprovalStatus::Pending
                        && now >= a.created_at.saturating_add(APPROVAL_TTL_SECONDS)
                    {
                        a.status = ApprovalStatus::Expired;
                        a.decided_at = Some(now);
                        tx.put(a, false)?;
                        fail_linked_transfer(tx, a, "Approval request expired", now)?;
                        changed += 1;
                    }
                }
                Ok(list)
            })?
        } else {
            all
        };
        if !is_master(ctx) {
            all.retain(|a| a.requested_by_pilot_id == ctx.user_id());
        }
        Ok(all)
    }

    pub fn decide_approval(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        approve: bool,
        note: Option<String>,
        entitlements: Option<&ShipEntitlements>,
        now: u64,
    ) -> Result<ApprovalOutcome> {
        require_human_master(ctx)?;
        if note.as_ref().is_some_and(|n| n.len() > 500) {
            return Err(AutomationError::Invalid("decision note is too long"));
        }
        let out = self.write(ctx, |tx| {
            let mut a: ApprovalRequest = tx.get(id)?;
            if a.status != ApprovalStatus::Pending {
                return Err(StoreError::Conflict.into());
            }
            let expired = now >= a.created_at.saturating_add(APPROVAL_TTL_SECONDS);
            a.status = if expired {
                ApprovalStatus::Expired
            } else if approve {
                ApprovalStatus::Approved
            } else {
                ApprovalStatus::Denied
            };
            a.decided_at = Some(now);
            a.decision_note = note.clone();
            if !expired {
                a.decided_by_master_id = Some(ctx.user_id());
            }
            a.acted_by_pilot_id = Some(a.requested_by_pilot_id);
            a.authorized_by_master_id =
                (a.status == ApprovalStatus::Approved).then(|| ctx.user_id());

            let mut transfer = None;
            if a.action_kind == "transfer.execute" {
                if let Some(tid) = linked_transfer(&a) {
                    let mut t: ServerTransferJob = tx.get(tid)?;
                    if t.status != TransferStatus::PendingApproval {
                        return Err(StoreError::Conflict.into());
                    }
                    match a.status {
                        ApprovalStatus::Approved => {
                            let e = entitlements.ok_or(StoreError::Missing)?;
                            if e.ship_id != ctx.ship_id() {
                                return Err(StoreError::Denied.into());
                            }
                            if transfer_allowed(e, t.executor_mode) {
                                let servers = tx.servers()?;
                                if !servers.iter().any(|s| s.id == t.source_server_id)
                                    || !servers.iter().any(|s| s.id == t.dest_server_id)
                                {
                                    return Err(AutomationError::Invalid(
                                        "source or destination server is no longer active",
                                    ));
                                }
                                t.status = TransferStatus::Queued;
                                t.authorized_by_master_id = Some(ctx.user_id());
                                t.note = Some(format!(
                                    "{} Approved by Master {}.",
                                    t.note.clone().unwrap_or_default(),
                                    ctx.user_id()
                                ));
                            } else {
                                t.status = TransferStatus::BlockedByTier;
                                t.note = Some(
                                    "Level3Required: upgrade the Ship to Level3Pro50G to use the Level 3 backend executor."
                                        .into(),
                                );
                            }
                        }
                        _ => {
                            t.status = TransferStatus::Failed;
                            t.note = Some(if expired {
                                "Approval request expired; transfer not executed.".into()
                            } else {
                                "Transfer denied by Master; transfer not executed.".into()
                            });
                        }
                    }
                    t.updated_at = now;
                    tx.put(&t, false)?;
                    transfer = Some(t);
                }
            }
            tx.put(&a, false)?;
            let topic = match a.status {
                ApprovalStatus::Approved => "approval.approved",
                ApprovalStatus::Denied => "approval.denied",
                _ => "approval.expired",
            };
            let e = tx.event(
                topic,
                a.requested_by_pilot_id,
                a.requested_by_kind,
                a.authorized_by_master_id,
                &format!("{}: {} — {}", topic, a.action_kind, a.target_summary),
                json!({
                    "approval_id": a.id,
                    "acted_by_pilot_id": a.acted_by_pilot_id,
                    "authorized_by_master_id": a.authorized_by_master_id,
                    "decided_by_master_id": a.decided_by_master_id,
                    "transfer_id": transfer.as_ref().map(|t| t.id),
                }),
                now,
            )?;
            Ok(ApprovalOutcome {
                approval: a,
                transfer,
                events: vec![e],
            })
        })?;
        if out.approval.status == ApprovalStatus::Expired {
            return Err(AutomationError::Expired);
        }
        Ok(out)
    }

    /// Consume a single approved, non-transfer request for the exact action and payload.
    pub fn consume_approval(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        action_kind: &str,
        payload: &Value,
        now: u64,
    ) -> Result<(ApprovalRequest, ShipEvent)> {
        self.write(ctx, |tx| {
            let mut a: ApprovalRequest = tx.get(id)?;
            if a.requested_by_pilot_id != ctx.user_id()
                || a.status != ApprovalStatus::Approved
                || a.action_kind != action_kind
                || &a.payload_json != payload
                || a.authorized_by_master_id.is_none()
                || a.acted_by_pilot_id != Some(ctx.user_id())
            {
                return Err(StoreError::Denied.into());
            }
            let master = tx.master()?;
            if Some(master.user_id) != a.authorized_by_master_id
                || master.pilot_kind != PilotKind::Human
            {
                return Err(StoreError::Denied.into());
            }
            if now >= a.created_at.saturating_add(APPROVAL_TTL_SECONDS) {
                return Err(AutomationError::Expired);
            }
            // A consumed approval cannot be replayed.
            a.status = ApprovalStatus::Expired;
            tx.put(&a, false)?;
            let e = tx.event(
                "approval.consumed",
                ctx.user_id(),
                ctx.pilot_kind(),
                a.authorized_by_master_id,
                &format!("Approved action authorized: {}", a.action_kind),
                json!({
                    "approval_id": a.id,
                    "acted_by_pilot_id": ctx.user_id(),
                    "authorized_by_master_id": a.authorized_by_master_id,
                }),
                now,
            )?;
            Ok((a, e))
        })
    }

    pub fn transfer_servers(&self, ctx: &ShipContext) -> Result<Vec<TransferServer>> {
        self.read(ctx, |tx| tx.servers())
    }

    pub fn list_transfers(&self, ctx: &ShipContext) -> Result<Vec<ServerTransferJob>> {
        self.read(ctx, |tx| {
            let mut list: Vec<ServerTransferJob> = tx.list()?;
            if !is_master(ctx) {
                list.retain(|t| t.requested_by_pilot_id == ctx.user_id());
            }
            Ok(list)
        })
    }

    pub fn create_transfer(
        &self,
        ctx: &ShipContext,
        radio: Option<&RadioStore>,
        entitlements: &ShipEntitlements,
        input: TransferInput,
        now: u64,
    ) -> Result<TransferOutcome> {
        if entitlements.ship_id != ctx.ship_id() {
            return Err(StoreError::Denied.into());
        }
        if input.simulate_ai {
            require_human_master(ctx)?;
        }
        if input.source_server_id.is_nil()
            || input.dest_server_id.is_nil()
            || !valid_transfer_path(&input.source_path)
            || !valid_transfer_path(&input.dest_path)
            || now == 0
        {
            return Err(AutomationError::Invalid(
                "select source and destination servers and absolute paths without . or .. segments",
            ));
        }
        if input.source_server_id == input.dest_server_id && input.source_path == input.dest_path {
            return Err(AutomationError::Invalid(
                "source and destination must differ",
            ));
        }
        let kind = if input.simulate_ai {
            PilotKind::AiAgent
        } else {
            ctx.pilot_kind()
        };
        self.write(ctx, |tx| {
            let servers = tx.servers()?;
            let source = servers
                .iter()
                .find(|s| s.id == input.source_server_id)
                .ok_or(AutomationError::Invalid(
                    "source server is not an active server on this Ship",
                ))?;
            let dest = servers
                .iter()
                .find(|s| s.id == input.dest_server_id)
                .ok_or(AutomationError::Invalid(
                    "destination server is not an active server on this Ship",
                ))?;
            let src_addr = truncate(source.address.as_deref().unwrap_or(&source.name), 100);
            let dst_addr = truncate(dest.address.as_deref().unwrap_or(&dest.name), 100);
            let mode_note = match input.executor_mode {
                ExecutorMode::LocalDirect => format!(
                    "LocalDirect: IP 1 -> IP 2 direct transfer ({src_addr} -> {dst_addr}); no backend relay."
                ),
                ExecutorMode::Level3BackendExecutor => format!(
                    "Level3BackendExecutor: backend transfer ({src_addr} -> {dst_addr})."
                ),
            };
            let allowed = transfer_allowed(entitlements, input.executor_mode);
            let needs_approval = requires_master_approval(kind, "transfer.execute")
                || (kind == PilotKind::Human && !is_master(ctx));
            let status = if !allowed {
                TransferStatus::BlockedByTier
            } else if needs_approval {
                TransferStatus::PendingApproval
            } else {
                TransferStatus::Queued
            };
            let note = match status {
                TransferStatus::BlockedByTier => format!(
                    "{mode_note} Level3Required: upgrade the Ship to Level3Pro50G."
                ),
                TransferStatus::PendingApproval => {
                    format!("{mode_note} Waiting for Master approval.")
                }
                _ => format!("{mode_note} Queued; no bytes have been transferred yet."),
            };
            let job = ServerTransferJob {
                id: Uuid::new_v4(),
                ship_id: ctx.ship_id(),
                source_server_id: input.source_server_id,
                dest_server_id: input.dest_server_id,
                source_path: input.source_path.clone(),
                dest_path: input.dest_path.clone(),
                executor_mode: input.executor_mode,
                requested_by_pilot_id: ctx.user_id(),
                authorized_by_master_id: (status == TransferStatus::Queued)
                    .then(|| ctx.user_id()),
                status,
                bytes_transferred: 0,
                note: Some(note),
                created_at: now,
                updated_at: now,
            };
            tx.put(&job, false)?;
            let mut approval = None;
            let mut events = Vec::new();
            if status == TransferStatus::PendingApproval {
                let radio = radio.ok_or(AutomationError::Invalid(
                    "Radio is unavailable; approval request cannot notify the Master",
                ))?;
                if radio.ship_id() != ctx.ship_id() {
                    return Err(StoreError::Denied.into());
                }
                let a = ApprovalRequest {
                    id: Uuid::new_v4(),
                    ship_id: ctx.ship_id(),
                    requested_by_pilot_id: ctx.user_id(),
                    requested_by_kind: kind,
                    action_kind: "transfer.execute".into(),
                    target_summary: truncate(
                        &format!(
                            "{}:{} -> {}:{}",
                            source.name, input.source_path, dest.name, input.dest_path
                        ),
                        300,
                    ),
                    payload_json: json!({
                        "transfer_id": job.id,
                        "executor_mode": job.executor_mode,
                        "simulated": input.simulate_ai,
                    }),
                    status: ApprovalStatus::Pending,
                    decided_by_master_id: None,
                    decision_note: None,
                    created_at: now,
                    decided_at: None,
                    acted_by_pilot_id: Some(ctx.user_id()),
                    authorized_by_master_id: None,
                };
                tx.put(&a, false)?;
                let master = tx.master()?;
                notify_master(radio, &a, master.user_id)?;
                approval = Some(a);
            }
            let topic = match status {
                TransferStatus::BlockedByTier => "transfer.blocked",
                TransferStatus::PendingApproval => "transfer.pending_approval",
                _ => "transfer.queued",
            };
            events.push(tx.event(
                topic,
                ctx.user_id(),
                kind,
                job.authorized_by_master_id,
                &format!(
                    "Server transfer {}: {} -> {}",
                    match status {
                        TransferStatus::BlockedByTier => "blocked by subscription tier",
                        TransferStatus::PendingApproval => "awaiting Master approval",
                        _ => "queued",
                    },
                    source.name,
                    dest.name
                ),
                json!({
                    "transfer_id": job.id,
                    "executor_mode": job.executor_mode,
                    "status": job.status,
                    "approval_id": approval.as_ref().map(|a| a.id),
                    "acted_by_pilot_id": ctx.user_id(),
                    "authorized_by_master_id": job.authorized_by_master_id,
                }),
                now,
            )?);
            Ok(TransferOutcome {
                transfer: job,
                approval,
                events,
            })
        })
    }

    /// Atomically claim a queued transfer for execution after rechecking entitlements.
    pub fn start_transfer(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        entitlements: &ShipEntitlements,
        now: u64,
    ) -> Result<(ServerTransferJob, ShipEvent)> {
        require_human_master(ctx)?;
        if entitlements.ship_id != ctx.ship_id() {
            return Err(StoreError::Denied.into());
        }
        self.write(ctx, |tx| {
            let mut t: ServerTransferJob = tx.get(id)?;
            if t.status != TransferStatus::Queued || t.authorized_by_master_id.is_none() {
                return Err(StoreError::Conflict.into());
            }
            if !transfer_allowed(entitlements, t.executor_mode) {
                return Err(AutomationError::Level3Required);
            }
            t.status = TransferStatus::Running;
            t.updated_at = now;
            tx.put(&t, false)?;
            let e = tx.event(
                "transfer.running",
                t.requested_by_pilot_id,
                tx.kind_of(t.requested_by_pilot_id),
                t.authorized_by_master_id,
                "Server transfer started",
                json!({"transfer_id": t.id, "executor_mode": t.executor_mode}),
                now,
            )?;
            Ok((t, e))
        })
    }

    pub fn finish_transfer(
        &self,
        ctx: &ShipContext,
        id: Uuid,
        result: std::result::Result<u64, String>,
        now: u64,
    ) -> Result<(ServerTransferJob, ShipEvent)> {
        require_human_master(ctx)?;
        self.write(ctx, |tx| {
            let mut t: ServerTransferJob = tx.get(id)?;
            if t.status != TransferStatus::Running {
                return Err(StoreError::Conflict.into());
            }
            match result {
                Ok(bytes) => {
                    t.status = TransferStatus::Completed;
                    t.bytes_transferred = bytes;
                    t.note = Some(format!(
                        "{} Completed: {bytes} bytes.",
                        truncate(t.note.as_deref().unwrap_or(""), 700)
                    ));
                }
                Err(error) => {
                    t.status = TransferStatus::Failed;
                    t.note = Some(format!(
                        "{} Failed: {}",
                        truncate(t.note.as_deref().unwrap_or(""), 700),
                        truncate(&error, 200)
                    ));
                }
            }
            t.updated_at = now;
            tx.put(&t, false)?;
            let topic = if t.status == TransferStatus::Completed {
                "transfer.completed"
            } else {
                "transfer.failed"
            };
            let e = tx.event(
                topic,
                t.requested_by_pilot_id,
                tx.kind_of(t.requested_by_pilot_id),
                t.authorized_by_master_id,
                topic,
                json!({"transfer_id": t.id, "bytes_transferred": t.bytes_transferred}),
                now,
            )?;
            Ok((t, e))
        })
    }
}

impl Tx<'_> {
    fn kind_of(&self, pilot: Uuid) -> PilotKind {
        self.snap
            .members
            .iter()
            .find(|m| m.member.user_id == pilot)
            .map(|m| m.member.pilot_kind)
            .unwrap_or(PilotKind::Human)
    }
}

impl crate::ship_authority::connectors::ShipConnectorStore {
    pub fn automation(&self) -> ShipAutomationStore {
        ShipAutomationStore(self.0.clone())
    }
}

pub fn require_human_master(ctx: &ShipContext) -> Result<()> {
    if is_master(ctx) {
        Ok(())
    } else {
        Err(StoreError::Denied.into())
    }
}

fn check_webhook_secret(vault: Option<&VaultStore>, ship: Uuid, id: Uuid) -> Result<()> {
    let v = vault.ok_or(StoreError::Vault)?;
    let meta = v
        .get_secret_metadata(ship, id)?
        .ok_or(AutomationError::Invalid(
            "webhook secret reference does not exist on this Ship",
        ))?;
    if meta.kind != SecretKind::WebhookSecret {
        return Err(AutomationError::Invalid(
            "vault reference is not a webhook signing secret",
        ));
    }
    Ok(())
}

fn notify_master(radio: &RadioStore, a: &ApprovalRequest, master: Uuid) -> Result<()> {
    radio.create_inbox_item(RadioInboxItem {
        id: Uuid::new_v4(),
        recipient_pilot_id: master,
        ship_id: a.ship_id,
        kind: InboxItemKind::ApprovalRequest,
        sender_pilot_id: a.requested_by_pilot_id,
        subject: truncate(&format!("Approval requested: {}", a.action_kind), 200),
        body: truncate(
            &format!(
                "{}
Approval ID: {}
Review this request in Gateway → AI Pilot Approvals.",
                a.target_summary, a.id
            ),
            2048,
        ),
        read: false,
        created_at: a.created_at,
    })?;
    Ok(())
}

fn linked_transfer(a: &ApprovalRequest) -> Option<Uuid> {
    a.payload_json
        .get("transfer_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
}

fn fail_linked_transfer(
    tx: &mut Tx<'_>,
    a: &ApprovalRequest,
    reason: &str,
    now: u64,
) -> Result<()> {
    if a.action_kind == "transfer.execute" {
        if let Some(id) = linked_transfer(a) {
            let mut t: ServerTransferJob = tx.get(id)?;
            if t.status == TransferStatus::PendingApproval {
                t.status = TransferStatus::Failed;
                t.note = Some(reason.into());
                t.updated_at = now;
                tx.put(&t, false)?;
            }
        }
    }
    Ok(())
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests;
