//! Phase 3 db-ship connector metadata and dynamic tool/model registry.
//! Stores ConnectorRecord and DynamicToolRecord in db-ship under isolated
//! @connector/<ship> and @dtool/<ship>/<connector> owner namespaces.
//! Plaintext secrets are NEVER stored here — only secret_ref_id pointing to db-vault.

use super::*;
use arcum_domain::connectors::{ConnectorRecord, DynamicToolRecord};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{HashMap, HashSet};

const CONNECTOR_KIND: &str = "CONNECTOR_V1";
const DYNAMIC_TOOL_KIND: &str = "DYNAMIC_TOOL_V1";
const CONNECTOR_GRANT_KIND: &str = "CONNECTOR_GRANT_V1";
const CONNECTOR_LOG_KIND: &str = "CONNECTOR_LOG_V1";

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

#[derive(Clone)]
pub struct ShipConnectorStore(pub(super) ShipAuthorityReader);

impl ShipConnectorStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }

    fn connector_owner(ship: Uuid) -> String {
        format!("@connector/{ship}")
    }

    fn tool_owner(ship: Uuid, connector: Uuid) -> String {
        format!("@dtool/{ship}/{connector}")
    }

    fn verify_ctx(&self, ctx: &ShipContext) -> Result<(), StoreError> {
        if ctx.ship_id() != self.0.scope.tenant
            || ctx.policy_revision() != self.0.scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        Ok(())
    }

    pub fn create_connector(
        &self,
        ctx: &ShipContext,
        record: &ConnectorRecord,
    ) -> Result<ConnectorRecord, StoreError> {
        self.verify_ctx(ctx)?;
        if record.ship_id != ctx.ship_id() || record.validate().is_err() {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id_key = format!("@connector/{}", record.id);
        self.0.admit()?;
        if table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id_key))
            .map_err(engine)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let next_row = snap.next_row.checked_add(1).ok_or(StoreError::Limit)?;
        let fence = fence_row(self.0.scope, next_row)?;
        let conn_row = Row {
            id: id_key,
            owner: Self::connector_owner(record.ship_id),
            body: encode(record)?,
            kind: CONNECTOR_KIND,
            state: if record.enabled { "ACTIVE" } else { "DISABLED" },
            revision: 1,
        };
        let fence_refs = fence.refs();
        let conn_refs = conn_row.refs();
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[
                    Change::Update {
                        row: FENCE_ROW,
                        version: snap.fence_version,
                        values: &fence_refs,
                    },
                    Change::Insert {
                        row: snap.next_row,
                        values: &conn_refs,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(record.clone()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine(
                "connector commit outcome unknown".into(),
            )),
        }
    }

    pub fn list_connectors(&self, ctx: &ShipContext) -> Result<Vec<ConnectorRecord>, StoreError> {
        self.verify_ctx(ctx)?;
        self.list_connectors_for_ship(ctx.ship_id())
    }

    pub fn count_all_connectors(&self) -> Result<u32, StoreError> {
        let list = self.list_connectors_for_ship(self.0.scope.tenant)?;
        u32::try_from(list.len()).map_err(|_| StoreError::Limit)
    }

    fn list_connectors_for_ship(&self, ship: Uuid) -> Result<Vec<ConnectorRecord>, StoreError> {
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let owner = Self::connector_owner(ship);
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
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            let (id, rec, _, _) = decode::<ConnectorRecord>(&row.values, &owner, CONNECTOR_KIND)?;
            if rec.ship_id != ship
                || id != format!("@connector/{}", rec.id)
                || rec.validate().is_err()
                || !seen.insert(rec.id)
            {
                return Err(StoreError::Denied);
            }
            out.push(rec);
        }
        out.sort_by_key(|c| c.created_at);
        Ok(out)
    }

    pub fn get_connector(
        &self,
        ctx: &ShipContext,
        connector_id: Uuid,
    ) -> Result<Option<ConnectorRecord>, StoreError> {
        self.verify_ctx(ctx)?;
        if connector_id.is_nil() {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let key = format!("@connector/{connector_id}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let bytes = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => bytes,
            Outcome::Missing => return Ok(None),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let owner = Self::connector_owner(ctx.ship_id());
        let (id, rec, _, _) = decode::<ConnectorRecord>(&values, &owner, CONNECTOR_KIND)?;
        if rec.ship_id != ctx.ship_id() || rec.id != connector_id || id != key {
            return Err(StoreError::Denied);
        }
        Ok(Some(rec))
    }

    pub fn register_tool(
        &self,
        ctx: &ShipContext,
        tool: &DynamicToolRecord,
    ) -> Result<DynamicToolRecord, StoreError> {
        self.verify_ctx(ctx)?;
        if tool.ship_id != ctx.ship_id() || tool.validate().is_err() {
            return Err(StoreError::Denied);
        }
        if self.get_connector(ctx, tool.connector_id)?.is_none() {
            return Err(StoreError::Missing);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id_key = format!("@dtool/{}", tool.id);
        self.0.admit()?;
        if table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id_key))
            .map_err(engine)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let next_row = snap.next_row.checked_add(1).ok_or(StoreError::Limit)?;
        let fence = fence_row(self.0.scope, next_row)?;
        let tool_row = Row {
            id: id_key,
            owner: Self::tool_owner(tool.ship_id, tool.connector_id),
            body: encode(tool)?,
            kind: DYNAMIC_TOOL_KIND,
            state: if tool.enabled { "ACTIVE" } else { "DISABLED" },
            revision: 1,
        };
        let fence_refs = fence.refs();
        let tool_refs = tool_row.refs();
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[
                    Change::Update {
                        row: FENCE_ROW,
                        version: snap.fence_version,
                        values: &fence_refs,
                    },
                    Change::Insert {
                        row: snap.next_row,
                        values: &tool_refs,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(tool.clone()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine(
                "dynamic tool commit outcome unknown".into(),
            )),
        }
    }

    pub fn list_tools(
        &self,
        ctx: &ShipContext,
        connector_id: Uuid,
    ) -> Result<Vec<DynamicToolRecord>, StoreError> {
        self.verify_ctx(ctx)?;
        if connector_id.is_nil() {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let owner = Self::tool_owner(ctx.ship_id(), connector_id);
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
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            let (id, rec, _, _) =
                decode::<DynamicToolRecord>(&row.values, &owner, DYNAMIC_TOOL_KIND)?;
            if rec.ship_id != ctx.ship_id()
                || rec.connector_id != connector_id
                || id != format!("@dtool/{}", rec.id)
                || rec.validate().is_err()
                || !seen.insert(rec.id)
            {
                return Err(StoreError::Denied);
            }
            out.push(rec);
        }
        out.sort_by_key(|t| t.created_at);
        Ok(out)
    }

    pub fn count_tools_by_connector(
        &self,
        ctx: &ShipContext,
        connector_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, usize>, StoreError> {
        let mut counts = HashMap::new();
        for &id in connector_ids {
            let list = self.list_tools(ctx, id)?;
            counts.insert(id, list.len());
        }
        Ok(counts)
    }

    fn grant_owner(ship: Uuid) -> String {
        format!("@cgrant/{ship}")
    }

    fn grant_key(pilot_id: Uuid, connector_id: Uuid) -> String {
        format!("@cgrant/{pilot_id}/{connector_id}")
    }

    fn log_owner(ship: Uuid) -> String {
        format!("@clog/{ship}")
    }

    /// Create or update a per-Pilot connector grant in db-ship (Master-only).
    pub fn upsert_pilot_grant(
        &self,
        ctx: &ShipContext,
        grant: &arcum_domain::connectors::ConnectorPilotGrant,
    ) -> Result<arcum_domain::connectors::ConnectorPilotGrant, StoreError> {
        self.verify_ctx(ctx)?;
        if ctx.role() != arcum_domain::ship::ShipRole::Master {
            return Err(StoreError::Denied);
        }
        if grant.ship_id != ctx.ship_id() || grant.validate().is_err() {
            return Err(StoreError::Denied);
        }
        if self.get_connector(ctx, grant.connector_id)?.is_none() {
            return Err(StoreError::Missing);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id_key = Self::grant_key(grant.pilot_id, grant.connector_id);
        let owner = Self::grant_owner(grant.ship_id);
        self.0.admit()?;
        if let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id_key))
            .map_err(engine)?
        {
            validate_intent_row(row, snap.next_row)?;
            self.0.admit()?;
            let (version, bytes) = match table
                .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
                .map_err(engine)?
            {
                Outcome::Data { version, bytes } if version > 0 => (version, bytes),
                _ => return Err(StoreError::Decode),
            };
            let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
            let (_, existing, existing_rev, _) = decode::<
                arcum_domain::connectors::ConnectorPilotGrant,
            >(
                &values, &owner, CONNECTOR_GRANT_KIND
            )?;
            let mut updated = grant.clone();
            updated.id = existing.id;
            updated.created_at = existing.created_at;
            if updated.updated_at < updated.created_at {
                updated.updated_at = updated.created_at;
            }
            if updated.validate().is_err() {
                return Err(StoreError::Denied);
            }
            let next_rev = existing_rev.checked_add(1).ok_or(StoreError::Limit)?;
            let grant_row = Row {
                id: id_key,
                owner,
                body: encode(&updated)?,
                kind: CONNECTOR_GRANT_KIND,
                state: if updated.active { "ACTIVE" } else { "REVOKED" },
                revision: next_rev,
            };
            let grant_refs = grant_row.refs();
            self.0.admit()?;
            return match table.submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Commit {
                    changes: &[Change::Update {
                        row,
                        version,
                        values: &grant_refs,
                    }],
                },
            ) {
                Ok(Outcome::Committed(_)) => Ok(updated),
                Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
                _ => Err(StoreError::Engine(
                    "connector grant update outcome unknown".into(),
                )),
            };
        }

        let next_row = snap.next_row.checked_add(1).ok_or(StoreError::Limit)?;
        let fence = fence_row(self.0.scope, next_row)?;
        let grant_row = Row {
            id: id_key,
            owner,
            body: encode(grant)?,
            kind: CONNECTOR_GRANT_KIND,
            state: if grant.active { "ACTIVE" } else { "REVOKED" },
            revision: 1,
        };
        let fence_refs = fence.refs();
        let grant_refs = grant_row.refs();
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[
                    Change::Update {
                        row: FENCE_ROW,
                        version: snap.fence_version,
                        values: &fence_refs,
                    },
                    Change::Insert {
                        row: snap.next_row,
                        values: &grant_refs,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(grant.clone()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine(
                "connector grant commit outcome unknown".into(),
            )),
        }
    }

    pub fn get_pilot_grant(
        &self,
        ctx: &ShipContext,
        pilot_id: Uuid,
        connector_id: Uuid,
    ) -> Result<Option<arcum_domain::connectors::ConnectorPilotGrant>, StoreError> {
        self.verify_ctx(ctx)?;
        if pilot_id.is_nil() || connector_id.is_nil() {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let key = Self::grant_key(pilot_id, connector_id);
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&key))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let bytes = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version > 0 => bytes,
            Outcome::Missing => return Ok(None),
            _ => return Err(StoreError::Decode),
        };
        let values = decode_scalars(&bytes).map_err(|_| StoreError::Decode)?;
        let owner = Self::grant_owner(ctx.ship_id());
        let (id, rec, _, _) = decode::<arcum_domain::connectors::ConnectorPilotGrant>(
            &values,
            &owner,
            CONNECTOR_GRANT_KIND,
        )?;
        if rec.ship_id != ctx.ship_id()
            || rec.pilot_id != pilot_id
            || rec.connector_id != connector_id
            || id != key
            || rec.validate().is_err()
        {
            return Err(StoreError::Denied);
        }
        Ok(Some(rec))
    }

    pub fn list_pilot_grants(
        &self,
        ctx: &ShipContext,
    ) -> Result<Vec<arcum_domain::connectors::ConnectorPilotGrant>, StoreError> {
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let owner = Self::grant_owner(ctx.ship_id());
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
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            let (id, rec, _, _) = decode::<arcum_domain::connectors::ConnectorPilotGrant>(
                &row.values,
                &owner,
                CONNECTOR_GRANT_KIND,
            )?;
            if rec.ship_id != ctx.ship_id()
                || id != Self::grant_key(rec.pilot_id, rec.connector_id)
                || rec.validate().is_err()
                || !seen.insert(rec.id)
            {
                return Err(StoreError::Denied);
            }
            out.push(rec);
        }
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(out)
    }

    pub fn record_invocation_log(
        &self,
        ctx: &ShipContext,
        log: &arcum_domain::connectors::ConnectorInvocationLog,
    ) -> Result<arcum_domain::connectors::ConnectorInvocationLog, StoreError> {
        self.verify_ctx(ctx)?;
        if log.ship_id != ctx.ship_id() || log.validate().is_err() {
            return Err(StoreError::Denied);
        }
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id_key = format!("@clog/{}", log.id);
        self.0.admit()?;
        if table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id_key))
            .map_err(engine)?
            .is_some()
        {
            return Err(StoreError::Conflict);
        }
        let next_row = snap.next_row.checked_add(1).ok_or(StoreError::Limit)?;
        let fence = fence_row(self.0.scope, next_row)?;
        let log_row = Row {
            id: id_key,
            owner: Self::log_owner(log.ship_id),
            body: encode(log)?,
            kind: CONNECTOR_LOG_KIND,
            state: "ACTIVE",
            revision: 1,
        };
        let fence_refs = fence.refs();
        let log_refs = log_row.refs();
        self.0.admit()?;
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit {
                changes: &[
                    Change::Update {
                        row: FENCE_ROW,
                        version: snap.fence_version,
                        values: &fence_refs,
                    },
                    Change::Insert {
                        row: snap.next_row,
                        values: &log_refs,
                    },
                ],
            },
        ) {
            Ok(Outcome::Committed(_)) => Ok(log.clone()),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            _ => Err(StoreError::Engine(
                "invocation log commit outcome unknown".into(),
            )),
        }
    }

    pub fn list_invocation_logs(
        &self,
        ctx: &ShipContext,
        limit: usize,
    ) -> Result<Vec<arcum_domain::connectors::ConnectorInvocationLog>, StoreError> {
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let owner = Self::log_owner(ctx.ship_id());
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
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for row in rows {
            validate_intent_row(row.row, snap.next_row)?;
            let (id, rec, _, _) = decode::<arcum_domain::connectors::ConnectorInvocationLog>(
                &row.values,
                &owner,
                CONNECTOR_LOG_KIND,
            )?;
            if rec.ship_id != ctx.ship_id()
                || id != format!("@clog/{}", rec.id)
                || rec.validate().is_err()
                || !seen.insert(rec.id)
            {
                return Err(StoreError::Denied);
            }
            out.push(rec);
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        Ok(out)
    }

    /// Enforce per-Pilot connector grant authorization, per-minute rate limit,
    /// monthly token & spend limits, and Ship-wide db-commercial ceilings.
    pub fn authorize_connector_invocation(
        &self,
        ctx: &ShipContext,
        connector_id: Uuid,
        tool_name: &str,
        estimated_tokens: u64,
        estimated_spend_cents: u64,
        commercial_limits: Option<(u64, u64)>,
        now: u64,
    ) -> Result<Result<(), arcum_domain::connectors::ConnectorGrantDenial>, StoreError> {
        use arcum_domain::connectors::ConnectorGrantDenial;
        self.verify_ctx(ctx)?;
        let grant_opt = self.get_pilot_grant(ctx, ctx.user_id(), connector_id)?;
        let active_grant = match ctx.role() {
            arcum_domain::ship::ShipRole::Master => grant_opt.filter(|g| g.is_active_at(now)),
            arcum_domain::ship::ShipRole::Crew => match grant_opt {
                Some(g) if g.is_active_at(now) => Some(g),
                _ => return Ok(Err(ConnectorGrantDenial::NoActiveGrant)),
            },
        };
        if let Some(ref g) = active_grant {
            if !g.allows_tool(tool_name) {
                return Ok(Err(ConnectorGrantDenial::ToolNotAllowed));
            }
        }
        let logs = self.list_invocation_logs(ctx, 0)?;
        let minute_cutoff = now.saturating_sub(60);
        let month_cutoff = now.saturating_sub(30 * 86_400);

        if let Some(ref g) = active_grant {
            let mut req_1m: u64 = 0;
            let mut tok_30d: u64 = 0;
            let mut spend_30d: u64 = 0;
            for l in &logs {
                if l.pilot_id == ctx.user_id() && l.connector_id == connector_id && l.status == "ok"
                {
                    if l.created_at >= minute_cutoff {
                        req_1m = req_1m.saturating_add(l.request_count);
                    }
                    if l.created_at >= month_cutoff {
                        tok_30d = tok_30d.saturating_add(l.tokens_used);
                        spend_30d = spend_30d.saturating_add(l.spend_cents);
                    }
                }
            }
            if g.rate_limit_per_min > 0
                && req_1m.saturating_add(1) > u64::from(g.rate_limit_per_min)
            {
                return Ok(Err(ConnectorGrantDenial::RateLimited));
            }
            if g.token_limit_monthly > 0
                && tok_30d.saturating_add(estimated_tokens) > g.token_limit_monthly
            {
                return Ok(Err(ConnectorGrantDenial::TokenQuotaExceeded));
            }
            if g.spend_limit_cents_monthly > 0
                && spend_30d.saturating_add(estimated_spend_cents) > g.spend_limit_cents_monthly
            {
                return Ok(Err(ConnectorGrantDenial::SpendLimitExceeded));
            }
        }

        if let Some((req_limit, tok_limit)) = commercial_limits {
            let mut ship_req_30d: u64 = 0;
            let mut ship_tok_30d: u64 = 0;
            for l in &logs {
                if l.status == "ok" && l.created_at >= month_cutoff {
                    ship_req_30d = ship_req_30d.saturating_add(l.request_count);
                    ship_tok_30d = ship_tok_30d.saturating_add(l.tokens_used);
                }
            }
            if req_limit > 0 && ship_req_30d.saturating_add(1) > req_limit {
                return Ok(Err(ConnectorGrantDenial::CommercialRequestQuotaExceeded));
            }
            if tok_limit > 0 && ship_tok_30d.saturating_add(estimated_tokens) > tok_limit {
                return Ok(Err(ConnectorGrantDenial::CommercialTokenQuotaExceeded));
            }
        }

        Ok(Ok(()))
    }
}

#[cfg(all(test, not(feature = "native-grid")))]
mod tests {
    use super::*;
    use crate::{
        mapper::RackRoute,
        ship_authority::bootstrap::{Bootstrap, initialize_empty_ship_lab},
        vault::{TABLE as VAULT_TABLE, VaultKey, VaultStore, initialize_empty_vault_rack},
    };
    use arcum_domain::connectors::{
        ConnectorSource, ConnectorTransport, DynamicToolKind, SecretKind,
    };

    #[test]
    fn template_and_custom_connectors_with_dynamic_tools_and_zero_plaintext_in_db_ship() {
        let dir = std::env::temp_dir().join(format!("arcum-conn-test-{}", Uuid::new_v4()));
        let ship_conn = libssdb::client::provision_local(
            &dir.join("db-ship"),
            "ship",
            &[(MEMBERSHIP_TABLE, 6)],
        )
        .unwrap();
        let vault_conn = libssdb::client::provision_local_with_profile(
            &dir.join("db-vault"),
            "vault",
            &[(VAULT_TABLE, 6)],
            Profile::Vault,
        )
        .unwrap();

        let ship_id = Uuid::new_v4();
        let master = Uuid::new_v4();
        let ship_ep = Endpoint::read(&ship_conn).unwrap();
        let ship_route = RackRoute {
            scope: ScopeKey {
                tenant: ship_id,
                purpose: Purpose::TenantAuthority,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ship_ep),
        };
        let vault_ep = Endpoint::read(&vault_conn).unwrap();
        let vault_route = RackRoute {
            scope: ScopeKey {
                tenant: ship_id,
                purpose: Purpose::TenantCritical,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Critical,
            identity: RackIdentity::from_endpoint(&vault_ep),
        };

        let registry = RouteRegistry::validate_bridge_lab(vec![ship_route, vault_route]).unwrap();
        initialize_empty_ship_lab(
            &registry,
            ship_route.scope,
            &ship_conn,
            Bootstrap {
                master,
                membership: Uuid::new_v4(),
                visibility_grant: Uuid::new_v4(),
                reason: Uuid::new_v4(),
                now: 1_700_000_000,
                visibility_expires: 1_700_003_600,
            },
            true,
        )
        .unwrap();
        initialize_empty_vault_rack(&registry, vault_route.scope, &vault_conn, true).unwrap();

        let vault_key = dir.join("vault.key");
        let _ = VaultKey::load_or_create(&vault_key).unwrap();
        let vault =
            VaultStore::open(&registry, vault_route.scope, &vault_conn, &vault_key).unwrap();

        let reader = ShipAuthorityReader::open(&registry, ship_route.scope, &ship_conn).unwrap();
        let ctx = reader
            .memberships(ship_route.scope)
            .unwrap()
            .select(master)
            .unwrap();
        let store = ShipConnectorStore::open(&registry, ship_route.scope, &ship_conn).unwrap();

        let raw_secret = b"sk-live-never-in-db-ship-4242";
        let secret_meta = vault
            .put_secret(
                ship_id,
                "OpenAI Key".into(),
                SecretKind::ApiKey,
                raw_secret,
                1_700_000_000,
            )
            .unwrap();

        let template_conn = ConnectorRecord {
            id: Uuid::new_v4(),
            ship_id,
            name: "OpenAI Production".into(),
            source: ConnectorSource::Template {
                template_id: "openai-api".into(),
            },
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1".into(),
            secret_ref_id: Some(secret_meta.secret_id),
            enabled: true,
            created_at: 1_700_000_001,
            updated_at: 1_700_000_001,
        };
        store.create_connector(&ctx, &template_conn).unwrap();

        let custom_conn = ConnectorRecord {
            id: Uuid::new_v4(),
            ship_id,
            name: "Internal MCP Gateway".into(),
            source: ConnectorSource::Custom,
            provider: "internal-mcp".into(),
            transport: ConnectorTransport::McpHttp,
            endpoint_url: "https://mcp.internal.local/v1".into(),
            secret_ref_id: None,
            enabled: true,
            created_at: 1_700_000_002,
            updated_at: 1_700_000_002,
        };
        store.create_connector(&ctx, &custom_conn).unwrap();

        let list = store.list_connectors(&ctx).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, template_conn.id);
        assert_eq!(list[1].id, custom_conn.id);

        let model = DynamicToolRecord {
            id: Uuid::new_v4(),
            ship_id,
            connector_id: template_conn.id,
            name: "gpt-4.1".into(),
            kind: DynamicToolKind::Model,
            description: "Reasoning model".into(),
            input_schema: serde_json::json!({"type": "object", "properties": {"input": {"type": "string"}}}),
            enabled: true,
            created_at: 1_700_000_003,
        };
        let mcp_tool = DynamicToolRecord {
            id: Uuid::new_v4(),
            ship_id,
            connector_id: custom_conn.id,
            name: "deploy_release".into(),
            kind: DynamicToolKind::Tool,
            description: "Trigger release deployment".into(),
            input_schema: serde_json::json!({"type": "object", "required": ["version"], "properties": {"version": {"type": "string"}}}),
            enabled: true,
            created_at: 1_700_000_004,
        };
        store.register_tool(&ctx, &model).unwrap();
        store.register_tool(&ctx, &mcp_tool).unwrap();

        assert_eq!(
            store.list_tools(&ctx, template_conn.id).unwrap(),
            vec![model]
        );
        assert_eq!(
            store.list_tools(&ctx, custom_conn.id).unwrap(),
            vec![mcp_tool]
        );

        // Critical invariant: db-ship on disk contains ZERO plaintext secret bytes
        let ship_table_raw =
            std::fs::read_to_string(dir.join("db-ship/apps/ship/tables/ship-memberships.json"))
                .unwrap();
        assert!(!ship_table_raw.contains("sk-live-never-in-db-ship-4242"));
        assert!(ship_table_raw.contains(&secret_meta.secret_id.to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connector_pilot_grants_enforcement_and_metering() {
        use arcum_domain::connectors::{
            ConnectorGrantDenial, ConnectorInvocationLog, ConnectorPilotGrant,
        };
        use arcum_domain::ship::{PilotKind, ShipMembership, ShipMemberships, ShipRole};

        let dir = std::env::temp_dir().join(format!("arcum-cgrant-test-{}", Uuid::new_v4()));
        let ship_conn = libssdb::client::provision_local(
            &dir.join("db-ship"),
            "ship",
            &[(MEMBERSHIP_TABLE, 6)],
        )
        .unwrap();

        let ship_id = Uuid::new_v4();
        let master_id = Uuid::new_v4();
        let ai_pilot_id = Uuid::new_v4();
        let ship_ep = Endpoint::read(&ship_conn).unwrap();
        let ship_route = RackRoute {
            scope: ScopeKey {
                tenant: ship_id,
                purpose: Purpose::TenantAuthority,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ship_ep),
        };
        let registry = RouteRegistry::validate_bridge_lab(vec![ship_route]).unwrap();
        initialize_empty_ship_lab(
            &registry,
            ship_route.scope,
            &ship_conn,
            Bootstrap {
                master: master_id,
                membership: Uuid::new_v4(),
                visibility_grant: Uuid::new_v4(),
                reason: Uuid::new_v4(),
                now: 1_700_000_000,
                visibility_expires: 1_700_003_600,
            },
            true,
        )
        .unwrap();

        let memberships = ShipMemberships::validate(
            ship_id,
            1,
            vec![
                ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: master_id,
                    ship_id,
                    role: ShipRole::Master,
                    pilot_kind: PilotKind::Human,
                    active: true,
                    revision: 1,
                    assigned_by: None,
                    assigned_by_kind: None,
                },
                ShipMembership {
                    id: Uuid::new_v4(),
                    user_id: ai_pilot_id,
                    ship_id,
                    role: ShipRole::Crew,
                    pilot_kind: PilotKind::AiAgent,
                    active: true,
                    revision: 1,
                    assigned_by: None,
                    assigned_by_kind: None,
                },
            ],
        )
        .unwrap();
        let master_ctx = memberships.select(master_id).unwrap();
        let ai_ctx = memberships.select(ai_pilot_id).unwrap();
        let store = ShipConnectorStore::open(&registry, ship_route.scope, &ship_conn).unwrap();

        let conn = ConnectorRecord {
            id: Uuid::new_v4(),
            ship_id,
            name: "OpenAI".into(),
            source: ConnectorSource::Template {
                template_id: "openai-api".into(),
            },
            provider: "openai".into(),
            transport: ConnectorTransport::OpenAiCompatible,
            endpoint_url: "https://api.openai.com/v1".into(),
            secret_ref_id: None,
            enabled: true,
            created_at: 1_700_000_010,
            updated_at: 1_700_000_010,
        };
        store.create_connector(&master_ctx, &conn).unwrap();

        let now = 1_700_000_100;

        // 1. Crew / AI Pilot is denied without a grant; Master is allowed.
        assert_eq!(
            store
                .authorize_connector_invocation(&ai_ctx, conn.id, "gpt-4.1", 100, 1, None, now)
                .unwrap(),
            Err(ConnectorGrantDenial::NoActiveGrant)
        );
        assert_eq!(
            store
                .authorize_connector_invocation(&master_ctx, conn.id, "gpt-4.1", 100, 1, None, now)
                .unwrap(),
            Ok(())
        );

        // 2. Issue grant for AI Pilot with tool allowlist, rate limit = 2/min, token limit = 1000, spend = 50c.
        let grant = ConnectorPilotGrant {
            id: Uuid::new_v4(),
            ship_id,
            pilot_id: ai_pilot_id,
            connector_id: conn.id,
            allowed_tools: vec!["gpt-4.1".into()],
            rate_limit_per_min: 2,
            token_limit_monthly: 1000,
            spend_limit_cents_monthly: 50,
            expires_at: now + 3600,
            active: true,
            created_at: now,
            updated_at: now,
        };
        let saved = store.upsert_pilot_grant(&master_ctx, &grant).unwrap();
        assert_eq!(store.list_pilot_grants(&master_ctx).unwrap().len(), 1);
        assert_eq!(saved.pilot_id, ai_pilot_id);

        // 3. Tool allowlist enforcement
        assert_eq!(
            store
                .authorize_connector_invocation(&ai_ctx, conn.id, "delete_all", 10, 0, None, now)
                .unwrap(),
            Err(ConnectorGrantDenial::ToolNotAllowed)
        );
        assert_eq!(
            store
                .authorize_connector_invocation(&ai_ctx, conn.id, "gpt-4.1", 400, 10, None, now)
                .unwrap(),
            Ok(())
        );

        // Record 2 successful invocations in the current minute (total 800 tokens, 20c)
        for i in 0..2u64 {
            let log = ConnectorInvocationLog {
                id: Uuid::new_v4(),
                ship_id,
                pilot_id: ai_pilot_id,
                pilot_kind: PilotKind::AiAgent,
                connector_id: conn.id,
                tool_name: "gpt-4.1".into(),
                status: "ok".into(),
                latency_ms: 12,
                request_count: 1,
                tokens_used: 400,
                spend_cents: 10,
                created_at: now + i,
            };
            store.record_invocation_log(&ai_ctx, &log).unwrap();
        }
        assert_eq!(
            store.list_invocation_logs(&master_ctx, 10).unwrap().len(),
            2
        );

        // 4. Rate-limit rejection (3rd request within 60s exceeds 2/min)
        assert_eq!(
            store
                .authorize_connector_invocation(&ai_ctx, conn.id, "gpt-4.1", 50, 1, None, now + 10)
                .unwrap(),
            Err(ConnectorGrantDenial::RateLimited)
        );

        // 5. After 61s, rate limit clears, but 300 more tokens exceeds 1000 monthly token limit
        assert_eq!(
            store
                .authorize_connector_invocation(&ai_ctx, conn.id, "gpt-4.1", 300, 5, None, now + 70)
                .unwrap(),
            Err(ConnectorGrantDenial::TokenQuotaExceeded)
        );

        // 6. Within token limit (100 tokens) but exceeds 50c spend cap (20 + 35 = 55 > 50)
        assert_eq!(
            store
                .authorize_connector_invocation(
                    &ai_ctx,
                    conn.id,
                    "gpt-4.1",
                    100,
                    35,
                    None,
                    now + 70
                )
                .unwrap(),
            Err(ConnectorGrantDenial::SpendLimitExceeded)
        );

        // 7. Within Pilot grant limits, but Ship commercial ceiling (900 tokens) rejects 150 tokens
        assert_eq!(
            store
                .authorize_connector_invocation(
                    &ai_ctx,
                    conn.id,
                    "gpt-4.1",
                    150,
                    5,
                    Some((100, 900)),
                    now + 70
                )
                .unwrap(),
            Err(ConnectorGrantDenial::CommercialTokenQuotaExceeded)
        );

        // 8. Commercial request ceiling (2 requests) rejects 3rd request
        assert_eq!(
            store
                .authorize_connector_invocation(
                    &ai_ctx,
                    conn.id,
                    "gpt-4.1",
                    50,
                    1,
                    Some((2, 5000)),
                    now + 70
                )
                .unwrap(),
            Err(ConnectorGrantDenial::CommercialRequestQuotaExceeded)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
// Phase 8 provider configuration is an application binding only. The
// legacy ConnectorRecord stays disabled so it can never invoke a second
// local executor. Availability and invocation come from the canonical
// Mini Horizon AMF catalogue and Guard through the existing upstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayProviderKind {
    OpenAi,
    HuggingFace,
    LocalLlm,
}
impl GatewayProviderKind {
    pub fn provider(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::HuggingFace => "huggingface",
            Self::LocalLlm => "zero-ai",
        }
    }
    pub fn canonical_provider(self) -> &'static str {
        match self {
            Self::OpenAi => "ai.openai",
            Self::HuggingFace => "ai.huggingface",
            Self::LocalLlm => "ai.local-llm",
        }
    }
    pub fn requires_secret(self) -> bool {
        self != Self::LocalLlm
    }
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayProviderBinding {
    pub id: Uuid,
    pub ship: Uuid,
    pub kind: GatewayProviderKind,
    pub enabled: bool,
    pub revision: u64,
}
impl ShipConnectorStore {
    pub fn register_gateway_provider(
        &self,
        ctx: &ShipContext,
        record: &ConnectorRecord,
        kind: GatewayProviderKind,
    ) -> Result<GatewayProviderBinding, StoreError> {
        use super::access::{NativeRows, typed_row};
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        if record.ship_id != ctx.ship_id()
            || record.enabled
            || record.provider != kind.provider()
            || record.validate().is_err()
        {
            return Err(StoreError::Denied);
        }
        let binding = GatewayProviderBinding {
            id: record.id,
            ship: record.ship_id,
            kind,
            enabled: true,
            revision: 1,
        };
        NativeRows(self.0.clone()).commit(
            &snap,
            vec![],
            vec![
                typed_row(
                    format!("@connector/{}", record.id),
                    Self::connector_owner(record.ship_id),
                    CONNECTOR_KIND,
                    "DISABLED",
                    1,
                    record,
                )?,
                typed_row(
                    format!("@gateway-provider/{}", binding.id),
                    format!("@gateway-provider/{}", binding.ship),
                    "GATEWAY_PROVIDER_V1",
                    "ACTIVE",
                    1,
                    &binding,
                )?,
            ],
        )?;
        Ok(binding)
    }
    pub fn gateway_provider(
        &self,
        ctx: &ShipContext,
        id: Uuid,
    ) -> Result<Option<GatewayProviderBinding>, StoreError> {
        use super::access::NativeRows;
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let Some((stored, revision, state)) = rows.read::<GatewayProviderBinding>(
            &snap,
            &format!("@gateway-provider/{id}"),
            &format!("@gateway-provider/{}", ctx.ship_id()),
            "GATEWAY_PROVIDER_V1",
        )?
        else {
            return Ok(None);
        };
        let b = stored.value;
        if b.id != id
            || b.ship != ctx.ship_id()
            || b.revision != revision
            || state != if b.enabled { "ACTIVE" } else { "DISABLED" }
        {
            return Err(StoreError::Denied);
        }
        rows.recheck(&snap)?;
        Ok(Some(b))
    }
    pub fn list_gateway_providers(
        &self,
        ctx: &ShipContext,
    ) -> Result<Vec<GatewayProviderBinding>, StoreError> {
        use super::access::NativeRows;
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .revalidate(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let mut result = Vec::new();
        for (key, stored, revision, state) in rows.list::<GatewayProviderBinding>(
            &snap,
            &format!("@gateway-provider/{}", ctx.ship_id()),
            "GATEWAY_PROVIDER_V1",
        )? {
            let b = stored.value;
            if key != format!("@gateway-provider/{}", b.id)
                || b.ship != ctx.ship_id()
                || b.revision != revision
                || state != if b.enabled { "ACTIVE" } else { "DISABLED" }
            {
                return Err(StoreError::Denied);
            }
            result.push(b);
        }
        rows.recheck(&snap)?;
        Ok(result)
    }
    pub fn disable_gateway_provider(&self, ctx: &ShipContext, id: Uuid) -> Result<(), StoreError> {
        use super::access::{NativeRows, typed_row};
        self.verify_ctx(ctx)?;
        let snap = self.0.snapshot(self.0.scope)?;
        snap.domain
            .require_master(ctx)
            .map_err(|_| StoreError::Denied)?;
        let rows = NativeRows(self.0.clone());
        let key = format!("@gateway-provider/{id}");
        let owner = format!("@gateway-provider/{}", ctx.ship_id());
        let (stored, revision, state) = rows
            .read::<GatewayProviderBinding>(&snap, &key, &owner, "GATEWAY_PROVIDER_V1")?
            .ok_or(StoreError::Missing)?;
        let mut b = stored.value;
        if b.id != id
            || b.ship != ctx.ship_id()
            || b.revision != revision
            || state != "ACTIVE"
            || !b.enabled
        {
            return Err(StoreError::Denied);
        }
        b.enabled = false;
        b.revision = b.revision.checked_add(1).ok_or(StoreError::Limit)?;
        rows.commit(
            &snap,
            vec![(
                stored.row,
                stored.version,
                typed_row(
                    key,
                    owner,
                    "GATEWAY_PROVIDER_V1",
                    "DISABLED",
                    b.revision,
                    &b,
                )?,
            )],
            vec![],
        )
    }
}
