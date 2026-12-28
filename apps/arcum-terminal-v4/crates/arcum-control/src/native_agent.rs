//! Phase 8 agent events: accept only signed current device evidence. No
//! self-report can release a job slot or admit an interactive operation.
use arcum_domain::{
    inventory::ResourceType,
    read_wire::SignedReply,
    server::{AgentAuditEvent, AgentPoll},
};
use arcum_store::{
    StoreError,
    ship_authority::{
        leases::ShipLeaseStore,
        runtime_registry::{Catalog, ShipRuntimeRegistry},
    },
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::Deserialize;
use std::{collections::HashSet, sync::Arc};
use uuid::Uuid;
struct AgentState {
    registry: ShipRuntimeRegistry,
    leases: ShipLeaseStore,
    master: Uuid,
    types: HashSet<ResourceType>,
    slot: Arc<tokio::sync::Semaphore>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Audit { event: AgentAuditEvent },
    JobReceipt { reply: SignedReply },
}
fn status(e: StoreError) -> StatusCode {
    match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}
pub(crate) fn router(
    registry: ShipRuntimeRegistry,
    leases: ShipLeaseStore,
    master: Uuid,
    types: HashSet<ResourceType>,
) -> Router {
    Router::new()
        .route("/v4/agent/events", post(event))
        .route("/v4/agent/ws", get(poll))
        .layer(DefaultBodyLimit::max(65536))
        .with_state(Arc::new(AgentState {
            registry,
            leases,
            master,
            types,
            slot: Arc::new(tokio::sync::Semaphore::new(1)),
        }))
}
async fn event(
    State(s): State<Arc<AgentState>>,
    Json(event): Json<Event>,
) -> Result<StatusCode, StatusCode> {
    let slot = s
        .slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let now = crate::native_runtime::now().ok_or(StoreError::Denied)?;
        let rel = HashSet::new();
        let cat = Catalog {
            types: &s.types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        match event {
            Event::Audit { event } => s.registry.record_agent_audit(s.master, &cat, &event, now),
            Event::JobReceipt { reply } => s.leases.record_agent_read_reply(&reply, now),
        }
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(status)?;
    Ok(StatusCode::ACCEPTED)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PollQuery {
    id: Uuid,
    ship: Uuid,
    resource: Uuid,
    connector: Uuid,
    generation: u64,
    observed_at: u64,
    signature: String,
}
async fn poll(
    State(s): State<Arc<AgentState>>,
    Query(q): Query<PollQuery>,
) -> Result<StatusCode, StatusCode> {
    if q.signature.len() != 128 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let signature = hex::decode(&q.signature)
        .ok()
        .filter(|s| s.len() == 64)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let proof = AgentPoll {
        id: q.id,
        ship: q.ship,
        resource: q.resource,
        connector: q.connector,
        generation: q.generation,
        observed_at: q.observed_at,
        signature,
    };
    let slot = s
        .slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = crate::native_runtime::now().ok_or(StoreError::Denied)?;
        let rel = HashSet::new();
        let cat = Catalog {
            types: &s.types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        s.registry.verify_agent_poll(s.master, &cat, &proof, n)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(status)?;
    // The current HostOS runtime has no registered remote Zero Workload
    // transport. Do not open a second router or expose arbitrary commands.
    // A valid enrolled key is not a workload lease.
    Err(StatusCode::SERVICE_UNAVAILABLE)
}
