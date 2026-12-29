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
// The outward 503 intentionally does not expose whether a device passed
// authority verification. Distinguish that stage internally, without a
// second endpoint, persistent proof log or executable response.
#[derive(Debug, PartialEq, Eq)]
enum PollAdmission {
    VerifiedUnbound,
}
fn checked_poll<T>(
    verify: impl FnOnce() -> Result<T, StoreError>,
) -> Result<PollAdmission, StoreError> {
    verify()?;
    Ok(PollAdmission::VerifiedUnbound)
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
    let admission = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let n = crate::native_runtime::now().ok_or(StoreError::Denied)?;
        let rel = HashSet::new();
        let cat = Catalog {
            types: &s.types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        checked_poll(|| s.registry.verify_agent_poll(s.master, &cat, &proof, n))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(status)?;
    match admission {
        // The current HostOS runtime has no registered remote Zero Workload
        // transport. A verified enrolled key is not a workload lease.
        PollAdmission::VerifiedUnbound => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

#[cfg(test)]
mod poll_tests {
    use super::*;

    #[test]
    fn unavailable_backend_never_becomes_verified_unbound() {
        assert_eq!(
            checked_poll(|| Ok(())).unwrap(),
            PollAdmission::VerifiedUnbound
        );
        let unavailable =
            checked_poll::<()>(|| Err(StoreError::Engine("fixture unavailable".into())));
        assert!(unavailable.is_err());
        assert_eq!(
            status(unavailable.unwrap_err()),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let revoked = checked_poll::<()>(|| Err(StoreError::Denied));
        assert_eq!(status(revoked.unwrap_err()), StatusCode::FORBIDDEN);
    }

    #[cfg(not(feature = "native-grid"))]
    #[test]
    #[ignore = "requires disposable native local durable SSDB"]
    fn native_enrolled_poll_has_verified_unbound_stage_and_revocation_does_not() {
        use arcum_domain::enrollment::InstallClaim;
        use arcum_store::{
            mapper::*,
            route_registry::RouteRegistry,
            ship_authority::{
                MEMBERSHIP_TABLE, ShipAuthorityReader,
                bootstrap::{Bootstrap, initialize_empty_ship_lab},
                enrollment::ShipEnrollmentStore,
            },
        };
        use libssdb::client::{Endpoint, provision_local};
        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let scratch =
            Scratch(std::env::temp_dir().join(format!("phase8-agent-gate-{}", Uuid::new_v4())));
        std::fs::create_dir(&scratch.0).unwrap();
        let now = 1_800_000_000;
        let connection =
            provision_local(&scratch.0.join("db-ship"), "ship", &[(MEMBERSHIP_TABLE, 6)]).unwrap();
        let ship = Uuid::new_v4();
        let master = Uuid::new_v4();
        let ep = Endpoint::read(&connection).unwrap();
        let route = RackRoute {
            scope: ScopeKey {
                tenant: ship,
                purpose: Purpose::TenantAuthority,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ep),
        };
        let routes = RouteRegistry::validate(vec![route]).unwrap();
        initialize_empty_ship_lab(
            &routes,
            route.scope,
            &connection,
            Bootstrap {
                master,
                membership: Uuid::new_v4(),
                visibility_grant: Uuid::new_v4(),
                reason: Uuid::new_v4(),
                now,
                visibility_expires: now + 3600,
            },
            true,
        )
        .unwrap();
        let reader = ShipAuthorityReader::open(&routes, route.scope, &connection).unwrap();
        let context = reader
            .memberships(route.scope)
            .unwrap()
            .select(master)
            .unwrap();
        let store = ShipEnrollmentStore::open(&routes, route.scope, &connection).unwrap();
        let registry = ShipRuntimeRegistry::open(&routes, route.scope, &connection).unwrap();
        let key = arcum_domain::generate_connector_key();
        let mut claim = InstallClaim {
            token: store
                .issue_phase8_install(&context, 1, now + 600, now)
                .unwrap(),
            name: "gate-fixture".into(),
            existing_resource: None,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            signature: vec![],
        };
        claim.signature =
            arcum_domain::sign_connector(&key, &claim.signing_bytes().unwrap()).to_vec();
        let identity = store.redeem_phase8_install(claim, now).unwrap();
        let types = HashSet::from([ResourceType {
            id: "server".into(),
            version: 1,
        }]);
        let rel = HashSet::new();
        let cat = Catalog {
            types: &types,
            relations: &rel,
            tools: &[],
            issuers: &[],
        };
        let mut proof = AgentPoll {
            id: Uuid::new_v4(),
            ship,
            resource: identity.resource,
            connector: identity.receipt.connector,
            generation: identity.receipt.generation,
            observed_at: now,
            signature: vec![],
        };
        proof.signature =
            arcum_domain::sign_connector(&key, &proof.signing_bytes().unwrap()).to_vec();
        assert_eq!(
            checked_poll(|| registry.verify_agent_poll(master, &cat, &proof, now)).unwrap(),
            PollAdmission::VerifiedUnbound
        );
        // A backend failure is never the verified marker, even though the
        // public HTTP status is deliberately identical to unbound.
        assert_eq!(
            status(
                checked_poll::<()>(|| Err(StoreError::Engine(
                    "isolated unavailable backend".into()
                )))
                .unwrap_err()
            ),
            StatusCode::SERVICE_UNAVAILABLE
        );
        store
            .revoke_phase8_install(
                &context,
                identity.resource,
                identity.receipt.generation_id,
                Uuid::new_v4(),
                now,
            )
            .unwrap();
        assert_eq!(
            status(
                checked_poll(|| registry.verify_agent_poll(master, &cat, &proof, now)).unwrap_err()
            ),
            StatusCode::FORBIDDEN
        );
        println!("PHASE8-NATIVE-UPLINK-VERIFIED-STAGE-AND-REFUSALS-PASS");
    }
}
