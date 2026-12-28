//! Single token-only enrollment claim endpoint. The native RACK owns
//! scope, expiry, one-time spend, resource creation and generation rotation.
use crate::native_runtime::now;
use arcum_domain::enrollment::{InstallClaim, InstallReceipt};
use arcum_infra::v1::Enrollment;
use arcum_store::{StoreError, ship_authority::enrollment::ShipEnrollmentStore};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{StatusCode, header},
    response::IntoResponse,
    routing::post,
};
use std::sync::Arc;
struct Gateway {
    store: ShipEnrollmentStore,
    slots: Arc<tokio::sync::Semaphore>,
}
impl Enrollment for Gateway {
    type SignedClaim = InstallClaim;
    type Receipt = InstallReceipt;
    type Error = StoreError;

    fn enroll(&self, claim: &InstallClaim) -> Result<InstallReceipt, StoreError> {
        self.store
            .redeem_install(claim.clone(), now().ok_or(StoreError::Denied)?)
    }
}

pub fn router(store: ShipEnrollmentStore) -> Router {
    Router::new()
        .route("/v4/enrollment/claim", post(claim))
        .route("/v4/enroll/exchange", post(phase8_claim))
        .route("/v4/enroll/exchange-status", post(phase8_receipt))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(Arc::new(Gateway {
            store,
            slots: Arc::new(tokio::sync::Semaphore::new(1)),
        }))
}
async fn claim(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<InstallClaim>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        s.enroll(&q)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|e| match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}

// The Phase 8 exchange accepts only its explicitly bounded token family.
// Legacy one-use tokens cannot accidentally enter the new claim path.
async fn phase8_claim(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<InstallClaim>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        s.store
            .redeem_phase8_install(q, now().ok_or(StoreError::Denied)?)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|e| match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}

async fn phase8_receipt(
    State(s): State<Arc<Gateway>>,
    Json(q): Json<InstallClaim>,
) -> Result<impl IntoResponse, StatusCode> {
    let slot = s
        .slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let result = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        s.store
            .phase8_install_receipt(q, now().ok_or(StoreError::Denied)?)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|e| match e {
        StoreError::Denied | StoreError::Missing => StatusCode::FORBIDDEN,
        StoreError::Conflict => StatusCode::CONFLICT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(result)))
}
