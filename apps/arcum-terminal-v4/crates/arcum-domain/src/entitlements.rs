//! Ship subscription plans, cloud storage & inventory quotas, and executor tier entitlements.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const GIB: u64 = 1024 * 1024 * 1024;

/// Allowed file copy/move and heavy-job execution mode for a Ship.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutorMode {
    /// Default: direct IP 1 -> IP 2 / local device execution with zero backend relay.
    LocalDirect,
    /// Paid Level 3: Arcum Horizon leased backend server executors (offline/resumable transfers).
    Level3BackendExecutor,
}

impl ExecutorMode {
    pub fn allows(self, requested: ExecutorMode) -> bool {
        match self {
            ExecutorMode::LocalDirect => requested == ExecutorMode::LocalDirect,
            ExecutorMode::Level3BackendExecutor => true,
        }
    }
}

/// Extensible subscription tier presets for Terminal V4 Ships.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanTier {
    /// 0 GB cloud storage, 5 inventory items, local/direct executor only.
    BaseLocal,
    /// 10 GB cloud storage, 10 inventory items, local/direct executor.
    Standard10G,
    /// 50 GB cloud storage, 50 inventory items, Level 3 backend server executors.
    Level3Pro50G,
}

impl PlanTier {
    pub fn default_entitlements(self, ship_id: Uuid, updated_at: u64) -> ShipEntitlements {
        match self {
            PlanTier::BaseLocal => ShipEntitlements {
                ship_id,
                plan_tier: self,
                cloud_storage_quota_bytes: 0,
                cloud_storage_used_bytes: 0,
                inventory_limit: 5,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::LocalDirect,
                connector_request_limit_monthly: 1_000,
                ai_token_limit_monthly: 100_000,
                updated_at,
            },
            PlanTier::Standard10G => ShipEntitlements {
                ship_id,
                plan_tier: self,
                cloud_storage_quota_bytes: 10 * GIB,
                cloud_storage_used_bytes: 0,
                inventory_limit: 10,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::LocalDirect,
                connector_request_limit_monthly: 25_000,
                ai_token_limit_monthly: 2_000_000,
                updated_at,
            },
            PlanTier::Level3Pro50G => ShipEntitlements {
                ship_id,
                plan_tier: self,
                cloud_storage_quota_bytes: 50 * GIB,
                cloud_storage_used_bytes: 0,
                inventory_limit: 50,
                inventory_used: 0,
                executor_mode_allowed: ExecutorMode::Level3BackendExecutor,
                connector_request_limit_monthly: 250_000,
                ai_token_limit_monthly: 25_000_000,
                updated_at,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntitlementError {
    StorageQuotaExceeded,
    InventoryLimitExceeded,
    ExecutorModeNotAllowed,
    InvalidEntitlement,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipEntitlements {
    pub ship_id: Uuid,
    pub plan_tier: PlanTier,
    pub cloud_storage_quota_bytes: u64,
    pub cloud_storage_used_bytes: u64,
    pub inventory_limit: u32,
    pub inventory_used: u32,
    pub executor_mode_allowed: ExecutorMode,
    pub connector_request_limit_monthly: u64,
    pub ai_token_limit_monthly: u64,
    pub updated_at: u64,
}

impl ShipEntitlements {
    pub fn validate(&self) -> Result<(), EntitlementError> {
        if self.ship_id.is_nil() || self.updated_at == 0 {
            return Err(EntitlementError::InvalidEntitlement);
        }
        Ok(())
    }

    pub fn check_storage_allowance(&self, additional_bytes: u64) -> Result<(), EntitlementError> {
        if additional_bytes == 0 {
            return Ok(());
        }
        let next = self
            .cloud_storage_used_bytes
            .checked_add(additional_bytes)
            .ok_or(EntitlementError::StorageQuotaExceeded)?;
        if next > self.cloud_storage_quota_bytes {
            return Err(EntitlementError::StorageQuotaExceeded);
        }
        Ok(())
    }

    pub fn check_inventory_allowance(&self, additional_items: u32) -> Result<(), EntitlementError> {
        if additional_items == 0 {
            return Ok(());
        }
        let next = self
            .inventory_used
            .checked_add(additional_items)
            .ok_or(EntitlementError::InventoryLimitExceeded)?;
        if next > self.inventory_limit {
            return Err(EntitlementError::InventoryLimitExceeded);
        }
        Ok(())
    }

    pub fn check_executor_mode(&self, requested: ExecutorMode) -> Result<(), EntitlementError> {
        if self.executor_mode_allowed.allows(requested) {
            Ok(())
        } else {
            Err(EntitlementError::ExecutorModeNotAllowed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_local_tier_enforces_zero_storage_inventory_and_local_executor() {
        let mut e = PlanTier::BaseLocal.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 0);
        assert_eq!(e.inventory_limit, 5);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::LocalDirect);

        // 0-byte (text) allowed; any cloud upload rejected on 0 GB tier.
        assert_eq!(e.check_storage_allowance(0), Ok(()));
        assert_eq!(
            e.check_storage_allowance(1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        // Inventory allowance enforces cap.
        e.inventory_used = 5;
        assert_eq!(e.check_inventory_allowance(0), Ok(()));
        assert_eq!(
            e.check_inventory_allowance(1),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        // Executor mode denies Level 3 backend workers.
        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Err(EntitlementError::ExecutorModeNotAllowed)
        );
    }

    #[test]
    fn standard_10g_tier_enforces_storage_inventory_and_denies_level3() {
        let mut e = PlanTier::Standard10G.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 10 * GIB);
        assert_eq!(e.inventory_limit, 10);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::LocalDirect);

        assert_eq!(e.check_storage_allowance(10 * GIB), Ok(()));
        assert_eq!(
            e.check_storage_allowance(10 * GIB + 1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        e.inventory_used = 9;
        assert_eq!(e.check_inventory_allowance(1), Ok(()));
        assert_eq!(
            e.check_inventory_allowance(2),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Err(EntitlementError::ExecutorModeNotAllowed)
        );
    }

    #[test]
    fn level3_pro_50g_tier_allows_50g_50_inventory_and_backend_executor() {
        let mut e = PlanTier::Level3Pro50G.default_entitlements(Uuid::new_v4(), 1_700_000_000);
        assert_eq!(e.cloud_storage_quota_bytes, 50 * GIB);
        assert_eq!(e.inventory_limit, 50);
        assert_eq!(e.executor_mode_allowed, ExecutorMode::Level3BackendExecutor);

        assert_eq!(e.check_storage_allowance(50 * GIB), Ok(()));
        assert_eq!(
            e.check_storage_allowance(50 * GIB + 1),
            Err(EntitlementError::StorageQuotaExceeded)
        );

        e.inventory_used = 50;
        assert_eq!(
            e.check_inventory_allowance(1),
            Err(EntitlementError::InventoryLimitExceeded)
        );

        assert_eq!(e.check_executor_mode(ExecutorMode::LocalDirect), Ok(()));
        assert_eq!(
            e.check_executor_mode(ExecutorMode::Level3BackendExecutor),
            Ok(())
        );
    }
}
