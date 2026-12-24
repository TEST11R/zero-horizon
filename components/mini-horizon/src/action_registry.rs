//! Distinct, bounded, versioned Action Registry.
//!
//! This catalogue stores descriptors and trusted references. It is not a code
//! loader, not a Capability Registry, and never an authorization decision.
//! App-owned actions stay private to the owning app until an explicit
//! publisher-authenticated publication step.

use crate::contracts::{
    ActionId, CapabilityId, ClientId, ModuleId, PublisherId, SchemaId, TenantId, Version,
};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::time::Duration;
use zero_workload::EffectClass;

const MAX_ACTIONS: usize = 4096;
const MAX_ACTIONS_PER_TENANT: usize = 256;
const MAX_DEPS: usize = 32;
const MAX_AUDIT: usize = 8192;
const INITIAL_REVISION: NonZeroU64 = NonZeroU64::MIN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionRegistryError {
    Duplicate,
    Missing,
    StaleRevision,
    InvalidDescriptor,
    InvalidTransition,
    LimitReached,
    CrossTenant,
    Private,
    Unpublished,
    NotInvocable,
    PublisherMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionLifecycle {
    Draft,
    Validated,
    Registered,
    Qualified,
    Enabled,
    Invocable,
    Disabled,
    Deprecated,
    Revoked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionVisibility {
    Private,
    Published,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ActionOwner {
    App(ClientId),
    Module(ModuleId),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SchemaDescriptor {
    pub id: SchemaId,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionScope {
    pub resource: String,
    pub operations: BTreeSet<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionSemantics {
    pub deadline: Duration,
    pub cancellable: bool,
    pub idempotent: bool,
    pub max_input_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HandlerReference {
    pub module: Option<ModuleId>,
    pub handler: String,
    pub artifact_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionDescriptor {
    pub id: ActionId,
    pub version: Version,
    pub owner: ActionOwner,
    pub publisher: PublisherId,
    pub input_schema: SchemaDescriptor,
    pub output_schema: SchemaDescriptor,
    pub error_schema: SchemaDescriptor,
    pub effect: EffectClass,
    pub permission_scope: PermissionScope,
    pub capability_deps: Vec<CapabilityId>,
    pub module_deps: Vec<ModuleId>,
    pub modes: BTreeSet<String>,
    pub platforms: BTreeSet<String>,
    pub semantics: ActionSemantics,
    pub handler: HandlerReference,
    pub compatibility_major: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionRecord {
    pub revision: NonZeroU64,
    pub descriptor: ActionDescriptor,
    pub lifecycle: ActionLifecycle,
    pub visibility: ActionVisibility,
    pub qualified: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActionAuditEvent {
    pub sequence: u64,
    pub tenant: TenantId,
    pub action: ActionId,
    pub version: Version,
    pub revision: NonZeroU64,
    pub kind: ActionAuditKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionAuditKind {
    Registered,
    Updated,
    Published,
    Unpublished,
    Lifecycle,
    Deprecated,
    Revoked,
    LookupDenied,
}

#[derive(Default)]
pub struct ActionRegistry {
    records: BTreeMap<(TenantId, ActionId, Version), ActionRecord>,
    counts: BTreeMap<TenantId, usize>,
    audit: Vec<ActionAuditEvent>,
    next_audit: u64,
}

impl ActionRegistry {
    /// Registry membership is never authorization.
    pub fn membership_authorizes(&self, _present: bool) -> bool {
        false
    }

    pub fn register(
        &mut self,
        tenant: &TenantId,
        descriptor: ActionDescriptor,
    ) -> Result<NonZeroU64, ActionRegistryError> {
        validate_descriptor(&descriptor)?;
        let key = (tenant.clone(), descriptor.id.clone(), descriptor.version);
        if self.records.contains_key(&key) {
            return Err(ActionRegistryError::Duplicate);
        }
        if self.records.len() >= MAX_ACTIONS
            || self.counts.get(tenant).copied().unwrap_or(0) >= MAX_ACTIONS_PER_TENANT
        {
            return Err(ActionRegistryError::LimitReached);
        }
        let visibility = match descriptor.owner {
            ActionOwner::App(_) => ActionVisibility::Private,
            ActionOwner::Module(_) => ActionVisibility::Private,
        };
        self.records.insert(
            key,
            ActionRecord {
                revision: INITIAL_REVISION,
                descriptor: descriptor.clone(),
                lifecycle: ActionLifecycle::Registered,
                visibility,
                qualified: false,
            },
        );
        *self.counts.entry(tenant.clone()).or_default() += 1;
        self.push_audit(
            tenant,
            &descriptor.id,
            descriptor.version,
            INITIAL_REVISION,
            ActionAuditKind::Registered,
        )?;
        Ok(INITIAL_REVISION)
    }

    pub fn lookup(
        &mut self,
        tenant: &TenantId,
        requester_tenant: &TenantId,
        requester_app: &ClientId,
        id: &ActionId,
        version: Version,
    ) -> Result<&ActionRecord, ActionRegistryError> {
        if tenant != requester_tenant {
            self.push_audit(
                requester_tenant,
                id,
                version,
                INITIAL_REVISION,
                ActionAuditKind::LookupDenied,
            )?;
            return Err(ActionRegistryError::CrossTenant);
        }
        let record = self
            .records
            .get(&(tenant.clone(), id.clone(), version))
            .ok_or(ActionRegistryError::Missing)?;
        if !visible_to(record, requester_app) {
            return Err(ActionRegistryError::Private);
        }
        Ok(record)
    }

    pub fn lookup_for_owner(
        &self,
        tenant: &TenantId,
        id: &ActionId,
        version: Version,
    ) -> Option<&ActionRecord> {
        self.records.get(&(tenant.clone(), id.clone(), version))
    }

    pub fn update(
        &mut self,
        tenant: &TenantId,
        expected: NonZeroU64,
        descriptor: ActionDescriptor,
    ) -> Result<NonZeroU64, ActionRegistryError> {
        validate_descriptor(&descriptor)?;
        let key = (tenant.clone(), descriptor.id.clone(), descriptor.version);
        let record = self
            .records
            .get_mut(&key)
            .ok_or(ActionRegistryError::Missing)?;
        if record.revision != expected {
            return Err(ActionRegistryError::StaleRevision);
        }
        if record.lifecycle == ActionLifecycle::Revoked {
            return Err(ActionRegistryError::InvalidTransition);
        }
        if record.descriptor.owner != descriptor.owner
            || record.descriptor.publisher != descriptor.publisher
        {
            return Err(ActionRegistryError::InvalidDescriptor);
        }
        let revision = next_revision(expected)?;
        record.revision = revision;
        record.descriptor = descriptor.clone();
        self.push_audit(
            tenant,
            &descriptor.id,
            descriptor.version,
            revision,
            ActionAuditKind::Updated,
        )?;
        Ok(revision)
    }

    /// Cross-app sharing requires an explicit publisher-authenticated step.
    /// The caller identity is supplied by the trusted embedding, not the app.
    pub fn publish(
        &mut self,
        tenant: &TenantId,
        authenticated_publisher: &PublisherId,
        id: &ActionId,
        version: Version,
        expected: NonZeroU64,
    ) -> Result<NonZeroU64, ActionRegistryError> {
        let record = self
            .records
            .get_mut(&(tenant.clone(), id.clone(), version))
            .ok_or(ActionRegistryError::Missing)?;
        if record.revision != expected {
            return Err(ActionRegistryError::StaleRevision);
        }
        if &record.descriptor.publisher != authenticated_publisher {
            return Err(ActionRegistryError::PublisherMismatch);
        }
        if matches!(
            record.lifecycle,
            ActionLifecycle::Revoked | ActionLifecycle::Deprecated
        ) {
            return Err(ActionRegistryError::InvalidTransition);
        }
        let revision = next_revision(expected)?;
        record.revision = revision;
        record.visibility = ActionVisibility::Published;
        self.push_audit(tenant, id, version, revision, ActionAuditKind::Published)?;
        Ok(revision)
    }

    pub fn unpublish(
        &mut self,
        tenant: &TenantId,
        authenticated_publisher: &PublisherId,
        id: &ActionId,
        version: Version,
        expected: NonZeroU64,
    ) -> Result<NonZeroU64, ActionRegistryError> {
        let record = self
            .records
            .get_mut(&(tenant.clone(), id.clone(), version))
            .ok_or(ActionRegistryError::Missing)?;
        if record.revision != expected {
            return Err(ActionRegistryError::StaleRevision);
        }
        if &record.descriptor.publisher != authenticated_publisher {
            return Err(ActionRegistryError::PublisherMismatch);
        }
        let revision = next_revision(expected)?;
        record.revision = revision;
        record.visibility = ActionVisibility::Private;
        self.push_audit(tenant, id, version, revision, ActionAuditKind::Unpublished)?;
        Ok(revision)
    }

    pub fn transition(
        &mut self,
        tenant: &TenantId,
        id: &ActionId,
        version: Version,
        expected: NonZeroU64,
        next: ActionLifecycle,
    ) -> Result<NonZeroU64, ActionRegistryError> {
        let record = self
            .records
            .get_mut(&(tenant.clone(), id.clone(), version))
            .ok_or(ActionRegistryError::Missing)?;
        if record.revision != expected {
            return Err(ActionRegistryError::StaleRevision);
        }
        if !allowed_transition(record.lifecycle, next) {
            return Err(ActionRegistryError::InvalidTransition);
        }
        let revision = next_revision(expected)?;
        record.revision = revision;
        record.lifecycle = next;
        if next == ActionLifecycle::Qualified {
            record.qualified = true;
        }
        if matches!(
            next,
            ActionLifecycle::Disabled | ActionLifecycle::Deprecated | ActionLifecycle::Revoked
        ) {
            record.qualified = record.qualified && next != ActionLifecycle::Revoked;
        }
        let kind = match next {
            ActionLifecycle::Deprecated => ActionAuditKind::Deprecated,
            ActionLifecycle::Revoked => ActionAuditKind::Revoked,
            _ => ActionAuditKind::Lifecycle,
        };
        self.push_audit(tenant, id, version, revision, kind)?;
        Ok(revision)
    }

    pub fn require_invocable(
        &self,
        tenant: &TenantId,
        requester_app: &ClientId,
        id: &ActionId,
        version: Version,
    ) -> Result<&ActionRecord, ActionRegistryError> {
        let record = self
            .records
            .get(&(tenant.clone(), id.clone(), version))
            .ok_or(ActionRegistryError::Missing)?;
        if !visible_to(record, requester_app) {
            return Err(if record.visibility == ActionVisibility::Private {
                ActionRegistryError::Private
            } else {
                ActionRegistryError::Unpublished
            });
        }
        if record.lifecycle != ActionLifecycle::Invocable {
            return Err(ActionRegistryError::NotInvocable);
        }
        Ok(record)
    }

    pub fn audit_events(&self) -> &[ActionAuditEvent] {
        &self.audit
    }

    /// Export every tenant-scoped record for durable restart. Membership is
    /// still not authorization after restore.
    pub fn export_records(&self) -> Vec<(TenantId, ActionRecord)> {
        self.records
            .iter()
            .map(|((tenant, _, _), record)| (tenant.clone(), record.clone()))
            .collect()
    }

    pub fn export_audit(&self) -> (u64, Vec<ActionAuditEvent>) {
        (self.next_audit, self.audit.clone())
    }

    /// Restore exact CAS revisions. Tampered or duplicate keys fail closed.
    pub fn restore_records(
        &mut self,
        records: Vec<(TenantId, ActionRecord)>,
        next_audit: u64,
        audit: Vec<ActionAuditEvent>,
    ) -> Result<(), ActionRegistryError> {
        if records.len() > MAX_ACTIONS || audit.len() > MAX_AUDIT {
            return Err(ActionRegistryError::LimitReached);
        }
        let mut restored = Self {
            next_audit,
            audit,
            ..Self::default()
        };
        for (tenant, record) in records {
            validate_descriptor(&record.descriptor)?;
            let key = (
                tenant.clone(),
                record.descriptor.id.clone(),
                record.descriptor.version,
            );
            if restored.records.contains_key(&key) {
                return Err(ActionRegistryError::Duplicate);
            }
            if restored.counts.get(&tenant).copied().unwrap_or(0) >= MAX_ACTIONS_PER_TENANT {
                return Err(ActionRegistryError::LimitReached);
            }
            *restored.counts.entry(tenant).or_default() += 1;
            restored.records.insert(key, record);
        }
        *self = restored;
        Ok(())
    }

    fn push_audit(
        &mut self,
        tenant: &TenantId,
        action: &ActionId,
        version: Version,
        revision: NonZeroU64,
        kind: ActionAuditKind,
    ) -> Result<(), ActionRegistryError> {
        if self.audit.len() >= MAX_AUDIT {
            return Err(ActionRegistryError::LimitReached);
        }
        self.next_audit = self.next_audit.saturating_add(1);
        self.audit.push(ActionAuditEvent {
            sequence: self.next_audit,
            tenant: tenant.clone(),
            action: action.clone(),
            version,
            revision,
            kind,
        });
        Ok(())
    }
}

fn visible_to(record: &ActionRecord, requester_app: &ClientId) -> bool {
    match &record.descriptor.owner {
        ActionOwner::App(owner) if owner == requester_app => true,
        ActionOwner::App(_) => record.visibility == ActionVisibility::Published,
        ActionOwner::Module(_) => record.visibility == ActionVisibility::Published,
    }
}

fn allowed_transition(current: ActionLifecycle, next: ActionLifecycle) -> bool {
    use ActionLifecycle::*;
    matches!(
        (current, next),
        (Draft, Validated)
            | (Validated, Registered)
            | (Registered, Qualified)
            | (Qualified, Enabled)
            | (Enabled, Invocable)
            | (Invocable, Disabled)
            | (Enabled, Disabled)
            | (Qualified, Disabled)
            | (Disabled, Enabled)
            | (Invocable, Deprecated)
            | (Enabled, Deprecated)
            | (Qualified, Deprecated)
            | (Deprecated, Revoked)
            | (Disabled, Revoked)
            | (Invocable, Revoked)
            | (Enabled, Revoked)
            | (Qualified, Revoked)
            | (Registered, Revoked)
    )
}

fn validate_descriptor(descriptor: &ActionDescriptor) -> Result<(), ActionRegistryError> {
    if descriptor.capability_deps.len() > MAX_DEPS
        || descriptor.module_deps.len() > MAX_DEPS
        || descriptor.permission_scope.operations.len() > MAX_DEPS
        || descriptor.modes.is_empty()
        || descriptor.platforms.is_empty()
        || descriptor.handler.handler.is_empty()
        || descriptor.handler.handler.len() > 128
        || descriptor.permission_scope.resource.is_empty()
        || descriptor.permission_scope.resource.len() > 128
        || descriptor.semantics.max_input_bytes == 0
        || descriptor.semantics.max_input_bytes > 64 * 1024
        || descriptor.semantics.deadline.is_zero()
        || descriptor.semantics.deadline > Duration::from_secs(60)
        || descriptor.compatibility_major == 0
    {
        return Err(ActionRegistryError::InvalidDescriptor);
    }
    Ok(())
}

fn next_revision(expected: NonZeroU64) -> Result<NonZeroU64, ActionRegistryError> {
    expected
        .get()
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(ActionRegistryError::StaleRevision)
}
