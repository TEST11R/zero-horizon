//! Distinct Work Module Registry and package lifecycle.
//!
//! This catalogue stores signed package metadata and descriptors. It is not a
//! Provider Registry, not a workload, and never executes module code during
//! resolution. Failed verification leaves the module disabled or quarantined.
//! There is no self-approval, self-grant, silent install, or silent enable.

use crate::contracts::{ActionId, CapabilityId, ModuleId, PublisherId, TenantId, Version};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

const MAX_MODULES: usize = 2048;
const MAX_MODULES_PER_TENANT: usize = 128;
const MAX_EXPORTS: usize = 32;
const MAX_STEPS: usize = 32;
const MAX_DEPS: usize = 32;
const MAX_AUDIT: usize = 8192;
const INITIAL: NonZeroU64 = NonZeroU64::MIN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkModuleRegistryError {
    Duplicate,
    Missing,
    StaleRevision,
    StaleGeneration,
    InvalidDescriptor,
    InvalidTransition,
    LimitReached,
    CrossTenant,
    VerificationFailed,
    SelfApprovalDenied,
    NotReady,
    Cycle,
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModuleLifecycle {
    Proposed,
    Reviewed,
    Packaged,
    SignatureVerified,
    CompatibilityChecked,
    Staged,
    Registered,
    Qualified,
    Enabled,
    Ready,
    Draining,
    Stopped,
    Failed,
    RolledBack,
    Revoked,
    Removed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IsolationClass {
    InProcessTrusted,
    IsolatedProcess,
    ZeroProtected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageMetadata {
    pub digest: [u8; 32],
    pub signature: [u8; 64],
    pub signer: PublisherId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkflowStep {
    pub id: String,
    pub action: ActionId,
    pub depends_on: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleDescriptor {
    pub id: ModuleId,
    pub publisher: PublisherId,
    pub version: Version,
    pub package: PackageMetadata,
    pub exported_actions: Vec<ActionId>,
    pub dependencies: Vec<ModuleId>,
    pub steps: Vec<WorkflowStep>,
    pub input_mapping: BTreeMap<String, String>,
    pub output_mapping: BTreeMap<String, String>,
    pub triggers: BTreeSet<String>,
    pub required_capabilities: Vec<CapabilityId>,
    pub effects: BTreeSet<String>,
    pub permissions: BTreeSet<String>,
    pub tenant_scope: TenantId,
    pub resource_scope: String,
    pub max_steps: usize,
    pub modes: BTreeSet<String>,
    pub platforms: BTreeSet<String>,
    pub isolation: IsolationClass,
    pub health_protocol: String,
    pub upgrade_from: Option<Version>,
    pub rollback_to: Option<Version>,
    pub qualification_evidence: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleRecord {
    pub revision: NonZeroU64,
    pub generation: NonZeroU64,
    pub descriptor: ModuleDescriptor,
    pub previous: Option<ModuleDescriptor>,
    pub lifecycle: ModuleLifecycle,
    pub quarantined: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleAuditEvent {
    pub sequence: u64,
    pub tenant: TenantId,
    pub module: ModuleId,
    pub generation: NonZeroU64,
    pub kind: ModuleAuditKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModuleAuditKind {
    Proposed,
    Lifecycle,
    VerificationFailed,
    Upgraded,
    RolledBack,
    Revoked,
    LookupDenied,
}

/// Trusted embedding verifies package signatures. The registry never loads
/// or executes module bytes.
pub trait ModulePackageVerifier {
    fn verify(&self, publisher: &PublisherId, digest: &[u8; 32], signature: &[u8; 64]) -> bool;
}

#[derive(Default)]
pub struct WorkModuleRegistry {
    records: BTreeMap<(TenantId, ModuleId), ModuleRecord>,
    counts: BTreeMap<TenantId, usize>,
    exported: BTreeMap<(TenantId, ActionId), (ModuleId, Version)>,
    audit: Vec<ModuleAuditEvent>,
    next_audit: u64,
}

impl WorkModuleRegistry {
    pub fn membership_authorizes(&self, _present: bool) -> bool {
        false
    }

    /// Adding a module never rebuilds Mini Horizon core and never enables it.
    pub fn propose(
        &mut self,
        tenant: &TenantId,
        descriptor: ModuleDescriptor,
    ) -> Result<NonZeroU64, WorkModuleRegistryError> {
        validate_descriptor(tenant, &descriptor)?;
        detect_step_cycle(&descriptor.steps)?;
        let key = (tenant.clone(), descriptor.id.clone());
        if self.records.contains_key(&key) {
            return Err(WorkModuleRegistryError::Duplicate);
        }
        if self.records.len() >= MAX_MODULES
            || self.counts.get(tenant).copied().unwrap_or(0) >= MAX_MODULES_PER_TENANT
        {
            return Err(WorkModuleRegistryError::LimitReached);
        }
        self.records.insert(
            key,
            ModuleRecord {
                revision: INITIAL,
                generation: INITIAL,
                descriptor: descriptor.clone(),
                previous: None,
                lifecycle: ModuleLifecycle::Proposed,
                quarantined: false,
            },
        );
        *self.counts.entry(tenant.clone()).or_default() += 1;
        self.push_audit(tenant, &descriptor.id, INITIAL, ModuleAuditKind::Proposed)?;
        Ok(INITIAL)
    }

    pub fn lookup(
        &mut self,
        tenant: &TenantId,
        requester_tenant: &TenantId,
        id: &ModuleId,
    ) -> Result<&ModuleRecord, WorkModuleRegistryError> {
        if tenant != requester_tenant {
            self.push_audit(requester_tenant, id, INITIAL, ModuleAuditKind::LookupDenied)?;
            return Err(WorkModuleRegistryError::CrossTenant);
        }
        self.records
            .get(&(tenant.clone(), id.clone()))
            .ok_or(WorkModuleRegistryError::Missing)
    }

    pub fn get(&self, tenant: &TenantId, id: &ModuleId) -> Option<&ModuleRecord> {
        self.records.get(&(tenant.clone(), id.clone()))
    }

    /// Resolve an exported action to its module without executing code.
    pub fn resolve_exported_action(
        &self,
        tenant: &TenantId,
        action: &ActionId,
    ) -> Option<(&ModuleRecord, Version)> {
        let (module, version) = self.exported.get(&(tenant.clone(), action.clone()))?;
        let record = self.records.get(&(tenant.clone(), module.clone()))?;
        Some((record, *version))
    }

    pub fn advance(
        &mut self,
        tenant: &TenantId,
        id: &ModuleId,
        expected: NonZeroU64,
        next: ModuleLifecycle,
        verifier: Option<&dyn ModulePackageVerifier>,
        reviewer: Option<&PublisherId>,
    ) -> Result<NonZeroU64, WorkModuleRegistryError> {
        let record = self
            .records
            .get_mut(&(tenant.clone(), id.clone()))
            .ok_or(WorkModuleRegistryError::Missing)?;
        if record.revision != expected {
            return Err(WorkModuleRegistryError::StaleRevision);
        }
        if record.quarantined && next != ModuleLifecycle::Removed {
            return Err(WorkModuleRegistryError::Quarantined);
        }
        if next == ModuleLifecycle::SignatureVerified {
            let verifier = verifier.ok_or(WorkModuleRegistryError::VerificationFailed)?;
            if !verifier.verify(
                &record.descriptor.package.signer,
                &record.descriptor.package.digest,
                &record.descriptor.package.signature,
            ) {
                record.lifecycle = ModuleLifecycle::Failed;
                record.quarantined = true;
                let generation = record.generation;
                let module = record.descriptor.id.clone();
                let _ = record;
                self.push_audit(
                    tenant,
                    &module,
                    generation,
                    ModuleAuditKind::VerificationFailed,
                )?;
                return Err(WorkModuleRegistryError::VerificationFailed);
            }
        }
        if next == ModuleLifecycle::Qualified {
            let reviewer = reviewer.ok_or(WorkModuleRegistryError::SelfApprovalDenied)?;
            if reviewer == &record.descriptor.publisher {
                return Err(WorkModuleRegistryError::SelfApprovalDenied);
            }
        }
        if !allowed_transition(record.lifecycle, next) {
            return Err(WorkModuleRegistryError::InvalidTransition);
        }
        let revision = next_revision(expected)?;
        record.revision = revision;
        record.lifecycle = next;
        let generation = record.generation;
        let module = record.descriptor.id.clone();
        let exports = record.descriptor.exported_actions.clone();
        let version = record.descriptor.version;
        let ready = next == ModuleLifecycle::Ready;
        let leaving_ready = matches!(
            next,
            ModuleLifecycle::Draining
                | ModuleLifecycle::Stopped
                | ModuleLifecycle::Failed
                | ModuleLifecycle::Revoked
                | ModuleLifecycle::Removed
                | ModuleLifecycle::RolledBack
        );
        let _ = record;
        if ready {
            for action in exports {
                self.exported
                    .insert((tenant.clone(), action), (module.clone(), version));
            }
        }
        if leaving_ready {
            self.exported.retain(|_, (owner, _)| owner != &module);
        }
        let kind = if next == ModuleLifecycle::Revoked {
            ModuleAuditKind::Revoked
        } else {
            ModuleAuditKind::Lifecycle
        };
        self.push_audit(tenant, &module, generation, kind)?;
        Ok(revision)
    }

    /// Replace the current package with a newer version. Core is not rebuilt.
    pub fn upgrade(
        &mut self,
        tenant: &TenantId,
        expected_generation: NonZeroU64,
        descriptor: ModuleDescriptor,
    ) -> Result<NonZeroU64, WorkModuleRegistryError> {
        validate_descriptor(tenant, &descriptor)?;
        detect_step_cycle(&descriptor.steps)?;
        let record = self
            .records
            .get_mut(&(tenant.clone(), descriptor.id.clone()))
            .ok_or(WorkModuleRegistryError::Missing)?;
        if record.generation != expected_generation {
            return Err(WorkModuleRegistryError::StaleGeneration);
        }
        if !matches!(
            record.lifecycle,
            ModuleLifecycle::Ready | ModuleLifecycle::Stopped | ModuleLifecycle::RolledBack
        ) {
            return Err(WorkModuleRegistryError::InvalidTransition);
        }
        let generation = next_revision(record.generation)?;
        let previous = record.descriptor.clone();
        record.previous = Some(previous);
        record.descriptor = descriptor.clone();
        record.generation = generation;
        record.revision = INITIAL;
        record.lifecycle = ModuleLifecycle::Packaged;
        record.quarantined = false;
        let module = descriptor.id.clone();
        let _ = record;
        self.exported.retain(|_, (owner, _)| owner != &module);
        self.push_audit(tenant, &module, generation, ModuleAuditKind::Upgraded)?;
        Ok(generation)
    }

    /// Restore the previous package generation without rebuilding core.
    pub fn rollback(
        &mut self,
        tenant: &TenantId,
        id: &ModuleId,
        expected_generation: NonZeroU64,
    ) -> Result<NonZeroU64, WorkModuleRegistryError> {
        let record = self
            .records
            .get_mut(&(tenant.clone(), id.clone()))
            .ok_or(WorkModuleRegistryError::Missing)?;
        if record.generation != expected_generation {
            return Err(WorkModuleRegistryError::StaleGeneration);
        }
        let previous = record
            .previous
            .clone()
            .ok_or(WorkModuleRegistryError::InvalidTransition)?;
        let generation = next_revision(record.generation)?;
        record.descriptor = previous;
        record.previous = None;
        record.generation = generation;
        record.revision = INITIAL;
        record.lifecycle = ModuleLifecycle::RolledBack;
        record.quarantined = false;
        let module = id.clone();
        let _ = record;
        self.exported.retain(|_, (owner, _)| owner != &module);
        self.push_audit(tenant, &module, generation, ModuleAuditKind::RolledBack)?;
        Ok(generation)
    }

    pub fn require_ready(
        &self,
        tenant: &TenantId,
        id: &ModuleId,
        expected_generation: NonZeroU64,
    ) -> Result<&ModuleRecord, WorkModuleRegistryError> {
        let record = self
            .records
            .get(&(tenant.clone(), id.clone()))
            .ok_or(WorkModuleRegistryError::Missing)?;
        if record.generation != expected_generation {
            return Err(WorkModuleRegistryError::StaleGeneration);
        }
        if record.quarantined || record.lifecycle != ModuleLifecycle::Ready {
            return Err(WorkModuleRegistryError::NotReady);
        }
        Ok(record)
    }

    pub fn audit_events(&self) -> &[ModuleAuditEvent] {
        &self.audit
    }

    pub fn export_records(&self) -> Vec<(TenantId, ModuleRecord)> {
        self.records
            .iter()
            .map(|((tenant, _), record)| (tenant.clone(), record.clone()))
            .collect()
    }

    pub fn export_audit(&self) -> (u64, Vec<ModuleAuditEvent>) {
        (self.next_audit, self.audit.clone())
    }

    /// Restore exact generation/revision and quarantine state. Failed restore
    /// leaves the previous registry untouched.
    pub fn restore_records(
        &mut self,
        records: Vec<(TenantId, ModuleRecord)>,
        next_audit: u64,
        audit: Vec<ModuleAuditEvent>,
    ) -> Result<(), WorkModuleRegistryError> {
        if records.len() > MAX_MODULES || audit.len() > MAX_AUDIT {
            return Err(WorkModuleRegistryError::LimitReached);
        }
        let mut restored = Self {
            next_audit,
            audit,
            ..Self::default()
        };
        for (tenant, record) in records {
            validate_descriptor(&tenant, &record.descriptor)?;
            detect_step_cycle(&record.descriptor.steps)?;
            let key = (tenant.clone(), record.descriptor.id.clone());
            if restored.records.contains_key(&key) {
                return Err(WorkModuleRegistryError::Duplicate);
            }
            if restored.counts.get(&tenant).copied().unwrap_or(0) >= MAX_MODULES_PER_TENANT {
                return Err(WorkModuleRegistryError::LimitReached);
            }
            if record.lifecycle == ModuleLifecycle::Ready && !record.quarantined {
                for action in &record.descriptor.exported_actions {
                    restored.exported.insert(
                        (tenant.clone(), action.clone()),
                        (record.descriptor.id.clone(), record.descriptor.version),
                    );
                }
            }
            *restored.counts.entry(tenant.clone()).or_default() += 1;
            restored.records.insert(key, record);
        }
        *self = restored;
        Ok(())
    }

    fn push_audit(
        &mut self,
        tenant: &TenantId,
        module: &ModuleId,
        generation: NonZeroU64,
        kind: ModuleAuditKind,
    ) -> Result<(), WorkModuleRegistryError> {
        if self.audit.len() >= MAX_AUDIT {
            return Err(WorkModuleRegistryError::LimitReached);
        }
        self.next_audit = self.next_audit.saturating_add(1);
        self.audit.push(ModuleAuditEvent {
            sequence: self.next_audit,
            tenant: tenant.clone(),
            module: module.clone(),
            generation,
            kind,
        });
        Ok(())
    }
}

fn allowed_transition(current: ModuleLifecycle, next: ModuleLifecycle) -> bool {
    use ModuleLifecycle::*;
    matches!(
        (current, next),
        (Proposed, Reviewed)
            | (Reviewed, Packaged)
            | (Packaged, SignatureVerified)
            | (SignatureVerified, CompatibilityChecked)
            | (CompatibilityChecked, Staged)
            | (Staged, Registered)
            | (Registered, Qualified)
            | (Qualified, Enabled)
            | (Enabled, Ready)
            | (Ready, Draining)
            | (Draining, Stopped)
            | (Stopped, Ready)
            | (RolledBack, SignatureVerified)
            | (Staged, SignatureVerified)
            | (Ready, Failed)
            | (Enabled, Failed)
            | (Ready, Revoked)
            | (Enabled, Revoked)
            | (Qualified, Revoked)
            | (Stopped, Removed)
            | (Failed, Removed)
            | (Revoked, Removed)
            | (RolledBack, Removed)
    )
}

fn validate_descriptor(
    tenant: &TenantId,
    descriptor: &ModuleDescriptor,
) -> Result<(), WorkModuleRegistryError> {
    if descriptor.tenant_scope != *tenant
        || descriptor.exported_actions.is_empty()
        || descriptor.exported_actions.len() > MAX_EXPORTS
        || descriptor.dependencies.len() > MAX_DEPS
        || descriptor.steps.is_empty()
        || descriptor.steps.len() > MAX_STEPS
        || descriptor.max_steps == 0
        || descriptor.max_steps > MAX_STEPS
        || descriptor.steps.len() > descriptor.max_steps
        || descriptor.required_capabilities.len() > MAX_DEPS
        || descriptor.modes.is_empty()
        || descriptor.platforms.is_empty()
        || descriptor.health_protocol.is_empty()
        || descriptor.health_protocol.len() > 64
        || descriptor.resource_scope.is_empty()
        || descriptor.resource_scope.len() > 128
        || descriptor.qualification_evidence.len() > 256
        || descriptor.package.signer != descriptor.publisher
    {
        return Err(WorkModuleRegistryError::InvalidDescriptor);
    }
    let mut ids = BTreeSet::new();
    for step in &descriptor.steps {
        if step.id.is_empty() || step.id.len() > 64 || !ids.insert(step.id.clone()) {
            return Err(WorkModuleRegistryError::InvalidDescriptor);
        }
        if step.depends_on.len() > MAX_STEPS {
            return Err(WorkModuleRegistryError::LimitReached);
        }
    }
    Ok(())
}

fn detect_step_cycle(steps: &[WorkflowStep]) -> Result<(), WorkModuleRegistryError> {
    let mut remaining: BTreeMap<String, BTreeSet<String>> = steps
        .iter()
        .map(|step| {
            (
                step.id.clone(),
                step.depends_on.iter().cloned().collect::<BTreeSet<_>>(),
            )
        })
        .collect();
    for deps in remaining.values() {
        if deps.iter().any(|dep| !remaining.contains_key(dep)) {
            return Err(WorkModuleRegistryError::InvalidDescriptor);
        }
    }
    while !remaining.is_empty() {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|(_, deps)| deps.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        if ready.is_empty() {
            return Err(WorkModuleRegistryError::Cycle);
        }
        for id in ready {
            remaining.remove(&id);
            for deps in remaining.values_mut() {
                deps.remove(&id);
            }
        }
    }
    Ok(())
}

fn next_revision(expected: NonZeroU64) -> Result<NonZeroU64, WorkModuleRegistryError> {
    expected
        .get()
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(WorkModuleRegistryError::StaleRevision)
}
