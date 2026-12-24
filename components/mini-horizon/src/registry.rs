//! Deterministic in-memory registration metadata.
//!
//! This is not an authentication or authorization boundary. The caller must
//! obtain the tenant scope from an authenticated binding before exposing it.

use crate::contracts::{
    CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, ProviderDescriptor, ProviderId,
    TenantId,
};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    Duplicate,
    Missing,
    StaleRevision,
    IncompatibleContract,
    LimitReached,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record<D> {
    pub revision: NonZeroU64,
    pub descriptor: D,
}

type Registry<K, D> = BTreeMap<(TenantId, K), Record<D>>;

const MAX_CLIENTS: usize = 4096;
const MAX_CLIENTS_PER_TENANT: usize = 256;
// Scoped catalogue ceilings keep provider selection and registration bounded.
// A replacement changes an existing record and does not consume a new slot.
const CAPABILITY_LIMITS: (usize, usize) = (4096, 256);
const PROVIDER_LIMITS: (usize, usize) = (8192, 512);
const MAX_PROVIDERS_PER_CAPABILITY: usize = 64;

#[derive(Default)]
pub struct Catalogues {
    clients: Registry<ClientId, ClientDescriptor>,
    client_counts: BTreeMap<TenantId, usize>,
    capabilities: Registry<CapabilityId, CapabilityDescriptor>,
    capability_counts: BTreeMap<TenantId, usize>,
    providers: Registry<ProviderId, ProviderDescriptor>,
    provider_counts: BTreeMap<TenantId, usize>,
    providers_by_capability: BTreeMap<(TenantId, CapabilityId), BTreeSet<ProviderId>>,
}

pub(crate) struct PendingProviderMetadata<'a> {
    current: &'a mut Record<ProviderDescriptor>,
    replacement: ProviderDescriptor,
    revision: NonZeroU64,
}

impl PendingProviderMetadata<'_> {
    pub(crate) fn commit(self) -> NonZeroU64 {
        *self.current = Record {
            revision: self.revision,
            descriptor: self.replacement,
        };
        self.revision
    }
}

pub(crate) const INITIAL_CATALOGUE_REVISION: NonZeroU64 = NonZeroU64::MIN;

fn register<K: Ord, D>(
    map: &mut Registry<K, D>,
    counts: &mut BTreeMap<TenantId, usize>,
    tenant: &TenantId,
    id: K,
    descriptor: D,
    (global_limit, tenant_limit): (usize, usize),
) -> Result<(), RegistryError> {
    let key = (tenant.clone(), id);
    if map.contains_key(&key) {
        return Err(RegistryError::Duplicate);
    }
    if map.len() >= global_limit || counts.get(tenant).copied().unwrap_or(0) >= tenant_limit {
        return Err(RegistryError::LimitReached);
    }
    map.insert(
        key,
        Record {
            revision: INITIAL_CATALOGUE_REVISION,
            descriptor,
        },
    );
    *counts.entry(tenant.clone()).or_default() += 1;
    Ok(())
}

impl Catalogues {
    /// Keep bounded client identity metadata, including retired identities.
    /// Replacement updates the existing record; it does not consume a slot.
    pub fn register_client(
        &mut self,
        tenant: &TenantId,
        descriptor: ClientDescriptor,
    ) -> Result<(), RegistryError> {
        self.insert_client_at(tenant, descriptor, INITIAL_CATALOGUE_REVISION)
    }

    pub(crate) fn insert_client_at(
        &mut self,
        tenant: &TenantId,
        descriptor: ClientDescriptor,
        revision: NonZeroU64,
    ) -> Result<(), RegistryError> {
        let key = (tenant.clone(), descriptor.id.clone());
        if self.clients.contains_key(&key) {
            return Err(RegistryError::Duplicate);
        }
        if self.clients.len() >= MAX_CLIENTS
            || self.client_counts.get(tenant).copied().unwrap_or(0) >= MAX_CLIENTS_PER_TENANT
        {
            return Err(RegistryError::LimitReached);
        }
        self.clients.insert(
            key,
            Record {
                revision,
                descriptor,
            },
        );
        *self.client_counts.entry(tenant.clone()).or_default() += 1;
        Ok(())
    }

    pub fn client(&self, tenant: &TenantId, id: &ClientId) -> Option<&Record<ClientDescriptor>> {
        self.clients.get(&(tenant.clone(), id.clone()))
    }

    /// Preserve the install authority's generation exactly, including gaps
    /// for deployments this runtime did not observe. Never rewind a slot.
    pub(crate) fn advance_installed_client(
        &mut self,
        tenant: &TenantId,
        expected: NonZeroU64,
        descriptor: ClientDescriptor,
        revision: NonZeroU64,
    ) -> Result<(), RegistryError> {
        let record = self
            .clients
            .get_mut(&(tenant.clone(), descriptor.id.clone()))
            .ok_or(RegistryError::Missing)?;
        if record.revision != expected || revision <= expected {
            return Err(RegistryError::StaleRevision);
        }
        *record = Record {
            revision,
            descriptor,
        };
        Ok(())
    }

    /// Atomically compare the current revision and increment it before
    /// replacing metadata. This creates no new identity or app grant.
    pub fn update_client(
        &mut self,
        tenant: &TenantId,
        expected: NonZeroU64,
        descriptor: ClientDescriptor,
    ) -> Result<NonZeroU64, RegistryError> {
        let record = self
            .clients
            .get_mut(&(tenant.clone(), descriptor.id.clone()))
            .ok_or(RegistryError::Missing)?;
        if record.revision != expected {
            return Err(RegistryError::StaleRevision);
        }
        let revision = NonZeroU64::new(
            expected
                .get()
                .checked_add(1)
                .ok_or(RegistryError::StaleRevision)?,
        )
        .ok_or(RegistryError::StaleRevision)?;
        *record = Record {
            revision,
            descriptor,
        };
        Ok(revision)
    }

    pub fn register_capability(
        &mut self,
        tenant: &TenantId,
        descriptor: CapabilityDescriptor,
    ) -> Result<(), RegistryError> {
        if descriptor.dependencies.len() > 32 {
            return Err(RegistryError::LimitReached);
        }
        register(
            &mut self.capabilities,
            &mut self.capability_counts,
            tenant,
            descriptor.id.clone(),
            descriptor,
            CAPABILITY_LIMITS,
        )
    }

    pub fn capability(
        &self,
        tenant: &TenantId,
        id: &CapabilityId,
    ) -> Option<&Record<CapabilityDescriptor>> {
        self.capabilities.get(&(tenant.clone(), id.clone()))
    }

    pub fn register_provider(
        &mut self,
        tenant: &TenantId,
        descriptor: ProviderDescriptor,
    ) -> Result<(), RegistryError> {
        let capability = self
            .capabilities
            .get(&(tenant.clone(), descriptor.capability.clone()))
            .ok_or(RegistryError::Missing)?;
        if !descriptor
            .supports
            .supports(capability.descriptor.contract_version)
        {
            return Err(RegistryError::IncompatibleContract);
        }
        let provider = descriptor.id.clone();
        let scope = (tenant.clone(), descriptor.capability.clone());
        if self
            .providers
            .contains_key(&(tenant.clone(), provider.clone()))
        {
            return Err(RegistryError::Duplicate);
        }
        if self
            .providers_by_capability
            .get(&scope)
            .is_some_and(|ids| ids.len() >= MAX_PROVIDERS_PER_CAPABILITY)
        {
            return Err(RegistryError::LimitReached);
        }
        register(
            &mut self.providers,
            &mut self.provider_counts,
            tenant,
            provider.clone(),
            descriptor,
            PROVIDER_LIMITS,
        )?;
        self.providers_by_capability
            .entry(scope)
            .or_default()
            .insert(provider);
        Ok(())
    }

    /// Preflight a same-capability metadata update and reserve the mutable
    /// record, so its eventual commit cannot race or fail.
    pub(crate) fn prepare_provider_replacement(
        &mut self,
        tenant: &TenantId,
        expected: NonZeroU64,
        replacement: ProviderDescriptor,
    ) -> Result<PendingProviderMetadata<'_>, RegistryError> {
        let current = self
            .providers
            .get_mut(&(tenant.clone(), replacement.id.clone()))
            .ok_or(RegistryError::Missing)?;
        if current.revision != expected {
            return Err(RegistryError::StaleRevision);
        }
        if current.descriptor.capability != replacement.capability {
            return Err(RegistryError::IncompatibleContract);
        }
        let capability = self
            .capabilities
            .get(&(tenant.clone(), replacement.capability.clone()))
            .ok_or(RegistryError::Missing)?;
        if !replacement
            .supports
            .supports(capability.descriptor.contract_version)
        {
            return Err(RegistryError::IncompatibleContract);
        }
        let revision = expected
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(RegistryError::StaleRevision)?;
        Ok(PendingProviderMetadata {
            current,
            replacement,
            revision,
        })
    }

    pub fn export_clients(&self) -> Vec<(TenantId, Record<ClientDescriptor>)> {
        self.clients
            .iter()
            .map(|((tenant, _), record)| (tenant.clone(), record.clone()))
            .collect()
    }

    pub fn export_capabilities(&self) -> Vec<(TenantId, Record<CapabilityDescriptor>)> {
        self.capabilities
            .iter()
            .map(|((tenant, _), record)| (tenant.clone(), record.clone()))
            .collect()
    }

    pub fn export_providers(&self) -> Vec<(TenantId, Record<ProviderDescriptor>)> {
        self.providers
            .iter()
            .map(|((tenant, _), record)| (tenant.clone(), record.clone()))
            .collect()
    }

    /// Restore catalogues with exact CAS revisions. Duplicate or over-limit
    /// snapshots fail closed and leave the previous catalogues untouched.
    pub fn restore(
        &mut self,
        clients: Vec<(TenantId, Record<ClientDescriptor>)>,
        capabilities: Vec<(TenantId, Record<CapabilityDescriptor>)>,
        providers: Vec<(TenantId, Record<ProviderDescriptor>)>,
    ) -> Result<(), RegistryError> {
        let mut restored = Self::default();
        for (tenant, record) in clients {
            restored.insert_client_at(&tenant, record.descriptor, record.revision)?;
        }
        for (tenant, record) in capabilities {
            if record.descriptor.dependencies.len() > 32 {
                return Err(RegistryError::LimitReached);
            }
            let capability_id = record.descriptor.id.clone();
            register(
                &mut restored.capabilities,
                &mut restored.capability_counts,
                &tenant,
                capability_id.clone(),
                record.descriptor,
                CAPABILITY_LIMITS,
            )?;
            if let Some(stored) = restored.capabilities.get_mut(&(tenant, capability_id)) {
                stored.revision = record.revision;
            }
        }
        for (tenant, record) in providers {
            let capability = restored
                .capabilities
                .get(&(tenant.clone(), record.descriptor.capability.clone()))
                .ok_or(RegistryError::Missing)?;
            if !record
                .descriptor
                .supports
                .supports(capability.descriptor.contract_version)
            {
                return Err(RegistryError::IncompatibleContract);
            }
            let provider = record.descriptor.id.clone();
            let scope = (tenant.clone(), record.descriptor.capability.clone());
            if restored
                .providers
                .contains_key(&(tenant.clone(), provider.clone()))
            {
                return Err(RegistryError::Duplicate);
            }
            if restored
                .providers_by_capability
                .get(&scope)
                .is_some_and(|ids| ids.len() >= MAX_PROVIDERS_PER_CAPABILITY)
            {
                return Err(RegistryError::LimitReached);
            }
            register(
                &mut restored.providers,
                &mut restored.provider_counts,
                &tenant,
                provider.clone(),
                record.descriptor,
                PROVIDER_LIMITS,
            )?;
            if let Some(stored) = restored.providers.get_mut(&(tenant, provider.clone())) {
                stored.revision = record.revision;
            }
            restored
                .providers_by_capability
                .entry(scope)
                .or_default()
                .insert(provider);
        }
        *self = restored;
        Ok(())
    }

    pub fn providers_for<'a>(
        &'a self,
        tenant: &'a TenantId,
        capability: &'a CapabilityId,
    ) -> impl Iterator<Item = &'a Record<ProviderDescriptor>> + 'a {
        self.providers_by_capability
            .get(&(tenant.clone(), capability.clone()))
            .into_iter()
            .flatten()
            .filter_map(move |id| self.providers.get(&(tenant.clone(), id.clone())))
    }
}

/// Deterministic preference among candidates already deemed eligible by the caller.
pub(crate) fn prefer_provider(a: &ProviderDescriptor, b: &ProviderDescriptor) -> Ordering {
    a.implementation_version
        .cmp(&b.implementation_version)
        .then_with(|| b.id.cmp(&a.id))
}
