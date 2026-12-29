//! Durable Host OS runtime composition: registries, signed Auth, isolated
//! Work Module execution, and crash-safe restart. Zero-native mode remains
//! fail-closed and never falls back to Host OS execution.

use crate::action_registry::{
    ActionDescriptor, ActionLifecycle, ActionOwner, ActionRecord, ActionRegistry, ActionSemantics,
    ActionVisibility, HandlerReference, PermissionScope, SchemaDescriptor,
};
use crate::auth::{AuthAuthority, AuthError, LocalEd25519Authority, SignedEnrollment};
use crate::bindings::{AppContext, BindRequest, BindingManager};
use crate::bootstrap::{ApplicationClients, Manifest, Requirement, VerifiedApp};
use crate::contracts::{
    ActionId, CapabilityDescriptor, CapabilityId, ClientDescriptor, ClientId, ModuleId,
    OperationId, ProviderDescriptor, ProviderId, PublisherId, SchemaId, SupportedVersions,
    TenantId, Version,
};
use crate::durable::{
    DurableError, DurableStore, FileDurableStore, load_snapshot, persist_snapshot,
};
use crate::invocation::{ActionGrantScope, ActionInvokeRequest};
use crate::local_pairing::{LocalGroupInvitation, node_id_from_public_key};
use crate::module_exec::{IsolatedLaunch, ModuleSupervisor};
use crate::operating_state::{
    LocalTopologyRole, OperatingState, VerifiedArcumAuthorization, VerifiedArcumConnection,
    VerifiedLocalGroupPairing,
};
use crate::owned_exit::{
    OwnedExitBinding, OwnedExitScope, OwnedProcessExit, SignedOwnedProcessExit,
};
use crate::registry::Catalogues;
use crate::work_module_registry::{
    IsolationClass, ModuleDescriptor, ModuleLifecycle, ModuleRecord, PackageMetadata,
    WorkModuleRegistry, WorkflowStep,
};
use crate::workload::WorkloadOrchestrator;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zero_workload::contract::OperatingMode;
use zero_workload::{ExitState, WorkloadStatus};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostRuntimeError {
    Durable(DurableError),
    Auth(AuthError),
    Denied,
    NotReady,
    Stale,
    CrossApp,
    UnknownTask,
    Io,
    RecoveryInProgress,
    Mode,
}

impl From<DurableError> for HostRuntimeError {
    fn from(error: DurableError) -> Self {
        Self::Durable(error)
    }
}

impl From<AuthError> for HostRuntimeError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuntimeSnapshot {
    revision: u64,
    policy_generation: u64,
    catalogues_clients: Vec<ClientSnap>,
    capabilities: Vec<CapabilitySnap>,
    providers: Vec<ProviderSnap>,
    manifests: Vec<ManifestSnap>,
    actions: Vec<ActionSnap>,
    modules: Vec<ModuleSnap>,
    receipts: Vec<ReceiptSnap>,
    #[serde(default)]
    owned_amf: Vec<crate::platform_amf::OwnedAmfRecord>,
    #[serde(default)]
    amf_controls: crate::platform_amf::AmfControls,
    revoked_grants: Vec<String>,
    grants: Vec<GrantSnap>,
    enrolled: Vec<EnrolledSnap>,
    #[serde(default)]
    mcp_disabled_apps: Vec<(String, String)>,
    #[serde(default)]
    operating_state: OperatingState,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct EnrolledSnap {
    tenant: String,
    app: String,
    publisher: String,
    public_key: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClientSnap {
    tenant: String,
    id: String,
    publisher: String,
    major: u32,
    minor: u32,
    patch: u32,
    revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapabilitySnap {
    tenant: String,
    id: String,
    major: u32,
    minor: u32,
    patch: u32,
    revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProviderSnap {
    tenant: String,
    id: String,
    capability: String,
    major: u32,
    minor: u32,
    patch: u32,
    revision: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ManifestSnap {
    tenant: String,
    app: String,
    publisher: String,
    capability: String,
    operation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActionSnap {
    tenant: String,
    id: String,
    owner: String,
    publisher: String,
    major: u32,
    minor: u32,
    patch: u32,
    revision: u64,
    lifecycle: String,
    visibility: String,
    qualified: bool,
    capability: String,
    module: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ModuleSnap {
    tenant: String,
    id: String,
    publisher: String,
    major: u32,
    minor: u32,
    patch: u32,
    revision: u64,
    generation: u64,
    lifecycle: String,
    quarantined: bool,
    digest: [u8; 32],
    signature: String,
    exported: String,
    capability: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReceiptSnap {
    tenant: String,
    app: String,
    idempotency_key: u64,
    fingerprint: [u8; 32],
    #[serde(default)]
    ownership: Option<[u8; 32]>,
    #[serde(default)]
    host_pending: bool,
    #[serde(default)]
    owned_exit: Option<SignedOwnedProcessExit>,
    task_id: u64,
    action: String,
    module: Option<String>,
    result: Option<u64>,
    events: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct GrantSnap {
    grant_id: String,
    tenant: String,
    app: String,
    action: String,
    capability: String,
    operation: String,
    policy_generation: u64,
    expires_unix_ms: u64,
    revision: u64,
    signature: String,
}

struct LiveTask {
    key: u64,
    fingerprint: [u8; 32],
    input_digest: [u8; 32],
    owner: VerifiedApp,
    app_key: [u8; 32],
    tenant: String,
    app: String,
    spawned: zero_workload::SpawnResult,
}

/// Durable Mini Horizon Host OS runtime.
pub struct HostRuntime {
    data_dir: PathBuf,
    terminal_workspace: PathBuf,
    store: Box<dyn DurableStore + Send>,
    auth: LocalEd25519Authority,
    catalogues: Catalogues,
    clients: ApplicationClients,
    bindings: BindingManager,
    actions: ActionRegistry,
    modules: WorkModuleRegistry,
    workloads: WorkloadOrchestrator,
    supervisor: ModuleSupervisor,
    receipts: BTreeMap<(String, String, u64), ReceiptSnap>,
    owned_amf: BTreeMap<(String, String, [u8; 32]), crate::platform_amf::OwnedAmfRecord>,
    // Never serialized: a recovery snapshot cannot recreate a worker's
    // in-flight execution authority or claim a newly completed result.
    owned_amf_live: BTreeSet<(String, String, [u8; 32])>,
    // Results stay only in memory; the recovered durable digest does not
    // recreate a result or reopen an uncertain side effect.
    owned_amf_results:
        BTreeMap<(String, String, [u8; 32]), crate::platform_amf::OwnedGatewayResult>,
    owned_result_check_active: bool,
    amf_controls: crate::platform_amf::AmfControls,
    amf_backend_bound: bool,
    amf_bound_ai: crate::platform_amf::BoundAiProviders,
    // Boot-local diagnostic association identity, never persisted.
    anp_boot_nonce: [u8; 16],
    live: BTreeMap<u64, LiveTask>,
    mcp_disabled_apps: BTreeSet<(String, String)>,
    revision: u64,
    mode: OperatingMode,
    operating_state: OperatingState,
}

impl HostRuntime {
    pub fn create(
        data_dir: impl AsRef<Path>,
        worker: impl AsRef<Path>,
        auth_seed: [u8; 32],
        mode: OperatingMode,
    ) -> Result<Self, HostRuntimeError> {
        Self::create_inner(data_dir, worker, auth_seed, mode, None)
    }

    /// Trusted composition only: restore from an already verified native
    /// DurableStore. Missing recovered state is fatal; never fall back to a
    /// local file store or silently initialize a replacement identity.
    pub fn create_with_recovered_store(
        data_dir: impl AsRef<Path>,
        worker: impl AsRef<Path>,
        auth_seed: [u8; 32],
        mode: OperatingMode,
        store: Box<dyn DurableStore + Send>,
    ) -> Result<Self, HostRuntimeError> {
        Self::create_inner(data_dir, worker, auth_seed, mode, Some(store))
    }

    fn create_inner(
        data_dir: impl AsRef<Path>,
        worker: impl AsRef<Path>,
        auth_seed: [u8; 32],
        mode: OperatingMode,
        recovered: Option<Box<dyn DurableStore + Send>>,
    ) -> Result<Self, HostRuntimeError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let restore_guard = data_dir.join(".restore-in-progress");
        match std::fs::symlink_metadata(&restore_guard) {
            Ok(_) => return Err(HostRuntimeError::RecoveryInProgress),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(HostRuntimeError::Io),
        }
        std::fs::create_dir_all(&data_dir).map_err(|_| HostRuntimeError::Io)?;
        let require_recovered = recovered.is_some();
        let store: Box<dyn DurableStore + Send> = match recovered {
            Some(store) => store,
            None => Box::new(FileDurableStore::open(data_dir.join("durable"))?),
        };
        let supervisor = ModuleSupervisor::new(data_dir.join("work"), worker)
            .map_err(|_| HostRuntimeError::Io)?;
        let workloads = match mode {
            OperatingMode::HostOs => WorkloadOrchestrator::host_os(1),
            OperatingMode::ZeroNative => WorkloadOrchestrator::zero_native_unready(1),
        };
        let terminal_workspace = std::fs::canonicalize(&data_dir)
            .map_err(|_| HostRuntimeError::Io)?
            .join("workspaces/default");
        let mut anp_boot_nonce = [0u8; 16];
        {
            use std::io::Read as _;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut anp_boot_nonce))
                .map_err(|_| HostRuntimeError::Io)?;
        }
        if anp_boot_nonce == [0; 16] {
            return Err(HostRuntimeError::Denied);
        }
        let mut runtime = Self {
            data_dir,
            terminal_workspace,
            store,
            auth: LocalEd25519Authority::from_seed(auth_seed),
            catalogues: Catalogues::default(),
            clients: ApplicationClients::default(),
            bindings: BindingManager::default(),
            actions: ActionRegistry::default(),
            modules: WorkModuleRegistry::default(),
            workloads,
            supervisor,
            receipts: BTreeMap::new(),
            owned_amf: BTreeMap::new(),
            owned_amf_live: BTreeSet::new(),
            owned_amf_results: BTreeMap::new(),
            owned_result_check_active: false,
            amf_controls: Default::default(),
            amf_backend_bound: false,
            amf_bound_ai: Default::default(),
            anp_boot_nonce,
            live: BTreeMap::new(),
            mcp_disabled_apps: BTreeSet::new(),
            revision: 0,
            mode,
            operating_state: OperatingState::for_boot(mode, None),
        };
        runtime.restore_if_present()?;
        if require_recovered && runtime.revision == 0 {
            return Err(HostRuntimeError::Durable(DurableError::Missing));
        }
        Ok(runtime)
    }

    /// Test-only Zero-native runtime bound to a local Cp167Harness socket.
    /// Production must use a mutually authenticated owner-side proxy.
    pub fn create_zero_native_cp167_test_harness(
        data_dir: impl AsRef<Path>,
        worker: impl AsRef<Path>,
        auth_seed: [u8; 32],
        socket: impl AsRef<Path>,
        manifest_index: u32,
        lease_expires_unix_ms: u64,
    ) -> Result<Self, HostRuntimeError> {
        let mut runtime = Self::create(data_dir, worker, auth_seed, OperatingMode::ZeroNative)?;
        runtime.workloads = WorkloadOrchestrator::zero_native_cp167_test_harness(
            1,
            socket,
            manifest_index,
            lease_expires_unix_ms,
        )
        .map_err(|_| HostRuntimeError::NotReady)?;
        Ok(runtime)
    }

    /// Operator-side configuration, never a ZHIP registration or grant operation.
    pub fn set_terminal_workspace(&mut self, path: PathBuf) -> Result<(), HostRuntimeError> {
        if !crate::terminal_route::valid_workspace(&path) || !self.live.is_empty() {
            return Err(HostRuntimeError::Denied);
        }
        self.terminal_workspace = path;
        Ok(())
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn auth(&self) -> &LocalEd25519Authority {
        &self.auth
    }

    pub fn auth_mut(&mut self) -> &mut LocalEd25519Authority {
        &mut self.auth
    }

    pub fn mode(&self) -> OperatingMode {
        self.mode
    }

    pub fn operating_state(&self) -> &OperatingState {
        &self.operating_state
    }

    pub fn local_node_public_key(&self) -> [u8; 32] {
        self.auth.public_key_bytes()
    }

    pub(crate) fn anp_boot_nonce(&self) -> [u8; 16] {
        self.anp_boot_nonce
    }

    pub fn local_node_id(&self) -> String {
        node_id_from_public_key(&self.local_node_public_key())
    }

    /// Issue a signed local-group invitation with a cryptographically random
    /// nonce and a short, bounded expiry.
    pub fn issue_local_group_invitation(
        &self,
        group_id: &str,
        member_node_id: &str,
        pairing_revision: u64,
        expires_unix_ms: u64,
    ) -> Result<LocalGroupInvitation, HostRuntimeError> {
        let local_node_id = self.local_node_id();
        if pairing_revision < self.operating_state.local_pairing_revision_floor(group_id) {
            return Err(HostRuntimeError::Denied);
        }
        match (
            &self.operating_state.local_role,
            member_node_id == local_node_id,
        ) {
            (LocalTopologyRole::Standalone, true) => {}
            (LocalTopologyRole::LocalMaster { binding }, true)
                if self.operating_state.local_group_authority_active()
                    && binding.group_id == group_id
                    && pairing_revision > binding.pairing_revision => {}
            (LocalTopologyRole::LocalMaster { binding }, false)
                if self.operating_state.local_group_authority_active()
                    && binding.group_id == group_id
                    && pairing_revision == binding.pairing_revision => {}
            _ => return Err(HostRuntimeError::Denied),
        }

        use std::io::Read as _;
        let mut nonce = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut nonce))
            .map_err(|_| HostRuntimeError::Denied)?;
        if nonce == [0; 16] {
            return Err(HostRuntimeError::Denied);
        }
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(u64::MAX);
        crate::local_pairing::issue_invitation(
            &self.auth,
            group_id,
            member_node_id,
            pairing_revision,
            expires_unix_ms,
            nonce,
            now_unix_ms,
        )
        .map_err(|_| HostRuntimeError::Denied)
    }

    /// Apply a local-group invitation only after verifying the separately
    /// pinned master key and this node's own identity.
    pub fn apply_local_group_invitation(
        &mut self,
        invitation: &LocalGroupInvitation,
        trusted_master_public_key: [u8; 32],
    ) -> Result<u64, HostRuntimeError> {
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(u64::MAX);
        let verified = crate::local_pairing::verify_invitation(
            invitation,
            &trusted_master_public_key,
            &self.auth.public_key_bytes(),
            now_unix_ms,
        )
        .map_err(|_| HostRuntimeError::Denied)?;
        self.set_local_topology_role(verified.role, Some(verified.proof))
    }

    fn persist_operating_state_change(
        &mut self,
        change: impl FnOnce(
            &mut OperatingState,
        ) -> Result<(), crate::operating_state::OperatingStateError>,
    ) -> Result<u64, HostRuntimeError> {
        let previous = self.operating_state.clone();
        let previous_revision = self.revision;
        change(&mut self.operating_state).map_err(|_| HostRuntimeError::Denied)?;
        match self.persist() {
            Ok(revision) => Ok(revision),
            Err(error) => {
                // Persistence failure invalidates all boot-local pairing and
                // Arcum proofs. Keep only the non-authoritative configuration.
                self.operating_state = OperatingState::for_boot(self.mode, Some(previous));
                self.revision = previous_revision;
                Err(error)
            }
        }
    }

    /// Persist a local topology configuration only after a pairing adapter has
    /// verified the exact local-group binding. The role itself grants no rights.
    pub fn set_local_topology_role(
        &mut self,
        role: LocalTopologyRole,
        pairing: Option<VerifiedLocalGroupPairing>,
    ) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(|state| state.set_local_role(role, pairing))
    }

    /// Record local installation detection. This does not authorize global control.
    pub fn record_arcum_installation_detected(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(OperatingState::mark_arcum_installed)
    }

    /// Record validated Arcum configuration. Connection and Auth are still required.
    pub fn record_arcum_configuration_validated(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(OperatingState::mark_arcum_configured)
    }

    /// Record a peer-authenticated Arcum connection; it remains unauthorized.
    pub fn record_arcum_connection_verified(
        &mut self,
        connection: VerifiedArcumConnection,
    ) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(|state| state.mark_arcum_connected(connection))
    }

    /// Record a canonical Arcum Auth receipt bound to the current connection.
    pub fn record_arcum_authorization_verified(
        &mut self,
        authorization: VerifiedArcumAuthorization,
    ) -> Result<u64, HostRuntimeError> {
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(u64::MAX);
        self.persist_operating_state_change(|state| {
            state.mark_arcum_authorized(authorization, now_unix_ms)
        })
    }

    pub fn record_arcum_authorization_revoked(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(OperatingState::mark_arcum_unauthorized)
    }

    pub fn record_arcum_disconnected(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(OperatingState::mark_arcum_disconnected)
    }

    pub fn record_arcum_configuration_removed(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(OperatingState::mark_arcum_unconfigured)
    }

    pub fn record_arcum_uninstalled(&mut self) -> Result<u64, HostRuntimeError> {
        self.persist_operating_state_change(|state| {
            state.mark_arcum_uninstalled();
            Ok(())
        })
    }

    pub fn supervisor(&self) -> &ModuleSupervisor {
        &self.supervisor
    }

    pub fn persist(&mut self) -> Result<u64, HostRuntimeError> {
        self.revision = self.revision.saturating_add(1);
        let snapshot = self.export_snapshot();
        let payload = serde_json::to_vec(&snapshot).map_err(|_| HostRuntimeError::Io)?;
        persist_snapshot(self.store.as_mut(), self.revision, &payload)?;
        Ok(self.revision)
    }

    pub fn enroll_signed(
        &mut self,
        enrollment: &SignedEnrollment,
        capability: &str,
        operation: &str,
    ) -> Result<VerifiedApp, HostRuntimeError> {
        // Auth installs the key before catalogue enrollment. Reject a
        // duplicate first so a failed registration cannot rotate custody.
        if self
            .auth
            .enrolled_identity(&enrollment.tenant, &enrollment.app)
            .is_some()
            || self
                .catalogues
                .client(&enrollment.tenant, &enrollment.app)
                .is_some()
        {
            return Err(HostRuntimeError::Denied);
        }
        let identity = self.auth.enroll_app(enrollment)?;
        let manifest = Manifest {
            client: ClientDescriptor {
                id: identity.client.clone(),
                publisher: identity.publisher.clone(),
                manifest_version: version(1, 0, 0),
            },
            requirements: vec![Requirement {
                capability: CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?,
                versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0)
                    .map_err(|_| HostRuntimeError::Denied)?,
                required: true,
                operations: [OperationId::new(operation).map_err(|_| HostRuntimeError::Denied)?]
                    .into(),
            }],
        };
        self.clients
            .enroll(
                &mut self.catalogues,
                Some(&self.auth),
                identity.client.as_str().as_bytes(),
                manifest,
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        self.persist()?;
        Ok(identity)
    }

    pub fn register_capability_provider(
        &mut self,
        tenant: &TenantId,
        capability: &str,
        provider: &str,
        operation: &str,
    ) -> Result<(), HostRuntimeError> {
        let _ = operation;
        let capability_id = CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?;
        self.catalogues
            .register_capability(
                tenant,
                CapabilityDescriptor {
                    id: capability_id.clone(),
                    contract_version: version(1, 0, 0),
                    dependencies: BTreeMap::new(),
                },
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        self.catalogues
            .register_provider(
                tenant,
                ProviderDescriptor {
                    id: ProviderId::new(provider).map_err(|_| HostRuntimeError::Denied)?,
                    implementation_version: version(1, 0, 0),
                    capability: capability_id.clone(),
                    supports: SupportedVersions::new(NonZeroU32::MIN, 0, 0)
                        .map_err(|_| HostRuntimeError::Denied)?,
                },
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        let provider_id = ProviderId::new(provider).map_err(|_| HostRuntimeError::Denied)?;
        let operation_id = OperationId::new(operation).map_err(|_| HostRuntimeError::Denied)?;
        self.bindings
            .register(tenant, &provider_id, [operation_id].into())
            .map_err(|_| HostRuntimeError::Denied)?;
        self.bindings
            .observe(tenant, &provider_id, NonZeroU64::MIN, true, true)
            .map_err(|_| HostRuntimeError::Denied)?;
        self.bindings
            .transition(
                tenant,
                &provider_id,
                NonZeroU64::MIN,
                crate::bindings::ProviderState::Enabled,
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        self.persist()?;
        Ok(())
    }

    pub fn register_action(
        &mut self,
        tenant: &TenantId,
        app: &ClientId,
        publisher: &PublisherId,
        action: &str,
        capability: &str,
        module: Option<&str>,
    ) -> Result<u64, HostRuntimeError> {
        let descriptor = ActionDescriptor {
            id: ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?,
            version: version(1, 0, 0),
            owner: ActionOwner::App(app.clone()),
            publisher: publisher.clone(),
            input_schema: schema("schema.input")?,
            output_schema: schema("schema.output")?,
            error_schema: schema("schema.error")?,
            effect: zero_workload::EffectClass::Idempotent,
            permission_scope: PermissionScope {
                resource: "app.resource".to_owned(),
                operations: ["invoke".to_owned()].into(),
            },
            capability_deps: vec![
                CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?,
            ],
            module_deps: module
                .map(ModuleId::new)
                .transpose()
                .map_err(|_| HostRuntimeError::Denied)?
                .into_iter()
                .collect(),
            modes: ["host-os".to_owned(), "zero-native".to_owned()].into(),
            platforms: ["linux".to_owned()].into(),
            semantics: ActionSemantics {
                deadline: Duration::from_secs(5),
                cancellable: true,
                idempotent: true,
                max_input_bytes: 4096,
            },
            handler: HandlerReference {
                module: module
                    .map(ModuleId::new)
                    .transpose()
                    .map_err(|_| HostRuntimeError::Denied)?,
                handler: "invoke".to_owned(),
                artifact_digest: [2; 32],
            },
            compatibility_major: 1,
        };
        let action_id = ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?;
        let mut revision = if let Some(existing) =
            self.actions
                .lookup_for_owner(tenant, &action_id, version(1, 0, 0))
        {
            existing.revision
        } else {
            self.actions
                .register(tenant, descriptor)
                .map_err(|_| HostRuntimeError::Denied)?
        };
        if self
            .actions
            .lookup_for_owner(tenant, &action_id, version(1, 0, 0))
            .is_some_and(|record| record.visibility != ActionVisibility::Published)
        {
            revision = self
                .actions
                .publish(tenant, publisher, &action_id, version(1, 0, 0), revision)
                .map_err(|_| HostRuntimeError::Denied)?;
        }
        for next in [
            ActionLifecycle::Qualified,
            ActionLifecycle::Enabled,
            ActionLifecycle::Invocable,
        ] {
            let current = self
                .actions
                .lookup_for_owner(tenant, &action_id, version(1, 0, 0))
                .ok_or(HostRuntimeError::Denied)?;
            if current.lifecycle == ActionLifecycle::Invocable {
                revision = current.revision;
                break;
            }
            revision = current.revision;
            revision = self
                .actions
                .transition(tenant, &action_id, version(1, 0, 0), revision, next)
                .map_err(|_| HostRuntimeError::Denied)?;
        }
        self.persist()?;
        Ok(revision.get())
    }

    pub fn ensure_capability_provider(
        &mut self,
        tenant: &TenantId,
        capability: &str,
        provider: &str,
        operation: &str,
    ) -> Result<(), HostRuntimeError> {
        let capability_id = CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?;
        if self.catalogues.capability(tenant, &capability_id).is_none() {
            return self.register_capability_provider(tenant, capability, provider, operation);
        }
        let provider_id = ProviderId::new(provider).map_err(|_| HostRuntimeError::Denied)?;
        let operation_id = OperationId::new(operation).map_err(|_| HostRuntimeError::Denied)?;
        let _ = self
            .bindings
            .ensure_operation(tenant, &provider_id, operation_id);
        self.persist()?;
        Ok(())
    }

    pub fn set_app_mcp_enabled(
        &mut self,
        tenant: &TenantId,
        app: &ClientId,
        enabled: bool,
    ) -> Result<u64, HostRuntimeError> {
        let key = (tenant.as_str().to_owned(), app.as_str().to_owned());
        if enabled {
            self.mcp_disabled_apps.remove(&key);
        } else {
            self.mcp_disabled_apps.insert(key);
        }
        self.persist()
    }

    pub fn is_app_mcp_enabled(&self, tenant: &TenantId, app: &ClientId) -> bool {
        !self
            .mcp_disabled_apps
            .contains(&(tenant.as_str().to_owned(), app.as_str().to_owned()))
    }

    pub fn list_actions(
        &self,
        tenant: &TenantId,
        app_filter: Option<&ClientId>,
    ) -> Vec<ActionSummary> {
        let manifests = self.clients.export_manifests();
        let mut out = Vec::new();
        for (rec_tenant, record) in self.actions.export_records() {
            if &rec_tenant != tenant {
                continue;
            }
            let ActionOwner::App(owner_app) = &record.descriptor.owner else {
                continue;
            };
            if let Some(filter) = app_filter {
                if owner_app != filter {
                    continue;
                }
            }
            let capability = record
                .descriptor
                .capability_deps
                .first()
                .map(|c| c.as_str().to_owned())
                .unwrap_or_else(|| "arcum.host.arithmetic".to_owned());
            let operation = manifests
                .iter()
                .find(|(t, m)| t == tenant && &m.client.id == owner_app)
                .and_then(|(_, m)| {
                    m.requirements
                        .iter()
                        .find(|r| r.capability.as_str() == capability)
                        .and_then(|r| r.operations.iter().next())
                        .map(|op| op.as_str().to_owned())
                })
                .unwrap_or_else(|| "invoke".to_owned());
            out.push(ActionSummary {
                tenant: tenant.as_str().to_owned(),
                app: owner_app.as_str().to_owned(),
                publisher: record.descriptor.publisher.as_str().to_owned(),
                action: record.descriptor.id.as_str().to_owned(),
                capability,
                operation,
                module: record
                    .descriptor
                    .handler
                    .module
                    .as_ref()
                    .map(|m| m.as_str().to_owned()),
                revision: record.revision.get(),
                mcp_enabled: self.is_app_mcp_enabled(tenant, owner_app),
            });
        }
        out
    }

    pub fn lookup_action(
        &self,
        tenant: &TenantId,
        _app: &ClientId,
        action: &str,
    ) -> Result<ActionRecord, HostRuntimeError> {
        self.actions
            .lookup_for_owner(
                tenant,
                &ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?,
                version(1, 0, 0),
            )
            .cloned()
            .ok_or(HostRuntimeError::Denied)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_module(
        &mut self,
        tenant: &TenantId,
        publisher: &PublisherId,
        module: &str,
        action: &str,
        capability: &str,
        patch: u32,
        digest: [u8; 32],
        signature: [u8; 64],
    ) -> Result<u64, HostRuntimeError> {
        if self
            .auth
            .verify_package(publisher, &digest, &signature)
            .is_err()
        {
            let descriptor = module_descriptor(
                tenant, publisher, module, action, capability, patch, digest, signature,
            )?;
            let _ = self.modules.propose(tenant, descriptor);
            if let Some(record) = self.modules.get(tenant, &ModuleId::new(module).unwrap()) {
                let mut revision = record.revision;
                for next in [
                    ModuleLifecycle::Reviewed,
                    ModuleLifecycle::Packaged,
                    ModuleLifecycle::SignatureVerified,
                ] {
                    let result = self.modules.advance(
                        tenant,
                        &ModuleId::new(module).unwrap(),
                        revision,
                        next,
                        Some(&self.auth),
                        None,
                    );
                    if next == ModuleLifecycle::SignatureVerified {
                        self.persist()?;
                        return Err(HostRuntimeError::Denied);
                    }
                    revision = result.map_err(|_| HostRuntimeError::Denied)?;
                }
            }
            return Err(HostRuntimeError::Denied);
        }
        let descriptor = module_descriptor(
            tenant, publisher, module, action, capability, patch, digest, signature,
        )?;
        let id = descriptor.id.clone();
        let mut revision = if let Some(existing) = self.modules.get(tenant, &id) {
            if patch > existing.descriptor.version.patch {
                self.modules
                    .upgrade(tenant, existing.generation, descriptor)
                    .map_err(|_| HostRuntimeError::Denied)?;
                self.modules.get(tenant, &id).unwrap().revision
            } else {
                existing.revision
            }
        } else {
            self.modules
                .propose(tenant, descriptor)
                .map_err(|_| HostRuntimeError::Denied)?
        };
        let reviewer = PublisherId::new("platform.reviewer").unwrap();
        let start = self.modules.get(tenant, &id).unwrap().lifecycle;
        let path: &[ModuleLifecycle] = match start {
            ModuleLifecycle::Proposed => &[
                ModuleLifecycle::Reviewed,
                ModuleLifecycle::Packaged,
                ModuleLifecycle::SignatureVerified,
                ModuleLifecycle::CompatibilityChecked,
                ModuleLifecycle::Staged,
                ModuleLifecycle::Registered,
                ModuleLifecycle::Qualified,
                ModuleLifecycle::Enabled,
                ModuleLifecycle::Ready,
            ],
            ModuleLifecycle::Packaged | ModuleLifecycle::RolledBack => &[
                ModuleLifecycle::SignatureVerified,
                ModuleLifecycle::CompatibilityChecked,
                ModuleLifecycle::Staged,
                ModuleLifecycle::Registered,
                ModuleLifecycle::Qualified,
                ModuleLifecycle::Enabled,
                ModuleLifecycle::Ready,
            ],
            ModuleLifecycle::Ready => &[],
            _ => return Err(HostRuntimeError::Denied),
        };
        for next in path {
            revision = self
                .modules
                .advance(
                    tenant,
                    &id,
                    revision,
                    *next,
                    Some(&self.auth),
                    Some(&reviewer),
                )
                .map_err(|_| HostRuntimeError::Denied)?;
        }
        let generation = self.modules.get(tenant, &id).unwrap().generation.get();
        self.supervisor
            .mark_ready(tenant.as_str(), module, generation, patch)
            .map_err(|_| HostRuntimeError::NotReady)?;
        self.persist()?;
        Ok(generation)
    }

    pub fn lookup_module(
        &self,
        tenant: &TenantId,
        module: &str,
    ) -> Result<ModuleRecord, HostRuntimeError> {
        self.modules
            .get(
                tenant,
                &ModuleId::new(module).map_err(|_| HostRuntimeError::Denied)?,
            )
            .cloned()
            .ok_or(HostRuntimeError::Denied)
    }

    pub fn issue_grant(
        &mut self,
        identity: &VerifiedApp,
        action: &str,
        capability: &str,
        operation: &str,
        module: Option<&str>,
    ) -> Result<String, HostRuntimeError> {
        let scope = ActionGrantScope {
            tenant: identity.tenant.clone(),
            app: identity.client.clone(),
            publisher: identity.publisher.clone(),
            action: ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?,
            version: version(1, 0, 0),
            module: module
                .map(ModuleId::new)
                .transpose()
                .map_err(|_| HostRuntimeError::Denied)?,
            capability: CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?,
            operation: OperationId::new(operation).map_err(|_| HostRuntimeError::Denied)?,
        };
        let pass = self.auth.issue_action_grant(&scope)?;
        self.persist()?;
        Ok(pass.grant_id)
    }

    pub fn revoke_grant(&mut self, grant_id: &str) -> Result<(), HostRuntimeError> {
        self.auth.revoke_grant(grant_id)?;
        self.persist()?;
        Ok(())
    }

    /// Application-facing gateway admission only. The platform's canonical
    /// AMF service owns the independent operation and effect authorization.
    pub(crate) fn authorize_platform_amf(
        &self,
        identity: &VerifiedApp,
        handshake_key: &[u8; 32],
    ) -> Result<[NonZeroU64; 4], HostRuntimeError> {
        use crate::platform_amf::{CAPABILITY, OPERATION, PROVIDER, action_for};
        if self.mode != OperatingMode::HostOs
            || &self.owner_key(identity)? != handshake_key
            || !self.is_app_mcp_enabled(&identity.tenant, &identity.client)
        {
            return Err(HostRuntimeError::Denied);
        }
        let action = ActionId::new(&action_for(identity.client.as_str()))
            .map_err(|_| HostRuntimeError::Denied)?;
        let capability = CapabilityId::new(CAPABILITY).map_err(|_| HostRuntimeError::Denied)?;
        let operation = OperationId::new(OPERATION).map_err(|_| HostRuntimeError::Denied)?;
        let record = self
            .actions
            .require_invocable(
                &identity.tenant,
                &identity.client,
                &action,
                version(1, 0, 0),
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        if record.descriptor.owner != ActionOwner::App(identity.client.clone())
            || record.descriptor.publisher != identity.publisher
            || record.descriptor.capability_deps != [capability.clone()]
            || !record.descriptor.module_deps.is_empty()
        {
            return Err(HostRuntimeError::Denied);
        }
        let manifest = self
            .clients
            .export_manifests()
            .into_iter()
            .find(|(tenant, m)| tenant == &identity.tenant && m.client.id == identity.client)
            .map(|(_, m)| m)
            .ok_or(HostRuntimeError::Denied)?;
        let binding = self
            .bindings
            .bind(
                &self.clients,
                &self.catalogues,
                AppContext {
                    manifest: &manifest,
                    evidence: identity.client.as_str().as_bytes(),
                    verifier: Some(&self.auth),
                },
                BindRequest {
                    capability: &capability,
                    operation: &operation,
                },
                Some(&self.auth),
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        if binding.scope().provider.as_str() != PROVIDER {
            return Err(HostRuntimeError::Denied);
        }
        let scope = ActionGrantScope {
            tenant: identity.tenant.clone(),
            app: identity.client.clone(),
            publisher: identity.publisher.clone(),
            action,
            version: version(1, 0, 0),
            module: None,
            capability,
            operation,
        };
        Ok([
            self.auth.check_action_grant(&scope, None)?,
            record.revision,
            binding.scope().provider_generation,
            binding.client_revision(),
        ])
    }

    // Reserve in the existing durable snapshot before handing the attempt to
    // AMF. Unknown/withheld effects can never be resubmitted by this receipt.
    pub(crate) fn reserve_owned_amf(
        &mut self,
        identity: &VerifiedApp,
        request: &crate::platform_amf::GatewayRequest,
        now: u64,
        ingress: [NonZeroU64; 4],
    ) -> Result<Option<[u8; 32]>, HostRuntimeError> {
        let owner = self.owner_scope(identity)?;
        let Some(mut record) = request
            .owned_inference(owner, now, ingress, identity)
            .map_err(|_| HostRuntimeError::Denied)?
        else {
            return Ok(None);
        };
        record.control_fence = self.amf_control_revision(request.control_target());
        let key = (record.tenant.clone(), record.app.clone(), record.key);
        // Check the exact nonce even if the caller attempts to extend expiry.
        if self.owned_amf.contains_key(&key) {
            return Err(HostRuntimeError::Denied);
        }
        self.owned_amf.retain(|_, old| now < old.expires);
        self.owned_amf_live
            .retain(|key| self.owned_amf.contains_key(key));
        self.owned_amf_results
            .retain(|key, _| self.owned_amf.contains_key(key));
        if self.owned_amf.len() >= crate::platform_amf::MAX_OWNED_AMF
            || self
                .owned_amf
                .values()
                .filter(|r| r.tenant == record.tenant && r.app == record.app)
                .count()
                >= crate::platform_amf::MAX_OWNED_PER_APP
        {
            return Err(HostRuntimeError::Denied);
        }
        let id = record.key;
        self.owned_amf.insert(key.clone(), record);
        self.persist()?;
        self.owned_amf_live.insert(key);
        Ok(Some(id))
    }

    // Only a successful, current, exact completion can retain an output
    // digest. An uncertain result never becomes evidence of no effect.
    pub(crate) fn finish_owned_amf(
        &mut self,
        identity: &VerifiedApp,
        key: Option<[u8; 32]>,
        ingress: [NonZeroU64; 4],
        body: Option<&str>,
    ) -> Result<(), HostRuntimeError> {
        use crate::platform_amf::OwnedAmfState;
        let Some(key) = key else {
            return Ok(());
        };
        let owner = self.owner_scope(identity)?;
        let key = (
            identity.tenant.as_str().to_owned(),
            identity.client.as_str().to_owned(),
            key,
        );
        if !self.owned_amf_live.contains(&key) {
            return Err(HostRuntimeError::UnknownTask);
        }
        let record = self
            .owned_amf
            .get_mut(&key)
            .ok_or(HostRuntimeError::UnknownTask)?;
        if record.owner != owner
            || record.ingress != ingress
            || record.state != OwnedAmfState::Pending
        {
            return Err(HostRuntimeError::Denied);
        }
        record.state = match body {
            Some(body)
                if body.len() <= crate::platform_amf::MAX_RESPONSE
                    && crate::platform_amf::now_unix()
                        .is_some_and(|now| now >= record.created && now < record.expires) =>
            {
                OwnedAmfState::ResultDigest(Sha256::digest(body.as_bytes()).into())
            }
            _ => OwnedAmfState::OutcomeWithheld,
        };
        let withheld = body.is_some() && record.state == OwnedAmfState::OutcomeWithheld;
        self.owned_amf_live.remove(&key);
        self.persist()?;
        if withheld {
            return Err(HostRuntimeError::Denied);
        }
        Ok(())
    }

    pub(crate) fn bind_amf_controls(
        &mut self,
        bound: bool,
        ai: crate::platform_amf::BoundAiProviders,
    ) {
        // This AMF composition is qualified only in Host OS mode. An
        // injected backend must not report itself active in Zero OS mode.
        self.amf_backend_bound = bound && self.mode == OperatingMode::HostOs;
        self.amf_bound_ai = if self.amf_backend_bound {
            ai
        } else {
            Default::default()
        };
    }

    fn amf_control_revision(&self, target: crate::platform_amf::ControlTarget) -> [u64; 2] {
        use crate::platform_amf::ControlTarget;
        [
            self.amf_controls.endpoint.revision,
            if target == ControlTarget::Endpoint {
                0
            } else {
                self.amf_controls.slot(target).revision
            },
        ]
    }

    pub(crate) fn platform_control_fence(
        &self,
        target: crate::platform_amf::ControlTarget,
    ) -> Result<[u64; 2], HostRuntimeError> {
        if !self.amf_backend_bound
            || !self.amf_controls.endpoint.enabled
            || !self.amf_controls.slot(target).enabled
        {
            return Err(HostRuntimeError::Denied);
        }
        Ok(self.amf_control_revision(target))
    }

    fn control_bound(&self, target: crate::platform_amf::ControlTarget) -> bool {
        use crate::platform_amf::ControlTarget;
        self.amf_backend_bound
            && match target {
                ControlTarget::Endpoint => true,
                ControlTarget::LocalLlm => self.amf_bound_ai.local_llm,
                ControlTarget::R2d2 => self.amf_bound_ai.r2d2,
            }
    }

    pub(crate) fn amf_control_status(&self) -> serde_json::Value {
        use crate::platform_amf::ControlTarget;
        let slot = |t| {
            let s = self.amf_controls.slot(t);
            let bound = self.control_bound(t);
            serde_json::json!({"bound":bound,"enabled":s.enabled,"effective":bound&&self.amf_controls.endpoint.enabled&&s.enabled,"revision":s.revision})
        };
        serde_json::json!({"endpoint":slot(ControlTarget::Endpoint),"local-llm":slot(ControlTarget::LocalLlm),
            "r2d2":slot(ControlTarget::R2d2),"anp_ready":false,
            "authority":"runtime_owner_only","effect_authority":"independent_canonical_guard_required"})
    }

    pub(crate) fn change_amf_control(
        &mut self,
        change: crate::platform_amf::ControlChange,
    ) -> Result<(), HostRuntimeError> {
        if !self.control_bound(change.target) {
            return Err(HostRuntimeError::Denied);
        }
        let slot = self.amf_controls.slot_mut(change.target);
        if slot.revision != change.expected_revision {
            return Err(HostRuntimeError::Stale);
        }
        if slot.enabled == change.enabled {
            return Ok(());
        }
        slot.revision = slot
            .revision
            .checked_add(1)
            .ok_or(HostRuntimeError::Denied)?;
        slot.enabled = change.enabled;
        if let Err(e) = self.persist() {
            // In this boot a failed durable enable must not open ingress.
            self.amf_controls.slot_mut(change.target).enabled = false;
            return Err(e);
        }
        Ok(())
    }

    pub(crate) fn owned_amf_busy(&self) -> bool {
        !self.owned_amf_live.is_empty() || self.owned_result_check_active
    }

    pub(crate) fn finish_async_owned_amf(
        &mut self,
        identity: &VerifiedApp,
        key: [u8; 32],
        ingress: [NonZeroU64; 4],
        result: Option<crate::platform_amf::OwnedGatewayResult>,
    ) -> Result<(), HostRuntimeError> {
        let body = result
            .as_ref()
            .map(|r| serde_json::to_string(&r.value))
            .transpose()
            .map_err(|_| HostRuntimeError::Denied)?;
        self.finish_owned_amf(identity, Some(key), ingress, body.as_deref())?;
        if let Some(result) = result {
            if self.owned_amf_results.len() < 32 {
                self.owned_amf_results.insert(
                    (
                        identity.tenant.as_str().into(),
                        identity.client.as_str().into(),
                        key,
                    ),
                    result,
                );
            }
        }
        Ok(())
    }

    pub(crate) fn observe_async_owned_amf(
        &self,
        identity: &VerifiedApp,
        req: &crate::platform_amf::GatewayRequest,
        now: u64,
        ingress: [NonZeroU64; 4],
    ) -> Result<crate::platform_amf::OwnedPoll, HostRuntimeError> {
        use crate::platform_amf::{OwnedAmfState, OwnedPoll};
        let owner = self.owner_scope(identity)?;
        let mut exact = req
            .owned_inference(owner, now, ingress, identity)
            .map_err(|_| HostRuntimeError::Denied)?
            .ok_or(HostRuntimeError::Denied)?;
        exact.control_fence = self.amf_control_revision(req.control_target());
        let key = (exact.tenant, exact.app, exact.key);
        let saved = self
            .owned_amf
            .get(&key)
            .ok_or(HostRuntimeError::UnknownTask)?;
        if saved.owner != owner
            || saved.request_digest != exact.request_digest
            || saved.ingress != ingress
            || saved.control_fence != exact.control_fence
            || saved.expires != exact.expires
            || saved.created > now
            || now >= saved.expires
        {
            return Err(HostRuntimeError::Denied);
        }
        match &saved.state {
            OwnedAmfState::Pending if self.owned_amf_live.contains(&key) => Ok(OwnedPoll::Pending),
            OwnedAmfState::ResultDigest(digest) => {
                let Some(result) = self.owned_amf_results.get(&key) else {
                    return Ok(OwnedPoll::Withheld);
                };
                let body =
                    serde_json::to_string(&result.value).map_err(|_| HostRuntimeError::Denied)?;
                if Sha256::digest(body.as_bytes()).as_slice() != digest {
                    return Err(HostRuntimeError::Denied);
                }
                Ok(OwnedPoll::Ready(result.clone()))
            }
            _ => Ok(OwnedPoll::Withheld),
        }
    }

    pub(crate) fn start_owned_result_check(&mut self) -> bool {
        if self.owned_amf_busy() {
            return false;
        }
        self.owned_result_check_active = true;
        true
    }

    pub(crate) fn end_owned_result_check(&mut self) {
        self.owned_result_check_active = false;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn invoke(
        &mut self,
        identity: &VerifiedApp,
        action: &str,
        capability: &str,
        operation: &str,
        module: Option<&str>,
        idempotency_key: u64,
        input: &[u8],
    ) -> Result<ReceiptSnapView, HostRuntimeError> {
        // Reserved AMF ingress may only use the canonical platform backend.
        if crate::platform_amf::reserved(action, capability) {
            return Err(HostRuntimeError::Denied);
        }
        let request = ActionInvokeRequest {
            action: ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?,
            version: version(1, 0, 0),
            module: module
                .map(ModuleId::new)
                .transpose()
                .map_err(|_| HostRuntimeError::Denied)?,
            module_generation: module.and_then(|id| {
                self.modules
                    .get(&identity.tenant, &ModuleId::new(id).ok()?)
                    .map(|record| record.generation)
            }),
            capability: CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?,
            operation: OperationId::new(operation).map_err(|_| HostRuntimeError::Denied)?,
            idempotency_key: NonZeroU64::new(idempotency_key).ok_or(HostRuntimeError::Denied)?,
            expected_app_generation: self
                .catalogues
                .client(&identity.tenant, &identity.client)
                .ok_or(HostRuntimeError::Denied)?
                .revision,
            input: input.to_vec(),
            deadline: Duration::from_secs(5),
            mode: self.mode,
        };
        let app_key = self.owner_key(identity)?;
        self.actions
            .require_invocable(
                &identity.tenant,
                &identity.client,
                &request.action,
                request.version,
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        if let Some(module_id) = request.module.as_ref() {
            let generation = request.module_generation.ok_or(HostRuntimeError::Stale)?;
            self.modules
                .require_ready(&identity.tenant, module_id, generation)
                .map_err(|_| HostRuntimeError::NotReady)?;
            self.supervisor
                .health(identity.tenant.as_str(), module_id.as_str())
                .map_err(|_| HostRuntimeError::NotReady)?;
        }
        let scope = ActionGrantScope {
            tenant: identity.tenant.clone(),
            app: identity.client.clone(),
            publisher: identity.publisher.clone(),
            action: request.action.clone(),
            version: request.version,
            module: request.module.clone(),
            capability: request.capability.clone(),
            operation: request.operation.clone(),
        };
        let grant_revision = self.auth.check_action_grant(&scope, None)?;
        let terminal_op = crate::terminal_route::helper_operation(
            crate::terminal_route::HelperOperationContext {
                app: identity.client.as_str(),
                publisher: identity.publisher.as_str(),
                action,
                capability,
                operation,
                module,
                workspace: &self.terminal_workspace,
            },
            input,
        )
        .map_err(|_| HostRuntimeError::Denied)?;

        // Length-delimited invocation, authenticated enrollment and exact
        // generations. Old weaker fingerprints cannot authorize a replay.
        let encoded = serde_json::to_vec(&(
            "zh-invoke-v2",
            identity.tenant.as_str(),
            identity.client.as_str(),
            identity.publisher.as_str(),
            app_key,
            self.mode == OperatingMode::HostOs,
            action,
            module,
            request.module_generation,
            request.expected_app_generation,
            capability,
            operation,
            idempotency_key,
            grant_revision,
            Sha256::digest(input).to_vec(),
        ))
        .map_err(|_| HostRuntimeError::Denied)?;
        let fingerprint: [u8; 32] = Sha256::digest(encoded).into();
        let receipt_key = (
            identity.tenant.as_str().to_owned(),
            identity.client.as_str().to_owned(),
            idempotency_key,
        );
        if let Some(existing) = self.receipts.get(&receipt_key) {
            if existing.fingerprint != fingerprint {
                return Err(HostRuntimeError::Denied);
            }
            return self.observe(identity, existing.task_id);
        }
        let manifest = self
            .clients
            .export_manifests()
            .into_iter()
            .find(|(tenant, manifest)| {
                tenant == &identity.tenant && manifest.client.id == identity.client
            })
            .map(|(_, manifest)| manifest)
            .ok_or(HostRuntimeError::Denied)?;
        let evidence = identity.client.as_str().as_bytes();
        // Enrollment stores one primary capability/operation on the manifest.
        // Bind against that enrolled requirement so additional granted actions
        // (mkdir, PTY, sys) are not denied solely because they are not the
        // first declared operation. Grant checks above still use the exact
        // requested action, capability and operation.
        let enrolled_capability = manifest
            .requirements
            .first()
            .map(|requirement| requirement.capability.clone())
            .unwrap_or_else(|| request.capability.clone());
        let enrolled_operation = manifest
            .requirements
            .first()
            .and_then(|requirement| requirement.operations.iter().next().cloned())
            .unwrap_or_else(|| request.operation.clone());
        let binding = self
            .bindings
            .bind(
                &self.clients,
                &self.catalogues,
                AppContext {
                    manifest: &manifest,
                    evidence,
                    verifier: Some(&self.auth),
                },
                BindRequest {
                    capability: &enrolled_capability,
                    operation: &enrolled_operation,
                },
                Some(&self.auth),
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        let module_patch = request
            .module
            .as_ref()
            .and_then(|id| {
                self.modules
                    .get(&identity.tenant, id)
                    .map(|record| record.descriptor.version.patch)
            })
            .unwrap_or(0);
        let task_hint = self
            .receipts
            .values()
            .map(|r| r.task_id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(HostRuntimeError::Denied)?;
        let launch = self
            .supervisor
            .prepare_launch(
                identity.tenant.as_str(),
                identity.client.as_str(),
                module.unwrap_or("module.none"),
                module_patch,
                task_hint,
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        std::fs::write(launch.workdir.join("input"), input).map_err(|_| HostRuntimeError::Io)?;
        let pty = terminal_op == Some("pty.open");
        let patch_arg = module_patch.to_string();
        let mut args = vec!["--patch", patch_arg.as_str(), "--sleep-ms", "20"];
        if let Some(op) = terminal_op {
            args.extend(["--terminal-op", op]);
            if self.mode == OperatingMode::HostOs {
                args.push("--host-reap");
            }
        }
        let spawned = self
            .workloads
            .spawn_in(
                &self.clients,
                &self.catalogues,
                &self.bindings,
                AppContext {
                    manifest: &manifest,
                    evidence,
                    verifier: Some(&self.auth),
                },
                identity,
                &manifest,
                &binding,
                Some(&self.auth),
                launch.executable.to_str().ok_or(HostRuntimeError::Denied)?,
                &args,
                Duration::from_secs(if pty { 120 } else { 5 }),
                Some(&launch.workdir),
            )
            .map_err(|_| HostRuntimeError::Denied)?;
        let task_id = spawned.task.task_id;
        self.live.insert(
            task_id,
            LiveTask {
                key: idempotency_key,
                owner: identity.clone(),
                app_key,
                fingerprint,
                input_digest: Sha256::digest(input).into(),
                tenant: identity.tenant.as_str().to_owned(),
                app: identity.client.as_str().to_owned(),
                spawned: spawned.clone(),
            },
        );
        let mut receipt = ReceiptSnap {
            tenant: identity.tenant.as_str().to_owned(),
            app: identity.client.as_str().to_owned(),
            idempotency_key,
            fingerprint,
            ownership: Some(self.owner_scope(identity)?),
            host_pending: self.mode == OperatingMode::HostOs,
            owned_exit: None,
            task_id,
            action: action.to_owned(),
            module: module.map(str::to_owned),
            result: None,
            events: vec![format!("invoked:{action}:{task_id}")],
        };
        if receipt.host_pending {
            // Save the process-bound admission before waiting for readiness.
            // A lost handle after restart stays pending, even on PID reuse.
            receipt.events.push(format!(
                "zw-admission-v1:{}:{}:{}",
                spawned.task.attempt,
                crate::auth::hex_encode(&fingerprint),
                crate::auth::hex_encode(spawned.admission.fingerprint.as_bytes())
            ));
            self.receipts.insert(receipt_key.clone(), receipt.clone());
            if let Err(error) = self.persist() {
                let _ = self.workloads.stop(identity, &spawned);
                return Err(error);
            }
        }
        let status = if pty {
            self.wait_ready(identity, task_id, &launch.workdir)?
        } else {
            self.wait_task(identity, task_id)?
        };
        if let Ok(body) = std::fs::read_to_string(launch.workdir.join("result")) {
            receipt.events.push(format!("zw-result:{body}"));
        }
        if self.mode == OperatingMode::HostOs {
            return self.commit_host_status(identity, receipt_key, receipt, &status);
        }
        if let ExitState::Exited { code } = status.exit {
            receipt.result = Some(code as u64);
        }
        self.receipts.insert(receipt_key, receipt.clone());
        self.persist()?;
        Ok(ReceiptSnapView::from(&receipt))
    }

    fn owner_scope(&self, identity: &VerifiedApp) -> Result<[u8; 32], HostRuntimeError> {
        let encoded = serde_json::to_vec(&(
            "zh-owner-v1",
            identity.tenant.as_str(),
            identity.client.as_str(),
            identity.publisher.as_str(),
            self.owner_key(identity)?,
            self.mode == OperatingMode::HostOs,
        ))
        .map_err(|_| HostRuntimeError::Denied)?;
        Ok(Sha256::digest(encoded).into())
    }

    /// Count process reservations only. These are separate from Terminal lease slots.
    pub fn owned_reservations(&self, identity: &VerifiedApp) -> Result<usize, HostRuntimeError> {
        self.owner_key(identity)?;
        Ok(self.workloads.reservations(identity).len())
    }

    fn owner_key(&self, identity: &VerifiedApp) -> Result<[u8; 32], HostRuntimeError> {
        if self
            .auth
            .enrolled_identity(&identity.tenant, &identity.client)
            .as_ref()
            != Some(identity)
        {
            return Err(HostRuntimeError::CrossApp);
        }
        self.auth
            .app_public_key(&identity.tenant, &identity.client)
            .ok_or(HostRuntimeError::Denied)
    }

    fn commit_host_status(
        &mut self,
        identity: &VerifiedApp,
        key: (String, String, u64),
        mut receipt: ReceiptSnap,
        status: &WorkloadStatus,
    ) -> Result<ReceiptSnapView, HostRuntimeError> {
        let id = receipt.task_id;
        let live = self.live.get(&id).ok_or(HostRuntimeError::UnknownTask)?;
        let admission = &live.spawned.admission;
        if self.mode != OperatingMode::HostOs
            || status.mode != self.mode
            || status.task != live.spawned.task
            || &status.admission != admission
            || status.profile != zero_workload::SecurityProfile::HostManaged
            || live.owner != *identity
            || live.app_key != self.owner_key(identity)?
            || live.fingerprint != receipt.fingerprint
            || live.key != receipt.idempotency_key
            || live.spawned.process != admission.process
            || admission.process.is_none()
            || admission.verify_fingerprint().is_err()
        {
            return Err(HostRuntimeError::Stale);
        }
        let terminal = status.exit != ExitState::Running;
        if terminal {
            let execution = status
                .execution
                .as_ref()
                .ok_or(HostRuntimeError::NotReady)?;
            if execution.task != status.task
                || execution.mode != status.mode
                || execution.profile != status.profile
                || execution.admission != admission.fingerprint
                || execution.contract_version != admission.contract_version
                || execution.exit != status.exit
                || execution.cleanup != zero_workload::CleanupStatus::Complete
                || status.cleanup != execution.cleanup
            {
                return Err(HostRuntimeError::Stale);
            }
            receipt.host_pending = false;
            receipt.result = match execution.exit {
                ExitState::Exited { code } => Some(code as u64),
                _ => None,
            };
            let exit = match execution.exit {
                ExitState::Exited { code } => format!("Exited:{code}"),
                ExitState::Signaled { signal } => format!("Signaled:{signal}"),
                ExitState::TimedOut => "TimedOut".into(),
                ExitState::Cancelled => "Cancelled".into(),
                ExitState::Failed => "Failed".into(),
                ExitState::Running => return Err(HostRuntimeError::Stale),
            };
            // Direct child custody is independent of application output, but
            // is not containment of arbitrary descendants. Persist a typed,
            // domain-separated signed historical observation before returning it.
            let process = admission.process.ok_or(HostRuntimeError::Stale)?;
            if process.pid != 0 && process.start_time_ticks != 0 {
                let observation = OwnedProcessExit {
                    scope: OwnedExitScope::HostManagedOwnedProcessOnlyDescendantsUnconfirmed,
                    binding: OwnedExitBinding {
                        tenant: identity.tenant.as_str().to_owned(),
                        app: identity.client.as_str().to_owned(),
                        publisher: identity.publisher.as_str().to_owned(),
                        enrolled_key: live.app_key,
                        task_id: id,
                        attempt: status.task.attempt,
                        idempotency_key: receipt.idempotency_key,
                        input_digest: live.input_digest,
                        invocation: receipt.fingerprint,
                        admission: *admission.fingerprint.as_bytes(),
                        policy_generation: admission.policy_generation,
                    },
                    execution: *execution.fingerprint.as_bytes(),
                    pid: process.pid,
                    start_time_ticks: process.start_time_ticks,
                    outcome: exit.clone(),
                };
                receipt.owned_exit = Some(self.auth.sign_owned_exit(observation)?);
            }
            receipt.events.push(format!(
                "zw-exit-v1:{}:{}:{}:{}:{exit}",
                status.task.attempt,
                crate::auth::hex_encode(&receipt.fingerprint),
                crate::auth::hex_encode(admission.fingerprint.as_bytes()),
                crate::auth::hex_encode(execution.fingerprint.as_bytes())
            ));
        } else if status.execution.is_some() || receipt.result.is_some() {
            return Err(HostRuntimeError::Stale);
        }
        let old = self.receipts.insert(key.clone(), receipt.clone());
        if let Err(err) = self.persist() {
            self.receipts.remove(&key);
            if let Some(previous) = old {
                self.receipts.insert(key, previous);
            }
            return Err(err);
        }
        if terminal {
            self.live.remove(&id);
            self.workloads.retire_host_task(identity, id);
        }
        Ok(ReceiptSnapView::from(&receipt))
    }

    /// Poll owned handles even if the IPC caller disconnected. Restored
    /// readiness has no handle, so it can never enter this path.
    pub fn poll_owned(&mut self) {
        if self.mode != OperatingMode::HostOs {
            return;
        }
        let pending: Vec<_> = self
            .live
            .iter()
            .map(|(id, t)| (*id, t.owner.clone()))
            .collect();
        for (id, owner) in pending {
            let _ = self.observe(&owner, id);
        }
    }

    pub fn observe(
        &mut self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<ReceiptSnapView, HostRuntimeError> {
        let app_key = self.owner_key(identity)?;
        let mut matches = self.receipts.iter().filter(|(_, r)| r.task_id == task_id);
        let (key, receipt) = matches.next().ok_or(HostRuntimeError::UnknownTask)?;
        if matches.next().is_some() {
            return Err(HostRuntimeError::Stale);
        }
        if receipt.tenant != identity.tenant.as_str() || receipt.app != identity.client.as_str() {
            return Err(HostRuntimeError::CrossApp);
        }
        if receipt.ownership != Some(self.owner_scope(identity)?) {
            return Err(HostRuntimeError::Stale);
        }
        if self.mode == OperatingMode::HostOs {
            if let Some(live) = self.live.get(&task_id) {
                if live.owner != *identity
                    || live.app_key != app_key
                    || receipt.fingerprint != live.fingerprint
                    || receipt.idempotency_key != live.key
                {
                    return Err(HostRuntimeError::Stale);
                }
                let status = self
                    .workloads
                    .query(identity, &live.spawned)
                    .map_err(|_| HostRuntimeError::Denied)?;
                if status.exit != ExitState::Running {
                    return self.commit_host_status(
                        identity,
                        key.clone(),
                        receipt.clone(),
                        &status,
                    );
                }
            }
        }
        Ok(ReceiptSnapView::from(receipt))
    }

    /// Return only a durably recorded exact owned-process exit, never a
    /// readiness event or a reconstructed historic PID. No descendant or
    /// Terminal lease completion authority is implied by this response.
    pub fn observe_owned_exit(
        &mut self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<SignedOwnedProcessExit, HostRuntimeError> {
        self.observe(identity, task_id)?;
        let receipt = self
            .receipts
            .values()
            .find(|r| r.task_id == task_id)
            .ok_or(HostRuntimeError::UnknownTask)?;
        let evidence = receipt
            .owned_exit
            .as_ref()
            .ok_or(HostRuntimeError::NotReady)?;
        let binding = &evidence.observation.binding;
        if receipt.host_pending
            || self.mode != OperatingMode::HostOs
            || binding.tenant != identity.tenant.as_str()
            || binding.app != identity.client.as_str()
            || binding.publisher != identity.publisher.as_str()
            || binding.enrolled_key != self.owner_key(identity)?
            || binding.task_id != task_id
            || binding.idempotency_key != receipt.idempotency_key
            || binding.invocation != receipt.fingerprint
            || !evidence.verify(&self.auth.public_key_bytes(), binding)
        {
            return Err(HostRuntimeError::Stale);
        }
        Ok(evidence.clone())
    }

    pub fn cancel(
        &mut self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<ReceiptSnapView, HostRuntimeError> {
        let current = self.observe(identity, task_id)?;
        let Some(live) = self.live.get(&task_id) else {
            return Ok(current);
        };
        if live.tenant != identity.tenant.as_str() || live.app != identity.client.as_str() {
            return Err(HostRuntimeError::CrossApp);
        }
        let spawned = live.spawned.clone();
        self.workloads
            .stop(identity, &spawned)
            .map_err(|_| HostRuntimeError::Denied)?;
        self.observe(identity, task_id)
    }

    pub fn receipts_for(&self, identity: &VerifiedApp) -> Vec<ReceiptSnapView> {
        let Ok(scope) = self.owner_scope(identity) else {
            return Vec::new();
        };
        self.receipts
            .values()
            .filter(|receipt| {
                receipt.ownership == Some(scope)
                    && receipt.tenant == identity.tenant.as_str()
                    && receipt.app == identity.client.as_str()
            })
            .map(ReceiptSnapView::from)
            .collect()
    }

    pub fn rollback_module(
        &mut self,
        tenant: &TenantId,
        module: &str,
    ) -> Result<u64, HostRuntimeError> {
        let id = ModuleId::new(module).map_err(|_| HostRuntimeError::Denied)?;
        let generation = self
            .modules
            .get(tenant, &id)
            .ok_or(HostRuntimeError::Denied)?
            .generation;
        self.modules
            .rollback(tenant, &id, generation)
            .map_err(|_| HostRuntimeError::Denied)?;
        let record = self
            .modules
            .get(tenant, &id)
            .ok_or(HostRuntimeError::Denied)?;
        let reviewer = PublisherId::new("platform.reviewer").unwrap();
        let mut revision = record.revision;
        for next in [
            ModuleLifecycle::SignatureVerified,
            ModuleLifecycle::CompatibilityChecked,
            ModuleLifecycle::Staged,
            ModuleLifecycle::Registered,
            ModuleLifecycle::Qualified,
            ModuleLifecycle::Enabled,
            ModuleLifecycle::Ready,
        ] {
            revision = self
                .modules
                .advance(
                    tenant,
                    &id,
                    revision,
                    next,
                    Some(&self.auth),
                    Some(&reviewer),
                )
                .map_err(|_| HostRuntimeError::Denied)?;
        }
        let ready = self.modules.get(tenant, &id).unwrap();
        let generation = ready.generation.get();
        let patch = ready.descriptor.version.patch;
        self.supervisor
            .rollback(tenant.as_str(), module, generation, patch)
            .map_err(|_| HostRuntimeError::NotReady)?;
        self.persist()?;
        Ok(patch as u64)
    }

    pub fn module_quarantined(&self, tenant: &TenantId, module: &str) -> bool {
        self.modules
            .get(tenant, &ModuleId::new(module).unwrap())
            .map(|record| record.quarantined)
            .unwrap_or(false)
    }

    pub fn action_revision(&self, tenant: &TenantId, action: &str) -> Option<u64> {
        self.actions
            .lookup_for_owner(tenant, &ActionId::new(action).ok()?, version(1, 0, 0))
            .map(|record| record.revision.get())
    }

    fn wait_task(
        &mut self,
        identity: &VerifiedApp,
        task_id: u64,
    ) -> Result<WorkloadStatus, HostRuntimeError> {
        let spawned = self
            .live
            .get(&task_id)
            .ok_or(HostRuntimeError::UnknownTask)?
            .spawned
            .clone();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let status = self
                .workloads
                .query(identity, &spawned)
                .map_err(|_| HostRuntimeError::Denied)?;
            if status.exit != ExitState::Running {
                return Ok(status);
            }
            if self.mode == OperatingMode::ZeroNative {
                return Ok(status);
            }
            if std::time::Instant::now() >= deadline {
                let _ = self.workloads.stop(identity, &spawned);
                return Err(HostRuntimeError::Denied);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_ready(
        &mut self,
        identity: &VerifiedApp,
        task_id: u64,
        workdir: &Path,
    ) -> Result<WorkloadStatus, HostRuntimeError> {
        let spawned = self
            .live
            .get(&task_id)
            .ok_or(HostRuntimeError::UnknownTask)?
            .spawned
            .clone();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if workdir.join("ready").is_file() {
                return self
                    .workloads
                    .query(identity, &spawned)
                    .map_err(|_| HostRuntimeError::Denied);
            }
            let status = self
                .workloads
                .query(identity, &spawned)
                .map_err(|_| HostRuntimeError::Denied)?;
            if status.exit != ExitState::Running {
                return Ok(status);
            }
            if std::time::Instant::now() >= deadline {
                let _ = self.workloads.stop(identity, &spawned);
                return Err(HostRuntimeError::Denied);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn restore_if_present(&mut self) -> Result<(), HostRuntimeError> {
        let Some(payload) = load_snapshot(self.store.as_ref())? else {
            return Ok(());
        };
        let snapshot: RuntimeSnapshot = serde_json::from_slice(&payload)
            .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))?;
        self.apply_snapshot(snapshot)
    }

    fn export_snapshot(&self) -> RuntimeSnapshot {
        RuntimeSnapshot {
            revision: self.revision,
            policy_generation: self.auth.policy_generation(),
            catalogues_clients: self
                .catalogues
                .export_clients()
                .into_iter()
                .map(|(tenant, record)| ClientSnap {
                    tenant: tenant.as_str().to_owned(),
                    id: record.descriptor.id.as_str().to_owned(),
                    publisher: record.descriptor.publisher.as_str().to_owned(),
                    major: record.descriptor.manifest_version.major.get(),
                    minor: record.descriptor.manifest_version.minor,
                    patch: record.descriptor.manifest_version.patch,
                    revision: record.revision.get(),
                })
                .collect(),
            capabilities: self
                .catalogues
                .export_capabilities()
                .into_iter()
                .map(|(tenant, record)| CapabilitySnap {
                    tenant: tenant.as_str().to_owned(),
                    id: record.descriptor.id.as_str().to_owned(),
                    major: record.descriptor.contract_version.major.get(),
                    minor: record.descriptor.contract_version.minor,
                    patch: record.descriptor.contract_version.patch,
                    revision: record.revision.get(),
                })
                .collect(),
            providers: self
                .catalogues
                .export_providers()
                .into_iter()
                .map(|(tenant, record)| ProviderSnap {
                    tenant: tenant.as_str().to_owned(),
                    id: record.descriptor.id.as_str().to_owned(),
                    capability: record.descriptor.capability.as_str().to_owned(),
                    major: record.descriptor.implementation_version.major.get(),
                    minor: record.descriptor.implementation_version.minor,
                    patch: record.descriptor.implementation_version.patch,
                    revision: record.revision.get(),
                })
                .collect(),
            manifests: self
                .clients
                .export_manifests()
                .into_iter()
                .map(|(tenant, manifest)| ManifestSnap {
                    tenant: tenant.as_str().to_owned(),
                    app: manifest.client.id.as_str().to_owned(),
                    publisher: manifest.client.publisher.as_str().to_owned(),
                    capability: manifest
                        .requirements
                        .first()
                        .map(|requirement| requirement.capability.as_str().to_owned())
                        .unwrap_or_default(),
                    operation: manifest
                        .requirements
                        .first()
                        .and_then(|requirement| requirement.operations.iter().next())
                        .map(|operation| operation.as_str().to_owned())
                        .unwrap_or_default(),
                })
                .collect(),
            actions: self
                .actions
                .export_records()
                .into_iter()
                .map(|(tenant, record)| ActionSnap {
                    tenant: tenant.as_str().to_owned(),
                    id: record.descriptor.id.as_str().to_owned(),
                    owner: match &record.descriptor.owner {
                        ActionOwner::App(app) => app.as_str().to_owned(),
                        ActionOwner::Module(module) => module.as_str().to_owned(),
                    },
                    publisher: record.descriptor.publisher.as_str().to_owned(),
                    major: record.descriptor.version.major.get(),
                    minor: record.descriptor.version.minor,
                    patch: record.descriptor.version.patch,
                    revision: record.revision.get(),
                    lifecycle: format!("{:?}", record.lifecycle),
                    visibility: format!("{:?}", record.visibility),
                    qualified: record.qualified,
                    capability: record
                        .descriptor
                        .capability_deps
                        .first()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_default(),
                    module: record
                        .descriptor
                        .handler
                        .module
                        .as_ref()
                        .map(|id| id.as_str().to_owned()),
                })
                .collect(),
            modules: self
                .modules
                .export_records()
                .into_iter()
                .map(|(tenant, record)| ModuleSnap {
                    tenant: tenant.as_str().to_owned(),
                    id: record.descriptor.id.as_str().to_owned(),
                    publisher: record.descriptor.publisher.as_str().to_owned(),
                    major: record.descriptor.version.major.get(),
                    minor: record.descriptor.version.minor,
                    patch: record.descriptor.version.patch,
                    revision: record.revision.get(),
                    generation: record.generation.get(),
                    lifecycle: format!("{:?}", record.lifecycle),
                    quarantined: record.quarantined,
                    digest: record.descriptor.package.digest,
                    signature: crate::auth::hex_encode(&record.descriptor.package.signature),
                    exported: record
                        .descriptor
                        .exported_actions
                        .first()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_default(),
                    capability: record
                        .descriptor
                        .required_capabilities
                        .first()
                        .map(|id| id.as_str().to_owned())
                        .unwrap_or_default(),
                })
                .collect(),
            receipts: self.receipts.values().cloned().collect(),
            owned_amf: self.owned_amf.values().cloned().collect(),
            amf_controls: self.amf_controls.clone(),
            revoked_grants: self.auth.export_state().revoked,
            grants: self
                .auth
                .export_state()
                .grants
                .into_iter()
                .map(|grant| GrantSnap {
                    grant_id: grant.grant_id,
                    tenant: grant.tenant,
                    app: grant.app,
                    action: grant.action,
                    capability: grant.capability,
                    operation: grant.operation,
                    policy_generation: grant.policy_generation,
                    expires_unix_ms: grant.expires_unix_ms,
                    revision: grant.revision,
                    signature: crate::auth::hex_encode(&grant.signature),
                })
                .collect(),
            enrolled: self
                .auth
                .export_state()
                .apps
                .into_iter()
                .map(|app| EnrolledSnap {
                    tenant: app.tenant.as_str().to_owned(),
                    app: app.app.as_str().to_owned(),
                    publisher: app.publisher.as_str().to_owned(),
                    public_key: app.public_key,
                })
                .collect(),
            mcp_disabled_apps: self.mcp_disabled_apps.iter().cloned().collect(),
            operating_state: self.operating_state.clone(),
        }
    }

    fn apply_snapshot(&mut self, snapshot: RuntimeSnapshot) -> Result<(), HostRuntimeError> {
        use crate::registry::Record;
        self.operating_state = OperatingState::for_boot(self.mode, Some(snapshot.operating_state));
        let mut clients = Vec::new();
        for item in snapshot.catalogues_clients {
            clients.push((
                TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                Record {
                    revision: NonZeroU64::new(item.revision).ok_or(HostRuntimeError::Denied)?,
                    descriptor: ClientDescriptor {
                        id: ClientId::new(&item.id).map_err(|_| HostRuntimeError::Denied)?,
                        publisher: PublisherId::new(&item.publisher)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        manifest_version: version(item.major, item.minor, item.patch),
                    },
                },
            ));
        }
        let mut capabilities = Vec::new();
        for item in snapshot.capabilities {
            capabilities.push((
                TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                Record {
                    revision: NonZeroU64::new(item.revision).ok_or(HostRuntimeError::Denied)?,
                    descriptor: CapabilityDescriptor {
                        id: CapabilityId::new(&item.id).map_err(|_| HostRuntimeError::Denied)?,
                        contract_version: version(item.major, item.minor, item.patch),
                        dependencies: BTreeMap::new(),
                    },
                },
            ));
        }
        let mut providers = Vec::new();
        for item in &snapshot.providers {
            providers.push((
                TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                Record {
                    revision: NonZeroU64::new(item.revision).ok_or(HostRuntimeError::Denied)?,
                    descriptor: ProviderDescriptor {
                        id: ProviderId::new(&item.id).map_err(|_| HostRuntimeError::Denied)?,
                        implementation_version: version(item.major, item.minor, item.patch),
                        capability: CapabilityId::new(&item.capability)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        supports: SupportedVersions::new(NonZeroU32::MIN, 0, 0)
                            .map_err(|_| HostRuntimeError::Denied)?,
                    },
                },
            ));
        }
        self.catalogues
            .restore(clients, capabilities, providers)
            .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))?;
        let mut manifests = Vec::new();
        for item in &snapshot.manifests {
            manifests.push((
                TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                Manifest {
                    client: ClientDescriptor {
                        id: ClientId::new(&item.app).map_err(|_| HostRuntimeError::Denied)?,
                        publisher: PublisherId::new(&item.publisher)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        manifest_version: version(1, 0, 0),
                    },
                    requirements: vec![Requirement {
                        capability: CapabilityId::new(&item.capability)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        versions: SupportedVersions::new(NonZeroU32::MIN, 0, 0)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        required: true,
                        operations: [OperationId::new(&item.operation)
                            .map_err(|_| HostRuntimeError::Denied)?]
                        .into(),
                    }],
                },
            ));
        }
        self.clients
            .restore_manifests(manifests, Vec::new())
            .map_err(|_| HostRuntimeError::Denied)?;
        for item in &snapshot.enrolled {
            self.auth.restore_enrolled(
                VerifiedApp {
                    tenant: TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                    client: ClientId::new(&item.app).map_err(|_| HostRuntimeError::Denied)?,
                    publisher: PublisherId::new(&item.publisher)
                        .map_err(|_| HostRuntimeError::Denied)?,
                },
                item.public_key,
            );
        }
        for item in &snapshot.providers {
            let tenant = TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?;
            let provider = ProviderId::new(&item.id).map_err(|_| HostRuntimeError::Denied)?;
            let mut ops: BTreeSet<OperationId> = BTreeSet::new();
            for manifest in &snapshot.manifests {
                if manifest.tenant == item.tenant && manifest.capability == item.capability {
                    if let Ok(op) = OperationId::new(&manifest.operation) {
                        ops.insert(op);
                    }
                }
            }
            if ops.is_empty() {
                ops.insert(OperationId::new("checked-add").map_err(|_| HostRuntimeError::Denied)?);
            }
            let _ = self.bindings.register(&tenant, &provider, ops);
            let _ = self
                .bindings
                .observe(&tenant, &provider, NonZeroU64::MIN, true, true);
            let _ = self.bindings.transition(
                &tenant,
                &provider,
                NonZeroU64::MIN,
                crate::bindings::ProviderState::Enabled,
            );
        }
        let mut grants = Vec::new();
        for grant in &snapshot.grants {
            grants.push(crate::auth::SignedGrantPass {
                grant_id: grant.grant_id.clone(),
                tenant: grant.tenant.clone(),
                app: grant.app.clone(),
                action: grant.action.clone(),
                capability: grant.capability.clone(),
                operation: grant.operation.clone(),
                policy_generation: grant.policy_generation,
                expires_unix_ms: grant.expires_unix_ms,
                revision: grant.revision,
                signature: decode_sig(&grant.signature)?,
            });
        }
        self.auth
            .restore_state(crate::auth::AuthSnapshot {
                policy_generation: snapshot.policy_generation,
                next_grant: snapshot.grants.len() as u64 + 1,
                revoked: snapshot.revoked_grants.clone(),
                grants,
                apps: Vec::new(),
            })
            .map_err(|_| HostRuntimeError::Auth(AuthError::Tampered))?;
        let mut actions = Vec::new();
        for item in snapshot.actions {
            actions.push((
                TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?,
                ActionRecord {
                    revision: NonZeroU64::new(item.revision).ok_or(HostRuntimeError::Denied)?,
                    descriptor: ActionDescriptor {
                        id: ActionId::new(&item.id).map_err(|_| HostRuntimeError::Denied)?,
                        version: version(item.major, item.minor, item.patch),
                        owner: ActionOwner::App(
                            ClientId::new(&item.owner).map_err(|_| HostRuntimeError::Denied)?,
                        ),
                        publisher: PublisherId::new(&item.publisher)
                            .map_err(|_| HostRuntimeError::Denied)?,
                        input_schema: schema("schema.input")?,
                        output_schema: schema("schema.output")?,
                        error_schema: schema("schema.error")?,
                        effect: zero_workload::EffectClass::Idempotent,
                        permission_scope: PermissionScope {
                            resource: "app.resource".to_owned(),
                            operations: ["invoke".to_owned()].into(),
                        },
                        capability_deps: vec![
                            CapabilityId::new(&item.capability)
                                .map_err(|_| HostRuntimeError::Denied)?,
                        ],
                        module_deps: item
                            .module
                            .as_deref()
                            .map(ModuleId::new)
                            .transpose()
                            .map_err(|_| HostRuntimeError::Denied)?
                            .into_iter()
                            .collect(),
                        modes: ["host-os".to_owned()].into(),
                        platforms: ["linux".to_owned()].into(),
                        semantics: ActionSemantics {
                            deadline: Duration::from_secs(5),
                            cancellable: true,
                            idempotent: true,
                            max_input_bytes: 4096,
                        },
                        handler: HandlerReference {
                            module: item
                                .module
                                .as_deref()
                                .map(ModuleId::new)
                                .transpose()
                                .map_err(|_| HostRuntimeError::Denied)?,
                            handler: "invoke".to_owned(),
                            artifact_digest: [2; 32],
                        },
                        compatibility_major: 1,
                    },
                    lifecycle: parse_action_lifecycle(&item.lifecycle)?,
                    visibility: if item.visibility.contains("Published") {
                        ActionVisibility::Published
                    } else {
                        ActionVisibility::Private
                    },
                    qualified: item.qualified,
                },
            ));
        }
        self.actions
            .restore_records(actions, 0, Vec::new())
            .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))?;
        let mut modules = Vec::new();
        for item in snapshot.modules {
            let tenant = TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?;
            let publisher =
                PublisherId::new(&item.publisher).map_err(|_| HostRuntimeError::Denied)?;
            modules.push((
                tenant.clone(),
                ModuleRecord {
                    revision: NonZeroU64::new(item.revision).ok_or(HostRuntimeError::Denied)?,
                    generation: NonZeroU64::new(item.generation).ok_or(HostRuntimeError::Denied)?,
                    descriptor: module_descriptor(
                        &tenant,
                        &publisher,
                        &item.id,
                        &item.exported,
                        &item.capability,
                        item.patch,
                        item.digest,
                        decode_sig(&item.signature)?,
                    )?,
                    previous: None,
                    lifecycle: parse_module_lifecycle(&item.lifecycle)?,
                    quarantined: item.quarantined,
                },
            ));
            if item.lifecycle.contains("Ready") && !item.quarantined {
                let _ =
                    self.supervisor
                        .mark_ready(&item.tenant, &item.id, item.generation, item.patch);
            }
        }
        self.modules
            .restore_records(modules, 0, Vec::new())
            .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))?;
        if self.mode == OperatingMode::HostOs {
            let last = snapshot
                .receipts
                .iter()
                .map(|r| r.task_id)
                .max()
                .unwrap_or(0);
            self.workloads
                .resume_host_ids(last)
                .map_err(|_| HostRuntimeError::Stale)?;
        }
        for item in snapshot.receipts {
            if item.host_pending && self.mode == OperatingMode::HostOs {
                let tenant = TenantId::new(&item.tenant).map_err(|_| HostRuntimeError::Denied)?;
                let client = ClientId::new(&item.app).map_err(|_| HostRuntimeError::Denied)?;
                if let Some(owner) = self.auth.enrolled_identity(&tenant, &client) {
                    self.workloads.hold_unconfirmed(&owner, item.task_id);
                }
            }
            self.receipts.insert(
                (item.tenant.clone(), item.app.clone(), item.idempotency_key),
                item,
            );
        }
        if snapshot.owned_amf.len() > crate::platform_amf::MAX_OWNED_AMF {
            return Err(HostRuntimeError::Durable(DurableError::Tampered));
        }
        for item in snapshot.owned_amf {
            if item.created == 0
                || item.expires <= item.created
                || item.key == [0; 32]
                || item.owner == [0; 32]
                || item.request_digest == [0; 32]
                || TenantId::new(&item.tenant).is_err()
                || ClientId::new(&item.app).is_err()
                || self
                    .owned_amf
                    .insert((item.tenant.clone(), item.app.clone(), item.key), item)
                    .is_some()
            {
                return Err(HostRuntimeError::Durable(DurableError::Tampered));
            }
        }
        if !snapshot.amf_controls.valid() {
            return Err(HostRuntimeError::Durable(DurableError::Tampered));
        }
        self.amf_controls = snapshot.amf_controls;
        self.mcp_disabled_apps = snapshot.mcp_disabled_apps.into_iter().collect();
        self.revision = snapshot.revision;
        let _ = snapshot.policy_generation;
        let _ = snapshot.grants;
        let _ = snapshot.revoked_grants;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReceiptSnapView {
    pub task_id: u64,
    pub action: String,
    pub module: Option<String>,
    pub result: Option<u64>,
    pub events: Vec<String>,
}

impl From<&ReceiptSnap> for ReceiptSnapView {
    fn from(receipt: &ReceiptSnap) -> Self {
        Self {
            task_id: receipt.task_id,
            action: receipt.action.clone(),
            module: receipt.module.clone(),
            result: receipt.result,
            events: receipt.events.clone(),
        }
    }
}

fn version(major: u32, minor: u32, patch: u32) -> Version {
    Version {
        major: NonZeroU32::new(major).unwrap_or(NonZeroU32::MIN),
        minor,
        patch,
    }
}

fn schema(id: &str) -> Result<SchemaDescriptor, HostRuntimeError> {
    Ok(SchemaDescriptor {
        id: SchemaId::new(id).map_err(|_| HostRuntimeError::Denied)?,
        digest: [1; 32],
    })
}

#[allow(clippy::too_many_arguments)]
fn module_descriptor(
    tenant: &TenantId,
    publisher: &PublisherId,
    module: &str,
    action: &str,
    capability: &str,
    patch: u32,
    digest: [u8; 32],
    signature: [u8; 64],
) -> Result<ModuleDescriptor, HostRuntimeError> {
    Ok(ModuleDescriptor {
        id: ModuleId::new(module).map_err(|_| HostRuntimeError::Denied)?,
        publisher: publisher.clone(),
        version: version(1, 0, patch),
        package: PackageMetadata {
            digest,
            signature,
            signer: publisher.clone(),
        },
        exported_actions: vec![ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?],
        dependencies: Vec::new(),
        steps: vec![WorkflowStep {
            id: "run".to_owned(),
            action: ActionId::new(action).map_err(|_| HostRuntimeError::Denied)?,
            depends_on: Vec::new(),
        }],
        input_mapping: BTreeMap::from([("in".to_owned(), "payload".to_owned())]),
        output_mapping: BTreeMap::from([("out".to_owned(), "result".to_owned())]),
        triggers: ["invoke".to_owned()].into(),
        required_capabilities: vec![
            CapabilityId::new(capability).map_err(|_| HostRuntimeError::Denied)?,
        ],
        effects: ["idempotent".to_owned()].into(),
        permissions: ["invoke".to_owned()].into(),
        tenant_scope: tenant.clone(),
        resource_scope: "module.resource".to_owned(),
        max_steps: 8,
        modes: ["host-os".to_owned(), "zero-native".to_owned()].into(),
        platforms: ["linux".to_owned()].into(),
        isolation: IsolationClass::IsolatedProcess,
        health_protocol: "ready-probe".to_owned(),
        upgrade_from: None,
        rollback_to: None,
        qualification_evidence: "signed".to_owned(),
    })
}

fn decode_sig(text: &str) -> Result<[u8; 64], HostRuntimeError> {
    let bytes = crate::auth::hex_decode(text)
        .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))?;
    bytes
        .try_into()
        .map_err(|_| HostRuntimeError::Durable(DurableError::Tampered))
}

fn parse_action_lifecycle(value: &str) -> Result<ActionLifecycle, HostRuntimeError> {
    Ok(match value {
        "Draft" => ActionLifecycle::Draft,
        "Validated" => ActionLifecycle::Validated,
        "Registered" => ActionLifecycle::Registered,
        "Qualified" => ActionLifecycle::Qualified,
        "Enabled" => ActionLifecycle::Enabled,
        "Invocable" => ActionLifecycle::Invocable,
        "Disabled" => ActionLifecycle::Disabled,
        "Deprecated" => ActionLifecycle::Deprecated,
        "Revoked" => ActionLifecycle::Revoked,
        _ => return Err(HostRuntimeError::Durable(DurableError::Tampered)),
    })
}

fn parse_module_lifecycle(value: &str) -> Result<ModuleLifecycle, HostRuntimeError> {
    Ok(match value {
        "Proposed" => ModuleLifecycle::Proposed,
        "Reviewed" => ModuleLifecycle::Reviewed,
        "Packaged" => ModuleLifecycle::Packaged,
        "SignatureVerified" => ModuleLifecycle::SignatureVerified,
        "CompatibilityChecked" => ModuleLifecycle::CompatibilityChecked,
        "Staged" => ModuleLifecycle::Staged,
        "Registered" => ModuleLifecycle::Registered,
        "Qualified" => ModuleLifecycle::Qualified,
        "Enabled" => ModuleLifecycle::Enabled,
        "Ready" => ModuleLifecycle::Ready,
        "Draining" => ModuleLifecycle::Draining,
        "Stopped" => ModuleLifecycle::Stopped,
        "Failed" => ModuleLifecycle::Failed,
        "RolledBack" => ModuleLifecycle::RolledBack,
        "Revoked" => ModuleLifecycle::Revoked,
        "Removed" => ModuleLifecycle::Removed,
        _ => return Err(HostRuntimeError::Durable(DurableError::Tampered)),
    })
}

// Silence unused import if IsolatedLaunch is only used for typing.
#[allow(dead_code)]
fn _launch_type(_: IsolatedLaunch) {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActionSummary {
    pub tenant: String,
    pub app: String,
    pub publisher: String,
    pub action: String,
    pub capability: String,
    pub operation: String,
    pub module: Option<String>,
    pub revision: u64,
    pub mcp_enabled: bool,
}

#[cfg(test)]
mod operating_state_durable_tests {
    use super::*;
    use crate::operating_state::LocalGroupBinding;

    #[test]
    fn native_ai_control_is_durable_independent_and_unbound_after_restart() {
        use crate::platform_amf::{BoundAiProviders, ControlChange, ControlTarget};
        let dir = std::env::temp_dir().join(format!(
            "zh-amf-controls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let worker = std::env::current_exe().unwrap();
        let local_before;
        {
            let mut rt =
                HostRuntime::create(&dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
            assert!(rt.platform_control_fence(ControlTarget::LocalLlm).is_err());
            rt.bind_amf_controls(
                true,
                BoundAiProviders {
                    local_llm: true,
                    r2d2: true,
                },
            );
            local_before = rt.platform_control_fence(ControlTarget::LocalLlm).unwrap();
            rt.change_amf_control(ControlChange {
                target: ControlTarget::R2d2,
                enabled: false,
                expected_revision: 1,
            })
            .unwrap();
            assert_eq!(
                rt.platform_control_fence(ControlTarget::LocalLlm),
                Ok(local_before)
            );
            assert!(rt.platform_control_fence(ControlTarget::R2d2).is_err());
            assert!(
                rt.change_amf_control(ControlChange {
                    target: ControlTarget::R2d2,
                    enabled: true,
                    expected_revision: 1
                })
                .is_err()
            );
            let status = rt.amf_control_status();
            assert_eq!(status["r2d2"]["effective"], false);
            assert_eq!(status["local-llm"]["effective"], true);
            assert_eq!(status["anp_ready"], false);
        }
        let mut rt = HostRuntime::create(&dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
        assert!(rt.platform_control_fence(ControlTarget::LocalLlm).is_err());
        assert!(
            rt.change_amf_control(ControlChange {
                target: ControlTarget::R2d2,
                enabled: true,
                expected_revision: 2
            })
            .is_err()
        );
        rt.bind_amf_controls(
            true,
            BoundAiProviders {
                local_llm: true,
                r2d2: true,
            },
        );
        assert!(rt.platform_control_fence(ControlTarget::R2d2).is_err());
        assert_eq!(
            rt.platform_control_fence(ControlTarget::LocalLlm),
            Ok(local_before)
        );
        rt.change_amf_control(ControlChange {
            target: ControlTarget::R2d2,
            enabled: true,
            expected_revision: 2,
        })
        .unwrap();
        assert_eq!(rt.platform_control_fence(ControlTarget::R2d2), Ok([1, 3]));
        rt.change_amf_control(ControlChange {
            target: ControlTarget::Endpoint,
            enabled: false,
            expected_revision: 1,
        })
        .unwrap();
        assert!(rt.platform_control_fence(ControlTarget::LocalLlm).is_err());
        rt.change_amf_control(ControlChange {
            target: ControlTarget::Endpoint,
            enabled: true,
            expected_revision: 2,
        })
        .unwrap();
        assert_eq!(
            rt.platform_control_fence(ControlTarget::LocalLlm),
            Ok([3, 1])
        );
        drop(rt);
        let mut zero = HostRuntime::create(
            dir.join("zero-unready"),
            &worker,
            [11; 32],
            OperatingMode::ZeroNative,
        )
        .unwrap();
        zero.bind_amf_controls(
            true,
            BoundAiProviders {
                local_llm: true,
                r2d2: true,
            },
        );
        assert_eq!(zero.amf_control_status()["endpoint"]["bound"], false);
        assert!(
            zero.platform_control_fence(ControlTarget::LocalLlm)
                .is_err()
        );
        drop(zero);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn owned_inference_attempt_and_unknown_outcome_survive_restart() {
        use crate::platform_amf::{self, GatewayRequest, OwnedAmfState};
        let now = platform_amf::now_unix().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "zh-owned-amf-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let worker = std::env::current_exe().unwrap();
        let tenant = TenantId::new("tenant-owned").unwrap();
        let app = ClientId::new("arcum.terminal.v4").unwrap();
        let publisher = PublisherId::new("arcum.official").unwrap();
        let key = crate::auth::public_from_seed(&[18; 32]);
        let signer = LocalEd25519Authority::from_seed([11; 32]);
        let enrollment = signer.sign_enrollment(&tenant, &app, &publisher, key);
        let make = |pin: [u8; 32], nonce: [u8; 16]| -> GatewayRequest {
            GatewayRequest::decode(
                &serde_json::json!({"session_pin":pin, "ship":"ship-a",
                "pilot":"pilot-a","expires":now+120,"method":"amf/call","params":{
                    "service":"ai.local-inference","operation":"ai.infer",
                    "payload":b"private synthetic prompt".to_vec(),"revision":7,
                    "digest":"a".repeat(64),"expires":now+90,"nonce":nonce}})
                .to_string(),
                now,
            )
            .unwrap()
        };
        let action = platform_amf::action_for(app.as_str());
        let first = make([21; 32], [31; 16]);
        let second = make([21; 32], [32; 16]);
        let other_session = make([22; 32], [31; 16]);
        let (identity, first_id, second_id, other_id, ingress) = {
            let mut rt =
                HostRuntime::create(&dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
            let identity = rt
                .enroll_signed(
                    &enrollment,
                    platform_amf::CAPABILITY,
                    platform_amf::OPERATION,
                )
                .unwrap();
            rt.register_capability_provider(
                &tenant,
                platform_amf::CAPABILITY,
                platform_amf::PROVIDER,
                platform_amf::OPERATION,
            )
            .unwrap();
            rt.register_action(
                &tenant,
                &app,
                &publisher,
                &action,
                platform_amf::CAPABILITY,
                None,
            )
            .unwrap();
            rt.issue_grant(
                &identity,
                &action,
                platform_amf::CAPABILITY,
                platform_amf::OPERATION,
                None,
            )
            .unwrap();
            let ingress = rt.authorize_platform_amf(&identity, &key).unwrap();
            let first_id = rt
                .reserve_owned_amf(&identity, &first, now, ingress)
                .unwrap()
                .unwrap();
            assert!(
                rt.reserve_owned_amf(&identity, &first, now, ingress)
                    .is_err()
            );
            let other_id = rt
                .reserve_owned_amf(&identity, &other_session, now, ingress)
                .unwrap()
                .unwrap();
            assert_ne!(first_id, other_id);
            let second_id = rt
                .reserve_owned_amf(&identity, &second, now, ingress)
                .unwrap()
                .unwrap();
            let mut bad = ingress;
            bad[0] = NonZeroU64::new(ingress[0].get() + 1).unwrap();
            assert!(
                rt.finish_owned_amf(&identity, Some(second_id), bad, Some("ignored"))
                    .is_err()
            );
            rt.finish_owned_amf(
                &identity,
                Some(second_id),
                ingress,
                Some("private synthetic output"),
            )
            .unwrap();
            rt.finish_owned_amf(&identity, Some(other_id), ingress, None)
                .unwrap();
            assert!(
                rt.finish_owned_amf(&identity, Some(other_id), ingress, Some("retry"))
                    .is_err()
            );
            (identity, first_id, second_id, other_id, ingress)
        };
        let mut restored =
            HostRuntime::create(&dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
        let record = |id| {
            restored
                .owned_amf
                .get(&(tenant.as_str().into(), app.as_str().into(), id))
                .unwrap()
        };
        assert_eq!(record(first_id).state, OwnedAmfState::Pending);
        assert_eq!(record(other_id).state, OwnedAmfState::OutcomeWithheld);
        assert_eq!(
            record(second_id).state,
            OwnedAmfState::ResultDigest(Sha256::digest(b"private synthetic output").into())
        );
        let serialized = serde_json::to_string(&restored.export_snapshot()).unwrap();
        for private in [
            "private synthetic prompt",
            "private synthetic output",
            "session_pin",
            "payload",
        ] {
            assert!(!serialized.contains(private));
        }
        assert!(
            restored
                .reserve_owned_amf(&identity, &first, now, ingress)
                .is_err()
        );
        assert!(
            restored
                .reserve_owned_amf(&identity, &second, now, ingress)
                .is_err()
        );
        assert!(
            restored
                .finish_owned_amf(
                    &identity,
                    Some(first_id),
                    ingress,
                    Some("forged completion")
                )
                .is_err()
        );
        drop(restored);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_role_configuration_is_durable_but_pairing_proof_is_boot_ephemeral() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "zero-horizon-operating-state-{}-{nonce}",
            std::process::id()
        ));
        let worker = std::env::current_exe().unwrap();
        let binding = LocalGroupBinding {
            group_id: "group-east".into(),
            local_node_id: "node-master".into(),
            master_node_id: "node-master".into(),
            pairing_revision: 1,
            pairing_digest: [8; 32],
        };
        {
            let mut runtime =
                HostRuntime::create(&data_dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
            let proof = VerifiedLocalGroupPairing::from_verified(binding.clone()).unwrap();
            runtime
                .set_local_topology_role(LocalTopologyRole::LocalMaster { binding }, Some(proof))
                .unwrap();
            assert!(runtime.operating_state().local_group_authority_active());
        }

        let restored =
            HostRuntime::create(&data_dir, &worker, [11; 32], OperatingMode::HostOs).unwrap();
        assert_eq!(restored.operating_state().local_role.name(), "local_master");
        assert!(!restored.operating_state().local_group_authority_active());
        drop(restored);
        std::fs::remove_dir_all(data_dir).unwrap();
    }
}
