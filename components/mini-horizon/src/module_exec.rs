//! Supervised isolated Work Module and provider process lifecycle.
//!
//! Execution goes through Zero Workload. Mini Horizon does not open a private
//! process path. Host OS receipts stay host-managed and never claim Zero OS
//! protections.

use crate::work_module_registry::{ModuleLifecycle, WorkModuleRegistry, WorkModuleRegistryError};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zero_workload::host_detect::{HostControlReport, detect_host_controls};
use zero_workload::{ExitState, WorkloadStatus};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleExecError {
    Io,
    NotReady,
    Denied,
    Timeout,
    Registry(WorkModuleRegistryError),
}

impl From<WorkModuleRegistryError> for ModuleExecError {
    fn from(error: WorkModuleRegistryError) -> Self {
        Self::Registry(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsolatedLaunch {
    pub tenant: String,
    pub app: String,
    pub module: String,
    pub version_patch: u32,
    pub workdir: PathBuf,
    pub executable: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SupervisionReceipt {
    pub module: String,
    pub generation: u64,
    pub lifecycle: ModuleLifecycle,
    pub healthy: bool,
    pub profile: String,
    pub controls: HostControlReport,
}

#[derive(Clone, Debug)]
struct LiveModule {
    generation: u64,
    version_patch: u32,
    workdir: PathBuf,
    healthy: bool,
}

/// Supervises isolated module/provider workers without rebuilding core.
pub struct ModuleSupervisor {
    root: PathBuf,
    worker: PathBuf,
    live: BTreeMap<(String, String), LiveModule>,
}

impl ModuleSupervisor {
    pub fn new(root: impl AsRef<Path>, worker: impl AsRef<Path>) -> Result<Self, ModuleExecError> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root).map_err(|_| ModuleExecError::Io)?;
        Ok(Self {
            root,
            worker: worker.as_ref().to_path_buf(),
            live: BTreeMap::new(),
        })
    }

    pub fn worker(&self) -> &Path {
        &self.worker
    }

    pub fn controls(&self) -> HostControlReport {
        detect_host_controls()
    }

    pub fn profile_label(&self) -> &'static str {
        "host-managed"
    }

    pub fn task_workdir(
        &self,
        tenant: &str,
        app: &str,
        task_id: u64,
    ) -> Result<PathBuf, ModuleExecError> {
        let dir = self
            .root
            .join(sanitize(tenant))
            .join(sanitize(app))
            .join(format!("task-{task_id}"));
        fs::create_dir_all(dir.parent().ok_or(ModuleExecError::Io)?)
            .map_err(|_| ModuleExecError::Io)?;
        // Never reuse a previous launch's ready/result markers, including
        // work left by an interrupted invocation or an older numbering scheme.
        for suffix in 0..1024 {
            let candidate = if suffix == 0 {
                dir.clone()
            } else {
                dir.with_extension(suffix.to_string())
            };
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(candidate),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(ModuleExecError::Io),
            }
        }
        Err(ModuleExecError::Denied)
    }

    pub fn module_workdir(
        &self,
        tenant: &str,
        module: &str,
        generation: u64,
    ) -> Result<PathBuf, ModuleExecError> {
        let dir = self
            .root
            .join(sanitize(tenant))
            .join("modules")
            .join(sanitize(module))
            .join(format!("gen-{generation}"));
        fs::create_dir_all(&dir).map_err(|_| ModuleExecError::Io)?;
        Ok(dir)
    }

    pub fn prepare_launch(
        &self,
        tenant: &str,
        app: &str,
        module: &str,
        version_patch: u32,
        task_id: u64,
    ) -> Result<IsolatedLaunch, ModuleExecError> {
        if !self.worker.is_absolute() || !self.worker.is_file() {
            return Err(ModuleExecError::Denied);
        }
        Ok(IsolatedLaunch {
            tenant: tenant.to_owned(),
            app: app.to_owned(),
            module: module.to_owned(),
            version_patch,
            workdir: self.task_workdir(tenant, app, task_id)?,
            executable: self.worker.clone(),
        })
    }

    pub fn mark_ready(
        &mut self,
        tenant: &str,
        module: &str,
        generation: u64,
        version_patch: u32,
    ) -> Result<SupervisionReceipt, ModuleExecError> {
        let workdir = self.module_workdir(tenant, module, generation)?;
        fs::write(workdir.join("ready"), b"ready").map_err(|_| ModuleExecError::Io)?;
        self.live.insert(
            (tenant.to_owned(), module.to_owned()),
            LiveModule {
                generation,
                version_patch,
                workdir,
                healthy: true,
            },
        );
        Ok(self.receipt(tenant, module, ModuleLifecycle::Ready))
    }

    pub fn health(
        &self,
        tenant: &str,
        module: &str,
    ) -> Result<SupervisionReceipt, ModuleExecError> {
        let live = self
            .live
            .get(&(tenant.to_owned(), module.to_owned()))
            .ok_or(ModuleExecError::NotReady)?;
        if !live.healthy || !live.workdir.join("ready").is_file() {
            return Err(ModuleExecError::NotReady);
        }
        Ok(self.receipt(tenant, module, ModuleLifecycle::Ready))
    }

    pub fn drain(
        &mut self,
        registry: &mut WorkModuleRegistry,
        tenant: &crate::contracts::TenantId,
        module: &crate::contracts::ModuleId,
    ) -> Result<SupervisionReceipt, ModuleExecError> {
        let record = registry
            .get(tenant, module)
            .ok_or(ModuleExecError::NotReady)?;
        let revision = record.revision;
        registry.advance(
            tenant,
            module,
            revision,
            ModuleLifecycle::Draining,
            None,
            None,
        )?;
        if let Some(live) = self
            .live
            .get_mut(&(tenant.as_str().to_owned(), module.as_str().to_owned()))
        {
            live.healthy = false;
            let _ = fs::remove_file(live.workdir.join("ready"));
        }
        Ok(self.receipt(tenant.as_str(), module.as_str(), ModuleLifecycle::Draining))
    }

    pub fn live_upgrade(
        &mut self,
        tenant: &str,
        module: &str,
        generation: u64,
        version_patch: u32,
    ) -> Result<SupervisionReceipt, ModuleExecError> {
        // Start the replacement generation before retiring the previous one.
        self.mark_ready(tenant, module, generation, version_patch)
    }

    pub fn rollback(
        &mut self,
        tenant: &str,
        module: &str,
        generation: u64,
        version_patch: u32,
    ) -> Result<SupervisionReceipt, ModuleExecError> {
        self.mark_ready(tenant, module, generation, version_patch)
    }

    pub fn current_patch(&self, tenant: &str, module: &str) -> Option<u32> {
        self.live
            .get(&(tenant.to_owned(), module.to_owned()))
            .map(|live| live.version_patch)
    }

    pub fn observe_result(status: &WorkloadStatus, workdir: &Path) -> Option<String> {
        if status.exit == ExitState::Running {
            return None;
        }
        fs::read_to_string(workdir.join("result")).ok()
    }

    fn receipt(
        &self,
        tenant: &str,
        module: &str,
        lifecycle: ModuleLifecycle,
    ) -> SupervisionReceipt {
        let live = self.live.get(&(tenant.to_owned(), module.to_owned()));
        SupervisionReceipt {
            module: module.to_owned(),
            generation: live.map(|item| item.generation).unwrap_or(0),
            lifecycle,
            healthy: live.map(|item| item.healthy).unwrap_or(false),
            profile: self.profile_label().to_owned(),
            controls: self.controls(),
        }
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

pub fn worker_args(version_patch: u32, sleep_ms: u64) -> Vec<String> {
    vec![
        "--patch".to_owned(),
        version_patch.to_string(),
        "--sleep-ms".to_owned(),
        sleep_ms.to_string(),
    ]
}

pub fn default_deadline() -> Duration {
    Duration::from_secs(5)
}
