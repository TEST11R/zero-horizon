//! Host OS backend. Least-privilege process execution without Zero OS claims.

use crate::contract::{
    CleanupStatus, ExitState, OperatingMode, ProcessIdentity, SecurityProfile, SecurityRequirement,
    SpawnRequest,
};
use crate::error::WorkloadError;
use crate::host_detect::{ControlState, HostControlReport, detect_host_controls};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

/// Live Host OS process custody. Signal authority stays inside this backend.
pub struct HostProcess {
    child: Child,
    identity: ProcessIdentity,
    deadline: Instant,
}

/// Host OS execution backend.
pub struct HostOsBackend {
    controls: HostControlReport,
    live: HashMap<u64, HostProcess>,
}

impl HostOsBackend {
    pub fn new() -> Self {
        Self {
            controls: detect_host_controls(),
            live: HashMap::new(),
        }
    }

    pub fn with_controls(controls: HostControlReport) -> Self {
        Self {
            controls,
            live: HashMap::new(),
        }
    }

    pub fn controls(&self) -> &HostControlReport {
        &self.controls
    }

    pub fn profile(&self) -> SecurityProfile {
        SecurityProfile::HostManaged
    }

    pub fn admit(&self, request: &SpawnRequest) -> Result<(), WorkloadError> {
        request.validate()?;
        if request.mode != OperatingMode::HostOs {
            return Err(WorkloadError::ModeMismatch);
        }
        if request.required_profile == SecurityRequirement::ZeroProtected {
            return Err(WorkloadError::ZeroOnlyRejectedInHostOs);
        }
        if !self.controls.linux {
            return Err(WorkloadError::NotLinux);
        }
        match self.controls.effective_uid {
            Some(0) | None => return Err(WorkloadError::HostRootRejected),
            Some(_) => {}
        }
        if self.controls.unprivileged != ControlState::Available {
            return Err(WorkloadError::HostRootRejected);
        }
        if request.resources.cpu_seconds == 0
            || request.resources.memory_bytes == 0
            || request.resources.open_files < 3
        {
            return Err(WorkloadError::MissingControl);
        }
        let path = Path::new(&request.executable);
        if !path.is_absolute() || !path.is_file() {
            return Err(WorkloadError::InvalidExecutable);
        }
        Ok(())
    }

    pub fn spawn(
        &mut self,
        task_id: u64,
        request: &SpawnRequest,
    ) -> Result<ProcessIdentity, WorkloadError> {
        self.admit(request)?;
        self.spawn_in(task_id, request, None)
    }

    pub fn spawn_in(
        &mut self,
        task_id: u64,
        request: &SpawnRequest,
        cwd: Option<&Path>,
    ) -> Result<ProcessIdentity, WorkloadError> {
        self.launch(task_id, request, cwd, crate::host_sys::Streams::Null)
    }

    pub(crate) fn input(&mut self, task: u64) -> Option<std::process::ChildStdin> {
        self.live.get_mut(&task)?.child.stdin.take()
    }

    pub(crate) fn pipes(
        &mut self,
        task: u64,
    ) -> Option<(std::process::ChildStdout, std::process::ChildStderr)> {
        let child = &mut self.live.get_mut(&task)?.child;
        Some((child.stdout.take()?, child.stderr.take()?))
    }

    pub(crate) fn launch(
        &mut self,
        task_id: u64,
        request: &SpawnRequest,
        cwd: Option<&Path>,
        capture: crate::host_sys::Streams,
    ) -> Result<ProcessIdentity, WorkloadError> {
        self.admit(request)?;
        if let Some(cwd) = cwd {
            if !cwd.is_absolute() || !cwd.is_dir() {
                return Err(WorkloadError::SpawnFailed);
            }
        }
        let child = crate::host_sys::spawn_constrained_in(
            &request.executable,
            &request.args,
            &request.env,
            request.resources,
            cwd,
            capture,
        )
        .map_err(|_| WorkloadError::SpawnFailed)?;
        let pid = child.id();
        let start_time_ticks = read_start_time(pid).unwrap_or(0);
        let pidfd = pidfd_available(pid);
        let identity = ProcessIdentity {
            pid,
            start_time_ticks,
            pidfd,
        };
        self.live.insert(
            task_id,
            HostProcess {
                child,
                identity,
                deadline: Instant::now() + request.deadline,
            },
        );
        Ok(identity)
    }

    pub fn poll(&mut self, task_id: u64) -> Result<(ExitState, CleanupStatus), WorkloadError> {
        let process = self
            .live
            .get_mut(&task_id)
            .ok_or(WorkloadError::UnknownTask)?;
        if Instant::now() >= process.deadline {
            return self.terminate(task_id, ExitState::TimedOut);
        }
        match process.child.try_wait() {
            Ok(Some(status)) => {
                let exit = exit_from_status(status);
                self.live.remove(&task_id);
                Ok((exit, CleanupStatus::Complete))
            }
            Ok(None) => Ok((ExitState::Running, CleanupStatus::Pending)),
            Err(_) => Err(WorkloadError::SpawnFailed),
        }
    }

    pub fn stop(&mut self, task_id: u64) -> Result<(ExitState, CleanupStatus), WorkloadError> {
        self.terminate(task_id, ExitState::Cancelled)
    }

    pub fn identity(&self, task_id: u64) -> Option<ProcessIdentity> {
        self.live.get(&task_id).map(|process| process.identity)
    }

    pub fn reap_if_exited(&mut self, task_id: u64) -> Result<Option<ExitState>, WorkloadError> {
        let (exit, _) = self.poll(task_id)?;
        if exit == ExitState::Running {
            Ok(None)
        } else {
            Ok(Some(exit))
        }
    }

    fn terminate(
        &mut self,
        task_id: u64,
        terminal: ExitState,
    ) -> Result<(ExitState, CleanupStatus), WorkloadError> {
        let mut process = self
            .live
            .remove(&task_id)
            .ok_or(WorkloadError::UnknownTask)?;
        let _ = term_then_kill(&mut process.child, process.identity);
        match process.child.wait() {
            Ok(status) => {
                let observed =
                    if terminal == ExitState::Cancelled || terminal == ExitState::TimedOut {
                        terminal
                    } else {
                        exit_from_status(status)
                    };
                if process_still_present(process.identity) {
                    Ok((observed, CleanupStatus::Incomplete))
                } else {
                    Ok((observed, CleanupStatus::Complete))
                }
            }
            Err(_) => Ok((terminal, CleanupStatus::Incomplete)),
        }
    }
}

impl Default for HostOsBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for HostOsBackend {
    fn drop(&mut self) {
        let ids: Vec<u64> = self.live.keys().copied().collect();
        for task_id in ids {
            let _ = self.terminate(task_id, ExitState::Cancelled);
        }
    }
}

fn exit_from_status(status: std::process::ExitStatus) -> ExitState {
    if let Some(code) = status.code() {
        ExitState::Exited { code }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(signal) = status.signal() {
                return ExitState::Signaled { signal };
            }
        }
        ExitState::Failed
    }
}

fn read_start_time(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn pidfd_available(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        rustix::process::Pid::from_raw(pid as i32)
            .and_then(|pid| {
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
            })
            .is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

fn term_then_kill(child: &mut Child, identity: ProcessIdentity) -> io::Result<()> {
    signal_process(child, identity, false)?;
    let deadline = Instant::now() + Duration::from_millis(200);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    signal_process(child, identity, true)
}

fn signal_process(child: &mut Child, identity: ProcessIdentity, kill: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if identity.pidfd {
            if let Some(pid) = rustix::process::Pid::from_raw(identity.pid as i32) {
                if let Ok(fd) =
                    rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
                {
                    let current = read_start_time(identity.pid);
                    if current == Some(identity.start_time_ticks) {
                        let signal = if kill {
                            rustix::process::Signal::KILL
                        } else {
                            rustix::process::Signal::TERM
                        };
                        let _ = rustix::process::pidfd_send_signal(&fd, signal);
                    }
                }
            }
        }
    }
    if kill {
        let _ = child.kill();
    }
    Ok(())
}

fn process_still_present(identity: ProcessIdentity) -> bool {
    match read_start_time(identity.pid) {
        Some(start) => start == identity.start_time_ticks,
        None => false,
    }
}

/// Bound a wait used by tests and the runtime poll loop.
pub fn poll_interval() -> Duration {
    Duration::from_millis(10)
}
