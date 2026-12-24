//! Honest Host OS control detection. Missing controls reduce the declared profile.

/// Observed availability of one host control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlState {
    Available,
    Unavailable,
    Unknown,
}

/// Snapshot of host controls actually probed on this process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostControlReport {
    pub linux: bool,
    pub effective_uid: Option<u32>,
    pub unprivileged: ControlState,
    pub pidfd: ControlState,
    pub rlimits: ControlState,
    pub no_new_privs: ControlState,
    pub namespaces: ControlState,
    pub cgroup_v2: ControlState,
    pub cgroup_writable: ControlState,
    pub seccomp: ControlState,
    pub bwrap: ControlState,
    pub reduced_profile: bool,
}

impl HostControlReport {
    /// Controls this Host OS backend can actually apply on Linux without claiming
    /// Zero OS enforcement. Detection of a kernel feature is not enforcement.
    pub fn host_managed_reduced(&self) -> bool {
        self.reduced_profile
    }
}

/// Probe the current host. Unknown is reported as Unknown, never as Available.
pub fn detect_host_controls() -> HostControlReport {
    #[cfg(target_os = "linux")]
    {
        linux_detect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        HostControlReport {
            linux: false,
            effective_uid: None,
            unprivileged: ControlState::Unknown,
            pidfd: ControlState::Unavailable,
            rlimits: ControlState::Unknown,
            no_new_privs: ControlState::Unknown,
            namespaces: ControlState::Unavailable,
            cgroup_v2: ControlState::Unavailable,
            cgroup_writable: ControlState::Unavailable,
            seccomp: ControlState::Unknown,
            bwrap: ControlState::Unavailable,
            reduced_profile: true,
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_detect() -> HostControlReport {
    let euid = rustix::process::geteuid().as_raw();
    let unprivileged = if euid == 0 {
        ControlState::Unavailable
    } else {
        ControlState::Available
    };
    let pidfd = probe_pidfd();
    let rlimits = ControlState::Available;
    let no_new_privs = probe_no_new_privs();
    let namespaces = probe_namespaces();
    let cgroup_v2 = probe_path("/sys/fs/cgroup/cgroup.controllers");
    let cgroup_writable = probe_cgroup_writable();
    let seccomp = probe_seccomp();
    let bwrap = probe_bwrap();
    let reduced_profile = unprivileged != ControlState::Available
        || pidfd != ControlState::Available
        || rlimits != ControlState::Available
        || no_new_privs != ControlState::Available
        || namespaces != ControlState::Available
        || cgroup_v2 != ControlState::Available
        || cgroup_writable != ControlState::Available
        || seccomp != ControlState::Available
        || bwrap != ControlState::Available;
    HostControlReport {
        linux: true,
        effective_uid: Some(euid),
        unprivileged,
        pidfd,
        rlimits,
        no_new_privs,
        namespaces,
        cgroup_v2,
        cgroup_writable,
        seccomp,
        bwrap,
        reduced_profile,
    }
}

#[cfg(target_os = "linux")]
fn probe_pidfd() -> ControlState {
    let pid = rustix::process::getpid();
    match rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) {
        Ok(_) => ControlState::Available,
        Err(_) => ControlState::Unavailable,
    }
}

#[cfg(target_os = "linux")]
fn probe_no_new_privs() -> ControlState {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) if status.lines().any(|line| line.starts_with("NoNewPrivs:")) => {
            ControlState::Available
        }
        Ok(_) => ControlState::Unknown,
        Err(_) => ControlState::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn probe_namespaces() -> ControlState {
    let user_ns = std::path::Path::new("/proc/self/ns/user").exists();
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    match (user_ns, max) {
        (true, Some(limit)) if limit > 0 => ControlState::Available,
        (true, Some(_)) => ControlState::Unavailable,
        (false, _) => ControlState::Unavailable,
        (true, None) => ControlState::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn probe_path(path: &str) -> ControlState {
    if std::path::Path::new(path).exists() {
        ControlState::Available
    } else {
        ControlState::Unavailable
    }
}

#[cfg(target_os = "linux")]
fn probe_cgroup_writable() -> ControlState {
    match std::fs::metadata("/sys/fs/cgroup") {
        Ok(meta) => {
            if meta.permissions().readonly() {
                ControlState::Unavailable
            } else {
                ControlState::Available
            }
        }
        Err(_) => ControlState::Unknown,
    }
}

#[cfg(target_os = "linux")]
fn probe_bwrap() -> ControlState {
    if std::path::Path::new("/usr/bin/bwrap").is_file()
        || std::path::Path::new("/bin/bwrap").is_file()
    {
        ControlState::Available
    } else {
        ControlState::Unavailable
    }
}

#[cfg(target_os = "linux")]
fn probe_seccomp() -> ControlState {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) if status.lines().any(|line| line.starts_with("Seccomp:")) => {
            ControlState::Available
        }
        Ok(_) => ControlState::Unknown,
        Err(_) => ControlState::Unknown,
    }
}
