//! Child-side Host OS setup. The only unsafe module in this crate.

#![allow(unsafe_code)]

use crate::contract::ResourceCeilings;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Streams {
    Null,
    Output,
    Prompt,
}

/// Spawn an explicit executable with a bounded environment and child constraints.
#[allow(dead_code)]
pub fn spawn_constrained(
    executable: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    resources: ResourceCeilings,
) -> io::Result<Child> {
    spawn_constrained_in(executable, args, env, resources, None, Streams::Null)
}

/// Isolated spawn with an optional per-task working directory.
pub fn spawn_constrained_in(
    executable: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    resources: ResourceCeilings,
    cwd: Option<&std::path::Path>,
    streams: Streams,
) -> io::Result<Child> {
    let capture = streams != Streams::Null;
    let mut command = Command::new(executable);
    command
        .args(args)
        .env_clear()
        .stdin(if streams == Streams::Prompt {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    for (key, value) in env {
        command.env(key, value);
    }
    // SAFETY: pre_exec runs in the child after fork and before exec. It only
    // closes inherited FDs, sets no_new_privs and applies rlimits.
    unsafe {
        command.pre_exec(move || {
            if streams == Streams::Prompt {
                rustix::process::setrlimit(
                    rustix::process::Resource::Core,
                    rustix::process::Rlimit {
                        current: Some(0),
                        maximum: Some(0),
                    },
                )?;
            }
            constrain_child(resources)
        });
    }
    command.spawn()
}

/// Apply least-privilege child constraints after fork and before exec.
///
/// Closes inherited descriptors above stderr, sets no_new_privs, and applies
/// resource ceilings. Failure aborts the child rather than executing unconstrained.
pub fn constrain_child(resources: ResourceCeilings) -> io::Result<()> {
    close_inherited_fds()?;
    set_no_new_privs()?;
    apply_rlimits(resources)?;
    Ok(())
}

fn close_inherited_fds() -> io::Result<()> {
    // Linux close_range(3, UINT_MAX, 0) drops inherited descriptors except stdio.
    let rc = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOSYS) {
        return close_inherited_fds_fallback();
    }
    Err(err)
}

fn close_inherited_fds_fallback() -> io::Result<()> {
    let dir = std::fs::read_dir("/proc/self/fd")?;
    let mut fds = Vec::new();
    for entry in dir {
        let entry = entry?;
        if let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() {
            if fd > 2 {
                fds.push(fd);
            }
        }
    }
    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

fn set_no_new_privs() -> io::Result<()> {
    rustix::thread::set_no_new_privs(true).map_err(io::Error::from)
}

fn apply_rlimits(resources: ResourceCeilings) -> io::Result<()> {
    set_limit(rustix::process::Resource::Cpu, resources.cpu_seconds)?;
    set_limit(rustix::process::Resource::As, resources.memory_bytes)?;
    set_limit(rustix::process::Resource::Nofile, resources.open_files)?;
    #[cfg(target_os = "linux")]
    set_limit(rustix::process::Resource::Nproc, resources.processes)?;
    Ok(())
}

fn set_limit(resource: rustix::process::Resource, value: u64) -> io::Result<()> {
    if value == 0 {
        return Ok(());
    }
    let current = rustix::process::getrlimit(resource);
    let capped = match current.maximum {
        Some(max) => value.min(max),
        None => value,
    };
    rustix::process::setrlimit(
        resource,
        rustix::process::Rlimit {
            current: Some(capped),
            maximum: current.maximum,
        },
    )
    .map_err(io::Error::from)
}
