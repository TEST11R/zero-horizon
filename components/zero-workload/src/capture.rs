//! Trusted Host OS lab only. No listener, shell, arbitrary arguments or native fallback.
use super::*;
#[path = "local_cpu.rs"]
pub mod local_cpu;
use crate::CONTRACT_VERSION;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Read};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

/// Paths and hashes supplied by the trusted host from immutable lab artifacts.
pub struct CpuFixture<'a> {
    pub binary: &'a str,
    pub binary_sha256: &'a str,
    pub model: &'a str,
    pub model_sha256: &'a str,
}

impl CpuFixture<'_> {
    pub fn metadata_digest(&self) -> String {
        let mut pair = Sha256::new();
        pair.update(b"zh.local-llm.lab-artifacts.v1");
        for h in [self.binary_sha256, self.model_sha256] {
            pair.update((h.len() as u64).to_be_bytes());
            pair.update(h.as_bytes());
        }
        format!("{:x}", pair.finalize())
    }
}

pub struct Captured {
    status: WorkloadStatus,
    stdout: Vec<u8>,
}
impl Captured {
    pub fn status(&self) -> &WorkloadStatus {
        &self.status
    }
    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }
}

fn verify(path: &str, expected: &str, max: u64) -> Result<(), WorkloadError> {
    let err = WorkloadError::InvalidExecutable;
    let p = std::path::Path::new(path);
    if !p.is_absolute() || p.canonicalize().ok().as_deref() != Some(p) || !p.is_file() {
        return Err(err);
    }
    let mut data = Vec::new();
    std::fs::File::open(p)
        .and_then(|f| f.take(max + 1).read_to_end(&mut data))
        .map_err(|_| err.clone())?;
    if data.is_empty()
        || data.len() as u64 > max
        || format!("{:x}", Sha256::digest(data)) != expected
    {
        return Err(err);
    }
    Ok(())
}

fn nonblocking(fd: &impl std::os::fd::AsFd) -> Result<(), WorkloadError> {
    fcntl_getfl(fd)
        .and_then(|flags| fcntl_setfl(fd, flags | OFlags::NONBLOCK))
        .map_err(|_| WorkloadError::SpawnFailed)
}

fn drain(pipe: &mut impl Read, out: &mut Vec<u8>, max: usize) -> Result<bool, WorkloadError> {
    let mut buf = [0; 4096];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) if n <= max - out.len() => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            _ => return Err(WorkloadError::SpawnFailed),
        }
    }
}

fn complete(s: &WorkloadStatus, start: &SpawnResult) -> bool {
    let ok = ExitState::Exited { code: 0 };
    s.admission == start.admission
        && s.task == start.task
        && s.mode == OperatingMode::HostOs
        && s.profile == SecurityProfile::HostManaged
        && s.exit == ok
        && s.cleanup == CleanupStatus::Complete
        && s.execution.as_ref().is_some_and(|e| {
            e.contract_version == CONTRACT_VERSION
                && e.task == s.task
                && e.mode == s.mode
                && e.profile == s.profile
                && e.admission == start.admission.fingerprint
                && e.exit == ok
                && e.cleanup == s.cleanup
                && e.fingerprint
                    == execution_fingerprint(e.task, e.mode, e.profile, e.admission, 0, 1)
        })
}

// Accept only the qualified fixed CPU lab configuration. Never return diagnostics.
fn evidence(stderr: &[u8]) -> bool {
    let Ok(log) = std::str::from_utf8(stderr) else {
        return false;
    };
    let words: Vec<_> = log
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();
    [("n_ctx", "512"), ("n_threads", "1"), ("n_predict", "12")]
        .iter()
        .all(|(key, value)| {
            let mut matches = words.windows(2).filter(|p| p[0] == *key);
            matches.next().is_some_and(|p| p[1] == *value) && matches.all(|p| p[1] == *value)
        })
        && log.lines().any(|l| {
            l.contains("eval time")
                && !l.contains("prompt eval")
                && l.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|p| p == ["11", "runs"])
        })
}

// Diagnostic state does not grant authority. Unknown is retained when an
// admitted process could not be independently proven closed.
struct CaptureActivity<'a>(Option<&'a AtomicU8>);
impl CaptureActivity<'_> {
    fn completed(&mut self) {
        if let Some(state) = self.0.take() {
            state.store(0, Ordering::SeqCst);
        }
    }
}
impl Drop for CaptureActivity<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            state.store(2, Ordering::SeqCst);
        }
    }
}

impl<A: ZeroNativeAuthority> WorkloadRuntime<A> {
    /// A fixed lab prompt keeps caller secrets out of argv. No general command interface.
    pub fn capture_cpu_fixture(
        &mut self,
        mut request: SpawnRequest,
        fixture: &CpuFixture<'_>,
    ) -> Result<Captured, WorkloadError> {
        if self.mode() != OperatingMode::HostOs {
            return Err(WorkloadError::SilentDowngradeRejected);
        }
        if request.binding.manifest_id != fixture.metadata_digest()
            || request.executable != fixture.binary
            || !request.env.is_empty()
            || !request.args.is_empty()
            || request.binding.provider != "ai.local-llm"
            || request.binding.capability != "ai.local-inference"
        {
            return Err(WorkloadError::PolicyDenied);
        }
        let end = Instant::now()
            .checked_add(request.deadline)
            .ok_or(WorkloadError::InvalidDeadline)?;
        request.validate()?;
        self.host.admit(&request)?;
        if request.binding.policy_generation != self.policy_generation() {
            return Err(WorkloadError::StaleGeneration);
        }
        verify(fixture.binary, fixture.binary_sha256, 64 << 20)?;
        verify(fixture.model, fixture.model_sha256, 8 << 20)?;
        request.args = [
            "-m",
            fixture.model,
            "-p",
            "Once upon a time",
            "-n",
            "12",
            "-c",
            "512",
            "-t",
            "1",
            "--seed",
            "42",
            "--temp",
            "0",
            "--no-display-prompt",
            "--no-conversation",
            "-ngl",
            "0",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (result, log) = self.capture(request, end)?;
        // Only release the independently measured deterministic lab response.
        if !evidence(&log)
            || result.stdout.len() != 43
            || format!("{:x}", Sha256::digest(result.stdout()))
                != "2e2a44f376902c3ae7b06c0817cf6658e4878a05b1ce51a0180c179fb2601ab5"
            || Instant::now() >= end
        {
            return Err(WorkloadError::SpawnFailed);
        }
        Ok(result)
    }

    fn capture(
        &mut self,
        request: SpawnRequest,
        end: Instant,
    ) -> Result<(Captured, Vec<u8>), WorkloadError> {
        self.capture_input(request, end, None)
    }

    fn capture_input(
        &mut self,
        request: SpawnRequest,
        end: Instant,
        input: Option<&[u8]>,
    ) -> Result<(Captured, Vec<u8>), WorkloadError> {
        self.capture_input_observed(request, end, input, None)
    }

    fn capture_input_observed(
        &mut self,
        request: SpawnRequest,
        end: Instant,
        input: Option<&[u8]>,
        activity: Option<&AtomicU8>,
    ) -> Result<(Captured, Vec<u8>), WorkloadError> {
        request.validate()?;
        if self.mode() != OperatingMode::HostOs {
            return Err(WorkloadError::SilentDowngradeRejected);
        }
        if request.mode != self.mode() {
            return Err(WorkloadError::ModeMismatch);
        }
        if request.binding.policy_generation != self.policy_generation() {
            return Err(WorkloadError::StaleGeneration);
        }
        if Instant::now() >= end {
            return Err(WorkloadError::ExpiredDeadline);
        }
        use crate::host_sys::Streams;
        let streams = if input.is_some() {
            Streams::Prompt
        } else {
            Streams::Output
        };
        let start = match self.spawn_host(request, None, streams) {
            Ok(start) => start,
            Err(error) => {
                if matches!(
                    error,
                    WorkloadError::SpawnFailed | WorkloadError::CleanupIncomplete
                ) {
                    if let Some(state) = activity {
                        state.store(2, Ordering::SeqCst);
                    }
                }
                return Err(error);
            }
        };
        if let Some(state) = activity {
            state.store(1, Ordering::SeqCst);
        }
        let mut activity = CaptureActivity(activity);
        let task_id = start.task.task_id;
        let mode = start.admission.mode;
        let binding = start.admission.binding.clone();
        let receipt = start.admission.fingerprint;
        let result = (|| {
            if let Some(data) = input {
                use std::io::Write;
                let mut pipe = self.host.input(task_id).ok_or(WorkloadError::SpawnFailed)?;
                nonblocking(&pipe)?;
                // One write below Linux PIPE_BUF. Drop stdin before draining.
                if pipe.write(data).ok() != Some(data.len()) {
                    return Err(WorkloadError::SpawnFailed);
                }
            }
            let (mut out, mut err) = self.host.pipes(task_id).ok_or(WorkloadError::SpawnFailed)?;
            nonblocking(&out)?;
            nonblocking(&err)?;
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            loop {
                if Instant::now() >= end {
                    return Err(WorkloadError::ExpiredDeadline);
                }
                let a = drain(&mut out, &mut stdout, 4096)?;
                let b = drain(&mut err, &mut stderr, 65536)?;
                let status = self.query(QueryRequest {
                    contract_version: CONTRACT_VERSION,
                    mode,
                    binding: binding.clone(),
                    task_id,
                    receipt,
                })?;
                if status.exit != ExitState::Running {
                    if !complete(&status, &start) {
                        return Err(WorkloadError::SpawnFailed);
                    }
                    if a && b && Instant::now() < end {
                        return Ok((Captured { status, stdout }, stderr));
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        })();
        if result.is_err() {
            let stopped = self.stop(StopRequest {
                contract_version: CONTRACT_VERSION,
                mode,
                binding,
                task_id,
                receipt,
            })?;
            if stopped.cleanup != CleanupStatus::Complete {
                return Err(WorkloadError::CleanupIncomplete);
            }
        }
        // Both success and explicitly complete cleanup prove no active task.
        activity.completed();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EffectClass, ResourceCeilings, WorkloadBinding};
    #[test]
    fn capture_activity_tracks_actual_admission_and_complete_cleanup() {
        let state = AtomicU8::new(0);
        let mut rt = WorkloadRuntime::host_os(7);
        let request = req("/usr/bin/sleep", &["0.15"]);
        std::thread::scope(|scope| {
            let job = scope.spawn(|| {
                rt.capture_input_observed(
                    request,
                    Instant::now() + Duration::from_secs(2),
                    None,
                    Some(&state),
                )
            });
            let deadline = Instant::now() + Duration::from_secs(1);
            while state.load(Ordering::SeqCst) != 1 {
                assert!(
                    Instant::now() < deadline,
                    "capture never marked actual admission"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(job.join().unwrap().is_ok());
        });
        assert_eq!(state.load(Ordering::SeqCst), 0);
        // A dropped incomplete observation is never reported as stopped.
        state.store(1, Ordering::SeqCst);
        drop(CaptureActivity(Some(&state)));
        assert_eq!(state.load(Ordering::SeqCst), 2);
    }

    pub(super) fn req(bin: &str, args: &[&str]) -> SpawnRequest {
        SpawnRequest {
            contract_version: 1,
            mode: OperatingMode::HostOs,
            required_profile: SecurityRequirement::HostManaged,
            binding: WorkloadBinding {
                tenant: "tenant-a".into(),
                app: "lab".into(),
                publisher: "lab".into(),
                manifest_id: "lab".into(),
                manifest_version: "1".into(),
                provider: "ai.local-llm".into(),
                capability: "ai.local-inference".into(),
                policy_generation: 7,
                task_attempt: 1,
            },
            executable: bin.into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: Default::default(),
            deadline: Duration::from_secs(2),
            resources: ResourceCeilings::default(),
            effect: EffectClass::NonIdempotent,
        }
    }
    #[test]
    fn private_exact_receipt() {
        let mut rt = WorkloadRuntime::host_os(7);
        let (result, err) = rt
            .capture(
                req("/usr/bin/printf", &["hello"]),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(result.stdout(), b"hello");
        assert!(err.is_empty());
        let s = result.status();
        let start = SpawnResult {
            admission: s.admission.clone(),
            process: s.admission.process,
            task: s.task,
            deadline_at: Instant::now(),
        };
        let mut changed = s.clone();
        changed.execution.as_mut().unwrap().admission.0[0] ^= 1;
        assert!(!complete(&changed, &start));
        changed = s.clone();
        changed.cleanup = CleanupStatus::Incomplete;
        assert!(!complete(&changed, &start));
    }
    #[test]
    fn failures_never_return_partial_results() {
        let mut rt = WorkloadRuntime::host_os(7);
        for script in [
            "printf partial; exit 2",
            "head -c 4097 /dev/zero",
            "head -c 65537 /dev/zero >&2",
            "printf partial; exec sleep 2",
            "sleep 0.5 & printf partial",
        ] {
            let mut r = req("/usr/bin/sh", &["-c", script]);
            r.env.insert("PATH".into(), "/usr/bin".into());
            assert!(
                rt.capture(r, Instant::now() + Duration::from_millis(200))
                    .is_err(),
                "{script}"
            );
            assert!(rt.host.identity(rt.next_task - 1).is_none());
        }
    }
    #[test]
    fn never_downgrade() {
        let r = req("/usr/bin/true", &[]);
        let end = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            WorkloadRuntime::zero_native_unready(7)
                .capture(r.clone(), end)
                .err(),
            Some(WorkloadError::SilentDowngradeRejected)
        );
        assert_eq!(
            WorkloadRuntime::host_os(8).capture(r, end).err(),
            Some(WorkloadError::StaleGeneration)
        );
    }
    #[test]
    fn artifact_mismatch_prevents_spawn() {
        let fixture = CpuFixture {
            binary: "/usr/bin/true",
            binary_sha256: "bad",
            model: "/usr/bin/true",
            model_sha256: "bad",
        };
        let mut r = req(fixture.binary, &[]);
        let mut rt = WorkloadRuntime::host_os(7);
        assert_eq!(
            rt.capture_cpu_fixture(r.clone(), &fixture).err(),
            Some(WorkloadError::PolicyDenied)
        );
        r.binding.manifest_id = fixture.metadata_digest();
        assert_eq!(
            rt.capture_cpu_fixture(r, &fixture).err(),
            Some(WorkloadError::InvalidExecutable)
        );
        assert!(rt.tasks.is_empty());
    }
    #[test]
    fn runtime_settings_must_match() {
        let log = "n_ctx = 512\nn_threads = 1\nn_predict = 12\neval time = 12 / 11 runs";
        assert!(evidence(log.as_bytes()));
        for bad in [
            log.replace("512", "128"),
            log.replace("= 1\n", "= 2\n"),
            log.replace("11 runs", "10 runs"),
            format!("{log}\nn_ctx = 128"),
        ] {
            assert!(!evidence(bad.as_bytes()))
        }
    }
}
