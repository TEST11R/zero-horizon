//! b13735 ARM64 llama-completion, immutable trusted host installation only.
//! This profile never accepts command options, paths or tools from an AMF request.
use super::*;
const BIN: &str = "aa5666db4c6d913a4394a1451c632aa77cfa19df773189bc6935872fba07d1aa";
const MODEL: &str = "270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d";

pub struct LocalCpu {
    binary: String,
    model: String,
    activity: AtomicU8,
}
impl LocalCpu {
    pub fn open(binary: String, model: String) -> Result<Self, WorkloadError> {
        let config = Self {
            binary,
            model,
            activity: AtomicU8::new(0),
        };
        config.check()?;
        Ok(config)
    }
    fn check(&self) -> Result<(), WorkloadError> {
        verify(&self.binary, BIN, 64 << 20)?;
        verify(&self.model, MODEL, 8 << 20)
    }
    /// Fresh bounded readback of the existing pinned artifacts. This is
    /// an integrity observation, not an execution lease or health result.
    pub fn artifact_integrity_verified(&self) -> bool {
        self.check().is_ok()
    }
    pub fn model_name(&self) -> &str {
        std::path::Path::new(&self.model)
            .file_name()
            .and_then(|p| p.to_str())
            .unwrap_or("pinned-model")
    }
    pub fn runtime_state(&self) -> &'static str {
        match self.activity.load(Ordering::SeqCst) {
            0 => "stopped",
            1 => "running",
            _ => "unknown_cleanup",
        }
    }

    pub fn metadata_digest() -> String {
        format!(
            "{:x}",
            Sha256::digest(format!("zh.cpu.v1/b13735/{BIN}/{MODEL}/512/1/greedy"))
        )
    }
}

fn frame(prompt: &str, limit: u16) -> Result<Vec<u8>, WorkloadError> {
    // Reserve room for byte fallback, BOS and generation without context shifts.
    if prompt.trim().is_empty()
        || prompt.contains('\0')
        || prompt.len() > 380
        || !(1..=128).contains(&limit)
    {
        return Err(WorkloadError::PolicyDenied);
    }
    let mut data = prompt.as_bytes().to_vec();
    // --file removes exactly one final newline. --no-escape preserves backslashes.
    data.push(b'\n');
    Ok(data)
}

fn measured(log: &[u8], limit: u16) -> Option<u16> {
    let text = std::str::from_utf8(log).ok()?;
    for (field, expected) in [("n_ctx", 512), ("n_threads", 1), ("n_predict", limit)] {
        let mut seen = false;
        for line in text.lines() {
            for (offset, _) in line.match_indices(field) {
                if offset != 0 && !line.as_bytes()[offset - 1].is_ascii_whitespace() {
                    continue;
                }
                let Some(rest) = line[offset + field.len()..].trim_start().strip_prefix('=') else {
                    continue;
                };
                let value = rest
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .next()?
                    .parse::<u16>()
                    .ok()?;
                if value != expected {
                    return None;
                }
                seen = true;
            }
        }
        if !seen {
            return None;
        }
    }
    let count = |label: &str, unit: &str| -> Option<u16> {
        let mut lines = text
            .lines()
            .filter_map(|l| l.split_once("common_perf_print:"))
            .map(|(_, s)| s.trim_start())
            .filter_map(|s| s.strip_prefix(label));
        let mut parts = lines.next()?.split_once('/')?.1.split_whitespace();
        let n = parts.next()?.parse().ok()?;
        (parts.next()? == unit && lines.next().is_none()).then_some(n)
    };
    // Pinned chain_accept counts both prompt and generated tokens. Completion
    // does not evaluate the last sample. Context counters clamp zero to one.
    let prompt = count("prompt eval time =", "tokens")?;
    let accepted = count("samplers time =", "tokens")?;
    let runs = count("eval time =", "runs")?;
    let generated = accepted.checked_sub(prompt)?;
    (prompt > 1
        && accepted <= 512
        && (1..=limit).contains(&generated)
        && runs == generated.saturating_sub(1).max(1))
    .then_some(generated)
}

impl<A: ZeroNativeAuthority> WorkloadRuntime<A> {
    pub fn infer_local(
        &mut self,
        config: &LocalCpu,
        binding: crate::WorkloadBinding,
        prompt: &str,
        limit: u16,
        deadline: Duration,
        live: impl Fn() -> bool,
    ) -> Result<(Captured, u16), WorkloadError> {
        if self.mode() != OperatingMode::HostOs {
            return Err(WorkloadError::SilentDowngradeRejected);
        }
        if binding.policy_generation != self.policy_generation() {
            return Err(WorkloadError::StaleGeneration);
        }
        if binding.manifest_id != LocalCpu::metadata_digest()
            || binding.provider != "ai.local-llm"
            || binding.capability != "ai.local-inference"
        {
            return Err(WorkloadError::PolicyDenied);
        }
        let input = frame(prompt, limit)?;
        let end = Instant::now()
            .checked_add(deadline)
            .ok_or(WorkloadError::InvalidDeadline)?;
        let args = [
            "-m",
            &config.model,
            "--file",
            "/proc/self/fd/0",
            "--no-escape",
            "-n",
            &limit.to_string(),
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
        let request = SpawnRequest {
            contract_version: CONTRACT_VERSION,
            mode: OperatingMode::HostOs,
            required_profile: SecurityRequirement::HostManaged,
            binding,
            executable: config.binary.clone(),
            args,
            env: Default::default(),
            deadline,
            resources: crate::ResourceCeilings {
                memory_bytes: 2 << 30,
                ..Default::default()
            },
            effect: crate::EffectClass::NonIdempotent,
        };
        self.host.admit(&request)?;
        config.check()?;
        if !live() {
            return Err(WorkloadError::PolicyDenied);
        }
        if config.activity.load(Ordering::SeqCst) != 0 {
            return Err(WorkloadError::CleanupIncomplete);
        }
        let (output, log) =
            self.capture_input_observed(request, end, Some(&input), Some(&config.activity))?;
        let tokens = measured(&log, limit).ok_or(WorkloadError::SpawnFailed)?;
        let text = std::str::from_utf8(output.stdout()).map_err(|_| WorkloadError::SpawnFailed)?;
        if text.trim().is_empty() || text.contains('\0') || !live() || Instant::now() >= end {
            return Err(WorkloadError::PolicyDenied);
        }
        Ok((output, tokens))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn measured_not_budget() {
        let log = "generate: n_ctx = 512, n_predict = 12\nn_threads = 1\ncommon_perf_print: samplers time = 1 ms / 9 tokens\ncommon_perf_print: prompt eval time = 2 ms / 5 tokens (x)\ncommon_perf_print:        eval time = 1 ms / 3 runs (x)";
        assert_eq!(measured(log.as_bytes(), 12), Some(4));
        for bad in [
            log.replace("512", "128"),
            log.replace("threads = 1", "threads = 2"),
            log.replace("3 runs", "4 runs"),
            log.replace("9 tokens", "50 tokens"),
            log.repeat(2),
        ] {
            assert!(measured(bad.as_bytes(), 12).is_none())
        }
    }
    #[test]
    fn pipe_framing() {
        let mut rt = WorkloadRuntime::host_os(7);
        let prompt = "literal\\n --tools\n";
        let input = frame(prompt, 2).unwrap();
        let request = super::super::tests::req("/usr/bin/cat", &["/proc/self/fd/0"]);
        let (captured, err) = rt
            .capture_input(
                request,
                Instant::now() + Duration::from_secs(2),
                Some(&input),
            )
            .unwrap();
        assert_eq!(captured.stdout(), input);
        assert!(err.is_empty());
        for bad in ["", "\0", " ", &"x".repeat(381)] {
            assert!(frame(bad, 2).is_err())
        }
        assert!(LocalCpu::open("/usr/bin/true".into(), "/usr/bin/true".into()).is_err());
    }
}
