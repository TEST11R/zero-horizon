//! Owner-pinned offline segmented GRID import and independent verification.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No service start, enrollment, signing, private-key publication or activation.
#[cfg(all(feature = "external-auth", feature = "native-durable"))]
mod operator {
    use serde::Deserialize;
    use std::{
        collections::VecDeque,
        path::PathBuf,
        time::{Duration, Instant},
    };
    use zero_horizon_amf_upstream::native_snapshot::{
        ColdReadPace, NativeSnapshot, NativeWitnessStore,
        segmented::{
            Progress, SEGMENT_BYTES, SegmentedImport,
            journal::SegmentedRuntimeDurable,
            minimum_fresh_audit_budget,
            owner_config::{
                MAX_CONFIG, Mount, hex32, open_mount, open_runtime_store, read_empty_expected,
                read_expected,
            },
            recover,
        },
    };
    use zh_platform::durable::{
        DurableStore, MAX_PAYLOAD_BYTES, PublisherBoundWitness, recover_checkpointed_runtime_record,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Plan {
        format: String,
        publisher: String,
        enrollment_generation: u64,
        expected_sequence: u64,
        expected_digest: String,
        source_backup_directory: PathBuf,
        snapshot_sha256: String,
        floor_sha256: String,
        empty_log_sha256: String,
        witness: Mount,
        publication: Mount,
        segments: Vec<Mount>,
        max_steps: u16,
        steps_per_window: u16,
        window_seconds: u16,
        permit_finalize: bool,
        #[serde(default)]
        manifest_pin: Option<String>,
    }
    fn checkpoint(p: &Plan) -> Result<zh_platform::durable::DurableRecord, &'static str> {
        let r = &p.source_backup_directory;
        let snap = read_expected(
            &r.join("snapshot"),
            MAX_PAYLOAD_BYTES + 56,
            &p.snapshot_sha256,
        )?;
        let floor = read_expected(&r.join("floor"), 64, &p.floor_sha256)?;
        let log = read_empty_expected(&r.join("append.log"), &p.empty_log_sha256)?;
        recover_checkpointed_runtime_record(&snap, &floor, &log).map_err(|_| "checkpoint refused")
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RotationPlan {
        format: String,
        source_runtime_config: PathBuf,
        source_runtime_config_sha256: String,
        expected_revision: u64,
        expected_sequence: u64,
        expected_digest: String,
        expected_local_public_key: String,
        publication: Mount,
        segments: Vec<Mount>,
        journal: Mount,
        max_steps: u16,
        steps_per_window: u16,
        window_seconds: u16,
        permit_finalize: bool,
        // Independent operator custody; not evidence of external process death.
        offline_rotation: bool,
    }

    fn snapshot(mount: &Mount) -> Result<NativeSnapshot, &'static str> {
        let (session, endpoint) = open_mount(mount)?;
        NativeSnapshot::new(session, &endpoint).map_err(|_| "rotation Rack refused")
    }

    fn rotate(mode: &str, path: &std::path::Path, pin: &str) -> Result<(), &'static str> {
        let raw = read_expected(path, MAX_CONFIG, pin)?;
        let plan: RotationPlan =
            serde_json::from_slice(&raw).map_err(|_| "rotation plan refused")?;
        if plan.format != "zh-native-segmented-rotation-v1"
            || !plan.offline_rotation
            || plan.expected_revision == 0
            || plan.expected_sequence == 0
            || plan.segments.is_empty()
            || plan.segments.len() > MAX_PAYLOAD_BYTES.div_ceil(SEGMENT_BYTES)
            || !(1..=4096).contains(&plan.max_steps)
            || !(1..=4).contains(&plan.steps_per_window)
            || !(61..=120).contains(&plan.window_seconds)
            || (mode == "rotate-finish" && !plan.permit_finalize)
        {
            return Err("rotation plan scope refused");
        }
        let config_raw = read_expected(
            &plan.source_runtime_config,
            MAX_CONFIG,
            &plan.source_runtime_config_sha256,
        )?;
        let (mut runtime, local_key) = open_runtime_store(
            &plan.source_runtime_config,
            &plan.source_runtime_config_sha256,
        )?;
        if local_key != hex32(&plan.expected_local_public_key)? {
            return Err("rotation local identity refused");
        }
        let record = runtime
            .get("runtime.snapshot")
            .map_err(|_| "rotation source refused")?
            .ok_or("rotation source record absent")?;
        if record.revision != plan.expected_revision
            || record.sequence != plan.expected_sequence
            || record.digest != hex32(&plan.expected_digest)?
            || record.payload.len().div_ceil(SEGMENT_BYTES) != plan.segments.len()
        {
            return Err("rotation current record pin refused");
        }
        let publication = snapshot(&plan.publication)?;
        let racks = plan
            .segments
            .iter()
            .map(snapshot)
            .collect::<Result<Vec<_>, _>>()?;
        let journal = snapshot(&plan.journal)?;
        let window = Duration::from_secs(u64::from(plan.window_seconds));
        // Source revalidation can consume the existing native quota. Wait
        // before beginning bounded staging. No authority or page limit raised.
        std::thread::sleep(window);
        let mut rotation = runtime
            .prepare_rotation(&publication, &racks, &journal)
            .map_err(|_| "rotation custody refused; no publication attempted")?;
        let (complete, ready) =
            drive(&mut rotation, plan.max_steps, plan.steps_per_window, window)?;
        if mode == "rotate-finish" && ready {
            // Exact owner input and source configuration must not change.
            if read_expected(path, MAX_CONFIG, pin)? != raw
                || read_expected(
                    &plan.source_runtime_config,
                    MAX_CONFIG,
                    &plan.source_runtime_config_sha256,
                )? != config_raw
            {
                return Err("rotation owner inputs changed");
            }
            std::thread::sleep(window);
            SegmentedRuntimeDurable::verify_empty_rotation_journal(&journal)
                .map_err(|_| "rotation journal no longer empty")?;
            let manifest = rotation
                .finish()
                .map_err(|_| "rotation publication refused; explicitly reconcile")?;
            SegmentedRuntimeDurable::verify_empty_rotation_journal(&journal)
                .map_err(|_| "rotation may be published; journal changed; do not activate")?;
            println!(
                "SEGMENTED_ROTATION_PUBLISHED revision={} sequence={} manifest_sha256={} racks={}; no runtime started",
                record.revision,
                record.sequence,
                hex(&manifest),
                racks.len()
            );
        } else {
            println!(
                "SEGMENTED_ROTATION_STAGED complete_racks={complete} ready={ready} head_not_published=true"
            );
        }
        // The old instance was closed locally by prepare_rotation. No claim
        // that a distinct previously running service was stopped or fenced.
        Ok(())
    }

    fn hex(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn drive(
        import: &mut SegmentedImport<'_>,
        max_steps: u16,
        steps_per_window: u16,
        window: Duration,
    ) -> Result<(usize, bool), &'static str> {
        let mut recent = VecDeque::<Instant>::new();
        let mut complete = 0;
        for _ in 0..max_steps {
            loop {
                let now = Instant::now();
                while recent
                    .front()
                    .is_some_and(|v| now.duration_since(*v) >= window)
                {
                    recent.pop_front();
                }
                if recent.len() < usize::from(steps_per_window) {
                    recent.push_back(now);
                    break;
                }
                let first = *recent.front().ok_or("segmented pace refused")?;
                std::thread::sleep(window.saturating_sub(now.duration_since(first)));
            }
            let progress = import.advance().map_err(|_| {
                if let Some(context) = import.failure_context() {
                    eprintln!("segmented refused: {context:?}");
                }
                "segmented staging refused; close and explicitly reconcile"
            })?;
            match progress {
                Progress::SegmentComplete => complete += 1,
                Progress::Ready => return Ok((complete, true)),
                _ => {}
            }
        }
        Ok((complete, false))
    }

    pub fn run() -> Result<(), &'static str> {
        let args = std::env::args_os().skip(1).collect::<Vec<_>>();
        if args.len() != 3 {
            return Err(
                "usage: zh-segmented-import stage|finish|verify|budget|rotate-stage|rotate-finish ABSOLUTE_PLAN SHA256",
            );
        }
        let mode = args[0].to_str().ok_or("invalid import mode")?;
        if !matches!(
            mode,
            "stage" | "finish" | "verify" | "budget" | "rotate-stage" | "rotate-finish"
        ) {
            return Err("invalid import mode");
        }
        let path = PathBuf::from(&args[1]);
        let pin = args[2].to_str().ok_or("invalid plan pin")?;
        if matches!(mode, "rotate-stage" | "rotate-finish") {
            return rotate(mode, &path, pin);
        }
        let raw = read_expected(&path, MAX_CONFIG, pin)?;
        let plan: Plan = serde_json::from_slice(&raw).map_err(|_| "segmented plan refused")?;
        if plan.format != "zh-native-segmented-import-v1"
            || plan.publisher.is_empty()
            || plan.enrollment_generation == 0
            || plan.expected_sequence == 0
            || plan.segments.is_empty()
            || plan.segments.len() > MAX_PAYLOAD_BYTES.div_ceil(SEGMENT_BYTES)
            || !(1..=4096).contains(&plan.max_steps)
            || !(1..=4).contains(&plan.steps_per_window)
            || !(61..=120).contains(&plan.window_seconds)
            || (mode == "finish" && !plan.permit_finalize)
            || (mode == "verify") != plan.manifest_pin.is_some()
        {
            return Err("segmented plan scope refused");
        }
        let record = checkpoint(&plan)?;
        let expected = PublisherBoundWitness {
            publisher: plan.publisher.clone(),
            generation: plan.enrollment_generation,
            sequence: plan.expected_sequence,
            digest: hex32(&plan.expected_digest)?,
        };
        if record.sequence != expected.sequence
            || record.digest != expected.digest
            || record.payload.len().div_ceil(SEGMENT_BYTES) != plan.segments.len()
        {
            return Err("segmented source or independently pinned witness refused");
        }
        if mode == "budget" {
            let budget = minimum_fresh_audit_budget(record.payload.len())
                .map_err(|_| "native audit budget input refused")?;
            println!(
                "SEGMENTED_AUDIT_BUDGET segments={} chunks={} minimum_stage_steps={} minimum_witness_reads={} minimum_audit_events={} minimum_fresh_ledgers={} requires_rollover={}; planning only, no runtime or native writes",
                budget.segments,
                budget.chunks,
                budget.minimum_stage_steps,
                budget.minimum_witness_reads,
                budget.minimum_audit_events,
                budget.minimum_fresh_ledgers,
                budget.minimum_fresh_ledgers > 1,
            );
            return Ok(());
        }
        let (session, pin_w) = open_mount(&plan.witness)?;
        let authority = NativeWitnessStore::new(
            session,
            &pin_w,
            expected.publisher.clone(),
            expected.generation,
        )
        .map_err(|_| "segmented authority scope refused")?;
        let (session, pin_p) = open_mount(&plan.publication)?;
        let publication = NativeSnapshot::new(session, &pin_p)
            .map_err(|_| "segmented publication scope refused")?;
        let racks = plan
            .segments
            .iter()
            .map(|m| {
                let (s, p) = open_mount(m)?;
                NativeSnapshot::new(s, &p).map_err(|_| "segmented Rack refused")
            })
            .collect::<Result<Vec<_>, _>>()?;
        if mode == "verify" {
            let manifest = hex32(plan.manifest_pin.as_deref().ok_or("manifest pin absent")?)?;
            let pace = ColdReadPace::new(40, plan.window_seconds)
                .map_err(|_| "segmented read pace refused")?;
            let recovered = recover(
                &authority,
                &publication,
                &racks,
                &expected,
                manifest,
                Some(pace),
            )
            .map_err(|_| "segmented recovery refused")?;
            if recovered != record {
                return Err("segmented checkpoint equality refused");
            }
            println!(
                "SEGMENTED_VERIFIED revision={} sequence={} racks={}; no runtime started",
                record.revision,
                record.sequence,
                racks.len()
            );
            return Ok(());
        }
        let mut import =
            SegmentedImport::begin(&authority, &publication, &racks, &record, expected)
                .map_err(|_| "segmented import scope refused")?;
        let window = Duration::from_secs(u64::from(plan.window_seconds));
        let (complete, ready) = drive(&mut import, plan.max_steps, plan.steps_per_window, window)?;
        let complete = if ready { racks.len() } else { complete };
        if mode == "finish" && ready {
            if read_expected(&path, MAX_CONFIG, pin)? != raw || checkpoint(&plan)? != record {
                return Err("segmented source changed before publication");
            }
            // After the last staging window, preserve the original authority quota.
            std::thread::sleep(window);
            let manifest = import
                .finish()
                .map_err(|_| "segmented publication refused; no automatic retry")?;
            let hex = hex(&manifest);
            println!(
                "SEGMENTED_PUBLISHED revision={} sequence={} manifest_sha256={} racks={}; no runtime started",
                record.revision,
                record.sequence,
                hex,
                racks.len()
            );
        } else {
            println!(
                "SEGMENTED_STAGED complete_racks={complete} ready={ready} head_not_published=true"
            );
        }
        Ok(())
    }
}
#[cfg(all(feature = "external-auth", feature = "native-durable"))]
fn main() {
    if let Err(message) = operator::run() {
        eprintln!("{message}");
        std::process::exit(1)
    }
}
#[cfg(not(all(feature = "external-auth", feature = "native-durable")))]
fn main() {
    eprintln!("segmented import requires explicit canonical native features");
    std::process::exit(2)
}
