//! Owner-pinned offline segmented GRID import and independent verification.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! No service start, enrollment, signing, private-key publication or activation.
#[cfg(all(feature = "external-auth", feature = "native-durable"))]
mod operator {
    use libssdb::client::{Endpoint, Session};
    use serde::Deserialize;
    use std::{
        collections::VecDeque,
        fs::{self, File, Metadata},
        io::Read,
        os::unix::fs::MetadataExt,
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    use zero_horizon_amf_upstream::native_snapshot::{
        ColdReadPace, NativeSnapshot, NativeWitnessStore,
        segmented::{Progress, SEGMENT_BYTES, SegmentedImport, recover},
    };
    use zh_platform::durable::{
        MAX_PAYLOAD_BYTES, PublisherBoundWitness, recover_checkpointed_runtime_record,
    };
    const MAX_CONFIG: usize = 16 * 1024;
    const MAX_CONNECTION: u64 = 64 * 1024;

    fn same_file(a: &Metadata, b: &Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
            && a.uid() == b.uid()
            && a.mode() == b.mode()
            && a.nlink() == b.nlink()
    }

    struct PrivateFile {
        file: File,
        path: PathBuf,
        initial: Metadata,
    }
    impl PrivateFile {
        fn open(path: &Path, max: u64) -> Result<Self, &'static str> {
            Self::open_with_empty(path, max, false)
        }
        fn open_with_empty(path: &Path, max: u64, allow_empty: bool) -> Result<Self, &'static str> {
            let uid = rustix::process::geteuid().as_raw();
            if !path.is_absolute() || fs::canonicalize(path).ok().as_deref() != Some(path) {
                return Err("trusted provisioning path denied");
            }
            let parent = path.parent().ok_or("trusted provisioning path denied")?;
            let scope = fs::symlink_metadata(parent)
                .map_err(|_| "trusted provisioning directory unavailable")?;
            if !scope.is_dir() || scope.uid() != uid || scope.mode() & 0o7777 != 0o700 {
                return Err("trusted provisioning requires an owner-private directory");
            }
            let fd = rustix::fs::open(
                path,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| "trusted provisioning file unavailable")?;
            let file = File::from(fd);
            let initial = file
                .metadata()
                .map_err(|_| "trusted provisioning metadata unavailable")?;
            if !initial.is_file()
                || initial.uid() != uid
                || initial.mode() & 0o7777 != 0o600
                || initial.nlink() != 1
                || (!allow_empty && initial.len() == 0)
                || initial.len() > max
            {
                return Err("trusted provisioning file identity or size denied");
            }
            let held = Self {
                file,
                path: path.to_owned(),
                initial,
            };
            if !held.unchanged() {
                return Err("trusted provisioning file changed");
            }
            Ok(held)
        }
        fn unchanged(&self) -> bool {
            self.file
                .metadata()
                .ok()
                .zip(fs::symlink_metadata(&self.path).ok())
                .is_some_and(|(held, named)| {
                    same_file(&self.initial, &held) && same_file(&held, &named)
                })
        }
        fn read(mut self, max: usize) -> Result<Vec<u8>, &'static str> {
            let mut raw = Vec::new();
            (&mut self.file)
                .take(max as u64 + 1)
                .read_to_end(&mut raw)
                .map_err(|_| "trusted provisioning read failed")?;
            if raw.len() > max || raw.len() as u64 != self.initial.len() || !self.unchanged() {
                return Err("trusted provisioning file changed or oversized");
            }
            Ok(raw)
        }
    }

    fn read_expected(path: &Path, max: usize, digest: &str) -> Result<Vec<u8>, &'static str> {
        let raw = PrivateFile::open(path, max as u64)?.read(max)?;
        if digest.len() != 64 || amf_contracts::sha256_digest(&raw) != digest {
            return Err("owner input digest mismatch");
        }
        Ok(raw)
    }
    fn hex32(s: &str) -> Result<[u8; 32], &'static str> {
        if s.len() != 64
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid pinned digest");
        }
        let mut result = [0; 32];
        for (i, b) in result.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| "invalid pinned digest")?;
        }
        Ok(result)
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Mount {
        connection_file: PathBuf,
        connection_sha256: String,
        table: String,
    }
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
    fn open_mount(m: &Mount) -> Result<(Session, Endpoint), &'static str> {
        let raw = read_expected(
            &m.connection_file,
            MAX_CONNECTION as usize,
            &m.connection_sha256,
        )?;
        let ep = Endpoint::read(&m.connection_file).map_err(|_| "segmented descriptor refused")?;
        let key = PrivateFile::open(&ep.key, 32)?;
        if key.initial.len() != 32 {
            return Err("segmented key refused");
        }
        let session = Session::open(&m.connection_file).map_err(|_| "segmented session refused")?;
        if session.endpoint() != &ep
            || !key.unchanged()
            || read_expected(
                &m.connection_file,
                MAX_CONNECTION as usize,
                &m.connection_sha256,
            )? != raw
        {
            return Err("segmented descriptor or key changed");
        }
        let bound = session
            .bind(&m.table)
            .map_err(|_| "segmented table refused")?;
        let pinned = bound.endpoint().clone();
        Ok((bound, pinned))
    }
    fn checkpoint(p: &Plan) -> Result<zh_platform::durable::DurableRecord, &'static str> {
        let r = &p.source_backup_directory;
        let snap = read_expected(
            &r.join("snapshot"),
            MAX_PAYLOAD_BYTES + 56,
            &p.snapshot_sha256,
        )?;
        let floor = read_expected(&r.join("floor"), 64, &p.floor_sha256)?;
        let log = PrivateFile::open_with_empty(&r.join("append.log"), 0, true)?.read(0)?;
        if amf_contracts::sha256_digest(&log) != p.empty_log_sha256 {
            return Err("checkpoint log pin refused");
        }
        recover_checkpointed_runtime_record(&snap, &floor, &log).map_err(|_| "checkpoint refused")
    }
    pub fn run() -> Result<(), &'static str> {
        let args = std::env::args_os().skip(1).collect::<Vec<_>>();
        if args.len() != 3 {
            return Err("usage: zh-segmented-import stage|finish|verify ABSOLUTE_PLAN SHA256");
        }
        let mode = args[0].to_str().ok_or("invalid import mode")?;
        if !matches!(mode, "stage" | "finish" | "verify") {
            return Err("invalid import mode");
        }
        let path = PathBuf::from(&args[1]);
        let pin = args[2].to_str().ok_or("invalid plan pin")?;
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
        let mut recent = VecDeque::<Instant>::new();
        let window = Duration::from_secs(u64::from(plan.window_seconds));
        let mut complete = 0usize;
        let mut ready = false;
        for _ in 0..plan.max_steps {
            loop {
                let now = Instant::now();
                while recent
                    .front()
                    .is_some_and(|v| now.duration_since(*v) >= window)
                {
                    recent.pop_front();
                }
                if recent.len() < usize::from(plan.steps_per_window) {
                    recent.push_back(now);
                    break;
                }
                let first = *recent.front().ok_or("segmented pace refused")?;
                std::thread::sleep(window.saturating_sub(now.duration_since(first)));
            }
            match import
                .advance()
                .map_err(|_| "segmented import refused; close and explicitly reconcile")?
            {
                Progress::SegmentComplete => complete += 1,
                Progress::Ready => {
                    ready = true;
                    complete = racks.len();
                    break;
                }
                _ => {}
            }
        }
        if mode == "finish" && ready {
            if read_expected(&path, MAX_CONFIG, pin)? != raw || checkpoint(&plan)? != record {
                return Err("segmented source changed before publication");
            }
            // After the last staging window, preserve the original authority quota.
            std::thread::sleep(window);
            let manifest = import
                .finish()
                .map_err(|_| "segmented publication refused; no automatic retry")?;
            let hex = manifest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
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
