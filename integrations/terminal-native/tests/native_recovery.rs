//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Disposable real canonical GRID engine; never point this at installed state.
use libssdb::client::{decode_scalars, Endpoint, Error, Outcome, Scalar, ScalarRef, Session};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use zh_terminal_native::{
    open, open_ordinary_recovery, Current, Digest32, OrdinaryRecoveryWitness, Refusal, StorePin,
    TableGeneration,
};

struct Lab {
    root: PathBuf,
    process: Option<Child>,
}
impl Drop for Lab {
    fn drop(&mut self) {
        if let Some(mut c) = self.process.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}
fn run(bin: &Path, args: &[&str]) {
    let result = Command::new(bin).args(args).output().expect("lab CLI");
    assert!(
        result.status.success(),
        "disposable GRID CLI failed: {}",
        result.status
    );
}
fn start(lab: &mut Lab, bin: &Path, db: &Path) {
    let log = fs::File::create(lab.root.join("engine.log")).unwrap();
    lab.process = Some(
        Command::new(bin)
            .args(["serve", db.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            lab.process.as_mut().unwrap().try_wait().unwrap().is_none(),
            "lab engine exited"
        );
        if ["ship", "admin", "commercial", "radio"]
            .iter()
            .all(|name| UnixStream::connect(db.join("apps").join(name).join("nsoe.sock")).is_ok())
        {
            break;
        }
        assert!(Instant::now() < deadline, "lab sockets unavailable");
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn put(path: &Path, b: &[u8]) -> Digest32 {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(b)
        .unwrap();
    Sha256::digest(b).into()
}
fn mount(path: &Path) -> (Value, StorePin) {
    let ep = Endpoint::read(path).unwrap();
    let identity = json!({"building":ep.building,"flat":ep.flat,"principal":ep.principal,
        "epoch":ep.epoch,"policy_epoch":ep.policy_epoch});
    let value = json!({"connection":path,"route":{"identity":identity}});
    let pin = StorePin {
        descriptor: Sha256::digest(fs::read(path).unwrap()).into(),
        route_identity: identity,
        epoch: ep.epoch,
        policy_epoch: ep.policy_epoch,
    };
    (value, pin)
}
fn stamp(session: &Session, next: &mut impl FnMut() -> [u8; 16]) -> Vec<TableGeneration> {
    session
        .endpoint()
        .tables
        .iter()
        .map(|t| {
            let bound = session.bind(&t.name).unwrap();
            let s = bound.projection_snapshot(next()).unwrap();
            TableGeneration {
                name: t.name.clone(),
                generation: s.generation(),
                schema_revision: s.schema_revision(),
            }
        })
        .collect()
}

#[test]
#[ignore = "requires exact qualified canonical GRID CLI in isolated lab"]
fn ordinary_generation_recovery_after_sigkill() {
    recovery_case(false, false, None);
}
#[test]
#[ignore = "requires exact canonical GRID and actual native Terminal host binaries"]
fn native_host_preflight_after_sigkill() {
    recovery_case(true, false, None);
}
#[test]
#[ignore = "requires isolated canonical engine"]
fn migration_only() {
    recovery_case(false, true, None);
}
#[test]
#[ignore = "requires disposable native GRID"]
fn replica_report() {
    recovery_case(false, false, Some(false));
}
#[test]
#[ignore = "requires disposable native GRID and independently built host"]
fn replica_host_report() {
    recovery_case(false, false, Some(true));
}

fn reports(
    host: &Path,
    root: &Path,
    current: &Current,
    connections: &zh_terminal_native::Connections,
    next: &mut impl FnMut() -> [u8; 16],
    with_host: bool,
) {
    use zh_terminal_native::migration::report::Audit;
    let legacy = root.join("legacy");
    fs::DirBuilder::new().mode(0o700).create(&legacy).unwrap();
    for name in ["ids.json", "host-identity"] {
        put(&legacy.join(name), &fs::read(host.join(name)).unwrap());
    }
    let mut pins = Vec::new();
    let mut ship_fixture = None;
    for (lane, session) in [
        ("ship", &connections.ship),
        ("admin", &connections.admin),
        ("commercial", &connections.commercial),
        ("radio", &connections.radio),
    ] {
        let endpoint = session.endpoint();
        let table = &endpoint.tables[0];
        let dir = legacy.join(format!("db-{lane}")).join("apps").join(lane);
        let tables = dir.join("tables");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&tables)
            .unwrap();
        let connection=put(&dir.join("connection"),&serde_json::to_vec(&json!({"format":"ZH-LOCAL-SSDB-1","profile":"private","data_dir":dir,
            "tables":[{"name":table.name,"id":table.id,"columns":table.columns,"revision":table.revision}]})).unwrap());
        let a = session
            .insert(
                next(),
                7,
                &[ScalarRef::Text("secret-fixture-A"), ScalarRef::Integer(71)],
            )
            .unwrap();
        let b = session
            .insert(
                next(),
                11,
                &[ScalarRef::Text("secret-fixture-B"), ScalarRef::Integer(88)],
            )
            .unwrap();
        let path = tables.join(format!("{}.json", table.name));
        let data = format!(
            r#"{{"rows":{{"7":{{"version":{a},"values":[{{"Text":"secret-fixture-A"}},{{"Integer":71}}]}},"11":{{"version":{b},"values":[{{"Text":"secret-fixture-B"}},{{"Integer":88}}]}}}}}}"#
        );
        let digest = put(&path, data.as_bytes());
        pins.push(json!({"lane":lane,"table":table.name,"connection":connection,"data":digest}));
        if lane == "ship" {
            ship_fixture = Some((path, data, a));
        }
    }
    let ordinary = OrdinaryRecoveryWitness {
        enrollment_generation: 1,
        ship: stamp(&connections.ship, next),
        admin: stamp(&connections.admin, next),
        commercial: stamp(&connections.commercial, next),
        radio: stamp(&connections.radio, next),
    };
    let live = open_ordinary_recovery(host, current, &ordinary, &mut *next).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut spec = json!({"source":legacy,"issued":now,"expires":now+300,"tables":pins});
    let keys = json!({"device":put(&host.join("device.seed"),&[11;32]),"issuer":put(&host.join("issuer.seed"),&[12;32]),
    "dispatch":put(&host.join("dispatch.seed"),&[13;32]),"admin":put(&host.join("admin.seed"),&[14;32])});
    let invoke = |spec: &Value, ok: bool| {
        if !with_host {
            return;
        }
        let bin = PathBuf::from(std::env::var_os("ARCUM_NATIVE_HOST_BIN").unwrap());
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
            std::env::var("ARCUM_NATIVE_HOST_SHA256").unwrap()
        );
        let plan = json!({"format":"zh-terminal-native-recovery-v1","current":current,"ordinary":ordinary,"keys":keys,"migration":spec});
        let path = host.join(format!("replica-{ok}.json"));
        let hash = put(&path, &serde_json::to_vec(&plan).unwrap());
        let sha: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        let output = Command::new(bin)
            .env("ZH_T4_STORE_MODE", "native-preflight")
            .env("ZH_T4_STATE", host)
            .env("ZH_T4_NATIVE_RECOVERY_CONFIG", path)
            .env("ZH_T4_NATIVE_RECOVERY_SHA256", sha)
            .output()
            .unwrap();
        assert_eq!(output.status.success(), ok);
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["activation_authorized"], false);
        assert_eq!(value["ordinary"]["all_exact"], ok);
        assert!(!value.to_string().contains("secret-fixture"));
    };
    let audit: Audit = serde_json::from_value(spec.clone()).unwrap();
    let exact = audit
        .inspect(host, current, &ordinary, &live, &mut *next)
        .unwrap();
    assert!(exact.all_exact);
    assert!(exact.all_content_exact);
    let digest_report = serde_json::to_value(&exact).unwrap();
    for table in digest_report["tables"].as_array().unwrap() {
        assert_eq!(table["content_comparison"], "exact");
        assert_eq!(table["source_content"], table["destination_content"]);
        assert_eq!(table["source_content"]["row_count"], 2);
        assert_eq!(table["source_content"]["sha256"].as_str().unwrap().len(), 64);
    }
    assert!(!digest_report.to_string().contains("secret-fixture"));
    invoke(&spec, true);
    let (path, original, version) = ship_fixture.unwrap();
    let ep = live.ship.endpoint();
    let link=format!(r#"{{"Reference":{{"building":{:?},"flat":{:?},"epoch":{},"table":{},"row":7,"version":{version}}}}}"#,ep.building,ep.flat,ep.epoch,ep.tables[0].id).replace(' ',"");
    let data = original.replace(r#"{"Integer":88}"#, &link);
    fs::write(&path, data.as_bytes()).unwrap();
    assert!(audit
        .inspect(host, current, &ordinary, &live, &mut *next)
        .is_err());
    let pin: Digest32 = Sha256::digest(data.as_bytes()).into();
    spec["tables"][0]["data"] = json!(pin);
    let mixed: Audit = serde_json::from_value(spec.clone()).unwrap();
    let result = serde_json::to_value(
        mixed
            .inspect(host, current, &ordinary, &live, &mut *next)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(result["all_exact"], false);
    assert_eq!(result["all_content_exact"], false);
    assert_eq!(result["tables"][0]["content_comparison"], "content_mismatch");
    assert_eq!(result["tables"][0]["reference_count"], 1);
    assert_eq!(
        result["tables"][0]["comparison"],
        "reference_or_comparison_refused"
    );
    assert!(!result.to_string().contains("secret-fixture"));
    invoke(&spec, false);
    spec["expires"] = json!(now);
    assert!(serde_json::from_value::<Audit>(spec)
        .unwrap()
        .check_time()
        .is_err());
    assert_eq!(fs::read(path).unwrap(), data.as_bytes());
    assert_eq!(stamp(&live.ship, next), ordinary.ship);
}

fn probe_cli(
    host: &Path,
    name: &str,
    mounts: &Value,
    witness: &Value,
    expected: bool,
) -> Option<Value> {
    let mounts_path = host.join(format!("probe-{name}-mounts.json"));
    let witness_path = host.join(format!("probe-{name}-witness.json"));
    let mounts_pin = put(&mounts_path, &serde_json::to_vec(mounts).unwrap());
    let witness_pin = put(&witness_path, &serde_json::to_vec(witness).unwrap());
    let hex = |pin: Digest32| -> String { pin.iter().map(|b| format!("{b:02x}")).collect() };
    let result = Command::new(env!("CARGO_BIN_EXE_probe_ordinary_recovery"))
        .arg(&mounts_path)
        .arg(hex(mounts_pin))
        .arg(&witness_path)
        .arg(hex(witness_pin))
        .output()
        .unwrap();
    assert_eq!(result.status.success(), expected, "probe case {name}");
    if expected {
        Some(serde_json::from_slice(&result.stdout).unwrap())
    } else {
        assert!(result.stdout.is_empty());
        None
    }
}

fn recovery_case(native_host: bool, migration: bool, report: Option<bool>) {
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified lab CLI"));
    let expected = std::env::var("ARCUM_SSDB_SHA256").expect("qualified lab binary digest");
    let actual = Sha256::digest(fs::read(&bin).unwrap());
    assert_eq!(format!("{actual:x}"), expected);
    let root = std::env::temp_dir().join(format!("zhr-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let mut lab = Lab {
        root: root.clone(),
        process: None,
    };
    let db = root.join("db");
    let host = root.join("host");
    fs::DirBuilder::new().mode(0o700).create(&host).unwrap();
    run(&bin, &["init", db.to_str().unwrap()]);
    for (name, profile) in [
        ("ship", "private"),
        ("admin", "private"),
        ("commercial", "private"),
        ("radio", "private"),
        ("vault", "vault"),
    ] {
        run(
            &bin,
            &[
                "enroll",
                db.to_str().unwrap(),
                name,
                profile,
                "wake_maximum=100",
                "records=64",
            ],
        );
    }
    let conn = |name: &str| db.join("apps").join(name).join("connection");
    let (mut ship, ship_pin) = mount(&conn("ship"));
    let (admin, admin_pin) = mount(&conn("admin"));
    let (commercial, commercial_pin) = mount(&conn("commercial"));
    let (radio, radio_pin) = mount(&conn("radio"));
    let (mut vault, vault_pin) = mount(&conn("vault"));
    vault["key_path"] = json!(host.join("vault.key"));
    let uid = |n: u64| format!("00000000-0000-4000-8000-{n:012x}");
    ship["observation_master"] = json!(uid(2));
    ship["commercial"] = commercial.clone();
    ship["radio"] = radio;
    ship["vault"] = vault;
    let ids = json!({"host_identity":vec![9u8;32],"generation":1,"ship":uid(1),
        "master":uid(2),"membership":uid(3),"visibility_grant":uid(4),"reason":uid(5),
        "resource":uid(6),"resource_revision":1,"connector":uid(7),"issuer":uid(8),
        "files_read_tool":uid(9),"files_write_tool":uid(10),"terminal_tool":uid(11),
        "files_read_grant":uid(12),"files_write_grant":uid(13),"terminal_grant":uid(14),
        "platform":uid(15),"operator":uid(16),"admin_grant":uid(17)});
    put(&host.join("host-identity"), &[9; 32]);
    let mut current = Current {
        generation: 1,
        ids: put(&host.join("ids.json"), &serde_json::to_vec(&ids).unwrap()),
        bridge: put(
            &host.join("bridge.json"),
            &serde_json::to_vec(&ship).unwrap(),
        ),
        admin: put(
            &host.join("admin.json"),
            &serde_json::to_vec(&json!({"authority":admin,"sources":[commercial]})).unwrap(),
        ),
        vault_key: put(&host.join("vault.key"), &[7; 32]),
        ship_store: ship_pin,
        admin_store: admin_pin,
        commercial_store: commercial_pin,
        vault_store: vault_pin,
        radio_store: radio_pin,
    };
    let mut counter = 0u64;
    let mut next = || {
        counter += 1;
        let mut id = [0; 16];
        id[..8].copy_from_slice(b"zhr-lab1");
        id[8..].copy_from_slice(&counter.to_be_bytes());
        id
    };
    start(&mut lab, &bin, &db);
    let connections = open(&host, &current).unwrap();
    if let Some(with_host) = report {
        reports(&host, &root, &current, &connections, &mut next, with_host);
        return;
    }
    if migration {
        use zh_terminal_native::migration::{stage_table, Failure, Lane, Transfer};
        let witness = OrdinaryRecoveryWitness {
            enrollment_generation: 1,
            ship: stamp(&connections.ship, &mut next),
            admin: stamp(&connections.admin, &mut next),
            commercial: stamp(&connections.commercial, &mut next),
            radio: stamp(&connections.radio, &mut next),
        };
        let binding = &connections.ship.endpoint().tables[0];
        let name = &binding.name;
        assert_eq!(binding.columns, 2);
        let legacy = root.join("legacy");
        let dir = legacy.join("db-ship/apps/ship");
        let tables = dir.join("tables");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&tables)
            .unwrap();
        for file in ["ids.json", "host-identity"] {
            put(&legacy.join(file), &fs::read(host.join(file)).unwrap());
        }
        let source_connection = put(
            &dir.join("connection"),
            &serde_json::to_vec(&json!({
                "format":"ZH-LOCAL-SSDB-1","profile":"private","data_dir":dir,
                "tables":[{"id":1,"name":name,"columns":2,"revision":1}]
            }))
            .unwrap(),
        );
        let expected_version = witness.ship[0].generation + 1;
        let data=br#"{"rows":{"9":{"version":1,"values":[{"Text":"synthetic"},{"Integer":75}]},"17":{"version":1,"values":[{"Text":"second"},{"Integer":11}]}}}"#;
        let path = tables.join(format!("{name}.json"));
        let source_table = put(&path, data);
        let plan = Transfer {
            source: &legacy,
            destination: &host,
            current: &current,
            witness: &witness,
            lane: Lane::Ship,
            table: name,
            source_connection,
            source_table,
        };
        assert_eq!(
            stage_table(&plan, |_| true, &mut next),
            Err(Failure::Unsupported)
        );
        let data = std::str::from_utf8(data).unwrap().replace(
            r#""version":1"#,
            &format!(r#""version":{expected_version}"#),
        );
        fs::write(&path, data.as_bytes()).unwrap();
        let plan = Transfer {
            source_table: Sha256::digest(data.as_bytes()).into(),
            ..plan
        };
        let mut checks = 0;
        assert_eq!(
            stage_table(
                &plan,
                |_| {
                    checks += 1;
                    checks == 1
                },
                &mut next
            ),
            Err(Failure::Refused)
        );
        assert_eq!(checks, 2);
        let generation = stage_table(&plan, |_| true, &mut next).unwrap();
        assert_eq!(generation, witness.ship[0].generation + 1);
        assert_eq!(
            stage_table(&plan, |_| true, &mut next),
            Err(Failure::Refused)
        );
        let fresh = connections.ship.bind(name).unwrap();
        for (key, label, number) in [(9, "synthetic", 75), (17, "second", 11)] {
            let Outcome::Data { version, bytes } = fresh.read(next(), key, &[0, 1]).unwrap() else {
                panic!("missing migrated record")
            };
            assert_eq!(version, expected_version);
            assert_eq!(
                decode_scalars(&bytes).unwrap(),
                vec![Scalar::Text(label.into()), Scalar::Integer(number)]
            );
        }
        assert!(matches!(
            connections.vault.projection_snapshot(next()),
            Err(Error::Profile)
        ));
        use zh_terminal_native::migration::reconcile_table;
        let later = fresh
            .insert(
                next(),
                25,
                &[ScalarRef::Text("later"), ScalarRef::Integer(22)],
            )
            .unwrap();
        assert!(later > generation);
        assert_eq!(
            reconcile_table(&plan, |_| true, &mut next),
            Err(Failure::Refused)
        );
        let witnessed = OrdinaryRecoveryWitness {
            ship: stamp(&connections.ship, &mut next),
            ..witness.clone()
        };
        let refreshed = Transfer {
            witness: &witnessed,
            ..plan
        };
        // An omitted target row cannot be a complete recovery proof.
        assert_eq!(
            reconcile_table(&refreshed, |_| true, &mut next),
            Err(Failure::Refused)
        );
        let mut all = data.strip_suffix("}}").unwrap().to_owned();
        all.push_str(&format!(
            r#","25":{{"version":{later},"values":[{{"Text":"later"}},{{"Integer":22}}]}}}}}}"#
        ));
        fs::write(&path, all.as_bytes()).unwrap();
        let history = Transfer {
            source_table: Sha256::digest(all.as_bytes()).into(),
            ..refreshed
        };
        assert_eq!(
            stage_table(&history, |_| true, &mut next),
            Err(Failure::Unsupported)
        );
        assert_eq!(reconcile_table(&history, |_| true, &mut next), Ok(later));
        let mut approvals = 0;
        assert_eq!(
            reconcile_table(
                &history,
                |_| {
                    approvals += 1;
                    approvals < 3
                },
                &mut next
            ),
            Err(Failure::Refused)
        );
        assert_eq!(approvals, 3);
        let stale = all.replace(
            &format!(r#""version":{later}"#),
            &format!(r#""version":{generation}"#),
        );
        fs::write(&path, stale.as_bytes()).unwrap();
        let stale_plan = Transfer {
            source_table: Sha256::digest(stale.as_bytes()).into(),
            ..history
        };
        assert_eq!(
            reconcile_table(&stale_plan, |_| true, &mut next),
            Err(Failure::Refused)
        );
        assert_eq!(
            fresh.projection_snapshot(next()).unwrap().generation(),
            later
        );
        return;
    }
    for (session, label) in [
        (&connections.ship, "fixture-ship"),
        (&connections.admin, "fixture-admin"),
        (&connections.commercial, "fixture-commercial"),
        (&connections.radio, "fixture-radio"),
    ] {
        session
            .insert(next(), 1, &[ScalarRef::Text(label), ScalarRef::Integer(1)])
            .unwrap();
    }
    // Independently retain the acknowledged generations outside the DB.
    let witness = OrdinaryRecoveryWitness {
        enrollment_generation: 1,
        ship: stamp(&connections.ship, &mut next),
        admin: stamp(&connections.admin, &mut next),
        commercial: stamp(&connections.commercial, &mut next),
        radio: stamp(&connections.radio, &mut next),
    };
    assert!(matches!(
        connections.vault.projection_snapshot(next()),
        Err(Error::Profile)
    ));
    drop(connections);
    // Actual SIGKILL of only the process spawned by this fixture.
    let mut child = lab.process.take().unwrap();
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    start(&mut lab, &bin, &db);
    let recovered = open_ordinary_recovery(&host, &current, &witness, &mut next).unwrap();
    for (session, label) in [
        (&recovered.ship, "fixture-ship"),
        (&recovered.admin, "fixture-admin"),
        (&recovered.commercial, "fixture-commercial"),
        (&recovered.radio, "fixture-radio"),
    ] {
        let Outcome::Data { bytes, .. } = session.read(next(), 1, &[0, 1]).unwrap() else {
            panic!("missing recovered record")
        };
        assert_eq!(
            decode_scalars(&bytes).unwrap(),
            [Scalar::Text(label.into()), Scalar::Integer(1)]
        );
    }
    // Actual read-only probe CLI against enrolled and restarted ordinary routes.
    // This fixture retains the independent witness from before SIGKILL; the
    // probe is not allowed to derive trusted generations from restored state.
    let probe_mounts = json!({
        "ship":{"connection":conn("ship"),"pin":&current.ship_store},
        "admin":{"connection":conn("admin"),"pin":&current.admin_store},
        "commercial":{"connection":conn("commercial"),"pin":&current.commercial_store},
        "radio":{"connection":conn("radio"),"pin":&current.radio_store},
    });
    let probe_witness = serde_json::to_value(&witness).unwrap();
    let checked = probe_cli(&host, "current", &probe_mounts, &probe_witness, true).unwrap();
    assert_eq!(checked["mounts"], probe_mounts);
    assert_eq!(checked["ordinary"], probe_witness);
    assert_eq!(checked["serving_authorized"], false);
    assert_eq!(checked["vault_session_opened"], false);
    for (lane, session) in [
        ("ship", &recovered.ship),
        ("admin", &recovered.admin),
        ("commercial", &recovered.commercial),
        ("radio", &recovered.radio),
    ] {
        let mut contracts: Vec<_> = session
            .endpoint()
            .tables
            .iter()
            .map(|t| json!({"name":t.name,"id":t.id,"columns":t.columns,"revision":t.revision}))
            .collect();
        contracts.sort_by_key(|v| v["id"].as_u64().unwrap());
        assert_eq!(checked["tables"][lane], json!(contracts));
    }
    let mut crossed = probe_mounts.clone();
    crossed["ship"] = crossed["admin"].clone();
    probe_cli(&host, "crossed", &crossed, &probe_witness, false);
    let mut wrong_scope = probe_mounts.clone();
    wrong_scope["ship"]["pin"]["route_identity"]["principal"] = json!(vec![0u8; 16]);
    probe_cli(&host, "wrong-scope", &wrong_scope, &probe_witness, false);
    let mut wrong_schema = probe_witness.clone();
    wrong_schema["ship"][0]["schema_revision"] = json!(999);
    probe_cli(&host, "wrong-schema", &probe_mounts, &wrong_schema, false);
    let mut vault = probe_mounts.clone();
    vault["vault"] = json!({"connection":conn("vault"),"pin":&current.vault_store});
    probe_cli(&host, "vault-input", &vault, &probe_witness, false);
    let mut host_case = None;
    if native_host {
        let native_bin = PathBuf::from(
            std::env::var_os("ARCUM_NATIVE_HOST_BIN").expect("qualified native host"),
        );
        assert_eq!(
            format!("{:x}", Sha256::digest(fs::read(&native_bin).unwrap())),
            std::env::var("ARCUM_NATIVE_HOST_SHA256").unwrap()
        );
        let keys = json!({"device":put(&host.join("device.seed"),&[11;32]),
          "issuer":put(&host.join("issuer.seed"),&[12;32]),"dispatch":put(&host.join("dispatch.seed"),&[13;32]),
          "admin":put(&host.join("admin.seed"),&[14;32])});
        let plan_path = host.join("native-recovery-plan.json");
        let plan = json!({"format":"zh-terminal-native-recovery-v1","current":&current,"ordinary":&witness,"keys":keys});
        let pin = put(&plan_path, &serde_json::to_vec(&plan).unwrap());
        let digest: String = pin.iter().map(|b| format!("{b:02x}")).collect();
        let workspace = host.join("no-workspace-created");
        let run_host = |mode: &str, sha: &str| {
            Command::new(&native_bin)
                .env("ZH_T4_STORE_MODE", mode)
                .env("ZH_T4_STATE", &host)
                .env("ZH_T4_NATIVE_RECOVERY_CONFIG", &plan_path)
                .env("ZH_T4_NATIVE_RECOVERY_SHA256", sha)
                .env("ZH_T4_WORKSPACE", &workspace)
                .env_remove("ZH_T4_RUNTIME_PUBLIC_KEY_HEX")
                .output()
                .unwrap()
        };
        let output = run_host("native-preflight", &digest);
        assert!(
            output.status.success(),
            "actual native preflight refused: {}",
            output.status
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains(
            "ordinary recovery verified, critical authority still gated; no listener opened"
        ));
        assert!(!workspace.exists());
        let bad = run_host("native-preflight", &"0".repeat(64));
        assert!(!bad.status.success());
        let critical = run_host("native", &digest);
        assert!(!critical.status.success());
        assert!(String::from_utf8_lossy(&critical.stderr)
            .contains("critical Vault authority not qualified; no listener opened"));
        assert!(!workspace.exists());
        host_case = Some((native_bin, plan_path, digest, workspace));
    }
    assert!(matches!(
        open_ordinary_recovery(&host, &current, &witness, || [0; 16]),
        Err(Refusal::Recovery)
    ));
    let Outcome::Data { version, .. } = recovered.ship.read(next(), 1, &[0, 1]).unwrap() else {
        panic!("missing ship record")
    };
    recovered
        .ship
        .update(
            next(),
            1,
            version,
            &[ScalarRef::Text("fixture-ship"), ScalarRef::Integer(2)],
        )
        .unwrap();
    assert!(matches!(
        open_ordinary_recovery(&host, &current, &witness, &mut next),
        Err(Refusal::Recovery)
    ));
    probe_cli(
        &host,
        "stale-generation",
        &probe_mounts,
        &probe_witness,
        false,
    );
    if let Some((native_bin, plan_path, digest, workspace)) = host_case {
        let output = Command::new(native_bin)
            .env("ZH_T4_STORE_MODE", "native-preflight")
            .env("ZH_T4_STATE", &host)
            .env("ZH_T4_NATIVE_RECOVERY_CONFIG", plan_path)
            .env("ZH_T4_NATIVE_RECOVERY_SHA256", digest)
            .env("ZH_T4_WORKSPACE", &workspace)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!workspace.exists());
        println!("TERMINAL-NATIVE-HOST-PREFLIGHT-PASS actual binary ordinary recovery after SIGKILL, stale and critical authority refused, no local provisioning or listener");
    }
    // A wrong identity cannot be accepted even when the manifest and its
    // independently supplied file hash agree on that wrong route.
    current.ship_store.route_identity["principal"] = json!(vec![0u8; 16]);
    ship["route"]["identity"] = current.ship_store.route_identity.clone();
    fs::remove_file(host.join("bridge.json")).unwrap();
    current.bridge = put(
        &host.join("bridge.json"),
        &serde_json::to_vec(&ship).unwrap(),
    );
    assert!(matches!(open(&host, &current), Err(Refusal::Route)));
    println!("ORDINARY-SIGKILL-RECOVERY-PASS four exact records, stale witness and wrong route refused; Vault ordinary path denied");
}
