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
    ship["observation_master"] = json!("fixture-master");
    ship["commercial"] = commercial.clone();
    ship["radio"] = radio;
    ship["vault"] = vault;
    let ids = json!({"host_identity":vec![9u8;32],"generation":1,"ship":"fixture-ship",
        "master":"fixture-master","resource":"fixture-resource","connector":"fixture-connector",
        "platform":"fixture-platform"});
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
