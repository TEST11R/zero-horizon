//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use ed25519_dalek::{Signer, SigningKey};
use libssdb::client::Profile;
use sha2::{Digest,Sha256};
use ssdb_authority::rack_policy::{RackPolicyStore, RegistryReleaseFence};
use ssdb_authority::{
    FileWitness, PermitIssuer, PermitVerifier, RegistryCustody, ReplayLedger, WitnessSigner,
};
use ssdb_reception::deploy::{self, LegacyRouteRegistration, ResourcePolicy};
use ssdb_storage::{
    Identity, RackKey, Scope, TableTransaction, Value,
};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    num::NonZeroU64,
    path::Path,
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn cli(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_ssdb"))
        .args(args)
        .output()
        .unwrap()
}
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        write!(&mut out, "{b:02x}").unwrap();
    }
    out
}
fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    let mut out = [0; 32];
    for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    out
}
fn private_seed_file(path: &Path, seed: &[u8]) {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(seed).unwrap();
}
fn bytes<const N: usize>(p: &Path) -> [u8; N] {
    fs::read(p).unwrap().try_into().unwrap()
}

fn wire(expires: u64, mixed: bool) -> Vec<u8> {
    let mut b = b"SSDBLX\x01\0".to_vec();
    b.extend([4; 16]);
    b.extend([5; 16]);
    b.extend(1u64.to_be_bytes());
    b.extend(2u64.to_be_bytes());
    b.extend(36u64.to_be_bytes());
    b.extend([19; 32]);
    b.extend(expires.to_be_bytes());
    if mixed {
        b.extend(2u16.to_be_bytes());
        b.extend(1u64.to_be_bytes());
        b.extend(1u64.to_be_bytes());
        b.extend([2, 0x81, 2]);
        b.extend(0u16.to_be_bytes());
        b.extend(2u64.to_be_bytes());
    } else {
        b.extend(1u16.to_be_bytes());
        b.extend(1u64.to_be_bytes());
    }
    b.extend(1u64.to_be_bytes());
    b.extend([2, 0x81, 2]);
    if mixed {
        b.extend(80u16.to_be_bytes());
        for id in 1u64..=80 {
            let version = match id {
                1..=59 => 1u64,
                60..=70 => 2,
                71..=79 => 3,
                _ => 36,
            };
            let value = format!("synthetic-{id}");
            b.extend(id.to_be_bytes());
            b.extend(version.to_be_bytes());
            b.extend((value.len() as u32).to_be_bytes());
            b.extend(value.as_bytes());
            b.extend((id as i64 - 1).to_be_bytes());
        }
        return b;
    }
    b.extend(2u16.to_be_bytes());
    for (id, version, value) in [
        (1u64, 1u64, b"row-one".as_slice()),
        (2, 36, b"row-two".as_slice()),
    ] {
        b.extend(id.to_be_bytes());
        b.extend(version.to_be_bytes());
        b.extend((value.len() as u32).to_be_bytes());
        b.extend(value);
        b.extend((id as i64).to_be_bytes());
    }
    b
}

fn put(root: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path=root.join(name);
    private_seed_file(&path,bytes);
    path
}
fn path(p:&Path)->&str {p.to_str().unwrap()}
fn stage_cli(args:&[&str],ok:bool)->String {
    let out=std::process::Command::new(env!("CARGO_BIN_EXE_ssdb-legacy-stage")).args(args).output().unwrap();
    assert_eq!(out.status.success(),ok,"{}",String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}
fn hash(b:&[u8])->String {hex(&Sha256::digest(b))}
#[test]
fn selected_cli_adopts_80_rows_then_serves_with_pinned_client() {
    let temp = tempfile::Builder::new()
        .prefix("slr")
        .tempdir_in("/var/lib/t4c20270101")
        .unwrap();
    fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
    let dir = temp.path().join("db");
    let building = [4; 16];
    let identity = Identity {
        building,
        flat: [5; 16],
    };
    let dir_text = dir.to_str().unwrap();
    assert!(
        cli(&["legacy-init-building", dir_text, &hex(&building)])
            .status
            .success()
    );
    assert!(deploy::init_for_building(&dir, [9; 16]).is_err());
    assert!(
        deploy::reserve_legacy_placement(
            &dir,
            Identity {
                building: [7; 16],
                ..identity
            }
        )
        .is_err()
    );
    assert!(
        cli(&[
            "legacy-place",
            dir_text,
            &hex(&building),
            &hex(&identity.flat)
        ])
        .status
        .success()
    );
    let prepared = cli(&["legacy-route-directory", dir_text, "baseline"]);
    assert!(
        prepared.status.success(),
        "{}",
        String::from_utf8_lossy(&prepared.stderr)
    );
    let stage = std::path::PathBuf::from(String::from_utf8(prepared.stdout).unwrap().trim());
    let data = stage.join("flat");
    let ledger_path = stage.join("ledger");
    let engine = dir.join("engine");
    let registry_scope = Scope::initial(Identity {
        building,
        flat: bytes(&engine.join("registry.id")),
    });
    let registry_key = RackKey::from_custody(Zeroizing::new(bytes(&engine.join("registry.key"))));
    let registry = RegistryCustody::new(engine.join("registry"), registry_scope, &registry_key);
    let owner_id = bytes(&engine.join("owner"));
    let owner = SigningKey::from_bytes(&[7; 32]);
    let lock = temp.path().join("switch.lock");
    fs::File::create(&lock).unwrap();
    let fence = RegistryReleaseFence::new(&lock);
    let store = RackPolicyStore::new(&registry, owner.verifying_key()).with_release_fence(&fence);
    let expires = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        + 5_000;
    // This fresh Registry uses its authenticated default Record policy;
    // configured policy paths require the existing separate typed dispatcher.
    let n = |v| NonZeroU64::new(v).unwrap();
    let msg = store.release_fence_pin_message(expires).unwrap();
    store
        .pin_release_fence(expires, owner.sign(&msg).to_bytes())
        .unwrap();
    let recorder_key = SigningKey::from_bytes(&[49; 32]);
    let signer = WitnessSigner::from_custody([48; 16], Zeroizing::new([49; 32]));
    let recorder_path = temp.path().join("registry-recorder");
    let recorder = FileWitness::new(
        &recorder_path,
        ssdb_authority::AuditScope {
            ledger: registry_scope.identity,
            target: registry_scope.identity,
        },
        [48; 16],
        signer.public_key(),
    )
    .unwrap();
    let witnessed = store.requiring_recorder_witness(&recorder);
    let initial = witnessed.audit_trail().unwrap();
    recorder
        .initialize(&signer.sign(&initial, None).unwrap())
        .unwrap();
    let pin = owner
        .sign(&RackPolicyStore::recorder_pin_message(
            registry_scope,
            initial.checkpoint,
        ))
        .to_bytes();
    witnessed
        .pin_recorder_witness(initial.checkpoint, pin)
        .unwrap();
    recorder
        .advance(
            &signer
                .sign(&witnessed.audit_trail().unwrap(), Some(initial.checkpoint))
                .unwrap(),
        )
        .unwrap();

    let root=temp.path();
    let source=root.join("quarantine");
    let source_seed=[12;32];
    let flat_seed=[11;32];
    let ledger_seed=[14;32];
    let data_key=RackKey::from_custody(Zeroizing::new(flat_seed));
    let ledger_key=RackKey::from_custody(Zeroizing::new(ledger_seed));
    let source_file=put(root,"source.seed",&source_seed);
    let flat_seed_file=put(root,"flat.seed",&flat_seed);
    let ledger_seed_file=put(root,"ledger.seed",&ledger_seed);
    let registry_file=engine.join("registry.key");
    let owner_pub=owner.verifying_key().to_bytes();
    let owner_file=put(root,"owner.raw",&owner_pub);
    let recorder_file=put(root,"recorder.raw",&signer.public_key());
    let owner_pin=hash(&owner_pub);
    let source_expires=expires+55_000;
    let plan=put(root,"source.plan",&wire(source_expires,true));
    let source_message=unhex(&stage_cli(&["message",path(&plan)],true));
    let source_sig=put(root,"source.sig",&owner.sign(&source_message).to_bytes());
    // All keys and origin records in this fixture are synthetic.
    stage_cli(&["stage",path(&plan),path(&source),path(&source_file),path(&owner_file),&"0".repeat(64),path(&source_sig)],false);
    assert!(!source.exists());
    let stage_result=stage_cli(&["stage",path(&plan),path(&source),path(&source_file),path(&owner_file),&owner_pin,path(&source_sig)],true);
    assert!(stage_result.contains("serving_authorized=false"));
    let issuer_id=bytes(&engine.join("issuer"));
    let issuer=PermitIssuer::from_custody(issuer_id,Zeroizing::new(bytes(&engine.join("issuer.key"))));
    let issuer_pub=issuer.public_key();
    let issuer_file=put(root,"issuer.raw",&issuer_pub);
    let ledger_id=[13;16];
    let verifier=PermitVerifier::new(issuer_id,issuer_pub).unwrap();
    let ledger=ReplayLedger::new(&ledger_path,Scope::initial(Identity{building,flat:ledger_id}),&ledger_key,identity,&verifier).unwrap();
    let fields=[
      ("format","ssdb-legacy-adoption-config-v1".into()),
      ("owner_id",hex(&owner_id)),
      ("owner_pub",path(&owner_file).into()),
      ("owner_pub_sha256",owner_pin),
      ("registry_building",hex(&registry_scope.identity.building)),
      ("registry_flat",hex(&registry_scope.identity.flat)),
      ("registry_epoch","1".into()),
      ("registry_path",path(&engine.join("registry")).into()),
      ("registry_key",path(&registry_file).into()),
      ("registry_key_sha256",hash(&bytes::<32>(&registry_file))),
      ("release_fence",path(&lock).into()),
      ("recorder_path",path(&recorder_path).into()),
      ("recorder_id",hex(&[48;16])),
      ("recorder_pub",path(&recorder_file).into()),
      ("recorder_pub_sha256",hash(&signer.public_key())),
      ("ledger_path",path(&ledger_path).into()),
      ("ledger_building",hex(&building)),
      ("ledger_flat",hex(&ledger_id)),
      ("ledger_epoch","1".into()),
      ("ledger_key",path(&ledger_seed_file).into()),
      ("ledger_key_sha256",hash(&ledger_seed)),
      ("issuer_id",hex(&issuer_id)),
      ("issuer_pub",path(&issuer_file).into()),
      ("issuer_pub_sha256",hash(&issuer_pub)),
      ("source_path",path(&source).into()),
      ("source_key",path(&source_file).into()),
      ("source_key_sha256",hash(&source_seed)),
      ("source_signature",path(&source_sig).into()),
      ("target_path",path(&data).into()),
      ("target_key",path(&flat_seed_file).into()),
      ("target_key_sha256",hash(&flat_seed)),
      ("policy_epoch",registry.open().unwrap().policy_epoch(owner_id).unwrap().to_string()),
      ("placement_epoch","3".into()),
      ("destination_epoch","3".into()),
      ("expires_ms",source_expires.to_string()),
    ];
    let config_text=fields.iter().map(|(k,v)|format!("{k}={v}\n")).collect::<String>();
    let config=put(root,"adoption.config",config_text.as_bytes());
    let config_pin=hash(config_text.as_bytes());
    stage_cli(&["adoption-message",path(&plan),path(&config),&"0".repeat(64)],false);
    let message=unhex(&stage_cli(&["adoption-message",path(&plan),path(&config),&config_pin],true));
    let osig=put(root,"adopt.owner.sig",&owner.sign(&message).to_bytes());
    let bad=put(root,"adopt.bad.sig",&[0;64]);
    let rsig=put(root,"adopt.recorder.sig",&recorder_key.sign(&message).to_bytes());
    stage_cli(&["adopt",path(&plan),path(&config),&config_pin,path(&osig),path(&bad)],false);
    assert!(!data.exists()&&!ledger_path.exists());
    let adopted=stage_cli(&["adopt",path(&plan),path(&config),&config_pin,path(&osig),path(&rsig)],true);
    assert!(adopted.contains("sequence=2")&&adopted.contains("serving_authorized=false"));
    println!("{adopted}");
    stage_cli(&["adopt",path(&plan),path(&config),&config_pin,path(&osig),path(&rsig)],false);
    let scope=Scope{identity,epoch:n(3)};
    assert!(TableTransaction::open(&data,Scope{epoch:n(2),..scope},&data_key).is_err());
    let tx=TableTransaction::open(&data,scope,&data_key).unwrap();
    assert_eq!(tx.generation(),36);
    let mut count=0;
    tx.visit_rows::<ssdb_storage::TableError>(n(2),|id,row|{
        count+=1;assert_eq!(id.get(),count);
        let v=match count {1..=59=>1,60..=70=>2,71..=79=>3,_=>36};
        assert_eq!(row.version,v);
        assert_eq!(row.values,[Value::Text(&format!("synthetic-{count}")),Value::Integer(count as i64-1)]);
        Ok(())
    }).unwrap();
    assert_eq!(count,80);
    tx.visit_rows::<ssdb_storage::TableError>(n(1),|_,_|panic!("unexpected table1 row")).unwrap();
    drop(tx);
    let witness_path = temp.path().join("target-recorder");
    let witness = FileWitness::new(
        &witness_path,
        ledger.audit_scope(),
        [48; 16],
        signer.public_key(),
    )
    .unwrap();
    let route_scope = Scope {
        identity,
        epoch: n(3),
    };
    let policy = ResourcePolicy {
        wake_maximum: 100,
        ..ResourcePolicy::default()
    };
    let names = [(1, "empty".to_owned()),(2,"records".to_owned())];
    let mut spec = LegacyRouteRegistration {
        stage_name: "baseline",
        app_name: "client",
        scope: route_scope,
        ledger: ledger_id,
        placement: n(3),
        adoption_binding: message,
        flat_seed: &flat_seed,
        ledger_seed: &ledger_seed,
        witness_dir: &witness_path,
        witness_signer: [48; 16],
        witness_public: signer.public_key(),
        registry_fence: &lock,
        registry_witness: &recorder_path,
        registry_signer: [48; 16],
        registry_public: signer.public_key(),
        profile: Profile::Private,
        policy: &policy,
        table_names: &names,
    };
    assert!(deploy::stage_legacy_registration(&dir, &spec).is_err());
    witness
        .initialize(&signer.sign(&ledger.audit_trail().unwrap(), None).unwrap())
        .unwrap();
    spec.adoption_binding = [99; 32];
    assert!(deploy::stage_legacy_registration(&dir, &spec).is_err());
    spec.adoption_binding = message;
    let staged = cli(&[
        "legacy-register-stage",
        dir_text,
        "baseline",
        "client",
        &hex(&building),
        &hex(&identity.flat),
        "3",
        &hex(&ledger_id),
        "3",
        &hex(&message),
        flat_seed_file.to_str().unwrap(),
        ledger_seed_file.to_str().unwrap(),
        witness_path.to_str().unwrap(),
        &hex(&[48; 16]),
        &hex(&signer.public_key()),
        lock.to_str().unwrap(),
        recorder_path.to_str().unwrap(),
        &hex(&[48; 16]),
        &hex(&signer.public_key()),
        "table.1=empty",
        "table.2=records",
        "wake_maximum=100",
    ]);
    assert!(
        staged.status.success(),
        "{}",
        String::from_utf8_lossy(&staged.stderr)
    );
    let route_hex = String::from_utf8(staged.stdout).unwrap();
    let route_pin = unhex(route_hex.trim().strip_prefix("route_sha256=").unwrap());
    assert_eq!(
        deploy::stage_legacy_registration(&dir, &spec).unwrap(),
        route_pin
    );
    assert!(!dir.join("apps/client").exists());
    assert!(deploy::publish_legacy_registration(&dir, "baseline", "client", [0; 32]).is_err());
    let published = cli(&[
        "legacy-register-publish",
        dir_text,
        "baseline",
        "client",
        &hex(&route_pin),
    ]);
    assert!(
        published.status.success(),
        "{}",
        String::from_utf8_lossy(&published.stderr)
    );
    let desc = std::path::PathBuf::from(String::from_utf8(published.stdout).unwrap().trim());
    // Registry caller/grant publication is itself a policy write. No serving
    // until independent RECORDER signs the new authorization checkpoint.
    assert!(
        deploy::serve_routed(
            &dir,
            &AtomicBool::new(false),
            &[("client".into(), route_pin)]
        )
        .is_err()
    );
    let prior = recorder.latest_verified().unwrap();
    recorder
        .advance(
            &signer
                .sign(&witnessed.audit_trail().unwrap(), Some(prior))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        deploy::publish_legacy_registration(&dir, "baseline", "client", route_pin).unwrap(),
        desc
    );
    assert!(deploy::serve(&dir, &AtomicBool::new(false)).is_err());
    assert!(
        deploy::serve_routed(&dir, &AtomicBool::new(false), &[("client".into(), [0; 32])]).is_err()
    );
    assert!(!dir.join("apps/client/nsoe.sock").exists());
    let route_schema = dir.join("apps/client/legacy.schema");
    let actual_schema = fs::read(&route_schema).unwrap();
    fs::write(&route_schema, [0; 32]).unwrap();
    assert!(
        deploy::serve_routed(
            &dir,
            &AtomicBool::new(false),
            &[("client".into(), route_pin)]
        )
        .is_err()
    );
    fs::write(&route_schema, actual_schema).unwrap();
    let unexpected_plan = dir.join("apps/client/migration.plan");
    fs::write(&unexpected_plan, [0; 32]).unwrap();
    assert!(
        deploy::serve_routed(
            &dir,
            &AtomicBool::new(false),
            &[("client".into(), route_pin)]
        )
        .is_err()
    );
    fs::remove_file(&unexpected_plan).unwrap();
    let bad_desc = temp.path().join("wrong-epoch.connection");
    let mut bad_ep = libssdb::client::Endpoint::read(&desc).unwrap();
    bad_ep.epoch = 2;
    bad_ep.write(&bad_desc).unwrap();


    let mut generation="0".to_owned();
    let mut expected_digest=None;
    for mode in ["before","after"]{
        struct Child(std::process::Child);
        impl Drop for Child{
            fn drop(&mut self){let _=self.0.kill();let _=self.0.wait();}
        }
        let mut c=Child(std::process::Command::new(env!("CARGO_BIN_EXE_ssdb"))
          .args(["serve-routed",dir_text,&format!("client={}",hex(&route_pin))])
          .stdout(std::process::Stdio::null())
          .stderr(std::process::Stdio::inherit()).spawn().unwrap());
        let deadline=Instant::now()+Duration::from_secs(15);
        while !dir.join("apps/client/nsoe.sock").exists(){
            assert!(c.0.try_wait().unwrap().is_none()&&Instant::now()<deadline);
            thread::sleep(Duration::from_millis(10));
        }
        // Socket inode can persist after SIGKILL; wait for this exact owned child
        // to receive and prove the new listening connection, not a different process.
        thread::sleep(Duration::from_millis(300));
        assert!(c.0.try_wait().unwrap().is_none());
        let probe=std::env::var("T4_COMPOSED_A1_PROBE").unwrap();
        let out=std::process::Command::new(probe).args([mode,path(&desc),path(&bad_desc),&generation]).output().unwrap();
        assert!(out.status.success(),"pinned client failed: {}",String::from_utf8_lossy(&out.stderr));
        let line=String::from_utf8(out.stdout).unwrap();
        println!("{mode}: {}",line.trim());
        let fields=line.split_whitespace().collect::<Vec<_>>();
        let digest=fields.iter().find_map(|x|x.strip_prefix("original_digest=")).unwrap().to_owned();
        let g=fields.iter().find_map(|x|x.strip_prefix("generation=")).unwrap().to_owned();
        if mode=="before"{
            expected_digest=Some(digest);generation=g;
            c.0.kill().unwrap();let status=c.0.wait().unwrap();
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(),Some(9));
            println!("isolated SIGKILL acknowledged");
        }else{
            assert_eq!(expected_digest.as_ref(),Some(&digest));assert_eq!(generation,g);
            assert!(cli(&["stop",dir_text]).status.success());assert!(c.0.wait().unwrap().success());
        }
        let prior=witness.latest_verified().unwrap();
        let current=ledger.audit_trail().unwrap();
        if current.checkpoint!=prior{
            witness.advance(&signer.sign(&current,Some(prior)).unwrap()).unwrap();
        }
    }
    use ssdb_authority::rack_policy::{PolicyLayer, PolicyLevel::*, RackPolicy};
    let mut layers = [
        (Grid, bytes(&engine.join("city"))),
        (Region, bytes(&engine.join("colony"))),
        (Station, building),
        (Sector, bytes(&engine.join("floor"))),
        (Rack, identity.flat),
    ]
    .map(|(level, id)| PolicyLayer {
        level,
        id,
        settings: None,
    });
    layers[4].settings = Some((n(1), RackPolicy::default()));
    let expires = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
        + 5_000;
    let msg = RackPolicyStore::update_message(registry_scope, 0, expires, &layers).unwrap();
    witnessed
        .update(0, expires, &layers, owner.sign(&msg).to_bytes())
        .unwrap();
    let prior = recorder.latest_verified().unwrap();
    recorder
        .advance(
            &signer
                .sign(&witnessed.audit_trail().unwrap(), Some(prior))
                .unwrap(),
        )
        .unwrap();
    assert!(
        deploy::serve_routed(
            &dir,
            &AtomicBool::new(false),
            &[("client".into(), route_pin)]
        )
        .is_err()
    );
    assert!(!dir.join("apps/client/nsoe.sock").exists());
}
