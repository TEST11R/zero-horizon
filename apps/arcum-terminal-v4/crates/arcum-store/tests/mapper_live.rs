//! Actual SSDB process; no mocks. Run only in disposable laboratory storage.
use arcum_store::{mapper::*, StoreError, ENROLL_POLICY, TABLES};
use libssdb::client::{Endpoint, Outcome, Profile, ScalarRef, Session};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

fn run(bin: &Path, args: &[&str]) {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
}
fn reject(bin: &Path, args: &[&str]) {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(!out.status.success(), "{} unexpectedly succeeded", args[0]);
}
struct Engine {
    bin: PathBuf,
    db: PathBuf,
    process: Option<Child>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(mut child) = self.process.take() {
            let _ = Command::new(&self.bin)
                .args(["stop", self.db.to_str().unwrap()])
                .output();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
fn route(tenant: Uuid, e: &Endpoint) -> RackRoute {
    RackRoute {
        scope: ScopeKey {
            tenant,
            purpose: Purpose::TenantAuthority,
            policy_revision: 1,
        },
        visibility: Visibility::Private,
        protection: Protection::Protected,
        identity: RackIdentity::from_endpoint(e),
    }
}
fn seed(session: &Session, tenant: Uuid, id: Uuid, name: &str) {
    let s = session.bind("servers").unwrap();
    let id = id.to_string();
    let tenant = tenant.to_string();
    assert!(
        s.insert(
            *Uuid::new_v4().as_bytes(),
            1,
            &[
                ScalarRef::Text(&id),
                ScalarRef::Text(&tenant),
                ScalarRef::Text(name),
                ScalarRef::Integer(0),
                ScalarRef::Text("inventory.read"),
                ScalarRef::Text("not-public")
            ]
        )
        .unwrap()
            > 0
    );
}
#[test]
fn native_profile_and_tenant_rack_boundary() {
    let bin = PathBuf::from(
        std::env::var_os("ARCUM_SSDB_BIN")
            .or_else(|| std::env::var_os("SSDB_BIN"))
            .expect("ARCUM_SSDB_BIN (or legacy SSDB_BIN)"),
    );
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("ARCUM_MAP_LAB"))
        .join(format!("f-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    for (name, profile) in [
        ("tenant-a", "private"),
        ("tenant-b", "private"),
        ("catalog", "public"),
        ("critical", "vault"),
    ] {
        let mut args = vec![
            "enroll".to_string(),
            dbs.into(),
            name.into(),
            profile.into(),
        ];
        args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&bin, &args);
        println!("PASS provision {name} profile {profile}");
    }
    for profile in ["shared", "protected", "standard", "critical"] {
        reject(&bin, &["enroll", dbs, "unsupported", profile]);
        println!("PASS unsupported profile {profile} refused");
    }
    reject(&bin, &["grid", dbs, "enable"]);
    reject(&bin, &["policy", dbs, "tenant-a", "wake_maximum=1001"]);
    reject(
        &bin,
        &["table", dbs, "tenant-a", "create", "relation", "reference"],
    );
    println!("PASS GRID, changed wake pin and reference column refused");
    for name in ["tenant-a", "tenant-b"] {
        let mut args = vec!["table", dbs, name, "create", "servers"];
        args.extend(TABLES.iter().find(|t| t.name == "servers").unwrap().columns);
        run(&bin, &args);
    }
    let startup_log = parent.join("engine-startup.log");
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(fs::File::create(&startup_log).unwrap()))
                .spawn()
                .unwrap(),
        ),
    };
    let conn = |name: &str| db.join("apps").join(name).join("connection");
    let endpoint = |name: &str| Endpoint::read(&conn(name)).unwrap();
    let a = endpoint("tenant-a");
    let b = endpoint("tenant-b");
    let public = endpoint("catalog");
    let vault = endpoint("critical");
    let until = Instant::now() + Duration::from_secs(20);
    while !a.socket.exists() || !b.socket.exists() || !public.socket.exists() {
        if let Some(status) = engine.process.as_mut().unwrap().try_wait().unwrap() {
            panic!(
                "engine exited before listener startup: {status}; {}",
                fs::read_to_string(&startup_log).unwrap_or_default().trim()
            );
        }
        assert!(
            Instant::now() < until,
            "listener startup: {}",
            startup_log.display()
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(!vault.socket.exists());
    assert_eq!(vault.profile, Profile::Vault);
    assert!(matches!(
        TenantMapper::open(route(Uuid::new_v4(), &vault), &conn("critical")),
        Err(StoreError::Vault)
    ));
    assert!(Session::open(conn("critical"))
        .unwrap()
        .read(*Uuid::new_v4().as_bytes(), 1, &[0])
        .is_err());
    println!("PASS VAULT ordinary mapper/client denied; no listener");
    let pub_s = Session::open(conn("catalog")).unwrap();
    assert!(
        pub_s
            .insert(
                *Uuid::new_v4().as_bytes(),
                1,
                &[
                    ScalarRef::Text("safe-catalog-fixture"),
                    ScalarRef::Integer(1)
                ]
            )
            .unwrap()
            > 0
    );
    assert!(matches!(
        pub_s.read(*Uuid::new_v4().as_bytes(), 1, &[0]).unwrap(),
        Outcome::Data { .. }
    ));
    assert!(TenantMapper::open(route(Uuid::new_v4(), &public), &conn("catalog")).is_err());
    println!("PASS PUBLIC native write/read; not a tenant route");
    assert_ne!(a.flat, b.flat);
    assert_ne!(a.principal, b.principal);
    assert_ne!(a.key, b.key);
    let sa = Session::open(conn("tenant-a")).unwrap();
    let sb = Session::open(conn("tenant-b")).unwrap();
    let ta = Uuid::new_v4();
    let tb = Uuid::new_v4();
    let ia = Uuid::new_v4();
    let ib = Uuid::new_v4();
    seed(&sa, ta, ia, "alpha");
    seed(&sb, tb, ib, "beta");
    let ra = route(ta, &a);
    let rb = route(tb, &b);
    let registry = arcum_store::route_registry::RouteRegistry::validate(vec![ra, rb]).unwrap();
    let alias = RackRoute {
        identity: ra.identity,
        ..rb
    };
    assert!(arcum_store::route_registry::RouteRegistry::validate(vec![ra, alias]).is_err());
    let ma = TenantMapper::open(registry.resolve(ra.scope).unwrap(), &conn("tenant-a")).unwrap();
    let mb = TenantMapper::open(registry.resolve(rb.scope).unwrap(), &conn("tenant-b")).unwrap();
    println!("PASS trusted registry denies physical RACK alias");
    assert_eq!(
        ma.list_registrations(ra.scope, 16).unwrap(),
        vec![Registration {
            id: ia,
            name: "alpha".into(),
            revoked: false
        }]
    );
    assert_eq!(mb.list_registrations(rb.scope, 16).unwrap()[0].id, ib);
    assert!(matches!(
        ma.list_registrations(rb.scope, 16),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: rb.scope,
                id: ib
            }
        ),
        Err(StoreError::Denied)
    ));
    assert!(ma
        .registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ib
            }
        )
        .unwrap()
        .is_none());
    let stale = ScopeKey {
        policy_revision: 2,
        ..ra.scope
    };
    assert!(matches!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: stale,
                id: ia
            }
        ),
        Err(StoreError::Denied)
    ));
    assert!(TenantMapper::open(ra, &conn("tenant-b")).is_err());
    assert!(TenantMapper::open(
        RackRoute {
            visibility: Visibility::Shared,
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert!(TenantMapper::open(
        RackRoute {
            protection: Protection::Standard,
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert!(TenantMapper::open(
        RackRoute {
            scope: ScopeKey {
                purpose: Purpose::TenantObservation,
                ..ra.scope
            },
            ..ra
        },
        &conn("tenant-a")
    )
    .is_err());
    assert_eq!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ia
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "alpha"
    );
    println!("PASS tenant mapper scope, route pin, stale locator and unsupported protection gates");
    // Attack the real engine, not only the application filter. Use B's target
    // and published grants but A's signing credential. No B private seed used.
    let mut wrong = b.clone();
    wrong.key = a.key.clone();
    wrong.principal = a.principal;
    let forged = parent.join("cross-tenant-connection");
    wrong.write(&forged).unwrap();
    let f = Session::open(&forged).unwrap().bind("servers").unwrap();
    assert!(f.read(*Uuid::new_v4().as_bytes(), 1, &[0, 1, 2]).is_err());
    assert!(f
        .insert(
            *Uuid::new_v4().as_bytes(),
            2,
            &[
                ScalarRef::Text("bad"),
                ScalarRef::Text("bad"),
                ScalarRef::Text("bad"),
                ScalarRef::Integer(0),
                ScalarRef::Text(""),
                ScalarRef::Text("")
            ]
        )
        .is_err());
    // Recheck B's real row after the denied mutation.
    assert_eq!(
        mb.registration(
            rb.scope,
            RecordRef {
                scope: rb.scope,
                id: ib
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "beta"
    );
    println!("PASS direct foreign-RACK read/write with tenant A signer rejected");
    // Actual restart, no migrations or fallback.
    run(&bin, &["stop", dbs]);
    assert!(engine.process.take().unwrap().wait().unwrap().success());
    engine.process = Some(
        Command::new(&bin)
            .args(["serve", dbs])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(20);
    while !a.socket.exists() || !b.socket.exists() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(30));
    }
    assert_eq!(
        ma.registration(
            ra.scope,
            RecordRef {
                scope: ra.scope,
                id: ia
            }
        )
        .unwrap()
        .unwrap()
        .name,
        "alpha"
    );
    println!("PASS restart retained registration and scoped identity");
    // Keep the lab fixture for inspection. It contains only synthetic records
    // and private test keys; never commit this directory or its credentials.
}

#[test]
fn native_ship_membership_snapshot() {
    use arcum_domain::ship::ShipRole;
    use arcum_store::route_registry::RouteRegistry;
    use arcum_store::ship_authority::{
        PilotMutation, ShipAuthorityReader, ShipAuthorityWriter, FENCE_ID, MEMBERSHIP_COLUMNS,
        MEMBERSHIP_TABLE,
    };
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap())
        .join(format!("m-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    for name in ["ship-a", "ship-b"] {
        let mut args = vec![
            "enroll".to_string(),
            dbs.into(),
            name.into(),
            "private".into(),
        ];
        args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
        let mut table = vec!["table", dbs, name, "create", MEMBERSHIP_TABLE];
        table.extend(MEMBERSHIP_COLUMNS);
        run(&bin, &table);
    }
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        ),
    };
    let a = db.join("apps/ship-a/connection");
    let b = db.join("apps/ship-b/connection");
    let ea = Endpoint::read(&a).unwrap();
    let eb = Endpoint::read(&b).unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while !ea.socket.exists() || !eb.socket.exists() {
        assert!(engine
            .process
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    let ship_a = Uuid::new_v4();
    let ship_b = Uuid::new_v4();
    let master_a = Uuid::new_v4();
    let pilot = Uuid::new_v4();
    let master_b = Uuid::new_v4();
    let ra = route(ship_a, &ea);
    let rb = route(ship_b, &eb);
    let registry = RouteRegistry::validate(vec![ra, rb]).unwrap();
    let reader_a = ShipAuthorityReader::open(&registry, ra.scope, &a).unwrap();
    let reader_b = ShipAuthorityReader::open(&registry, rb.scope, &b).unwrap();
    assert!(ShipAuthorityReader::open(&registry, ra.scope, &b).is_err());
    assert!(reader_a.memberships(rb.scope).is_err());
    assert!(reader_a.memberships(ra.scope).is_err());
    let seed_fence = |connection: &Path, ship: Uuid, next: &str| {
        let s = Session::open(connection).unwrap();
        let table = s.bind(MEMBERSHIP_TABLE).unwrap();
        let ship = ship.to_string();
        table
            .insert(
                *Uuid::new_v4().as_bytes(),
                1,
                &[
                    ScalarRef::Text(FENCE_ID),
                    ScalarRef::Text(&ship),
                    ScalarRef::Text(next),
                    ScalarRef::Text("FENCE"),
                    ScalarRef::Text("ACTIVE"),
                    ScalarRef::Integer(1),
                ],
            )
            .unwrap();
    };
    let seed = |connection: &Path, row: u64, ship: Uuid, user: Uuid, role: &str| {
        let s = Session::open(connection).unwrap();
        let table = s.bind(MEMBERSHIP_TABLE).unwrap();
        let id = Uuid::new_v4();
        let id_text = id.to_string();
        let ship = ship.to_string();
        let user = user.to_string();
        table
            .insert(
                *Uuid::new_v4().as_bytes(),
                row,
                &[
                    ScalarRef::Text(&id_text),
                    ScalarRef::Text(&ship),
                    ScalarRef::Text(&user),
                    ScalarRef::Text(role),
                    ScalarRef::Text("ACTIVE"),
                    ScalarRef::Integer(1),
                ],
            )
            .unwrap();
        id
    };
    let master_id = seed(&a, 2, ship_a, master_a, "MASTER");
    let pilot_id = seed(&a, 3, ship_a, pilot, "PILOT");
    seed(&b, 2, ship_b, master_b, "MASTER");
    // A valid Master without durable policy fence still cannot authorize.
    assert!(reader_a.memberships(ra.scope).is_err());
    seed_fence(&a, ship_a, "4");
    seed_fence(&b, ship_b, "3");
    let members = reader_a.memberships(ra.scope).unwrap();
    let ctx = members.select(master_a).unwrap();
    let pilot_ctx = members.select(pilot).unwrap();
    assert_eq!(ctx.role(), ShipRole::Master);
    assert_eq!(pilot_ctx.role(), ShipRole::Crew);
    assert!(members.select(master_b).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_a)
        .is_err());
    let writer = ShipAuthorityWriter::open(&registry, ra.scope, &a).unwrap();
    let new_id = Uuid::new_v4();
    let new_user = Uuid::new_v4();
    let request = Uuid::new_v4();
    let add = PilotMutation::Add {
        membership: new_id,
        user: new_user,
    };
    assert!(writer.mutate(&pilot_ctx, Uuid::new_v4(), add).is_err());
    assert!(writer
        .mutate(
            &ctx,
            Uuid::new_v4(),
            PilotMutation::Revoke {
                membership: master_id
            }
        )
        .is_err());
    let receipt = writer.mutate(&ctx, request, add).unwrap();
    assert_eq!(receipt.new_scope.policy_revision, 2);
    assert!(reader_a.memberships(ra.scope).is_err());
    assert!(writer.mutate(&ctx, Uuid::new_v4(), add).is_err());
    let reopen = |scope: ScopeKey| {
        let ra = RackRoute { scope, ..ra };
        let reg = RouteRegistry::validate(vec![ra, rb]).unwrap();
        (
            ShipAuthorityReader::open(&reg, scope, &a).unwrap(),
            ShipAuthorityWriter::open(&reg, scope, &a).unwrap(),
        )
    };
    let (reader2, writer2) = reopen(receipt.new_scope);
    let snapshot2 = reader2.memberships(receipt.new_scope).unwrap();
    let ctx2 = snapshot2.select(master_a).unwrap();
    assert_eq!(snapshot2.select(new_user).unwrap().role(), ShipRole::Crew);
    assert!(snapshot2.revalidate(&ctx).is_err());
    assert_eq!(
        writer2.reconcile(&ctx2, request).unwrap(),
        Some(receipt.intent)
    );
    assert!(writer2
        .reconcile(&snapshot2.select(pilot).unwrap(), request)
        .is_err());
    assert!(writer2.reconcile(&ctx2, Uuid::new_v4()).unwrap().is_none());
    let revoke = writer2
        .mutate(
            &ctx2,
            Uuid::new_v4(),
            PilotMutation::Revoke { membership: new_id },
        )
        .unwrap();
    let (reader3, writer3) = reopen(revoke.new_scope);
    let snapshot3 = reader3.memberships(revoke.new_scope).unwrap();
    let ctx3 = snapshot3.select(master_a).unwrap();
    assert!(snapshot3.select(new_user).is_err());
    assert_eq!(
        writer3.reconcile(&ctx3, revoke.intent.request).unwrap(),
        Some(revoke.intent)
    );
    // A duplicate intent must reject the entire batch, including fence update.
    let replay_user = Uuid::new_v4();
    assert!(writer3
        .mutate(
            &ctx3,
            request,
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: replay_user
            }
        )
        .is_err());
    assert!(reader3
        .memberships(revoke.new_scope)
        .unwrap()
        .select(replay_user)
        .is_err());
    println!("PASS native durable fence, Master-only pilot add/revoke, intent reconciliation, replay atomic rollback");
    let user1 = Uuid::new_v4();
    let user2 = Uuid::new_v4();
    let w1 = writer3.clone();
    let w2 = writer3.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier.clone();
    let t1 = std::thread::spawn(move || {
        b1.wait();
        w1.mutate(
            &ctx3,
            Uuid::new_v4(),
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: user1,
            },
        )
    });
    let t2 = std::thread::spawn(move || {
        b2.wait();
        w2.mutate(
            &ctx3,
            Uuid::new_v4(),
            PilotMutation::Add {
                membership: Uuid::new_v4(),
                user: user2,
            },
        )
    });
    let a1 = t1.join().unwrap();
    let a2 = t2.join().unwrap();
    assert_ne!(
        a1.is_ok(),
        a2.is_ok(),
        "one and only one revision-fenced writer must commit: {a1:?}, {a2:?}"
    );
    let winner = a1.or(a2).unwrap();
    assert_eq!(winner.new_scope.policy_revision, 4);
    let (reader4, writer4) = reopen(winner.new_scope);
    let snapshot4 = reader4.memberships(winner.new_scope).unwrap();
    assert_ne!(
        snapshot4.select(user1).is_ok(),
        snapshot4.select(user2).is_ok()
    );
    let ctx4 = snapshot4.select(master_a).unwrap();
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    println!("PASS concurrent native CAS prevents competing same-revision writers");
    run(&bin, &["stop", dbs]);
    assert!(engine.process.take().unwrap().wait().unwrap().success());
    engine.process = Some(
        Command::new(&bin)
            .args(["serve", dbs])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(20);
    while !ea.socket.exists() || !eb.socket.exists() {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(reader4
        .memberships(winner.new_scope)
        .unwrap()
        .revalidate(&ctx4)
        .is_ok());
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    // An independently injected intent outside the durable allocator fence
    // must not be accepted, even with a matching Ship and current revision.
    let native = Session::open(&a).unwrap();
    let table = native.bind(MEMBERSHIP_TABLE).unwrap();
    let outside_request = Uuid::new_v4();
    let outside_id = format!("@intent/{outside_request}");
    let intent_scope = format!("@intent/{ship_a}");
    let actor = master_a.to_string();
    let target = format!("{new_id}:{new_user}");
    table
        .insert(
            *Uuid::new_v4().as_bytes(),
            100,
            &[
                ScalarRef::Text(&outside_id),
                ScalarRef::Text(&intent_scope),
                ScalarRef::Text(&actor),
                ScalarRef::Text("ADD_PILOT"),
                ScalarRef::Text(&target),
                ScalarRef::Integer(winner.new_scope.policy_revision as i64),
            ],
        )
        .unwrap();
    assert!(matches!(
        writer4.reconcile(&ctx4, outside_request),
        Err(StoreError::Denied)
    ));
    assert_eq!(
        writer4.reconcile(&ctx4, winner.intent.request).unwrap(),
        Some(winner.intent)
    );
    println!("PASS native out-of-fence intent rejected; valid intent retained");
    // Deliberate synthetic fixture corruption: make the original Pilot a second Master.
    let version = match table.read(*Uuid::new_v4().as_bytes(), 3, &[0]).unwrap() {
        Outcome::Data { version, .. } => version,
        _ => panic!("missing pilot"),
    };
    let mid = pilot_id.to_string();
    let ship = ship_a.to_string();
    let uid = pilot.to_string();
    table
        .update(
            *Uuid::new_v4().as_bytes(),
            3,
            version,
            &[
                ScalarRef::Text(&mid),
                ScalarRef::Text(&ship),
                ScalarRef::Text(&uid),
                ScalarRef::Text("MASTER"),
                ScalarRef::Text("ACTIVE"),
                ScalarRef::Integer(2),
            ],
        )
        .unwrap();
    assert!(reader4.memberships(winner.new_scope).is_err());
    assert!(reader_b
        .memberships(rb.scope)
        .unwrap()
        .select(master_b)
        .is_ok());
    println!(
        "PASS native restart, durable intent, duplicate Master denial and other Ship unchanged"
    );
}

#[test]
fn native_install_token_rotation_and_replay() {
    use arcum_domain::{
        common_authority::Target, enrollment::InstallClaim, execution_authority::Capability,
    };
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            access::{GrantManager, GrantRequest, ShipAccessStore},
            enrollment::ShipEnrollmentStore,
            runtime_registry::{Catalog, ShipRuntimeRegistry},
            ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use std::collections::HashSet;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap()).join(format!(
        "token-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec![
        "enroll".to_string(),
        dbs.into(),
        "ship".into(),
        "private".into(),
    ];
    args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        ),
    };
    let connection = db.join("apps/ship/connection");
    let ep = Endpoint::read(&connection).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ep.socket.exists() {
        assert!(engine
            .process
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }
    let ship = Uuid::new_v4();
    let user = Uuid::new_v4();
    let mid = Uuid::new_v4();
    let r = route(ship, &ep);
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    let s = Session::open(&connection).unwrap();
    let t = s.bind(MEMBERSHIP_TABLE).unwrap();
    let ship_text = ship.to_string();
    let mid_text = mid.to_string();
    let user_text = user.to_string();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        2,
        &[
            ScalarRef::Text(&mid_text),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text(&user_text),
            ScalarRef::Text("MASTER"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        1,
        &[
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text("3"),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();
    let reader = ShipAuthorityReader::open(&routes, r.scope, &connection).unwrap();
    let ctx = reader.memberships(r.scope).unwrap().select(user).unwrap();
    let store = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let key = arcum_domain::generate_connector_key();
    let claim = |token: String, target: Option<Uuid>| {
        let mut q = InstallClaim {
            token,
            name: "native-lab-server".into(),
            existing_resource: target,
            request: Uuid::new_v4(),
            generation_id: Uuid::new_v4(),
            connector: Uuid::new_v4(),
            public_key: key.verifying_key().to_bytes(),
            signature: vec![],
        };
        q.signature = arcum_domain::sign_connector(&key, &q.signing_bytes().unwrap()).to_vec();
        q
    };
    let first = claim(
        store
            .issue_install(&ctx, None, true, true, now + 600, now)
            .unwrap(),
        None,
    );
    let a = store.redeem_install(first.clone(), now).unwrap();
    assert_eq!(a.receipt.generation, 1);
    assert_eq!(a.receipt.ceiling.capabilities.len(), 9);
    assert_eq!(store.redeem_install(first.clone(), now).unwrap(), a);
    let replacement = claim(
        store
            .issue_install(&ctx, Some(a.resource), true, false, now + 900, now)
            .unwrap(),
        Some(a.resource),
    );
    let b = store.redeem_install(replacement.clone(), now).unwrap();
    assert_eq!(a.resource, b.resource);
    assert_eq!(b.receipt.generation, 2);
    assert_eq!(b.expires_at, now + 900);
    assert!(b.receipt.ceiling.read_only);
    assert!(b
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesRead));
    assert!(!b
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesWrite));
    assert!(store.redeem_install(first, now).is_err());
    assert_eq!(store.redeem_install(replacement.clone(), now).unwrap(), b);
    assert!(store.redeem_install(replacement, now + 900).is_err());
    let (active, _) = store.current_generation(&ctx, a.resource).unwrap();
    let active = active.unwrap();
    assert_eq!(active.id, b.receipt.generation_id);
    assert_eq!(active.generation, 2);
    let types = HashSet::from([arcum_domain::inventory::ResourceType {
        id: "server".into(),
        version: 1,
    }]);
    let rel = HashSet::new();
    let cat = Catalog {
        types: &types,
        relations: &rel,
        tools: &[],
        issuers: &[],
    };
    let mut sample = arcum_domain::server::Observation {
        ship,
        resource: a.resource,
        connector: b.receipt.connector,
        generation: b.receipt.generation,
        observed_at: now,
        kernel: "test-kernel".into(),
        architecture: "x86_64".into(),
        metrics: arcum_domain::server::ServerMetrics {
            uptime_seconds: 42,
            logical_cpu_count: 2,
            memory_total_bytes: 100,
            memory_available_bytes: 50,
            cpu_total_ticks: 100,
            cpu_idle_ticks: 60,
            load_milli: [0, 0, 0],
        },
        signature: vec![],
    };
    sample.signature =
        arcum_domain::sign_connector(&key, &sample.signing_bytes().unwrap()).to_vec();
    runtime
        .verify_server_observation(user, &cat, &sample, now)
        .unwrap();
    assert!(runtime
        .verify_server_observation(Uuid::new_v4(), &cat, &sample, now)
        .is_err());
    assert!(runtime
        .verify_server_observation(user, &cat, &sample, now + 121)
        .is_err());
    for (bad_ship, bad_resource, bad_generation) in [
        (Uuid::new_v4(), a.resource, 2),
        (ship, Uuid::new_v4(), 2),
        (ship, a.resource, 1),
    ] {
        let mut invalid = sample.clone();
        invalid.ship = bad_ship;
        invalid.resource = bad_resource;
        invalid.generation = bad_generation;
        invalid.signature =
            arcum_domain::sign_connector(&key, &invalid.signing_bytes().unwrap()).to_vec();
        assert!(runtime
            .verify_server_observation(user, &cat, &invalid, now)
            .is_err());
    }
    sample.signature[0] ^= 1;
    assert!(runtime
        .verify_server_observation(user, &cat, &sample, now)
        .is_err());
    let (inventory, _) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].record.id, a.resource);
    let access = ShipAccessStore::open(&routes, r.scope, &connection).unwrap();
    let manager = GrantManager {
        id: Uuid::new_v4(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![Capability::InventoryRead, Capability::FilesRead],
        expires: now + 900,
        active: true,
    };
    let records = [inventory[0].record.clone()];
    let issue = |capability, expires| {
        access
            .issue_member_grant(
                &ctx,
                access.authority_fence(&ctx).unwrap(),
                &manager,
                &records,
                Uuid::new_v4(),
                GrantRequest {
                    id: Uuid::new_v4(),
                    user,
                    target: Target::Resource(a.resource),
                    capability,
                    expires,
                },
                now,
            )
            .unwrap()
            .id
    };
    let visibility = issue(Capability::InventoryRead, now + 600);
    let files = issue(Capability::FilesRead, now + 600);
    let v = runtime
        .workspace(&ctx, &cat, visibility, a.resource, now)
        .unwrap();
    assert_eq!(v.resource.id, a.resource);
    assert_eq!(v.visibility_expires, now + 600);
    assert_eq!(v.server.unwrap().generation, Some(2));
    assert!(v.tools.is_empty());
    let view = runtime
        .workspace_for_member(user, &cat, visibility, a.resource, now)
        .unwrap();
    assert_eq!(view.resource.id, a.resource);
    assert_eq!(view.visibility_expires, now + 600);
    assert_eq!(view.server.unwrap().generation, Some(2));
    let (visible, _, fence, selected_ship) = runtime
        .visible_inventory_for_member(user, &cat, visibility, now)
        .unwrap();
    assert_eq!(selected_ship, ship);
    assert_eq!(fence, view.fence);
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, a.resource);
    let (grants, grants_fence, grants_ship) = access.own_grants_for_member(user, now).unwrap();
    assert_eq!(grants_fence, fence);
    assert_eq!(grants_ship, ship);
    assert!(grants.iter().any(|g| g.id == visibility));
    // This enrollment fixture has no operating policy. Bootstrap, like the
    // independent mode endpoint, must deny rather than invent READY.
    assert!(matches!(
        runtime.member_bootstrap(user, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.member_operating_mode(user),
        Err(StoreError::Denied)
    ));
    let outsider = Uuid::new_v4();
    assert!(matches!(
        runtime.member_bootstrap(outsider, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        access.own_grants_for_member(outsider, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.member_operating_mode(outsider),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.workspace_for_member(outsider, &cat, visibility, a.resource, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.visible_inventory_for_member(outsider, &cat, visibility, now),
        Err(StoreError::Denied)
    ));
    assert!(matches!(
        runtime.visible_inventory_for_member(user, &cat, visibility, now + 600),
        Err(StoreError::Denied)
    ));
    for (grant, resource, time) in [
        (files, a.resource, now),
        (visibility, Uuid::new_v4(), now),
        (visibility, a.resource, now + 600),
    ] {
        assert!(matches!(
            runtime.workspace(&ctx, &cat, grant, resource, time),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            runtime.workspace_for_member(user, &cat, grant, resource, time),
            Err(StoreError::Denied)
        ));
    }
    drop(engine);
}

#[test]
fn native_current_claimed_file_authority() {
    native_current_claimed_file_authority_for(false, false);
}

#[test]
fn native_current_claimed_file_write_authority() {
    native_current_claimed_file_authority_for(true, false);
}

#[test]
fn native_current_claimed_terminal_authority() {
    native_current_claimed_file_authority_for(true, true);
}

fn native_current_claimed_file_authority_for(write: bool, terminal: bool) {
    use arcum_domain::{
        common_authority::Target, enrollment::InstallClaim, execution_authority::Capability,
    };
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            access::{GrantManager, GrantRequest, ShipAccessStore},
            enrollment::ShipEnrollmentStore,
            runtime_registry::{Catalog, ShipRuntimeRegistry},
            ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use std::collections::HashSet;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap()).join(format!(
        "claim-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec![
        "enroll".to_string(),
        dbs.into(),
        "ship".into(),
        "private".into(),
    ];
    args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        ),
    };
    let connection = db.join("apps/ship/connection");
    let ep = Endpoint::read(&connection).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ep.socket.exists() {
        assert!(engine
            .process
            .as_mut()
            .unwrap()
            .try_wait()
            .unwrap()
            .is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }
    let ship = Uuid::new_v4();
    let user = Uuid::new_v4();
    let mid = Uuid::new_v4();
    let r = route(ship, &ep);
    let s = Session::open(&connection).unwrap();
    let t = s.bind(MEMBERSHIP_TABLE).unwrap();
    let ship_text = ship.to_string();
    let mid_text = mid.to_string();
    let user_text = user.to_string();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        2,
        &[
            ScalarRef::Text(&mid_text),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text(&user_text),
            ScalarRef::Text("MASTER"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();
    t.insert(
        *Uuid::new_v4().as_bytes(),
        1,
        &[
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship_text),
            ScalarRef::Text("3"),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
    )
    .unwrap();

    use arcum_domain::{
        common_authority::{ExecutionPolicy, Issuer},
        execution_authority::{Lease, Mode},
        inventory::ResourceType,
        typed_read::{OperationKind, ReadRequest, ReadTool},
    };
    use arcum_store::ship_authority::{
        leases::{CancelGrant, Phase},
        operating_policy::ShipPolicyStore,
        runtime_registry::{
            observation_bytes, HostObservation, ReadQuery, RegistryGrant, RuntimeBinding,
        },
    };
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let uid = Uuid::new_v4;
    // This mode transition occurs only on the disposable RACK, using normal
    // policy APIs and the resulting exact scope/revision.
    let go_mode = |mut route: RackRoute, mode, init| {
        let routes = RouteRegistry::validate(vec![route]).unwrap();
        let ctx = ShipAuthorityReader::open(&routes, route.scope, &connection)
            .unwrap()
            .memberships(route.scope)
            .unwrap()
            .select(user)
            .unwrap();
        let p = ShipPolicyStore::open(&routes, route.scope, &connection).unwrap();
        let fence = if init {
            p.initialization_fence(&ctx).unwrap()
        } else {
            p.load(&ctx).unwrap().1
        };
        route.scope = p
            .set_mode(&ctx, fence, uid(), mode, uid(), true, now())
            .unwrap()
            .scope;
        route
    };
    let r = go_mode(go_mode(r, Mode::Locked, true), Mode::Ready, false);
    let routes = RouteRegistry::validate(vec![r]).unwrap();
    let ctx = ShipAuthorityReader::open(&routes, r.scope, &connection)
        .unwrap()
        .memberships(r.scope)
        .unwrap()
        .select(user)
        .unwrap();
    let access = ShipAccessStore::open(&routes, r.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&routes, r.scope, &connection).unwrap();
    let enrollment = ShipEnrollmentStore::open(&routes, r.scope, &connection).unwrap();
    let capability = if terminal {
        Capability::TerminalOpen
    } else if write {
        Capability::FilesWrite
    } else {
        Capability::FilesRead
    };
    let device = arcum_domain::generate_connector_key();
    let issuer_key = arcum_domain::generate_connector_key();
    let issued = now();
    let token = enrollment
        .issue_install(&ctx, None, true, write, issued + 600, issued)
        .unwrap();
    let mut c = InstallClaim {
        token,
        name: "disposable-authority-fixture".into(),
        existing_resource: None,
        request: uid(),
        generation_id: uid(),
        connector: uid(),
        public_key: device.verifying_key().to_bytes(),
        signature: Vec::new(),
    };
    c.signature = arcum_domain::sign_connector(&device, &c.signing_bytes().unwrap()).to_vec();
    let registered = enrollment.redeem_install(c, now()).unwrap();
    let rid = registered.resource;
    let connector = registered.receipt.connector;
    let generation = registered.receipt.generation;
    let resource_type = ResourceType {
        id: "server".into(),
        version: 1,
    };
    let types = HashSet::from([resource_type.clone()]);
    let relations = HashSet::new();
    let tools = [ReadTool {
        id: uid(),
        resource_type,
        version: 1,
        adapter: uid(),
        adapter_version: 1,
        kind: if terminal {
            OperationKind::TerminalOpen
        } else if write {
            OperationKind::FileCreate
        } else {
            OperationKind::DirectoryList
        },
        active: true,
    }];
    let issuers = [Issuer {
        id: uid(),
        ship,
        generation: 1,
        public_key: issuer_key.verifying_key().to_bytes(),
        expires: now() + 600,
        active: true,
    }];
    let cat = Catalog {
        types: &types,
        relations: &relations,
        tools: &tools,
        issuers: &issuers,
    };
    let (inventory, fence) = runtime.inventory_snapshot(&ctx, &cat).unwrap();
    let resource = inventory
        .into_iter()
        .find(|r| r.record.id == rid)
        .unwrap()
        .record;
    let host_identity = [35; 32];
    let g = RegistryGrant {
        id: uid(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        resource: Some(rid),
        revision: 1,
        expires: now() + 600,
        active: true,
    };
    runtime
        .put_binding(
            &ctx,
            fence,
            &g,
            &cat,
            uid(),
            RuntimeBinding {
                id: uid(),
                ship,
                resource: rid,
                revision: 1,
                resource_revision: resource.revision,
                connector,
                generation,
                host_identity,
                issuer: issuers[0].clone(),
                active: true,
                policies: vec![ExecutionPolicy {
                    ship,
                    resource: rid,
                    capability,
                    revision: 1,
                    policy_revision: ctx.policy_revision(),
                    max_lease_seconds: 120,
                    concurrency_limit: 1,
                    maintenance_allowed: false,
                    active: true,
                }],
            },
            None,
            now(),
        )
        .unwrap();
    let manager = GrantManager {
        id: uid(),
        ship,
        membership: mid,
        membership_revision: ctx.membership_revision(),
        policy_revision: ctx.policy_revision(),
        revision: 1,
        target: Target::Ship,
        capabilities: vec![capability],
        expires: now() + 600,
        active: true,
    };
    let grant = access
        .issue_member_grant(
            &ctx,
            access.authority_fence(&ctx).unwrap(),
            &manager,
            &[resource],
            uid(),
            GrantRequest {
                id: uid(),
                user,
                target: Target::Resource(rid),
                capability,
                expires: now() + 480,
            },
            now(),
        )
        .unwrap();
    // This fixture has a properly initialized policy and a current grant.
    let bootstrap_at = now();
    let (boot_ctx, boot_mode, boot_grants, boot_fence) =
        runtime.member_bootstrap(user, bootstrap_at).unwrap();
    let (grants, grants_fence, grants_ship) =
        access.own_grants_for_member(user, bootstrap_at).unwrap();
    assert_eq!(boot_ctx.ship_id(), ship);
    assert_eq!(grants_ship, ship);
    assert_eq!(boot_mode, "READY");
    assert_eq!(boot_mode, runtime.member_operating_mode(user).unwrap().1);
    assert_eq!(boot_fence, grants_fence);
    assert_eq!(boot_grants, grants);
    assert!(boot_grants.iter().any(|g| g.id == grant.id));
    assert!(matches!(
        runtime.member_bootstrap(Uuid::new_v4(), bootstrap_at),
        Err(StoreError::Denied)
    ));

    let op = if terminal {
        ReadRequest::TerminalOpen { cols: 80, rows: 24 }
    } else if write {
        ReadRequest::FileCreate {
            path: "write-fixture.txt".into(),
            length: 0,
            content_digest: arcum_domain::execution_authority::operation_digest(&[]),
        }
    } else {
        ReadRequest::DirectoryList {
            path: None,
            max_entries: 8,
        }
    };
    let job = uid();
    let resolve = || {
        let t = now();
        let host = HostObservation {
            id: uid(),
            ship,
            resource: rid,
            connector,
            generation,
            host_identity,
            observed_at: t,
            expires: t + 120,
        };
        let sig = arcum_domain::sign_connector(&device, &observation_bytes(&host));
        runtime
            .resolve_operation(
                &ctx,
                &cat,
                &ReadQuery {
                    resource: rid,
                    tool: tools[0].id,
                    grant: grant.id,
                    job,
                    operation: &op,
                    observation: &host,
                    observation_signature: &sig,
                    independent_host_identity: host_identity,
                    allocation: None,
                    now: t,
                },
            )
            .unwrap()
    };
    // Refusing to sign must not consume the job, nonce or concurrency slot.
    let refused =
        resolve().admit_member_signed(&ctx, |_, _| Err::<(Lease, [u8; 64]), _>(StoreError::Denied));
    assert!(matches!(refused, Err(StoreError::Denied)));
    // The trusted signer receives the fresh fenced authority and clock, not
    // a client-supplied binding or a timestamp from before native reads.
    let (admitted, sig) = resolve()
        .admit_member_signed(&ctx, |current, issued_at| {
            let lease = Lease {
                binding: current.binding.clone(),
                nonce: uid(),
                issued_at,
                expires_at: current.valid_until.min(issued_at + 90),
            };
            let signature = arcum_domain::sign_connector(&issuer_key, &lease.signing_bytes());
            Ok::<_, StoreError>((lease, signature))
        })
        .unwrap();
    let lease = admitted.lease;
    assert!(lease.issued_at <= now());
    let dispatch = resolve().claim_member(&ctx, uid(), &sig).unwrap();
    let worker_key = device.verifying_key().to_bytes();
    if terminal {
        let current =
            || resolve().authorize_claimed_member_terminal(&ctx, &dispatch, &sig, &worker_key);
        assert_eq!(current().unwrap().binding, lease.binding);
        assert!(matches!(
            resolve().authorize_claimed_member_terminal(&ctx, &dispatch, &sig, &[99; 32]),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            resolve().authorize_claimed_member_read(&ctx, &dispatch, &sig),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            resolve().claimed_file_write_snapshot(&ctx, &dispatch, &sig, &worker_key),
            Err(StoreError::Denied)
        ));
        let mut changed = dispatch.clone();
        changed.operation = ReadRequest::TerminalOpen { cols: 81, rows: 24 };
        assert!(matches!(
            resolve().authorize_claimed_member_terminal(&ctx, &changed, &sig, &worker_key),
            Err(StoreError::Denied)
        ));
        let mut forged = sig;
        forged[0] ^= 1;
        assert!(matches!(
            resolve().authorize_claimed_member_terminal(&ctx, &dispatch, &forged, &worker_key),
            Err(StoreError::Denied)
        ));
        let lease_store = runtime.lease_store();
        let (before_cancel, fence) = lease_store.inspect(&ctx, job, false).unwrap();
        let cancel = lease_store
            .request_cancel(
                &ctx,
                fence,
                uid(),
                &CancelGrant {
                    id: uid(),
                    ship,
                    membership: mid,
                    membership_revision: ctx.membership_revision(),
                    policy_revision: ctx.policy_revision(),
                    job,
                    revision: 1,
                    expires: now() + 60,
                    active: true,
                },
                before_cancel.revision,
                now(),
            )
            .unwrap();
        assert_eq!(cancel.phase, Phase::CancelRequested);
        assert!(matches!(current(), Err(StoreError::Denied)));
        println!("PASS native terminal claim, exact dimensions, wrong device, forged signature, separate file/read denial and cancellation");
        return;
    }
    let snapshot = |d: &arcum_domain::typed_read::ReadDispatch, signature: &[u8; 64]| {
        if write {
            resolve().claimed_file_write_snapshot(&ctx, d, signature, &worker_key)
        } else {
            resolve().claimed_file_snapshot(&ctx, d, signature)
        }
    };
    let (snap, record, pin, tool, bound, policy, checked_at) =
        snapshot(&dispatch, &sig).unwrap().into_parts();
    if write {
        assert!(matches!(
            resolve().claimed_file_snapshot(&ctx, &dispatch, &sig),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            resolve().authorize_claimed_member_read(&ctx, &dispatch, &sig),
            Err(StoreError::Denied)
        ));
        assert!(matches!(
            resolve().claimed_file_write_snapshot(&ctx, &dispatch, &sig, &[99; 32]),
            Err(StoreError::Denied)
        ));
    } else {
        assert!(matches!(
            resolve().claimed_file_write_snapshot(&ctx, &dispatch, &sig, &worker_key),
            Err(StoreError::Denied)
        ));
        let checked = resolve()
            .authorize_claimed_member_read(&ctx, &dispatch, &sig)
            .unwrap();
        assert_eq!(checked.binding, lease.binding);
    }
    assert_eq!(snap.binding, lease.binding);
    assert_eq!(record.id, rid);
    assert_eq!(pin, tools[0]);
    assert_eq!(tool.id, tools[0].id);
    assert_eq!(bound.connector, connector);
    assert_eq!(bound.generation, generation);
    assert_eq!(policy.capability, capability);
    assert!(checked_at >= dispatch.claimed_at && checked_at < lease.expires_at);
    let mut substituted = dispatch.clone();
    substituted.request = uid();
    assert!(matches!(
        snapshot(&substituted, &sig),
        Err(StoreError::Denied)
    ));
    let mut forged = sig;
    forged[0] ^= 1;
    assert!(matches!(
        snapshot(&dispatch, &forged),
        Err(StoreError::Denied)
    ));
    let lease_store = runtime.lease_store();
    let (before_cancel, fence) = lease_store.inspect(&ctx, job, false).unwrap();
    let cancel = lease_store
        .request_cancel(
            &ctx,
            fence,
            uid(),
            &CancelGrant {
                id: uid(),
                ship,
                membership: mid,
                membership_revision: ctx.membership_revision(),
                policy_revision: ctx.policy_revision(),
                job,
                revision: 1,
                expires: now() + 60,
                active: true,
            },
            before_cancel.revision,
            now(),
        )
        .unwrap();
    assert_eq!(cancel.phase, Phase::CancelRequested);
    assert!(matches!(
        resolve().authorize_claimed_member_read(&ctx, &dispatch, &sig),
        Err(StoreError::Denied)
    ));
    assert!(matches!(snapshot(&dispatch, &sig), Err(StoreError::Denied)));
    println!(
        "PASS SSDB claimed snapshot; substituted dispatch, forged lease and cancelled job denied"
    );
}

#[test]
fn native_gateway_vault_reference_survives_sigkill() {
    use arcum_domain::connectors::{ConnectorRecord, ConnectorSource, ConnectorTransport};
    use arcum_store::route_registry::RouteRegistry;
    use arcum_store::ship_authority::{
        connectors::{GatewayProviderKind, ShipConnectorStore},
        ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
    };
    use std::os::unix::net::UnixStream;
    // This uses only synthetic reference metadata. It never creates, reads,
    // or substitutes a critical Vault secret, and never contacts a provider.
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("ARCUM_SSDB_BIN"));
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap())
        .join(format!("gw-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec![
        "enroll".to_string(),
        dbs.into(),
        "ship".into(),
        "private".into(),
    ];
    args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let connection = db.join("apps/ship/connection");
    let ep = Endpoint::read(&connection).unwrap();
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: None,
    };
    let launch = |engine: &mut Engine| {
        engine.process = Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(engine
                .process
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none());
            if UnixStream::connect(&ep.socket).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    launch(&mut engine);
    let ship = Uuid::new_v4();
    let master = Uuid::new_v4();
    let pilot = Uuid::new_v4();
    let ra = route(ship, &ep);
    let registry = RouteRegistry::validate(vec![ra]).unwrap();
    let session = Session::open(&connection)
        .unwrap()
        .bind(MEMBERSHIP_TABLE)
        .unwrap();
    let owner = ship.to_string();
    for (row, user, role) in [(2, master, "MASTER"), (3, pilot, "PILOT")] {
        let id = Uuid::new_v4().to_string();
        let user = user.to_string();
        session
            .insert(
                *Uuid::new_v4().as_bytes(),
                row,
                &[
                    ScalarRef::Text(&id),
                    ScalarRef::Text(&owner),
                    ScalarRef::Text(&user),
                    ScalarRef::Text(role),
                    ScalarRef::Text("ACTIVE"),
                    ScalarRef::Integer(1),
                ],
            )
            .unwrap();
    }
    session
        .insert(
            *Uuid::new_v4().as_bytes(),
            1,
            &[
                ScalarRef::Text(FENCE_ID),
                ScalarRef::Text(&owner),
                ScalarRef::Text("4"),
                ScalarRef::Text("FENCE"),
                ScalarRef::Text("ACTIVE"),
                ScalarRef::Integer(1),
            ],
        )
        .unwrap();
    let reader = ShipAuthorityReader::open(&registry, ra.scope, &connection).unwrap();
    let members = reader.memberships(ra.scope).unwrap();
    let master_ctx = members.select(master).unwrap();
    let pilot_ctx = members.select(pilot).unwrap();
    let source = ShipConnectorStore::open(&registry, ra.scope, &connection).unwrap();
    let record = ConnectorRecord {
        id: Uuid::new_v4(),
        ship_id: ship,
        name: "Lab metadata".into(),
        source: ConnectorSource::Custom,
        provider: "openai".into(),
        transport: ConnectorTransport::OpenAiCompatible,
        endpoint_url: "https://fixture.invalid/v1".into(),
        secret_ref_id: Some(Uuid::new_v4()),
        enabled: false,
        created_at: 1,
        updated_at: 1,
    };
    assert!(source
        .register_gateway_provider(&pilot_ctx, &record, GatewayProviderKind::OpenAi)
        .is_err());
    let binding = source
        .register_gateway_provider(&master_ctx, &record, GatewayProviderKind::OpenAi)
        .unwrap();
    assert!(binding.enabled);
    assert_eq!(
        source.list_connectors(&master_ctx).unwrap(),
        [record.clone()]
    );
    drop((source, reader, session));
    // Actual process death, not a clean stop of the disposable engine.
    let mut child = engine.process.take().unwrap();
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    launch(&mut engine);
    let reader = ShipAuthorityReader::open(&registry, ra.scope, &connection).unwrap();
    let ctx = reader
        .memberships(ra.scope)
        .unwrap()
        .select(master)
        .unwrap();
    let recovered = ShipConnectorStore::open(&registry, ra.scope, &connection).unwrap();
    let found = recovered
        .gateway_provider(&ctx, binding.id)
        .unwrap()
        .unwrap();
    assert_eq!(found.id, binding.id);
    assert_eq!(found.ship, ship);
    assert_eq!(found.kind, GatewayProviderKind::OpenAi);
    assert!(found.enabled);
    assert_eq!(found.revision, 1);
    // Reference survives, and cannot activate the legacy executor.
    assert_eq!(recovered.list_connectors(&ctx).unwrap(), [record.clone()]);
    recovered
        .disable_gateway_provider(&ctx, binding.id)
        .unwrap();
    let disabled = recovered
        .gateway_provider(&ctx, binding.id)
        .unwrap()
        .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.revision, 2);
    assert_eq!(recovered.list_connectors(&ctx).unwrap(), [record]);
    println!("PASS native Gateway reference survived SIGKILL; pilot denied, legacy connector disabled, revision advanced");
}

#[test]
fn native_phase8_enrollment_and_audit_survive_sigkill() {
    use arcum_domain::{
        enrollment::InstallClaim,
        execution_authority::Capability,
        inventory::ResourceType,
        server::{AgentAuditEvent, AgentEventKind, Observation, ServerMetrics},
    };
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            automation::ShipAutomationStore,
            enrollment::ShipEnrollmentStore,
            runtime_registry::{Catalog, ShipRuntimeRegistry},
            ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use std::collections::HashSet;
    use std::os::unix::net::UnixStream;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
    let expected = std::env::var("ARCUM_SSDB_SHA256").expect("qualified CLI digest");
    use sha2::{Digest, Sha256};
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
        expected
    );
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("private disposable lab"))
        .join(format!("p8-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    let mut args = vec![
        "enroll".to_string(),
        dbs.into(),
        "ship".into(),
        "private".into(),
    ];
    args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
    run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
    let mut table = vec!["table", dbs, "ship", "create", MEMBERSHIP_TABLE];
    table.extend(MEMBERSHIP_COLUMNS);
    run(&bin, &table);
    let connection = db.join("apps/ship/connection");
    let ep = Endpoint::read(&connection).unwrap();
    let mut engine = Engine {
        bin: bin.clone(),
        db: db.clone(),
        process: None,
    };
    let launch = |engine: &mut Engine| {
        engine.process = Some(
            Command::new(&bin)
                .args(["serve", dbs])
                .stdout(Stdio::null())
                .stderr(Stdio::from(
                    fs::File::create(parent.join("engine.log")).unwrap(),
                ))
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while UnixStream::connect(&ep.socket).is_err() {
            assert!(engine
                .process
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none());
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let kill = |engine: &mut Engine| {
        let mut c = engine.process.take().unwrap();
        c.kill().unwrap();
        assert!(!c.wait().unwrap().success());
    };
    launch(&mut engine);
    let ship = Uuid::new_v4();
    let user = Uuid::new_v4();
    let ra = route(ship, &ep);
    let registry = RouteRegistry::validate(vec![ra]).unwrap();
    let session = Session::open(&connection)
        .unwrap()
        .bind(MEMBERSHIP_TABLE)
        .unwrap();
    let owner = ship.to_string();
    let pilot = user.to_string();
    let mid = Uuid::new_v4().to_string();
    session
        .insert(
            *Uuid::new_v4().as_bytes(),
            2,
            &[
                ScalarRef::Text(&mid),
                ScalarRef::Text(&owner),
                ScalarRef::Text(&pilot),
                ScalarRef::Text("MASTER"),
                ScalarRef::Text("ACTIVE"),
                ScalarRef::Integer(1),
            ],
        )
        .unwrap();
    session
        .insert(
            *Uuid::new_v4().as_bytes(),
            1,
            &[
                ScalarRef::Text(FENCE_ID),
                ScalarRef::Text(&owner),
                ScalarRef::Text("3"),
                ScalarRef::Text("FENCE"),
                ScalarRef::Text("ACTIVE"),
                ScalarRef::Integer(1),
            ],
        )
        .unwrap();
    let context = || {
        ShipAuthorityReader::open(&registry, ra.scope, &connection)
            .unwrap()
            .memberships(ra.scope)
            .unwrap()
            .select(user)
            .unwrap()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ctx = context();
    let store = ShipEnrollmentStore::open(&registry, ra.scope, &connection).unwrap();
    let automation = ShipAutomationStore::open(&registry, ra.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&registry, ra.scope, &connection).unwrap();
    let key = arcum_domain::generate_connector_key();
    let token = store.issue_phase8_install(&ctx, 1, now + 600, now).unwrap();
    let mut claim = InstallClaim {
        token,
        name: "synthetic-native-phase8".into(),
        existing_resource: None,
        request: Uuid::new_v4(),
        generation_id: Uuid::new_v4(),
        connector: Uuid::new_v4(),
        public_key: key.verifying_key().to_bytes(),
        signature: vec![],
    };
    claim.signature = arcum_domain::sign_connector(&key, &claim.signing_bytes().unwrap()).to_vec();
    let receipt = store.redeem_phase8_install(claim.clone(), now).unwrap();
    assert!(receipt.receipt.ceiling.read_only);
    assert!(receipt
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesRead));
    assert!(!receipt
        .receipt
        .ceiling
        .capabilities
        .contains(&Capability::FilesWrite));
    let ev = automation.list_events(&ctx, 100).unwrap();
    assert!(ev
        .iter()
        .any(|e| e.id == claim.request && e.topic == "server.enrolled"));
    let types = HashSet::from([ResourceType {
        id: "server".into(),
        version: 1,
    }]);
    let relations = HashSet::new();
    let cat = Catalog {
        types: &types,
        relations: &relations,
        tools: &[],
        issuers: &[],
    };
    let mut sample = Observation {
        ship,
        resource: receipt.resource,
        connector: receipt.receipt.connector,
        generation: receipt.receipt.generation,
        observed_at: now,
        kernel: "synthetic".into(),
        architecture: "aarch64".into(),
        metrics: ServerMetrics {
            uptime_seconds: 42,
            logical_cpu_count: 2,
            memory_total_bytes: 100,
            memory_available_bytes: 50,
            cpu_total_ticks: 100,
            cpu_idle_ticks: 60,
            load_milli: [0, 0, 0],
        },
        signature: vec![],
    };
    sample.signature =
        arcum_domain::sign_connector(&key, &sample.signing_bytes().unwrap()).to_vec();
    runtime
        .verify_server_observation(user, &cat, &sample, now)
        .unwrap();
    let mut audit = AgentAuditEvent {
        id: Uuid::new_v4(),
        ship,
        resource: receipt.resource,
        connector: receipt.receipt.connector,
        generation: receipt.receipt.generation,
        observed_at: now,
        kind: AgentEventKind::Audit,
        code: "agent.lab_native_restart".into(),
        detail_digest: Some([42; 32]),
        signature: vec![],
    };
    audit.signature = arcum_domain::sign_connector(&key, &audit.signing_bytes().unwrap()).to_vec();
    runtime.record_agent_audit(user, &cat, &audit, now).unwrap();
    drop((store, automation, runtime, session));
    kill(&mut engine);
    launch(&mut engine);
    let ctx = context();
    let store = ShipEnrollmentStore::open(&registry, ra.scope, &connection).unwrap();
    let automation = ShipAutomationStore::open(&registry, ra.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&registry, ra.scope, &connection).unwrap();
    assert_eq!(
        store.phase8_install_receipt(claim.clone(), now).unwrap(),
        receipt
    );
    assert!(store.redeem_phase8_install(claim.clone(), now).is_err());
    assert!(
        store
            .phase8_identity_view(&ctx, receipt.resource, now)
            .unwrap()
            .active
    );
    assert!(automation
        .list_events(&ctx, 100)
        .unwrap()
        .iter()
        .any(|e| e.id == claim.request && e.topic == "server.enrolled"));
    assert!(runtime
        .list_agent_audit(&ctx)
        .unwrap()
        .iter()
        .any(|e| e.id == audit.id));
    assert!(runtime.record_agent_audit(user, &cat, &audit, now).is_err());
    let revoke = Uuid::new_v4();
    store
        .revoke_phase8_install(
            &ctx,
            receipt.resource,
            receipt.receipt.generation_id,
            revoke,
            now,
        )
        .unwrap();
    drop((store, automation, runtime));
    kill(&mut engine);
    launch(&mut engine);
    let ctx = context();
    let store = ShipEnrollmentStore::open(&registry, ra.scope, &connection).unwrap();
    let automation = ShipAutomationStore::open(&registry, ra.scope, &connection).unwrap();
    let runtime = ShipRuntimeRegistry::open(&registry, ra.scope, &connection).unwrap();
    assert!(
        !store
            .phase8_identity_view(&ctx, receipt.resource, now)
            .unwrap()
            .active
    );
    assert!(store.phase8_install_receipt(claim, now).is_err());
    assert!(automation
        .list_events(&ctx, 100)
        .unwrap()
        .iter()
        .any(|e| e.id == revoke && e.topic == "server.enrollment_revoked"));
    assert!(runtime
        .list_agent_audit(&ctx)
        .unwrap()
        .iter()
        .any(|e| e.id == audit.id));
    audit.id = Uuid::new_v4();
    audit.signature = arcum_domain::sign_connector(&key, &audit.signing_bytes().unwrap()).to_vec();
    assert!(runtime.record_agent_audit(user, &cat, &audit, now).is_err());
    assert!(runtime
        .verify_server_observation(user, &cat, &sample, now)
        .is_err());
    drop((store, automation, runtime));
    drop(engine);
    fs::remove_dir_all(&parent).unwrap();
    println!("NATIVE-PHASE8-ENROLLMENT-AUDIT-SIGKILL-PASS exact signed identity, enrollment event and audit survived; revocation and replay denied after second crash");
}


#[test]
fn native_human_invitation_cas_and_restart() {
    use arcum_domain::{ship::{PilotKind, ShipRole}, ship_invitation::{InvitationRequest, InvitationState}};
    use arcum_store::{
        route_registry::RouteRegistry,
        ship_authority::{
            automation::ShipAutomationStore,
            invitation::{InvitationAction, ShipInvitationStore},
            ShipAuthorityReader, FENCE_ID, MEMBERSHIP_COLUMNS, MEMBERSHIP_TABLE,
        },
    };
    use sha2::{Digest, Sha256};
    use std::os::unix::net::UnixStream;
    let bin = PathBuf::from(std::env::var_os("ARCUM_SSDB_BIN").expect("qualified CLI"));
    assert_eq!(
        format!("{:x}", Sha256::digest(fs::read(&bin).unwrap())),
        std::env::var("ARCUM_SSDB_SHA256").expect("qualified CLI digest")
    );
    let parent = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").expect("disposable lab"))
        .join(format!("inv-{}", &Uuid::new_v4().simple().to_string()[..12]));
    fs::create_dir(&parent).unwrap();
    let db = parent.join("db");
    let dbs = db.to_str().unwrap();
    run(&bin, &["init", dbs]);
    for name in ["ship-a", "ship-b"] {
        let mut args = vec!["enroll".to_string(), dbs.into(), name.into(), "private".into()];
        args.extend(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")));
        run(&bin, &args.iter().map(String::as_str).collect::<Vec<_>>());
        let mut table = vec!["table", dbs, name, "create", MEMBERSHIP_TABLE];
        table.extend(MEMBERSHIP_COLUMNS);
        run(&bin, &table);
    }
    let a = db.join("apps/ship-a/connection");
    let b = db.join("apps/ship-b/connection");
    let ea = Endpoint::read(&a).unwrap();
    let eb = Endpoint::read(&b).unwrap();
    let mut engine = Engine { bin: bin.clone(), db: db.clone(), process: None };
    let launch = |engine: &mut Engine| {
        engine.process = Some(Command::new(&bin)
            .args(["serve", dbs])
            .stdout(Stdio::null())
            .stderr(Stdio::from(fs::File::create(parent.join("engine.log")).unwrap()))
            .spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(20);
        while UnixStream::connect(&ea.socket).is_err() || UnixStream::connect(&eb.socket).is_err() {
            assert!(engine.process.as_mut().unwrap().try_wait().unwrap().is_none());
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(30));
        }
    };
    launch(&mut engine);
    let ship = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    let master = Uuid::new_v4();
    let crew = Uuid::new_v4();
    let ai = Uuid::new_v4();
    let revoked_human = Uuid::new_v4();
    let revoked_ai = Uuid::new_v4();
    let other = Uuid::new_v4();
    let seed = |connection: &Path, owner: Uuid, members: &[(Uuid, &str, &str)]| {
        let s = Session::open(connection).unwrap().bind(MEMBERSHIP_TABLE).unwrap();
        let owner = owner.to_string();
        for (i, (user, role, state)) in members.iter().enumerate() {
            s.insert(*Uuid::new_v4().as_bytes(), i as u64 + 2, &[
                ScalarRef::Text(&Uuid::new_v4().to_string()),
                ScalarRef::Text(&owner), ScalarRef::Text(&user.to_string()),
                ScalarRef::Text(role), ScalarRef::Text(state), ScalarRef::Integer(1),
            ]).unwrap();
        }
        s.insert(*Uuid::new_v4().as_bytes(), 1, &[
            ScalarRef::Text(FENCE_ID), ScalarRef::Text(&owner),
            ScalarRef::Text(&(members.len() + 2).to_string()),
            ScalarRef::Text("FENCE"), ScalarRef::Text("ACTIVE"), ScalarRef::Integer(1),
        ]).unwrap();
    };
    seed(&a, ship, &[
        (master, "MASTER", "ACTIVE"), (crew, "CREW", "ACTIVE"),
        (ai, "CREW:AI", "ACTIVE"), (revoked_human, "CREW", "REVOKED"),
        (revoked_ai, "CREW:AI", "REVOKED"),
    ]);
    seed(&b, foreign, &[(other, "MASTER", "ACTIVE")]);
    let ra = route(ship, &ea);
    let rb = route(foreign, &eb);
    let registry = RouteRegistry::validate(vec![ra, rb]).unwrap();
    let reader = ShipAuthorityReader::open(&registry, ra.scope, &a).unwrap();
    let members = reader.memberships(ra.scope).unwrap();
    let ctx = members.select(master).unwrap();
    let crew_ctx = members.select(crew).unwrap();
    let foreign_ctx = ShipAuthorityReader::open(&registry, rb.scope, &b).unwrap()
        .memberships(rb.scope).unwrap().select(other).unwrap();
    let store = ShipInvitationStore::open(&registry, ra.scope, &a).unwrap();
    let foreign_store = ShipInvitationStore::open(&registry, rb.scope, &b).unwrap();
    let request = || InvitationRequest {
        id: Uuid::new_v4(), recipient: Uuid::new_v4(), membership: Uuid::new_v4(),
        issued: 10, expires: 20,
    };
    let secret = [71; 32]; // disposable fixture only
    let revoked = request();
    assert!(store.issue(&crew_ctx, revoked, &secret).is_err());
    assert!(store.issue(&foreign_ctx, revoked, &secret).is_err());
    store.issue(&ctx, revoked, &secret).unwrap();
    let runtime = arcum_store::ship_authority::runtime_registry::ShipRuntimeRegistry::open(
        &registry, ra.scope, &a,
    ).unwrap();
    assert!(runtime.pilot_directory(&crew_ctx, 11).is_err());
    assert!(runtime.pilot_directory(&foreign_ctx, 11).is_err());
    let view = runtime.pilot_directory(&ctx, 11).unwrap();
    assert_eq!(view.pilots.len(), 3);
    assert!(view.pilots.iter().any(|m| m.user_id == ai && m.pilot_kind == PilotKind::AiAgent && m.active));
    assert_eq!(view.revoked_total, 2);
    assert_eq!(view.revoked.len(), 2);
    assert!(view.revoked.iter().any(|m| m.user_id == revoked_human && m.pilot_kind == PilotKind::Human && !m.active));
    assert!(view.revoked.iter().any(|m| m.user_id == revoked_ai && m.pilot_kind == PilotKind::AiAgent && !m.active));
    assert!(reader.memberships(ra.scope).unwrap().select(revoked_human).is_err());
    assert!(reader.memberships(ra.scope).unwrap().select(revoked_ai).is_err());
    assert_eq!(view.pending.len(), 1);
    assert_eq!(view.pending[0].id, revoked.id);
    let json = serde_json::to_string(&view).unwrap();
    assert!(!json.contains("digest") && !json.contains("secret"));
    assert!(runtime.pilot_directory(&ctx, 20).unwrap().pending.is_empty());
    let revoke_request = Uuid::new_v4();
    assert!(store.revoke(&crew_ctx, revoked.id, revoke_request, 12).is_err());
    store.revoke(&ctx, revoked.id, revoke_request, 12).unwrap();
    assert!(store.revoke(&ctx, revoked.id, revoke_request, 12).is_err());
    assert!(runtime.pilot_directory(&ctx, 13).unwrap().pending.is_empty());
    assert!(store.redeem_authenticated(revoked.id, Uuid::new_v4(), revoked.recipient, &secret, 15).is_err());
    let admission = request();
    store.issue(&ctx, admission, &secret).unwrap();
    assert!(store.issue(&ctx, admission, &secret).is_err());
    assert!(foreign_store.inspect(&foreign_ctx, admission.id).unwrap().is_none());
    for (recipient, key, now) in [
        (Uuid::new_v4(), secret, 15),
        (admission.recipient, [72; 32], 15),
        (admission.recipient, secret, 20),
    ] {
        assert!(store.redeem_authenticated(admission.id, Uuid::new_v4(), recipient, &key, now).is_err());
    }
    assert!(reader.memberships(ra.scope).unwrap().select(admission.recipient).is_err());
    // A duplicate immutable intent refuses the entire commit; no membership.
    assert!(store.redeem_authenticated(admission.id, revoked.id, admission.recipient, &secret, 15).is_err());
    assert_eq!(store.inspect(&ctx, admission.id).unwrap().unwrap().state, InvitationState::Pending);
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let run_claim = |store: ShipInvitationStore, barrier: std::sync::Arc<std::sync::Barrier>| {
        std::thread::spawn(move || {
            barrier.wait();
            store.redeem_authenticated(admission.id, Uuid::new_v4(), admission.recipient, &secret, 15)
        })
    };
    let left = run_claim(store.clone(), barrier.clone());
    let right = run_claim(store.clone(), barrier);
    let left = left.join().unwrap();
    let right = right.join().unwrap();
    assert_ne!(left.is_ok(), right.is_ok());
    let receipt = left.or(right).unwrap();
    assert_eq!(receipt.new_scope.policy_revision, 2);
    assert!(store.confirm_handover(&ctx, &receipt).is_err());
    assert!(reader.memberships(ra.scope).is_err());
    drop((reader, store, foreign_store));
    // Real engine death/restart; no replacement database.
    let mut child = engine.process.take().unwrap();
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    launch(&mut engine);
    let new_route = RackRoute { scope: receipt.new_scope, ..ra };
    let registry = RouteRegistry::validate(vec![new_route, rb]).unwrap();
    let reader = ShipAuthorityReader::open(&registry, receipt.new_scope, &a).unwrap();
    let members = reader.memberships(receipt.new_scope).unwrap();
    let ctx = members.select(master).unwrap();
    let pilot = members.select(admission.recipient).unwrap();
    assert_eq!(pilot.membership_id(), admission.membership);
    assert_eq!(pilot.role(), ShipRole::Crew);
    assert_eq!(pilot.pilot_kind(), PilotKind::Human);
    let store = ShipInvitationStore::open(&registry, receipt.new_scope, &a).unwrap();
    assert_eq!(store.inspect(&ctx, admission.id).unwrap().unwrap().state, InvitationState::Consumed);
    assert_eq!(store.reconcile(&ctx, receipt.intent.request).unwrap(), Some(receipt.intent));
    assert_eq!(store.confirm_handover(&ctx, &receipt).unwrap(), pilot);
    let current = arcum_store::ship_authority::runtime_registry::ShipRuntimeRegistry::open(
        &registry, receipt.new_scope, &a,
    ).unwrap();
    let directory = current.pilot_directory(&ctx, 16).unwrap();
    assert!(directory.pending.is_empty());
    assert!(directory.pilots.iter().any(|m| m.id == admission.membership));
    let login = |user, invitation, request, policy| {
        current.confirm_recipient_login(user, invitation, request, policy)
    };
    let policy = pilot.policy_revision();
    let user = pilot.user_id();
    let redeemed = receipt.intent.request;
    login(user, admission.id, redeemed, policy).unwrap();
    assert!(login(ctx.user_id(), admission.id, redeemed, policy).is_err());
    assert!(login(user, revoked.id, redeemed, policy).is_err());
    assert!(login(user, admission.id, admission.id, policy).is_err());
    assert!(login(user, admission.id, redeemed, policy - 1).is_err());
    let read = |actor, invitation, request| {
        current.confirmed_human_admission(actor, invitation, request)
    };
    assert_eq!(read(&ctx, admission.id, receipt.intent.request).unwrap(), pilot);
    assert!(read(&pilot, admission.id, receipt.intent.request).is_err());
    assert!(read(&ctx, revoked.id, receipt.intent.request).is_err());
    assert!(read(&ctx, admission.id, admission.id).is_err());
    assert!(read(&ctx, admission.id, Uuid::nil()).is_err());
    assert!(store.confirm_handover(&pilot, &receipt).is_err());
    let mut forged = receipt;
    forged.invitation.membership = Uuid::new_v4();
    assert!(store.confirm_handover(&ctx, &forged).is_err());
    let activity = ShipAutomationStore::open(&registry, receipt.new_scope, &a).unwrap();
    let events = activity.list_events(&ctx, 100).unwrap();
    for (id, topic) in [
        (revoked.id, "pilot.invitation_issued"),
        (revoke_request, "pilot.invitation_revoked"),
        (admission.id, "pilot.invitation_issued"),
        (receipt.intent.request, "pilot.invitation_redeemed"),
    ] {
        let matching: Vec<_> = events.iter().filter(|e| e.id == id).collect();
        assert_eq!(matching.len(), 1);
        assert_eq!(matching[0].topic, topic);
        assert_eq!(matching[0].authorized_by_master_id, Some(master));
        assert!(matching[0].payload_json.get("digest").is_none());
        assert!(matching[0].payload_json.get("secret").is_none());
    }
    let visible = activity.list_events(&pilot, 100).unwrap();
    assert!(visible.iter().any(|e| e.id == receipt.intent.request));
    assert!(!visible.iter().any(|e| e.id == revoked.id));
    drop(activity);
    assert_eq!(store.reconcile(&ctx, revoke_request).unwrap().unwrap().action, InvitationAction::Revoked);
    assert!(store.reconcile(&pilot, receipt.intent.request).is_err());
    assert!(store.redeem_authenticated(admission.id, Uuid::new_v4(), admission.recipient, &secret, 15).is_err());
    drop((store, reader));
    drop(engine);
    fs::remove_dir_all(&parent).unwrap();
}
