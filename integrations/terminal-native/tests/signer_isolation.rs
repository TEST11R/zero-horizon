//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Exercise the real native session loader without network or key issuance.
use libssdb::client::{Endpoint, Profile, TableBinding};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};
use zh_terminal_native::{
    open, open_ordinary_recovery, Current, OrdinaryRecoveryWitness, Refusal, StorePin,
    TableGeneration,
};
fn put(path: &Path, data: &[u8]) -> [u8; 32] {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(data)
        .unwrap();
    Sha256::digest(data).into()
}
#[test]
fn missing_vault_signer_only_blocks_full_open() {
    let d = std::env::temp_dir().join(format!("zh-no-vault-signer-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    let lane = |n: u8| {
        let path = d.join(format!("connection{n}"));
        let key = d.join(format!("fixture{n}"));
        if n != 4 {
            put(&key, &[n; 32]);
        }
        let ep = Endpoint {
            socket: d.join("unused"),
            key,
            uid: 1,
            gid: 1,
            reception: [1; 16],
            principal: [n; 16],
            read_delegation: [3; 16],
            write_delegation: [4; 16],
            building: [5; 16],
            floor: [6; 16],
            flat: [n; 16],
            epoch: 1,
            policy_epoch: 1,
            table: 1,
            request_bytes: 1024,
            output_bytes: 2048,
            records: 32,
            profile: if n == 4 {
                Profile::Vault
            } else {
                Profile::Private
            },
            tables: vec![TableBinding {
                name: "test".into(),
                id: 1,
                read: [3; 16],
                write: [4; 16],
                columns: 2,
                revision: 1,
            }],
        };
        ep.write(&path).unwrap();
        let identity = json!({"building":ep.building,"flat":ep.flat,"principal":ep.principal,"epoch":1,"policy_epoch":1});
        (
            json!({"connection":path,"route":{"identity":identity}}),
            StorePin {
                route_identity: identity,
                descriptor: Sha256::digest(fs::read(path).unwrap()).into(),
                epoch: 1,
                policy_epoch: 1,
            },
        )
    };
    let [(mut bridge, ship_store), (admin, admin_store), (commercial, commercial_store), (mut vault, vault_store), (radio, radio_store)] =
        [1, 2, 3, 4, 5].map(lane);
    let host = [8u8; 32];
    put(&d.join("host-identity"), &host);
    let ids = json!({"host_identity":host,"generation":1,"ship":"s","master":"m","resource":"r","connector":"c","platform":"p"});
    vault["key_path"] = json!(d.join("vault.key"));
    bridge["observation_master"] = json!("m");
    bridge["vault"] = vault;
    bridge["commercial"] = commercial.clone();
    bridge["radio"] = radio;
    let current = Current {
        generation: 1,
        ids: put(&d.join("ids.json"), ids.to_string().as_bytes()),
        bridge: put(&d.join("bridge.json"), bridge.to_string().as_bytes()),
        admin: put(
            &d.join("admin.json"),
            json!({"authority":admin,"sources":[commercial]})
                .to_string()
                .as_bytes(),
        ),
        vault_key: put(&d.join("vault.key"), &[7; 32]),
        ship_store,
        admin_store,
        commercial_store,
        vault_store,
        radio_store,
    };
    let pins = || {
        vec![TableGeneration {
            name: "test".into(),
            generation: 1,
            schema_revision: 1,
        }]
    };
    let witness = OrdinaryRecoveryWitness {
        enrollment_generation: 1,
        ship: pins(),
        admin: pins(),
        commercial: pins(),
        radio: pins(),
    };
    assert!(matches!(open(&d, &current), Err(Refusal::Session)));
    // An invalid request ID stops before socket I/O, after opening all four
    // ordinary signers and validating every descriptor and table stamp.
    let mut calls = 0;
    assert!(matches!(
        open_ordinary_recovery(&d, &current, &witness, || {
            calls += 1;
            [0; 16]
        }),
        Err(Refusal::Recovery)
    ));
    assert_eq!(calls, 1);
    assert!(!d.join("fixture4").exists());
    let mut stale = current;
    stale.vault_store.epoch += 1;
    assert!(matches!(
        open_ordinary_recovery(&d, &stale, &witness, || panic!("stale")),
        Err(Refusal::Descriptor)
    ));
    fs::remove_dir_all(d).unwrap();
}
