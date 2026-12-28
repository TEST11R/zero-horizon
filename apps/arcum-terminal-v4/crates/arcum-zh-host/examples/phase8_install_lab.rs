//! Disposable fixture only: actual bridge provisioner, signed lab installer.
#[allow(dead_code)]
#[path = "../src/provision.rs"]
mod provision;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};
#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args_os().collect();
    assert_eq!(args.len(), 3);
    let state = PathBuf::from(&args[1]);
    assert!(state.is_absolute());
    if args[2] == "verify-vault" {
        assert!(
            state
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("phase8-tls-fixture."))
        );
        use arcum_store::{mapper::RackRoute, route_registry::RouteRegistry, vault::VaultStore};
        let c: serde_json::Value =
            serde_json::from_slice(&fs::read(state.join("bridge.json")).unwrap()).unwrap();
        let route: RackRoute = serde_json::from_value(c["vault"]["route"].clone()).unwrap();
        let connection: PathBuf = serde_json::from_value(c["vault"]["connection"].clone()).unwrap();
        let key_path: PathBuf = serde_json::from_value(c["vault"]["key_path"].clone()).unwrap();
        let reg = RouteRegistry::validate_vault_lab(vec![route]).unwrap();
        let vault = VaultStore::open(&reg, route.scope, &connection, &key_path).unwrap();
        let mut raw = Vec::new();
        std::io::stdin().take(4096).read_to_end(&mut raw).unwrap();
        let expected: std::collections::HashMap<String, String> =
            serde_json::from_slice(&raw).unwrap();
        raw.fill(0);
        let list = vault.list_secret_metadata(route.scope.tenant).unwrap();
        for (label, value) in expected {
            let matches = list.iter().filter(|m| m.label == label).collect::<Vec<_>>();
            assert_eq!(matches.len(), 1);
            let mut actual = vault
                .resolve_secret(route.scope.tenant, matches[0].secret_id)
                .unwrap();
            assert!(actual == value.as_bytes());
            actual.fill(0);
        }
        println!("PHASE8-INDEPENDENT-DURABLE-VAULT-READBACK-PASS");
        return;
    }
    assert!(!state.exists());
    let source = PathBuf::from(&args[2]);
    provision::provision(
        &state,
        "https://127.0.0.1:39444",
        "https://127.0.0.1:39445",
        "127.0.0.1:18792",
        "127.0.0.1:18793",
    )
    .unwrap();
    let bytes = fs::read(source).unwrap();
    let artifact = state.join("signed-fixture-connector");
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&artifact)
        .unwrap();
    out.write_all(&bytes).unwrap();
    out.sync_all().unwrap();
    drop(out);
    let hash = hex::encode(Sha256::digest(&bytes));
    let arch = std::env::consts::ARCH;
    let origin = "https://127.0.0.1:39444";
    let manifest = format!(
        "arcum-v4/phase8-installer/v1\0{origin}\n{arch}\n{hash}\n{}\narcum-enroll\n/v4/enroll/exchange\n/v4/agent/heartbeat\n",
        bytes.len()
    );
    let key = arcum_domain::generate_connector_key();
    let config = state.join("bridge.json");
    let mut c: serde_json::Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    c["phase8_installer"] = serde_json::json!({"artifact":artifact,"architecture":arch,"sha256":hash,
        "signer_public_key":hex::encode(key.verifying_key().to_bytes()),
        "signature":hex::encode(arcum_domain::sign_connector(&key,manifest.as_bytes()))});
    fs::write(&config, serde_json::to_vec(&c).unwrap()).unwrap();
    arcum_control::native_runtime::serve_native(&config)
        .await
        .unwrap();
}
