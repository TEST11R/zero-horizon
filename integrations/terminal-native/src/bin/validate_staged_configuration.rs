//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Called by the separately signed offline stage tool. Not an activation gate.
use serde_json::Value;
use std::path::Path;
use zh_terminal_native::{
    owner_private_pinned, validate_staged_configuration, Current, Digest32, LegacyTableContracts,
    OrdinaryRecoveryWitness,
};

fn main() {
    if run().is_err() {
        eprintln!("native mount validation refused");
        std::process::exit(1);
    }
}
fn run() -> Result<(), ()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 || args[3].len() != 64 {
        return Err(());
    }
    let root = Path::new(&args[1]);
    let plan_path = Path::new(&args[2]);
    if plan_path != root.join("native-stage-plan.json") {
        return Err(());
    }
    let mut pin: Digest32 = [0; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        let pair = args[3].get(i * 2..i * 2 + 2).ok_or(())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| ())?;
    }
    let raw = owner_private_pinned(plan_path, pin, 1048576).map_err(|_| ())?;
    let plan: Value = serde_json::from_slice(&raw).map_err(|_| ())?;
    if plan["format"] != "zh-terminal-native-stage-v1"
        || plan["destination_root"].as_str() != root.to_str()
    {
        return Err(());
    }
    let current: Current = serde_json::from_value(plan["current"].clone()).map_err(|_| ())?;
    let ordinary: OrdinaryRecoveryWitness =
        serde_json::from_value(plan["ordinary"].clone()).map_err(|_| ())?;
    let fence_path = root.join("legacy-vault-fence.json");
    let fence_hash = plan["vault_fence_sha256"].as_str().ok_or(())?;
    if fence_hash.len() != 64 {
        return Err(());
    }
    let mut fence_pin = [0; 32];
    for (i, byte) in fence_pin.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(fence_hash.get(i * 2..i * 2 + 2).ok_or(())?, 16).map_err(|_| ())?;
    }
    let fence: Value = serde_json::from_slice(
        &owner_private_pinned(&fence_path, fence_pin, 1048576).map_err(|_| ())?,
    )
    .map_err(|_| ())?;
    if fence["serving_authorized"] != false
        || fence["vault"]["fence_only"] != true
        || fence["source_manifest_sha256"] != plan["source_manifest_sha256"]
        || fence["native_critical_mount"] != plan["mounts"]["vault"]
    {
        return Err(());
    }
    let schema = fence["vault"]["schema_revision"].as_u64().ok_or(())?;
    let tables: LegacyTableContracts =
        serde_json::from_value(plan["tables"].clone()).map_err(|_| ())?;
    validate_staged_configuration(root, &current, &ordinary, schema, &tables).map_err(|_| ())
}
