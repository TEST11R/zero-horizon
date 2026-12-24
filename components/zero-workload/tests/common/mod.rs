#![allow(dead_code)]

use std::collections::BTreeMap;
use std::time::Duration;
use zero_workload::contract::{
    CONTRACT_VERSION, EffectClass, OperatingMode, ResourceCeilings, SecurityRequirement,
    SpawnRequest, WorkloadBinding,
};

pub fn helper() -> String {
    env!("CARGO_BIN_EXE_zw-test-helper").to_owned()
}

pub fn binding(app: &str, generation: u64) -> WorkloadBinding {
    WorkloadBinding {
        tenant: "tenant.one".into(),
        app: app.into(),
        publisher: "publisher.one".into(),
        manifest_id: "manifest.one".into(),
        manifest_version: "1.0.0".into(),
        provider: "provider.shared".into(),
        capability: "cap.exec".into(),
        policy_generation: generation,
        task_attempt: 1,
    }
}

pub fn host_spawn(app: &str, helper_args: &[&str], deadline: Duration) -> SpawnRequest {
    SpawnRequest {
        contract_version: CONTRACT_VERSION,
        mode: OperatingMode::HostOs,
        required_profile: SecurityRequirement::HostManaged,
        binding: binding(app, 1),
        executable: helper(),
        args: helper_args
            .iter()
            .map(|value| (*value).to_owned())
            .collect(),
        env: BTreeMap::new(),
        deadline,
        resources: ResourceCeilings::default(),
        effect: EffectClass::NonIdempotent,
    }
}

pub fn zero_spawn(app: &str) -> SpawnRequest {
    let mut request = host_spawn(app, &["exit", "0"], Duration::from_secs(2));
    request.mode = OperatingMode::ZeroNative;
    request.required_profile = SecurityRequirement::ZeroProtected;
    request
}
