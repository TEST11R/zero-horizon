"""Test-only synthetic compiler/feature receipt fields, never build evidence."""
def add(receipt):
    record = {"release": "1.89.0", "commit_hash": "c"*40,
              "host": "aarch64-unknown-linux-gnu", "executable_sha256": "d"*64}
    receipt["build_provenance"] = {
        "format": "cargo-resolved-artifact-v1",
        "toolchain": {"cargo": dict(record), "rustc": dict(record)},
        "amf_canonical_runtime_features": ["external-auth"],
    }
    for name, artifact in receipt["artifacts"].items():
        if name in {"ssdb", "ssdb-legacy-stage"}:
            continue
        if name in {"mini-horizon-runtime-amf", "zh-segmented-import"}:
            features = ["external-auth", "native-durable", "platform-gateway"]
        elif name in {"arcum-zh-host", "zh-t4-worker"}:
            features = ["native-grid"]
        else:
            features = []
        artifact.update(resolved_features=features, artifact_fresh=False)
