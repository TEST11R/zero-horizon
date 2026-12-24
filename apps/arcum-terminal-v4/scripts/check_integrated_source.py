"""AI work, NOT RELEASE, not independently reviewed by a human specialist."""
import hashlib
import tomllib


def check_source(root, surface):
    def require(condition, detail):
        if not condition:
            raise SystemExit("integrated libssdb mismatch: " + detail)

    def read(path):
        return tomllib.loads((root / path).read_text())

    pin = surface["active_ssdb_source"]
    require(pin["kind"] == "integrated-local-adapter" and pin["canonical_grid_active"] is False,
            "backend identity")
    cargo = read("Cargo.toml")
    ws = cargo["workspace"]
    require("crates/libssdb" in ws["members"] and ws["dependencies"]["libssdb"] ==
            {"path": "crates/libssdb", "default-features": False}, "workspace source")
    require("patch" not in cargo and "replace" not in cargo, "source overrides")
    expected = {
        ("crates/arcum-connector", "dev-dependencies"): {"workspace": True},
        ("crates/arcum-zh-host", "dependencies"): {"path": "../libssdb"},
        ("crates/arcum-store", "dependencies"): {"workspace": True, "features": ["client"]},
        ("crates/arcum-store", "dev-dependencies"): {"workspace": True, "features": ["client"]},
    }
    for member in ws["members"]:
        manifest = read(member + "/Cargo.toml")
        for group in [manifest, *manifest.get("target", {}).values()]:
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                for name, dep in group.get(section, {}).items():
                    if name == "libssdb" or isinstance(dep, dict) and dep.get("package") == "libssdb":
                        require(group is manifest and name == "libssdb" and
                                expected.pop((member, section), None) == dep, member + " dependency")
    require(not expected, "missing direct consumer")
    locked = [p for p in read("Cargo.lock")["package"] if p["name"] == "libssdb"]
    require(locked == [{"name": "libssdb", "version": "0.1.0", "dependencies": ["serde", "serde_json"]}],
            "lock source or package")
    adapter = root / "crates/libssdb"
    require(adapter.resolve() == adapter, "aliased adapter")
    files = {}
    for path in adapter.rglob("*"):
        require(not path.is_symlink(), "symlink")
        if path.is_dir():
            continue
        require(path.is_file(), "special file")
        files[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    require(files == pin["files"] and set(files) == {
        "crates/libssdb/Cargo.toml", "crates/libssdb/src/client.rs", "crates/libssdb/src/lib.rs"
    }, "source inventory or SHA-256")
