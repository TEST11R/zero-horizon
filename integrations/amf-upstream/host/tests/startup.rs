use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "zh-amf-startup-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
    fn config(&self) -> PathBuf {
        self.0.join("connection.json")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(f: &Fixture, path: &Path, check: bool) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_arcum-zh-host"));
    cmd.env_clear()
        .env("ZH_T4_STATE", f.state())
        .env("ZH_AMF_CONNECTION_FILE", path)
        .env("ZH_AMF_TENANT", "tenant-a")
        .env("ZH_TENANT", "tenant-a")
        .env("ZH_AMF_ROUTER", "router-a")
        .env("ZH_AMF_SHIP", "11111111-1111-4111-8111-111111111111")
        .env("ZH_AMF_TABLE", "amf");
    if check {
        cmd.arg("--check-amf");
    }
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert!(
        !f.state().exists(),
        "failed startup must not provision the host"
    );
    assert!(out.stdout.is_empty());
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn missing_canonical_connection_stays_closed_after_restart() {
    let f = Fixture::new();
    for check in [true, false, false] {
        assert!(run(&f, &f.config(), check).contains("connection unavailable"));
    }
}

#[test]
fn configuration_does_not_admit_unsafe_or_invalid_files() {
    let f = Fixture::new();
    assert!(run(&f, Path::new("relative.json"), true).contains("invalid AMF configuration"));
    fs::write(f.config(), b"not a connection; fixture nonsecret").unwrap();
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(run(&f, &f.config(), false).contains("private regular file"));
    fs::set_permissions(f.config(), fs::Permissions::from_mode(0o600)).unwrap();
    let alias = f.0.join("alias.json");
    std::os::unix::fs::symlink(f.config(), &alias).unwrap();
    assert!(run(&f, &alias, false).contains("private regular file"));
    let stderr = run(&f, &f.config(), false);
    assert!(stderr.contains("canonical AMF storage unavailable"));
    assert!(!stderr.contains("fixture nonsecret"));
}
