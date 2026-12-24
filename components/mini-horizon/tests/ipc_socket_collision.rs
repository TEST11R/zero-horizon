// AI work, NOT RELEASE, not independently reviewed by a human specialist.
#![cfg(unix)]

use mini_horizon_v2::ipc::require_unused_socket_path;
use std::{fs, io, os::unix::fs::symlink, process::Command};

#[test]
fn occupied_runtime_paths_are_preserved_before_startup() {
    let root = std::env::temp_dir().join(format!("zh-ipc-collision-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let socket = root.join("runtime.sock");
    let status = root.join("status.json");
    let seed = root.join("runtime.seed");
    let data = root.join("state");
    let target = root.join("missing-target");
    fs::write(&status, b"existing instance status").unwrap();
    assert!(require_unused_socket_path(&socket).is_ok());

    let run = || {
        let output = Command::new(env!("CARGO_BIN_EXE_mini-horizon-runtime"))
            .arg("--mode")
            .arg("host-os")
            .arg("--socket")
            .arg(&socket)
            .arg("--status-file")
            .arg(&status)
            .arg("--seed-file")
            .arg(&seed)
            .arg("--data-dir")
            .arg(&data)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("existing entry preserved"));
        assert_eq!(fs::read(&status).unwrap(), b"existing instance status");
        assert!(!seed.exists());
        assert!(!data.exists());
        assert_eq!(
            require_unused_socket_path(&socket).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    };

    fs::write(&socket, b"existing bytes").unwrap();
    run();
    assert_eq!(fs::read(&socket).unwrap(), b"existing bytes");
    fs::remove_file(&socket).unwrap();

    symlink(&target, &socket).unwrap();
    run();
    assert_eq!(fs::read_link(&socket).unwrap(), target);
    assert!(!target.exists());
    fs::remove_file(&socket).unwrap();

    fs::create_dir(&socket).unwrap();
    run();
    assert!(socket.is_dir());
    fs::remove_dir_all(&root).unwrap();
}
