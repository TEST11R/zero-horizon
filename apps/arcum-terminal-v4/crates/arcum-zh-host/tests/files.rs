// AI work, NOT RELEASE, not independently reviewed by a human specialist.
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

struct Task(PathBuf);
impl Drop for Task {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl Task {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("zh-files-{}", rand::random::<u128>()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn run(&self, mut input: Value, ok: bool) -> Value {
        input["workspace"] = json!(self.0.join("workspace"));
        let task = self.0.join(rand::random::<u64>().to_string());
        fs::create_dir(&task).unwrap();
        fs::write(task.join("input"), input.to_string()).unwrap();
        assert!(Command::new(env!("CARGO_BIN_EXE_zh-t4-worker"))
            .current_dir(&task)
            .status()
            .unwrap()
            .success());
        assert_eq!(fs::read(task.join("ready")).unwrap(), b"ready");
        let result: Value =
            serde_json::from_slice(&fs::read(task.join("result")).unwrap()).unwrap();
        assert_eq!(result["ok"], ok, "{input} -> {result}");
        result
    }
}

#[test]
fn bounded_workspace() {
    let task = Task::new();
    let root = task.0.join("workspace");
    fs::create_dir(&root).unwrap();
    fs::write(task.0.join("sample"), b"fixture").unwrap();
    std::os::unix::fs::symlink("..", root.join("alias")).unwrap();
    std::os::unix::fs::symlink("../sample", root.join("leaf")).unwrap();
    fs::write(task.0.join("second"), b"another").unwrap();
    fs::hard_link(task.0.join("second"), root.join("hard")).unwrap();
    task.run(
        json!({"zh_op":"file.write","path":"local","payload_hex":"61"}),
        true,
    );
    task.run(
        json!({"zh_op":"file.move","from":"local","to":"alias/new"}),
        false,
    );
    assert_eq!(fs::read(root.join("local")).unwrap(), b"a");
    for path in ["../sample", "alias/sample", "leaf", "hard"] {
        for op in ["file.read", "file.stat", "file.replace", "file.delete"] {
            task.run(json!({"zh_op":op,"path":path}), false);
        }
    }
    task.run(json!({"zh_op":"file.list","path":"alias"}), false);
    task.run(json!({"zh_op":"file.write","path":"alias/new"}), false);
    task.run(json!({"zh_op":"file.mkdir","path":"alias/new"}), false);
    task.run(
        json!({"zh_op":"file.move","from":"alias/sample","to":"x"}),
        false,
    );
    task.run(json!({"zh_op":"file.delete","path":"."}), false);
    assert_eq!(fs::read(task.0.join("sample")).unwrap(), b"fixture");
    assert!(!task.0.join("new").exists());
}

#[test]
fn workspace_crud() {
    let task = Task::new();
    let create = json!({"zh_op":"file.write","path":"dir/a","payload_hex":"61"});
    task.run(create.clone(), true);
    task.run(create, false);
    assert_eq!(
        task.run(json!({"zh_op":"file.read","path":"dir/a"}), true)["bytes_hex"],
        "61"
    );
    let mut replace =
        json!({"zh_op":"file.replace","path":"dir/a","payload_hex":"62","expected_digest":"bad"});
    task.run(replace.clone(), false);
    replace["expected_digest"] =
        json!("ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb");
    task.run(replace, true);
    task.run(
        json!({"zh_op":"file.move","from":"dir/a","to":"dir/b"}),
        true,
    );
    assert_eq!(fs::read(task.0.join("workspace/dir/b")).unwrap(), b"b");
    task.run(json!({"zh_op":"file.delete","path":"dir/b","expected_digest":"3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d"}), true);
    task.run(json!({"zh_op":"file.delete","path":"dir"}), true);
    task.run(json!({"zh_op":"file.list"}), true);
    task.run(json!({"zh_op":"file.delete","path":"."}), false);
}
