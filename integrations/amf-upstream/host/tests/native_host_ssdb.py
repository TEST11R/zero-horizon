"""AI work, NOT RELEASE, not independently reviewed by a human specialist.

Disposable native SSDB + real optional Terminal host discovery. Run as a
non-root user inside a dedicated network namespace with loopback enabled.
No production descriptor, keys, ports, workspace or destination is used.
"""
import hashlib
import http.client
import json
import os
import re
from pathlib import Path
import shutil
import signal
import ssl
import subprocess
import tempfile
import time
import uuid

PIN = "4b79b000835cc84a01c6c8a5a068a22e679b6ccc"
TREE = "384df5bb3122d1bb7a8ee4aeb58777317edb4d3f"


def stage(root, binary_var, digest_var, name):
    src = Path(os.environ[binary_var]).resolve(strict=True)
    dst = root / name
    shutil.copyfile(src, dst)
    dst.chmod(0o700)
    assert hashlib.sha256(dst.read_bytes()).hexdigest() == os.environ[digest_var]
    return dst


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, **kwargs)


def stop_child(child, group=False):
    if child is None:
        return
    if group:
        try:
            os.killpg(child.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    elif child.poll() is None:
        child.terminate()
    try:
        child.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if group:
            os.killpg(child.pid, signal.SIGKILL)
        else:
            child.kill()
        child.wait(timeout=5)


def rpc(method, token, params=None, tls=None):
    conn = (http.client.HTTPSConnection("127.0.0.1", 39444, timeout=10, context=tls)
            if tls is not None else http.client.HTTPConnection("127.0.0.1", 18792, timeout=10))
    try:
        conn.request("POST", "/v4/mcp", json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {},
        }), {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        return response.status, json.loads(raw) if response.status == 200 else {}
    finally:
        conn.close()


def check(root):
    v2 = Path(os.environ["AMF_V2_SOURCE"]).resolve(strict=True)
    assert run(["git", "-C", v2, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() == PIN
    assert run(["git", "-C", v2, "rev-parse", "HEAD^{tree}"], capture_output=True, text=True).stdout.strip() == TREE
    assert not run(["git", "-C", v2, "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    cli = stage(root, "SSDB_BIN", "SSDB_SHA256", "ssdb-cli")
    host = stage(root, "AMF_HOST_BIN", "AMF_HOST_SHA256", "arcum-zh-host")
    db = root / "db"
    state = root / "state"
    (root / "fixture-marker").write_text("AMF_DISPOSABLE_NATIVE_V1\n")
    run([cli, "init", db], stdout=subprocess.DEVNULL)
    connection = Path(run([
        cli, "enroll", db, "amflab", "private", "wake_maximum=100",
        "records=64", "first_row=1", "last_row=18446744073709551615",
    ], capture_output=True, text=True).stdout.strip()).resolve(strict=True)
    assert connection.is_relative_to(db.resolve())
    run([cli, "table", db, "amflab", "create", "amf-lab", "!text", "bytes"],
        stdout=subprocess.DEVNULL)
    seed = root / "app.seed"
    seed.write_bytes(os.urandom(32))
    seed.chmod(0o600)
    engine = terminal = None

    def start_engine():
        proc = subprocess.Popen([cli, "serve", db], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(150):
            if (db / "apps/amflab/nsoe.sock").is_socket():
                return proc
            if proc.poll() is not None:
                raise RuntimeError("synthetic native engine exited")
            time.sleep(0.1)
        stop_child(proc)
        raise TimeoutError("synthetic engine startup")

    def stop_engine(proc):
        run([cli, "stop", db], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc.wait(timeout=20)
        assert proc.returncode == 0

    def phase(name):
        env = dict(os.environ, AMF_LAB_ROOT=str(root), AMF_LAB_CONNECTION=str(connection),
                   AMF_LAB_PHASE=name)
        run(["cargo", "test", "--locked", "--offline", "--lib",
             "tests::native_ssdb_disposable_restart", "--", "--ignored", "--exact"],
            cwd=v2 / "canonical-runtime", env=env)

    config = dict(os.environ,
                  ZH_T4_STATE=str(state), ZH_T4_WORKSPACE=str(root / "workspace"),
                  ZH_T4_APP_SEED=str(seed), ZH_T4_MH_SOCKET=str(root / "no-live-runtime.sock"),
                  ZH_T4_USER_BIND="127.0.0.1:18792", ZH_T4_ADMIN_BIND="127.0.0.1:18793",
                  ZH_T4_USER_ORIGIN="https://127.0.0.1:39444",
                  ZH_T4_ADMIN_ORIGIN="https://127.0.0.1:39445",
                  ZH_TENANT="tenant-a", ZH_AMF_TENANT="tenant-a",
                  ZH_AMF_ROUTER="router-a", ZH_AMF_TABLE="amf-lab",
                  ZH_AMF_CONNECTION_FILE=str(connection),
                  ZH_AMF_SHIP=str(uuid.UUID(int=0)))
    config.pop("ZH_T4_RUNTIME_PUBLIC_KEY_HEX", None)
    config.pop("ZH_AMF_CPU_LAB_ROOT", None)
    cpu = os.environ.get("AMF_TEST_CPU") == "1"
    if cpu:
        # Build before the disposable engine and short-lived grant are started.
        subprocess.run(["cargo", "test", "--offline", "--locked", "--features", "cpu-lab",
                        "--bin", "arcum-zh-host", "--no-run"],
                       cwd=Path(__file__).resolve().parents[1], check=True, timeout=600)
    if cpu and "AMF_STAGED_PREFIX" not in os.environ:
        raise RuntimeError("CPU qualification requires staged HTTPS launcher")
    launcher = host
    tls = None
    if "AMF_STAGED_PREFIX" in os.environ:
        source = Path(os.environ["AMF_STAGED_PREFIX"]).resolve(strict=True)
        receipt = json.loads((source / "build-receipt.json").read_text())
        assert receipt["mode"] == ("amf-cpu-lab" if cpu else "amf")
        assert receipt["manifest"] == "integrations/amf-upstream/host/Cargo.toml"
        assert receipt["release_signed"] is False and receipt["activation_authorized"] is False
        assert receipt["binary_sha256"] == os.environ["AMF_HOST_SHA256"]
        prefix = root / "prefix"
        (prefix / "bin").mkdir(parents=True)
        shutil.copyfile(host, prefix / "bin/arcum-zh-host")
        (prefix / "bin/arcum-zh-host").chmod(0o700)
        for name in ("zero-horizon-terminal-v4", "zero-horizon-tls-proxy"):
            src = source / "bin" / name
            dst = prefix / "bin" / name
            shutil.copyfile(src, dst)
            dst.chmod(0o700)
            assert hashlib.sha256(dst.read_bytes()).hexdigest() == receipt["launcher_sha256"][name]
        cert, key = root / "cert.pem", root / "key.pem"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", key, "-out", cert, "-days", "1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        config.update(ZH_PREFIX=str(prefix), ZH_DATA_DIR=str(root / "data"),
                      ZH_RUN_DIR=str(root / "run"), ZH_PANEL_CERT=str(cert),
                      ZH_PANEL_KEY=str(key), ZH_T4_HOST="127.0.0.1")
        launcher = prefix / "bin/zero-horizon-terminal-v4"
        tls = ssl.create_default_context(cafile=str(cert))

    def check_preflight():
        result = run([host, "--check-amf"], env=config, capture_output=True, text=True)
        assert "canonical amf catalogue preflight passed" in result.stdout.lower()
        wrong = subprocess.run([host, "--check-amf"], env=dict(config, ZH_AMF_ROUTER="router-b"),
                               capture_output=True, text=True, timeout=30)
        assert wrong.returncode != 0 and "catalogue unavailable" in wrong.stderr

    def start_host():
        host_log = root / "host.log"
        with host_log.open("wb") as log:
            proc = subprocess.Popen([launcher], env=config, stdout=log, stderr=log, start_new_session=True)
        for _ in range(600):
            if proc.poll() is not None:
                lines = host_log.read_text(errors="replace").splitlines()
                safe = [re.sub(r"[A-Za-z0-9_=-]{32,}", "[redacted]", line) for line in lines
                        if line.startswith(("arcum-zh-host", "native bridge", "native admin", "thread '"))]
                raise RuntimeError("optional host exited: " + "; ".join(safe[-12:]))
            try:
                conn = (http.client.HTTPSConnection("127.0.0.1", 39444, timeout=2, context=tls)
                        if tls is not None else http.client.HTTPConnection("127.0.0.1", 18792, timeout=2))
                conn.request("GET", "/health")
                ready = conn.getresponse().status == 200
                conn.close()
                if ready:
                    return proc
            except OSError:
                pass
            time.sleep(0.1)
        stop_child(proc, group=True)
        raise TimeoutError("optional host startup")

    def observe():
        token = (state / "user.token").read_text().strip()
        assert rpc("amf/status", "00" * 32, tls=tls)[0] == 401
        status, reply = rpc("amf/status", token, tls=tls)
        assert status == 200 and reply["result"]["revision"] == 7
        assert reply["result"]["anp_ready"] is False
        digest = reply["result"]["digest"]
        request = dict(service="inventory", operation="tools/call:lookup", payload=[123,125],
                       revision=7, digest=digest, nonce=[23]*16, expires=int(time.time())+10)
        status, reply = rpc("amf/call", token, request, tls=tls)
        assert status in (401,403) or (status == 200 and "error" in reply)
        return digest

    try:
        engine = start_engine()
        phase("seed")
        check_preflight()
        assert not state.exists(), "preflight must not provision host"
        wrong_ship = subprocess.run([host], env=config, capture_output=True, text=True, timeout=90)
        assert wrong_ship.returncode != 0 and "enrolled Ship do not match" in wrong_ship.stderr
        config["ZH_AMF_SHIP"] = json.loads((state / "ids.json").read_text())["ship"]
        terminal = start_host()
        digest = observe()
        stop_child(terminal, group=True)
        terminal = None
        stop_engine(engine)
        engine = None
        engine = start_engine()
        phase("check")
        check_preflight()
        terminal = start_host()
        assert observe() == digest
        print("REAL-TERMINAL-AMF-NATIVE-SSDB-RESTART-PASS: scoped discovery, invalid token, wrong router/Ship and closed destination")
        if tls is not None:
            print("STAGED-NORMAL-LAUNCHER-HTTPS-PASS")
        if cpu:
            assert tls is not None
            params = {"prompt": "The little dog", "max_tokens": 10}
            token = (state / "user.token").read_text().strip()

            def denied(body):
                code, value = rpc("amf/call", token, body, tls)
                assert code == 200 and "error" in value and "result" not in value

            denied(params)
            stop_child(terminal, group=True)
            terminal = None
            config["ZH_AMF_CPU_LAB_ROOT"] = str(root)
            # Test-only enrollment. Never run an issuer in the host process.
            run(["cargo", "test", "--offline", "--locked", "--features", "cpu-lab",
                 "--bin", "arcum-zh-host", "cpu_lab::tests::seed_disposable",
                 "--", "--ignored", "--exact"],
                cwd=Path(__file__).resolve().parents[1], env=config)
            missing = subprocess.run([host, "--check-amf"],
                env=dict(config, LLM_LAB_MODEL=str(root / "absent.gguf")),
                capture_output=True, timeout=30)
            assert missing.returncode != 0 and b"artifacts unavailable" in missing.stderr
            check_preflight()
            terminal = start_host()
            token = (state / "user.token").read_text().strip()
            assert rpc("amf/call", "00" * 32, params, tls)[0] == 401
            denied(dict(params, pilot="other"))
            denied(dict(params, model="other"))
            denied(dict(params, max_tokens=9))
            status, reply = rpc("amf/call", token, params, tls)
            assert status == 200 and "result" in reply and "error" not in reply
            result = json.loads(bytes(reply["result"]["payload"]))
            assert set(result) == {"text", "tokens", "nonce", "caller", "metadata_digest", "request_digest"}
            assert 0 < len(result["text"].encode()) <= 4096 and 0 < result["tokens"] <= 10
            permit = json.loads((root / "cpu-permit.json").read_text())
            assert result["nonce"] == permit["nonce"] and result["request_digest"] == permit["digest"]
            denied(params)
            stop_child(terminal, group=True)
            terminal = None
            terminal = start_host()
            token = (state / "user.token").read_text().strip()
            assert int(time.time()) < permit["expires"], "replay test outlived grant"
            denied(params)
            assert int(time.time()) < permit["expires"], "replay result inconclusive"
            print("SIGNED-IN-HTTPS-CPU-LAB-PASS", len(result["text"].encode()),
                  "bytes", result["tokens"], "measured tokens; verified 512 context, one thread")
    finally:
        stop_child(terminal, group=True)
        if engine is not None:
            if engine.poll() is None:
                try:
                    stop_engine(engine)
                finally:
                    stop_child(engine)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("optimized Python cannot verify isolation")
    assert os.geteuid() != 0
    outer = os.environ["AMF_OUTER_NETNS"]
    assert outer.startswith("net:[") and os.readlink("/proc/self/ns/net") != outer, "dedicated network namespace required"
    os.umask(0o077)
    parent = Path(os.environ["AMF_PRIVATE_TEST_PARENT"])
    assert parent.is_absolute() and parent.resolve(strict=True) == parent
    for directory in (parent, *parent.parents):
        meta = directory.stat()
        assert directory.is_dir() and meta.st_uid in (0, os.geteuid()) and not meta.st_mode & 0o022, "untrusted test directory chain"
    with tempfile.TemporaryDirectory(prefix="mhv2-amf-native.", dir=parent) as tmp:
        check(Path(tmp))
