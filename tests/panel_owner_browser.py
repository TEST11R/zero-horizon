"""Disposable Chromium acceptance for the Zero HTTPS owner panel.

Run with Python Playwright, Chromium and OpenSSL. The default mode uses a
synthetic local-pair command. --native and --cpu-only use the external startup lab.
For CPU-only use test-platform-native.sh with AMF_PLATFORM_PANEL_BROWSER=cpu-only,
AMF_PLATFORM_EXTERNAL_STARTUP=1, AMF_PLATFORM_EXTERNAL_CPU=1, AMF_PLATFORM_OWNER_TRUST=1
and the existing pinned CPU and native fixture inputs. Leave metric support off.
--stock DIR uses compiled unbound runtime and owner CLI binaries from DIR. No service, existing
browser profile, installed Zero binaries or real owner credentials are used.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

PANEL = Path(__file__).resolve().parents[1] / "scripts" / "zero-horizon-panel"
NATIVE = "/api/runtime-effective"
TOGGLE = NATIVE + "/toggle"
INTENT = "/api/runtime-intent/"


def fixture():
    # Invoked only through the test prefix's zero-horizon executable.
    root = Path(__file__).resolve().parent.parent
    path = root / "fixture.json"
    args = sys.argv[1:]
    if args[:1] != ["local-pair"]:
        return 1
    data = json.loads(path.read_text())
    if args[1:2] == ["amf-toggle"] and len(args) == 5:
        target, action, revision = args[2:]
        item = data[target]
        if not item["bound"] or action not in ("enable", "disable"):
            return 1
        if str(item["revision"]) != revision:
            print("stale native control revision")
            return 1
        item["revision"] += 1
        item["enabled"] = action == "enable"
        for key in ("endpoint", "local-llm", "r2d2"):
            slot = data[key]
            slot["effective"] = slot["bound"] and slot["enabled"] and data["endpoint"]["enabled"]
        path.write_text(json.dumps(data))
    elif args != ["local-pair", "amf-status"]:
        return 1
    print(json.dumps(data))
    return 0


def initial():
    from panel_native_control_offline import state
    data = state()
    now = int(time.time())
    data["diagnostics"] = {
        "catalogue": dict(revision=9, generation=7, digest="a"*64,
                          observed_at=now-10, valid_until=now+120, within_observed_expiry=True,
                          services=[dict(service="ai.local-inference", provider="ai.local-llm",
                                         operations=["ai.infer"])]),
        "local_llm": dict(state="stopped", model_name="fixture.gguf", context_tokens=512,
                          threads=1, execution_target="local_zero_workload",
                          artifact_metadata_digest="b"*64, artifact_integrity_verified=True, loaded_on_demand=True,
                          effect_authority="independent_canonical_guard_required"),
        "r2d2": dict(mode="embedded", source_commit="113f1c768c17ecd84aadf4577cbee3c2881f899e",
                     service="ai.distributed-intelligence", operation="metric.calc",
                     governance="independent_grant_and_amf_guard_required",
                     qualification="deterministic_metric_only", durable_governance=True),
    }
    return data


def prepare(root, native_cli=None):
    (root / "bin").mkdir()
    cli = root / "bin" / "zero-horizon"
    if native_cli is None:
        cli.write_text("#!" + sys.executable + "\n" + Path(__file__).read_text())
        cli.chmod(0o700)
        (root / "bin" / "mini-horizon-local-pair").symlink_to(cli)
        (root / "fixture.json").write_text(json.dumps(initial()))
    else:
        shutil.copyfile(PANEL.with_name("zero-horizon"), cli)
        pair = root / "bin" / "mini-horizon-local-pair"
        shutil.copyfile(native_cli, pair)
        cli.chmod(0o700)
        pair.chmod(0o700)
        # Only utilities needed by the existing zero-horizon local-pair route.
        for name in ("bash", "env", "stat", "id", "getent", "awk"):
            (root / "bin" / name).symlink_to(shutil.which(name))
    (root / "panel-admin.token").write_text(secrets.token_hex(32))
    (root / "panel-admin.token").chmod(0o600)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", "panel-key.pem", "-out", "panel-cert.pem", "-days", "1"],
                   cwd=root, check=True, stderr=subprocess.DEVNULL)
    pub = subprocess.check_output(["openssl", "x509", "-in", "panel-cert.pem",
                                   "-pubkey", "-noout"], cwd=root)
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


@contextmanager
def serve(root, port, run=None):
    env = {"HOME": str(root), "PATH": str(root / "bin"), "ZERO_HORIZON_PREFIX": str(root),
           "ZERO_HORIZON_RUN_DIR": str(run or root / "run"), "ZERO_HORIZON_DATA_DIR": str(root)}
    with (root / "launch.log").open("w") as log:
        proc = subprocess.Popen([sys.executable, PANEL, "--bind", "127.0.0.1",
                                 "--port", str(port), "--config", root / "empty"],
                                cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=log)
        try:
            url = "https://127.0.0.1:" + str(port)
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("isolated panel failed to bind")
                if "listening on " + url + "/" in (root / "launch.log").read_text():
                    break
                time.sleep(.05)
            else:
                raise RuntimeError("panel startup timeout")
            ctx = ssl.create_default_context(cafile=str(root / "panel-cert.pem"))
            with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
                with ctx.wrap_socket(raw, server_hostname="127.0.0.1"):
                    yield url
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def exercise(root, browser, port):
    from playwright.sync_api import expect
    context = browser.new_context(service_workers="block")
    page = context.new_page()
    page.set_default_timeout(6500)
    errors = []
    page.on("pageerror", lambda error: errors.append(error.name))
    origin = "https://127.0.0.1:" + str(port)
    context.route("**/*", lambda route: route.continue_() if
                  route.request.url.startswith(origin + "/") else route.abort())
    fixture_path = root / "fixture.json"
    token = (root / "panel-admin.token").read_text()

    def login():
        page.goto(origin + "/")
        page.locator("#t").fill(token)
        page.locator("#t").press("Enter")
        expect(page.locator('nav [data-v="fabric"]')).to_be_visible()

    def view(area):
        with page.expect_response(origin + NATIVE) as read:
            page.locator('nav [data-v="' + area + '"]').click()
        form = page.locator("#intent-" + area)
        expect(form.locator("button")).to_be_enabled()
        return form, read.value.status

    def save(area, form):
        with page.expect_response(origin + INTENT + area) as saved:
            form.locator("button").click()
        assert saved.value.status == 200 and saved.value.json()["activated"] is False
        expect(form.locator("output")).to_contain_text("Preferences only")
        assert (root / ("runtime-" + area + "-intent-v1.json")).stat().st_mode & 0o777 == 0o600

    def post(path, body, header=None):
        return page.evaluate("""async ([path, body, header]) => {
          const headers = {'Content-Type':'application/json'};
          if (header) headers[header]='1';
          return (await fetch(path,{method:'POST',headers,body:JSON.stringify(body)})).status;
        }""", [path, body, header])

    def toggle(target, enabled):
        button = page.locator('[data-native="' + target + '"]')
        expect(button).to_have_text("Enable" if enabled else "Disable")
        before = json.loads(fixture_path.read_text())[target]
        with page.expect_response(origin + TOGGLE) as result:
            button.click()
        assert result.value.status == 200
        after = json.loads(fixture_path.read_text())[target]
        assert after["revision"] == before["revision"] + 1 and after["enabled"] is enabled
        expect(button).to_have_text("Disable" if enabled else "Enable")

    payload = dict(target="r2d2", enabled=True, expected_revision=2)
    with serve(root, port):
        page.goto(origin)
        assert post(TOGGLE, payload, "X-ZH-Native-Control") == 401
        login()
        before = fixture_path.read_bytes()
        assert post(TOGGLE, payload) == 403
        assert post(INTENT + "ai", {}) == 403
        assert post(TOGGLE, payload | {"expected_revision": 1}, "X-ZH-Native-Control") == 409
        fabric, status = view("fabric")
        assert status == 200
        catalogue = page.locator("#native-catalogue-details")
        for label in ("ANP_READY=false", "remote data plane closed", "within expiry",
                      "not current permission", "ai.infer"):
            expect(catalogue).to_contain_text(label)
        fabric.locator('[name="endpoint"]').check()
        fabric.locator('[name="anp"]').check()
        fabric.locator('[name="master"]').fill("master.invalid")
        fabric.locator('[name="profile"]').select_option("peer")
        save("fabric", fabric)
        ai, status = view("ai")
        assert status == 200
        details = page.locator("#native-ai-details")
        for label in ("fixture.gguf", "Context: 512", "threads: 1", "metric.calc",
                      "Pinned artifacts: verified at observation (not execution permission)",
                      "deterministic metric only", "current grant required"):
            expect(details).to_contain_text(label)
        ai.locator('[name="model"]').fill("requested.gguf")
        context_tokens = ai.locator('[name="context"]')
        context_tokens.fill("128")
        assert context_tokens.evaluate("field => field.validity.rangeUnderflow")
        context_tokens.fill("512")
        ai.locator('[name="threads"]').fill("1")
        ai.locator('[name="r2d2"]').check()
        ai.locator('[name="mode"]').select_option("standalone")
        save("ai", ai)
        expect(details).to_contain_text("fixture.gguf")
        expect(details).to_contain_text("embedded")
        assert fixture_path.read_bytes() == before
        # Another owner advances the revision between render and click.
        advanced = json.loads(before)
        advanced["r2d2"]["revision"] += 1
        fixture_path.write_text(json.dumps(advanced))
        with page.expect_response(origin + TOGGLE) as stale:
            page.locator('[data-native="r2d2"]').click()
        assert stale.value.status == 409 and json.loads(fixture_path.read_text()) == advanced
        expect(page.locator("#native-ai-msg")).to_contain_text("reload status")
        expect(page.locator('[data-native="r2d2"]')).to_be_disabled()
        assert view("ai")[1] == 200
        toggle("r2d2", True)
        toggle("local-llm", False)
        toggle("local-llm", True)
        view("fabric")
        toggle("endpoint", False)
        view("ai")
        expect(page.locator("#native-state-r2d2")).to_contain_text("Withheld")
        view("fabric")
        toggle("endpoint", True)
        view("ai")
        toggle("r2d2", False)
        print("PASS browser preferences, diagnostics, CSRF, revision and bound controls")

    with serve(root, port):
        page.goto(origin)
        expect(page.locator("#t")).to_be_visible()
        assert post(TOGGLE, payload, "X-ZH-Native-Control") == 401
        login()
        data = json.loads(fixture_path.read_text())
        data["diagnostics"]["catalogue"].update(observed_at=100, valid_until=120,
                                                within_observed_expiry=False)
        data["r2d2"]["bound"] = False
        data["diagnostics"]["r2d2"] = None
        fixture_path.write_text(json.dumps(data))
        fabric, status = view("fabric")
        assert status == 200
        expect(catalogue).to_contain_text("Expired signed observation")
        expect(catalogue).to_contain_text("ANP_READY=false")
        expect(fabric.locator('[name="master"]')).to_have_value("master.invalid")
        expect(fabric.locator('[name="anp"]')).to_be_checked()
        expect(fabric.locator('[name="profile"]')).to_have_value("peer")
        ai, status = view("ai")
        assert status == 200
        expect(ai.locator('[name="model"]')).to_have_value("requested.gguf")
        expect(ai.locator('[name="threads"]')).to_have_value("1")
        expect(ai.locator('[name="context"]')).to_have_value("512")
        expect(ai.locator('[name="mode"]')).to_have_value("standalone")
        expect(ai.locator('[name="r2d2"]')).to_be_checked()
        expect(page.locator('[data-native="r2d2"]')).to_be_disabled()
        expect(page.locator("#native-state-r2d2")).to_have_text("Not bound")
        command = root / "bin" / "mini-horizon-local-pair"
        command.unlink()
        assert view("ai")[1] == 503
        expect(details).to_contain_text("unavailable")
        expect(page.locator('[data-native="local-llm"]')).to_be_disabled()
        command.symlink_to(root / "bin" / "zero-horizon")
        data["anp_ready"] = True
        fixture_path.write_text(json.dumps(data))
        assert view("fabric")[1] == 503
        expect(catalogue).to_contain_text("unavailable")
        for button in page.locator("[data-native]").all():
            expect(button).to_be_disabled()
        assert not errors, errors
        print("PASS browser restart, invalidated session, expiry, unbound and ANP refusal")
    context.close()


CPU_TARGETS = ("endpoint", "local-llm")


def cpu_slots(status, original=None):
    """An unbound slot can retain the default enabled preference. Never change it."""
    assert status["authority"] == "runtime_owner_only"
    assert status["effect_authority"] == "independent_canonical_guard_required"
    assert status["anp_ready"] is False and status["routing"]["remote_data_plane_ready"] is False
    assert status["routing"]["mode"] == "local_standalone"
    slots = {k: status[k] for k in (*CPU_TARGETS, "r2d2")}
    for k, slot in slots.items():
        assert slot["bound"] is (k in CPU_TARGETS)
        assert type(slot["revision"]) is int and 0 < slot["revision"] < 2**53
        assert type(slot["enabled"]) is bool
        effective = slot["bound"] and slot["enabled"] and slots["endpoint"]["enabled"]
        assert slot["effective"] is effective
    if original is None:
        assert all(slots[k]["effective"] for k in CPU_TARGETS)
    else:
        assert slots["r2d2"] == original["r2d2"]
    return slots


def cpu_diagnostics(status):
    d = status["diagnostics"]
    assert d["r2d2"] is None
    cpu = d["local_llm"]
    assert cpu["artifact_integrity_verified"] is True
    assert cpu["context_tokens"] == 512 and type(cpu["threads"]) is int and cpu["threads"] == 1
    assert cpu["execution_target"] == "local_zero_workload"
    assert cpu["effect_authority"] == "independent_canonical_guard_required"
    catalogue = d["catalogue"]
    assert catalogue["within_observed_expiry"] is True
    services = catalogue["services"]
    assert any(s["service"] == "ai.local-inference" and s["provider"] == "ai.local-llm"
               and "ai.infer" in s["operations"] for s in services)
    assert all(s["provider"] != "ai.r2d2" and "metric.calc" not in s["operations"]
               for s in services)
    return cpu


def cpu_target(target):
    if target not in CPU_TARGETS:
        raise ValueError("CPU-only fixture refuses this control")
    return target


def native_exercise(root, browser, port, lab, pid, bound, *, cpu_only=False):
    """The fixture owns the runtime. This function never installs a backend."""
    from playwright.sync_api import expect
    import struct
    sock = lab / "mini-horizon.sock"
    report = json.loads((lab / "external-platform-status.json").read_text())
    assert report["pid"] == pid and report["socket"] == str(sock)
    assert report["platform_amf_state"] == ("bound" if bound else "disabled")
    assert report["fully_zero_activated"] is False
    assert lab.stat().st_mode & 0o777 == 0o700 and lab.stat().st_uid == os.geteuid()
    assert sock.is_socket() and not sock.is_symlink() and sock.stat().st_uid == os.geteuid()
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(2)
        conn.connect(str(sock))
        peer, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        assert peer == pid and uid == os.geteuid()

    targets = ("endpoint", "local-llm", "r2d2")
    pair = root / "bin" / "mini-horizon-local-pair"

    start = None
    initial_cpu = None

    def read():
        nonlocal initial_cpu
        raw = subprocess.check_output([pair, sock, "amf-status"], timeout=5,
                                      stderr=subprocess.DEVNULL, env={"HOME": str(root)})
        status = json.loads(raw)
        assert status["anp_ready"] is False
        assert status["routing"]["remote_data_plane_ready"] is False
        assert status["authority"] == "runtime_owner_only"
        if cpu_only:
            if start is None:
                initial_cpu = cpu_diagnostics(status)
            return cpu_slots(status, start)
        assert all(status[k]["bound"] is bound for k in targets)
        return {k: status[k] for k in targets}

    start = read()
    origin = "https://127.0.0.1:" + str(port)
    ctx = browser.new_context(service_workers="block")
    def restrict(route):
        request = route.request
        if not request.url.startswith(origin + "/"):
            return route.abort()
        if cpu_only and request.url == origin + TOGGLE and request.method == "POST":
            if request.post_data_json["target"] not in CPU_TARGETS:
                errors.append("unexpected CPU-only target")
                return route.abort()
        return route.continue_()

    errors = []
    ctx.route("**/*", restrict)
    page = ctx.new_page()
    page.set_default_timeout(7500)
    page.on("pageerror", lambda e: errors.append(e.name))

    def visit(area):
        with page.expect_response(origin + NATIVE) as result:
            page.locator('nav [data-v="' + area + '"]').click()
        assert result.value.status == 200
        status = result.value.json()
        if cpu_only:
            cpu_slots(status, start)
        assert read() == {k: status[k] for k in targets}
        return status

    def change(target, enabled):
        if cpu_only:
            cpu_target(target)
        before = read()
        assert before[target]["enabled"] is not enabled
        button = page.locator('[data-native="' + target + '"]')
        expect(button).to_have_text("Enable" if enabled else "Disable")
        with page.expect_response(origin + TOGGLE) as result:
            button.click()
        assert result.value.status == 200
        expected = json.loads(json.dumps(before))
        expected[target]["revision"] += 1
        expected[target]["enabled"] = enabled
        for k in targets:
            expected[k]["effective"] = (expected[k]["bound"] and expected[k]["enabled"]
                                        and expected["endpoint"]["enabled"])
        assert read() == expected == {k: result.value.json()[k] for k in targets}
        expect(button).to_have_text("Disable" if enabled else "Enable")
        return before[target]["revision"]

    def post(body, csrf):
        if cpu_only:
            cpu_target(body["target"])
        return page.evaluate("""async ([body,csrf]) => {
            const headers={'Content-Type':'application/json'};
            if (csrf) headers['X-ZH-Native-Control']='1';
            return (await fetch('/api/runtime-effective/toggle',
              {method:'POST', headers, body:JSON.stringify(body)})).status;
        }""", [body, csrf])

    def cpu_browser():
        def login():
            page.goto(origin)
            expect(page.locator("#t")).to_be_visible()
            assert post(body, True) == 401
            page.locator("#t").fill((root / "panel-admin.token").read_text())
            page.locator("#t").press("Enter")
            expect(page.locator('nav [data-v="fabric"]')).to_be_visible()
            assert post(body, False) == 403

        def ai():
            status = visit("ai")
            expect(page.locator('[data-native="r2d2"]')).to_be_disabled()
            expect(page.locator("#native-state-r2d2")).to_have_text("Not bound")
            return status

        body = dict(target="local-llm", enabled=False,
                    expected_revision=start["local-llm"]["revision"])
        with serve(root, port, lab):
            login()
            visit("fabric")
            expect(page.locator("#native-catalogue-details")).to_contain_text("ANP_READY=false")
            assert cpu_diagnostics(ai()) == initial_cpu
            for label in ("Context: 512", "threads: 1", "Pinned artifacts: verified at observation"):
                expect(page.locator("#native-ai-details")).to_contain_text(label)
            assert read() == start
            old = change("local-llm", False)
            frozen = read()
            assert post(dict(target="local-llm", enabled=True, expected_revision=old), True) == 409
            assert read() == frozen

        # Only the panel child is restarted. The pinned owner runtime remains alive.
        with serve(root, port, lab):
            login()
            ai()
            assert read() == frozen
            expect(page.locator("#native-state-local-llm")).to_have_text("Disabled")
            change("local-llm", True)
            visit("fabric")
            old = change("endpoint", False)
            frozen = read()
            assert post(dict(target="endpoint", enabled=True, expected_revision=old), True) == 409
            assert read() == frozen
            ai()
            expect(page.locator("#native-state-local-llm")).to_contain_text("Withheld")
            visit("fabric")
            change("endpoint", True)
            page.reload()
            ai()
            final = read()
            for k in CPU_TARGETS:
                assert final[k] == start[k] | {"revision": start[k]["revision"] + 2}
            assert not errors, errors
            print("PASS CPU-only owner controls, panel restart and independent runtime readback")

    try:
        if cpu_only:
            cpu_browser()
            return
        with serve(root, port, lab):
            page.goto(origin)
            body = dict(target="r2d2", enabled=not bound, expected_revision=start["r2d2"]["revision"])
            assert post(body, True) == 401
            page.locator("#t").fill((root / "panel-admin.token").read_text())
            page.locator("#t").press("Enter")
            expect(page.locator('nav [data-v="fabric"]')).to_be_visible()
            assert post(body, False) == 403
            visit("fabric")
            expect(page.locator("#native-catalogue-details")).to_contain_text("ANP_READY=false")
            if not bound:
                visit("ai")
                for k in targets:
                    expect(page.locator('[data-native="' + k + '"]')).to_be_disabled()
                assert post(body, True) == 403 and read() == start
                print("PASS stock compiled owner IPC denies unbound providers")
                assert not errors, errors
                return
            assert all(start[k]["effective"] for k in targets)
            expect(page.locator("#native-catalogue-details")).to_contain_text("not current permission")
            status = visit("ai")
            diagnostics = status["diagnostics"]
            assert diagnostics["catalogue"] and diagnostics["r2d2"]["durable_governance"] is True
            assert diagnostics["local_llm"]["artifact_integrity_verified"] is True
            for label in ("Context: 512", "threads: 1", "metric.calc", "current grant required",
                          "Pinned artifacts: verified at observation (not execution permission)"):
                expect(page.locator("#native-ai-details")).to_contain_text(label)
            for target in ("r2d2", "local-llm"):
                old = change(target, False)
                frozen = read()
                assert post(dict(target=target, enabled=True, expected_revision=old), True) == 409
                assert read() == frozen
                change(target, True)
            visit("fabric")
            change("endpoint", False)
            visit("ai")
            for k in targets[1:]:
                expect(page.locator("#native-state-" + k)).to_contain_text("Withheld")
            visit("fabric")
            change("endpoint", True)
            page.reload()
            visit("ai")
            final = read()
            for k in targets:
                assert final[k] == start[k] | {"revision": start[k]["revision"] + 2}
            print("PASS native browser owner controls, exact revisions and independent CLI readback")
    finally:
        ctx.close()
    assert not errors, errors


@contextmanager
def runtime_fixture(options, root):
    if options.native or options.cpu_only:
        lab = Path(os.environ["AMF_PLATFORM_LAB_ROOT"]).resolve(strict=True)
        assert lab.name.startswith("amf-platform-native.")
        assert (lab / "fixture-marker").read_text() == "AMF_PLATFORM_NATIVE_V1\n"
        binary = lab / "owner-cli"
        assert not binary.is_symlink()
        with binary.open("rb") as stream:
            assert stream.read(4) == b"\x7fELF"
        assert hashlib.sha256(binary.read_bytes()).hexdigest() == os.environ["AMF_PLATFORM_PANEL_CLI_SHA"]
        yield binary, lab, int(os.environ["AMF_PLATFORM_PANEL_PID"]), True
    elif options.stock:
        lab = root / "stock"
        lab.mkdir(mode=0o700)
        binary = options.stock.resolve() / "mini-horizon-local-pair"
        runtime = binary.with_name("mini-horizon-runtime")
        status = lab / "external-platform-status.json"
        proc = subprocess.Popen([runtime, "--mode=host-os", "--data-dir", lab / "data",
                                 "--socket", lab / "mini-horizon.sock", "--worker", binary,
                                 "--seed-byte=9", "--status-file", status],
                                cwd=lab, env={"HOME": str(lab)})
        try:
            for _ in range(150):
                if status.exists() and (lab / "mini-horizon.sock").is_socket():
                    break
                assert proc.poll() is None
                time.sleep(.05)
            yield binary, lab, proc.pid, False
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    else:
        yield None, None, None, False


def main():
    from playwright.sync_api import sync_playwright
    if not __debug__:
        raise RuntimeError("Assertions must be enabled")
    import argparse
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--native", action="store_true")
    mode.add_argument("--cpu-only", action="store_true", help="external CPU-only startup lab")
    mode.add_argument("--stock", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="zh-owner-ui-") as tmp, sync_playwright() as pw:
        root = Path(tmp)
        with runtime_fixture(options, root) as (binary, lab, pid, bound):
            pin = prepare(root, binary)
            with socket.socket() as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            browser = pw.chromium.launch(headless=True, chromium_sandbox=True,
                executable_path=shutil.which("chromium"), args=["--ignore-certificate-errors-spki-list=" + pin])
            try:
                print("Chromium", browser.version)
                if binary:
                    native_exercise(root, browser, port, lab, pid, bound, cpu_only=options.cpu_only)
                else:
                    exercise(root, browser, port)
            finally:
                browser.close()


if __name__ == "__main__":
    if Path(__file__).name == "zero-horizon":
        sys.exit(fixture())
    main()
