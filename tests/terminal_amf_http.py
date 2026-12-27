"""Run only against a freshly provisioned test bridge in an isolated workspace."""
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

PANEL = Path(__file__).resolve().parents[1] / "scripts" / "zero-horizon-panel"


class TLSProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == "/v4/mcp"
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        assert json.loads(payload)["method"] == "amf/status"
        assert "zh_panel_session" not in self.headers["Cookie"]
        conn = http.client.HTTPConnection("127.0.0.1", 18792, timeout=5)
        conn.request("POST", self.path, payload, {
            "Cookie": self.headers["Cookie"], "Content-Type": "application/json"})
        response = conn.getresponse()
        self.send_response(response.status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(response.read())
        conn.close()


def check(root, terminal):
    state = root / "state"
    for _ in range(200):
        assert terminal.poll() is None, "fixture exited"
        if (state / "expires").exists():
            try:
                conn = http.client.HTTPConnection("127.0.0.1", 18792, timeout=2)
                conn.request("GET", "/health")
                if conn.getresponse().status == 200:
                    break
            except ConnectionRefusedError:
                pass
            finally:
                conn.close()
        time.sleep(.1)
    else:
        raise TimeoutError("Terminal startup")
    token = (state / "user.token").read_text().strip()
    sessions = state / "auth/sessions.json"
    original = sessions.read_text()

    def change(**fields):
        data = json.loads(original)
        data["sessions"][0].update(fields)
        sessions.write_text(json.dumps(data))

    def rpc(method="amf/status", params=None, credential=token):
        conn = http.client.HTTPConnection("127.0.0.1", 18792, timeout=5)
        conn.request("POST", "/v4/mcp", json.dumps({
            "jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}}),
            {"Authorization": "Bearer " + credential, "Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        conn.close()
        return response.status, json.loads(raw) if response.status == 200 else {}

    assert rpc(credential="00" * 32)[0] == 401
    status, reply = rpc()
    assert status == 200 and reply["result"]["revision"] == 7, (status, reply.get("error"))
    assert reply["result"]["anp_ready"] is False
    call = dict(service="inventory", operation="tools/call:lookup", payload=[123,125],
                revision=7, digest=reply["result"]["digest"], nonce=[9]*16,
                expires=int((state / "expires").read_text()))
    other = str(uuid.uuid4())
    for fields in [dict(active=False), dict(expires=1),
                   dict(ship=other, active_ship_id=other, ship_ids=[other]),
                   dict(active_ship_id=other), dict(user=other)]:
        change(**fields)
        code, result = rpc("amf/call", call)
        assert code in (401,403) or (code == 200 and "error" in result), (fields.keys(),code)
    change()
    assert "error" in rpc("amf/call", dict(call, pilot=other))[1]
    assert "error" in rpc("amf/call", dict(call, expires=1))[1]
    assert rpc("amf/call", call)[1]["result"]["payload"] == [123,125]
    assert "error" in rpc("amf/call", call)[1]
    print("Terminal authentication, wrong Ship/pilot, revocation, expiry and replay passed")
    if "--panel" in sys.argv:
        check_panel(root, token, call["digest"], change)


def check_panel(root, token, digest, change):
    cert = root / "panel-cert.pem"
    key = root / "panel-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert, "-days", "1"],
                   check=True, stderr=subprocess.DEVNULL)
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 39444), TLSProxy)
    proxy.socket = server_tls.wrap_socket(proxy.socket, server_side=True)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    admin = secrets.token_hex(32)
    (root / "panel-admin.token").write_text(admin)
    panel = subprocess.Popen([sys.executable, PANEL, "--bind", "127.0.0.1",
                              "--port", "39443", "--config", root / "empty"],
                             env=dict(os.environ, ZERO_HORIZON_DATA_DIR=str(root),
                                      ZH_PANEL_TERMINAL_CA=str(cert)))
    try:
        client_tls = ssl.create_default_context(cafile=str(cert))
        def fetch(cookie="", login=False):
            conn = http.client.HTTPSConnection("127.0.0.1", 39443, context=client_tls, timeout=6)
            headers = {"Content-Type":"application/json", "Cookie":cookie, "X-ZH-Observation":"1"}
            if login:
                conn.request("POST", "/api/login", json.dumps({"token":admin}), headers)
            else:
                conn.request("GET", "/api/runtime-observation/fabric", headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
            return resp.status, json.loads(raw), resp.getheader("Set-Cookie")
        for _ in range(50):
            try:
                assert fetch()[0] == 401
                break
            except ConnectionRefusedError:
                time.sleep(.1)
        cookie = fetch(login=True)[2].split(";")[0]
        assert fetch(cookie)[0] == 503
        both = cookie + "; __Host-arcum-v4=" + token
        status, result, _ = fetch(both)
        assert status == 200 and result["digest"] == digest
        assert 0 < result["ttl"] <= 60 and result["anp_ready"] is False
        assert result["endpoints"] == ["inventory / ssdb-grid"]
        if "--browser" in sys.argv:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path="/usr/bin/chromium")
                context = browser.new_context(ignore_https_errors=True)
                context.add_cookies([
                    {"name": name, "value": value, "url": "https://127.0.0.1:39443/",
                     "secure": True, "httpOnly": True}
                    for name, value in (item.split("=", 1) for item in both.split("; "))])
                page = context.new_page()
                page.goto("https://127.0.0.1:39443/#fabric")
                page.wait_for_function("d => document.getElementById('fabric-observation').textContent.includes(d)",
                                       arg=digest, timeout=8000)
                browser.close()
                print("Chromium displayed the authenticated catalogue digest")
        change(active=False)
        assert fetch(both)[0] == 503
        print("Panel dual authentication, live catalogue and revocation passed")
    finally:
        panel.terminate()
        panel.wait(timeout=5)
        proxy.shutdown()
        proxy.server_close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as path:
        lab = subprocess.Popen([str(Path(sys.argv[1]).resolve())], cwd=path)
        try:
            check(Path(path), lab)
        finally:
            lab.terminate()
            lab.wait(timeout=5)
