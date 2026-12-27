"""Isolated panel HTTPS integration. Run directly with Python 3 and OpenSSL."""
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time

PANEL = Path(__file__).resolve().parents[1] / "scripts" / "zero-horizon-panel"


def exercise(directory):
    tls = ssl.create_default_context(cafile=str(directory / "panel-cert.pem"))
    connection = http.client.HTTPSConnection("127.0.0.1", 39443, context=tls, timeout=3)
    headers = {"Content-Type": "application/json"}

    def request(path, expected, data=None):
        connection.request("GET" if data is None else "POST", path,
                           None if data is None else json.dumps(data), headers)
        response = connection.getresponse()
        raw = response.read()
        assert response.status == expected, (path, response.status)
        if path == "/api/login":
            headers["Cookie"] = response.getheader("Set-Cookie").split(";")[0]
        return raw.decode() if path == "/" else json.loads(raw)

    for _ in range(50):
        try:
            request("/healthz", 200)
            break
        except ConnectionRefusedError:
            connection.close()
            time.sleep(.1)
    else:
        raise RuntimeError("test panel failed to start")

    prefix = "/api/runtime-intent/"
    request(prefix + "ai", 401)
    request(prefix + "fabric", 401, {})
    request("/api/login", 200, {"token": (directory / "panel-admin.token").read_text()})
    page = request("/", 200)
    assert "ANP_READY=false" in page and "Fail-closed" in page
    for area, changes, invalid in [
        ("fabric", dict(endpoint=True, master="master.example", anp=True, profile="peer"),
         [dict(master="user:pass@host"), dict(anp=1), dict(profile="root")]),
        ("ai", dict(model="local.gguf", r2d2=True, mode="standalone", threads=8),
         [dict(model="../private.gguf"), dict(threads=True), dict(context=0), dict(token="secret")]),
    ]:
        assert 'id="intent-' + area + '"' in page
        path = prefix + area
        saved = request(path, 200)["intent"] | changes
        headers.pop("X-ZH-Intent", None)
        request(path, 403, saved)
        headers["X-ZH-Intent"] = "1"
        assert request(path, 200, saved) == {"intent": saved, "activated": False}
        for change in invalid:
            request(path, 400, saved | change)
        assert request(path, 200)["intent"] == saved
        assert (directory / ("runtime-" + area + "-intent-v1.json")).stat().st_mode & 0o777 == 0o600
    connection.close()


def main():
    with tempfile.TemporaryDirectory() as root:
        directory = Path(root)
        (directory / "panel-admin.token").write_text(secrets.token_hex(32))
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", "panel-key.pem", "-out", "panel-cert.pem", "-days", "1"],
                       cwd=root, check=True, stderr=subprocess.DEVNULL)
        process = subprocess.Popen([sys.executable, PANEL, "--bind", "127.0.0.1",
                                    "--port", "39443", "--config", str(directory / "empty")],
                                   env=dict(os.environ, ZERO_HORIZON_DATA_DIR=root))
        try:
            exercise(directory)
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    main()
