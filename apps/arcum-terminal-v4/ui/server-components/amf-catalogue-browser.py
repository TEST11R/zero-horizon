"""Real Chromium acceptance for the shipped Terminal Gateway assets.

The browser serves the exact product HTML/CSS/JS from an intercepted private
synthetic origin; the /v4/mcp observation is a fixture, not live credentials
or a qualified production backend. No external network or listener is used.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

ASSETS = Path(__file__).resolve().parents[2] / "crates/arcum-control/src/native_bridge_assets"
ORIGIN = "https://terminal-gateway-fixture.invalid"
SHIP = "11111111-1111-4111-8111-111111111111"


def main():
    executable = shutil.which("chromium")
    assert executable
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, chromium_sandbox=True,
                                     executable_path=executable)
        context = browser.new_context(service_workers="block")
        page = context.new_page()
        page.clock.install(time=datetime(2026, 1, 1, tzinfo=timezone.utc))
        state = {"expires": 0, "denied": False, "calls": 0}
        files = {"/v4/bridge": ("bridge.html", "text/html"),
                 "/v4/bridge.css": ("bridge.css", "text/css"),
                 "/v4/bridge.js": ("bridge.js", "text/javascript"),
                 "/v4/server-files.js": ("server-files.js", "text/javascript"),
                 "/v4/console-assets/xterm.css": ("console/xterm.css", "text/css")}

        def respond(route):
            request = route.request
            if not request.url.startswith(ORIGIN + "/"):
                route.abort()
                return
            path = urlsplit(request.url).path
            if path in files:
                name, mime = files[path]
                route.fulfill(status=200, content_type=mime, body=(ASSETS / name).read_bytes())
            elif path == "/v4/mcp" and request.method == "POST":
                body = json.loads(request.post_data)
                assert body == {"jsonrpc": "2.0", "id": "platform-catalogue",
                                "method": "amf/status", "params": {}}
                state["calls"] += 1
                if state["denied"]:
                    route.fulfill(status=403, content_type="application/json", body="{}")
                else:
                    result = {"revision": 7, "digest": "a"*64, "expires": state["expires"],
                              "guard": "required_per_call", "anp_ready": False,
                              "services": [{"service": "ai.distributed-intelligence",
                                            "provider": "ai.r2d2", "operations": ["metric.calc"]}]}
                    route.fulfill(json={"jsonrpc":"2.0","id":"platform-catalogue","result":result})
            elif path == "/v4/ship/bootstrap":
                route.fulfill(json={"ship":SHIP,"role":"Crew","mode":"ready",
                                     "grants":[],"fence":1,"membership_revision":1,
                                     "policy_revision":1})
            elif path == "/v4/ship/jobs":
                route.fulfill(json={"jobs":[]})
            else:
                route.fulfill(status=503, content_type="application/json", body="{}")

        context.route("**/*", respond)
        page.goto(ORIGIN + "/v4/bridge")
        expect(page.locator("#reload")).to_be_enabled()
        page.locator('nav [data-page="gateway"]').click()
        out = page.locator("#amf-catalogue-output")
        button = page.locator("#amf-catalogue-refresh")

        def good():
            state["denied"] = False
            state["expires"] = page.evaluate("Math.floor(Date.now()/1000)") + 2
            button.click()
            expect(out).to_contain_text("ai.r2d2")
            expect(out).to_contain_text("discovery grants no access")
            expect(out).to_contain_text("transport closed")
            expect(button).to_be_enabled()

        good()
        page.clock.fast_forward(3000)
        assert "ai.r2d2" not in out.inner_text(), "expired catalogue still displayed"
        expect(out).to_contain_text("expired")
        assert state["calls"] == 1, "expiry must never fetch"
        state["denied"] = True
        button.click()
        expect(out).to_contain_text("No local fallback")
        assert "ai.r2d2" not in out.inner_text() and state["calls"] == 2
        good()
        # Wall-clock change or page resume may precede a throttled timer.
        page.clock.set_system_time(datetime.fromtimestamp(state["expires"]+1, timezone.utc))
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        assert "ai.r2d2" not in out.inner_text()
        assert state["calls"] == 3
        good()
        page.clock.set_system_time(datetime.fromtimestamp(state["expires"]+1, timezone.utc))
        page.evaluate("window.dispatchEvent(new Event('pageshow'))")
        assert "ai.r2d2" not in out.inner_text()
        assert state["calls"] == 4
        print("TERMINAL-GATEWAY-BROWSER-EXPIRY-PASS", browser.version)
        context.close()
        browser.close()


if __name__ == "__main__":
    main()
