"""Real Chromium acceptance for the shipped Terminal Gateway assets.

The browser serves the exact product HTML/CSS/JS from an intercepted private
synthetic origin; MCP and Ship binding responses are fixtures, not live credentials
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
PILOT = "22222222-2222-4222-8222-222222222222"
CATALOG = "/v4/gateway/catalog"


def bindings(name, revision):
    return {"ship": SHIP, "pilot": PILOT, "registered": [{
        "name": name, "has_vault_secret": False,
        "binding": {"ship": SHIP, "id": "33333333-3333-4333-8333-333333333333",
                    "kind": "local_llm", "enabled": False, "revision": revision}
    }]}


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
        gateway_requests = []
        pending = []

        def track(request):
            path = urlsplit(request.url).path
            if path.startswith("/v4/gateway/") or path == "/v4/mcp" or path.startswith("/v4/mcp/"):
                gateway_requests.append((request.method, path))

        page.on("request", track)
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
                              "services": [{"service": "ai.infer",
                                            "provider": "local-llm", "operations": ["infer"]}]}
                    route.fulfill(json={"jsonrpc":"2.0","id":"platform-catalogue","result":result})
            elif path == CATALOG and request.method == "GET":
                if not pending:
                    pending.append(route)  # Hold until Terminal navigation cancels the read.
                else:
                    route.fulfill(json=bindings("Fresh CPU", 2))
            elif path == "/v4/ship/bootstrap":
                route.fulfill(json={"ship":SHIP,"pilot_id":PILOT,"role":"Crew","mode":"ready",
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
            expect(out).to_contain_text("local-llm")
            expect(out).to_contain_text("discovery grants no access")
            expect(out).to_contain_text("transport closed")
            expect(button).to_be_enabled()

        good()
        page.clock.fast_forward(3000)
        assert "local-llm" not in out.inner_text(), "expired catalogue still displayed"
        expect(out).to_contain_text("expired")
        assert state["calls"] == 1, "expiry must never fetch"
        state["denied"] = True
        button.click()
        expect(out).to_contain_text("No local fallback")
        assert "local-llm" not in out.inner_text() and state["calls"] == 2
        good()
        # Wall-clock change or page resume may precede a throttled timer.
        page.clock.set_system_time(datetime.fromtimestamp(state["expires"]+1, timezone.utc))
        page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
        assert "local-llm" not in out.inner_text()
        assert state["calls"] == 3
        good()
        page.clock.set_system_time(datetime.fromtimestamp(state["expires"]+1, timezone.utc))
        page.evaluate("window.dispatchEvent(new Event('pageshow'))")
        assert "local-llm" not in out.inner_text()
        assert state["calls"] == 4
        print("TERMINAL-GATEWAY-BROWSER-EXPIRY-PASS", browser.version)

        orders = page.locator("#orders-panel")
        mcp = page.locator("#mcp-panel")
        read = page.locator("#providers-read")
        rows = page.locator("#providers-list")
        status = page.locator("#providers-status")
        expect(mcp).to_be_visible()
        expect(orders).to_be_hidden()
        start = len(gateway_requests)
        with page.expect_request(ORIGIN + CATALOG) as first:
            read.click()
        expect(read).to_be_disabled()
        expect(status).to_contain_text("Reading Ship bindings")
        assert len(pending) == 1
        assert pending[0].request == first.value
        reads = [("GET", CATALOG)]
        assert gateway_requests[start:] == reads

        # Require the shipped AbortController to cancel the precise pending
        # request. A hidden panel alone would not prove stale data was rejected.
        with page.expect_event("requestfailed", predicate=lambda req: req == first.value):
            page.locator('nav [data-page="terminal"]').click()
            pending[0].fulfill(json=bindings("Stale CPU", 1))
        expect(orders).to_be_visible()
        expect(mcp).to_be_hidden()
        expect(rows).to_be_empty()
        expect(status).to_be_empty()
        assert gateway_requests[start:] == reads, "Terminal initiated Gateway traffic"

        page.locator('nav [data-page="gateway"]').click()
        expect(mcp).to_be_visible()
        expect(orders).to_be_hidden()
        expect(read).to_be_enabled()
        expect(rows).to_be_empty()
        expect(status).to_be_empty()
        assert gateway_requests[start:] == reads
        read.click()
        expect(rows.locator("li")).to_have_count(1)
        expect(rows).to_contain_text("Fresh CPU · local_llm · Disabled · revision 2")
        expect(rows).not_to_contain_text("Stale CPU")
        assert gateway_requests[start:] == reads * 2
        print("TERMINAL-GATEWAY-BROWSER-TAB-ISOLATION-PASS", browser.version)
        context.close()
        browser.close()


if __name__ == "__main__":
    main()
