"""Real Bridge assets in Chromium with intercepted disposable HTTP fixtures."""
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

assets = Path(__file__).resolve().parents[1] / "crates/arcum-control/src/native_bridge_assets"
origin = "https://bridge.invalid"
ship = "11111111-1111-4111-8111-111111111111"
provider = "22222222-2222-4222-8222-222222222222"
rows = []
writes = []
role = "Master"
errors = []


def respond(route):
    req = route.request
    assert req.url.startswith(origin + "/")
    path = req.url[len(origin):]
    if path in ("/v4/bridge", "/v4/bridge.js", "/v4/bridge.css"):
        return route.fulfill(path=assets / (path.split("/")[-1] if "." in path else "bridge.html"))
    if path == "/v4/ship/bootstrap":
        return route.fulfill(json=dict(ship=ship, role=role, grants=[], fence=1))
    if path == "/v4/gateway/catalog":
        return route.fulfill(json=dict(ship=ship, registered=rows, platform_status="unavailable"))
    if path == "/v4/gateway/providers":
        assert req.method == "POST" and req.headers["origin"] == origin
        assert req.post_data_json == dict(expected_ship=ship, provider="local_llm", name="Lab")
        writes.append(req.method)
        binding = dict(id=provider, ship=ship, enabled=True, revision=1, kind="local_llm")
        rows.append(dict(binding=binding, name="<b>Lab</b>", has_vault_secret=False))
        return route.fulfill(status=201, json=dict(binding=binding, canonical_activation="not_granted_by_registration"))
    if path == "/v4/gateway/providers/" + provider:
        assert req.method == "DELETE" and req.headers["origin"] == origin
        writes.append(req.method)
        rows[0]["binding"].update(enabled=False, revision=2)
        return route.fulfill(status=204)
    return route.fulfill(status=403)


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path="/usr/bin/chromium", chromium_sandbox=True)
    page = browser.new_page(service_workers="block")
    page.on("pageerror", lambda e: print(e) or errors.append(str(e)))
    page.route("**/*", respond)
    page.set_default_timeout(15000)
    page.goto(origin + "/v4/bridge", wait_until="domcontentloaded")
    expect(page.locator("#ship-role")).to_contain_text("Master")
    page.locator('#pages [data-page="gateway"]').click()
    page.locator("#providers-read").click()
    page.locator("#providers-name").fill("Lab")
    page.get_by_text("Register local LLM", exact=True).click()
    expect(page.locator("#providers-status")).to_contain_text("Change verified")
    expect(page.locator("#providers-list")).to_contain_text("<b>Lab</b>")
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_text("Disable binding", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("Disabled · revision 2")
    rows[0]["binding"]["ship"] = provider
    page.locator("#providers-read").click()
    expect(page.locator("#providers-status")).to_contain_text("unavailable")
    expect(page.locator("#providers-list")).to_be_empty()
    role = "Pilot"
    rows.clear()
    page.locator("#reload").click()
    expect(page.locator("#ship-role")).to_contain_text("Pilot (")
    page.locator("#providers-read").click()
    expect(page.locator("#providers-status")).to_contain_text("0 registered")
    expect(page.locator("#providers-add")).to_be_hidden()
    assert writes == ["POST", "DELETE"] and not errors, errors
    browser.close()
    print("Gateway bindings browser passed")
