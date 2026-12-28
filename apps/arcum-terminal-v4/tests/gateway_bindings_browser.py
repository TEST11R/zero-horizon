"""Real Bridge assets in Chromium with intercepted disposable HTTP fixtures."""
import hashlib
import json
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect

assets = Path(__file__).resolve().parents[1] / "crates/arcum-control/src/native_bridge_assets"
origin = "https://bridge.invalid"
ship = "11111111-1111-4111-8111-111111111111"
provider = "22222222-2222-4222-8222-222222222222"
calls = []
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
        return route.fulfill(json=dict(ship=ship, pilot_id=ship, role=role, grants=[], fence=1))
    if path == "/v4/gateway/catalog":
        return route.fulfill(json=dict(ship=ship, registered=rows, pilot=ship, platform_status="current", platform=dict(guard="required_per_call", revision=7, digest="a"*64, expires=2100000000, services=[dict(service="ai.local-inference", provider="ai.local-llm", operations=["health", "ai.infer"])] )))
    if path == "/v4/gateway/providers/" + provider + "/test":
        assert req.post_data_json["probe"]["operation"] == "health"
        return route.fulfill(json={"payload": []})
    if path == "/v4/gateway/invoke":
        body = req.post_data_json
        calls.append(body)
        assert body["expected"] == dict(ship=ship, pilot=ship, revision=1)
        params = body["params"]
        assert json.loads(bytes(params["payload"])) == dict(prompt="Hello", max_tokens=12)
        if len(calls) == 1:
            return route.fulfill(status=403, json=dict(error="approval_required", approval_id=provider))
        if len(calls) == 2:
            assert body["approval_id"] == provider and params == calls[0]["params"]
        if len(calls) == 3:
            assert not body.get("approval_id") and params["nonce"] != calls[1]["params"]["nonce"]
        result = dict(nonce=params["nonce"] if len(calls) in (2, 3) else [0]*16,
                      request_digest=hashlib.sha256(bytes(params["payload"])).hexdigest(),
                      caller="fixture", metadata_digest="b"*64, tokens=3, text="Fixture response",
                      workload_receipt=dict(mode="host_managed_not_fully_activated", task_id=5, attempt=1,
                                            artifact_metadata_digest="c"*64, admission=[1]*32, execution=[2]*32))
        return route.fulfill(json=dict(payload=list(json.dumps(result).encode())))
    if path == "/v4/gateway/providers":
        assert req.method == "POST" and req.headers["origin"] == origin
        if req.post_data_json["provider"] != "local_llm":
            kind = req.post_data_json["provider"]
            assert req.post_data_json == dict(expected_ship=ship, expected_pilot=ship, provider=kind, name="External", secret_value="fixture-only")
            writes.append(kind)
            binding = dict(id=provider, ship=ship, enabled=True, revision=1, kind=kind)
            rows[:] = [dict(binding=binding, name="External", has_vault_secret=True)]
            return route.fulfill(status=201, json=dict(binding=binding, has_vault_secret=True, canonical_activation="not_granted_by_registration"))
        assert req.post_data_json == dict(expected_ship=ship, expected_pilot=ship, provider="local_llm", name="Lab")
        writes.append(req.method)
        binding = dict(id=provider, ship=ship, enabled=True, revision=1, kind="local_llm")
        rows.append(dict(binding=binding, name="<b>Lab</b>", has_vault_secret=False))
        return route.fulfill(status=201, json=dict(binding=binding, has_vault_secret=False, canonical_activation="not_granted_by_registration"))
    if path == "/v4/gateway/providers/" + provider:
        assert req.method == "DELETE" and req.headers["origin"] == origin
        writes.append(req.method)
        rows[0]["binding"].update(enabled=False, revision=2)
        return route.fulfill(status=204)
    return route.fulfill(status=403)


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get("PHASE8_CHROMIUM","/usr/bin/chromium"), chromium_sandbox=True)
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
    page.get_by_text("Test provider", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("Health is unverified")
    expect(page.locator("#providers-list")).to_contain_text("Read Ship providers again")
    page.locator("#providers-read").click()
    page.get_by_label("Local prompt").fill("Hello")
    page.get_by_text("Run local inference", exact=True).click()
    page.get_by_text("Submit approved request", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("Fixture response")
    expect(page.get_by_label("Local prompt")).to_be_enabled()
    expect(page.get_by_label("Local prompt")).to_have_value("")
    # Fresh second action without refreshing; requires new explicit prompt.
    page.get_by_label("Local prompt").fill("Hello")
    page.get_by_text("Run local inference", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("Fixture response")
    assert len(calls) == 3
    page.get_by_label("Local prompt").fill("Hello")
    page.get_by_text("Run local inference", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("No verified result")
    expect(page.locator("#providers-list")).not_to_contain_text("Fixture response")
    expect(page.get_by_text("Run local inference", exact=True)).to_be_disabled()
    assert len(calls) == 4
    page.once("dialog", lambda dialog: dialog.accept())
    page.get_by_text("Disable binding", exact=True).click()
    expect(page.locator("#providers-list")).to_contain_text("Disabled · revision 2")
    for kind in ["open_ai", "hugging_face"]:
        page.locator("#providers-kind").select_option(kind)
        page.locator("#providers-name").fill("External")
        page.locator("#providers-key").fill("fixture-only")
        page.get_by_text("Register with Vault", exact=True).click()
        expect(page.locator("#providers-list")).to_contain_text(kind)
        expect(page.locator("#providers-key")).to_have_value("")
        expect(page.locator("#providers-list")).not_to_contain_text("fixture-only")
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
    assert writes == ["POST", "DELETE", "open_ai", "hugging_face"] and not errors, errors
    browser.close()
    print("Gateway bindings browser passed")
