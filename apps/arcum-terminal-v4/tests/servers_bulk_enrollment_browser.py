"""Real Bridge assets with intercepted synthetic enrollment HTTP only."""
from pathlib import Path
import os
from playwright.sync_api import sync_playwright, expect

assets=Path(__file__).resolve().parents[1]/"crates/arcum-control/src/native_bridge_assets"
origin="https://bridge.invalid"
ship="11111111-1111-4111-8111-111111111111"
synthetic="22222222-2222-4222-8222-222222222222."+"0"*64
role="Master"
writes=[]
errors=[]
def respond(route):
    req=route.request
    path=req.url[len(origin):]
    if path in ("/v4/bridge","/v4/bridge.js","/v4/bridge.css"):
        return route.fulfill(path=assets/(path.split("/")[-1] if "." in path else "bridge.html"))
    if path=="/v4/ship/bootstrap":
        return route.fulfill(json=dict(ship=ship,role=role,grants=[],fence=1))
    if path=="/v4/enroll/tokens":
        assert req.method=="POST" and req.headers["origin"]==origin
        data=req.post_data_json
        assert data["expected_ship"]==ship and data["count"]==100
        writes.append(data["count"])
        return route.fulfill(json=dict(token=synthetic,count=data["count"],expires_at=data["expires_at"],initial_permissions="read-only"))
    return route.fulfill(status=403)

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get("PHASE8_CHROMIUM","/usr/bin/chromium"),chromium_sandbox=True)
    page=browser.new_page(service_workers="block")
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.route("**/*",respond)
    page.set_default_timeout(15000)
    page.goto(origin+"/v4/bridge",wait_until="domcontentloaded")
    expect(page.locator("#ship-role")).to_contain_text("Master")
    expect(page.locator("#phase8-enroll-open")).to_be_hidden()
    page.locator('#pages [data-page="terminal"]').click()
    expect(page.locator("#phase8-enroll-open")).to_be_hidden()
    page.locator('#pages [data-page="gateway"]').click()
    expect(page.locator("#phase8-enroll-open")).to_be_hidden()
    page.locator('#pages [data-page="servers"]').click()
    page.locator("#phase8-enroll-open").click()
    page.locator("#phase8-count").fill("101")
    page.get_by_text("Mint read-only enrollment token",exact=True).click()
    assert writes==[]
    page.locator("#phase8-count").fill("100")
    page.get_by_text("Mint read-only enrollment token",exact=True).click()
    expect(page.locator("#phase8-enroll-result")).to_contain_text("100 server(s)")
    expect(page.locator("#phase8-token")).to_have_value(synthetic)
    command=page.locator("#phase8-install-command").text_content()
    assert synthetic not in command and "/v4/enroll/install.sh" in command
    page.locator('#pages [data-page="terminal"]').click()
    expect(page.locator("#phase8-enroll-panel")).to_be_hidden()
    expect(page.locator("#phase8-token")).to_have_value("")
    role="Pilot"
    page.locator("#reload").click()
    expect(page.locator("#ship-role")).to_contain_text("Pilot (")
    page.locator('#pages [data-page="inventory"]').click()
    expect(page.locator("#phase8-enroll-open")).to_be_hidden()
    assert writes==[100] and not errors,errors
    browser.close()
    print("PHASE8-BULK-ENROLLMENT-BROWSER-FIXTURE-PASS")
