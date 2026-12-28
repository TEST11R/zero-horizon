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
revokes=[]
renewals=[]
resource="33333333-3333-4333-8333-333333333333"
generation="44444444-4444-4444-8444-444444444444"
active=True
audit_ship=ship
errors=[]
def respond(route):
    global active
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
    if path=="/v4/agent/audit":
        return route.fulfill(json=dict(ship=audit_ship,source="signed_device_self_report",closure_authority=False,
            events=[dict(id=generation,resource=resource,connector=resource,generation=1,observed_at=1800000000,kind="online",code="agent.online")]))
    if path=="/v4/enroll/identity/"+resource:
        return route.fulfill(json=dict(ship=ship,resource=resource,generation_id=generation,generation=1,active=active,expires_at=2100000000,read_only=True,expired=False))
    if path=="/v4/enroll/renew-token":
        data=req.post_data_json
        assert req.method=="POST" and data["resource"]==resource and data["generation"]==generation and data["expected_ship"]==ship
        renewals.append(resource)
        return route.fulfill(json=dict(token=synthetic,count=1,expires_at=data["expires_at"],initial_permissions="read-only",renewal=True))
    if path=="/v4/enroll/revoke":
        assert req.method=="POST" and req.headers["origin"]==origin
        data=req.post_data_json
        assert data["resource"]==resource and data["generation"]==generation and data["request"]
        revokes.append(data["resource"]);active=False
        return route.fulfill(status=204)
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
    # Inventory discovery is already covered by existing native fixtures;
    # provide its selected synthetic resource for this exact consent flow.
    page.evaluate("(id)=>{const o=document.createElement('option');o.value=id;o.textContent='Fixture server';document.getElementById('phase8-revoke-resource').append(o);}",resource)
    page.locator("#phase8-revoke-resource").select_option(resource)
    page.locator("#phase8-identity-read").click()
    expect(page.locator("#phase8-identity-result")).to_contain_text("Generation 1 · Active")
    page.locator("#phase8-renew").click()
    expect(page.locator("#phase8-enroll-result")).to_contain_text("Renew only on the same enrolled device")
    expect(page.locator("#phase8-token")).to_have_value(synthetic)
    assert synthetic not in page.locator("#phase8-install-command").text_content()
    page.locator("#phase8-identity-read").click()
    expect(page.locator("#phase8-identity-result")).to_contain_text("Generation 1 · Active")
    page.once("dialog",lambda d:d.accept())
    page.locator("#phase8-revoke").click()
    expect(page.locator("#phase8-identity-result")).to_contain_text("Revocation verified")
    expect(page.locator("#phase8-revoke")).to_be_hidden()

    page.locator("#phase8-audit-read").click()
    expect(page.locator("#phase8-audit-result")).to_contain_text("agent.online")
    audit_ship=resource
    page.locator("#phase8-audit-read").click()
    expect(page.locator("#phase8-audit-result")).to_contain_text("unavailable")
    expect(page.locator("#phase8-audit-result")).not_to_contain_text("agent.online")
    page.locator('#pages [data-page="terminal"]').click()
    expect(page.locator("#phase8-enroll-panel")).to_be_hidden()
    expect(page.locator("#phase8-audit-result")).to_have_text("")
    expect(page.locator("#phase8-token")).to_have_value("")
    role="Pilot"
    page.locator("#reload").click()
    expect(page.locator("#ship-role")).to_contain_text("Pilot (")
    page.locator('#pages [data-page="inventory"]').click()
    expect(page.locator("#phase8-enroll-open")).to_be_hidden()
    assert writes==[100] and revokes==[resource] and renewals==[resource] and not errors,errors
    browser.close()
    print("PHASE8-BULK-ENROLLMENT-BROWSER-FIXTURE-PASS")
