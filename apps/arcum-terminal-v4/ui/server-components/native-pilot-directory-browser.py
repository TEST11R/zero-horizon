"""Real Chromium + actual native Pilot-directory backend, no TCP listener.

Every product asset and API response is produced by the same in-process Axum
router used by the native listener. Private pipes carry browser requests and
responses to the Rust guarded fixture. No synthetic HTTP response or new
application authentication authority. Synthetic operator tokens only.
AI work, NOT RELEASE, not independently reviewed by a human specialist.
"""
import json
import shutil
import sys
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

ORIGIN = "https://terminal-directory-fixture.invalid"
MASTER_TOKEN = "0b" * 32
CREW_TOKEN = "16" * 32
DIRECTORY = "/v4/ship/pilots/directory"
ALLOWED_HEADERS = {"cookie", "origin", "authorization", "content-type", "accept", "referer"}


def backend(request):
    parsed = urlsplit(request.url)
    path = parsed.path + (("?" + parsed.query) if parsed.query else "")
    headers = {k: v for k, v in request.all_headers().items() if k in ALLOWED_HEADERS}
    message = {
        "method": request.method,
        "path": path,
        "headers": headers,
        "body": request.post_data or "",
    }
    # Protocol on stdout is a private pipe. Never print request bodies or
    # cookies to a human-visible test log.
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()
    line = sys.stdin.readline()
    if not line:
        raise RuntimeError("Native fixture closed before reply")
    return json.loads(line)


def expect_empty_disclosure(page):
    expect(page.locator("#directory-invite-disclosure")).to_be_hidden()
    secret = page.locator("#directory-invite-secret")
    expect(secret).to_have_attribute("type", "password")
    expect(secret).to_have_attribute("readonly", "")
    expect(secret).to_have_value("")
    expect(page.locator("#directory-invite-id")).to_have_text("")


def expect_current_master_directory(page):
    result = page.locator("#directory-results")
    expect(result.locator("input, select, textarea, form")).to_have_count(0)
    expect(result).not_to_contain_text("digest")
    expect(result).not_to_contain_text("secret")
    form = page.locator("#directory-invite-form")
    expect(form).to_be_visible()
    recipient = form.locator("#directory-invite-recipient")
    expect(recipient).to_be_visible()
    expect(recipient).to_be_enabled()
    expect(recipient).to_have_value("")
    ttl = form.locator("#directory-invite-ttl")
    expect(ttl).to_be_visible()
    expect(ttl).to_be_enabled()
    expect(ttl).to_have_value("300")
    expect(form.locator("#directory-invite-submit")).to_be_enabled()
    expect_empty_disclosure(page)


def main():
    fixture = json.loads(sys.stdin.readline())
    executable = shutil.which("chromium")
    assert executable, "A locally installed Chromium is required"
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True, chromium_sandbox=True, executable_path=executable,
        )
        counts = {"directory": 0}

        def intercept(route):
            if not route.request.url.startswith(ORIGIN + "/"):
                route.abort()
                return
            path = urlsplit(route.request.url).path
            if route.request.method not in {"GET", "HEAD"} and (
                route.request.method != "POST"
                or path not in {"/v4/session", "/v4/signout", DIRECTORY}
            ):
                # Abort unrelated mutations; do not synthesize an HTTP reply.
                route.abort()
                return
            if path == DIRECTORY:
                counts["directory"] += 1
            try:
                reply = backend(route.request)
                route.fulfill(status=reply["status"], headers=reply["headers"], body=reply["body"])
            except Exception:
                route.abort()
                raise

        def login(token):
            context = browser.new_context(service_workers="block")
            context.route("**/*", intercept)
            page = context.new_page()
            page.set_default_timeout(30000)
            page.goto(ORIGIN + "/")
            page.locator('input[name="token"]').fill(token)
            page.locator('button[type="submit"]').click()
            page.wait_for_url(ORIGIN + "/v4/bridge")
            expect(page.locator("#ship-role")).to_contain_text(fixture["ship"])
            return context, page

        context, page = login(MASTER_TOKEN)
        expect(page.locator("#pilot-directory")).to_be_visible()
        expect(page.locator("#directory-invite-form")).to_be_hidden()
        expect(page.locator("#directory-invite-submit")).to_be_disabled()
        expect_empty_disclosure(page)
        page.locator("#directory-refresh").click()
        result = page.locator("#directory-results")
        expect(result).to_contain_text("Active Pilots")
        expect(result).to_contain_text(fixture["master"] + " · Master · Human")
        expect(result).to_contain_text(fixture["crew"] + " · Crew · Human")
        expect(result).to_contain_text("Pending Human invitations")
        expect(result).to_contain_text(fixture["recipient"])
        # Readback itself contains no credential inputs or secret material.
        # The separate Master-only controls are enabled after exact readback;
        # do not submit a mutation in this read-only backend fixture.
        expect_current_master_directory(page)
        calls = counts["directory"]
        for tab in ["gateway", "terminal"]:
            page.locator(f'nav#pages button[data-page="{tab}"]').click()
            expect(page.locator("#pilot-directory")).to_be_hidden()
            expect(page.locator("#directory-invite-form")).to_be_hidden()
            expect_empty_disclosure(page)
            assert counts["directory"] == calls
        page.locator('nav#pages button[data-page="bridge"]').click()
        expect(page.locator("#pilot-directory")).to_be_visible()
        expect(page.locator("#directory-invite-form")).to_be_hidden()
        expect(page.locator("#directory-invite-submit")).to_be_disabled()
        expect_empty_disclosure(page)
        assert counts["directory"] == calls
        page.locator("#directory-refresh").click()
        expect(result).to_contain_text(fixture["recipient"])
        expect_current_master_directory(page)
        page.reload()
        expect(page.locator("#pilot-directory")).to_be_visible()
        expect(page.locator("#directory-invite-form")).to_be_hidden()
        expect(page.locator("#directory-invite-submit")).to_be_disabled()
        expect_empty_disclosure(page)
        context.close()

        context, page = login(CREW_TOKEN)
        expect(page.locator("#pilot-directory")).to_be_hidden()
        expect(page.locator("#directory-invite-form")).to_be_hidden()
        expect(page.locator("#directory-invite-submit")).to_be_disabled()
        expect_empty_disclosure(page)
        denied = page.evaluate(
            """async (scope) => (await fetch('/v4/ship/pilots/directory', {
              method:'POST',credentials:'same-origin',
              headers:{'Content-Type':'application/json'},body:JSON.stringify(scope)
            })).status""",
            {"ship": fixture["ship"], "policy_revision": fixture["policy"]},
        )
        assert denied == 403, "Existing Crew session must not access Master directory"
        context.close()
        browser.close()
    print("NATIVE-DIRECTORY-CHROMIUM-PASS", file=sys.stderr)


if __name__ == "__main__":
    main()
