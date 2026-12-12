"""Exercise the packaged page under CSP without a server or live account."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument("--channel")
args = parser.parse_args()

with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel=args.channel, headless=True)
    try:
        for theme in ("light", "dark"):
            for width in (320, 800, 2560):
                context = browser.new_context(
                    viewport={"width": width, "height": 900}, color_scheme=theme
                )
                blocked = []

                def route(request, blocked=blocked):
                    name = (
                        request.request.url.removeprefix("https://workspace.test/") or "index.html"
                    )
                    path = ROOT / "workspace" / name
                    if name not in {"index.html", "app.js", "styles.css"}:
                        blocked.append(request.request.url)
                        request.abort()
                        return
                    request.fulfill(
                        body=path.read_bytes(),
                        content_type={
                            "index.html": "text/html",
                            "app.js": "application/javascript",
                            "styles.css": "text/css",
                        }[name],
                        headers={
                            "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'"
                        },
                    )

                context.route("**/*", route)
                context.add_init_script("""
                    globalThis.fixture = {saved:null, revision:0, fail:false};
                    globalThis.sovra = {
                      readState: async () => ({value:fixture.saved, revision:fixture.revision}),
                      saveState: async (value, revision) => {
                        if (fixture.fail || revision !== fixture.revision) throw new Error('save failed');
                        fixture.saved = structuredClone(value); fixture.revision++;
                        return {revision:fixture.revision};
                      }
                    };
                """)
                page = context.new_page()
                errors = []
                page.on("pageerror", lambda error, errors=errors: errors.append(str(error)))
                page.goto("https://workspace.test/")
                expect(page.locator("#save")).to_be_enabled()
                page.locator("#mode").select_option("server")
                page.locator("#issuer").fill("https://example.com")
                page.locator("#client").fill("public-desktop")
                page.locator("#save").click()
                expect(page.locator("#status")).to_contain_text("choices saved")
                saved = page.evaluate("fixture.saved")
                assert set(saved) == {"mode", "name", "issuer", "client", "port", "cluster"}
                page.locator("#client").fill("new-client")
                page.evaluate("fixture.fail = true")
                page.locator("#save").click()
                expect(page.locator("#error")).to_contain_text("choices are still here")
                expect(page.locator("#client")).to_have_value("new-client")
                page.evaluate("fixture.fail = false")
                page.locator("#save").click()
                expect(page.locator("#error")).to_be_empty()
                page.locator("#client").fill("unsaved")
                page.locator("#reload").click()
                expect(page.locator("#confirm-reload")).to_be_visible()
                expect(page.locator("#client")).to_have_value("unsaved")
                page.locator("#confirm-reload").click()
                expect(page.locator("#client")).to_have_value("new-client")
                page.locator("#mode").select_option("kubernetes")
                expect(page.locator("#cluster-fields")).to_be_visible()
                page.evaluate("document.documentElement.style.fontSize = '32px'")
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (
                    theme,
                    width,
                )
                page.locator("#mode").focus()
                page.keyboard.press("Tab")
                assert page.evaluate("document.activeElement.id") == "name"
                assert not errors, errors
                assert not blocked, blocked
                context.close()
        print(
            json.dumps(
                {
                    "workspace_checks": "passed",
                    "themes": 2,
                    "widths": [320, 800, 2560],
                    "text_scale": "200%",
                }
            )
        )
    finally:
        browser.close()
