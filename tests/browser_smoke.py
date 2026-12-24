"""Open the page on a phone and a desk screen with every outside request refused.

python tests/browser_smoke.py _site     # docs/site plus docs/results.json
"""

import os
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, base, width):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base) else r.abort())
    page.set_default_timeout(20000)
    page.goto(base + "/", wait_until="networkidle")
    assert page.inner_text("#h-caught") == "65 of 99"
    assert page.locator(".order").count() == 5
    assert page.locator("#queue li.hit").count() >= 1
    page.select_option("#order", "Most alerts first")
    assert page.locator("#queue li").count() >= 1
    page.select_option("#rec", index=0)
    assert page.locator(".tactic").count() >= 6
    assert page.locator("#missed li").count() == 34
    assert page.locator("#levels .tactic").count() == 5
    assert "stable" in page.inner_text("#deployed")
    assert page.evaluate("document.fonts.check('400 40px Serif')")
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    assert not errors, errors


if __name__ == "__main__":
    site = Path(sys.argv[1] if len(sys.argv) > 1 else "_site").resolve()
    handler = partial(Quiet, directory=str(site))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as http:
        Thread(target=http.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{http.server_port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=os.getenv("BROWSER_CHANNEL") or None)
            for width, height in [(390, 844), (1280, 900)]:
                tab = browser.new_page(viewport={"width": width, "height": height})
                exercise(tab, base, width)
                print("Passed", width)
                tab.close()
            browser.close()
        http.shutdown()
