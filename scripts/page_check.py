"""Opens the finished page in Chromium, with invented DNS answers: verdicts, hostile records, no
question for the examples, phone width.

    python scripts/page_check.py [PICTURE.png]
"""

from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import Route, expect, sync_playwright

SITE = Path(__file__).resolve().parent.parent / "site"
EVIL = "<img src=x onerror=window.hit=1>"
TXT = {
    "live.test": '"v=spf1 ip4:192.0.2.0/24 " "-all"',
    "_dmarc.live.test": '"v=DMARC1; p=quarantine; rua=mailto:d@live.test"',
    "evil.test": f'"v=spf1 include:{EVIL} -all"',
    "_dmarc.evil.test": f'"{EVIL}"',
}


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

    def __init__(self, *args: object) -> None:
        super().__init__(*args, directory=str(SITE))  # type: ignore[arg-type]

    def log_message(self, *args: object) -> None:
        pass


def main() -> None:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    asked: list[str] = []

    def answer(route: Route) -> None:
        query = parse_qs(urlsplit(route.request.url).query)
        name, kind = query["name"][0], query["type"][0]
        asked.append(f"{kind} {name}")
        if name.endswith("down.test"):
            return route.abort()
        found = []
        if kind == "TXT" and name in TXT:
            found = [{"type": 16, "data": TXT[name]}]
        elif kind == "MX" and name in TXT:
            found = [{"type": 15, "data": f"10 mx.{name}."}]
        return route.fulfill(
            content_type="application/dns-json",
            headers={"access-control-allow-origin": "*"},
            body=json.dumps({"Status": 0 if name in TXT else 3, "Answer": found}),
        )

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1000, "height": 900}, device_scale_factor=1.25)
        problems: list[str] = []
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.on("console", lambda m: "down.test" in m.text or "ERR_FAILED" in m.text or problems.append(m.text))
        for host in ("cloudflare-dns.com", "dns.google"):
            page.route(f"https://{host}/**", answer)
        page.goto(f"http://127.0.0.1:{server.server_port}/")

        def stamp(text: str) -> None:
            # Not wait_for_function: it uses eval, which the policy of the page forbids.
            expect(page.locator("#stamp")).to_have_text(text)

        def check(domain: str) -> None:
            page.fill("#domain", domain)
            page.click("#ask button")

        stamp("Delivered")
        page.click("[data-sample='bank.example']")
        stamp("Refused")
        page.fill("#ip", "203.0.113.17")
        page.click("#try button")
        expect(page.locator("#answer")).to_contain_text("Yes. This server may send")
        assert not asked, asked

        check("info@live.test")
        stamp("To spam")
        assert "Up to 256 IPv4 addresses" in page.inner_text("#found") and "TXT _dmarc.live.test" in asked
        check("evil.test")
        stamp("Delivered")
        assert page.evaluate("window.hit") is None and page.locator("main img").count() == 0
        assert "is no DMARC record" in page.inner_text("#advice")
        check("gone.test")
        stamp("Unknown")
        check("down.test")
        stamp("No answer")
        assert page.locator("#advice").is_hidden()

        page.click("[data-sample='shop.example']")
        stamp("Delivered")
        page.set_viewport_size({"width": 340, "height": 800})
        assert page.evaluate("document.documentElement.scrollWidth") == 340
        assert not problems, problems
        if len(sys.argv) > 1:
            page.set_viewport_size({"width": 1280, "height": 960})
            page.wait_for_timeout(400)
            page.evaluate("document.querySelector('.letter').scrollIntoView(); scrollBy(0, -36)")
            page.screenshot(path=sys.argv[1])
        browser.close()
    print("the page works")


if __name__ == "__main__":
    main()
