# SPDX-License-Identifier: MIT
"""Optional loopback browser smoke test. Run with PYTHONPATH=. and Playwright Chromium."""

from unittest.mock import patch

from playwright.sync_api import expect, sync_playwright
from test_egress_desk import EgressDeskTests, hub

from mojatinysec_egress import routes


def verify(t):
    t.server.inspector = None
    t.desk.block_admins = {"alice"}
    hub.sync(t.state, t.credential, {"mode": "observe", "signals": [], "applied": 0, "feed_version": None}, t.now)
    points = {
        "192.0.2.1": [578, 136, "Roma", "IT"],
        "198.51.100.3": [305, 114, "Montréal", "CA"],
        "8.8.8.8": [147, 150, "Seattle", "US"],
    }

    def geo(store, data, probes, rows, now):
        return {"demo": [547, 114, "Paris", "FR"]}, {
            r[2]: [points.get(r[2]), "Example Network", 64500, False] for r in rows
        }

    for i in range(12):
        batch = t.sample(t.now - 3600 * i - 20)
        batch["rows"][0].append("nginx")
        batch["rows"][1][1] = "b" * 16
        batch["rows"][1][9] = i + 1
        batch.update(v=2, incoming={"US": 3 + i, "GB": 15 - i}, sources=[["8.8.8.8", "tcp", 443, "US", 3 + i]])
        assert t.store.accept("demo", batch, t.now)
    with patch.object(routes, "geography", geo), sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--no-zygote", "--disable-gpu", "--disable-background-networking"])
        tab = browser.new_page(
            viewport={"width": 1420, "height": 1000}, extra_http_headers={"X-MojaTinySec-Admin": "alice"}
        )
        tab.set_default_timeout(8000)
        tab.clock.install()
        origin = "http://127.0.0.1:" + str(t.server.server_port)
        t.desk.origin = origin
        errors = []
        tab.on("pageerror", lambda error: errors.append(str(error)))
        tab.goto(origin + "/?lang=it&refresh=30")
        tab.wait_for_selector(".flow-row")
        for width in [390, 768, 1280, 1420]:
            tab.set_viewport_size({"width": width, "height": 920})
            tab.clock.run_for(300)
            assert tab.evaluate("document.documentElement.scrollWidth") <= width
        tab.locator("#room").click()
        tab.locator("#flow-search").fill("nginx")
        tab.locator(".flow-row").first.click()
        with tab.expect_response(lambda r: r.url.startswith(origin + "/?lang=it")):
            tab.clock.run_for(31500)
        expect(tab.locator("#live-status")).to_contain_text("Live")
        assert tab.locator("#flow-search").input_value() == "nginx"
        assert "nginx" in tab.locator(".flow-detail").inner_text()
        tab.keyboard.press("Escape")

        def unavailable(route):
            route.fulfill(status=503, content_type="text/plain", body="maintenance")

        tab.route(origin + "/?**", unavailable)
        tab.locator("#sync-now").click()
        expect(tab.locator("#live-status")).to_contain_text("Dati non aggiornati")
        assert tab.locator("#flow-search").input_value() == "nginx"
        tab.unroute(origin + "/?**", unavailable)
        tab.locator("#sync-now").click()
        expect(tab.locator("#live-status")).to_contain_text("Aggiornato")
        tab.locator("#flow-help summary").click()
        tab.clock.run_for(60000)
        assert "In pausa" in tab.locator("#live-status").inner_text()
        tab.locator("#flow-help summary").click()
        tab.locator("#interval").select_option("60")
        tab.locator("nav").get_by_role("link", name="Uscite", exact=True).click()
        expect(tab.get_by_role("heading", name="Connessioni in uscita")).to_be_visible()
        expect(tab.locator(".out-panel tbody tr").first).to_be_visible()
        tab.locator(".out-filter > summary").click()
        tab.locator(".out-search select[name=probe]").select_option("demo")
        tab.locator(".out-search button").click()
        expect(tab.locator(".out-filter > summary")).to_contain_text("demo")
        expect(tab.locator("#peer-blocks")).to_be_visible()
        tab.goto(origin + "/?lang=en")
        tab.wait_for_selector(".flow-row")
        tab.locator("#flow-help summary").click()
        tab.context.set_extra_http_headers({"X-MojaTinySec-Admin": "other"})
        with tab.expect_navigation(wait_until="load", timeout=8000):
            tab.locator("#sync-now").click()
        assert tab.locator("#traffic-map").count() == 0
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for this test")
    fixture = EgressDeskTests()
    try:
        fixture.setUp()
        verify(fixture)
    finally:
        fixture.doCleanups()
    print("OK: responsive layout, live refresh, filters, outage, pause and access change")
