import json, sys
from playwright.sync_api import sync_playwright

BASE = "http://127.0.0.1:2810"
OUT = "/home/hatch/workspace/your_files/design-proposals-2026-12-01"
DESIGNS = [
    ("04-topnav-command", "navlinks", "dnsChips"),
    ("05-launcher-cards", "grid", None),
    ("06-split-workspace", "tabs", "dnsChips"),
]
report = {}
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp("http://127.0.0.1:9225", timeout=90000)
    ctx = browser.contexts[0]
    page = ctx.new_page()
    errors = []
    page.on("console", lambda m: errors.append(f"{m.type}: {m.text}") if m.type in ("error",) else None)
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))

    for slug, nav_id, chips_id in DESIGNS:
        url = f"{BASE}/{slug}/"
        info = {"url": url, "console_errors": [], "checks": {}}
        # ---- desktop ----
        page.set_viewport_size({"width": 1280, "height": 900})
        page.goto(url, wait_until="networkidle")
        page.wait_for_timeout(400)
        info["checks"]["desktop_overflow"] = page.evaluate(
            "() => ({scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, "
            "overflow: document.documentElement.scrollWidth > window.innerWidth})")
        info["checks"]["desktop_title"] = page.title()
        # click a chip (toggle off then on) if present
        if chips_id:
            chip = page.locator(f"#{chips_id} .chip").nth(1)
            before = chip.evaluate("el => el.classList.contains('on')")
            chip.click()
            after = chip.evaluate("el => el.classList.contains('on')")
            info["checks"]["chip_toggle"] = {"before_on": before, "after_on": after, "toggled": before != after}
            chip.click()  # restore
        # click a nav tab
        if nav_id == "navlinks":
            btn = page.locator("#navlinks button").nth(7)  # SSL Check
            btn.click()
            page.wait_for_timeout(300)
            info["checks"]["nav_click"] = {"clicked": "SSL Check",
                "ssl_visible": page.evaluate("() => document.getElementById('screen-ssl-check').classList.contains('active')"),
                "h1": page.locator("#screen-ssl-check h1").inner_text()}
            page.locator("#navlinks button").first.click()
            page.wait_for_timeout(200)
        elif nav_id == "tabs":
            btn = page.locator("#tabs button").nth(7)  # SSL Check
            btn.click()
            page.wait_for_timeout(300)
            info["checks"]["nav_click"] = {"clicked": "SSL Check",
                "out_title": page.locator("#outTitle").inner_text(),
                "out_has_56": "56 ngày" in page.locator("#outBody").inner_text()}
            page.locator("#tabs button").first.click()
            page.wait_for_timeout(200)
        elif nav_id == "grid":
            card = page.locator("#grid .card").nth(7)  # SSL Check card
            card.click()
            page.wait_for_timeout(300)
            info["checks"]["card_click"] = {"clicked": "SSL Check",
                "tool_visible": page.evaluate("() => document.getElementById('view-tool').classList.contains('active')"),
                "h1": page.locator("#toolTitle").inner_text()}
            # chip toggle inside opened tool screen: go back to DNS first
            page.locator("#backBtn").click()
            page.wait_for_timeout(200)
            page.locator("#grid .card").first.click()
            page.wait_for_timeout(200)
            chip = page.locator("#dnsChips .chip").nth(1)
            before = chip.evaluate("el => el.classList.contains('on')")
            chip.click()
            after = chip.evaluate("el => el.classList.contains('on')")
            info["checks"]["chip_toggle"] = {"before_on": before, "after_on": after, "toggled": before != after}
            page.locator("#backBtn").click()
            page.wait_for_timeout(200)
        page.screenshot(path=f"{OUT}/{slug}-desktop.png")
        # ---- mobile ----
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(400)
        info["checks"]["mobile_overflow"] = page.evaluate(
            "() => ({scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, "
            "overflow: document.documentElement.scrollWidth > window.innerWidth})")
        page.screenshot(path=f"{OUT}/{slug}-mobile.png")
        info["console_errors"] = list(errors)
        errors.clear()
        report[slug] = info
        print(slug, "OK", json.dumps(info["checks"], ensure_ascii=False)[:600])

print(json.dumps(report, ensure_ascii=False, indent=1))
