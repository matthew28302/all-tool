#!/usr/bin/env python3
"""Verify design-proposals 04/05/06 via raw CDP on own Vivaldi 9229.
Key learning: Emulation.setDeviceMetricsOverride must be applied AFTER navigate
(else innerHeight stays at the real window viewport 1231x780), and the real
window must be big enough that the compositor surface covers the clip, else
captureScreenshot tiles the 780px surface (page appears twice). So: resize the
actual window via Browser.setWindowBounds first, then override, then plain PNG.
"""
import base64, json, time, urllib.request
import websocket

CDP = "http://127.0.0.1:9229"
BASE = "http://127.0.0.1:2810"
OUT = "/home/hatch/workspace/your_files/design-proposals-2026-12-01"
# Vivaldi chrome overhead measured: window 1280x900 -> viewport 1231x780
CHROME_W, CHROME_H = 49, 120

def http_json(path, method="GET"):
    req = urllib.request.Request(CDP + path, method=method)
    return json.loads(urllib.request.urlopen(req, timeout=10).read())

class CDPClient:
    def __init__(self, ws_url):
        self.ws = websocket.create_connection(ws_url, timeout=30)
        self.mid = 0
        self.events = []
    def call(self, method, params=None, timeout=30):
        self.mid += 1
        mid = self.mid
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        t0 = time.time()
        while time.time() - t0 < timeout:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)
        raise TimeoutError(method)
    def drain(self):
        self.ws.settimeout(0.3)
        try:
            while True:
                self.events.append(json.loads(self.ws.recv()))
        except Exception:
            pass
        self.ws.settimeout(30)
    def evaluate(self, expr):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
        if r.get("exceptionDetails"):
            raise RuntimeError(str(r["exceptionDetails"])[:600])
        return r["result"].get("value")
    def shot(self, path):
        try:
            self.call("Page.bringToFront", timeout=10)
        except Exception:
            pass
        time.sleep(0.6)
        for attempt in range(3):
            try:
                r = self.call("Page.captureScreenshot", {"format": "png"}, timeout=60)
                with open(path, "wb") as f:
                    f.write(base64.b64decode(r["data"]))
                return
            except Exception as e:
                print(f"  shot retry {attempt+1}: {type(e).__name__}")
                time.sleep(2)
        raise RuntimeError("captureScreenshot failed 3x")
    def close(self):
        self.ws.close()

def console_errors(client):
    errs = []
    for e in client.events:
        m = e.get("method")
        if m == "Runtime.exceptionThrown":
            errs.append("exception: " + str(e["params"].get("exceptionDetails", {}).get("text", ""))[:200])
        elif m == "Runtime.consoleAPICalled" and e["params"].get("type") == "error":
            errs.append("console.error: " + " ".join(str(a.get("value", a.get("description", ""))) for a in e["params"]["args"])[:200])
        elif m == "Log.entryAdded" and e["params"]["entry"].get("level") == "error":
            errs.append("log.error: " + e["params"]["entry"].get("text", "")[:200])
    return errs

# --- browser-level connection for window resize ---
ver = http_json("/json/version")
browser_ws = websocket.create_connection(ver["webSocketDebuggerUrl"], timeout=30)
bmid = [0]
def bcall(method, params=None):
    bmid[0] += 1
    mid = bmid[0]
    browser_ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
    t0 = time.time()
    while time.time() - t0 < 20:
        m = json.loads(browser_ws.recv())
        if m.get("id") == mid:
            return m.get("result", {})
    raise TimeoutError(method)

targets = http_json("/json/list")
page_t = next(t for t in targets if t["type"] == "page")
TARGET_ID = page_t["id"]
WINDOW_ID = bcall("Browser.getWindowForTarget", {"targetId": TARGET_ID})["windowId"]

def set_window(vw, vh):
    bcall("Browser.setWindowBounds", {"windowId": WINDOW_ID,
        "bounds": {"width": vw + CHROME_W, "height": vh + CHROME_H}})
    time.sleep(0.8)

c = CDPClient(page_t["webSocketDebuggerUrl"])
c.call("Page.enable")
c.call("Runtime.enable")
c.call("Log.enable")

DESIGNS = ["04-topnav-command", "05-launcher-cards", "06-split-workspace"]
report = {}
for slug in DESIGNS:
    url = f"{BASE}/{slug}/"
    info = {"url": url, "checks": {}}
    # ---- desktop 1280x900, default state first ----
    set_window(1280, 900)
    c.call("Page.navigate", {"url": url})
    time.sleep(2.0)
    c.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False})
    time.sleep(0.8)
    c.drain()
    info["checks"]["desktop_viewport"] = c.evaluate("({w: innerWidth, h: innerHeight})")
    info["checks"]["desktop_overflow"] = c.evaluate(
        "({scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, overflow: document.documentElement.scrollWidth > window.innerWidth})")
    info["checks"]["title"] = c.evaluate("document.title")
    info["checks"]["h1"] = c.evaluate("(document.querySelector('h1')||{}).textContent")
    c.shot(f"{OUT}/{slug}-desktop.png")
    # ---- interactions ----
    info["checks"]["chip_toggle"] = c.evaluate(
        """(() => { const ch = document.querySelectorAll('#dnsChips .chip'); if (!ch.length) return 'no-chips';
            const el = ch[1]; const b = el.classList.contains('on'); el.click();
            const a = el.classList.contains('on'); el.click();
            return {before_on: b, after_on: a, toggled: b !== a}; })()""")
    if slug == "04-topnav-command":
        info["checks"]["nav_click"] = c.evaluate(
            """(() => { const b = document.querySelectorAll('#navlinks button')[7]; b.click();
                return new Promise(r => setTimeout(() => r({clicked: 'SSL Check', ssl_visible: document.getElementById('screen-ssl-check').classList.contains('active'), h1: document.querySelector('#screen-ssl-check h1').textContent}), 200)); })()""")
        c.evaluate("() => document.querySelectorAll('#navlinks button')[0].click()")
    elif slug == "06-split-workspace":
        info["checks"]["nav_click"] = c.evaluate(
            """(() => { const b = document.querySelectorAll('#tabs button')[7]; b.click();
                return new Promise(r => setTimeout(() => r({clicked: 'SSL Check', out_title: document.getElementById('outTitle').textContent, has_56: document.getElementById('outBody').innerText.includes('56 ngày')}), 200)); })()""")
        c.evaluate("() => document.querySelectorAll('#tabs button')[0].click()")
    else:
        info["checks"]["card_click"] = c.evaluate(
            """(() => { document.querySelectorAll('#grid .card')[7].click();
                return new Promise(r => setTimeout(() => r({clicked: 'SSL Check', tool_visible: document.getElementById('view-tool').classList.contains('active'), h1: document.getElementById('toolTitle').textContent}), 200)); })()""")
        c.evaluate("() => document.getElementById('backBtn').click()")
        time.sleep(0.3)
    time.sleep(0.4)
    # ---- mobile 390x844 @ DSF2 ----
    # Fresh load so the shot shows the default state (and a fresh compositor frame).
    c.call("Page.navigate", {"url": url})
    time.sleep(2.0)
    # Window must host the full 780x1688 physical surface or the capture tiles.
    set_window(780, 1688)
    c.call("Emulation.setDeviceMetricsOverride", {"width": 390, "height": 844, "deviceScaleFactor": 2, "mobile": True})
    time.sleep(0.8)
    c.drain()
    info["checks"]["mobile_viewport"] = c.evaluate("({w: innerWidth, h: innerHeight})")
    info["checks"]["mobile_overflow"] = c.evaluate(
        "({scrollW: document.documentElement.scrollWidth, innerW: window.innerWidth, overflow: document.documentElement.scrollWidth > window.innerWidth})")
    c.shot(f"{OUT}/{slug}-mobile.png")
    c.drain()
    info["console_errors"] = console_errors(c)
    c.events = []
    report[slug] = info
    print(slug, json.dumps(info["checks"], ensure_ascii=False), "errors:", info["console_errors"])

c.call("Emulation.clearDeviceMetricsOverride")
set_window(1280, 900)
c.close()
print(json.dumps(report, ensure_ascii=False, indent=1))
