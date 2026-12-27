# -*- coding: utf-8 -*-
"""Đo thời gian phản hồi API all-tool (chạy trên máy trợ lý, port 2803).
Mỗi endpoint đo 3 lần (history 1 lần), lấy trung vị. Lưu JSON + in bảng.
"""
import json, statistics, time
import requests

BASE = 'http://127.0.0.1:2803'
OUT = '/home/hatch/workspace/all-tool/perf_api_results.json'

TESTS = [
    ("GET /ping", "GET", "/ping", None, 3, 10),
    ("GET / (trang chính)", "GET", "/", None, 3, 30),
    ("GET /static/js/main.min.js", "GET", "/static/js/main.min.js", None, 2, 30),
    ("GET /static/css/style.css", "GET", "/static/css/style.css", None, 2, 30),
    ("POST /api/check-dns-basic", "POST", "/api/check-dns-basic",
     {"domain": "google.com", "record_types": ["A", "TXT", "MX", "SOA", "NS"]}, 3, 60),
    ("POST /api/check-dns (full)", "POST", "/api/check-dns",
     {"domain": "google.com", "record_types": ["A", "MX", "TXT"]}, 3, 60),
    ("POST /api/check-dns-bulk (3 domain)", "POST", "/api/check-dns-bulk",
     {"domains": ["google.com", "github.com", "example.com"]}, 2, 90),
    ("POST /api/check-ssl-bulk (2 domain)", "POST", "/api/check-ssl-bulk",
     {"domains": ["google.com", "github.com"]}, 2, 90),
    ("POST /api/check-host", "POST", "/api/check-host",
     {"host": "google.com"}, 3, 60),
    ("POST /api/check-email-auth", "POST", "/api/check-email-auth",
     {"domain": "google.com"}, 3, 60),
    ("POST /api/whois", "POST", "/api/whois",
     {"domain": "google.com", "include_html": False}, 2, 60),
    ("POST /api/check-ssl", "POST", "/api/check-ssl",
     {"domain": "google.com"}, 2, 90),
    ("POST /api/check-dns-history", "POST", "/api/check-dns-history",
     {"domain": "google.com"}, 1, 180),
    ("GET /api/ssl-free/list", "GET", "/api/ssl-free/list", None, 2, 30),
]

results = []
for name, method, path, body, samples, timeout in TESTS:
    times, statuses, sizes = [], [], []
    for _ in range(samples):
        t0 = time.perf_counter()
        try:
            r = requests.request(method, BASE + path, json=body, timeout=timeout)
            dt = time.perf_counter() - t0
            times.append(round(dt, 3))
            statuses.append(r.status_code)
            sizes.append(len(r.content))
        except Exception as e:
            times.append(None)
            statuses.append(type(e).__name__)
            sizes.append(0)
        time.sleep(1)
    ok = [t for t in times if t is not None]
    results.append({
        "name": name, "samples_s": times, "status": statuses,
        "median_s": round(statistics.median(ok), 3) if ok else None,
        "min_s": min(ok) if ok else None, "max_s": max(ok) if ok else None,
        "size_bytes": sizes[0] if sizes else 0,
    })

with open(OUT, "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=2)

print(f"{'Chức năng':<38} {'Trung vị':>9} {'Nhỏ nhất':>9} {'Lớn nhất':>9}  HTTP")
for r in results:
    med = f"{r['median_s']:.3f}s" if r['median_s'] is not None else "LỖI"
    mn = f"{r['min_s']:.3f}s" if r['min_s'] is not None else "-"
    mx = f"{r['max_s']:.3f}s" if r['max_s'] is not None else "-"
    print(f"{r['name']:<38} {med:>9} {mn:>9} {mx:>9}  {r['status']}")
print("Saved:", OUT)
