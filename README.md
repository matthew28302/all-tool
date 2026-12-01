# All-Tool — Network Tools Web App

> Bộ công cụ Web cho quản trị viên hệ thống / webmaster: kiểm tra DNS, SSL, Host, tra cứu lịch sử DNS và cấp chứng chỉ SSL miễn phí (ACME).
> Backend: **Python Flask** · Frontend: **HTML + Vanilla JS (main.js)** · Ngôn ngữ UI: **Tiếng Việt**

---

## 📖 Tài liệu cho AI / Developer mới (đọc trước)

Ứng dụng này là **một trang web duy nhất** (`/`) với **hệ thống tab** (sidebar bên trái). Toàn bộ logic nằm ở:

| File | Vai trò |
|---|---|
| `app.py` (~5900 dòng) | Toàn bộ backend Flask — 34 route (gồm `/`, `/ping`) |
| `static/js/main.js` (~4000 dòng) | Toàn bộ frontend logic, gọi API bằng `fetch` (qua `apiFetch` bọc token) |
| `static/css/style.css` (~3400 dòng) | Toàn bộ style (1 hệ token teal `#008080` + hổ phách, xem mục 30/11/2026) |
| `templates/index.html` | Khung trang + include các tab từ `templates/tabs/*.html` |
| `whois_lookup.py` | Module WHOIS (ưu tiên RDAP chuẩn, fallback cào HTML `whois.pavietnam.net`) |
| `tests/` | Test pytest (parse DNS/SSL) + smoke test Playwright cho 11 tab — chỉ chạy local, xem `tests/` |
| `python_detector.py` | Detect Python interpreter trên máy chủ |
| `acme/` | Lưu trữ order/key/session ACME (SSL miễn phí) |

> ⚠️ **Đã xoá (2026-09-16):** `import-ssl.sh`, endpoint `/api/install-ssl`, toàn bộ JS `installSsl*` — tính năng "Install SSL" cũ không còn trong codebase.

### Cách chạy

```bash
# 1. Tạo venv & cài dependencies
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt   # Windows (Git Bash)
# .venv/bin/python -m pip install -r requirements.txt     # Linux/macOS

# 2. Chạy server (port mặc định 2803, đổi bằng env PORT)
./run_server.sh          # script tự detect python
# hoặc:
.venv/Scripts/python.exe app.py

# 3. Mở http://localhost:2803
```

Dependencies: `Flask`, `Flask-Cors`, `dnspython`, `cryptography`, `requests`, `acme`, `josepy`.

Deploy Render: xem `render.yaml` (runtime python, start `waitress-serve` — production WSGI, không dùng Flask dev server). Chạy local vẫn dùng `./run_server.sh`.

> 🔐 **Secrets (2026-10-13):** toàn bộ credentials (CIRCL PDNS, ZeroSSL EAB, SSL.com EAB) đã được **xoá khỏi source code**. Thứ tự ưu tiên: biến môi trường → `local_secrets.json` (ngồi cạnh `app.py`, đã gitignore). ⚠️ Các key cũ vẫn còn trong git history — nên **rotate** key CIRCL/ZeroSSL/SSL.com nếu repo từng public.

---

## 🗺️ Sơ đồ kiến trúc & luồng hoạt động

```mermaid
flowchart LR
    subgraph Browser["Trình duyệt"]
        UI["index.html + main.js<br/>(hệ thống tab, defer scripts)"]
    end
    subgraph Flask["Flask Backend (app.py)"]
        DNS["/api/check-dns*<br/>dnspython"]
        SSLCHK["/api/check-ssl<br/>ssl module"]
        HOST["/api/check-host<br/>ip-api.com"]
        HIST["/api/check-dns-history<br/>8 nguồn DNS song song"]
        ACME["/api/ssl-free/*<br/>acme client"]
        STATIC["/static/*<br/>gzip + cache 1 ngày"]
    end
    UI -->|fetch JSON| Flask
    STATIC -->|js/css gzipped| UI
    DNS --> RESOLVERS["25 public DNS resolvers<br/>(Google, Cloudflare, Quad9...)"]
    SSLCHK --> TARGET["Target :443"]
    HOST --> IPAPI["ip-api.com"]
    HIST --> PDNS["Mnemonic / Robtex / OTX / urlscan<br/>HackerTarget / RapidDNS / Subdomain Center"]
    ACME --> CA["Let's Encrypt / ZeroSSL / SSL.com"]
```

### Mô tả từng tab (flow người dùng)

| Tab | Flow | API chính | Trạng thái khi test |
|---|---|---|---|
| **DNS** | Nhập domain → chọn record types (A/AAAA/CNAME/MX/TXT/NS/SOA/CAA) → query **song song 25 resolver** → hiển thị so sánh kết quả + trạng thái propagate | `POST /api/check-dns` (detail), `/api/check-dns-basic` | ✅ Hoạt động tốt (google.com: 23/25 resolver thành công) |
| **Bulk DNS** | Dán danh sách domain → resolve hàng loạt → bảng IP/MX/NS | `POST /api/check-dns-bulk` | ✅ OK (test 2 domain) |
| **DNS History** | Nhập domain → tổng hợp DNS/passive DNS từ **8 nguồn miễn phí không cần API key** → dedupe, gom theo từng mốc thời gian và từng record type (A/AAAA/MX/NS/TXT/CNAME/SUBDOMAIN), mở rộng first/last seen giữa các nguồn | `POST /api/check-dns-history` | ✅ OK |
| **Host Check** | Nhập IP/domain → IP, ASN, ISP, reverse DNS, geolocation (ip-api.com) | `POST /api/check-host` | ✅ OK |
| **WHOIS** | Ưu tiên API `whois.net.vn` cho quốc tế và `.vn`, sau đó RDAP chuẩn, WHOIS port 43 và fallback PA Việt Nam | `POST /api/whois` | ✅ OK |
| **Email Auth** | Quét SPF, DKIM, DMARC, MX; tự động thử selector DKIM theo catalogue của Google Workspace, Microsoft 365, cPanel, iRedMail, MDaemon, Mailcow, Kerio, DirectAdmin và hiển thị Found/Not found từng record | `POST /api/check-email-auth` | ✅ OK |
| **SSL Check** | Nhập domain → lấy cert từ :443 → status, hạn còn lại, issuer, SAN, redirect và toàn bộ chain (Leaf, Chain 1, Chain 2...) | `POST /api/check-ssl` | ✅ OK |
| **SSL Bundle** | Upload ZIP / scan folder / paste PEM → tách & gộp cert+CA bundle, kiểm tra match key | `POST /api/ssl-upload`, `GET /api/ssl-catalog`, `POST /api/check-cert-file` | ✅ Đã fix đường dẫn (env `SSL_CATALOG_DIR`) |
| **SSL Decoder** | 3 mode: Match Checker (cert↔key), Certificate Decoder, CSR Decoder | client-side (forge.js) + `POST /api/check-cert-file` | ✅ UI render OK |
| **SSL Miễn Phí** | Wizard 5 bước: nhập domain/SANs → chọn CA (LE/ZeroSSL/SSL.com) → chọn DNS-01/HTTP-01 → server tạo CSR+order ACME → user thêm TXT record → verify → nhận cert 90 ngày | `POST /api/ssl-free/start` → `/check-challenge` → `/finalize` → `GET /list` | ✅ Đã fix lỗi JS load (bỏ gọi installSsl) |

Tab `Install SSL` và tab `AI Chat` đã bị **xoá hoàn toàn** khỏi codebase (2026-09-16): endpoint `/api/install-ssl`, `/api/ai/*`, toàn bộ JS/CSS liên quan đều đã dọn sạch.

### Danh sách API endpoints

```
GET  /                          Trang chính
GET  /ping                      Health check
GET  /api/python-info           Thông tin Python trên server
GET  /api/system-info           Thông tin hệ thống
POST /api/check-dns             DNS checker chi tiết (25 resolvers)
POST /api/check-dns-basic       DNS checker rút gọn
POST /api/check-dns-bulk        DNS hàng loạt
POST /api/check-dns-history     DNS/passive DNS history (8 nguồn miễn phí)
POST /api/whois                 WHOIS (ưu tiên RDAP chuẩn, fallback cào HTML)
GET  /api/record-types          Danh sách record types
GET  /api/dns-servers           Danh sách DNS servers
POST /api/clear-cache           Xoá cache DNS
POST /api/check-ssl             Kiểm tra chứng chỉ SSL domain
POST /api/check-host            IP/ASN/geolocation của host
POST /api/check-email-auth     SPF/DKIM/DMARC/MX và mail platform fingerprints
POST /api/ssl-catalog           Quét thư mục cert trên server
POST /api/ssl-upload            Upload ZIP/folder cert
GET  /api/ssl-quick-list        Popup "Hiển thị SSL": kind=zip (file .zip trong ~/Downloads) / kind=folder (thư mục trong ~/Desktop/ssl), hỗ trợ ?q=
GET  /api/ssl-quick-zip         Tải bytes 1 file ZIP trong ~/Downloads (?path=...) để phân giải như Upload ZIP
GET  /api/ssl-quick-folder      Đọc text 1 thư mục trong ~/Desktop/ssl (?path=...) để phân giải như Scan Folder
POST /api/check-cert-file       Parse file cert
POST /api/ssl-free/start        Bắt đầu order ACME (tạo CSR, gửi order)
POST /api/ssl-free/check-challenge   Verify DNS-01/HTTP-01
POST /api/ssl-free/finalize     Hoàn tất, tải cert
POST /api/ssl-free/clear-dns-cache  Xoá cache DNS interno
GET  /api/ssl-free/list         Danh sách order đã lưu
GET/DELETE /api/ssl-free/item/<id>   Chi tiết / xoá order
GET  /api/ssl-free/session/<id>/status  Trạng thái session
```

### Biến môi trường

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `PORT` | `2803` | Port server (local) |
| `SSL_CATALOG_DIR` | `~/Desktop/ssl` | Thư mục mặc định cho SSL Bundle scan folder |
| `SSL_DOWNLOADS_DIR` | `~/Downloads` | Thư mục mặc định cho popup "Hiển thị SSL" ở Upload ZIP |
| `DATABASE_URL` | _(rỗng = lưu file local)_ | Postgres để lưu lịch sử Free SSL **khi deploy cloud** (Render/Replit filesystem bị xóa mỗi restart). Replit: Postgres có sẵn (`DATABASE_URL` tự có). Render: tạo Postgres free ở Neon/Supabase rồi set env này. Không set → lưu file `acme/issued_ssl_store.json` như cũ |
| `SSL_CATALOG_ALLOWED_ROOTS` | _(rỗng)_ | Các thư mục gốc được phép quét thêm, cách nhau `;` |
| `WHOIS_CACHE_TTL_SECONDS` | `3600` | TTL cache WHOIS (WHOIS thay đổi chậm; trước đây 15s dội nguồn) |
| `ALLTOOL_API_TOKEN` | _(rỗng = API mở)_ | **Bắt buộc đặt trước khi cho người khác dùng / mở ra mạng.** Khi đặt, mọi `/api/*` yêu cầu header `X-API-Token: <token>` (so sánh constant-time); frontend hỏi token 1 lần/tab, chỉ lưu sessionStorage |
| `ALLTOOL_API_ALLOW_IPS` | _(rỗng)_ | IP/CIDR allowlist, cách nhau `,` — chặn trước cả auth/rate-limit |
| `ALLTOOL_RATE_LIMIT_PER_MINUTE` | `60` | Rate-limit sliding-window in-memory cho API thường (theo IP) |
| `ALLTOOL_RATE_LIMIT_SENSITIVE_PER_MINUTE` | `10` | Rate-limit cho API nhạy cảm (`/api/mail-test`, `/api/ssl-free/*`) |
| `ALLTOOL_MAX_UPLOAD_MB` | `50` | Giới hạn kích thước upload (`MAX_CONTENT_LENGTH`) |
| `CORS_ORIGINS` | _(rỗng = same-origin)_ | Giới hạn CORS, ví dụ `https://a.com,https://b.com`; `*` chỉ dùng khi cố ý |
| `CACHE_TTL_SECONDS` / `CACHE_MAX_ENTRIES` | `300` / `2000` | TTL + giới hạn số entry cache DNS cơ bản |
| `DNS_HISTORY_CACHE_TTL_SECONDS` / `..._MAX_ENTRIES` | `900` / `500` | TTL + giới hạn cache DNS History |
| `CIRCL_PDNS_USER` / `CIRCL_PDNS_PASS` | _(rỗng)_ | Credentials CIRCL Passive DNS |
| `ZEROSSL_EAB_KID` / `ZEROSSL_EAB_HMAC_KEY` | _(rỗng)_ | EAB ZeroSSL (bắt buộc khi chọn provider zerossl) |
| `SSLCOM_EAB_KID` / `SSLCOM_EAB_HMAC_KEY` | _(rỗng)_ | EAB SSL.com (bắt buộc khi chọn provider sslcom) |

---

## 🔍 Kết quả kiểm tra flow (2026-09-16, Windows + Git Bash — sau đợt fix)

| Kiểm thử | Kết quả |
|---|---|
| Load trang: lỗi console/JS | ✅ **0 lỗi** (trước: 2 lỗi) |
| `POST /api/check-dns` cloudflare.com A | ✅ 24/25 resolvers |
| UI tab SSL Check: cloudflare.com | ✅ Hiển thị leaf + full certificate chain |
| UI tab Host Check: 1.1.1.1 | ✅ IP/ASN/ISP/reverse DNS |
| UI tab DNS History: github.io | ✅ **sẽ thay đổi theo nguồn khả dụng**, không còn trộn dữ liệu CT Logs thành TXT |
| Gzip static files | ✅ main.js 194KB → **37.5KB** (giảm 81%) |
| DCL / Load time | ✅ ~700ms (trước: chặn 8.5s do fetch AI models) |
| Transfer size trang | ✅ ~63KB lần đầu (trước: ~320KB) |
| Tab AI Chat đã xoá hoàn toàn | ✅ `/api/ai/*` trả về 404, 0 hàm AI trong JS, 0 console error |

---

## ⚠️ Các vấn đề đã biết (phân tích)

### Đã sửa ✅ (2026-09-16)
1. ✅ **Lỗi JS `installSslLoadCatalog`** — xoá toàn bộ code install-ssl khỏi `main.js` (192 dòng) + backend route `/api/install-ssl` + `import-ssl.sh`.
2. ✅ **404 `theme-premium.css`** — bỏ `<link>` khỏi `index.html`.
3. ✅ **Hardcode `/home/nvpa/Desktop/ssl`** — chuyển sang env `SSL_CATALOG_DIR` (mặc định `~/Desktop/ssl`).
4. ✅ **`mkdtemp(dir='/tmp')`** — dùng tempfile mặc định (không lỗi Windows).
5. ✅ **Chặn 8.5s lúc load** — xoá hoàn toàn tab AI Chat (frontend + backend `/api/ai/*` + CSS), không còn fetch model lúc startup.
6. ✅ **DNS History ít dữ liệu / sai loại** — dùng 8 nguồn DNS/passive DNS miễn phí, bỏ crt.sh vì đây là Certificate Transparency chứ không phải DNS; bổ sung HackerTarget DNS, RapidDNS và Subdomain Center; merge cross-source + dedupe thông minh.
7. ✅ **DNS History khó đọc** — thiết kế lại record item: badge màu theo record type, IP đậm màu xanh, live-dot xanh nhấp nháy cho record còn hiệu lực, filter theo type, limit render 60 records + nút "Xem thêm".
8. ✅ **SSL thiếu certificate chain** — TLS handshake lấy toàn bộ chain server trình bày, parse từng certificate và hiển thị Leaf/Chain 1/Chain 2 với CN, issuer, organization, hạn, serial, signature và SAN.
8. ✅ **Vệ sinh repo** — xoá `__pycache__`, `server.log`, `ssl_history.db`, `proxy.txt`, ~40 script rác (`fix*.py`, `inject_tools*.py`...), backup files; `.gitignore` đầy đủ.
9. ✅ **Hiệu năng** — gzip static (route tùy chỉnh + chống path traversal), `Cache-Control: max-age=86400`, `defer` cho CDN scripts, guard lucide icons.
10. ✅ **Xoá toàn bộ AI Chat** — bỏ ~800 dòng JS (`aiChats`, `loadAIModels`, `sendAIRequest`...), ~900 dòng Python (routes `/api/ai/*`, `AI_TOOLS`, `execute_ai_tool`, `fetch_nvidia_models`...), ~550 dòng CSS (`.ai-*`), imports thừa (`HTTPAdapter`, `Retry`, `stream_with_context`), file `tab_ai.html.bak`.

### Còn tồn tại 🟠
1. **Bug layout mobile (<980px):** ~~`.tab-nav` sticky `height:100vh` đè kín content~~ — **đã sửa 30/11/2026 (nhóm thiết kế):** mobile dùng `<select id="tabSelect">` chọn tab thay cho dải tab cuộn ngang; chưa render thật trên điện thoại để kết luận cuối cùng.
2. **CDN dependencies** (lucide pinned `1.55.0`/jszip/forge/fonts) — offline mất icon & một số tính năng.
3. **Credentials cũ trong git history** — đã xoá khỏi source nhưng cần rotate key CIRCL/ZeroSSL/SSL.com nếu repo từng public.

### Đã tối ưu thêm (2026-10-13) ✅
1. ✅ **Production server:** render.yaml dùng `waitress-serve` thay Flask dev server; thêm `waitress` vào requirements.
2. ✅ **Cache hit không còn `deepcopy`:** DNS History cache lưu JSON đã serialize sẵn (2.6MB response: ~1s → **0.1s**); DNS basic dùng JSON clone.
3. ✅ **Giới hạn cache:** thêm `CACHE_MAX_ENTRIES` / `DNS_HISTORY_CACHE_MAX_ENTRIES` + prune entry cũ nhất — chống phình memory khi chạy lâu.
4. ✅ **Resolver `configure=False`** cho các query đã set nameservers thủ công — bỏ đọc `/etc/resolv.conf` mỗi query (200 lần/request với DNS Check).
5. ✅ **DNSSEC dùng executor global** thay vì tạo ThreadPoolExecutor(2) mới mỗi lần gọi.
6. ✅ **Connection pooling:** `_augment_history_sources` + `_request_public_dns_cache_clear` dùng session dùng chung thay `requests.get`.
7. ✅ **Chống LFI:** `/api/ssl-catalog?path=` và `/api/check-cert-file` chỉ cho đọc trong `SSL_CATALOG_DIR` / roots env / thư mục upload tạm — chặn đọc file hệ thống tuỳ ý.
8. ✅ **CORS cấu hình được** qua env `CORS_ORIGINS` (mặc định vẫn `*`).
9. ✅ **Dọn imports:** bỏ `subprocess`, `ipaddress`, `ec`, `acme_challenges`, alias `cx509` trùng; shebang về dòng 1; log payload cert về `debug`.
10. ✅ **Frontend — main.min.js chạy TRƯỚC CDN libs:** đổi thứ tự script (`main.min.js` đầu, rồi lucide/jszip/forge) + `?v=` cache-busting cho main.min.js → tab tương tác được ngay khi file local tải xong (~100ms) thay vì chờ ~190KB CDN (vài giây trên mạng chậm).
11. ✅ **Lazy-load forge/jszip an toàn:** thêm `ensureForge()` / `ensureJszip()` (tự inject `<script>` khi cần); guard ở tất cả entry point dùng lib (SSL Bundle: file zip, folder, paste, tạo PFX; SSL Decoder: decode cert/key/csr, match key; Free SSL: gói download). Không còn window "main.js chưa chạy vì CDN".
12. ✅ **Google Fonts không render-blocking:** load qua `media="print" onload` + `<noscript>` fallback (giữ `display=swap`).
13. ✅ **`.tab-content` giảm blur 16px → 8px** (raster nhanh hơn; sidebar/hero giữ nguyên).
14. ✅ **HTML response `Cache-Control: no-store`** — luôn lấy template mới nhất sau khi deploy (static assets vẫn cache qua `?v=`).

> Kết quả đo (warm): toàn bộ script về đích ~166ms song song, main.min.js execute đầu tiên; idle 60fps, scroll panel chính 60fps (warm). Đã test luồng SSL Bundle/Decoder/Free SSL với CDN bị gỡ tag (mô phỏng CDN chậm) — decode/paste/lazy-load forge+JSZip đều chạy đúng, console sạch.

### Đã sửa thêm (2026-11-30) ✅ — bảo mật (P0), đúng/sai kết quả (P1), chất lượng code (P3)
1. ✅ **Bảo mật API (P0):** `acme/acme_accounts.json` vào `.gitignore`; mọi `/api/*` yêu cầu header `X-API-Token` khi đặt env `ALLTOOL_API_TOKEN` (so sánh constant-time, kèm IP allowlist `ALLTOOL_API_ALLOW_IPS`); rate-limit sliding-window in-memory (60 req/phút thường, 10 req/phút cho `/api/mail-test` + `/api/ssl-free/*`); `MAX_CONTENT_LENGTH` 50MB; CORS mặc định same-origin (chỉ mở khi đặt `CORS_ORIGINS`). Frontend gọi API qua `apiFetch` (13 điểm gọi trong `main.js` + `mailtest.js`), token chỉ lưu sessionStorage, hỏi lại khi 401. ⚠️ Key Let's Encrypt trong `acme_accounts.json` vẫn cần **rotate** (đã từng nằm trong repo public) và key cũ trong git history vẫn cần rotate.
2. ✅ **DNS báo lỗi rõ ràng (P1-6):** backend phân biệt "không có bản ghi" (`NXDOMAIN`/`NoAnswer` → `no_records`) với "tra cứu lỗi" (timeout/không liên lạc được resolver → `lookup_error` + `error_code`); `POST /api/check-dns` trả `summary.lookup_error` + `responded_resolvers` + `error_rate` từng loại; `POST /api/check-dns-basic` trả `dns_lookup_error` + `lookup_error_types`. Frontend hiện banner cảnh báo "Không kiểm tra được DNS" thay vì bảng trống, header không còn ghi "25 public resolvers" khi 0 resolver phản hồi. Lưu ý: trên máy chặn UDP DNS thì kết quả DNS sai là giới hạn của máy, không phải lỗi code — cờ lỗi chỉ để không hiển thị sai như fact.
3. ✅ **Email-auth phân biệt lỗi DNS (P1-7):** SPF/DMARC/MX/DKIM lỗi tầng DNS trả status `lookup_error` (không kết luận `not_found`); payload thêm `dns_lookup_error`, `lookup_error_detail`, `mx_status`; frontend hiện banner + badge "Không kiểm tra được".
4. ✅ **Hết `CryptographyDeprecationWarning` (P1-8):** mọi chỗ đọc hạn cert dùng helper `_cert_validity()` với `not_valid_before_utc`/`not_valid_after_utc` (chỉ fallback naive khi cryptography quá cũ).
5. ✅ **`requirements.txt` ghim version** theo `.venv-test` (Flask 3.1.3, cryptography 50.0.2, dnspython 2.9.2...); `pytest`/`playwright`/`rjsmin` ghi rõ chỉ dùng cho dev/test local.
6. ✅ **Lỗi 500 có cấu trúc (P3-8):** 21 route handler dùng `_api_error()` trả `{error: {code, message}}`, chi tiết chỉ ghi log server; hết `except:` trần (5 chỗ → exception cụ thể); `except Exception` còn lại chủ yếu ở biên I/O đã phân loại. Lỗi 400 validation giữ message gốc (là chuỗi kiểm chứng, không phải traceback).
7. ✅ **Audit 79 chỗ `innerHTML` (P3-9):** 75 chỗ đã escape đúng hoặc chỉ là chuỗi tĩnh; sửa 4 chỗ chưa escape (`showSSLMessage` nhận tên file/lỗi server, `e.message` ở match-checker, `last_check_results` Free SSL, `errorText` danh sách SSL đã lưu) + escape thêm status domain-progress.
8. ✅ **Giới hạn thread fan-out (P3-10):** executor global 128 → 32 worker; pool theo request 40 → 16 (bulk DNS/SSL, DNS history); app vẫn đáp ứng tốt (xem đo lại 30/11 dưới đây).
9. ✅ **WHOIS ưu tiên RDAP (P3-11):** `whois_lookup.py` đã có RDAP (bootstrap IANA → server RDAP theo TLD) và thử trước cào HTML; TTL cache WHOIS 15s → 3600s.
10. ✅ **Test (P3-7):** `tests/` — 19 unit test pytest (phân loại DNS, email-auth, parse SSL, lỗi có cấu trúc) + 3 smoke test Playwright (homepage, 11 tab, banner lỗi DNS) — chạy local: `.venv-test/bin/python -m pytest tests/ -q` → **22 passed**. Chưa tách `app.py`/`main.js` thành blueprint/module (xem mục "Gợi ý" bên dưới — quyết định có lý do).

### Đo lại sau sửa (2026-11-30, máy trợ lý, waitress port 2806)
| Đo | Kết quả |
|---|---|
| `GET /` | 200 |
| `POST /api/check-dns` google.com A | 200 — `summary.lookup_error=true`, `responded_resolvers=0` (UDP DNS máy này bị chặn; đúng hành vi mới: báo lỗi thay vì bảng trống) |
| `POST /api/check-dns-basic` google.com | 200 — `dns_lookup_error=false`, A/MX/NS/SOA/TXT đều success (DoH qua HTTPS hoạt động trên máy này; chỉ UDP tới 25 resolver bị chặn) |
| `POST /api/check-email-auth` google.com | 200 — `dns_lookup_error=true`, SPF/DMARC `lookup_error` (không còn kết luận sai `not_found`) |
| `POST /api/check-ssl` google.com | 200 — đủ chain, không còn `CryptographyDeprecationWarning` |
| `POST /api/whois` google.com | 200 — nguồn RDAP |
| `POST /api/check-host` 1.1.1.1 | 200 |

---

## 🧭 Gợi ý thứ tự sửa (nếu tiếp tục phát triển)

1. ~~Fix media query mobile `<980px`~~ — đã sửa 30/11/2026 bằng `<select>` chọn tab; còn cần render thật trên điện thoại để kết luận.
2. Refactor: tách `app.py` thành blueprint theo nhóm chức năng (dns/ssl/acme), tách `main.js` thành module — **chưa làm 30/11/2026 (quyết định có chủ ý):** `app.py` dùng chung state module-level (executor, cache, decorator `_cached_post_api`, hook auth/rate-limit `before_request`) mà 34 route cùng đọc/ghi, `main.js` dùng chung global (`apiFetch`, `__reqControllers`, `switchTab`) và project không có bundler (phục vụ file tĩnh thô). Tách big-bang lúc này dễ vỡ app mà chưa có gì bảo vệ ngoài test mới thêm (22 test). Hướng an toàn: tách từng nhóm nhỏ sau khi đã có test bao phủ route đó, giữ nguyên hành vi + khối bảo mật, kiểm chứng bằng cách gọi lại API.
3. Production: waitress/gunicorn + reverse proxy nginx (gzip + cache tại đó).

## License

MIT License - Feel free to use and modify


## Watchdog tự khởi động lại server (thêm 01/12/2026)

VM của máy trợ lý hay bị thay thế (chỉ `~/workspace` sống sót) nên tiến
trình waitress sẽ chết theo VM; ngoài ra server chạy lâu có thể treo kiểu
SSL check timeout ~10s (tối 30/11). Cơ chế watchdog + cron sẽ tự kéo
server lên lại, không cần can thiệp tay.

- `run_server.sh` — khởi động waitress `127.0.0.1:2803` (venv
  `.venv-test`, `--threads=16`, log `server.log`). Idempotent: tìm PID
  đang nghe port 2803 bằng `ss` (dự phòng `lsof`/`fuser`), kiểm tra
  cmdline đúng là waitress rồi mới kill đúng PID đó (không dùng
  `pkill -f`), chờ port trống rồi start lại, kiểm tra `/ping` 200 mới
  thoát 0. Chạy tay: `./run_server.sh`
- `watchdog.sh` — một lần kiểm tra (cron gọi lặp, không tự lặp vô hạn):
  (1) `GET /ping` timeout 5s, lỗi 2 lần liên tiếp thì restart;
  (2) `POST /api/check-ssl` domain `google.com` ngân sách 25s, lỗi/
  timeout 2 lần liên tiếp thì restart (bắt trường hợp server sống
  nhưng SSL check treo); (3) mọi kết quả + restart ghi vào
  `watchdog.log`; (4) chống restart-loop: tối đa 3 restart/giờ, quá
  thì dừng và ghi `RESTART-BLOCKED` vào log để kiểm tra tay. Đếm lỗi
  và mốc restart lưu ở `watchdog.state`; chống chạy chồng bằng `flock`
  trên `watchdog.lock`. Chạy tay: `./watchdog.sh`
- Cron gợi ý (người khác tạo sau, KHÔNG tự tạo cron trong repo):
  `*/5 * * * * cd /home/hatch/workspace/all-tool && ./watchdog.sh >> watchdog.log 2>&1`
  (mỗi 5 phút; server chết tối đa ~10 phút mới được kéo lên do cần
  2 lần lỗi liên tiếp).
- Lưu ý: `watchdog.state`, `watchdog.log`, `watchdog.lock` là file
  runtime do script tự tạo (chưa đưa vào `.gitignore`); `server.log`
  đã được ignore. Không commit/push/deploy gì thêm cho cơ chế này.
