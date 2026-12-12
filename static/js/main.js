
        // ========== Lazy library loader (jszip/forge không còn chặn khởi động trang) ==========
        // main.min.js chạy TRƯỚC các CDN libs; các hàm dùng forge/JSZip sẽ tự chờ tải xong.
        const __libPromises = {};
        function ensureLib(name, url, globalName) {
            if (window[globalName]) return Promise.resolve();
            if (__libPromises[name]) return __libPromises[name];
            __libPromises[name] = new Promise((resolve) => {
                const s = document.createElement('script');
                s.src = url;
                s.async = true;
                s.addEventListener('load', () => resolve(window[globalName] !== undefined));
                s.addEventListener('error', () => resolve(false));
                document.head.appendChild(s);
            });
            return __libPromises[name];
        }
        // L2 (01/12/2026): forge/JSZip vendor vào static/vendor/ và load
        // local — bỏ phụ thuộc CDN cdnjs cho tính năng lõi (Decoder/Match/
        // Bundle chết toàn bộ khi CDN không tải được).
        function ensureForge() {
            return ensureLib('forge', '/static/vendor/forge.min.js', 'forge');
        }
        function ensureJszip() {
            return ensureLib('jszip', '/static/vendor/jszip.min.js', 'JSZip');
        }


        // ========== API token auth (ALLTOOL_API_TOKEN, nhóm bảo mật 30/11) ==========
        // Khi server bật token (env ALLTOOL_API_TOKEN), mọi /api/* cần header
        // X-API-Token; khi chưa bật, API mở như cũ và KHÔNG hiện prompt nào.
        // Token do người dùng nhập 1 lần, chỉ lưu trong sessionStorage (đóng tab
        // là mất), không hardcode, không ghi log, không dùng localStorage.
        const __API_TOKEN_KEY = 'alltool_api_token';
        let __apiTokenPrompt = null;       // promise của prompt đang mở (chia sẻ giữa các request 401 cùng lúc)
        let __apiTokenNoPromptUntil = 0;   // chống spam prompt (polling / token sai)
        function __getApiToken() {
            try { return sessionStorage.getItem(__API_TOKEN_KEY) || ''; } catch (e) { return ''; }
        }
        function __setApiToken(token) {
            try {
                if (token) sessionStorage.setItem(__API_TOKEN_KEY, token);
                else sessionStorage.removeItem(__API_TOKEN_KEY);
            } catch (e) {}
        }
        // E3: KHÔNG dùng window.prompt() modal (chặn main thread, kẹt tab
        // Vivaldi/CDP). Hỏi token bằng hộp thoại inline trong trang.
        function __askApiToken() {
            if (__apiTokenPrompt) return __apiTokenPrompt;
            __apiTokenPrompt = new Promise((resolve) => {
                let box = document.getElementById('apiTokenDialog');
                if (!box) {
                    box = document.createElement('div');
                    box.id = 'apiTokenDialog';
                    box.style.cssText = 'position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:9999;background:#fff;border:1px solid #cbd5e1;border-radius:12px;box-shadow:0 12px 32px rgba(15,23,42,.25);padding:14px 16px;max-width:min(92vw,480px);width:480px;';
                    box.innerHTML = '<div style="font-weight:700;margin-bottom:6px">API yêu cầu token truy cập</div>' +
                        '<div style="font-size:.82rem;color:#475569;margin-bottom:8px">Nhập X-API-Token (chỉ lưu trong tab này, đóng tab là mất).</div>' +
                        '<input id="apiTokenDialogInput" type="password" autocomplete="off" placeholder="X-API-Token" style="width:100%;padding:8px 10px;border:1px solid #cbd5e1;border-radius:8px;box-sizing:border-box">' +
                        '<div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px">' +
                        '<button type="button" id="apiTokenDialogCancel" class="btn btn-secondary">Hủy</button>' +
                        '<button type="button" id="apiTokenDialogOk" class="btn btn-primary">Lưu token</button></div>';
                    document.body.appendChild(box);
                }
                box.style.display = 'block';
                const input = box.querySelector('#apiTokenDialogInput');
                const done = (token) => {
                    box.style.display = 'none';
                    if (token) __setApiToken(token);
                    else __apiTokenNoPromptUntil = Date.now() + 60000; // hủy/không nhập: 60s sau mới hỏi lại
                    resolve(token || null);
                };
                box.querySelector('#apiTokenDialogOk').onclick = () => done((input.value || '').trim());
                box.querySelector('#apiTokenDialogCancel').onclick = () => done(null);
                input.onkeydown = (e) => { if (e.key === 'Enter') done((input.value || '').trim()); if (e.key === 'Escape') done(null); };
                input.value = '';
                setTimeout(() => input.focus(), 0);
            }).finally(() => { __apiTokenPrompt = null; });
            return __apiTokenPrompt;
        }

        // E4: validate định dạng domain phía client (cùng quy tắc với backend
        // _validate_domain_format) — báo ngay, không round-trip server.
        // Chỉ chặn lỗi cấu trúc; KHÔNG chặn ký tự (02/12): tool để check bản
        // ghi nên để DNS trả lời — label gạch dưới (_dmarc, token ACME...)
        // và domain có dấu (IDN) đều hợp lệ trong DNS.
        function validateDomainFormat(value) {
            let domain = String(value || '').trim().toLowerCase()
                .replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
            // Dấu chấm cuối (example.com.) hợp lệ trong DNS — bỏ đi như
            // các tool online (dnschecker/dig); '..' thì giữ để chặn sau.
            if (domain.endsWith('.') && !domain.endsWith('..')) domain = domain.slice(0, -1);
            if (!domain) return 'Vui lòng nhập tên miền.';
            if (domain.length > 253) return 'Domain quá dài (tối đa 253 ký tự).';
            if (!domain.includes('.')) return 'Domain không hợp lệ (phải là FQDN, vd example.com): ' + domain;
            if (domain.includes('..') || domain.startsWith('.') || domain.endsWith('.')) return 'Domain không hợp lệ (dấu chấm sai vị trí): ' + domain;
            const labels = domain.split('.');
            for (const label of labels) {
                if (!label) return 'Domain không hợp lệ (label rỗng): ' + domain;
                if (label.length > 63) return 'Label quá dài (tối đa 63 ký tự): ' + label;
            }
            return null;
        }
        // Hiển thị nội dung log dài để user tự copy, không dùng prompt modal.
        function showInlineCopyText(text, note) {
            let box = document.getElementById('inlineCopyBox');
            if (!box) {
                box = document.createElement('textarea');
                box.id = 'inlineCopyBox';
                box.readOnly = true;
                box.rows = 8;
                box.style.cssText = 'width:100%;box-sizing:border-box;margin-top:8px;font-family:ui-monospace,monospace;font-size:.78rem;padding:8px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;';
                document.body.appendChild(box);
            }
            box.value = text || '';
            box.style.display = 'block';
            box.scrollIntoView({ behavior: 'smooth', block: 'center' });
            box.focus();
            box.select();
            return box;
        }
        // allowPrompt=false cho request nền/tự động (polling, khôi phục lúc mở
        // trang): 401 thì trả về luôn, KHÔNG hỏi token — prompt chỉ hiện khi
        // người dùng bấm nút/kiểm tra.
        async function apiFetch(url, options = {}, allowPrompt = true) {
            // 13/12/2026: ssl-free check từng treo hàng chục giây mà không
            // báo gì (đặc biệt khi DNS chậm) khiến UI trông như đơ. Mỗi
            // request ssl-free có AbortController riêng — quá hạn thì fetch
            // throw AbortError để caller báo timeout rõ ràng thay vì treo.
            // Prompt nhập token (tương tác với user) không tính vào thời
            // gian này vì mỗi lượt fetch tạo controller mới. Ngoại lệ:
            // /finalize poll ACME tới 90s trên server nên cho 120s — để
            // 30s như các call khác thì finalize hay bị ngắt giữa chừng
            // dù server vẫn đang cấp cert.
            const isSslFree = typeof url === 'string' && url.indexOf('/api/ssl-free/') !== -1;
            const sslFreeTimeoutMs = (isSslFree && typeof url === 'string' && url.indexOf('/finalize') !== -1) ? 120000 : 30000;
            const doFetch = (token) => {
                const headers = new Headers(options.headers || {});
                if (token) headers.set('X-API-Token', token);
                const fetchOptions = { ...options, headers };
                let timeoutId = null;
                if (isSslFree && !fetchOptions.signal) {
                    const controller = new AbortController();
                    fetchOptions.signal = controller.signal;
                    timeoutId = setTimeout(() => controller.abort(), sslFreeTimeoutMs);
                }
                const p = fetch(url, fetchOptions);
                if (timeoutId !== null) {
                    p.then(() => clearTimeout(timeoutId), () => clearTimeout(timeoutId));
                }
                return p;
            };
            let resp = await doFetch(__getApiToken());
            if (resp.status !== 401 || !allowPrompt || Date.now() < __apiTokenNoPromptUntil) return resp;
            const token = await __askApiToken();
            if (!token) return resp; // người dùng hủy/không nhập -> trả 401 gốc cho caller xử lý
            const retry = await doFetch(token);
            if (retry.status === 401) {
                __setApiToken(''); // token sai -> xóa để lần sau hỏi lại
                __apiTokenNoPromptUntil = Date.now() + 60000;
            }
            return retry;
        }

        // Lỗi API có cấu trúc {error: {code, message}} (backend _api_error) hoặc
        // chuỗi cũ {error: "..."} — luôn trả về message dạng chuỗi để hiển thị.
        function apiErrorMessage(data, fallback) {
            const err = data && data.error;
            if (err && typeof err === 'object') return err.message || fallback || 'Đã xảy ra lỗi.';
            if (typeof err === 'string' && err) return err;
            return fallback || 'Đã xảy ra lỗi.';
        }

        // ========== Tab Switching ==========
        const tabIds = ['dns', 'bulkdns', 'bulkssl', 'dnshistory', 'sslcheck', 'hostcheck', 'geocheck', 'blacklist', 'emailauth', 'mailtest', 'ssl', 'ssldecoder', 'freessl'];

        function switchTab(tab, options = {}) {
            const nextTab = tabIds.includes(tab) ? tab : 'dns';
            const tabButtons = Array.from(document.querySelectorAll('.tab-btn[data-tab]'));
            const panels = Array.from(document.querySelectorAll('.tab-content[id^="tab-"]'));

            tabButtons.forEach(btn => {
                const isActive = btn.dataset.tab === nextTab;
                btn.classList.toggle('active', isActive);
                btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
                btn.setAttribute('tabindex', isActive ? '0' : '-1');
            });

            panels.forEach(panel => {
                const isActive = panel.id === 'tab-' + nextTab;
                panel.classList.toggle('active', isActive);
                panel.hidden = !isActive;
            });

            // Đồng bộ <select> chọn tab trên điện thoại (P2)
            const tabSelect = document.getElementById('tabSelect');
            if (tabSelect && tabSelect.value !== nextTab) tabSelect.value = nextTab;

            if (options.focusTab) {
                const activeBtn = document.querySelector(`.tab-btn[data-tab="${nextTab}"]`);
                if (activeBtn) activeBtn.focus();
            }

            if (typeof updateSslQuickFloat === 'function') {
                try { updateSslQuickFloat(); } catch (e) {}
            }
            // Rời tab FreeSSL thì dừng polling trạng thái ACME (đỡ fetch ngầm mỗi 3s)
            if (nextTab !== 'freessl' && typeof freeSslStopStatusMonitor === 'function') {
                try { freeSslStopStatusMonitor(); } catch (e) {}
            }
            // Quay lại tab FreeSSL mà order còn chạy dở thì nối lại polling
            if (nextTab === 'freessl' && typeof freeSslStartStatusMonitor === 'function') {
                try {
                    if (typeof freeSslStatus !== 'undefined' && (freeSslStatus === 'processing' || freeSslStatus === 'finalizing')) {
                        freeSslStartStatusMonitor();
                    }
                } catch (e) {}
            }
        }

        function updateTabScrollHint() {
            const nav = document.querySelector('.tab-nav');
            if (!nav) return;
            const scrollable = nav.scrollWidth > nav.clientWidth + 4;
            nav.classList.toggle('is-scrollable', scrollable);
        }

        function initTabNavigationA11y() {
            const tabButtons = Array.from(document.querySelectorAll('.tab-btn[data-tab]'));
            if (tabButtons.length === 0) return;

            tabButtons.forEach((btn, index) => {
                btn.addEventListener('keydown', (event) => {
                    const key = event.key;
                    if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(key)) return;
                    event.preventDefault();

                    let nextIndex = index;
                    if (key === 'ArrowRight') nextIndex = (index + 1) % tabButtons.length;
                    if (key === 'ArrowLeft') nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
                    if (key === 'Home') nextIndex = 0;
                    if (key === 'End') nextIndex = tabButtons.length - 1;

                    const nextTab = tabButtons[nextIndex];
                    if (nextTab && nextTab.dataset.tab) {
                        switchTab(nextTab.dataset.tab, { focusTab: true });
                    }
                });
            });

            const nav = document.querySelector('.tab-nav');
            if (nav) nav.addEventListener('scroll', updateTabScrollHint, { passive: true });
            window.addEventListener('resize', updateTabScrollHint);
            updateTabScrollHint();
        }

        function clearMessage(elementId) {
            const box = document.getElementById(elementId);
            if (!box) return;
            box.textContent = '';
        }

        function clearEmailAuth() {
            const input = document.getElementById('emailAuthDomainInput');
            const selectors = document.getElementById('emailAuthSelectorsInput');
            if (input) input.value = '';
            if (selectors) selectors.value = '';
            document.getElementById('emailAuthResults')?.classList.remove('show');
            document.getElementById('emailAuthMessage').textContent = '';
        }

        function emailAuthStatusBadge(status) {
            if (status === 'lookup_error') return '<span class="email-auth-status missing">Không kiểm tra được</span>';
            const found = status === 'found';
            return '<span class="email-auth-status ' + (found ? 'found' : 'missing') + '">' + (found ? 'Found' : 'Not found') + '</span>';
        }

        function renderEmailAuth(data) {
            const checks = document.getElementById('emailAuthChecks');
            const cards = [
                { key: 'mx', label: 'MX', query: data.domain, records: data.mx || [], status: data.mx_status || (data.mx?.length ? 'found' : 'not_found') },
                { key: 'spf', label: 'SPF', query: data.spf?.query, records: data.spf?.records || [], status: data.spf?.status },
                { key: 'dkim', label: 'DKIM', query: data.dkim?.length ? data.dkim.map(item => item.name).join(' | ') : 'Các selector DKIM phổ biến', records: (data.dkim || []).flatMap(item => item.records || []), status: data.dkim?.length ? 'found' : ((data.dns_lookup_error || (data.dkim_error_selectors || []).length) ? 'lookup_error' : 'not_found') },
                { key: 'dmarc', label: 'DMARC', query: data.dmarc?.query, records: data.dmarc?.records || [], status: data.dmarc?.status }
            ];
            const lookupBanner = data.dns_lookup_error
                ? '<div class="message message-error" style="margin-bottom:12px">Không kiểm tra được DNS: tầng tra cứu DNS lỗi nên không thể kết luận SPF/DKIM/DMARC. Các thẻ "Not found" bên dưới không có nghĩa là domain không có bản ghi — hãy kiểm tra lại khi mạng DNS ổn định.</div>'
                : '';
            checks.innerHTML = lookupBanner + cards.map(card => '<article class="email-auth-check-card ' + (card.status === 'found' ? 'is-found' : 'is-missing') + '">' +
                '<div class="email-auth-check-head"><h3>' + card.label + '</h3>' + emailAuthStatusBadge(card.status) + '</div>' +
                '<div class="email-auth-query">' + escapeHtml(card.query || '-') + '</div>' +
                '<div class="email-auth-records">' + (card.records.length ? card.records.map(record => '<code>' + escapeHtml(record) + '</code>').join('') : '<span class="email-auth-empty">Không phát hiện bản ghi phù hợp</span>') + '</div>' +
            '</article>').join('');
            document.getElementById('emailAuthResults').classList.add('show');
        }

        async function checkEmailAuth() {
            const domain = document.getElementById('emailAuthDomainInput').value.trim();
            if (!domain) { setMessage('emailAuthMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            const _fmtErr = validateDomainFormat(domain);
            if (_fmtErr) { setMessage('emailAuthMessage', 'error', _fmtErr); return; }
            const ctrl = __takeover('emailauth');
            __setBusy('checkEmailBtn', true);
            document.getElementById('emailAuthLoading').classList.add('show');
            document.getElementById('emailAuthResults').classList.remove('show');
            clearMessage('emailAuthMessage');
            try {
                const response = await apiFetch('/api/check-email-auth', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ domain }), signal: ctrl.signal
                });
                const data = await response.json();
                if (!response.ok || data.error) throw new Error(apiErrorMessage(data, 'Không thể kiểm tra Email Authentication'));
                renderEmailAuth(data);
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                setMessage('emailAuthMessage', 'error', 'Lỗi: ' + error.message);
            } finally {
                __settle('emailauth', ctrl, () => {
                    document.getElementById('emailAuthLoading').classList.remove('show');
                    __setBusy('checkEmailBtn', false);
                });
            }
        }

        function escapeHtml(text) { var div = document.createElement('div'); div.textContent = text; return div.innerHTML; }

        // Chống double-click/race: request mới hủy request cũ cùng tính năng.
        // Dùng kèm __settle để chỉ request mới nhất được dọn UI (loading, nút bấm).
        const __reqControllers = {};
        function __takeover(key) {
            const prev = __reqControllers[key];
            if (prev) { try { prev.abort(); } catch (e) {} }
            const ctrl = new AbortController();
            __reqControllers[key] = ctrl;
            return ctrl;
        }
        function __settle(key, ctrl, onDone) {
            if (__reqControllers[key] !== ctrl) return false;
            delete __reqControllers[key];
            if (typeof onDone === 'function') { try { onDone(); } catch (e) {} }
            return true;
        }
        function __setBusy(btnId, busy) {
            const btn = btnId && document.getElementById(btnId);
            if (btn) btn.disabled = !!busy;
        }

        if (window.lucide) {
            window.lucide.createIcons();
        } else {
            // lucide.js tải defer — đảm bảo icon vẫn render khi nó load xong sau main.js
            window.addEventListener('load', () => {
                if (window.lucide) window.lucide.createIcons();
            });
        }

        function setMessage(elementId, type, text) {
            const box = document.getElementById(elementId);
            if (!box) return;
            box.textContent = '';
            if (!text) return;
            const row = document.createElement('div');
            row.className = 'message-' + type;
            row.textContent = text;
            box.appendChild(row);
        }

        function formatCertDate(value) {
            if (!value) return '-';
            const dt = new Date(value);
            if (Number.isNaN(dt.getTime())) return value;
            const day = String(dt.getDate()).padStart(2, '0');
            const month = String(dt.getMonth() + 1).padStart(2, '0');
            const year = dt.getFullYear();
            return `${day}/${month}/${year}`;
        }

        // ========== SSL Check ==========
        async function checkSSL() {
            const domain = document.getElementById('sslDomainInput').value.trim();
            if (!domain) { setMessage('sslCheckMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            const _fmtErr = validateDomainFormat(domain);
            if (_fmtErr) { setMessage('sslCheckMessage', 'error', _fmtErr); return; }

            const ctrl = __takeover('sslcheck');
            __setBusy('checkSslBtn', true);
            document.getElementById('sslLoading').classList.add('show');
            document.getElementById('sslCheckResults').classList.remove('show');
            clearMessage('sslCheckMessage');

            try {
                const response = await apiFetch('/api/check-ssl', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domain: domain }),
                    signal: ctrl.signal
                });
                const data = await response.json();

                const hasCertDates = Boolean(data.valid_from || data.valid_to);
                if (data.error && !hasCertDates) {
                    setMessage('sslCheckMessage', 'error', apiErrorMessage(data));
                    document.getElementById('sslCheckResults').classList.remove('show');
                } else {
                    renderSSLResults(data);
                    if (data.error) {
                        setMessage('sslCheckMessage', 'info', apiErrorMessage(data));
                    }
                }
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                setMessage('sslCheckMessage', 'error', 'Lỗi kết nối: ' + err.message);
            } finally {
                __settle('sslcheck', ctrl, () => {
                    document.getElementById('sslLoading').classList.remove('show');
                    __setBusy('checkSslBtn', false);
                });
            }
        }

        function renderSSLResults(data) {
            // Status
            const statusEl = document.getElementById('sslStatus');
            if (data.valid) {
                statusEl.innerHTML = '<span class="ssl-status-badge valid">Hợp lệ</span>';
            } else {
                statusEl.innerHTML = '<span class="ssl-status-badge invalid">Không hợp lệ</span>';
            }
            
            // Days remaining with color coding
            const daysEl = document.getElementById('sslDaysRemaining');
            const days = data.days_remaining;
            daysEl.textContent = days !== null ? days : '-';
            daysEl.className = 'card-value large';
            if (days !== null) {
                if (days > 30) daysEl.classList.add('success');
                else if (days > 7) daysEl.classList.add('warning');
                else daysEl.classList.add('error');
            }
            
            // Dates
            document.getElementById('sslValidFrom').textContent = formatCertDate(data.valid_from);
            document.getElementById('sslValidTo').textContent = formatCertDate(data.valid_to);
            
            // Issuer
            document.getElementById('sslIssuer').textContent = data.issuer || '-';
            document.getElementById('sslIssuerOrg').textContent = data.issuer_org ? `Tổ chức: ${data.issuer_org}` : '';
            
            // Subject
            document.getElementById('sslSubject').textContent = data.subject || '-';
            document.getElementById('sslSubjectOrg').textContent = data.subject_org ? `Tổ chức: ${data.subject_org}` : '';

            // Redirect diagnostics
            const finalHost = data.final_host || '';
            const finalUrl = data.final_url || '';
            document.getElementById('sslRedirectFinal').textContent = finalHost
                ? `Final host: ${finalHost}${finalUrl ? ' (' + finalUrl + ')' : ''}`
                : 'Không phát hiện redirect hoặc không truy vấn được';

            const chain = Array.isArray(data.redirect_chain) ? data.redirect_chain : [];
            document.getElementById('sslRedirectChain').textContent = chain.length > 1
                ? 'Chain: ' + chain.join(' -> ')
                : 'Chain: -';
            
            // SAN
            const sanEl = document.getElementById('sslSAN');
            sanEl.textContent = '';
            if (data.subject_alt_names && data.subject_alt_names.length > 0) {
                data.subject_alt_names.forEach(san => {
                    const tag = document.createElement('span');
                    tag.className = 'san-item';
                    tag.textContent = san;
                    sanEl.appendChild(tag);
                });
            } else {
                const empty = document.createElement('span');
                empty.className = 'text-muted';
                empty.textContent = 'Không có SAN';
                sanEl.appendChild(empty);
            }

            const chainEl = document.getElementById('sslCertificateChain');
            if (chainEl) {
                const chain = Array.isArray(data.certificate_chain) ? data.certificate_chain : [];
                chainEl.innerHTML = chain.length
                    ? chain.map((cert, index) => {
                        const sans = Array.isArray(cert.subject_alt_names) && cert.subject_alt_names.length
                            ? cert.subject_alt_names.join(', ')
                            : '-';
                        return '<article class="certificate-chain-item ' + (index === 0 ? 'is-leaf' : '') + '">' +
                            '<div class="certificate-chain-head">' +
                                '<strong>' + escapeHtml(cert.label || (index === 0 ? 'Leaf certificate' : 'Chain ' + index)) + '</strong>' +
                                '<span class="certificate-chain-status ' + (cert.valid ? 'valid' : 'invalid') + '">' + (cert.valid ? 'Valid' : 'Expired / Not valid') + '</span>' +
                            '</div>' +
                            '<div class="certificate-chain-grid">' +
                                '<div><b>Common name</b><span>' + escapeHtml(cert.subject_common_name || '-') + '</span></div>' +
                                '<div><b>Organization</b><span>' + escapeHtml(cert.subject_org || '-') + '</span></div>' +
                                '<div><b>Issuer</b><span>' + escapeHtml(cert.issuer_common_name || cert.issuer || '-') + '</span></div>' +
                                '<div><b>Issuer organization</b><span>' + escapeHtml(cert.issuer_org || '-') + '</span></div>' +
                                '<div><b>Valid</b><span>' + escapeHtml(formatCertDate(cert.valid_from)) + ' → ' + escapeHtml(formatCertDate(cert.valid_to)) + '</span></div>' +
                                '<div><b>Serial</b><span class="mono-sm">' + escapeHtml(cert.serial_number || '-') + '</span></div>' +
                                '<div><b>Signature</b><span>' + escapeHtml(cert.signature_algorithm || '-') + '</span></div>' +
                                '<div><b>SANs</b><span>' + escapeHtml(sans) + '</span></div>' +
                            '</div>' +
                        '</article>';
                    }).join('')
                    : '<div class="chain-empty">Server không gửi certificate chain bổ sung.</div>';
            }
            
            // Serial & Version
            document.getElementById('sslSerial').textContent = data.serial_number || '-';
            document.getElementById('sslVersion').textContent = data.version ? `v${data.version}` : '-';
            
            const portCheckEl = document.getElementById('sslPortCheckResults');
            if (portCheckEl) {
                const portChecks = Array.isArray(data.port_checks) ? data.port_checks : [];
                if (!portChecks.length) {
                    portCheckEl.innerHTML = '<div class="chain-empty">Không có dữ liệu port</div>';
                } else {
                    portCheckEl.innerHTML = '<div style="display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(180px,1fr))">' + portChecks.map(item => {
                        const ok = !!item.ok && !!item.valid && !!item.matched;
                        const days = item.days_remaining !== null && item.days_remaining !== undefined ? item.days_remaining + ' ngày' : '-';
                        const validTo = item.valid_to ? formatCertDate(item.valid_to) : '-';
                        const issuer = item.issuer || '-';
                        const subject = item.subject || '-';
                        const mismatch = item.ok && !item.matched ? '<div style="color:#b45309;font-size:0.75rem;margin-top:4px">Cert không khớp domain (subject: ' + escapeHtml(subject) + ')</div>' : '';
                        // E11: port không phục vụ SSL thì ghi rõ, đừng để 'Fail /
                        // Timeout' khiến người đọc tưởng SSL hỏng. Timeout ở
                        // port phụ cũng chỉ là 'không phản hồi' — không kết
                        // luận được SSL hỏng.
                        const noSsl = !item.ok && item.error_code === 'no_ssl';
                        const portLabel = ok ? 'Valid' : (item.error_code === 'timeout' ? 'Không phản hồi' : 'Không có SSL');
                        // 07/12/2026: timeout cổng 443 là 3s, cổng phụ 1,5s — ghi đúng số của từng cổng.
                        const timeoutLabel = item.port === 443 ? '3s' : '1,5s';
                        const error = item.error ? ('<div style="color:#b91c1c;font-size:0.75rem;margin-top:4px">' + escapeHtml(noSsl ? 'Không phục vụ SSL trên cổng này' : (item.error_code === 'timeout' ? 'Cổng không phản hồi trong ' + timeoutLabel + ' — có thể không phục vụ SSL' : item.error)) + '</div>') : '';
                        const border = ok ? '1px solid #86efac' : '1px solid #fecaca';
                        const bg = ok ? '#f0fdf4' : '#fef2f2';
                        return '<article style="padding:10px;border-radius:10px;border:' + border + ';background:' + bg + '">' +
                            '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px">' +
                                '<strong>Port ' + escapeHtml(item.port) + '</strong>' +
                                '<span style="padding:2px 8px;border-radius:999px;font-size:0.7rem;font-weight:800;color:' + (ok ? '#15803d' : '#b91c1c') + ';background:' + (ok ? '#dcfce7' : '#fee2e2') + '">' + portLabel + '</span>' +
                            '</div>' +
                            '<div style="margin-top:6px;font-size:0.78rem;color:#475569">' + escapeHtml(days) + ' · hết hạn ' + escapeHtml(validTo) + '</div>' +
                            '<div style="margin-top:4px;font-size:0.78rem;color:#334155;overflow-wrap:anywhere">Subject: ' + escapeHtml(subject) + '</div>' +
                            '<div style="margin-top:2px;font-size:0.75rem;color:#64748b;overflow-wrap:anywhere">Issuer: ' + escapeHtml(issuer) + '</div>' +
                            mismatch +
                            error +
                        '</article>';
                    }).join('') + '</div>';
                }
            }
            
            document.getElementById('sslCheckResults').classList.add('show');
        }
        
        // ========== Host Check ==========
        async function checkHost() {
            const host = document.getElementById('hostInput').value.trim();
            if (!host) { setMessage('hostCheckMessage', 'error', 'Vui lòng nhập IP hoặc Domain'); return; }

            const ctrl = __takeover('hostcheck');
            __setBusy('checkHostBtn', true);
            document.getElementById('hostLoading').classList.add('show');
            document.getElementById('hostCheckResults').classList.remove('show');
            clearMessage('hostCheckMessage');

            try {
                const response = await apiFetch('/api/check-host', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ host: host }),
                    signal: ctrl.signal
                });
                const data = await response.json();

                if (data.error && !data.ip) {
                    setMessage('hostCheckMessage', 'error', apiErrorMessage(data));
                } else {
                    renderHostResults(data);
                    if (data.error) {
                        setMessage('hostCheckMessage', 'info', apiErrorMessage(data));
                    }
                }
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                setMessage('hostCheckMessage', 'error', 'Lỗi kết nối: ' + err.message);
            } finally {
                __settle('hostcheck', ctrl, () => {
                    document.getElementById('hostLoading').classList.remove('show');
                    __setBusy('checkHostBtn', false);
                });
            }
        }

        function renderHostResults(data) {
            document.getElementById('hostIP').textContent = data.ip || '-';
            document.getElementById('hostHostname').textContent = data.hostname || '-';
            document.getElementById('hostProvider').textContent = data.provider || '-';
            document.getElementById('hostOrg').textContent = data.org ? `Organization: ${data.org}` : '';
            document.getElementById('hostASN').textContent = data.asn || '-';
            document.getElementById('hostReverseDNS').textContent = data.reverse_dns || '-';
            
            // Location
            const locEl = document.getElementById('hostLocation');
            locEl.textContent = '';
            if (data.city || data.country) {
                const parts = [data.city, data.region, data.country].filter(Boolean);
                const badge = document.createElement('span');
                badge.className = 'location-badge';
                badge.textContent = parts.join(', ');
                locEl.appendChild(badge);
            } else {
                locEl.textContent = '-';
            }
            
            document.getElementById('hostCheckResults').classList.add('show');
        }

        // ========== Chặn quốc tế (Geo Check, 07/12/2026) ==========
        async function checkGeo() {
            const domain = document.getElementById('geoInput').value.trim();
            if (!domain) { setMessage('geoMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            const _fmtErr = validateDomainFormat(domain);
            if (_fmtErr) { setMessage('geoMessage', 'error', _fmtErr); return; }
            const ctrl = __takeover('geocheck');
            __setBusy('checkGeoBtn', true);
            document.getElementById('geoLoading').classList.add('show');
            document.getElementById('geoResults').classList.remove('show');
            clearMessage('geoMessage');
            try {
                const response = await apiFetch('/api/check-geo', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ domain }), signal: ctrl.signal
                });
                const data = await response.json();
                if (!response.ok || data.error) throw new Error(apiErrorMessage(data, 'Không thể kiểm tra chặn quốc tế'));
                renderGeoResults(data);
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                setMessage('geoMessage', 'error', 'Lỗi: ' + error.message);
            } finally {
                __settle('geocheck', ctrl, () => {
                    document.getElementById('geoLoading').classList.remove('show');
                    __setBusy('checkGeoBtn', false);
                });
            }
        }

        function renderGeoResults(data) {
            const verdictLabels = { blocked: 'Có dấu hiệu chặn quốc tế', open: 'Không chặn quốc tế', mixed: 'Kết quả không đồng nhất', unknown: 'Chưa kết luận được' };
            const verdictClasses = { blocked: 'status-bad', open: 'status-ok', mixed: 'status-warn', unknown: 'status-neutral' };
            const vEl = document.getElementById('geoVerdict');
            vEl.textContent = verdictLabels[data.verdict] || data.verdict;
            vEl.className = 'card-value ' + (verdictClasses[data.verdict] || '');
            document.getElementById('geoVerdictReason').textContent = data.verdict_reason || '';
            const s = data.summary || {};
            document.getElementById('geoCountAnswered').textContent = (s.answered ?? '-') + ' / ' + (s.total ?? '-');
            document.getElementById('geoCountOk').textContent = s.ok ?? '-';
            document.getElementById('geoCountBlocked').textContent = s.blocked ?? '-';
            document.getElementById('geoCountError').textContent = (s.error ?? 0) + (s.other ? ' (+' + s.other + ' mã khác)' : '');
            const c = data.control || {};
            if (c.status) {
                document.getElementById('geoControl').textContent = 'HTTP ' + c.status + (c.time != null ? ' — ' + c.time + 's' : '');
                document.getElementById('geoControlSub').textContent = c.location ? 'Chuyển hướng tới: ' + c.location : 'Trả trực tiếp, không chuyển hướng';
            } else {
                document.getElementById('geoControl').textContent = 'Không kết nối được';
                document.getElementById('geoControlSub').textContent = c.error || '';
            }
            const rows = (data.nodes || []).slice().sort((a, b) => {
                const order = { blocked: 0, error: 1, other: 2, ok: 3, timeout: 4, pending: 5 };
                return (order[a.verdict] ?? 9) - (order[b.verdict] ?? 9);
            });
            const verdictText = { ok: 'Truy cập được', blocked: 'Bị chặn', other: 'Mã khác', error: 'Lỗi', timeout: 'Chưa trả lời', pending: 'Đang chờ' };
            const verdictClass = { ok: 'status-ok', blocked: 'status-bad', other: 'status-warn', error: 'status-bad', timeout: 'status-neutral', pending: 'status-neutral' };
            document.getElementById('geoResultsTable').innerHTML = rows.map(r => {
                const place = [r.city, r.country].filter(Boolean).join(', ') || (r.country_code || '-');
                const code = r.code || (r.error ? '—' : '—');
                const time = r.time != null ? r.time.toFixed(2) + 's' : '—';
                const label = r.error ? escapeHtml(r.error) : (verdictText[r.verdict] || r.verdict);
                return '<div class="bulk-table-row" style="grid-template-columns:minmax(150px,1.2fr) minmax(120px,1fr) minmax(130px,1fr) minmax(80px,0.6fr) minmax(80px,0.6fr) minmax(110px,0.8fr)">'
                    + '<div class="bulk-cell mono">' + escapeHtml(r.node || '-') + '</div>'
                    + '<div class="bulk-cell">' + escapeHtml(place) + '</div>'
                    + '<div class="bulk-cell mono">' + escapeHtml(r.ip || '—') + '</div>'
                    + '<div class="bulk-cell mono">' + escapeHtml(code) + '</div>'
                    + '<div class="bulk-cell mono">' + escapeHtml(time) + '</div>'
                    + '<div class="bulk-cell ' + (verdictClass[r.verdict] || '') + '" style="font-weight:600">' + label + '</div>'
                    + '</div>';
            }).join('') || '<div class="bulk-table-row"><div class="bulk-cell" style="grid-column:1/-1">Không có dữ liệu node</div></div>';
            document.getElementById('geoResults').classList.add('show');
        }

        // ========== Blacklist IP (07/12/2026) ==========
        async function checkBlacklist() {
            const raw = document.getElementById('blacklistInput').value.trim();
            if (!raw) { setMessage('blacklistMessage', 'error', 'Vui lòng nhập IP hoặc tên miền'); return; }
            const ctrl = __takeover('blacklist');
            __setBusy('checkBlacklistBtn', true);
            document.getElementById('blacklistLoading').classList.add('show');
            document.getElementById('blacklistResults').classList.remove('show');
            clearMessage('blacklistMessage');
            try {
                const response = await apiFetch('/api/check-blacklist', {
                    method: 'POST', headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ ip: raw }), signal: ctrl.signal
                });
                const data = await response.json();
                if (!response.ok || data.error) throw new Error(apiErrorMessage(data, 'Không thể kiểm tra blacklist'));
                renderBlacklist(data);
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                setMessage('blacklistMessage', 'error', 'Lỗi: ' + error.message);
            } finally {
                __settle('blacklist', ctrl, () => {
                    document.getElementById('blacklistLoading').classList.remove('show');
                    __setBusy('checkBlacklistBtn', false);
                });
            }
        }

        function renderBlacklist(data) {
            const verdictLabels = { listed: 'Bị liệt vào blacklist', clean: 'Sạch', unknown: 'Chưa kết luận được' };
            const verdictClasses = { listed: 'status-bad', clean: 'status-ok', unknown: 'status-neutral' };
            const vEl = document.getElementById('blacklistVerdict');
            vEl.textContent = verdictLabels[data.verdict] || data.verdict;
            vEl.className = 'card-value ' + (verdictClasses[data.verdict] || '');
            document.getElementById('blacklistVerdictReason').textContent = data.verdict_reason || '';
            document.getElementById('blacklistIP').textContent = data.ip + (data.domain ? ' (' + data.domain + ')' : '');
            document.getElementById('blacklistCountListed').textContent = (data.listed_count ?? '-') + ' / ' + (data.total ?? '-');
            document.getElementById('blacklistCountError').textContent = data.error_count ?? '-';
            const rows = (data.zones || []).slice().sort((a, b) => {
                const order = { listed: 0, error: 1, unavailable: 2, clean: 3 };
                return (order[a.status] ?? 9) - (order[b.status] ?? 9);
            });
            const statusText = { listed: 'Bị liệt', clean: 'Không liệt', error: 'Lỗi truy vấn', unavailable: 'Không kiểm được' };
            const statusClass = { listed: 'status-bad', clean: 'status-ok', error: 'status-warn', unavailable: 'status-warn' };
            document.getElementById('blacklistResultsTable').innerHTML = rows.map(r => {
                const note = r.reason ? escapeHtml(r.reason) : (r.error ? escapeHtml(r.error) : '—');
                return '<div class="bulk-table-row" style="grid-template-columns:minmax(170px,1.1fr) minmax(110px,0.7fr) minmax(120px,0.8fr) minmax(220px,1.4fr)">'
                    + '<div class="bulk-cell">' + escapeHtml(r.label) + '<br><span class="mono" style="font-size:12px;opacity:0.7">' + escapeHtml(r.zone) + '</span></div>'
                    + '<div class="bulk-cell ' + (statusClass[r.status] || '') + '" style="font-weight:600">' + (statusText[r.status] || r.status) + '</div>'
                    + '<div class="bulk-cell mono">' + escapeHtml(r.code || '—') + '</div>'
                    + '<div class="bulk-cell">' + note + '</div>'
                    + '</div>';
            }).join('') || '<div class="bulk-table-row"><div class="bulk-cell" style="grid-column:1/-1">Không có dữ liệu blacklist</div></div>';
            document.getElementById('blacklistResults').classList.add('show');
        }

        // ========== DNS Checker ==========
        let dnsViewMode = localStorage.getItem('dns_view_mode') || 'card';
        let dnsMode = localStorage.getItem('dns_mode') || 'detail';

        function setDnsMode(mode) {
            dnsMode = mode === 'basic' ? 'basic' : 'detail';
            localStorage.setItem('dns_mode', dnsMode);
            // update any toggle buttons (inline and header versions)
            const ids = [
                ['dnsModeDetailBtn', 'dnsModeBasicBtn'],
                ['dnsModeDetailBtnInline', 'dnsModeBasicBtnInline']
            ];
            ids.forEach(pair => {
                const detailBtn = document.getElementById(pair[0]);
                const basicBtn = document.getElementById(pair[1]);
                if (detailBtn) detailBtn.classList.toggle('active', dnsMode === 'detail');
                if (basicBtn) basicBtn.classList.toggle('active', dnsMode === 'basic');
            });

            // show/hide record type checkboxes
            const recordTypesEl = document.getElementById('recordTypes');
            if (recordTypesEl) {
                recordTypesEl.style.display = dnsMode === 'basic' ? 'none' : '';
            }
        }

        // initialize UI to stored mode
        setDnsMode(dnsMode);

        function initDnsRecordTypeLabels() {
            const labels = document.querySelectorAll('#recordTypes label');
            labels.forEach(label => {
                const input = label.querySelector('input[type="checkbox"]');
                if (!input) return;
                const update = () => {
                    label.classList.toggle('checked', input.checked);
                };
                update();
                input.addEventListener('change', update);
            });
        }

        initDnsRecordTypeLabels();

        function setDnsView(mode) {
            dnsViewMode = mode === 'compact' ? 'compact' : 'card';
            localStorage.setItem('dns_view_mode', dnsViewMode);

            const records = document.getElementById('dnsRecords');
            if (records) {
                records.classList.toggle('compact-view', dnsViewMode === 'compact');
            }

            const cardBtn = document.getElementById('dnsViewCardBtn');
            const compactBtn = document.getElementById('dnsViewCompactBtn');
            if (cardBtn) cardBtn.classList.toggle('active', dnsViewMode === 'card');
            if (compactBtn) compactBtn.classList.toggle('active', dnsViewMode === 'compact');
        }

        async function checkDNS() {
            var domain = document.getElementById('domainInput').value.trim();
            if (!domain) { setMessage('dnsMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            var _fmtErr = validateDomainFormat(domain);
            if (_fmtErr) { setMessage('dnsMessage', 'error', _fmtErr); return; }
            clearMessage('dnsMessage');

            var recordTypes = [];
            document.querySelectorAll('#recordTypes input:checked').forEach(cb => recordTypes.push(cb.value));
            // If basic mode is active, override to use a compact set: A, TXT, MX, SOA
            if (dnsMode === 'basic') {
                recordTypes = ['A','TXT','MX','SOA','NS'];
            }
            if (recordTypes.length === 0) { setMessage('dnsMessage', 'error', 'Vui lòng chọn ít nhất 1 loại record'); return; }

            const ctrl = __takeover('dns');
            __setBusy('checkDnsBtn', true);
            document.getElementById('loading').classList.add('show');
            document.getElementById('results').classList.remove('show');

            try {
                let endpoint = '/api/check-dns';
                let body = { domain: domain, record_types: recordTypes };
                if (dnsMode === 'basic') {
                    endpoint = '/api/check-dns-basic';
                    // send only requested types (basic supports subset)
                    body = { domain: domain, record_types: recordTypes };
                }

                var dnsPromise = apiFetch(endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body),
                    signal: ctrl.signal
                });
                
                if (dnsMode === 'basic') {
                    checkWhois(domain);
                }

                var response = await dnsPromise;
                var data = await response.json();
                if (data.error) { setMessage('dnsMessage', 'error', 'Lỗi: ' + apiErrorMessage(data)); return; }
                if (dnsMode === 'basic') {
                    renderBasicResults(data);
                } else {
                    document.getElementById('whoisPanel').innerHTML = '';
                    renderResults(data);
                }
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                setMessage('dnsMessage', 'error', 'Lỗi kết nối: ' + err.message);
            } finally {
                __settle('dns', ctrl, () => {
                    document.getElementById('loading').classList.remove('show');
                    __setBusy('checkDnsBtn', false);
                });
            }
        }

        function renderBasicResults(data) {
            document.getElementById('summaryDomain').textContent = data.domain || '-';
            document.getElementById('summaryResolvers').textContent = (data.resolver_used && data.resolver_used.ip) ? data.resolver_used.name + ' (' + data.resolver_used.ip + ')' : 'Single resolver';

            var dnssec = data.dnssec || {};
            var summaryDNSSEC = document.getElementById('summaryDNSSEC');
            if (dnssec.enabled === null || dnssec.lookup_error) {
                summaryDNSSEC.textContent = 'Không kiểm tra được';
                summaryDNSSEC.className = 'dns-stat-value warning';
            } else {
                summaryDNSSEC.textContent = dnssec.enabled ? 'Enabled' : 'Disabled';
                summaryDNSSEC.className = 'dns-stat-value ' + (dnssec.enabled ? 'success' : 'error');
            }

            // Build cards for each returned record type
            var records = data.records || {};
            var recordsHtml = '';
            var types = Object.keys(records);
            document.getElementById('dnsRecordCountChip').textContent = types.length + ' record types';

            types.forEach(function(type) {
                var r = records[type] || { status: 'no_record', record: null };
                var recList = Array.isArray(r.records) ? r.records : (r.record ? [r.record] : []);
                var recMarkup = recList.length > 0
                    ? recList.map(function(item) {
                        return '<span class="dns-record-value">' + escapeHtml(String(item)) + '</span>';
                    }).join('')
                    : (r.status === 'lookup_error'
                        ? '<span class="dns-empty-value">Không kiểm tra được (lỗi tra cứu)</span>'
                        : '<span class="dns-empty-value">No record</span>');

                recordsHtml += '<div class="dns-record-card">' +
                    '<div class="dns-record-header"><div><div class="dns-record-title">' + escapeHtml(type) + ' (Basic)</div><div class="dns-record-subtitle">Representative record from single resolver</div></div><span class="dns-rate ' + (r.status === 'success' ? 'full' : 'none') + '">' + (r.status === 'success' ? 'OK' : (r.status === 'lookup_error' ? 'Lỗi' : 'No')) + '</span></div>' +
                    '<div class="dns-record-body"><div style="padding:12px;">' +
                    '<div class="dns-resolver-values">' + recMarkup + '</div>' +
                    '</div></div></div>';
            });

            // SSL summary card (basic)
            var ssl = data.ssl || {};
            var sslHtml = '<div class="dns-record-card">' +
                '<div class="dns-record-header"><div><div class="dns-record-title">SSL (Basic)</div><div class="dns-record-subtitle">Issuer & Expiry (quick probe)</div></div><span class="dns-rate ' + (ssl.days_remaining>0 ? 'full' : 'none') + '">' + (ssl.days_remaining!=null ? ssl.days_remaining + 'd' : '-') + '</span></div>' +
                '<div class="dns-record-body"><div style="padding:12px;">' +
                '<div class="check-result-row ssl-basic-row ' + (ssl.issuer ? 'ok' : 'fail') + '"><strong>Issuer:</strong><span class="ssl-basic-value">' + escapeHtml(ssl.issuer || '-') + '</span></div>' +
                '<div class="check-result-row ssl-basic-row ' + (ssl.valid_from ? 'ok' : 'fail') + '"><strong>Từ ngày:</strong><span class="ssl-basic-value">' + (ssl.valid_from ? formatCertDate(ssl.valid_from) : '-') + '</span></div>' +
                '<div class="check-result-row ssl-basic-row ' + (ssl.valid_to ? 'ok' : 'fail') + '"><strong>Đến ngày:</strong><span class="ssl-basic-value">' + (ssl.valid_to ? formatCertDate(ssl.valid_to) : '-') + '</span></div>' +
                (ssl.error ? ('<div class="check-result-row fail">Error: ' + escapeHtml(ssl.error) + '</div>') : '') +
                '</div></div></div>';

            var dnsLookupBannerBasic = data.dns_lookup_error
                ? '<div class="message message-error" style="margin-bottom:12px">Không kiểm tra được DNS: không liên lạc được với resolver (UDP/DoH đều lỗi). Kết quả "No record" bên dưới không có nghĩa là domain không có bản ghi.</div>'
                : '';
            document.getElementById('dnsRecords').innerHTML = dnsLookupBannerBasic + recordsHtml + sslHtml;
            setDnsView(dnsViewMode);
            document.getElementById('results').classList.add('show');
        }

        function renderResults(data) {
            document.getElementById('summaryDomain').textContent = data.domain;
            var resolverCount = data.summary && data.summary.resolver_count ? data.summary.resolver_count : Object.keys((data.dns_records && data.dns_records.A && data.dns_records.A.servers) || {}).length;
            var dnsLookupError = !!(data.summary && data.summary.lookup_error);
            // Khi 0 resolver phản hồi thì KHÔNG ghi "25 public resolvers" như
            // fact — ghi rõ là không kiểm tra được (P1-6).
            document.getElementById('summaryResolvers').textContent = dnsLookupError ? 'Không kiểm tra được DNS' : resolverCount + ' public resolvers';

            var dnssecEnabled = data.summary.dnssec_enabled;
            var dnssecUnknown = dnssecEnabled === null || (data.dnssec && data.dnssec.lookup_error);
            var summaryDNSSEC = document.getElementById('summaryDNSSEC');
            if (dnssecUnknown) {
                summaryDNSSEC.textContent = 'Không kiểm tra được';
                summaryDNSSEC.className = 'dns-stat-value warning';
            } else {
                summaryDNSSEC.textContent = dnssecEnabled ? 'Enabled' : 'Disabled';
                summaryDNSSEC.className = 'dns-stat-value ' + (dnssecEnabled ? 'success' : 'error');
            }

            var recordsHtml = '';
            var recordTypes = Object.keys(data.dns_records || {});
            document.getElementById('dnsRecordCountChip').textContent = recordTypes.length + ' record types';

            recordTypes.forEach(function(type) {
                var typeData = data.dns_records[type];
                var rateParts = typeData.success_rate.split('/');
                var successCount = parseInt(rateParts[0], 10), totalCount = parseInt(rateParts[1], 10);
                var rateClass = successCount === totalCount ? 'full' : (successCount > 0 ? 'partial' : 'none');

                var resolverHtml = '';
                for (var serverName in typeData.servers) {
                    var serverData = typeData.servers[serverName];
                    var hasRecords = serverData.records && serverData.records.length > 0;
                    var statusClass = serverData.status === 'success' ? 'success' : 'error';
                    var statusIcon = serverData.status === 'success' ? 'OK' : 'Lỗi';
                    var recordsStr = hasRecords
                        ? serverData.records.map(function(record) { return '<span class="dns-record-value">' + escapeHtml(record) + '</span>'; }).join('')
                        : (serverData.status === 'lookup_error'
                            ? '<span class="dns-empty-value">Không kiểm tra được (lỗi tra cứu)</span>'
                            : '<span class="dns-empty-value">No record</span>');

                    resolverHtml += '<div class="dns-resolver-card ' + statusClass + '">' +
                        '<div class="dns-resolver-top"><div><div class="dns-resolver-name">' + escapeHtml(serverName) + '</div><div class="dns-resolver-ip">' + escapeHtml(serverData.ip) + '</div></div><span class="dns-resolver-status ' + statusClass + '">' + statusIcon + '</span></div>' +
                        '<div class="dns-resolver-values">' + recordsStr + '</div>' +
                    '</div>';
                }

                recordsHtml += '<div class="dns-record-card">' +
                    '<div class="dns-record-header"><div><div class="dns-record-title">' + type + ' Record</div><div class="dns-record-subtitle">Parallel lookup on public resolvers</div></div><span class="dns-rate ' + rateClass + '">' + typeData.success_rate + '</span></div>' +
                    '<div class="dns-record-body"><div class="dns-resolver-grid">' + resolverHtml + '</div></div>' +
                '</div>';
            });
            var dnsLookupBanner = dnsLookupError
                ? '<div class="message message-error" style="margin-bottom:12px">Không kiểm tra được DNS: không resolver nào trong ' + resolverCount + ' public resolver phản hồi (mạng DNS bị chặn/lỗi). Bảng trống bên dưới không có nghĩa là domain không có bản ghi.</div>'
                : '';
            document.getElementById('dnsRecords').innerHTML = dnsLookupBanner + recordsHtml;
            setDnsView(dnsViewMode);

            document.getElementById('results').classList.add('show');
        }

        function normalizeBulkDomain(value) {
            return String(value || '')
                .trim()
                .toLowerCase()
                .replace(/^https?:\/\//, '')
                .replace(/\/.*$/, '')
                .replace(/:.+$/, '')
                .replace(/^www\./, '')
                .trim();
        }

        function parseBulkDomains(text) {
            const items = String(text || '').split(/[\s,]+/);
            const seen = new Set();
            const domains = [];
            items.forEach(item => {
                const domain = normalizeBulkDomain(item);
                if (domain && !seen.has(domain)) {
                    seen.add(domain);
                    domains.push(domain);
                }
            });
            return domains;
        }

        const BULK_MAX_DOMAINS = 500;

        async function checkBulkDNS() {
            const bulkInput = document.getElementById('bulkDomainsInput');
            const text = bulkInput ? bulkInput.value : '';
            const domains = parseBulkDomains(text);

            if (domains.length === 0) {
                setMessage('bulkDnsMessage', 'error', 'Vui lòng nhập ít nhất 1 tên miền');
                return;
            }
            if (domains.length > BULK_MAX_DOMAINS) {
                setMessage('bulkDnsMessage', 'error', `Tối đa ${BULK_MAX_DOMAINS} domain/lần (bạn nhập ${domains.length}). Hãy chia nhỏ danh sách.`);
                return;
            }
            clearMessage('bulkDnsMessage');

            // Batch settings
            const batchSize = 60; // domains per request
            const batches = [];
            for (let i = 0; i < domains.length; i += batchSize) {
                batches.push(domains.slice(i, i + batchSize));
            }

            const ctrl = __takeover('bulkdns');
            __setBusy('bulkDnsBtn', true);
            // Prepare UI
            document.getElementById('bulkLoading').classList.add('show');
            document.getElementById('bulkResults').classList.remove('show');
            document.getElementById('bulkResultsTable').innerHTML = '';
            document.getElementById('bulkCountChip').textContent = domains.length + ' domains';
            document.getElementById('bulkSummaryTotal').textContent = domains.length;

            let aggregated = [];
            let resolvedCount = 0;
            const fetchBatch = async (batch) => {
                const response = await apiFetch('/api/check-dns-bulk', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domains: batch }),
                    signal: ctrl.signal
                });
                return response.json();
            };
            try {
                // Two batches in flight at a time — keeps server busy without hammering it.
                for (let i = 0; i < batches.length; i += 2) {
                    if (ctrl.signal.aborted) return;
                    const inFlight = [fetchBatch(batches[i])];
                    if (i + 1 < batches.length) inFlight.push(fetchBatch(batches[i + 1]));

                    const note = document.querySelector('#bulkLoading .dns-loading-note');
                    if (note) note.textContent = `Đang kiểm tra bulk DNS... (${Math.min(i + 2, batches.length)}/${batches.length})`;

                    const results = await Promise.all(inFlight);
                    for (const data of results) {
                        if (data.error) {
                            setMessage('bulkDnsMessage', 'error', 'Lỗi: ' + apiErrorMessage(data));
                            throw new Error(apiErrorMessage(data));
                        }
                        const rows = Array.isArray(data.results) ? data.results : [];
                        aggregated = aggregated.concat(rows);
                        resolvedCount += rows.filter(item => item.ip && item.ip !== '-').length;
                        appendBulkResults(rows);
                    }

                    // Update summaries progressively (bộ đếm cộng dồn, không filter lại toàn bộ)
                    // N2 (01/12): đếm 'Không có IP' trực tiếp từng dòng.
                    // Công thức cũ (tổng − Có IP − lookup_error) trừ trùng
                    // dòng vừa có IP vừa lookup_error (vd cnn.com có IP
                    // nhưng NS lỗi) nên Missing ra số âm.
                    const missingCount = aggregated.filter(item => (!item.ip || item.ip === '-') && !item.lookup_error).length;
                    document.getElementById('bulkSummaryResolved').textContent = resolvedCount;
                    document.getElementById('bulkSummaryMissing').textContent = missingCount;
                    document.getElementById('bulkSummaryUpdated').textContent = new Date().toLocaleString('vi-VN');
                }

                // Final render/summary
                document.getElementById('bulkCountChip').textContent = (aggregated.length || domains.length) + ' domains';
                document.getElementById('bulkResults').classList.add('show');
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                if (!String(err && err.message || '').startsWith('Lỗi')) {
                    setMessage('bulkDnsMessage', 'error', 'Lỗi kết nối: ' + (err.message || err));
                }
            } finally {
                __settle('bulkdns', ctrl, () => {
                    const note = document.querySelector('#bulkLoading .dns-loading-note');
                    if (note) note.textContent = 'Hoàn tất';
                    __setBusy('bulkDnsBtn', false);
                    setTimeout(() => {
                        if (!__reqControllers['bulkdns']) document.getElementById('bulkLoading').classList.remove('show');
                    }, 600);
                });
            }
        }

        // E2: 1 dòng bulk DNS — lookup_error hiện rõ, không gộp thành 'không có IP'.
        function bulkDnsRowHtml(item) {
            const mx = item.mx || [];
            const ns = item.nameserver || [];
            const lookupNote = item.lookup_error ? '<div class="bulk-error-note">Không tra cứu được DNS (lỗi tra cứu) — không phải "không có IP".</div>' : '';
            const err = item.error ? '<div class="bulk-error-note">' + escapeHtml(item.error) + '</div>' : '';
            const ipCell = item.lookup_error ? 'Lỗi tra cứu' : escapeHtml(item.ip || '-');
            return '<div class="bulk-cell"><span class="bulk-domain-pill">' + escapeHtml(item.domain || '-') + '</span>' + lookupNote + err + '</div>' +
                '<div class="bulk-cell">' + ipCell + '</div>' +
                '<div class="bulk-cell">' + bulkRenderValues(mx) + '</div>' +
                '<div class="bulk-cell">' + bulkRenderValues(ns) + '</div>';
        }

        function appendBulkResults(results) {
            const container = document.getElementById('bulkResultsTable');
            if (!container) return;
            const frag = document.createDocumentFragment();
            results.forEach(item => {
                const row = document.createElement('div');
                row.className = 'bulk-table-row';
                row.innerHTML = bulkDnsRowHtml(item);
                frag.appendChild(row);
            });
            container.appendChild(frag);
        }

        function renderBulkDNSResults(data) {
            const results = Array.isArray(data.results) ? data.results : [];
            document.getElementById('bulkCountChip').textContent = (data.count || results.length || 0) + ' domains';
            document.getElementById('bulkSummaryTotal').textContent = data.count || results.length || 0;
            const resolved = results.filter(item => item.ip && item.ip !== '-').length;
            // N2 (01/12): đếm trực tiếp từng dòng, xem chú thích ở khối
            // cập nhật progressive phía trên — không trừ chéo lookup_error.
            const missing = results.filter(item => (!item.ip || item.ip === '-') && !item.lookup_error).length;
            document.getElementById('bulkSummaryResolved').textContent = resolved;
            document.getElementById('bulkSummaryMissing').textContent = missing;
            document.getElementById('bulkSummaryUpdated').textContent = new Date().toLocaleString('vi-VN');

            const container = document.getElementById('bulkResultsTable');
            if (results.length === 0) {
                container.innerHTML = '<div class="bulk-table-row"><div class="bulk-cell" style="grid-column:1/-1;color:#94a3b8;">Chưa có dữ liệu</div></div>';
            } else {
                container.innerHTML = '';
                const frag = document.createDocumentFragment();
                results.forEach(item => {
                    const row = document.createElement('div');
                    row.className = 'bulk-table-row';
                    row.innerHTML = bulkDnsRowHtml(item);
                    frag.appendChild(row);
                });
                container.appendChild(frag);
            }
            document.getElementById('bulkResults').classList.add('show');
        }

        function bulkRenderValues(value) {
            if (!value || value === '-') {
                return '<span class="bulk-empty">-</span>';
            }
            const parts = Array.isArray(value)
                ? value.map(item => String(item).trim()).filter(Boolean)
                : String(value)
                    .split(/\s*,\s*|\n+/)
                    .map(item => item.trim())
                    .filter(Boolean);
            if (parts.length <= 1) {
                return '<span class="dns-record-value">' + escapeHtml(value) + '</span>';
            }
            return '<div class="bulk-value-lines">' + parts.map(function(part) {
                return '<span class="bulk-value-line dns-record-value">' + escapeHtml(part) + '</span>';
            }).join('') + '</div>';
        }

        function clearBulkDNS() {
            const input = document.getElementById('bulkDomainsInput');
            if (input) input.value = '';
            document.getElementById('bulkResultsTable').innerHTML = '';
            document.getElementById('bulkResults').classList.remove('show');
            document.getElementById('bulkSummaryTotal').textContent = '-';
            document.getElementById('bulkSummaryResolved').textContent = '-';
            document.getElementById('bulkSummaryMissing').textContent = '-';
            document.getElementById('bulkSummaryUpdated').textContent = '-';
            document.getElementById('bulkCountChip').textContent = '0 domains';
        }

        function clearBulkSSL() {
            const input = document.getElementById('bulkSslDomainsInput');
            if (input) input.value = '';
            document.getElementById('bulkSslResultsTable').innerHTML = '';
            document.getElementById('bulkSslResults').classList.remove('show');
            document.getElementById('bulkSslSummaryTotal').textContent = '-';
            document.getElementById('bulkSslSummaryValid').textContent = '-';
            document.getElementById('bulkSslSummaryExpiring').textContent = '-';
            document.getElementById('bulkSslSummaryError').textContent = '-';
            document.getElementById('bulkSslSummaryUpdated').textContent = '-';
            document.getElementById('bulkSslCountChip').textContent = '0 domains';
        }

        function sslStatusBadge(item) {
            if (item.error && item.days_remaining === null) {
                return '<span class="bulk-ssl-badge error">Lỗi</span>';
            }
            const days = item.days_remaining;
            if (days === null || days === undefined) {
                return '<span class="bulk-ssl-badge error">Không rõ</span>';
            }
            if (days < 0) return '<span class="bulk-ssl-badge error">Hết hạn (' + escapeHtml(String(days)) + 'd)</span>';
            if (days < 30) return '<span class="bulk-ssl-badge warning">Còn ' + escapeHtml(String(days)) + ' ngày</span>';
            return '<span class="bulk-ssl-badge ok">Còn ' + escapeHtml(String(days)) + ' ngày</span>';
        }

        function appendBulkSSL(results) {
            const container = document.getElementById('bulkSslResultsTable');
            if (!container) return;
            const frag = document.createDocumentFragment();
            results.forEach(item => {
                const row = document.createElement('div');
                row.className = 'bulk-table-row';
                const validTo = item.valid_to ? new Date(item.valid_to).toLocaleDateString('vi-VN') : '-';
                const err = item.error && item.days_remaining === null
                    ? '<div class="bulk-error-note">' + escapeHtml(item.error) + '</div>' : '';
                row.innerHTML = '<div class="bulk-cell"><span class="bulk-domain-pill">' + escapeHtml(item.domain || '-') + '</span>' + err + '</div>' +
                    '<div class="bulk-cell">' + escapeHtml(item.issuer_org || item.issuer || '-') + '</div>' +
                    '<div class="bulk-cell">' + escapeHtml(validTo) + '</div>' +
                    '<div class="bulk-cell">' + sslStatusBadge(item) + '</div>';
                frag.appendChild(row);
            });
            container.appendChild(frag);
        }

        function updateBulkSSLSummary(aggregated) {
            const valid = aggregated.filter(i => !i.error && i.days_remaining !== null && i.days_remaining !== undefined && i.days_remaining >= 30).length;
            const expiring = aggregated.filter(i => !i.error && i.days_remaining !== null && i.days_remaining !== undefined && i.days_remaining >= 0 && i.days_remaining < 30).length;
            const errCount = aggregated.filter(i => i.error || i.days_remaining === null || i.days_remaining === undefined || i.days_remaining < 0).length;
            document.getElementById('bulkSslSummaryValid').textContent = valid;
            document.getElementById('bulkSslSummaryExpiring').textContent = expiring;
            document.getElementById('bulkSslSummaryError').textContent = errCount;
        }

        async function checkBulkSSL() {
            const bulkInput = document.getElementById('bulkSslDomainsInput');
            const text = bulkInput ? bulkInput.value : '';
            const domains = parseBulkDomains(text);

            if (domains.length === 0) { setMessage('bulkSslMessage', 'error', 'Vui lòng nhập ít nhất 1 tên miền'); return; }
            if (domains.length > BULK_MAX_DOMAINS) {
                setMessage('bulkSslMessage', 'error', `Tối đa ${BULK_MAX_DOMAINS} domain/lần (bạn nhập ${domains.length}). Hãy chia nhỏ danh sách.`);
                return;
            }
            clearMessage('bulkSslMessage');

            const batchSize = 60;
            const batches = [];
            for (let i = 0; i < domains.length; i += batchSize) {
                batches.push(domains.slice(i, i + batchSize));
            }

            const ctrl = __takeover('bulkssl');
            __setBusy('bulkSslBtn', true);
            document.getElementById('bulkSslLoading').classList.add('show');
            document.getElementById('bulkSslResults').classList.remove('show');
            document.getElementById('bulkSslResultsTable').innerHTML = '';
            document.getElementById('bulkSslCountChip').textContent = domains.length + ' domains';
            document.getElementById('bulkSslSummaryTotal').textContent = domains.length;

            let aggregated = [];
            let sslValid = 0, sslExpiring = 0, sslErr = 0;
            const fetchBatch = async (batch) => {
                const response = await apiFetch('/api/check-ssl-bulk', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domains: batch }),
                    signal: ctrl.signal
                });
                return response.json();
            };

            try {
                for (let i = 0; i < batches.length; i += 2) {
                    if (ctrl.signal.aborted) return;
                    const inFlight = [fetchBatch(batches[i])];
                    if (i + 1 < batches.length) inFlight.push(fetchBatch(batches[i + 1]));

                    const note = document.querySelector('#bulkSslLoading .dns-loading-note');
                    if (note) note.textContent = `Đang kiểm tra bulk SSL... (${Math.min(i + 2, batches.length)}/${batches.length})`;

                    const datas = await Promise.all(inFlight);
                    for (const data of datas) {
                        if (data.error) { setMessage('bulkSslMessage', 'error', 'Lỗi: ' + apiErrorMessage(data)); throw new Error(apiErrorMessage(data)); }
                        const rows = Array.isArray(data.results) ? data.results : [];
                        aggregated = aggregated.concat(rows);
                        appendBulkSSL(rows);
                        for (const item of rows) {
                            const d = item.days_remaining;
                            if (!item.error && d !== null && d !== undefined && d >= 30) sslValid += 1;
                            else if (!item.error && d !== null && d !== undefined && d >= 0) sslExpiring += 1;
                            else sslErr += 1;
                        }
                    }
                    document.getElementById('bulkSslSummaryValid').textContent = sslValid;
                    document.getElementById('bulkSslSummaryExpiring').textContent = sslExpiring;
                    document.getElementById('bulkSslSummaryError').textContent = sslErr;
                    document.getElementById('bulkSslSummaryUpdated').textContent = new Date().toLocaleString('vi-VN');
                }
                document.getElementById('bulkSslCountChip').textContent = (aggregated.length || domains.length) + ' domains';
                document.getElementById('bulkSslResults').classList.add('show');
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                if (!String(err && err.message || '').startsWith('Lỗi')) {
                    setMessage('bulkSslMessage', 'error', 'Lỗi kết nối: ' + (err.message || err));
                }
            } finally {
                __settle('bulkssl', ctrl, () => {
                    const note = document.querySelector('#bulkSslLoading .dns-loading-note');
                    if (note) note.textContent = 'Hoàn tất';
                    __setBusy('bulkSslBtn', false);
                    setTimeout(() => {
                        if (!__reqControllers['bulkssl']) document.getElementById('bulkSslLoading').classList.remove('show');
                    }, 600);
                });
            }
        }

        let dnsHistorySourceId = 'combined';

        function formatHistoryTimestamp(value) {
            if (!value) return '-';
            const dt = new Date(value);
            if (Number.isNaN(dt.getTime())) return String(value);
            return dt.toLocaleString('vi-VN', {
                year: 'numeric',
                month: '2-digit',
                day: '2-digit',
                hour: '2-digit',
                minute: '2-digit',
                hour12: false,
                timeZoneName: 'short',
            });
        }

        function clearDNSHistory() {
            const input = document.getElementById('dnsHistoryInput');
            if (input) input.value = '';
            document.getElementById('dnsHistorySourceTabs').innerHTML = '';
            document.getElementById('dnsHistorySourcePanels').innerHTML = '';
            document.getElementById('dnsHistoryResults').classList.remove('show');
            document.getElementById('dnsHistoryCountChip').textContent = '0 records';
            document.getElementById('historySummaryDomain').textContent = '-';
            document.getElementById('historySummarySources').textContent = '-';
            document.getElementById('historySummaryRecords').textContent = '-';
            document.getElementById('historySummaryUpdated').textContent = '-';
            dnsHistorySourceId = 'combined';
        }

        function setDNSHistorySource(sourceId) {
            dnsHistorySourceId = sourceId;
            const tabButtons = Array.from(document.querySelectorAll('[data-history-source]'));
            const sourcePanels = Array.from(document.querySelectorAll('.history-source-pane'));

            tabButtons.forEach(btn => {
                const isActive = btn.dataset.historySource === sourceId;
                btn.classList.toggle('active', isActive);
                btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
            });

            sourcePanels.forEach(panel => {
                const isActive = panel.dataset.historySource === sourceId;
                panel.classList.toggle('active', isActive);
                panel.hidden = !isActive;
            });
        }

        function relativeHistoryTime(value) {
            if (!value) return '';
            const dt = new Date(value);
            if (Number.isNaN(dt.getTime())) return '';
            const sec = Math.floor((Date.now() - dt.getTime()) / 1000);
            if (sec < 0) return 'trong tương lai';
            if (sec < 3600) return Math.max(1, Math.floor(sec / 60)) + ' phút trước';
            if (sec < 86400) return Math.floor(sec / 3600) + ' giờ trước';
            if (sec < 30 * 86400) return Math.floor(sec / 86400) + ' ngày trước';
            if (sec < 365 * 86400) return Math.floor(sec / (30 * 86400)) + ' tháng trước';
            return Math.floor(sec / (365 * 86400)) + ' năm trước';
        }

        function renderHistoryRecord(record) {
            const rrtype = String(record.rrtype || '-').toUpperCase();
            const typeColor = { A: '#2563eb', AAAA: '#7c3aed', MX: '#d97706', NS: '#059669', TXT: '#db2777', CNAME: '#0891b2', SOA: '#64748b', CAA: '#b45309', SUBDOMAIN: '#0d9488' }[rrtype] || '#475569';
            const isLive = record.last_seen_ts && (Date.now() / 1000 - record.last_seen_ts) < 3 * 86400;

            const lastRel = relativeHistoryTime(record.last_seen);
            const metaChips = [];
            metaChips.push('<span class="history-meta-chip" title="First seen">First <b>' + escapeHtml(formatHistoryTimestamp(record.first_seen)) + '</b></span>');
            metaChips.push('<span class="history-meta-chip" title="Last seen">Last <b>' + escapeHtml(formatHistoryTimestamp(record.last_seen)) + '</b>' + (lastRel ? ' · ' + escapeHtml(lastRel) : '') + '</span>');
            if (record.count !== null && record.count !== undefined) {
                metaChips.push('<span class="history-meta-chip" title="Số lần quan sát">' + escapeHtml(String(record.count)) + '</span>');
            }
            if (record.source_label) {
                metaChips.push('<span class="history-record-src" title="Nguồn">' + escapeHtml(String(record.source_label)) + '</span>');
            }

            const noteHtml = record.note
                ? '<div class="history-record-note">' + escapeHtml(record.note) + '</div>'
                : '';

            return '<div class="history-record-item' + (isLive ? ' is-live' : '') + '">' +
                '<div class="history-record-top">' +
                    '<div class="history-record-main">' +
                        '<span class="history-type-badge" style="background:' + typeColor + '18;color:' + typeColor + ';border:1px solid ' + typeColor + '40;">' + escapeHtml(rrtype) + '</span>' +
                        '<div class="history-record-text">' +
                            '<div class="history-record-title">' + escapeHtml(String(record.query || '-')) + '</div>' +
                            '<div class="history-record-answer">' + (rrtype === 'A' || rrtype === 'AAAA' || rrtype === 'CNAME' || rrtype === 'NS' ? '→ ' : '') + escapeHtml(String(record.answer || '-')) + '</div>' +
                            '<div class="history-record-meta-row">' + metaChips.join('') + '</div>' +
                        '</div>' +
                        (isLive ? '<span class="history-live-dot" title="Vẫn còn hiệu lực gần đây"></span>' : '') +
                    '</div>' +
                '</div>' +
                noteHtml +
            '</div>';
        }

        function renderHistorySourcePane(source) {
            const timeline = Array.isArray(source.timeline) ? source.timeline : [];
            const typeCounts = source.type_counts || {};
            const typeChips = Object.keys(typeCounts).map(function(type) {
                return '<button type="button" class="dns-section-chip history-type-filter" data-type="' + escapeHtml(type) + '" onclick="toggleHistoryTypeFilter(\'' + escapeHtml(type) + '\', this)" title="Bấm để lọc theo loại record">' + escapeHtml(type) + ': ' + escapeHtml(String(typeCounts[type])) + '</button>';
            }).join('');

            const statusValue = source.status === 'ok' ? 'ok' : 'lỗi';
            const summaryHtml = '<div class="history-source-summary">' +
                '<div class="history-summary-card"><div class="history-summary-label">Records</div><div class="history-summary-value">' + escapeHtml(String(source.record_count || 0)) + '</div></div>' +
                '<div class="history-summary-card"><div class="history-summary-label">Mốc thời gian</div><div class="history-summary-value success">' + escapeHtml(String(timeline.length || 0)) + '</div></div>' +
                '<div class="history-summary-card"><div class="history-summary-label">Trạng thái</div><div class="history-summary-value ' + (source.status === 'ok' ? 'success' : 'error') + '">' + escapeHtml(statusValue) + '</div></div>' +
            '</div>';

            const typeHtml = typeChips ? '<div class="history-record-values" style="margin-bottom:14px;">' + typeChips + '<span class="dns-section-chip" style="opacity:.6;">Bấm vào loại để lọc</span></div>' : '';

            let timelineHtml = '';
            if (source.error) {
                timelineHtml = '<div class="history-source-error">' + escapeHtml(String(source.error)) + '</div>';
            } else if (!timeline.length) {
                timelineHtml = '<div class="history-empty">Không có dữ liệu history từ nguồn này.</div>';
            } else {
                timelineHtml = '<div class="history-timeline">' + timeline.map(function(bucket) {
                    const bucketRecords = Array.isArray(bucket.records) ? bucket.records : [];
                    const bucketTypes = bucket.type_counts || {};
                    const bucketChips = Object.keys(bucketTypes).map(function(type) {
                        return '<span class="dns-section-chip">' + escapeHtml(type) + ': ' + escapeHtml(String(bucketTypes[type])) + '</span>';
                    }).join('');
                    const groupedByType = bucketRecords.reduce(function(acc, record) {
                        const type = String(record.rrtype || 'UNKNOWN').toUpperCase();
                        if (!acc[type]) acc[type] = [];
                        acc[type].push(record);
                        return acc;
                    }, {});
                    const typeCards = Object.keys(groupedByType).sort().map(function(type) {
                        const typeRecords = groupedByType[type] || [];
                        // Giới hạn render 60 record/loại để DOM nhẹ — phần còn lại bấm "xem thêm"
                        const renderLimit = 60;
                        const visibleRecords = typeRecords.slice(0, renderLimit);
                        const hiddenCount = typeRecords.length - visibleRecords.length;
                        const recordIdBase = 'hist-' + escapeHtml(String(source.id || 'src')) + '-' + escapeHtml(String(bucket.bucket_key || 'bk')) + '-' + escapeHtml(type);
                        const moreKey = 'hm' + (++__historyMoreSeq);
                        __historyMoreStore[moreKey] = typeRecords.slice(renderLimit);
                        return '<div class="history-type-card">' +
                            '<div class="history-type-head">' +
                                '<div class="history-type-title">' + escapeHtml(type) + '</div>' +
                                '<div class="history-type-count">' + escapeHtml(String(typeRecords.length)) + ' records</div>' +
                            '</div>' +
                            '<div class="history-type-body">' + visibleRecords.map(renderHistoryRecord).join('') +
                                (hiddenCount > 0
                                    ? '<button type="button" class="btn btn-secondary history-show-more" data-target="' + recordIdBase + '" onclick="showMoreHistoryRecords(this)" data-more-key="' + moreKey + '">Xem thêm ' + hiddenCount + ' records</button>'
                                    : '') +
                            '</div>' +
                        '</div>';
                    }).join('');

                    return '<div class="history-timeline-bucket">' +
                        '<div class="history-bucket-head">' +
                            '<div>' +
                                '<div class="history-bucket-title">' + escapeHtml(String(bucket.bucket_label || 'Không rõ')) + '</div>' +
                                '<div class="history-bucket-meta">' + escapeHtml(String(bucket.record_count || 0)) + ' records tại cùng thời điểm</div>' +
                            '</div>' +
                            '<div class="history-record-values">' + bucketChips + '</div>' +
                        '</div>' +
                        '<div class="history-type-grid">' +
                            typeCards +
                        '</div>' +
                    '</div>';
                }).join('') + '</div>';
            }

            return '<section class="history-source-pane" data-history-source="' + escapeHtml(String(source.id || 'unknown')) + '">' +
                summaryHtml +
                typeHtml +
                timelineHtml +
            '</section>';
        }

        // Kho "xem thêm" của history: giữ mảng gốc trong JS thay vì nhúng JSON
        // hàng MB vào attribute data-records (HTML phình + parse đắt)
        const __historyMoreStore = {};
        let __historyMoreSeq = 0;

        let historyActiveTypeFilter = null;
        function toggleHistoryTypeFilter(type, btnEl) {
            historyActiveTypeFilter = historyActiveTypeFilter === type ? null : type;
            document.querySelectorAll('.history-type-filter').forEach(function(chip) {
                chip.classList.toggle('is-filtering', chip.dataset.type === historyActiveTypeFilter);
            });
            document.querySelectorAll('.history-source-pane.active .history-type-card').forEach(function(card) {
                card.style.display = (!historyActiveTypeFilter || card.querySelector('.history-type-title').textContent === historyActiveTypeFilter) ? '' : 'none';
            });
        }

        function showMoreHistoryRecords(btnEl) {
            const moreKey = (btnEl.dataset && btnEl.dataset.moreKey) || '';
            const records = __historyMoreStore[moreKey] || [];
            delete __historyMoreStore[moreKey];
            const container = btnEl.parentElement;
            btnEl.remove();
            if (!Array.isArray(records) || records.length === 0) return;
            // Nối 1 chuỗi rồi gán 1 lần thay vì innerHTML từng record
            const host = document.createElement('div');
            host.innerHTML = records.map(renderHistoryRecord).join('');
            const frag = document.createDocumentFragment();
            while (host.firstChild) frag.appendChild(host.firstChild);
            container.appendChild(frag);
        }

        function renderDNSHistoryResults(data) {
            // Xóa kho "xem thêm" của lần check trước để khỏi rò rỉ bộ nhớ
            for (const key of Object.keys(__historyMoreStore)) delete __historyMoreStore[key];
            document.getElementById('dnsHistoryCountChip').textContent = (data.total_records || 0) + ' records';
            document.getElementById('historySummaryDomain').textContent = data.domain || '-';
            document.getElementById('historySummarySources').textContent = String(data.provider_count || (data.sources ? data.sources.length : 0) || 0) + ' sources';
            document.getElementById('historySummaryRecords').textContent = data.total_records || 0;
            // L3 (01/12): bỏ giây khỏi timestamp — chuỗi có giây
            // ('14:24:53 1/12/2026') dài hơn ô ở zoom 100% nên bị cắt '…'.
            document.getElementById('historySummaryUpdated').textContent = data.timestamp ? new Date(data.timestamp).toLocaleString('vi-VN', {hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit', year: 'numeric'}) : '-';
            // Hiển thị ghi chú khi kết quả chỉ gồm một phần nguồn (hết deadline 20s).
            if (data.note) setMessage('dnsHistoryMessage', 'info', data.note);
            
            // Show UI container first so spinner and layout are visible
            document.getElementById('dnsHistoryResults').classList.add('show');
            document.getElementById('dnsHistorySourceTabs').innerHTML = '<div style="padding:10px; color:#94a3b8;">Đang xây dựng giao diện, vui lòng đợi...</div>';
            document.getElementById('dnsHistorySourcePanels').innerHTML = '';

            // Defer heavy DOM building to next frame to avoid blocking UI.
            // S5 (01/12): ở cửa sổ nền rAF bị throttle nên build có thể không
            // bao giờ chạy — thêm fallback setTimeout 500ms render trực tiếp
            // nếu rAF chưa chạy; cờ historyDomBuilt chặn render trùng 2 lần.
            let historyDomBuilt = false;
            const buildHistoryDom = () => {
                if (historyDomBuilt) return;
                historyDomBuilt = true;
                const sources = Array.isArray(data.sources) ? data.sources : [];
                const tabs = [];
                const panes = [];

                sources.forEach(function(source, index) {
                    const sourceId = String(source.id || 'source-' + index);
                    const label = source.label || sourceId;
                    const errBadge = source.status === 'ok' ? '' : ' (lỗi)';
                    tabs.push('<button type="button" class="history-source-btn' + (source.status === 'ok' ? '' : ' is-error') + '" data-history-source="' + escapeHtml(sourceId) + '" onclick="setDNSHistorySource(\'' + sourceId.replace(/'/g, "\\'") + '\')">' + escapeHtml(label) + ' (' + escapeHtml(String(source.record_count || 0)) + ')' + errBadge + '</button>');
                    panes.push(renderHistorySourcePane(source));
                });

                document.getElementById('dnsHistorySourceTabs').innerHTML = tabs.join('');
                document.getElementById('dnsHistorySourcePanels').innerHTML = panes.join('');

                const activeSource = sources.find(function(source) { return source.id === dnsHistorySourceId; }) || sources[0];
                if (activeSource) {
                    setDNSHistorySource(activeSource.id);
                }
            };
            requestAnimationFrame(() => {
                setTimeout(buildHistoryDom, 50);
            });
            setTimeout(buildHistoryDom, 500);
        }

        async function checkDNSHistory() {
            const input = document.getElementById('dnsHistoryInput');
            const domain = input ? input.value.trim() : '';
            if (!domain) { setMessage('dnsHistoryMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            const _fmtErr = validateDomainFormat(domain);
            if (_fmtErr) { setMessage('dnsHistoryMessage', 'error', _fmtErr); return; }
            clearMessage('dnsHistoryMessage');

            const ctrl = __takeover('dnshistory');
            __setBusy('checkHistoryBtn', true);
            document.getElementById('dnsHistoryLoading').classList.add('show');
            document.getElementById('dnsHistoryResults').classList.remove('show');
            // E7: tiến độ theo thời gian (không chỉ spinner) — query 8 nguồn
            // song song, nguồn chậm nhất (~12s timeout) quyết định thời gian.
            const _histStart = Date.now();
            const _histNote = document.querySelector('#dnsHistoryLoading .dns-loading-note');
            const _histOrigNote = _histNote ? _histNote.textContent : '';
            const _histTimer = setInterval(() => {
                if (_histNote) _histNote.textContent = 'Đang truy vấn 8 nguồn DNS miễn phí... (đã chờ ' + Math.floor((Date.now() - _histStart) / 1000) + 's)';
            }, 1000);

            try {
                const response = await apiFetch('/api/check-dns-history', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domain: domain }),
                    signal: ctrl.signal
                });
                const data = await response.json();
                if (data.error) {
                    setMessage('dnsHistoryMessage', 'error', 'Lỗi: ' + apiErrorMessage(data));
                    return;
                }
                renderDNSHistoryResults(data);
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                setMessage('dnsHistoryMessage', 'error', 'Lỗi kết nối: ' + err.message);
            } finally {
                clearInterval(_histTimer);
                if (_histNote) _histNote.textContent = _histOrigNote;
                __settle('dnshistory', ctrl, () => {
                    document.getElementById('dnsHistoryLoading').classList.remove('show');
                    __setBusy('checkHistoryBtn', false);
                });
            }
        }

        // WHOIS integration: call backend /api/whois and render fields similar to whois_lookup.py --json
        async function checkWhois(domain) {
            domain = (domain || document.getElementById('domainInput').value.trim()).trim();
            if (!domain) { setMessage('dnsMessage', 'error', 'Vui lòng nhập tên miền'); return; }
            const ctrl = __takeover('whois');
            var panel = document.getElementById('whoisPanel');
            panel.innerHTML = '<div class="result-box message-info">Đang lấy WHOIS…</div>';
            try {
                var resp = await apiFetch('/api/whois', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ domain: domain, include_html: false }),
                    signal: ctrl.signal
                });
                var data = await resp.json();
                if (data.error) {
                    panel.innerHTML = '<div class="message message-error">Lỗi WHOIS: ' + escapeHtml(apiErrorMessage(data)) + '</div>';
                    return;
                }
                renderWhois(data);
            } catch (err) {
                if (err && err.name === 'AbortError') return;
                panel.innerHTML = '<div class="message message-error">Lỗi kết nối WHOIS: ' + escapeHtml(err.message) + '</div>';
            }
        }

        function renderWhois(data) {
            var panel = document.getElementById('whoisPanel');
            if (!panel) return;
            var html = '<div class="dns-record-card">';
            html += '<div class="dns-record-header">';
            const sourceUrl = String(data.source_url || '');
            const whoisSource = sourceUrl.includes('whois.net.vn') ? 'WHOIS API whois.net.vn' : (sourceUrl.startsWith('https://rdap') ? 'RDAP chuẩn' : (sourceUrl.startsWith('whois://') ? 'WHOIS registry' : 'Nguồn WHOIS dự phòng'));
            html += '<div><div class="dns-record-title">WHOIS</div><div class="dns-record-subtitle">' + whoisSource + '</div></div>';
            html += '<span class="dns-rate full">' + escapeHtml(data.domain || '-') + '</span>';
            html += '</div>';
            html += '<div class="dns-record-body">';
            html += '<div class="dns-resolver-grid" style="grid-template-columns:repeat(auto-fit,minmax(260px,1fr));">';
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Status</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml((data.status_line || data.status) || '-') + '</span></div></div>';
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Creation Date</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml(data.creation_date || '-') + '</span></div></div>';
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Expiry Date</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml(data.expiry_date || '-') + '</span></div></div>';
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Registrant</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml(data.registrant_name || '-') + '</span></div></div>';
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Registrar</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml(data.registrar_name || '-') + '</span></div></div>';
            // Registrar IANA ID / Abuse contact removed from UI per request
            html += '<div class="dns-resolver-card success"><div class="dns-resolver-name">Registry Lock</div><div class="dns-resolver-values"><span class="dns-record-value">' + escapeHtml(data.registry_lock || '-') + '</span></div></div>';
            html += '</div>';

            if (data.name_servers && data.name_servers.length > 0) {
                html += '<div style="margin-top:14px;"><div class="dns-record-subtitle" style="margin-bottom:8px;">Name Servers</div><div class="dns-resolver-values">' + data.name_servers.map(function(ns) { return '<span class="dns-record-value">' + escapeHtml(ns) + '</span>'; }).join('') + '</div></div>';
            }
            if (data.errors && data.errors.length > 0) {
                const whoisNotice = data.errors.some(error => String(error).includes('anti-bot'))
                    ? 'Nguồn WHOIS yêu cầu xác minh trình duyệt nên backend không thể lấy dữ liệu tự động.'
                    : 'Không lấy được dữ liệu đăng ký từ nguồn hiện tại.';
                html += '<div style="margin-top:14px; padding:12px 14px; border-radius:12px; background:#fffbeb; color:#92400e; border:1px solid #fde68a;"><strong>WHOIS:</strong> ' + whoisNotice + ' Kết quả DNS phía trên vẫn hợp lệ.</div>';
            }
            // Ghi chú khi kết quả WHOIS chỉ gồm một phần (hết ngân sách 20s).
            if (data.note) {
                html += '<div style="margin-top:14px; padding:12px 14px; border-radius:12px; background:#fffbeb; color:#92400e; border:1px solid #fde68a;"><strong>WHOIS:</strong> ' + escapeHtml(data.note) + '</div>';
            }
            html += '</div></div>';
            panel.innerHTML = html;
            // Chỉ cuộn tới khi panel ngoài màn hình, không dùng smooth để khỏi giành cuộn
            try {
                const rect = panel.getBoundingClientRect();
                if (rect.bottom > window.innerHeight || rect.top < 0) {
                    panel.scrollIntoView({ block: 'nearest' });
                }
            } catch (e) {}
        }

        // ========== SSL Tool ==========
        const uploadArea = document.getElementById('uploadArea');
        const fileInput = document.getElementById('fileInput');
        const folderUploadArea = document.getElementById('folderUploadArea');
        const folderInput = document.getElementById('folderInput');
        const sslResultArea = document.getElementById('sslResultArea');
        const bundleOutput = document.getElementById('bundleOutput');
        const sslMessage = document.getElementById('sslMessage');
        const privateKeyInput = document.getElementById('privateKeyInput');
        const generateBtn = document.getElementById('generateBtn');
        const sslModeChooser = document.getElementById('sslModeChooser');
        const sslModePanel = document.getElementById('sslModePanel');
        const sslModeLabel = document.getElementById('sslModeLabel');
        const sslZipSection = document.getElementById('sslZipSection');
        const sslFolderSection = document.getElementById('sslFolderSection');
        const sslPasteSection = document.getElementById('sslPasteSection');
        const sslPasteInput = document.getElementById('sslPasteInput');
        const sslPasteSummary = document.getElementById('sslPasteSummary');

        let inputMode = null;
        let sslMessageTimer = null;
        let currentDomain = '', currentBundle = '', currentZipFilename = '', currentOriginalFiles = {};
        window.sslBundleParts = { cert: '', bundle: '', all: '' };

        function updateGenerateButtonState() {
            generateBtn.disabled = !(privateKeyInput.value.trim() && currentBundle.trim());
        }

        function normalizePemText(text) {
            return String(text || '')
                .replace(/\r\n/g, '\n')
                .replace(/\r/g, '\n')
                .trim();
        }

        function extractPemBlocksFromText(text, kind) {
            const normalized = normalizePemText(text);
            if (!normalized) return [];
            const pattern = kind === 'key'
                ? /-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z ]+ )?PRIVATE KEY-----/gi
                : /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/gi;
            return normalized.match(pattern) || [];
        }

        function setSslSectionState(section, visible) {
            if (!section) return;
            section.classList.toggle('is-hidden-mode', !visible);
            section.classList.toggle('is-visible-mode', visible);
        }

        function detectPrivateKeyFromFiles(files) {
            const entries = Object.entries(files || {});
            const privateKeyNames = ['private.key', 'private.pem', 'key.pem', 'key.key', 'key.txt', 'privkey.pem', 'server.key', 'domain.key'];
            for (const [filename, content] of entries) {
                const lowerName = String(filename).toLowerCase();
                const trimmed = String(content || '').trim();
                if (privateKeyNames.some(name => lowerName.endsWith(name))) {
                    return normalizePemText(trimmed);
                }
                if (/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/i.test(trimmed)) {
                    return normalizePemText(trimmed);
                }
            }
            return '';
        }

        async function readFilesFromFileList(fileList) {
            const files = {};
            const originalFiles = {};
            let totalBytes = 0;
            let readCount = 0;
            for (const file of Array.from(fileList || [])) {
                if (!file || file.size === 0) continue;
                if (file.size > 2 * 1024 * 1024) continue; // bỏ file đơn lẻ >2MB (không phải PEM)
                readCount += 1;
                if (readCount > SSL_MAX_FILES || totalBytes > SSL_MAX_TOTAL_BYTES) {
                    throw new Error(`Thư mục quá lớn (>${readCount > SSL_MAX_FILES ? SSL_MAX_FILES + ' file' : '30MB'}), hãy thu gọn trước khi quét.`);
                }
                const content = await file.text();
                totalBytes += content.length;
                const relativePath = String(file.webkitRelativePath || file.name || '').replace(/\\/g, '/');
                const normalizedKey = relativePath || String(file.name || '');
                files[normalizedKey.toLowerCase()] = content;
                originalFiles[normalizedKey.toLowerCase()] = content;
            }
            return { files, originalFiles };
        }

        function renderSslPasteSummary(items) {
            if (!sslPasteSummary) return;
            sslPasteSummary.innerHTML = '';
            const chipItems = Array.isArray(items) ? items : [];
            if (chipItems.length === 0) {
                const chip = document.createElement('span');
                chip.className = 'ssl-detect-chip muted';
                chip.textContent = 'Chưa có dữ liệu';
                sslPasteSummary.appendChild(chip);
                return;
            }
            chipItems.forEach(item => {
                const chip = document.createElement('span');
                chip.className = 'ssl-detect-chip' + (item.state ? ' ' + item.state : '');
                chip.textContent = item.label;
                sslPasteSummary.appendChild(chip);
            });
        }

        function clearParsedSslBundleState(options = {}) {
            currentBundle = '';
            currentZipFilename = '';
            currentDomain = '';
            currentOriginalFiles = {};
            window.sslBundleParts = { cert: '', bundle: '', all: '' };
            bundleOutput.value = '';
            if (!options.keepPrivateKey) privateKeyInput.value = '';
            sslResultArea.classList.remove('show');
            updateGenerateButtonState();
        }

        function applySslBundleParts(parts, meta = {}) {
            const safeParts = parts || { cert: '', bundle: '', all: '' };
            currentBundle = normalizePemText(safeParts.all);
            currentDomain = meta.domain || currentDomain || 'ssl-bundle';
            currentZipFilename = meta.filename || currentZipFilename;
            bundleOutput.value = currentBundle;
            privateKeyInput.value = normalizePemText(meta.privateKey || privateKeyInput.value);
            window.sslBundleParts = {
                cert: normalizePemText(safeParts.cert),
                bundle: normalizePemText(safeParts.bundle),
                all: normalizePemText(safeParts.all)
            };
            sslResultArea.classList.add('show');
            updateGenerateButtonState();
        }

        function setSSLInputMode(mode) {
            const nextMode = mode === 'paste' ? 'paste' : (mode === 'folder' ? 'folder' : 'zip');
            inputMode = nextMode;
            if (sslModeChooser) sslModeChooser.classList.add('is-hidden');
            if (sslModePanel) sslModePanel.classList.remove('is-hidden');
            if (sslModeLabel) {
                if (nextMode === 'zip') {
                    sslModeLabel.textContent = 'Đang dùng: Upload ZIP';
                } else if (nextMode === 'folder') {
                    sslModeLabel.textContent = 'Đang dùng: Scan Folder';
                } else {
                    sslModeLabel.textContent = 'Đang dùng: Paste SSL Content';
                }
            }
            setSslSectionState(sslZipSection, nextMode === 'zip');
            setSslSectionState(sslFolderSection, nextMode === 'folder');
            setSslSectionState(sslPasteSection, nextMode === 'paste');
            updateSslQuickFloat();
            if (nextMode === 'paste' && sslPasteInput && document.activeElement !== sslPasteInput) {
                setTimeout(() => sslPasteInput.focus(), 0);
            }
        }

        function resetSSLInputMode() {
            inputMode = null;
            if (sslModeChooser) sslModeChooser.classList.remove('is-hidden');
            if (sslModePanel) sslModePanel.classList.add('is-hidden');
            setSslSectionState(sslZipSection, false);
            setSslSectionState(sslPasteSection, false);
            if (sslModeLabel) sslModeLabel.textContent = 'Chọn phương thức nhập';
            updateSslQuickFloat();
            if (fileInput) fileInput.value = '';
            if (folderInput) folderInput.value = '';
            if (sslPasteInput) sslPasteInput.value = '';
            renderSslPasteSummary([]);
            clearParsedSslBundleState();
            showSSLMessage('', 'info');
        }

        function parseSslPasteContent(text) {
            const normalized = normalizePemText(text);
            const hasLabels = /(?:^|\n)\s*Private Key\s*:/i.test(normalized) || /(?:^|\n)\s*Cert(?:ificate)?\s*:/i.test(normalized) || /(?:^|\n)\s*CA Bundle\s*:/i.test(normalized);

            const privateKeySection = (normalized.match(/(?:^|\n)\s*Private Key\s*:\s*([\s\S]*?)(?=\n\s*(?:Cert(?:ificate)?|CA Bundle)\s*:|$)/i) || [])[1] || normalized;
            const certSection = (normalized.match(/(?:^|\n)\s*Cert(?:ificate)?\s*:\s*([\s\S]*?)(?=\n\s*CA Bundle\s*:|$)/i) || [])[1] || normalized;
            const caSection = (normalized.match(/(?:^|\n)\s*CA Bundle\s*:\s*([\s\S]*)$/i) || [])[1] || '';

            const errors = [];
            const privateKeyBlocks = extractPemBlocksFromText(privateKeySection, 'key');
            const certBlocks = extractPemBlocksFromText(certSection, 'cert');
            const caBlocks = caSection ? extractPemBlocksFromText(caSection, 'cert') : [];

            if (privateKeyBlocks.length === 0) {
                errors.push('Không tìm thấy Private Key');
            } else {
                try {
                    forge.pki.privateKeyFromPem(normalizePemText(privateKeyBlocks[0]));
                } catch (error) {
                    errors.push('Không tìm thấy Private Key');
                }
            }

            if (certBlocks.length === 0) {
                errors.push('Certificate không hợp lệ');
            } else {
                try {
                    forge.pki.certificateFromPem(normalizePemText(certBlocks[0]));
                } catch (error) {
                    errors.push('Certificate không hợp lệ');
                }
            }

            if (caSection.trim() && caBlocks.length === 0) {
                errors.push('CA Bundle thiếu hoặc sai format');
            }

            if (errors.length > 0) {
                return { valid: false, errors };
            }

            const privateKeyPem = normalizePemText(privateKeyBlocks[0]);
            const certPem = normalizePemText(certBlocks[0]);
            const caBundleBlocks = caSection ? caBlocks : certBlocks.slice(1);

            if (caBundleBlocks.length > 0) {
                for (const block of caBundleBlocks) {
                    try {
                        forge.pki.certificateFromPem(normalizePemText(block));
                    } catch (error) {
                        return { valid: false, errors: ['CA Bundle thiếu hoặc sai format'] };
                    }
                }
            }

            const caBundlePem = normalizePemText(caBundleBlocks.join('\n'));
            const allPem = normalizePemText([certPem, caBundlePem].filter(Boolean).join('\n'));

            return {
                valid: true,
                privateKeyPem,
                certPem,
                caBundlePem,
                allPem,
                summary: [
                    { label: 'Private Key', state: 'success' },
                    { label: 'Certificate', state: 'success' },
                    { label: `CA Bundle${caBundleBlocks.length ? ' × ' + caBundleBlocks.length : ''}`, state: caBundleBlocks.length ? 'success' : 'muted' }
                ]
            };
        }

        privateKeyInput.addEventListener('input', updateGenerateButtonState);

        if (sslPasteInput) {
            let sslPasteTimer = null;
            sslPasteInput.addEventListener('input', () => {
                if (sslPasteTimer) clearTimeout(sslPasteTimer);
                // Debounce 500ms: parse forge trên mỗi ký tự gây giật với bundle lớn
                sslPasteTimer = setTimeout(async () => {
                    if (inputMode !== 'paste') setSSLInputMode('paste');

                    const rawValue = sslPasteInput.value || '';
                    if (!rawValue.trim()) {
                        clearParsedSslBundleState();
                        renderSslPasteSummary([]);
                        showSSLMessage('', 'info');
                        return;
                    }
                    // Chưa có khối PEM hoàn chỉnh thì chờ gõ tiếp, khỏi parse vô ích
                    if (!/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/i.test(rawValue) || !/-----BEGIN CERTIFICATE-----/i.test(rawValue)) {
                        return;
                    }

                    await ensureForge();
                    if (!window.forge) { showSSLMessage('Không tải được thư viện xử lý chứng chỉ, vui lòng thử lại sau!', 'error'); return; }
                    const parsed = parseSslPasteContent(rawValue);
                    if (parsed.valid) {
                        applySslBundleParts({ cert: parsed.certPem, bundle: parsed.caBundlePem, all: parsed.allPem }, { privateKey: parsed.privateKeyPem, domain: 'ssl-paste-bundle' });
                        renderSslPasteSummary(parsed.summary);
                        showSSLMessage('Đã nhận diện Private Key, Certificate và CA Bundle.', 'success');
                    } else {
                        clearParsedSslBundleState();
                        renderSslPasteSummary([{ label: parsed.errors[0] || 'Chưa sẵn sàng', state: 'error' }]);
                        showSSLMessage(parsed.errors[0], 'error');
                    }
                }, 500);
            });
        }

        uploadArea.addEventListener('dragover', (e) => { e.preventDefault(); uploadArea.classList.add('dragover'); });
        uploadArea.addEventListener('dragleave', () => { uploadArea.classList.remove('dragover'); });
        uploadArea.addEventListener('drop', (e) => { e.preventDefault(); uploadArea.classList.remove('dragover'); if (e.dataTransfer.files.length > 0) handleFile(e.dataTransfer.files[0]); });
        fileInput.addEventListener('change', (e) => { if (e.target.files.length > 0) handleFile(e.target.files[0]); });

        if (folderUploadArea) {
            folderUploadArea.addEventListener('dragover', (e) => { e.preventDefault(); folderUploadArea.classList.add('dragover'); });
            folderUploadArea.addEventListener('dragleave', () => { folderUploadArea.classList.remove('dragover'); });
            folderUploadArea.addEventListener('drop', (e) => {
                e.preventDefault();
                folderUploadArea.classList.remove('dragover');
                const droppedFiles = Array.from(e.dataTransfer?.files || []);
                if (droppedFiles.length > 0) {
                    handleFolderFiles(droppedFiles);
                }
            });
        }
        if (folderInput) {
            folderInput.addEventListener('change', (e) => { if (e.target.files.length > 0) handleFolderFiles(e.target.files); });
        }

        const sslQuickBackdrop = document.getElementById('sslQuickBackdrop');
        if (sslQuickBackdrop) {
            sslQuickBackdrop.addEventListener('click', (e) => { if (e.target === sslQuickBackdrop) closeSslQuickPopup(); });
        }
        // 1 listener ủy quyền cho mọi nút .ssl-quick-item (kể cả render lại sau này)
        const sslQuickListEl = document.getElementById('sslQuickList');
        if (sslQuickListEl) {
            sslQuickListEl.addEventListener('click', (e) => {
                const btn = e.target && e.target.closest ? e.target.closest('.ssl-quick-item') : null;
                if (!btn || btn.disabled) return;
                const targetPath = btn.getAttribute('data-path') || '';
                const targetName = (btn.querySelector('.ssl-quick-item-name') || {}).textContent || '';
                sslQuickOpenItem(targetPath, targetName);
            });
        }
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const backdrop = document.getElementById('sslQuickBackdrop');
                if (backdrop && !backdrop.classList.contains('is-hidden')) closeSslQuickPopup();
            }
        });

        function showSSLMessage(msg, type) {
            if (sslMessageTimer) {
                clearTimeout(sslMessageTimer);
                sslMessageTimer = null;
            }
            if (!sslMessage) return;
            // msg có thể chứa tên file/lỗi từ server — luôn escape (P3-9).
            sslMessage.innerHTML = msg ? '<div class="message-' + type + '">' + escapeHtml(msg) + '</div>' : '';
            if (type !== 'info' && msg) {
                sslMessageTimer = setTimeout(() => {
                    sslMessage.innerHTML = '';
                }, 5000);
            }
        }

        // Giới hạn đọc file SSL phía client để khỏi treo tab với file quá lớn
        const SSL_MAX_ZIP_BYTES = 20 * 1024 * 1024;
        const SSL_MAX_FILES = 300;
        const SSL_MAX_TOTAL_BYTES = 30 * 1024 * 1024;

        async function handleFile(file) {
            if (!file.name.endsWith('.zip')) { showSSLMessage('Vui lòng chọn file ZIP!', 'error'); return; }
            if (file.size > SSL_MAX_ZIP_BYTES) {
                showSSLMessage(`File ZIP quá lớn (${(file.size / 1048576).toFixed(1)}MB, tối đa 20MB).`, 'error');
                return;
            }

            setSSLInputMode('zip');
            clearParsedSslBundleState();
            renderSslPasteSummary([]);
            document.getElementById('additionalResults').innerHTML = '';
            showSSLMessage('Đang xử lý file...', 'info');

            await ensureJszip();
            await ensureForge();
            if (!window.JSZip) { showSSLMessage('Không tải được thư viện đọc ZIP, vui lòng thử lại sau!', 'error'); return; }

            try {
                const zip = await JSZip.loadAsync(file);
                currentDomain = file.name.replace('.zip', '').toLowerCase();
                currentZipFilename = file.name;

                const files = {};
                let entryCount = 0;
                for (const [filename, fileObj] of Object.entries(zip.files)) {
                    if (fileObj.dir) continue;
                    entryCount += 1;
                    if (entryCount > SSL_MAX_FILES) {
                        showSSLMessage(`ZIP có quá ${SSL_MAX_FILES} file, hãy thu gọn trước khi upload.`, 'error');
                        return;
                    }
                    const content = await fileObj.async('string');
                    const basename = filename.split('/').pop().toLowerCase();
                    files[basename] = content;
                    currentOriginalFiles[basename] = content;
                }

                const bundleParts = processFullBundle(files);
                if (bundleParts && bundleParts.all) {
                    const privateKeyPem = detectPrivateKeyFromFiles(files);
                    applySslBundleParts(bundleParts, { domain: currentDomain, filename: file.name, privateKey: privateKeyPem });
                    renderSslPasteSummary([
                        { label: 'ZIP parsed', state: 'success' },
                        { label: 'Certificate bundle ready', state: 'success' }
                    ]);
                    sslResultArea.classList.add('show');
                    showSSLMessage('Xử lý thành công! Tìm thấy ' + (bundleParts.all.match(/BEGIN CERTIFICATE/g) || []).length + ' certificates.', 'success');
                } else {
                    clearParsedSslBundleState();
                    showSSLMessage('Không tìm thấy file certificate hợp lệ!', 'error');
                }
            } catch (error) {
                clearParsedSslBundleState();
                showSSLMessage('Lỗi khi xử lý file: ' + error.message, 'error');
            }
        }

        async function handleFolderFiles(fileList) {
            if (!fileList || fileList.length === 0) {
                showSSLMessage('Vui lòng chọn thư mục có file!', 'error');
                return;
            }

            setSSLInputMode('folder');
            clearParsedSslBundleState();
            renderSslPasteSummary([]);
            document.getElementById('additionalResults').innerHTML = '';
            showSSLMessage('Đang đọc thư mục...', 'info');

            await ensureForge();
            if (!window.forge) { showSSLMessage('Không tải được thư viện xử lý chứng chỉ, vui lòng thử lại sau!', 'error'); return; }

            try {
                const { files, originalFiles } = await readFilesFromFileList(fileList);
                currentDomain = 'folder-upload';
                currentZipFilename = '';
                currentOriginalFiles = originalFiles;

                const bundleParts = processFullBundle(files);
                if (bundleParts && bundleParts.all) {
                    const privateKeyPem = detectPrivateKeyFromFiles(files);
                    applySslBundleParts(bundleParts, { domain: currentDomain, filename: 'folder', privateKey: privateKeyPem });
                    renderSslPasteSummary([
                        { label: 'Folder scanned', state: 'success' },
                        { label: 'Certificate bundle ready', state: 'success' }
                    ]);
                    sslResultArea.classList.add('show');
                    showSSLMessage('Đã đọc thư mục thành công! Tìm thấy ' + (bundleParts.all.match(/BEGIN CERTIFICATE/g) || []).length + ' certificates.', 'success');
                } else {
                    clearParsedSslBundleState();
                    showSSLMessage('Không tìm thấy file certificate hợp lệ trong thư mục!', 'error');
                }
            } catch (error) {
                clearParsedSslBundleState();
                showSSLMessage('Lỗi khi đọc thư mục: ' + error.message, 'error');
            }
        }

        // ========== SSL Quick open (Hiển thị SSL) ==========
        let sslQuickKind = 'zip';
        let sslQuickItems = [];
        let sslQuickBaseDir = '';
        let sslQuickLoading = false;

        // S1 (01/12): cache kết quả kiểm tra "có file để chọn không" để ẩn nút
        // "Hiển thị SSL" khi thư mục mặc định trống/không tồn tại. Lỗi mạng
        // thì giữ nút (fail-open) để khỏi ẩn oan.
        let sslQuickAvailCache = { kind: '', hasItems: true, at: 0 };
        const SSL_QUICK_AVAIL_TTL_MS = 30000;

        function updateSslQuickFloat() {
            const floatEl = document.getElementById('sslQuickFloat');
            if (!floatEl) return;
            const sslTabActive = document.getElementById('tab-ssl') && document.getElementById('tab-ssl').classList.contains('active');
            const shouldShow = !!sslTabActive && (inputMode === 'zip' || inputMode === 'folder');
            floatEl.classList.toggle('is-hidden', !shouldShow);
            if (shouldShow) refreshSslQuickAvailability();
        }

        function applySslQuickAvailability() {
            const floatEl = document.getElementById('sslQuickFloat');
            if (!floatEl) return;
            const sslTabActive = document.getElementById('tab-ssl') && document.getElementById('tab-ssl').classList.contains('active');
            const baseShow = !!sslTabActive && (inputMode === 'zip' || inputMode === 'folder');
            floatEl.classList.toggle('is-hidden', !(baseShow && sslQuickAvailCache.hasItems));
        }

        async function refreshSslQuickAvailability() {
            const kind = inputMode === 'folder' ? 'folder' : 'zip';
            const now = Date.now();
            if (sslQuickAvailCache.kind === kind && now - sslQuickAvailCache.at < SSL_QUICK_AVAIL_TTL_MS) {
                applySslQuickAvailability();
                return;
            }
            try {
                const resp = await apiFetch('/api/ssl-quick-list?kind=' + encodeURIComponent(kind), { headers: { 'Accept': 'application/json' } });
                const data = await resp.json();
                sslQuickAvailCache = { kind: kind, hasItems: Array.isArray(data.items) && data.items.length > 0, at: Date.now() };
            } catch (e) {
                sslQuickAvailCache = { kind: kind, hasItems: true, at: Date.now() };
            }
            applySslQuickAvailability();
        }

        function openSslQuickPopupByMode() {
            openSslQuickPopup(inputMode === 'folder' ? 'folder' : 'zip');
        }

        function escapeSslQuickHtml(text) {
            const div = document.createElement('div');
            div.textContent = String(text == null ? '' : text);
            return div.innerHTML;
        }

        async function openSslQuickPopup(kind) {
            sslQuickKind = (kind === 'folder') ? 'folder' : 'zip';
            sslQuickItems = [];
            sslQuickBaseDir = '';
            const backdrop = document.getElementById('sslQuickBackdrop');
            const title = document.getElementById('sslQuickTitle');
            const subtitle = document.getElementById('sslQuickSubtitle');
            const search = document.getElementById('sslQuickSearch');
            const list = document.getElementById('sslQuickList');
            if (search) search.value = '';
            if (title) title.textContent = sslQuickKind === 'zip' ? 'Chọn file SSL trong Downloads' : 'Chọn thư mục SSL trong Desktop/ssl';
            if (subtitle) subtitle.textContent = 'Đang tải danh sách...';
            if (list) list.innerHTML = '<div class="ssl-quick-empty">Đang tải danh sách...</div>';
            if (backdrop) backdrop.classList.remove('is-hidden');
            document.body.classList.add('no-scroll');
            if (sslQuickKind === 'zip') setSSLInputMode('zip'); else setSSLInputMode('folder');
            setTimeout(() => { if (search) search.focus(); }, 0);
            await loadSslQuickList();
        }

        function closeSslQuickPopup() {
            const backdrop = document.getElementById('sslQuickBackdrop');
            if (backdrop) backdrop.classList.add('is-hidden');
            document.body.classList.remove('no-scroll');
        }

        // S1 (01/12): lối thoát khi thư mục mặc định không tồn tại — đóng popup
        // rồi mở picker có sẵn của tab (file ZIP ở chế độ zip, thư mục ở chế
        // độ folder) để user chọn file/thư mục khác trên máy mình.
        function sslQuickChooseOther() {
            closeSslQuickPopup();
            const picker = document.getElementById(sslQuickKind === 'folder' ? 'folderInput' : 'fileInput');
            if (picker) picker.click();
        }

        async function loadSslQuickList() {
            const subtitle = document.getElementById('sslQuickSubtitle');
            const list = document.getElementById('sslQuickList');
            sslQuickLoading = true;
            try {
                const resp = await apiFetch('/api/ssl-quick-list?kind=' + encodeURIComponent(sslQuickKind), { headers: { 'Accept': 'application/json' } });
                const data = await resp.json();
                sslQuickItems = Array.isArray(data.items) ? data.items : [];
                sslQuickBaseDir = data.base_dir || '';
                if (data.error) {
                    // S1 (01/12): thư mục mặc định không tồn tại thì popup cũ chỉ
                    // có 1 dòng đỏ, không lối thoát — thêm nút "Chọn thư mục khác"
                    // (mở picker có sẵn của tab: file ZIP / thư mục trên máy user).
                    const errText = apiErrorMessage(data);
                    let errHtml = '<div class="ssl-quick-error">' + escapeSslQuickHtml(errText) + '</div>';
                    if (errText.indexOf('không tồn tại') !== -1) {
                        errHtml += '<div class="ssl-quick-empty" style="margin-top:10px;">Thư mục mặc định chưa có trên máy này. Bạn vẫn có thể chọn file ZIP hoặc thư mục SSL khác ngay từ máy của mình.</div>'
                            + '<button type="button" class="btn btn-primary" style="margin-top:10px; width:100%;" onclick="sslQuickChooseOther()">Chọn thư mục khác</button>';
                    }
                    if (list) list.innerHTML = errHtml;
                    if (subtitle) subtitle.textContent = sslQuickBaseDir || '';
                    return;
                }
                renderSslQuickList();
            } catch (error) {
                if (list) list.innerHTML = '<div class="ssl-quick-error">Không tải được danh sách: ' + escapeSslQuickHtml(error.message || error) + '</div>';
            } finally {
                sslQuickLoading = false;
            }
        }

        function renderSslQuickList() {
            const search = document.getElementById('sslQuickSearch');
            const subtitle = document.getElementById('sslQuickSubtitle');
            const list = document.getElementById('sslQuickList');
            if (!list) return;
            const keyword = (search ? search.value : '').trim().toLowerCase();
            const filtered = sslQuickItems.filter(item => {
                if (!keyword) return true;
                return String(item.name || '').toLowerCase().includes(keyword);
            });
            if (subtitle) {
                const base = sslQuickBaseDir ? (' — ' + sslQuickBaseDir) : '';
                subtitle.textContent = (sslQuickKind === 'zip' ? ('Tìm thấy ' + filtered.length + ' file ZIP trong ~/Downloads') : ('Tìm thấy ' + filtered.length + ' thư mục trong ~/Desktop/ssl')) + base;
            }
            if (filtered.length === 0) {
                list.innerHTML = '<div class="ssl-quick-empty">' + (sslQuickItems.length === 0 ? 'Trống — chưa có dữ liệu.' : 'Không khớp từ khoá "' + escapeSslQuickHtml(search ? search.value : '') + '".') + '</div>';
                return;
            }
            // Chỉ render tối đa 150 mục để popup nhẹ; gõ từ khoá để lọc tiếp
            const RENDER_LIMIT = 150;
            const visible = filtered.slice(0, RENDER_LIMIT);
            list.innerHTML = visible.map(item => {
                const name = escapeSslQuickHtml(item.name);
                const meta = sslQuickKind === 'zip'
                    ? escapeSslQuickHtml([item.size_str, item.mtime_str].filter(Boolean).join(' • '))
                    : escapeSslQuickHtml([(item.file_count != null ? item.file_count + ' files' : ''), item.mtime_str].filter(Boolean).join(' • '));
                const safePath = escapeSslQuickHtml(item.path).replace(/'/g, '&#39;');
                return '<button type="button" class="ssl-quick-item" data-path="' + safePath + '">'
                    + '<span><span class="ssl-quick-item-name">' + name + '</span>'
                    + (meta ? '<div class="ssl-quick-item-meta">' + meta + '</div>' : '')
                    + '</span><span class="ssl-quick-item-go">Mở →</span></button>';
            }).join('') + (filtered.length > visible.length
                ? '<div class="ssl-quick-empty">Hiển thị ' + visible.length + '/' + filtered.length + ' — gõ thêm từ khoá để lọc.</div>' : '');
            // Click xử lý bằng 1 listener ủy quyền gắn sẵn trên #sslQuickList (không gắn từng nút)
        }

        async function sslQuickOpenItem(targetPath, targetName) {
            if (!targetPath || sslQuickLoading) return;
            sslQuickLoading = true;
            const list = document.getElementById('sslQuickList');
            if (list) list.querySelectorAll('.ssl-quick-item').forEach(btn => { btn.disabled = true; });
            try {
                if (sslQuickKind === 'zip') {
                    await sslQuickOpenZip(targetPath);
                } else {
                    await sslQuickOpenFolder(targetPath);
                }
                closeSslQuickPopup();
            } finally {
                sslQuickLoading = false;
                if (list) list.querySelectorAll('.ssl-quick-item').forEach(btn => { btn.disabled = false; });
            }
        }

        async function sslQuickOpenZip(targetPath) {
            setSSLInputMode('zip');
            clearParsedSslBundleState();
            renderSslPasteSummary([]);
            const additional = document.getElementById('additionalResults');
            if (additional) additional.innerHTML = '';
            showSSLMessage('Đang mở file ZIP từ ~/Downloads...', 'info');
            await ensureJszip();
            await ensureForge();
            if (!window.JSZip) { showSSLMessage('Không tải được thư viện đọc ZIP, vui lòng thử lại sau!', 'error'); return; }
            if (!window.forge) { showSSLMessage('Không tải được thư viện xử lý chứng chỉ, vui lòng thử lại sau!', 'error'); return; }
            const resp = await apiFetch('/api/ssl-quick-zip?path=' + encodeURIComponent(targetPath));
            if (!resp.ok) {
                let message = 'HTTP ' + resp.status;
                try { const errJson = await resp.json(); if (errJson && errJson.error) message = apiErrorMessage(errJson, message); } catch (e) {}
                clearParsedSslBundleState();
                showSSLMessage(message, 'error');
                return;
            }
            const blob = await resp.blob();
            const filename = String(targetPath.split('/').pop() || 'download.zip');
            const fileObj = new File([blob], filename, { type: 'application/zip' });
            await handleFile(fileObj);
        }

        async function sslQuickOpenFolder(targetPath) {
            setSSLInputMode('folder');
            clearParsedSslBundleState();
            renderSslPasteSummary([]);
            const additional = document.getElementById('additionalResults');
            if (additional) additional.innerHTML = '';
            showSSLMessage('Đang mở thư mục từ ~/Desktop/ssl...', 'info');
            await ensureForge();
            if (!window.forge) { showSSLMessage('Không tải được thư viện xử lý chứng chỉ, vui lòng thử lại sau!', 'error'); return; }
            const resp = await apiFetch('/api/ssl-quick-folder?path=' + encodeURIComponent(targetPath));
            const data = await resp.json();
            if (!resp.ok || data.error) {
                clearParsedSslBundleState();
                showSSLMessage(apiErrorMessage(data, 'HTTP ' + resp.status), 'error');
                return;
            }
            const serverFiles = data.files || {};
            const files = {};
            const originalFiles = {};
            Object.entries(serverFiles).forEach(([relPath, content]) => {
                const normalizedKey = String(relPath || '').replace(/\\/g, '/');
                if (!normalizedKey) return;
                files[normalizedKey.toLowerCase()] = content;
                originalFiles[normalizedKey.toLowerCase()] = content;
            });
            const folderName = String(targetPath.split('/').pop() || 'folder-upload');
            currentDomain = folderName.toLowerCase();
            currentZipFilename = '';
            currentOriginalFiles = originalFiles;
            const bundleParts = processFullBundle(files);
            if (bundleParts && bundleParts.all) {
                const privateKeyPem = detectPrivateKeyFromFiles(files);
                applySslBundleParts(bundleParts, { domain: currentDomain, filename: 'folder', privateKey: privateKeyPem });
                renderSslPasteSummary([
                    { label: 'Folder: ' + folderName, state: 'success' },
                    { label: 'Certificate bundle ready', state: 'success' }
                ]);
                sslResultArea.classList.add('show');
                showSSLMessage('Đã mở "' + folderName + '"! Tìm thấy ' + (bundleParts.all.match(/BEGIN CERTIFICATE/g) || []).length + ' certificates.', 'success');
            } else {
                clearParsedSslBundleState();
                showSSLMessage('Không tìm thấy file certificate hợp lệ trong thư mục!', 'error');
            }
        }

        function processFullBundle(files) {
            function normalizePemText(text) {
                return String(text || '')
                    .replace(/\r\n/g, '\n')
                    .replace(/\r/g, '\n')
                    .replace(/\n{3,}/g, '\n\n')
                    .trim();
            }

            const certFiles = [];
            for (const [filename, content] of Object.entries(files)) {
                if (typeof content === 'string' && content.includes('BEGIN CERTIFICATE')) {
                    certFiles.push([filename, content]);
                }
            }

            const certRegex = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
            const extracted = [];

            for (const [filename, content] of certFiles) {
                const matches = content.match(certRegex) || [];
                matches.forEach(pem => extracted.push({ pem: normalizePemText(pem), filename }));
            }


            // Parse + dedupe theo fingerprint DER để tránh trùng giữa .crt và .txt
            const parsedCerts = [];
            const seenFp = new Set();

            for (const item of extracted) {
                try {
                    const cert = forge.pki.certificateFromPem(item.pem);
                    const der = forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes();
                    const fp = forge.md.sha256.create().update(der).digest().toHex();
                    if (seenFp.has(fp)) continue;
                    seenFp.add(fp);

                    const subjectDN = cert.subject.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                    const issuerDN = cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                    const basicConstraints = (cert.extensions || []).find(ext => ext.name === 'basicConstraints');
                    const keyUsage = (cert.extensions || []).find(ext => ext.name === 'keyUsage');
                    const isCA = !!((basicConstraints && basicConstraints.cA) || (keyUsage && keyUsage.keyCertSign));
                    const isSelfSigned = subjectDN === issuerDN;
                    const subjectCN = cert.subject.getField('CN')?.value || '';

                    parsedCerts.push({
                        pem: item.pem,
                        filename: item.filename,
                        cert,
                        fp,
                        subjectDN,
                        issuerDN,
                        subjectCN,
                        isCA,
                        isSelfSigned,
                    });
                } catch (e) {
                    // Skip invalid certificate blocks
                }
            }

            if (parsedCerts.length === 0) return '';

            function normalizeHost(v) {
                return (v || '').toLowerCase().trim().replace(/^\*\./, '').replace(/^www\./, '').replace(/\.$/, '');
            }

            function wildcardMatches(pattern, host) {
                const p = (pattern || '').toLowerCase().trim();
                const h = (host || '').toLowerCase().trim();
                if (!p || !h) return false;
                if (p.startsWith('*.')) {
                    const suffix = p.slice(2);
                    return h === suffix || h.endsWith('.' + suffix);
                }
                return h === p;
            }

            function certNames(certObj) {
                const names = new Set();
                if (certObj.subjectCN) names.add(certObj.subjectCN.toLowerCase());
                const sanExt = (certObj.cert.extensions || []).find(ext => ext.name === 'subjectAltName');
                if (sanExt && Array.isArray(sanExt.altNames)) {
                    sanExt.altNames
                        .filter(alt => alt && alt.type === 2 && alt.value)
                        .forEach(alt => names.add(String(alt.value).toLowerCase()));
                }
                return Array.from(names);
            }

            const preferredHosts = new Set();
            if (currentDomain) {
                const base = normalizeHost(currentDomain.replace(/\.zip$/i, ''));
                if (base) {
                    preferredHosts.add(base);
                    preferredHosts.add('www.' + base);
                }
            }
            const preferredHostList = Array.from(preferredHosts);

            const issuerSet = new Set(parsedCerts.map(c => c.issuerDN));
            const subjectSet = new Set(parsedCerts.map(c => c.subjectDN));

            // Chọn leaf cert theo đặc tính chain thay vì regex CN theo hãng CA.
            const scored = parsedCerts.map(c => {
                let score = 0;
                if (!c.isCA) score += 6;
                if (!c.isSelfSigned) score += 4;
                if (!issuerSet.has(c.subjectDN)) score += 2; // không phát hành cert khác
                if (subjectSet.has(c.issuerDN) && c.subjectDN !== c.issuerDN) score += 1; // có parent trong tập cert

                const names = certNames(c);
                if (preferredHostList.length > 0) {
                    const hasPreferredName = preferredHostList.some(host => names.some(name => wildcardMatches(name, host) || wildcardMatches(host, name)));
                    if (hasPreferredName) score += 8;
                }

                const filenameHint = c.filename || '';
                if (/bundle|chain|root|ca|intermediate|trust/i.test(filenameHint)) score -= 2;
                if (/star|wildcard|domain|server|cert/i.test(filenameHint)) score += 1;

                // Ưu tiên cert có thời hạn kết thúc xa hơn nếu điểm tương đương
                let notAfterTs = 0;
                try {
                    notAfterTs = new Date(c.cert.validity.notAfter).getTime() || 0;
                } catch (e) {}

                return { certObj: c, score, notAfterTs };
            });

            scored.sort((a, b) => {
                if (b.score !== a.score) return b.score - a.score;
                return b.notAfterTs - a.notAfterTs;
            });

            let leaf = scored[0].certObj;

            // Chốt an toàn: nếu leaf bị CA, thử chọn cert non-CA tốt nhất
            if (leaf.isCA) {
                const nonCa = scored.find(x => !x.certObj.isCA && !x.certObj.isSelfSigned);
                if (nonCa) leaf = nonCa.certObj;
            }

            const bySubject = new Map();
            parsedCerts.forEach(c => {
                if (!bySubject.has(c.subjectDN)) bySubject.set(c.subjectDN, []);
                bySubject.get(c.subjectDN).push(c);
            });

            const chain = [leaf];
            const used = new Set([leaf.fp]);
            let current = leaf;

            while (current && current.issuerDN && current.subjectDN !== current.issuerDN) {
                const candidates = (bySubject.get(current.issuerDN) || []).filter(c => !used.has(c.fp));
                if (candidates.length === 0) break;

                candidates.sort((a, b) => {
                    if (a.isSelfSigned !== b.isSelfSigned) return a.isSelfSigned ? 1 : -1;
                    if (a.isCA !== b.isCA) return a.isCA ? -1 : 1;
                    return 0;
                });

                const issuerCert = candidates[0];
                chain.push(issuerCert);
                used.add(issuerCert.fp);
                current = issuerCert;
            }

            // Bổ sung CA còn thiếu (nếu có) để tránh mất chain khi file bundle chứa nhiều đoạn.
            const extraCAs = parsedCerts
                .filter(c => c.fp !== leaf.fp)
                .filter(c => c.isCA)
                .filter(c => !used.has(c.fp))
                .sort((a, b) => {
                    // ưu tiên intermediate trước root self-signed
                    if (a.isSelfSigned !== b.isSelfSigned) return a.isSelfSigned ? 1 : -1;
                    return a.subjectDN.localeCompare(b.subjectDN);
                });

            const finalList = [...chain, ...extraCAs];


            const bundle = normalizePemText(finalList.map(c => c.pem).join('\n'));
            const certPem = normalizePemText(leaf.pem);
            const caBundlePem = normalizePemText(finalList.slice(1).map(c => c.pem).join('\n'));

            return {
                all: bundle,
                cert: certPem,
                bundle: caBundlePem,
            };
        }

        function removeDuplicateCerts(bundle) {
            const certRegex = /(-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----)/g;
            const certificates = bundle.match(certRegex) || [];
            const parsedCerts = [];
            
            certificates.forEach(cert => {
                try {
                    const parsed = forge.pki.certificateFromPem(cert);
                    parsedCerts.push({ pem: cert.trim(), cert: parsed, subject: parsed.subject.getField('CN')?.value || 'Unknown', issuer: parsed.issuer.getField('CN')?.value || 'Unknown' });
                } catch (e) {}
            });
            
            const uniqueCerts = [];
            const seen = new Set();
            parsedCerts.forEach(item => { if (!seen.has(item.pem)) { seen.add(item.pem); uniqueCerts.push(item); } });
            
            return sortCertificateChain(uniqueCerts).map(item => item.pem).join('\n');
        }

        function sortCertificateChain(certObjects) {
            if (certObjects.length <= 1) return certObjects;
            
            let leafCert = null;
            const remaining = [];
            
            for (const certObj of certObjects) {
                const subjectDN = certObj.cert.subject.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                const issuerDN = certObj.cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                const isSelfSigned = subjectDN === issuerDN;
                
                if (!isSelfSigned && !leafCert) {
                    const isLeaf = !certObjects.some(other => {
                        const otherIssuerDN = other.cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                        return otherIssuerDN === subjectDN;
                    });
                    if (isLeaf) leafCert = certObj; else remaining.push(certObj);
                } else {
                    remaining.push(certObj);
                }
            }
            
            if (!leafCert && certObjects.length > 0) {
                leafCert = certObjects.find(c => { const s = c.cert.subject.attributes.map(a => `${a.shortName}=${a.value}`).join(','); const i = c.cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(','); return s !== i; }) || certObjects[0];
                const leafIndex = certObjects.indexOf(leafCert);
                remaining.push(...certObjects.filter((_, idx) => idx !== leafIndex));
            }
            
            const chain = [leafCert];
            let current = leafCert;
            
            while (remaining.length > 0 && current) {
                const currentIssuerDN = current.cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                const issuerIndex = remaining.findIndex(certObj => certObj.cert.subject.attributes.map(a => `${a.shortName}=${a.value}`).join(',') === currentIssuerDN);
                if (issuerIndex !== -1) { const issuerCert = remaining.splice(issuerIndex, 1)[0]; chain.push(issuerCert); current = issuerCert; } else break;
            }
            if (remaining.length > 0) chain.push(...remaining);
            return chain;
        }

        function copyTextToClipboard(text, successMessage) {
            const value = String(text || '')
                .replace(/\r\n/g, '\n')
                .replace(/\r/g, '\n')
                .trim();
            if (!value) {
                showSSLMessage('Không có dữ liệu để copy!', 'error');
                return;
            }
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(value).then(() => {
                    showSSLMessage(successMessage || 'Đã copy vào clipboard!', 'success');
                }).catch(() => {
                    showSSLMessage('Không thể copy dữ liệu!', 'error');
                });
                return;
            }

            const textarea = document.createElement('textarea');
            textarea.value = value;
            textarea.style.position = 'fixed';
            textarea.style.left = '-9999px';
            document.body.appendChild(textarea);
            textarea.select();
            try {
                document.execCommand('copy');
                showSSLMessage(successMessage || 'Đã copy vào clipboard!', 'success');
            } catch (err) {
                showSSLMessage('Không thể copy dữ liệu!', 'error');
            } finally {
                document.body.removeChild(textarea);
            }
        }

        function copySslBundlePart(part) {
            const parts = window.sslBundleParts || { cert: '', bundle: '', all: '' };
            if (part === 'cert') {
                copyTextToClipboard(parts.cert, 'Đã copy Certificate!');
            } else if (part === 'bundle') {
                copyTextToClipboard(parts.bundle, 'Đã copy CA Bundle!');
            } else {
                copyTextToClipboard(parts.all, 'Đã copy Cert + CA Bundle!');
            }
        }

        function downloadBundle() {
            const blob = new Blob([currentBundle], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = currentDomain + '_bundle.crt';
            document.body.appendChild(a); a.click(); document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }

        async function verifyKeyAndCert(privateKeyPem, certBundle) {
            await ensureForge();
            try {
                const privateKey = forge.pki.privateKeyFromPem(privateKeyPem);
                const certMatches = certBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
                if (!certMatches || certMatches.length === 0) throw new Error('No certificate found');
                
                let domainCert = null;
                for (const certPem of certMatches) {
                    const cert = forge.pki.certificateFromPem(certPem);
                    const subjectDN = cert.subject.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                    const issuerDN = cert.issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',');
                    if (subjectDN !== issuerDN) {
                        const isLeaf = !certMatches.some(otherPem => {
                            if (otherPem === certPem) return false;
                            try { return forge.pki.certificateFromPem(otherPem).issuer.attributes.map(a => `${a.shortName}=${a.value}`).join(',') === subjectDN; } catch (e) { return false; }
                        });
                        if (isLeaf) { domainCert = cert; break; }
                    }
                }
                if (!domainCert) domainCert = forge.pki.certificateFromPem(certMatches[0]);
                
                const certPublicKeyPem = forge.pki.publicKeyToPem(domainCert.publicKey);
                const privateKeyPublicKeyPem = forge.pki.publicKeyToPem(forge.pki.setRsaPublicKey(privateKey.n, privateKey.e));
                return certPublicKeyPem === privateKeyPublicKeyPem;
            } catch (error) {
                showSSLMessage('Lỗi khi kiểm tra key: ' + error.message, 'error');
                return false;
            }
        }

        async function generatePemAndPfx() {
            const privateKey = privateKeyInput.value.trim();
            if (!privateKey || !currentBundle) { showSSLMessage('Vui lòng nhập private key!', 'error'); return; }
            await ensureForge();
            await ensureJszip();
            if (!window.forge || !window.JSZip) { showSSLMessage('Không tải được thư viện xử lý, vui lòng thử lại sau!', 'error'); return; }

            showSSLMessage('Đang kiểm tra private key...', 'info');
            generateBtn.disabled = true;

            try {
                const isMatch = await verifyKeyAndCert(privateKey, currentBundle);
                if (!isMatch) { showSSLMessage('Private key KHÔNG KHỚP với certificate!', 'error'); generateBtn.disabled = false; return; }
                
                showSSLMessage('Key khớp! Đang tạo files...', 'success');
                await new Promise(r => setTimeout(r, 300));

                const pemContent = currentBundle + '\n' + privateKey;
                // Mật khẩu PFX mặc định 123456 (user yêu cầu 30/11: tab Bundle giữ nguyên như cũ).
                const pfxPassword = '123456';
                const pfxBuffer = await createPFX(privateKey, currentBundle, pfxPassword);
                
                const zip = new JSZip();
                const domainName = currentDomain.replace(/\.zip$/i, '');
                const originalFolder = zip.folder('original');
                for (const [filename, content] of Object.entries(currentOriginalFiles)) originalFolder.file(filename, content);
                
                zip.file('private.key', privateKey);
                zip.file(domainName + '.pem', pemContent);
                zip.file(domainName + '.crt', currentBundle);
                zip.file(domainName + '.pfx', pfxBuffer);
                
                const zipBlob = await zip.generateAsync({type: 'blob'});
                displayResults(pemContent, pfxBuffer, zipBlob, domainName + '-package.zip', pfxPassword);
                showSSLMessage('Hoàn thành! Đã tạo PEM, PFX và ZIP.', 'success');
            } catch (error) {
                showSSLMessage('Lỗi: ' + error.message, 'error');
            } finally {
                generateBtn.disabled = false;
            }
        }

        async function createPFX(privateKey, certBundle, password) {
            await ensureForge();
            const privateKeyPem = forge.pki.privateKeyFromPem(privateKey);
            const certs = [];
            const certMatches = certBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
            certMatches.forEach(certPem => { try { certs.push(forge.pki.certificateFromPem(certPem)); } catch (e) {} });
            
            const p12Asn1 = forge.pkcs12.toPkcs12Asn1(privateKeyPem, certs, password, {algorithm: '3des'});
            const p12Der = forge.asn1.toDer(p12Asn1).getBytes();
            const uint8Array = new Uint8Array(p12Der.length);
            for (let i = 0; i < p12Der.length; i++) uint8Array[i] = p12Der.charCodeAt(i);
            return uint8Array;
        }

        function displayResults(pemContent, pfxBuffer, zipBlob, zipFilename, pfxPassword) {
            const pfxPass = pfxPassword || '123456';
            const certMatches = currentBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || [];
            const domainCert = certMatches[0] || '';
            const caBundle = certMatches.slice(1).join('\n') || '';
            const privateKeyText = privateKeyInput.value.trim();

            const copyFormat = `SSL xác thực thành công. Kỹ thuật xin phép gửi Quý khách thông tin Cert:\nPrivate key:\n\n${privateKeyText}\n\nCert:\n\n${domainCert}\n\nCA bundle:\n\n${caBundle}`;

            window.sslFiles = { pem: pemContent, pfx: pfxBuffer, zip: zipBlob, zipName: zipFilename, copy: copyFormat };
            // Dựng khung tĩnh, gán nội dung PEM qua .value để tránh vỡ layout/XSS
            // (PEM có thể chứa </textarea> hoặc dấu nháy làm hỏng template cũ)
            document.getElementById('additionalResults').innerHTML = `
                <div class="result-box" style="background: #fef3c7;">
                    <h3>Thông tin Cert (Copy)<div class="btn-group"><button class="btn btn-success" onclick="copySslCopyFormat()">Copy</button></div></h3>
                    <textarea readonly style="min-height: 180px;" id="sslCopyFormatArea"></textarea>
                </div>
                <div class="result-box">
                    <h3>PEM File<div class="btn-group"><button class="btn btn-info" onclick="downloadFile('pem')">Download</button></div></h3>
                    <textarea readonly style="min-height: 100px;" id="sslPemPreviewArea"></textarea>
                </div>
                <div class="result-box">
                    <h3>PFX File (Password: ${escapeHtml(pfxPass)})<div class="btn-group"><button class="btn btn-info" onclick="downloadFile('pfx')">Download</button></div></h3>
                    <p style="color: #64748b;">Mật khẩu PFX: <strong>${escapeHtml(pfxPass)}</strong> (mật khẩu mặc định).</p>
                </div>
                <div class="result-box" style="background: #dcfce7;">
                    <h3>Complete Package<div class="btn-group"><button class="btn btn-success" onclick="downloadFile('zip')">Download ZIP</button></div></h3>
                    <p style="color: #64748b;">Chứa: private.key, .pem, .crt, .pfx</p>
                </div>`;
            document.getElementById('sslCopyFormatArea').value = copyFormat;
            document.getElementById('sslPemPreviewArea').value = pemContent.substring(0, 400) + '...';
        }

        function copySslCopyFormat() {
            copyTextToClipboard(window.sslFiles && window.sslFiles.copy, 'Copied!');
        }

        function downloadFile(type) {
            if (!window.sslFiles) return;
            const domainName = currentDomain.replace(/\.zip$/i, '');
            let blob, filename;
            
            if (type === 'pem') { blob = new Blob([window.sslFiles.pem], {type: 'text/plain'}); filename = domainName + '.pem'; }
            else if (type === 'pfx') { blob = new Blob([window.sslFiles.pfx], {type: 'application/x-pkcs12'}); filename = domainName + '.pfx'; }
            else if (type === 'zip') { blob = window.sslFiles.zip; filename = window.sslFiles.zipName; }
            
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = filename;
            document.body.appendChild(a); a.click(); document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }
        
        // ========== SSL Decoder Functions ==========
        function setSSLDecoderMode(mode) {
            const target = mode || 'match';
            const panelMap = {
                match: 'decoderPanelMatch',
                cert: 'decoderPanelCert',
                csr: 'decoderPanelCsr'
            };
            const buttonMap = {
                match: 'ssldecoderBtnMatch',
                cert: 'ssldecoderBtnCert',
                csr: 'ssldecoderBtnCsr'
            };

            Object.entries(panelMap).forEach(([key, id]) => {
                const panel = document.getElementById(id);
                if (panel) panel.classList.toggle('active', key === target);
            });
            Object.entries(buttonMap).forEach(([key, id]) => {
                const btn = document.getElementById(id);
                if (btn) btn.classList.toggle('active', key === target);
            });
        }

        const sslDecoderDebounceTimers = {
            match: null,
            cert: null,
            csr: null,
        };

        function debounceSSLDecoder(key, fn, delay = 1000) {
            if (sslDecoderDebounceTimers[key]) clearTimeout(sslDecoderDebounceTimers[key]);
            sslDecoderDebounceTimers[key] = setTimeout(fn, delay);
        }

        function setupSSLDecoderAutoRun() {
            const matchCertInput = document.getElementById('matchCertInput');
            const matchKeyInput = document.getElementById('matchKeyInput');
            const decodeCertInput = document.getElementById('decodeCertInput');
            const decodeCSRInput = document.getElementById('decodeCSRInput');
            const matchResult = document.getElementById('matchResult');
            const certResult = document.getElementById('certDecodeResult');
            const csrResult = document.getElementById('csrDecodeResult');

            if (matchCertInput && matchKeyInput && matchResult) {
                const triggerMatch = () => {
                    const certVal = matchCertInput.value.trim();
                    const keyVal = matchKeyInput.value.trim();
                    if (!certVal && !keyVal) {
                        matchResult.className = 'match-result pending';
                        matchResult.innerHTML = 'Nhập Certificate và Private Key để kiểm tra';
                        return;
                    }
                    if (!certVal || !keyVal) {
                        matchResult.className = 'match-result pending';
                        matchResult.innerHTML = 'Vui lòng nhập cả Certificate và Private Key';
                        return;
                    }
                    checkCertKeyMatch();
                };

                matchCertInput.addEventListener('input', () => debounceSSLDecoder('match', triggerMatch));
                matchKeyInput.addEventListener('input', () => debounceSSLDecoder('match', triggerMatch));
            }

            if (decodeCertInput && certResult) {
                decodeCertInput.addEventListener('input', () => {
                    debounceSSLDecoder('cert', () => {
                        const certVal = decodeCertInput.value.trim();
                        if (!certVal) {
                            certResult.innerHTML = '';
                            return;
                        }
                        decodeCertificate();
                    });
                });
            }

            if (decodeCSRInput && csrResult) {
                decodeCSRInput.addEventListener('input', () => {
                    debounceSSLDecoder('csr', () => {
                        const csrVal = decodeCSRInput.value.trim();
                        if (!csrVal) {
                            csrResult.innerHTML = '';
                            return;
                        }
                        decodeCSR();
                    });
                });
            }
        }

        async function checkCertKeyMatch() {
            await ensureForge();
            const certPem = document.getElementById('matchCertInput').value.trim();
            const keyPem = document.getElementById('matchKeyInput').value.trim();
            const resultDiv = document.getElementById('matchResult');
            
            if (!certPem || !keyPem) {
                resultDiv.className = 'match-result pending';
                resultDiv.innerHTML = 'Vui lòng nhập cả Certificate và Private Key';
                return;
            }

            // L2 (01/12/2026): thư viện thiếu thì chưa hề so sánh — báo
            // pending + rõ nguyên nhân, KHÔNG dùng class no-match (trông
            // như cert/key không khớp trong khi chưa so sánh gì).
            if (!window.forge) {
                resultDiv.className = 'match-result pending';
                resultDiv.innerHTML = 'Không tải được thư viện xử lý chứng chỉ, chưa thể so sánh. Kiểm tra mạng rồi thử lại.';
                return;
            }

            try {
                // Parse certificate
                const cert = forge.pki.certificateFromPem(certPem);
                const certPublicKey = cert.publicKey;
                
                // Parse private key (support both RSA PRIVATE KEY and PRIVATE KEY)
                let privateKey;
                try {
                    privateKey = forge.pki.privateKeyFromPem(keyPem);
                } catch (e) {
                    resultDiv.className = 'match-result no-match';
                    resultDiv.innerHTML = 'Không thể parse Private Key. Kiểm tra định dạng PEM.';
                    return;
                }
                
                // Get public key from private key
                const privateKeyPublicKey = forge.pki.setRsaPublicKey(privateKey.n, privateKey.e);
                
                // Compare modulus (n)
                const certModulus = certPublicKey.n.toString(16);
                const keyModulus = privateKeyPublicKey.n.toString(16);
                
                if (certModulus === keyModulus) {
                    resultDiv.className = 'match-result match';
                    resultDiv.innerHTML = 'MATCH! Certificate và Private Key KHỚP nhau.';
                } else {
                    resultDiv.className = 'match-result no-match';
                    resultDiv.innerHTML = 'KHÔNG KHỚP! Certificate và Private Key không cùng cặp.';
                }
            } catch (e) {
                // L2: thư viện thiếu / cert ECDSA (forge không đọc được khóa
                // EC) đều là "chưa hề so sánh" — không báo no-match.
                if (!window.forge) {
                    resultDiv.className = 'match-result pending';
                    resultDiv.innerHTML = 'Không tải được thư viện xử lý chứng chỉ, chưa thể so sánh. Kiểm tra mạng rồi thử lại.';
                    return;
                }
                if (/OID is not RSA/i.test(String(e.message || e))) {
                    resultDiv.className = 'match-result pending';
                    resultDiv.innerHTML = 'Chứng chỉ dùng khóa ECDSA, Match Checker hiện chỉ hỗ trợ khóa RSA.';
                    return;
                }
                resultDiv.className = 'match-result no-match';
                resultDiv.innerHTML = 'Lỗi: ' + escapeHtml(e.message);
            }
        }
        
        // N1 (01/12/2026): render chung cho cả 2 đường decode (API server
        // đọc được ECDSA + forge client fallback). Caller truyền giá trị
        // THÔ, mọi giá trị escape ở đây trước khi nối vào HTML.
        function renderCertDecodeResult(d) {
            const subject = {};
            const issuer = {};
            for (const k of Object.keys(d.subject || {})) subject[k] = escapeHtml(String(d.subject[k]));
            for (const k of Object.keys(d.issuer || {})) issuer[k] = escapeHtml(String(d.issuer[k]));
            const sans = (d.sans || []).map(v => escapeHtml(String(v)));
            const daysRemaining = d.daysRemaining;
            let daysClass = 'success';
            if (daysRemaining < 0) daysClass = 'error';
            else if (daysRemaining < 30) daysClass = 'warning';
            return `
                    <div class="decode-info-grid">
                        <div class="decode-info-item full">
                            <div class="label">Common Name (CN)</div>
                            <div class="value">${subject.CN || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Organization (O)</div>
                            <div class="value">${subject.O || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Country (C)</div>
                            <div class="value">${subject.C || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Valid From</div>
                            <div class="value">${escapeHtml(String(d.notBefore))}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Valid To</div>
                            <div class="value">${escapeHtml(String(d.notAfter))}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Days Remaining</div>
                            <div class="value ${daysClass}">${daysRemaining} days ${daysRemaining < 0 ? '(EXPIRED!)' : ''}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Key Type</div>
                            <div class="value">${escapeHtml(String(d.keyInfo || 'Unknown'))}</div>
                        </div>
                        <div class="decode-info-item full">
                            <div class="label">Issuer</div>
                            <div class="value">${issuer.CN || ''} ${issuer.O ? '(' + issuer.O + ')' : ''}</div>
                        </div>
                        <div class="decode-info-item full">
                            <div class="label">Subject Alternative Names (SAN)</div>
                            <div class="value mono">${sans.length > 0 ? sans.join(', ') : 'N/A'}</div>
                        </div>
                        <div class="decode-info-item full">
                            <div class="label">Serial Number</div>
                            <div class="value mono">${escapeHtml(String(d.serialNumber || ''))}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Signature Algorithm</div>
                            <div class="value">${escapeHtml(String(d.sigAlgName || ''))}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Version</div>
                            <div class="value">V${d.version}</div>
                        </div>
                    </div>
                `;
        }

        async function decodeCertificate() {
            const certPem = document.getElementById('decodeCertInput').value.trim();
            const resultDiv = document.getElementById('certDecodeResult');

            if (!certPem) {
                resultDiv.innerHTML = '<div class="message message-error">Vui lòng nhập Certificate PEM</div>';
                return;
            }

            // N1 (01/12/2026): decode phía server trước — Python
            // cryptography đọc được ECDSA/Ed25519, forge 0.10.0 thì không
            // (lỗi "OID is not RSA"). Chỉ fallback sang forge khi server
            // không với tới được (mất mạng / server lỗi).
            try {
                const resp = await apiFetch('/api/decode-cert', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ pem: certPem })
                }, false);
                if (resp.ok) {
                    const data = await resp.json();
                    if (data && !data.error) {
                        resultDiv.innerHTML = renderCertDecodeResult({
                            subject: data.subject || {},
                            issuer: data.issuer || {},
                            sans: data.sans || [],
                            daysRemaining: data.days_remaining,
                            notBefore: data.not_before,
                            notAfter: data.not_after,
                            serialNumber: data.serial || '',
                            sigAlgName: data.signature_algorithm || '',
                            keyInfo: data.key_type || 'Unknown',
                            version: data.version
                        });
                        return;
                    }
                }
            } catch (e) {
                // Rớt xuống fallback forge bên dưới.
            }

            // Fallback client-side (forge) khi server không với tới được.
            await ensureForge();
            // L2 (01/12/2026): thư viện thiếu thì báo rõ là thiếu thư viện,
            // không báo thành lỗi parse cert.
            if (!window.forge) {
                resultDiv.innerHTML = '<div class="message message-error">Không tải được thư viện xử lý chứng chỉ, kiểm tra mạng rồi thử lại.</div>';
                return;
            }

            try {
                const cert = forge.pki.certificateFromPem(certPem);

                // Extract subject info
                const subject = cert.subject.attributes.reduce((obj, attr) => {
                    obj[attr.shortName || attr.name] = attr.value;
                    return obj;
                }, {});

                // Extract issuer info
                const issuer = cert.issuer.attributes.reduce((obj, attr) => {
                    obj[attr.shortName || attr.name] = attr.value;
                    return obj;
                }, {});

                // Get SAN (Subject Alternative Names)
                let sans = [];
                const sanExt = cert.extensions.find(ext => ext.name === 'subjectAltName');
                if (sanExt && sanExt.altNames) {
                    sans = sanExt.altNames.filter(n => n.type === 2).map(n => n.value);
                }

                // Calculate days remaining
                const now = new Date();
                const notAfter = cert.validity.notAfter;
                const daysRemaining = Math.floor((notAfter - now) / (1000 * 60 * 60 * 24));

                // Serial number
                const serialNumber = cert.serialNumber.match(/.{2}/g).join(':').toUpperCase();

                // Signature algorithm
                const sigAlg = cert.signatureOid;
                const sigAlgName = {
                    '1.2.840.113549.1.1.11': 'SHA256withRSA',
                    '1.2.840.113549.1.1.12': 'SHA384withRSA',
                    '1.2.840.113549.1.1.13': 'SHA512withRSA',
                    '1.2.840.113549.1.1.5': 'SHA1withRSA',
                    '1.2.840.10045.4.3.2': 'ECDSA-SHA256',
                    '1.2.840.10045.4.3.3': 'ECDSA-SHA384'
                }[sigAlg] || String(sigAlg ?? '');

                // Key info
                let keyInfo = 'Unknown';
                if (cert.publicKey.n) {
                    const keyBits = cert.publicKey.n.bitLength();
                    keyInfo = `RSA ${keyBits} bits`;
                } else if (cert.publicKey.curve) {
                    keyInfo = `ECDSA ${cert.publicKey.curve}`;
                }

                resultDiv.innerHTML = renderCertDecodeResult({
                    subject,
                    issuer,
                    sans,
                    daysRemaining,
                    notBefore: cert.validity.notBefore.toISOString().split('T')[0],
                    notAfter: cert.validity.notAfter.toISOString().split('T')[0],
                    serialNumber,
                    sigAlgName,
                    keyInfo,
                    version: cert.version + 1
                });
            } catch (e) {
                const msg = String(e.message || e);
                // N1: forge không đọc được khóa EC — báo rõ bằng tiếng Việt
                // thay vì lỗi tiếng Anh thô của thư viện.
                if (/OID is not RSA/i.test(msg)) {
                    resultDiv.innerHTML = '<div class="message message-error">Chứng chỉ dùng khóa ECDSA, thư viện trình duyệt không đọc được. Kiểm tra mạng rồi thử lại để decode phía server.</div>';
                } else {
                    resultDiv.innerHTML = `<div class="message message-error">Lỗi parse Certificate: ${escapeHtml(msg)}</div>`;
                }
            }
        }
        
        async function decodeCSR() {
            await ensureForge();
            const csrPem = document.getElementById('decodeCSRInput').value.trim();
            const resultDiv = document.getElementById('csrDecodeResult');
            
            if (!csrPem) {
                resultDiv.innerHTML = '<div class="message message-error">Vui lòng nhập CSR PEM</div>';
                return;
            }
            
            try {
                const csr = forge.pki.certificationRequestFromPem(csrPem);
                
                // Extract subject info
                const subject = csr.subject.attributes.reduce((obj, attr) => {
                    obj[attr.shortName || attr.name] = attr.value;
                    return obj;
                }, {});
                // Escape giá trị parse từ CSR trước khi nối vào HTML
                for (const key of Object.keys(subject)) subject[key] = escapeHtml(subject[key]);
                
                // Key info
                let keyInfo = 'Unknown';
                if (csr.publicKey.n) {
                    const keyBits = csr.publicKey.n.bitLength();
                    keyInfo = `RSA ${keyBits} bits`;
                } else if (csr.publicKey.curve) {
                    keyInfo = escapeHtml(`ECDSA ${csr.publicKey.curve}`);
                }
                
                // Get SAN from extensions (if present)
                let sans = [];
                if (csr.attributes) {
                    const extReq = csr.attributes.find(attr => attr.name === 'extensionRequest');
                    if (extReq && extReq.extensions) {
                        const sanExt = extReq.extensions.find(ext => ext.name === 'subjectAltName');
                        if (sanExt && sanExt.altNames) {
                            sans = sanExt.altNames.filter(n => n.type === 2).map(n => escapeHtml(n.value));
                        }
                    }
                }
                
                // Signature algorithm
                const sigAlg = csr.signatureOid || csr.siginfo?.algorithmOid || 'Unknown';
                const sigAlgName = {
                    '1.2.840.113549.1.1.11': 'SHA256withRSA',
                    '1.2.840.113549.1.1.12': 'SHA384withRSA',
                    '1.2.840.113549.1.1.13': 'SHA512withRSA',
                    '1.2.840.113549.1.1.5': 'SHA1withRSA',
                    '1.2.840.10045.4.3.2': 'ECDSA-SHA256'
                }[sigAlg] || escapeHtml(String(sigAlg ?? ''));
                
                resultDiv.innerHTML = `
                    <div class="decode-info-grid">
                        <div class="decode-info-item full">
                            <div class="label">Common Name (CN)</div>
                            <div class="value">${subject.CN || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Organization (O)</div>
                            <div class="value">${subject.O || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Organizational Unit (OU)</div>
                            <div class="value">${subject.OU || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Country (C)</div>
                            <div class="value">${subject.C || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">State/Province (ST)</div>
                            <div class="value">${subject.ST || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Locality (L)</div>
                            <div class="value">${subject.L || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Email</div>
                            <div class="value">${subject.E || subject.emailAddress || 'N/A'}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Key Type</div>
                            <div class="value">${keyInfo}</div>
                        </div>
                        <div class="decode-info-item">
                            <div class="label">Signature Algorithm</div>
                            <div class="value">${sigAlgName}</div>
                        </div>
                        <div class="decode-info-item full">
                            <div class="label">Subject Alternative Names (SAN)</div>
                            <div class="value mono">${sans.length > 0 ? sans.join(', ') : 'N/A (không có trong CSR)'}</div>
                        </div>
                    </div>
                `;
            } catch (e) {
                resultDiv.innerHTML = `<div class="message message-error">Lỗi parse CSR: ${escapeHtml(e.message || e)}</div>`;
            }
        }

        // ========== Free SSL (ACME Providers) ==========
        // ========== Free SSL (ACME Providers) ==========

        // Safe fetch helper — trả về {ok, data, errorText}
        async function freeSslFetch(url, body = null, method = 'POST', silent = false, allowPrompt = true) {
            const reqSummary = method + ' ' + url + (body && body.domain ? ` (domain: ${body.domain})` : '') + (body && body.session_id ? ` (sid: ${body.session_id.slice(0, 8)}...)` : '');
            if (!silent && typeof window.freeSslAppendTerminal === 'function') {
                window.freeSslAppendTerminal(`[REQ] ${reqSummary}`, 'req');
            }
            let resp;
            try {
                const options = { method, headers: {} };
                if (body !== null && method !== 'GET') {
                    options.headers['Content-Type'] = 'application/json';
                    options.body = JSON.stringify(body);
                }
                resp = await apiFetch(url, options, allowPrompt && !silent);
            } catch (networkErr) {
                // 13/12/2026: AbortController (xem apiFetch: 30s, riêng
                // finalize 120s) -> báo timeout rõ ràng thay vì "không
                // kết nối được".
                const errMsg = (networkErr && networkErr.name === 'AbortError')
                    ? 'Yêu cầu quá thời gian chờ chưa phản hồi (timeout). Server có thể đang bận — thử lại sau.'
                    : 'Không kết nối được tới server. Hãy đảm bảo server đang chạy. (' + networkErr.message + ')';
                if (typeof freeSslAppendTerminal === 'function') {
                    freeSslAppendTerminal(`[ERR] ${method} ${url} -> Network Failure: ${networkErr.message}`, 'error');
                }
                return { ok: false, data: null, status: 0, errorText: errMsg, retryAfter: 0 };
            }
            const status = resp.status || 0;
            // 13/12/2026: server trả 429 kèm header Retry-After (60s) khi
            // vượt bucket sensitive 10/phút — lấy về để UI báo rõ và tự
            // chặn thao tác trong lúc bị giới hạn thay vì dội thêm.
            const retryAfterHeader = (resp.headers && resp.headers.get) ? resp.headers.get('Retry-After') : null;
            const retryAfter = status === 429 ? (parseInt(retryAfterHeader || '60', 10) || 60) : 0;
            if (status === 429 && !silent) {
                freeSslRateLimitedUntil = Date.now() + retryAfter * 1000;
            }
            const text = await resp.text();
            if (!text || !text.trim().startsWith('{')) {
                const hint = !resp.ok
                    ? `Server trả về HTTP ${resp.status}. Hãy restart server Flask rồi thử lại.`
                    : 'Server trả về nội dung không hợp lệ. Hãy restart server Flask.';
                if (typeof freeSslAppendTerminal === 'function') {
                    freeSslAppendTerminal(`[ERR] ${method} ${url} -> HTTP ${status} (Non-JSON response)`, 'error');
                }
                return { ok: false, data: null, status, errorText: hint };
            }
            let data;
            try { data = JSON.parse(text); } catch (e) {
                if (typeof freeSslAppendTerminal === 'function') {
                    freeSslAppendTerminal(`[ERR] ${method} ${url} -> JSON parse error: ${e.message}`, 'error');
                }
                return { ok: false, data: null, status, errorText: 'JSON parse error: ' + e.message };
            }
            if (!resp.ok || data.error) {
                const errText = apiErrorMessage(data, `HTTP ${resp.status}`);
                if (typeof freeSslAppendTerminal === 'function') {
                    freeSslAppendTerminal(`[ERR] ${method} ${url} -> HTTP ${status}: ${errText}`, 'error');
                }
                return { ok: false, data, status, errorText: errText, retryAfter };
            }
            if (!silent && typeof window.freeSslAppendTerminal === 'function') {
                window.freeSslAppendTerminal(`[RES] ${method} ${url} -> HTTP ${status} OK`, 'req');
            }
            return { ok: true, data, status, errorText: null };
        }

        let freeSslSessionId = null;
        let freeSslStorageId = null;
        let freeSslSans = [];
        let freeSslChallengeType = 'dns-01';
        let freeSslProvider = 'letsencrypt';
        let freeSslResultData = null;
        let freeSslStatus = 'pending';
        let freeSslRenderedStatus = 'pending';
        let freeSslStatusMonitorTimer = null;
        // 13/12/2026: các dòng log server đã vẽ vào terminal (theo khóa
        // time|run_id|level|message) — thay con trỏ index cũ vì server
        // cắt log còn 80 dòng (sliding window) làm index lệch, dòng mới
        // sau đó không hiện hoặc hiện trùng.
        let freeSslRenderedLogKeys = new Set();
        let freeSslCurrentRunId = null;
        let freeSslCurrentOrderId = null;
        let freeSslSidebarLastFocus = null;
        // 13/12/2026: cờ chống bấm đúp pre-check + generation chống restore
        // muộn ghi đè session mới (xem freeSslRestoreActiveFromStorage).
        let freeSslCheckInFlight = false;
        let freeSslFinalizeInFlight = false;
        let freeSslSessionGeneration = 0;
        let freeSslLastCheckResultsHtml = '';
        // 13/12/2026: giới hạn tốc độ (bucket sensitive 10/phút) — mốc
        // hết hạn do server trả 429; các thao tác check/finalize/start
        // tự chặn lại trong lúc này thay vì gửi request rồi lại 429.
        let freeSslRateLimitedUntil = 0;
        // 13/12/2026: poller lùi lại khi status trả 429 (bucket riêng
        // 60/phút) để không dội request trong lúc bị giới hạn.
        let freeSslPollBackoffUntil = 0;
        // 13/12/2026: phát hiện session kẹt ở processing/valid — mốc
        // lần cuối trạng thái/tiến trình thay đổi; quá 120s không đổi
        // thì coi là kẹt và mở đường cho user thử lại (worker poll
        // authz tối đa 90s, finalize tối đa 90s nên 120s là an toàn).
        let freeSslPollLastStatus = null;
        let freeSslPollLastProgressLen = -1;
        let freeSslPollStatusSince = 0;

        let freeSslDomainProgressHtml = '';
        // 13/12/2026: tiến trình authorization vẽ vào container RIÊNG
        // #freesslAuthzProgress — trước đây hàm này ghi đè
        // #freesslCheckResults nên kết quả pre-check chỉ sống ~2s (tới
        // lần poll tiếp theo) rồi bị thay bằng thẻ "Authorization: pending".
        function freeSslRenderDomainProgress(domains) {
            if (!Array.isArray(domains) || domains.length === 0) return;
            const html = domains.map(d => {
                const st = (d.status || 'pending').toLowerCase();
                const cls = st === 'valid' ? 'ok' : (st === 'invalid' ? 'fail' : 'pending');
                return `<div class="check-result-row ${cls}"><div><strong>${escapeHtml(d.domain || '-')}</strong><br><span class="small-line">Authorization: ${escapeHtml(st)}</span></div></div>`;
            }).join('');
            // Polling 3s/lần: chỉ chạm DOM khi nội dung thật sự đổi
            if (html === freeSslDomainProgressHtml) return;
            freeSslDomainProgressHtml = html;
            const el = document.getElementById('freesslAuthzProgress');
            if (el) el.innerHTML = html;
        }

        // 13/12/2026: vẽ kết quả pre-check + kết quả NS quản lý vào
        // #freesslCheckResults. Dùng chung cho freeSslCheck, poller và
        // khôi phục từ item đã lưu để 3 nơi hiển thị giống nhau. Chỉ chạm
        // DOM khi HTML thật sự đổi (tránh nhấp nháy mỗi lần poll 2s).
        function freeSslRenderCheckResults(results, authNsCheck) {
            const rows = Array.isArray(results) ? results : [];
            let html = '';
            rows.forEach(r => {
                html += `<div class="check-result-row ${r.ok ? 'ok' : 'fail'}">
                    <div><strong>${escapeHtml(r.domain || '')}</strong><br><span class="small-line">${escapeHtml(r.detail || '')}</span></div>
                </div>`;
            });
            // 13/12/2026 (phase 3): vẽ kết quả hỏi trực tiếp nameserver
            // quản lý (authoritative) — 1 chip cho mỗi NS (✓ có TXT đúng,
            // ✗ chưa có / không trả lời được), kèm tên NS để user biết
            // NS nào chưa có bản ghi. Nhóm fallback (không tra được NS
            // quản lý) thì ghi rõ đã kiểm tra qua DNS công cộng thay thế.
            const groups = Array.isArray(authNsCheck) ? authNsCheck : [];
            const nsChips = [];
            let hasFallback = false;
            groups.forEach(group => {
                const nsList = Array.isArray(group.nameservers) ? group.nameservers : [];
                nsList.forEach(n => {
                    const label = n.ns || n.ip || 'NS';
                    const mark = n.ok ? '✓' : '✗';
                    const cls = n.ok ? 'ok' : 'fail';
                    nsChips.push(`<span class="check-result-row ${cls}" style="display:inline-block;padding:2px 8px;margin:2px 4px 2px 0;font-size:.8rem;">${mark} ${escapeHtml(String(label))}</span>`);
                });
                if (group.fallback) hasFallback = true;
            });
            if (nsChips.length > 0) {
                html += `<div class="small-line" style="margin-top:6px;">Nameserver quản lý (authoritative): ${nsChips.join('')}</div>`;
            } else if (hasFallback) {
                html += `<div class="small-line" style="margin-top:6px;">Không tra được NS quản lý — đã kiểm tra qua DNS công cộng thay thế.</div>`;
            }
            if (html === freeSslLastCheckResultsHtml) return;
            freeSslLastCheckResultsHtml = html;
            const el = document.getElementById('freesslCheckResults');
            if (el) el.innerHTML = html;
            return html;
        }

        function freeSslApplyProgressLogs(logs, runId = null) {
            if (!Array.isArray(logs)) return;
            // 13/12/2026: vẽ theo khóa từng dòng thay vì con trỏ index —
            // server cắt log còn 80 dòng (sliding window) nên index cũ
            // lệch: dòng mới sau mốc 80 không hiện, còn restore lại
            // session thì vẽ trùng. Dòng nào đã vẽ thì bỏ qua.
            for (const entry of logs) {
                const e = entry || {};
                const key = [(e.time || ''), (e.run_id || runId || ''), (e.level || ''), (e.message || '')].join('|');
                if (freeSslRenderedLogKeys.has(key)) continue;
                freeSslRenderedLogKeys.add(key);
                const lv = (e.level || 'info').toLowerCase();
                const type = lv === 'error' ? 'error' : (lv === 'success' ? 'success' : (lv === 'loading' ? 'loading' : 'info'));
                const timeStr = e.time ? (e.time.split(' ')[1] || e.time) : null;
                freeSslAppendTerminal(e.message || '', type, timeStr);
            }
        }

        function freeSslStopStatusMonitor() {
            if (freeSslStatusMonitorTimer) {
                clearInterval(freeSslStatusMonitorTimer);
                freeSslStatusMonitorTimer = null;
            }
            // 13/12/2026: reset bộ theo dõi kẹt — monitor mới bắt đầu
            // đo từ đầu (tránh lần poll đầu tiên của monitor mới bị coi
            // là kẹt vì mốc cũ).
            freeSslPollLastStatus = null;
            freeSslPollLastProgressLen = -1;
            freeSslPollStatusSince = 0;
        }

        function freeSslStartStatusMonitor() {
            if (!freeSslSessionId && !freeSslStorageId) return;
            freeSslStopStatusMonitor();

            const doPoll = async () => {
                // 13/12/2026: đang lùi vì 429 thì bỏ qua lượt này, không
                // dội thêm request trong lúc bị giới hạn.
                if (freeSslPollBackoffUntil && Date.now() < freeSslPollBackoffUntil) return;
                let ok = false;
                let data = null;
                let isSessionLost = false;
                let itemRespStatus = 0;
                if (freeSslSessionId) {
                    const sessionResp = await freeSslFetch('/api/ssl-free/session/' + encodeURIComponent(freeSslSessionId) + '/status', null, 'GET', true);
                    ok = sessionResp.ok;
                    data = sessionResp.data;
                    if (sessionResp.status === 404) isSessionLost = true;
                    if (sessionResp.status === 429) {
                        freeSslPollBackoffUntil = Date.now() + ((sessionResp.retryAfter || 60) * 1000);
                        freeSslLog('Poll trạng thái bị giới hạn (429) — tạm dừng 60 giây rồi tự tiếp tục.', 'info');
                        return;
                    }
                }

                if (!ok && freeSslStorageId) {
                    const itemResp = await freeSslFetch('/api/ssl-free/item/' + encodeURIComponent(freeSslStorageId), null, 'GET', true);
                    itemRespStatus = itemResp.status || 0;
                    ok = itemResp.ok;
                    data = itemResp.data;
                    if (itemResp.status === 429) {
                        freeSslPollBackoffUntil = Date.now() + ((itemResp.retryAfter || 60) * 1000);
                        freeSslLog('Poll trạng thái bị giới hạn (429) — tạm dừng 60 giây rồi tự tiếp tục.', 'info');
                        return;
                    }
                }

                if (!ok || !data) {
                    // 13/12/2026: status 404 + item cũng 404 (hoặc không
                    // còn storage id) = session đã mất hẳn — dừng poll và
                    // báo hết hạn thay vì poll mãi trong im lặng. Lỗi mạng
                    // thoáng qua (status 0) thì cứ poll tiếp.
                    if (isSessionLost && (!freeSslStorageId || itemRespStatus === 404)) {
                        freeSslHandleExpiredSession();
                    }
                    return;
                }

                if (isSessionLost && (data.status === 'processing' || data.status === 'finalizing')) {
                    freeSslStopStatusMonitor();
                    freeSslLog('Session đã bị mất do server khởi động lại. Tiến trình này không thể tiếp tục.', 'error');
                    freeSslSetActionState('invalid');
                    return;
                }

                freeSslSetActionState(data.status || 'pending');
                freeSslApplyProgressLogs(data.progress_logs || [], data.current_run_id || freeSslCurrentRunId);
                freeSslRenderDomainProgress(data.domains || []);
                // 13/12/2026: chỉ vẽ lại kết quả khi payload có dữ liệu
                // thật — payload rỗng (vd store chưa kịp đồng bộ sau
                // restart) không được xóa kết quả đang hiển thị. Bỏ qua
                // khi đang có 1 lượt check chạy — lượt đó sẽ tự vẽ khi
                // xong, tránh đè kết quả mới bằng dữ liệu cũ.
                if (!freeSslCheckInFlight) {
                    const _lcr = Array.isArray(data.last_check_results) ? data.last_check_results : [];
                    const _anc = Array.isArray(data.auth_ns_check) ? data.auth_ns_check : [];
                    if (_lcr.length > 0 || _anc.length > 0) {
                        freeSslRenderCheckResults(_lcr, _anc);
                    }
                }

                if (data.storage_id && !freeSslStorageId) {
                    freeSslRememberActiveStorageId(data.storage_id);
                }

                // 13/12/2026: theo dõi trạng thái có đổi không — quá 120s
                // không đổi ở processing/valid thì coi là kẹt (worker poll
                // authz tối đa 90s, finalize tối đa 90s nên 120s an toàn).
                const _progLen = (data.progress_logs || []).length;
                const _changed = (data.status !== freeSslPollLastStatus) || (_progLen !== freeSslPollLastProgressLen);
                if (_changed) {
                    freeSslPollLastStatus = data.status;
                    freeSslPollLastProgressLen = _progLen;
                    freeSslPollStatusSince = Date.now();
                    if (data.status === 'valid') {
                        // Authorization đã valid — worker đang tự finalize:
                        // trước đây poller không có nhánh này nên user kẹt
                        // ở bước 3 tới 90s vì thẻ Finalize (bước 4) bị ẩn.
                        // Hiện thẻ + bước 4 và khóa nút Finalize tay trong
                        // lúc worker đang làm.
                        document.getElementById('freesslFinalizeCard').style.display = 'block';
                        freeSslSetStep(4);
                        freeSslShowMessage('Authorization đã valid — hệ thống đang tự động finalize chứng chỉ, vui lòng chờ...', 'info');
                        const _finBtn = document.getElementById('freesslFinalizeBtn');
                        if (_finBtn) _finBtn.disabled = true;
                    }
                } else if ((data.status === 'processing' || data.status === 'valid') && freeSslPollStatusSince && (Date.now() - freeSslPollStatusSince > 120000)) {
                    // Kẹt: worker không còn cập nhật gì nữa (vd server
                    // restart giữa chừng) — dừng poll và mở đường cho
                    // user thử lại thay vì kẹt vô hạn.
                    freeSslStopStatusMonitor();
                    if (data.status === 'valid') {
                        freeSslSetActionState('valid');
                        document.getElementById('freesslFinalizeCard').style.display = 'block';
                        freeSslSetStep(4);
                        freeSslShowMessage('Tự động finalize có vẻ đã dừng (quá 120 giây không cập nhật). Bấm Finalize để lấy chứng chỉ.', 'error');
                        freeSslLog('Tự động finalize đã dừng — chuyển sang finalize tay.', 'error');
                    } else {
                        freeSslSetActionState('pending');
                        freeSslSetStep(3);
                        freeSslShowMessage('Tiến trình xác thực có vẻ đã dừng (quá 120 giây không cập nhật). Bấm Kiểm tra xác thực (Pre-check) để thử lại.', 'error');
                        freeSslLog('Tiến trình xác thực đã dừng — bấm Pre-check để thử lại.', 'error');
                    }
                    return;
                }

                if (data.status === 'issued') {
                    freeSslStopStatusMonitor();
                    const result = data.result || data;
                    freeSslResultData = {
                        domain: result.domain || document.getElementById('freesslDomain').value.trim(),
                        certificate: result.certificate || '',
                        private_key: result.private_key || '',
                        ca_bundle: result.ca_bundle || '',
                        full_chain: result.full_chain || ''
                    };
                    document.getElementById('freesslCert').value = freeSslResultData.certificate;
                    document.getElementById('freesslPrivKey').value = freeSslResultData.private_key;
                    document.getElementById('freesslCaBundle').value = freeSslResultData.ca_bundle;
                    document.getElementById('freesslFullChain').value = freeSslResultData.full_chain;
                    document.getElementById('freesslResultArea').classList.add('show');
                    document.getElementById('freesslChallengeCard').style.display = 'none';
                    document.getElementById('freesslFinalizeCard').style.display = 'none';
                    freeSslSetStep(5);
                    freeSslSetActionState('issued');
                    freeSslShowMessage('Chứng chỉ đã cấp xong và được tải tự động.', 'success');
                    freeSslLog('ACME hoàn tất cấp cert', 'success');
                    await freeSslLoadStoredList(false); // trong polling: không hỏi token
                    return;
                }

                if (data.status === 'invalid') {
                    freeSslStopStatusMonitor();
                    freeSslSetActionState('invalid');
                    freeSslShowMessage('ACME báo lỗi xác thực. Bạn có thể Retry.', 'error');
                    freeSslLog('Trạng thái ACME: invalid', 'error');
                    await freeSslLoadStoredList(false); // trong polling: không hỏi token
                }
            };

            setTimeout(doPoll, 400);
            freeSslStatusMonitorTimer = setInterval(doPoll, 2000);
        }

        // 13/12/2026: gộp dòng log lặp liên tiếp (vd poller vẽ lại cùng 1
        // message mỗi vòng) thành 1 dòng + bộ đếm ×N thay vì tràn terminal.
        let freeSslLastTermKey = null;
        let freeSslLastTermCount = 0;
        let freeSslLastTermCountSpan = null;

        window.freeSslAppendTerminal = function(message, type = 'info', timeStr = null) {
            const termBody = document.getElementById('freesslTerminalBody');
            if (!termBody) return;
            const hint = termBody.querySelector('.empty-terminal-hint');
            if (hint) hint.remove();

            const now = new Date();
            const time = timeStr || now.toTimeString().split(' ')[0];
            const line = document.createElement('div');
            line.className = 'terminal-line';
            line.style.cssText = 'margin-bottom: 4px; display: flex; gap: 8px; align-items: flex-start; word-break: break-all;';

            let tagColor = '#38bdf8';
            let tagBg = 'rgba(56, 189, 248, 0.15)';
            let tagText = '[INFO]';
            const lower = (type || '').toLowerCase();
            const msgLower = (message || '').toLowerCase();

            if (lower === 'error' || msgLower.includes('lỗi') || msgLower.includes('fail') || msgLower.includes('error')) {
                tagColor = '#f87171';
                tagBg = 'rgba(248, 113, 113, 0.2)';
                tagText = '[ERROR]';
            } else if (lower === 'success' || msgLower.includes('thành công') || msgLower.includes('passed') || msgLower.includes('cấp cert') || msgLower.includes('hợp lệ')) {
                tagColor = '#4ade80';
                tagBg = 'rgba(74, 222, 128, 0.15)';
                tagText = '[SUCCESS]';
            } else if (lower === 'loading' || lower === 'warn' || msgLower.includes('đang') || msgLower.includes('chờ') || msgLower.includes('retry')) {
                tagColor = '#fbbf24';
                tagBg = 'rgba(251, 191, 36, 0.15)';
                tagText = '[WAIT]';
            } else if (lower === 'req' || msgLower.startsWith('[req]') || msgLower.startsWith('[res]')) {
                tagColor = msgLower.startsWith('[res]') ? '#38bdf8' : '#c084fc';
                tagBg = 'rgba(192, 132, 252, 0.15)';
                tagText = msgLower.startsWith('[res]') ? '[HTTP RES]' : '[HTTP REQ]';
            }

            const timeSpan = document.createElement('span');
            timeSpan.style.cssText = 'color: #64748b; flex-shrink: 0; font-size: 0.76rem; user-select: none;';
            timeSpan.textContent = time;

            const tagSpan = document.createElement('span');
            tagSpan.style.cssText = `color: ${tagColor}; background: ${tagBg}; font-weight: 600; flex-shrink: 0; font-size: 0.74rem; padding: 0 5px; border-radius: 4px; user-select: none;`;
            tagSpan.textContent = tagText;

            const msgSpan = document.createElement('span');
            msgSpan.style.cssText = 'color: #f1f5f9; flex-grow: 1;';
            msgSpan.textContent = (message || '').replace(/^(\[(REQ|RES|ERR|INFO|SUCCESS|WARN|WAIT)\]\s*)+/gi, '');

            // 13/12/2026: dòng lặp liên tiếp (cùng tag + cùng nội dung
            // hiển thị) thì chỉ tăng bộ đếm ×N trên dòng cuối, không thêm
            // dòng mới. Guard kiểm tra dòng cuối vẫn là terminal-line để
            // không gộp nhầm sau khi terminal bị xóa sạch.
            const termKey = tagText + '|' + msgSpan.textContent;
            if (termKey === freeSslLastTermKey && freeSslLastTermCountSpan && termBody.lastElementChild && termBody.lastElementChild.classList.contains('terminal-line')) {
                freeSslLastTermCount += 1;
                freeSslLastTermCountSpan.textContent = '×' + freeSslLastTermCount;
                termBody.scrollTop = termBody.scrollHeight;
                return;
            }

            const countSpan = document.createElement('span');
            countSpan.style.cssText = 'color: #94a3b8; flex-shrink: 0; font-size: 0.74rem; font-weight: 700; user-select: none;';
            countSpan.textContent = '';

            line.appendChild(timeSpan);
            line.appendChild(tagSpan);
            line.appendChild(msgSpan);
            line.appendChild(countSpan);

            termBody.appendChild(line);
            freeSslLastTermKey = termKey;
            freeSslLastTermCount = 1;
            freeSslLastTermCountSpan = countSpan;
            while (termBody.children.length > 500) {
                termBody.removeChild(termBody.firstChild);
            }
            termBody.scrollTop = termBody.scrollHeight;
        };
        const freeSslAppendTerminal = window.freeSslAppendTerminal;

        window.freeSslCopyTerminalLogs = function() {
            const termBody = document.getElementById('freesslTerminalBody');
            if (!termBody) return;
            const lines = Array.from(termBody.querySelectorAll('.terminal-line')).map(l => l.textContent.trim());
            const text = lines.join('\n');
            if (!text) {
                freeSslShowMessage('Chưa có nội dung nhật ký để copy.', 'info');
                return;
            }
            const _copyFallback = () => {
                // F7: KHÔNG dùng window.prompt() modal (đóng băng toàn bộ trang
                // khi clipboard bị chặn ở tab nền). Fallback: textarea ẩn +
                // execCommand, nếu vẫn thất bại thì hiện text trong ô inline
                // để user tự bôi đen + Ctrl+C.
                try {
                    const ta = document.createElement('textarea');
                    ta.value = text;
                    ta.style.position = 'fixed';
                    ta.style.left = '-9999px';
                    document.body.appendChild(ta);
                    ta.select();
                    document.execCommand('copy');
                    document.body.removeChild(ta);
                    freeSslShowMessage('Đã sao chép toàn bộ nhật ký vào Clipboard!', 'success');
                } catch (e) {
                    showInlineCopyText(text);
                    freeSslShowMessage('Clipboard bị chặn — nội dung nhật ký đã hiện trong ô bên dưới, đã bôi đen, nhấn Ctrl+C để copy.', 'info');
                }
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(() => {
                    freeSslShowMessage('Đã sao chép toàn bộ nhật ký vào Clipboard!', 'success');
                }).catch(_copyFallback);
            } else {
                _copyFallback();
            }
        };

        window.freeSslClearTerminalLogs = function() {
            const termBody = document.getElementById('freesslTerminalBody');
            if (!termBody) return;
            termBody.innerHTML = '<div class="empty-terminal-hint" style="color: #64748b; font-style: italic;">Nhật ký đã được dọn sạch.</div>';
        };

        function freeSslClearLog() {
            const box = document.getElementById('freesslLogBox');
            if (box) {
                box.style.display = 'none';
                box.innerHTML = '';
            }
            freeSslRenderedLogKeys.clear();
            const termBody = document.getElementById('freesslTerminalBody');
            if (termBody && termBody.children.length > 200) {
                freeSslClearTerminalLogs();
            }
        }

        function freeSslLog(message, type = 'info') {
            freeSslAppendTerminal(message, type);
            const box = document.getElementById('freesslLogBox');
            if (!box) return;
            box.style.display = 'block';
            // 13/12/2026: bỏ qua dòng trùng liên tiếp (cùng text + type)
            // — log panel trước đây hiện cùng 1 dòng nhiều lần mỗi vòng.
            const lastRow = box.lastElementChild;
            if (lastRow && lastRow.textContent === message && lastRow.classList.contains(type)) {
                return;
            }
            const row = document.createElement('div');
            row.className = 'freessl-log-row ' + type;
            row.textContent = message;
            box.appendChild(row);
            while (box.children.length > 300) {
                box.removeChild(box.firstChild);
            }
            box.scrollTop = box.scrollHeight;
        }

        function freeSslSetActionState(status) {
            const next = status || 'pending';
            // Polling gọi mỗi 3s: status không đổi thì khỏi chạm DOM
            if (next === freeSslRenderedStatus) return;
            freeSslRenderedStatus = next;
            freeSslStatus = next;
            const verifyBtn = document.getElementById('freesslVerifyBtn');
            const finalizeBtn = document.getElementById('freesslFinalizeBtn');
            const retryBtn = document.getElementById('freesslRetryBtn');
            if (verifyBtn) {
                verifyBtn.disabled = (freeSslStatus === 'valid' || freeSslStatus === 'issued' || freeSslStatus === 'finalizing');
                if (freeSslStatus === 'finalizing') {
                    verifyBtn.textContent = 'Đang tự cấp cert...';
                } else {
                    verifyBtn.textContent = 'Bước 3: Kiểm tra xác thực (Pre-check)';
                }
            }
            if (finalizeBtn) {
                finalizeBtn.disabled = (freeSslStatus === 'processing' || freeSslStatus === 'finalizing' || freeSslStatus === 'issued');
            }
            if (retryBtn) {
                retryBtn.style.display = (freeSslStatus === 'invalid' || freeSslStatus === 'pending') ? 'inline-flex' : 'none';
            }
        }

        function freeSslRetryCurrentStep() {
            if (!freeSslSessionId) {
                freeSslLog('Chưa có session để retry', 'error');
                return;
            }
            freeSslSetActionState('pending');
            freeSslLog('Retry bước xác thực...', 'loading');
            freeSslCheck();
        }

        function freeSslRememberActiveStorageId(storageId) {
            freeSslStorageId = storageId || null;
            if (storageId) localStorage.setItem('freessl_active_storage_id', storageId);
            else localStorage.removeItem('freessl_active_storage_id');
        }

        async function freeSslRestoreActiveFromStorage(retryOnce = true) {
            const storageId = localStorage.getItem('freessl_active_storage_id');
            if (!storageId) return;
            // 13/12/2026: chống restore muộn ghi đè session mới — user đã
            // mở item khác / tạo order mới trong lúc GET này bay thì bản
            // ghi cũ (vd sa-corp.vn) không được đè lên nữa. Bằng chứng
            // trong log live 13/12: restore sa-corp về SAU khi user đã mở
            // item imfishball, khiến Pre-check gửi nhầm session id -> 404.
            const genAtStart = freeSslSessionGeneration;
            const { ok, data, status } = await freeSslFetch('/api/ssl-free/item/' + encodeURIComponent(storageId), null, 'GET', false, false);
            if (genAtStart !== freeSslSessionGeneration) return;
            if (localStorage.getItem('freessl_active_storage_id') !== storageId) return;
            if (!ok || !data) {
                // Chỉ quên order đang theo dõi khi server xác nhận đã xóa (404).
                // Lỗi mạng/server restart thì GIỮ key để tự khôi phục sau.
                if (status === 404) {
                    localStorage.removeItem('freessl_active_storage_id');
                    return;
                }
                if (retryOnce) {
                    setTimeout(() => {
                        // 13/12/2026: hủy retry khi đã có order/session
                        // mới — retry cũ cũng là một dạng restore muộn.
                        if (genAtStart !== freeSslSessionGeneration) return;
                        if (localStorage.getItem('freessl_active_storage_id') === storageId) {
                            freeSslRestoreActiveFromStorage(false);
                        }
                    }, 8000);
                }
                return;
            }
            freeSslApplyStoredItem(data);
            const statusText = data.status === 'issued' ? 'đã cấp' : 'đang xử lý';
            freeSslShowMessage('Đã khôi phục SSL ' + statusText + ' sau khi tải lại trang.', 'info');
            freeSslAppendTerminal(`[INFO] Đã khôi phục phiên SSL: ${data.domain || ''} (Trạng thái: ${data.status || 'pending'})`, 'info');
            if (Array.isArray(data.challenges) && data.challenges.length > 0) {
                data.challenges.forEach((ch, idx) => {
                    freeSslAppendTerminal(`[INFO] Bản ghi DNS TXT [${idx + 1}]: ${ch.dns_name} = "${ch.dns_value}"`, 'info');
                });
            }
        }

        function freeSslGetFocusableElements(container) {
            if (!container) return [];
            return Array.from(container.querySelectorAll('a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])'))
                .filter(el => !el.hasAttribute('hidden'));
        }

        function freeSslHandleSidebarKeydown(event) {
            const sidebar = document.getElementById('freesslStorageSidebar');
            if (!sidebar || !sidebar.classList.contains('show')) return;

            if (event.key === 'Escape') {
                event.preventDefault();
                freeSslToggleStorage(false);
                return;
            }

            if (event.key !== 'Tab') return;
            const focusables = freeSslGetFocusableElements(sidebar);
            if (focusables.length === 0) return;

            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            const active = document.activeElement;

            if (event.shiftKey && active === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && active === last) {
                event.preventDefault();
                first.focus();
            }
        }

        function freeSslPositionStorageModal() {
            const sidebar = document.getElementById('freesslStorageSidebar');
            if (!sidebar) return;

            const nav = document.querySelector('.tab-nav');
            let modalTop = 92;

            if (nav) {
                const rect = nav.getBoundingClientRect();
                modalTop = Math.max(72, Math.round(rect.bottom + 10));
            }

            sidebar.style.setProperty('--storage-modal-top', modalTop + 'px');
        }

        function freeSslToggleStorage(show) {
            const shouldShow = !!show;
            const sidebar = document.getElementById('freesslStorageSidebar');
            const backdrop = document.getElementById('freesslStorageBackdrop');
            const opener = document.getElementById('freesslOpenSidebarBtn');
            if (!sidebar || !backdrop) return;

            sidebar.classList.toggle('show', shouldShow);
            backdrop.classList.toggle('show', shouldShow);
            sidebar.setAttribute('aria-hidden', shouldShow ? 'false' : 'true');
            backdrop.setAttribute('aria-hidden', shouldShow ? 'false' : 'true');
            document.body.classList.toggle('no-scroll', shouldShow);

            if (shouldShow) {
                freeSslLoadStoredList();
                freeSslSidebarLastFocus = document.activeElement;
                document.removeEventListener('keydown', freeSslHandleSidebarKeydown);
                document.addEventListener('keydown', freeSslHandleSidebarKeydown);
                const focusables = freeSslGetFocusableElements(sidebar);
                if (focusables.length > 0) {
                    setTimeout(() => focusables[0].focus(), 0);
                }
            } else {
                document.removeEventListener('keydown', freeSslHandleSidebarKeydown);
                const fallback = opener || document.querySelector('.tab-btn.active');
                const focusTarget = freeSslSidebarLastFocus && document.contains(freeSslSidebarLastFocus)
                    ? freeSslSidebarLastFocus
                    : fallback;
                if (focusTarget) focusTarget.focus();
                freeSslSidebarLastFocus = null;
            }
        }

        function freeSslUpdateProviderNote() {
            const el = document.getElementById('freesslProviderNote');
            if (!el) return;
            // F2: hiện ô nhập EAB chỉ khi chọn ZeroSSL/SSL.com + giải thích EAB.
            const eabFields = document.getElementById('freesslEabFields');
            const needsEab = freeSslProvider === 'sslcom' || freeSslProvider === 'zerossl';
            if (eabFields) eabFields.style.display = needsEab ? 'block' : 'none';
            if (freeSslProvider === 'sslcom') {
                el.innerHTML = '<strong>SSL.com:</strong> chỉ hỗ trợ <strong>1 domain</strong> (không wildcard, không multi-domain/SAN). <strong>Cần EAB</strong>: lấy KID + HMAC Key ở dashboard SSL.com (mục ACME / External Account Binding) rồi nhập vào 2 ô bên dưới. Không có EAB thì không tạo được order.';
            } else if (freeSslProvider === 'zerossl') {
                el.innerHTML = '<strong>ZeroSSL:</strong> hỗ trợ multi-domain, <strong>không hỗ trợ wildcard</strong>. Nếu chỉ nhập domain gốc, hệ thống tự thêm <strong>www</strong>. <strong>Cần EAB</strong>: lấy KID + HMAC Key ở dashboard ZeroSSL (Developer / EAB Credentials) rồi nhập vào 2 ô bên dưới.';
            } else {
                el.innerHTML = '<strong>Let\'s Encrypt:</strong> hỗ trợ wildcard + multi-domain. Nếu chỉ nhập domain gốc, hệ thống tự thêm <strong>www</strong>. Không cần EAB.';
            }
        }

        function freeSslSelectProvider(p) {
            freeSslProvider = p;
            const map = { letsencrypt: 'btnProvLe', zerossl: 'btnProvZero', sslcom: 'btnProvSslcom' };
            Object.entries(map).forEach(([k, id]) => {
                document.getElementById(id).classList.toggle('selected', k === p);
            });
            freeSslUpdateProviderNote();
        }

        function freeSslApplyStoredItem(data) {
            // 13/12/2026: mỗi lần áp 1 item = session đang hiển thị đã đổi
            // -> tăng generation để restore muộn / retry cũ không đè lại
            // session này bằng session cũ hơn (gốc của lỗi 404 sid sai).
            freeSslSessionGeneration += 1;
            const incomingOrderId = data && data.id ? data.id : null;
            if (incomingOrderId !== freeSslCurrentOrderId) {
                freeSslClearLog();
            }
            freeSslCurrentOrderId = incomingOrderId;
            freeSslResultData = null;
            freeSslCurrentRunId = null;
            document.getElementById('freesslDomain').value = data.domain || '';
            freeSslSessionId = data.session_id || null;
            freeSslSans = Array.isArray(data.sans) ? data.sans : [];
            freeSslChallengeType = data.challenge_type || 'dns-01';
            freeSslProvider = data.provider || 'letsencrypt';
            freeSslRenderSans();
            freeSslSelectChallenge(freeSslChallengeType);
            freeSslSelectProvider(freeSslProvider);
            freeSslRememberActiveStorageId(data.id || null);
            freeSslSetActionState(data.status || 'pending');
            freeSslCurrentRunId = data.current_run_id || null;
            freeSslApplyProgressLogs(data.progress_logs || [], freeSslCurrentRunId);

            if (data.status === 'finalizing' || data.status === 'processing') {
                freeSslLog('Hệ thống đang xử lý ACME, sẽ tự cập nhật khi xong...', 'loading');
                freeSslStartStatusMonitor();
            } else {
                freeSslStopStatusMonitor();
            }

            if (data.status === 'issued') {
                freeSslStopStatusMonitor();
                freeSslResultData = data;
                document.getElementById('freesslCert').value = data.certificate || '';
                document.getElementById('freesslPrivKey').value = data.private_key || '';
                document.getElementById('freesslCaBundle').value = data.ca_bundle || '';
                document.getElementById('freesslFullChain').value = data.full_chain || '';
                document.getElementById('freesslResultArea').classList.add('show');
                document.getElementById('freesslChallengeCard').style.display = 'none';
                document.getElementById('freesslFinalizeCard').style.display = 'none';
                freeSslSetStep(5);
                freeSslSetActionState('issued');
                return;
            }

            // In-progress session restore
            document.getElementById('freesslResultArea').classList.remove('show');
            if (Array.isArray(data.challenges) && data.challenges.length > 0) {
                freeSslRenderChallenges(data.challenges, freeSslChallengeType, freeSslProvider);
                document.getElementById('freesslChallengeCard').style.display = 'block';
            } else {
                document.getElementById('freesslChallengeCard').style.display = 'none';
            }

            const checkResults = Array.isArray(data.last_check_results) ? data.last_check_results : [];
            // 13/12/2026: vẽ qua renderer chung (kèm kết quả NS quản lý);
            // không gán freeSslDomainProgressHtml từ kết quả nữa — 2 ô giờ
            // tách riêng, cache dedup của ô progress chỉ theo dõi ô đó.
            freeSslRenderCheckResults(checkResults, data.auth_ns_check || []);

            if (Array.isArray(data.domains) && data.domains.length > 0) {
                freeSslRenderDomainProgress(data.domains);
            }

            const ready = data.status === 'ready' || data.status === 'valid';
            document.getElementById('freesslFinalizeCard').style.display = ready ? 'block' : 'none';
            // 13/12/2026: session đang processing/finalizing đã có TXT
            // challenge hiển thị (bước 3) — trước đây luôn về bước 2 nên
            // chỉ báo bước sai với trạng thái thật.
            if (data.status === 'invalid') freeSslSetStep(3);
            else if (data.status === 'processing' || data.status === 'finalizing') freeSslSetStep(3);
            else freeSslSetStep(ready ? 4 : 2);
        }

        async function freeSslLoadStoredList(allowPrompt = true) {
            const keyword = document.getElementById('freesslStoredSearch').value.trim();
            const query = keyword ? `?q=${encodeURIComponent(keyword)}` : '';
            const listEl = document.getElementById('freesslStoredList');
            listEl.innerHTML = '<div class="freessl-storage-empty">Đang tải danh sách...</div>';
            const { ok, data, errorText } = await freeSslFetch('/api/ssl-free/list' + query, null, 'GET', false, allowPrompt);
            if (!ok) {
                listEl.innerHTML = `<div class="freessl-storage-empty">${escapeHtml(errorText)}</div>`;
                return;
            }
            if (!data.items || data.items.length === 0) {
                listEl.innerHTML = `
                    <div class="freessl-storage-empty">
                        Chưa có SSL nào được lưu.
                        <div style="margin-top:12px; display:flex; justify-content:center;">
                            <button class="btn btn-green" onclick="freeSslNewOrder()">Tạo order SSL mới</button>
                        </div>
                    </div>
                `;
                return;
            }
            // F18: tách 2 nhóm — 'Đang xử lý' (pending/processing/...) và
            // 'Đã cấp' (issued). Pending hiện 'Tạo lúc' + trạng thái + mã ngắn
            // để phân biệt record trùng, KHÔNG hiện 'Cấp: - / Hết hạn: -'.
            const statusMap = {
                issued: { text: 'issued', style: 'background:#dcfce7;color:#166534;' },
                ready: { text: 'ready', style: 'background:#dbeafe;color:#1d4ed8;' },
                processing: { text: 'processing', style: 'background:#fef3c7;color:#92400e;' },
                finalizing: { text: 'finalizing', style: 'background:#ffedd5;color:#9a3412;' },
                pending: { text: 'pending', style: 'background:#fef3c7;color:#92400e;' }
            };
            const renderItem = (item) => {
                const status = item.status || 'issued';
                const st = statusMap[status] || { text: '' + escapeHtml(status), style: 'background:#e2e8f0;color:#334155;' };
                const safeId = escapeHtml(String(item.id || '')).replace(/'/g, '&#39;');
                const shortId = String(item.id || '').slice(-8);
                const isPending = status !== 'issued';
                const metaBadges = isPending
                    ? `<span class="freessl-storage-badge">Tạo: ${escapeHtml(item.created_at || '-')}</span>
                       <span class="freessl-storage-badge">Trạng thái: ${st.text}</span>
                       <span class="freessl-storage-badge">Mã: …${escapeHtml(shortId)}</span>`
                    : `<span class="freessl-storage-badge">Cấp: ${escapeHtml(item.issued_at || '-')}</span>
                       <span class="freessl-storage-badge">Hết hạn: ${escapeHtml(item.valid_to || '-')}</span>
                       <span class="freessl-storage-badge">Mã: …${escapeHtml(shortId)}</span>`;
                return `
                <div class="freessl-storage-item">
                    <div>
                        <div class="freessl-storage-domain">${escapeHtml(item.domain || '')}</div>
                        <div class="freessl-storage-meta">
                            ${metaBadges}
                            <span class="freessl-storage-badge">${escapeHtml(item.challenge_type || '-')}</span>
                            <span class="freessl-storage-badge" style="background:#e0f2fe;color:#0369a1;">${escapeHtml(item.provider || 'letsencrypt')}</span>
                            <span class="freessl-storage-badge" style="${st.style}">${st.text}</span>
                        </div>
                    </div>
                    <div class="freessl-storage-actions">
                        <button class="btn btn-secondary" onclick="freeSslViewStoredItem('${safeId}')">Mở</button>
                        <button class="btn btn-danger" onclick="freeSslDeleteStoredItem('${safeId}')">Xóa</button>
                    </div>
                </div>`;
            };
            const pendingItems = data.items.filter(item => (item.status || 'issued') !== 'issued');
            const issuedItems = data.items.filter(item => (item.status || 'issued') === 'issued');
            const visiblePending = pendingItems.slice(0, 50);
            const visibleIssued = issuedItems.slice(0, 50);
            const groupHtml = (title, items) => items.length
                ? `<div class="freessl-storage-group-title" style="font-weight:700;font-size:.85rem;color:#334155;margin:12px 0 6px">${title} (${items.length})</div>` + items.map(renderItem).join('')
                : '';
            listEl.innerHTML = groupHtml('Đang xử lý', visiblePending) + groupHtml('Đã cấp', visibleIssued) +
                ((pendingItems.length > visiblePending.length || issuedItems.length > visibleIssued.length)
                    ? `<div class="freessl-storage-empty">… và thêm mục nữa (dùng ô tìm kiếm để lọc).</div>` : '');
        }

        async function freeSslViewStoredItem(itemId) {
            const { ok, data, errorText, status } = await freeSslFetch('/api/ssl-free/item/' + encodeURIComponent(itemId), null, 'GET');
            if (!ok) {
                // 13/12/2026: item đã bị xóa/hết hạn (404) thì dọn luôn
                // session đang hiển thị nếu trùng, báo rõ "hết hạn" thay
                // vì chỉ hiện lỗi chung rồi để UI kẹt trên item đã mất.
                if (status === 404) {
                    await freeSslLoadStoredList(false);
                    if (freeSslStorageId === itemId || freeSslCurrentOrderId === itemId) {
                        freeSslHandleExpiredSession();
                    } else {
                        freeSslShowMessage('Mục này đã hết hạn hoặc đã bị xóa — tạo order mới để tiếp tục.', 'error');
                    }
                    return;
                }
                freeSslShowMessage(errorText, 'error');
                return;
            }
            freeSslApplyStoredItem(data);
            freeSslToggleStorage(false);
            freeSslRememberActiveStorageId(itemId);
            const stateText = (data.status === 'issued') ? 'đã cấp' : 'đang xử lý';
            freeSslShowMessage('Đã tải SSL ' + stateText + ' cho domain ' + (data.domain || ''), 'success');
        }

        async function freeSslDeleteStoredItem(itemId) {
            if (!confirm('Xóa SSL đã lưu này?')) return;
            const { ok, errorText, status } = await freeSslFetch('/api/ssl-free/item/' + encodeURIComponent(itemId), null, 'DELETE');
            if (!ok) {
                // 13/12/2026: 404 = item đã mất rồi — coi như xóa xong,
                // dọn UI nếu đang hiển thị nó, thay vì báo lỗi.
                if (status === 404) {
                    if (freeSslStorageId === itemId || freeSslCurrentOrderId === itemId) {
                        freeSslHandleExpiredSession();
                    }
                    await freeSslLoadStoredList(false);
                    return;
                }
                freeSslShowMessage(errorText, 'error');
                return;
            }
            if (localStorage.getItem('freessl_active_storage_id') === itemId) {
                freeSslRememberActiveStorageId(null);
            }
            // 13/12/2026: xóa đúng item đang hiển thị thì reset form về
            // bước 1 nhưng GIỮ domain để user tạo lại order ngay (trước
            // đây form vẫn hiển thị item đã xóa như thể còn sống).
            if (freeSslStorageId === itemId || freeSslCurrentOrderId === itemId) {
                const keptDomain = document.getElementById('freesslDomain').value;
                freeSslHandleExpiredSession();
                document.getElementById('freesslDomain').value = keptDomain;
                freeSslShowMessage('Đã xóa SSL đã lưu. Domain đã giữ lại — bấm Bắt đầu để tạo order mới.', 'success');
            } else {
                freeSslShowMessage('Đã xóa SSL đã lưu.', 'success');
            }
            await freeSslLoadStoredList();
        }

        function freeSslSelectChallenge(type) {
            freeSslChallengeType = type;
            document.getElementById('btnDns01').classList.toggle('selected', type === 'dns-01');
            document.getElementById('btnHttp01').classList.toggle('selected', type === 'http-01');
        }

        function freeSslAddSan() {
            const input = document.getElementById('freesslSanInput');
            const val = input.value.trim().toLowerCase();
            if (!val) return;
            // F11: validate SAN phía client (cùng quy tắc validateDomainFormat,
            // cho phép wildcard *.example.com) — trùng/sai thì báo ngay.
            if (freeSslSans.includes(val)) {
                freeSslShowMessage('SAN này đã có trong danh sách: ' + val, 'info');
                input.value = '';
                input.focus();
                return;
            }
            const bare = val.replace(/^\*\./, '');
            const fmtErr = validateDomainFormat(bare);
            if (fmtErr) {
                freeSslShowMessage('SAN không hợp lệ: ' + fmtErr, 'error');
                freeSslLog('SAN không hợp lệ: ' + val + ' — ' + fmtErr, 'error');
                return;
            }
            if (val.includes('*') && !val.startsWith('*.')) {
                freeSslShowMessage('Wildcard chỉ hợp lệ dạng *.example.com: ' + val, 'error');
                return;
            }
            freeSslSans.push(val);
            freeSslRenderSans();
            input.value = '';
            input.focus();
        }

        function freeSslRemoveSan(san) {
            freeSslSans = freeSslSans.filter(s => s !== san);
            freeSslRenderSans();
        }

        function freeSslRenderSans() {
            const container = document.getElementById('freesslSansTags');
            container.innerHTML = '';
            freeSslSans.forEach(s => {
                const tag = document.createElement('div');
                tag.className = 'sans-tag';
                const label = document.createElement('span');
                label.textContent = s;
                const btn = document.createElement('button');
                btn.textContent = '×';
                btn.title = 'Xóa';
                btn.dataset.san = s;
                btn.addEventListener('click', () => freeSslRemoveSan(s));
                tag.appendChild(label);
                tag.appendChild(btn);
                container.appendChild(tag);
            });
        }

        function freeSslUpdateSANsPreview() {
            // email is derived automatically on submit
        }

        function freeSslShowMessage(msg, type) {
            const el = document.getElementById('freesslMessage');
            if (!el) return;
            // msg có thể chứa text lỗi từ server — luôn escape, không cho HTML lạ
            el.innerHTML = msg ? `<div class="message-${type}">${escapeHtml(msg)}</div>` : '';
        }

        // 13/12/2026: thông báo giới hạn tốc độ rõ ràng (bucket sensitive
        // 10/phút cho /api/ssl-free/) thay vì lỗi chung chung.
        function freeSslShowRateLimited(retryAfter) {
            const secs = Math.max(1, Math.ceil(retryAfter || 60));
            const msg = 'Quá nhiều thao tác — server giới hạn 10 lần/phút. Thử lại sau ' + secs + ' giây.';
            freeSslShowMessage(msg, 'error');
            freeSslLog(msg, 'error');
        }

        // 13/12/2026: chặn thao tác khi đang trong thời gian bị giới hạn
        // (do 1 lần 429 trước đó đặt mốc) — trả true nếu đã chặn.
        function freeSslCheckRateLimited() {
            if (freeSslRateLimitedUntil && Date.now() < freeSslRateLimitedUntil) {
                const secs = Math.ceil((freeSslRateLimitedUntil - Date.now()) / 1000);
                const msg = 'Đang bị giới hạn thao tác, thử lại sau ' + secs + ' giây.';
                freeSslShowMessage(msg, 'error');
                freeSslLog(msg, 'error');
                return true;
            }
            return false;
        }

        // 13/12/2026: session đã hết hạn/không còn trên server (bị xóa,
        // TTL 7 ngày hết, hoặc server restart) — dọn sạch trạng thái chết
        // để user tạo order mới, không để UI kẹt trên session đã mất
        // (Verify/Finalize bấm vào cũng chỉ 404). Tăng generation để
        // restore muộn (nếu có) không ghi đè lại session đã dọn.
        function freeSslHandleExpiredSession() {
            freeSslStopStatusMonitor();
            freeSslSessionGeneration += 1;
            freeSslSessionId = null;
            freeSslStorageId = null;
            try { localStorage.removeItem('freessl_active_storage_id'); } catch (e) { /* bỏ qua */ }
            document.getElementById('freesslChallengeCard').style.display = 'none';
            document.getElementById('freesslFinalizeCard').style.display = 'none';
            document.getElementById('freesslResultArea').classList.remove('show');
            document.getElementById('freesslCheckResults').innerHTML = '';
            freeSslLastCheckResultsHtml = '';
            const authzEl = document.getElementById('freesslAuthzProgress');
            if (authzEl) authzEl.innerHTML = '';
            freeSslDomainProgressHtml = '';
            freeSslSetStep(1);
            freeSslSetActionState('pending');
            freeSslLog('Phiên SSL đã hết hạn hoặc không còn trên server (có thể server đã khởi động lại). Hãy tạo order mới.', 'error');
            freeSslShowMessage('Phiên đã hết hạn — bấm "+ Thêm order mới" để tạo lại.', 'error');
        }

        function freeSslSetLoading(show, text) {
            document.getElementById('freesslLoading').classList.toggle('show', show);
            if (text) document.getElementById('freesslLoadingText').textContent = text;
        }

        function freeSslSetStep(activeStep) {
            for (let i = 1; i <= 5; i++) {
                const el = document.getElementById('step' + i);
                el.classList.remove('active', 'done');
                if (i < activeStep) el.classList.add('done');
                else if (i === activeStep) el.classList.add('active');
            }
        }

        async function freeSslStart() {
            // 13/12/2026: đang trong thời gian bị giới hạn thì chặn ngay.
            if (freeSslCheckRateLimited()) return;
            const domain = document.getElementById('freesslDomain').value.trim().toLowerCase();
            const _firstToken = (domain.split(/[\s,;]+/).find(Boolean) || '').replace(/^\*\./, '');
            const email = _firstToken ? `admin@${_firstToken.replace(/^www\./, '')}` : '';

            if (!domain) {
                freeSslShowMessage('Vui lòng nhập tên miền', 'error');
                freeSslLog('Vui lòng nhập tên miền', 'error');
                return;
            }

            const domainTokens = domain.split(/[\s,;]+/).filter(Boolean);
            // F11: validate domain chính phía client trước khi gọi server.
            for (const tok of domainTokens) {
                const fmtErr = validateDomainFormat(tok.replace(/^\*\./, ''));
                if (fmtErr || (tok.includes('*') && !tok.startsWith('*.'))) {
                    freeSslShowMessage('Domain không hợp lệ: ' + (fmtErr || 'wildcard chỉ hợp lệ dạng *.example.com'), 'error');
                    freeSslLog('Domain không hợp lệ: ' + tok, 'error');
                    return;
                }
            }
            const hasWildcard = [...domainTokens, ...freeSslSans].some(x => (x || '').trim().startsWith('*.'));
            const hasMultiDomain = (domainTokens.length + freeSslSans.length) > 1;
            if (freeSslProvider === 'sslcom') {
                if (hasWildcard) {
                    freeSslShowMessage('SSL.com không hỗ trợ wildcard domain.', 'error');
                    return;
                }
                if (hasMultiDomain) {
                    freeSslShowMessage('SSL.com chỉ hỗ trợ 1 domain (không multi-domain/SAN).', 'error');
                    return;
                }
            }
            if (freeSslProvider === 'zerossl' && hasWildcard) {
                freeSslShowMessage('ZeroSSL không hỗ trợ wildcard domain.', 'error');
                return;
            }
            // F12: wildcard + HTTP-01 chặn trước ở client, khỏi round-trip server.
            if (hasWildcard && freeSslChallengeType === 'http-01') {
                freeSslShowMessage('Wildcard domain chỉ hỗ trợ với DNS-01. Hãy chuyển sang DNS-01 (hoặc bỏ wildcard).', 'error');
                freeSslLog('Wildcard + HTTP-01: đã chặn ở client, cần DNS-01.', 'error');
                return;
            }
            // F2: EAB bắt buộc với ZeroSSL/SSL.com khi chưa cấu hình trên server.
            const eabKid = (document.getElementById('freesslEabKid')?.value || '').trim();
            const eabHmac = (document.getElementById('freesslEabHmac')?.value || '').trim();
            if ((freeSslProvider === 'zerossl' || freeSslProvider === 'sslcom') && (!eabKid || !eabHmac)) {
                freeSslShowMessage('Nhà cung cấp này yêu cầu EAB: nhập đủ EAB KID + HMAC Key ở 2 ô bên trên (hoặc cấu hình sẵn trên server).', 'error');
                return;
            }

            freeSslShowMessage('', '');
            freeSslAppendTerminal(`[REQ] Bắt đầu khởi tạo đơn hàng SSL cho: ${domain}`, 'req');
            freeSslAppendTerminal(`[INFO] Nhà cung cấp: ${freeSslProvider} | Thử thách: ${freeSslChallengeType}`, 'info');
            // F14: chỉ ghi 'đang gửi yêu cầu' trước khi gọi API — server validate
            // domain trước, chỉ sinh key sau khi validate qua. Dòng 'đang sinh
            // key' chỉ log sau khi server trả 200 (xem bên dưới).
            freeSslAppendTerminal(`[WAIT] Đang gửi yêu cầu tạo order tới server...`, 'loading');
            freeSslSetLoading(true, 'Đang tạo RSA Key + CSR và gửi ACME Order...');
            document.getElementById('freesslStartBtn').disabled = true;
            document.getElementById('freesslChallengeCard').style.display = 'none';
            document.getElementById('freesslFinalizeCard').style.display = 'none';
            document.getElementById('freesslResultArea').classList.remove('show');

            try {
                const startResp = await freeSslFetch('/api/ssl-free/start', {
                    domain, sans: freeSslSans, challenge_type: freeSslChallengeType, email, provider: freeSslProvider,
                    eab_kid: eabKid, eab_hmac: eabHmac
                });
                const { ok, data, errorText } = startResp;
                if (!ok) {
                    // 13/12/2026: 429 thì báo rõ thời gian chờ thay vì
                    // lỗi chung chung.
                    if (startResp.status === 429) {
                        freeSslShowRateLimited(startResp.retryAfter);
                        freeSslLog('Tạo đơn hàng thất bại: quá nhiều thao tác, thử lại sau.', 'error');
                        return;
                    }
                    freeSslShowMessage(errorText, 'error');
                    freeSslLog('Tạo đơn hàng thất bại: ' + errorText, 'error');
                    return;
                }
                if (data.reused) {
                    freeSslShowMessage('Đã có order đang xử lý cho domain này — dùng lại order cũ thay vì tạo mới.', 'info');
                    freeSslLog('Order đã tồn tại (idempotency): dùng lại session cũ.', 'info');
                }
                // F14: server đã validate qua + sinh key/CSR xong mới trả 200.
                freeSslAppendTerminal(`[INFO] Server đã sinh cặp khóa RSA 2048-bit + CSR và tạo ACME Order.`, 'info');

                // 13/12/2026: order mới = session mới — tăng generation để
                // restore muộn không đè lại order này.
                freeSslSessionGeneration += 1;
                freeSslSessionId = data.session_id;
                freeSslRememberActiveStorageId(data.storage_id || null);
                freeSslRenderChallenges(data.challenges, freeSslChallengeType, freeSslProvider);
                document.getElementById('freesslChallengeCard').style.display = 'block';
                document.getElementById('freesslCheckResults').innerHTML = '';
                freeSslLastCheckResultsHtml = '';
                const authzEl = document.getElementById('freesslAuthzProgress');
                if (authzEl) authzEl.innerHTML = '';
                freeSslDomainProgressHtml = '';
                document.getElementById('freesslFinalizeCard').style.display = 'none';
                freeSslSetStep(2);
                freeSslSetActionState('pending');
                freeSslAppendTerminal(`[SUCCESS] Đơn hàng ACME đã được tạo thành công trên ${freeSslProvider}!`, 'success');
                (data.challenges || []).forEach((ch, idx) => {
                    freeSslAppendTerminal(`[INFO] Thử thách [${idx + 1}]: ${ch.domain} -> Cần bản ghi TXT: ${ch.dns_name}`, 'info');
                    freeSslAppendTerminal(`[INFO] Giá trị TXT: "${ch.dns_value}"`, 'info');
                });
                freeSslAppendTerminal(`[WAIT] Vui lòng cập nhật DNS với giá trị trên và bấm 'Kiểm tra xác thực (Pre-check)'`, 'loading');
                freeSslShowMessage('Order đã tạo! Hãy thực hiện cấu hình xác thực bên dưới.', 'success');
            } catch (err) {
                freeSslLog(err.message, 'error');
                freeSslShowMessage(err.message, 'error');
            } finally {
                freeSslSetLoading(false);
                document.getElementById('freesslStartBtn').disabled = false;
            }
        }

        function freeSslRenderChallenges(challenges, type, provider) {
            const container = document.getElementById('freesslChallengeList');
            const providerNames = { letsencrypt: "Let's Encrypt", zerossl: 'ZeroSSL', sslcom: 'SSL.com' };
            const provName = providerNames[provider] || provider;
            let html = '';
            challenges.forEach((ch, idx) => {
                // Escape toàn bộ field từ server trước khi nối HTML
                const chDomain = escapeHtml(ch.domain || '');
                const chDnsName = escapeHtml(ch.dns_name || '');
                const chDnsValue = escapeHtml(ch.dns_value || '');
                const chFilePath = escapeHtml(ch.file_path || '');
                const chFileContent = escapeHtml(ch.file_content || '');
                html += `<div class="challenge-info-box">
                    <div class="challenge-info-header">
                        <span>${type === 'dns-01' ? 'DNS Challenge' : 'HTTP Challenge'} — <strong>${chDomain}</strong></span>
                        <span class="freessl-storage-badge provider-badge">${escapeHtml(provName)}</span>
                    </div>
                    <div class="challenge-info-body">`;

                if (type === 'dns-01') {
                    html += `
                        <div class="challenge-field">
                            <label>Loại bản ghi DNS</label>
                            <div class="challenge-value"><span>TXT</span></div>
                        </div>
                        <div class="challenge-field">
                            <label>Tên bản ghi (Host/Name)</label>
                            <div class="challenge-value">
                                <span id="dns_name_${idx}">${chDnsName}</span>
                                <button class="copy-btn-small" onclick="freeSslCopyText('dns_name_${idx}')">Copy</button>
                            </div>
                        </div>
                        <div class="challenge-field">
                            <label>Giá trị TXT (Value)</label>
                            <div class="challenge-value">
                                <span id="dns_val_${idx}">${chDnsValue}</span>
                                <button class="copy-btn-small" onclick="freeSslCopyText('dns_val_${idx}')">Copy</button>
                            </div>
                        </div>
                        <div class="message-info challenge-note">
                            Vào nhà cung cấp DNS, thêm bản ghi TXT với tên <code>${chDnsName}</code> và giá trị trên.
                            DNS có thể mất 1–5 phút để lan truyền.
                        </div>`;
                } else {
                    html += `
                        <div class="challenge-field">
                            <label>Đường dẫn file cần tạo (trên webserver)</label>
                            <div class="challenge-value">
                                <span id="file_path_${idx}">http://${chDomain}${chFilePath}</span>
                                <button class="copy-btn-small" onclick="freeSslCopyText('file_path_${idx}')">Copy</button>
                            </div>
                        </div>
                        <div class="challenge-field">
                            <label>Nội dung file</label>
                            <div class="challenge-value">
                                <span id="file_content_${idx}">${chFileContent}</span>
                                <button class="copy-btn-small" onclick="freeSslCopyText('file_content_${idx}')">Copy</button>
                            </div>
                        </div>
                        <div class="message-info challenge-note">
                            Tạo file tại đường dẫn trên webserver với đúng nội dung. File phải truy cập được từ internet (HTTP, không redirect sang HTTPS).
                        </div>`;
                }

                html += `</div></div>`;
            });
            container.innerHTML = html;
        }

        async function freeSslCheck(isForce = false) {
            if (!freeSslSessionId) {
                freeSslLog('Chưa có session. Hãy bắt đầu lại.', 'error');
                freeSslShowMessage('Chưa có session. Hãy bắt đầu lại.', 'error');
                return;
            }
            // 13/12/2026: đang trong thời gian bị giới hạn thì chặn ngay,
            // không gửi thêm request rồi lại 429.
            if (freeSslCheckRateLimited()) return;
            const now = Date.now();
            if (!isForce && (freeSslStatus === 'processing' || freeSslStatus === 'finalizing' || freeSslStatus === 'issued')) {
                // 13/12/2026: quá 8s cũng CHỈ log rồi return — trước đây
                // nhánh này rơi xuyên xuống dưới và gửi thêm 1 POST trong
                // khi session đang bận, POST đó trả về results rỗng rồi
                // client restart monitor xóa kết quả cũ.
                freeSslLog('Phiên đang xử lý ở background — hệ thống sẽ tự cập nhật, không cần bấm lại.', 'info');
                return;
            }
            // 13/12/2026: chống bấm đúp trong lúc 1 lượt check đang chạy.
            if (freeSslCheckInFlight) {
                freeSslLog('Đang kiểm tra DNS, vui lòng chờ lượt này xong...', 'info');
                return;
            }
            window._freeSslLastCheckClick = now;
            freeSslAppendTerminal(`[REQ] Bắt đầu bước 3: Kiểm tra xác thực (Pre-check) DNS...`, 'req');
            // 13/12/2026 (phase 3): hỏi trực tiếp nameserver quản lý
            // (cách Let's Encrypt kiểm tra) thay vì tra lại DNS công cộng.
            freeSslAppendTerminal(`[INFO] Đang hỏi trực tiếp nameserver quản lý của domain (cách Let's Encrypt kiểm tra)...`, 'info');
            freeSslSetStep(3);
            freeSslSetActionState('processing');
            // 13/12/2026: khóa nút + hiện trạng thái đang kiểm tra cho tới
            // khi POST xong (finally mở lại) — trước đây nút vẫn bấm được
            // trong lúc check nên user tưởng bị đơ rồi bấm liên tục.
            const checkGen = freeSslSessionGeneration;
            freeSslCheckInFlight = true;
            const verifyBtn = document.getElementById('freesslVerifyBtn');
            if (verifyBtn) {
                verifyBtn.disabled = true;
                verifyBtn.textContent = 'Đang kiểm tra DNS...';
            }

            try {
                let usedSid = freeSslSessionId;
                let fetchResult = await freeSslFetch('/api/ssl-free/check-challenge', { session_id: usedSid });
                // 13/12/2026: tự hồi phục sid cũ — sid trong bộ nhớ có thể
                // đã lệch khỏi item đang hiển thị (restore muộn). Lấy lại
                // sid từ item rồi thử lại 1 lần trước khi báo hết hạn.
                if (!fetchResult.ok && fetchResult.status === 404 && freeSslStorageId) {
                    const itemResp = await freeSslFetch('/api/ssl-free/item/' + encodeURIComponent(freeSslStorageId), null, 'GET', true);
                    const freshSid = itemResp.ok && itemResp.data ? itemResp.data.session_id : null;
                    if (freshSid && freshSid !== freeSslSessionId) {
                        freeSslSessionId = freshSid;
                        usedSid = freshSid;
                        freeSslAppendTerminal(`[INFO] Session id đã đổi, thử lại pre-check với session mới...`, 'info');
                        fetchResult = await freeSslFetch('/api/ssl-free/check-challenge', { session_id: usedSid });
                    }
                }
                // 13/12/2026: bỏ phản hồi muộn — trong lúc check chạy mà
                // user đã mở item khác / tạo order mới thì kết quả của
                // session cũ không được vẽ đè lên session đang hiển thị.
                if (fetchResult.ok && (usedSid !== freeSslSessionId || checkGen !== freeSslSessionGeneration)) {
                    freeSslAppendTerminal(`[INFO] Session đã đổi trong lúc kiểm tra, bỏ kết quả cũ.`, 'info');
                    return;
                }
                const { ok, data, errorText } = fetchResult;
                if (!ok && fetchResult.status === 404) {
                    // 13/12/2026: session đã mất hẳn (cả tự hồi phục sid
                    // cũng không cứu được) — dọn sạch để user tạo order
                    // mới thay vì chỉ báo lỗi rồi để UI kẹt.
                    freeSslHandleExpiredSession();
                    return;
                }
                if (!ok && fetchResult.status === 429) {
                    freeSslShowRateLimited(fetchResult.retryAfter);
                    freeSslSetActionState('pending');
                    return;
                }
                // 13/12/2026: server trả busy khi session đang xử lý —
                // vẽ lại kết quả lần trước (nếu có) rồi chờ monitor, đừng
                // coi results rỗng là "chưa có gì" rồi xóa UI.
                if (ok && data && data.busy) {
                    freeSslAppendTerminal(`[INFO] ${data.message || 'Session đang xử lý ở background.'}`, 'info');
                    if (Array.isArray(data.last_check_results) && data.last_check_results.length > 0) {
                        freeSslRenderCheckResults(data.last_check_results, data.auth_ns_check || []);
                    }
                    freeSslSetActionState(data.status || 'processing');
                    freeSslRenderDomainProgress(data.domains || []);
                    freeSslStartStatusMonitor();
                    freeSslShowMessage('Phiên đang xử lý ở background — kết quả sẽ tự cập nhật, không cần bấm lại.', 'info');
                    return;
                }
                if (!ok) {
                    freeSslSetActionState('invalid');
                    freeSslLog(errorText, 'error');
                    freeSslShowMessage(errorText, 'error');
                    return;
                }

                if (data.current_run_id) freeSslCurrentRunId = data.current_run_id;
                freeSslApplyProgressLogs(data.progress_logs || [], freeSslCurrentRunId);

                // 13/12/2026 (phase 3): ghi từng NS quản lý vào terminal
                // (✓ có TXT đúng, ✗ chưa có / không trả lời được) thay vì
                // 5 resolver công cộng cũ — LE không hỏi tới chúng.
                if (Array.isArray(data.auth_ns_check) && data.auth_ns_check.length > 0) {
                    data.auth_ns_check.forEach(group => {
                        const nsList = Array.isArray(group.nameservers) ? group.nameservers : [];
                        nsList.forEach(ns => {
                            const statusText = ns.ok ? 'có TXT đúng'
                                : (ns.error ? `không trả lời được (${ns.error})` : 'chưa có TXT đúng');
                            window.freeSslAppendTerminal(`[INFO] NS quản lý [${ns.ns || ns.ip || 'NS'}]: ${statusText}`, ns.ok ? 'info' : 'warn');
                        });
                        if (group.fallback) {
                            window.freeSslAppendTerminal(`[INFO] ${group.dns_name || ''}: không tra được NS quản lý, đã kiểm tra qua DNS công cộng thay thế.`, 'warn');
                        }
                    });
                }

                const results = Array.isArray(data.results) ? data.results : [];
                let okCount = 0;
                results.forEach(r => { if (r.ok) okCount += 1; });
                if (results.length > 0) {
                    // 13/12/2026: vẽ qua renderer chung (ô kết quả riêng,
                    // kèm kết quả NS quản lý) — không đụng tới ô progress.
                    freeSslRenderCheckResults(results, data.auth_ns_check || []);
                    results.forEach(r => {
                        const tag = r.ok ? 'success' : 'error';
                        freeSslAppendTerminal(`[${r.ok ? 'SUCCESS' : 'WAIT'}] ${r.domain}: ${r.detail}`, tag);
                    });
                    if (data.all_ok) {
                        freeSslAppendTerminal(`[SUCCESS] Tất cả bản ghi DNS TXT đã khớp! Đang gửi tín hiệu Answer Challenge tới ACME Server...`, 'success');
                        freeSslAppendTerminal(`[WAIT] Đang chờ ACME Server xác nhận Authorization...`, 'loading');
                    } else {
                        freeSslAppendTerminal(`[WAIT] Còn bản ghi chưa khớp trên nameserver quản lý (${okCount}/${results.length}). Kiểm tra lại bản ghi TXT trong zone DNS rồi bấm Pre-check lại.`, 'warning');
                    }
                } else if (data.message) {
                    freeSslAppendTerminal(`[INFO] ${data.message}`, 'info');
                }

                if (data.status === 'invalid') {
                    freeSslSetActionState('invalid');
                    freeSslShowMessage('ACME xác thực thất bại. Có thể Retry sau khi sửa DNS.', 'error');
                    freeSslLog('ACME xác thực thất bại, hãy sửa cấu hình và Retry', 'error');
                    return;
                }

                if (data.auto_finalized && data.certificate) {
                    freeSslStopStatusMonitor();
                    freeSslLog('[ĐANG CHẠY] Đã xác thực auth, đang finalize order...', 'loading');
                    freeSslResultData = data;
                    freeSslRememberActiveStorageId(data.storage_id || freeSslStorageId || null);
                    document.getElementById('freesslCert').value = data.certificate || '';
                    document.getElementById('freesslPrivKey').value = data.private_key || '';
                    document.getElementById('freesslCaBundle').value = data.ca_bundle || '';
                    document.getElementById('freesslFullChain').value = data.full_chain || '';
                    document.getElementById('freesslResultArea').classList.add('show');
                    document.getElementById('freesslChallengeCard').style.display = 'none';
                    document.getElementById('freesslFinalizeCard').style.display = 'none';
                    freeSslSetStep(5);
                    freeSslSetActionState('issued');
                    freeSslLog('[OK] Đã tải chứng chỉ thành công', 'success');
                    freeSslShowMessage('Chứng chỉ SSL đã được cấp thành công! Có hiệu lực 90 ngày.', 'success');
                    await freeSslLoadStoredList(false); // trong polling: không hỏi token
                    return;
                }

                if (data.status === 'processing' || data.status === 'finalizing') {
                    freeSslSetActionState(data.status);
                    freeSslShowMessage('Đã gửi challenge. Hệ thống đang tự xác thực và sẽ tự hiển thị kết quả.', 'info');
                    freeSslRenderDomainProgress(data.domains || []);
                    freeSslStartStatusMonitor();
                } else if (data.all_ok) {
                    document.getElementById('freesslFinalizeCard').style.display = 'block';
                    freeSslSetStep(4);
                    freeSslSetActionState('valid');
                    freeSslLog('Authorization đã valid, có thể finalize thủ công nếu cần', 'success');
                    freeSslShowMessage('Xác thực xong. Có thể finalize.', 'success');
                } else {
                    freeSslSetActionState('pending');
                    freeSslShowMessage('Một số xác thực chưa đúng. Kiểm tra lại và thử lại sau vài phút.', 'info');
                }
            } catch (err) {
                freeSslSetActionState('invalid');
                freeSslLog(err.message, 'error');
                freeSslShowMessage(err.message, 'error');
            } finally {
                // 13/12/2026: mở lại nút Verify sau mỗi lượt check (kể cả
                // lỗi/timeout) — trạng thái nút theo đúng freeSslStatus
                // hiện tại, không để kẹt ở "Đang kiểm tra DNS...".
                freeSslCheckInFlight = false;
                if (verifyBtn) {
                    verifyBtn.disabled = (freeSslStatus === 'valid' || freeSslStatus === 'issued' || freeSslStatus === 'finalizing');
                    verifyBtn.textContent = freeSslStatus === 'finalizing' ? 'Đang tự cấp cert...' : 'Bước 3: Kiểm tra xác thực (Pre-check)';
                }
            }
        }

        async function freeSslFinalize() {
            if (!freeSslSessionId) {
                freeSslLog('Chưa có session để finalize', 'error');
                return;
            }
            // 13/12/2026: chống bấm đúp finalize — trước đây chỉ khóa
            // nút, không có cờ in-flight, và nút được mở lại ở nhánh
            // lỗi thay vì finally nên đường thoát không đồng nhất.
            if (freeSslFinalizeInFlight) {
                freeSslLog('Đang finalize, vui lòng chờ lượt này xong...', 'info');
                return;
            }
            // 13/12/2026: đang trong thời gian bị giới hạn thì chặn ngay.
            if (freeSslCheckRateLimited()) return;
            freeSslFinalizeInFlight = true;
            const finBtn = document.getElementById('freesslFinalizeBtn');
            freeSslAppendTerminal(`[REQ] Bước 4: Gửi yêu cầu ký và phát hành chứng chỉ (Finalize Order)...`, 'req');
            freeSslAppendTerminal(`[WAIT] Đang chờ CA phát hành chứng chỉ và thu thập Certificate Bundle...`, 'loading');
            freeSslSetLoading(true, 'Đang yêu cầu Let\'s Encrypt xác thực & cấp chứng chỉ...');
            if (finBtn) finBtn.disabled = true;
            freeSslSetStep(4);
            freeSslSetActionState('finalizing');
            freeSslStartStatusMonitor();

            try {
                const fetchResult = await freeSslFetch('/api/ssl-free/finalize', { session_id: freeSslSessionId });
                const { ok, data, errorText } = fetchResult;
                if (!ok) {
                    // 13/12/2026: 404 = session đã mất — dọn sạch để tạo
                    // order mới; 429 = báo rõ thời gian chờ. Lỗi khác thì
                    // trả về trạng thái trước đó (valid) để user bấm lại.
                    if (fetchResult.status === 404) {
                        freeSslHandleExpiredSession();
                        return;
                    }
                    if (fetchResult.status === 429) {
                        freeSslShowRateLimited(fetchResult.retryAfter);
                        freeSslSetActionState('valid');
                        return;
                    }
                    // 13/12/2026: trạng thái theo đúng server — finalize
                    // timeout (408) thì server trả về 'pending', lỗi ACME
                    // khác thì 'invalid' (xem _finalize_order_and_collect_cert).
                    // Poller đang chạy sẽ đồng bộ lại trong 2s nếu lệch.
                    freeSslSetActionState(fetchResult.status === 408 ? 'pending' : 'invalid');
                    freeSslLog(errorText, 'error');
                    freeSslShowMessage(errorText, 'error');
                    return;
                }

                freeSslResultData = data;
                freeSslRememberActiveStorageId(data.storage_id || freeSslStorageId || null);
                freeSslStopStatusMonitor();
                document.getElementById('freesslCert').value = data.certificate || '';
                document.getElementById('freesslPrivKey').value = data.private_key || '';
                document.getElementById('freesslCaBundle').value = data.ca_bundle || '';
                document.getElementById('freesslFullChain').value = data.full_chain || '';

                document.getElementById('freesslResultArea').classList.add('show');
                document.getElementById('freesslChallengeCard').style.display = 'none';
                document.getElementById('freesslFinalizeCard').style.display = 'none';
                freeSslSetStep(5);
                freeSslSetActionState('issued');
                freeSslAppendTerminal(`[SUCCESS] CHỨNG CHỈ SSL ĐÃ ĐƯỢC CẤP THÀNH CÔNG! Hạn dùng 90 ngày.`, 'success');
                freeSslAppendTerminal(`[INFO] Đã sẵn sàng: Certificate (CRT), Private Key (KEY), CA Bundle và Full Chain.`, 'success');
                freeSslAppendTerminal(`[INFO] Bạn có thể bấm 'Tải Tất Cả (ZIP)' hoặc 'Lưu vào Desktop/ssl'.`, 'info');
                freeSslShowMessage('Chứng chỉ SSL đã được cấp thành công! Có hiệu lực 90 ngày.', 'success');
                await freeSslLoadStoredList();
            } catch (err) {
                freeSslSetActionState('invalid');
                freeSslLog(err.message, 'error');
                freeSslShowMessage(err.message, 'error');
            } finally {
                // 13/12/2026: mọi đường thoát (thành công, lỗi, timeout,
                // exception) đều qua đây — mở khóa in-flight và đặt lại
                // nút theo trạng thái thật (trước đây nút chỉ mở lại ở
                // nhánh lỗi, không có finally nên timeout/abort kẹt nút).
                freeSslFinalizeInFlight = false;
                freeSslSetLoading(false);
                if (finBtn) {
                    finBtn.disabled = (freeSslStatus === 'processing' || freeSslStatus === 'finalizing' || freeSslStatus === 'issued');
                }
            }
        }

        function freeSslCopy(elementId) {
            const el = document.getElementById(elementId);
            const text = el.value || el.textContent || '';
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(() => {
                    freeSslShowMessage('Đã copy vào clipboard.', 'success');
                }).catch(() => {
                    el.select();
                    try { document.execCommand('copy'); } catch (e) {}
                    freeSslShowMessage('Đã copy vào clipboard.', 'success');
                });
            } else {
                el.select();
                try { document.execCommand('copy'); } catch (e) {}
                freeSslShowMessage('Đã copy vào clipboard.', 'success');
            }
        }

        function freeSslCopyText(elementId) {
            const el = document.getElementById(elementId);
            const text = el.textContent || el.innerText;
            navigator.clipboard.writeText(text).then(() => {
                freeSslShowMessage('Đã copy.', 'success');
            }).catch(() => {
                const tmp = document.createElement('textarea');
                tmp.value = text;
                document.body.appendChild(tmp);
                tmp.select();
                document.execCommand('copy');
                document.body.removeChild(tmp);
                freeSslShowMessage('Đã copy.', 'success');
            });
        }

        async function freeSslDownloadAll() {
            if (!freeSslResultData) return;
            const domainInput = document.getElementById('freesslDomain').value.trim() || freeSslResultData.domain || 'domain';
            const domain = domainInput.replace(/[\\/:*?"<>|\s]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '') || 'domain';

            const cert = (freeSslResultData.certificate || '').trim();
            const privateKey = (freeSslResultData.private_key || '').trim();
            const caBundle = (freeSslResultData.ca_bundle || '').trim();
            const fullchain = (freeSslResultData.full_chain || '').trim();

            if (!cert || !privateKey) {
                freeSslShowMessage('Thiếu cert hoặc private key, không thể tạo gói tải xuống.', 'error');
                return;
            }

            await ensureForge();
            await ensureJszip();
            if (!window.forge || !window.JSZip) {
                freeSslShowMessage('Chưa tải xong thư viện tạo PFX, vui lòng thử lại sau vài giây.', 'error');
                return;
            }

            try {
                const pemContent = [privateKey, cert, caBundle].filter(Boolean).join('\n') + '\n';
                // Mật khẩu PFX mặc định 123456 (user yêu cầu 30/11: Free SSL về 123456 luôn).
                const pfxPassword = '123456';
                const pfxBuffer = await createPFX(privateKey, fullchain || [cert, caBundle].filter(Boolean).join('\n\n'), pfxPassword);

                const zip = new JSZip();
                zip.file('cert.crt', cert + '\n');
                zip.file('private.key', privateKey + '\n');
                zip.file('ca-bundle.crt', caBundle ? (caBundle + '\n') : '');
                zip.file('fullchain.pem', fullchain ? (fullchain + '\n') : [cert, caBundle].filter(Boolean).join('\n\n') + '\n');
                zip.file(domain + '.pem', pemContent);
                zip.file(domain + '.pfx', pfxBuffer);

                const blob = await zip.generateAsync({ type: 'blob' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = domain + '-ssl.zip';
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);

                freeSslShowMessage('Đã tạo ZIP gồm 6 file: cert, key, ca-bundle, fullchain, PEM, PFX (mật khẩu PFX: ' + pfxPassword + ' — mật khẩu mặc định).', 'success');
            } catch (err) {
                freeSslShowMessage('Không thể tạo PEM/PFX: ' + (err.message || err), 'error');
            }
        }
        async function freeSslSaveToCatalog() {
            if (!freeSslResultData || !freeSslResultData.certificate || !freeSslResultData.private_key) {
                freeSslShowMessage('Chưa có certificate/private key để lưu.', 'error');
                return;
            }
            const btn = document.querySelector('.freessl-cert-box .btn-save-catalog');
            if (btn) btn.disabled = true;
            try {
                const payload = {
                    item_id: freeSslStorageId || null,
                    domain: (document.getElementById('freesslDomain').value.trim() || freeSslResultData.domain || ''),
                    certificate: freeSslResultData.certificate || '',
                    private_key: freeSslResultData.private_key || '',
                    ca_bundle: freeSslResultData.ca_bundle || ''
                };
                const { ok, data, errorText } = await freeSslFetch('/api/ssl-free/save-to-catalog', payload);
                if (!ok || !data || !data.ok) {
                    freeSslShowMessage(errorText || (data && data.error) || 'Lưu vào Desktop/ssl thất bại.', 'error');
                    return;
                }
                const note = data.overwritten ? ' (đã ghi đè thư mục cũ)' : '';
                freeSslShowMessage('Đã lưu 3 file vào ' + data.folder + note + ': private.key, cert.crt, cabundle.crt.', 'success');
                freeSslLog('[OK] Đã lưu SSL vào ' + data.folder, 'success');
            } finally {
                if (btn) btn.disabled = false;
            }
        }
        function freeSslReset() {
            // 13/12/2026: reset = session mới — tăng generation để restore
            // muộn không đè lại form trống này bằng session cũ.
            freeSslSessionGeneration += 1;
            freeSslSessionId = null;
            freeSslStopStatusMonitor();
            freeSslRememberActiveStorageId(null);
            freeSslSans = [];
            freeSslChallengeType = 'dns-01';
            freeSslProvider = 'letsencrypt';
            freeSslResultData = null;
            freeSslStatus = 'pending';
            freeSslCurrentRunId = null;
            freeSslCurrentOrderId = null;
            document.getElementById('freesslDomain').value = '';
            document.getElementById('freesslSansTags').innerHTML = '';
            document.getElementById('freesslChallengeCard').style.display = 'none';
            document.getElementById('freesslFinalizeCard').style.display = 'none';
            document.getElementById('freesslResultArea').classList.remove('show');
            document.getElementById('freesslCheckResults').innerHTML = '';
            freeSslLastCheckResultsHtml = '';
            const authzEl = document.getElementById('freesslAuthzProgress');
            if (authzEl) authzEl.innerHTML = '';
            freeSslDomainProgressHtml = '';
            document.getElementById('freesslMessage').innerHTML = '';
            freeSslClearLog();
            freeSslSelectChallenge('dns-01');
            freeSslSelectProvider('letsencrypt');
            freeSslSetStep(1);
            freeSslSetActionState('pending');
            freeSslLoadStoredList();
        }

        function freeSslNewOrder() {
            freeSslToggleStorage(false);
            freeSslReset();
            freeSslShowMessage('Sẵn sàng tạo order mới.', 'info');
            const input = document.getElementById('freesslDomain');
            if (input) {
                input.focus();
                input.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        }

        switchTab(document.querySelector('.tab-btn.active')?.dataset.tab || 'dns');
        initTabNavigationA11y();
        // Mobile: <select> chọn tab (thay dải tab cuộn ngang) — P2
        const tabSelectEl = document.getElementById('tabSelect');
        if (tabSelectEl) tabSelectEl.addEventListener('change', (e) => switchTab(e.target.value));
        setDnsView(dnsViewMode);
        freeSslPositionStorageModal();
        window.addEventListener('resize', freeSslPositionStorageModal);

        freeSslLoadStoredList(false); // tải lúc mở trang: 401 thì thôi, không hỏi token
        freeSslRestoreActiveFromStorage();
        freeSslSetActionState('pending');
        freeSslUpdateProviderNote();
        setSSLDecoderMode('match');
        setupSSLDecoderAutoRun();

        // Đợt 2 (01/12/2026): KHÔNG đưa #sslQuickFloat ra document.body nữa.
        // Nút này giờ nằm trong luồng tab (dark-terminal.css §15j:
        // position:static, căn phải) nên không đè lên nội dung khi cuộn;
        // dời ra body chỉ cần cho position:fixed cũ (top:50%) vốn gây đè
        // lên ô Bundle 3.434 px² / dropzone ZIP 812 px². updateSslQuickFloat()
        // vẫn ẩn/hiện nút bằng .is-hidden như cũ.
        if (typeof updateSslQuickFloat === 'function') {
            try { updateSslQuickFloat(); } catch (e) {}
        }
