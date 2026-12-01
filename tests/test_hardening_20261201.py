"""Tests cho đợt sửa HOST CHECK 01/12/2026 — chỉ chạy local.

Phạm vi: api_check_host — fallback DoH khi UDP/53 bị chặn, PTR qua
DoH rồi ip-api.com, ipwho.is timeout 8s + retry 1 lần khi timeout.
Tên test có tiền tố hostcheck_ để không đụng test của agent khác.
"""
import dns.exception
import dns.resolver
import requests

import app as appmod


class _FakeResp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class _FailingResolver:
    """Giả lập UDP/53 bị chặn: mọi resolve đều fail."""

    def __init__(self, *args, **kwargs):
        self.cache = None
        self.nameservers = []
        self.timeout = 0
        self.lifetime = 0

    def resolve(self, *args, **kwargs):
        raise dns.resolver.NXDOMAIN("mock UDP blocked")


class _FakeDohSession:
    """Giả lập dns.google/resolve theo params name/type."""

    def __init__(self, answers):
        # answers: {(name, type): data} — data là chuỗi trả về, None = không có Answer
        self.answers = answers

    def get(self, url, params=None, **kwargs):
        params = params or {}
        data = self.answers.get((params.get('name'), params.get('type')))
        if data is None:
            return _FakeResp(200, {})
        return _FakeResp(200, {'Answer': [{'data': data}]})


def _ipwho_success(isp='Google LLC'):
    return _FakeResp(200, {
        'success': True,
        'country': 'United States',
        'city': 'Mountain View',
        'region': 'California',
        'connection': {'isp': isp, 'org': isp, 'asn': 15169},
    })


def _setup_hostcheck_mocks(monkeypatch, doh_answers, requests_get):
    """Tắt cache POST + mock UDP fail + DoH + requests.get."""
    monkeypatch.setattr(appmod, 'cache_get', lambda key: None)
    monkeypatch.setattr(appmod, 'cache_set', lambda key, value: None)
    monkeypatch.setattr(dns.resolver, 'Resolver', _FailingResolver)
    monkeypatch.setattr(appmod, '_DOH_HTTP', _FakeDohSession(doh_answers))
    monkeypatch.setattr(appmod.requests, 'get', requests_get)


def _post_host(host):
    client = appmod.app.test_client()
    resp = client.post('/api/check-host', json={'host': host})
    assert resp.status_code == 200
    return resp.get_json()


def test_hostcheck_ip_ptr_via_doh_when_udp_blocked(monkeypatch):
    """UDP fail + DoH trả PTR -> hostname/reverse_dns đầy đủ."""
    doh = {('8.8.8.8.in-addr.arpa.', 'PTR'): 'dns.google.'}

    def fake_get(url, **kwargs):
        assert 'ipwho.is' in url
        return _ipwho_success()

    _setup_hostcheck_mocks(monkeypatch, doh, fake_get)
    result = _post_host('8.8.8.8')
    assert result['error'] is None
    assert result['ip'] == '8.8.8.8'
    assert result['hostname'] == 'dns.google'
    assert result['reverse_dns'] == 'dns.google'
    assert result['provider'] == 'Google LLC'


def test_hostcheck_domain_resolves_via_doh_when_udp_blocked(monkeypatch):
    """Domain resolve UDP fail + DoH A thành công -> không còn 'Cannot resolve domain'."""
    doh = {
        ('google.com', 'A'): '142.250.72.14',
        ('14.72.250.142.in-addr.arpa.', 'PTR'): 'sin10s01-in-f14.1e100.net.',
    }

    def fake_get(url, **kwargs):
        assert 'ipwho.is' in url
        return _ipwho_success()

    _setup_hostcheck_mocks(monkeypatch, doh, fake_get)
    result = _post_host('google.com')
    assert result['error'] is None
    assert result['ip'] == '142.250.72.14'
    # hostname thống nhất = PTR đầy đủ, không còn là domain nhập vào
    assert result['hostname'] == 'sin10s01-in-f14.1e100.net'
    assert result['reverse_dns'] == 'sin10s01-in-f14.1e100.net'
    assert result['provider'] == 'Google LLC'


def test_hostcheck_ipwho_retry_after_timeout(monkeypatch):
    """ipwho.is timeout lần 1 -> retry lần 2 thành công, provider vẫn có."""
    doh = {('4.4.8.8.in-addr.arpa.', 'PTR'): 'dns.google.'}
    calls = {'n': 0}

    def fake_get(url, **kwargs):
        assert 'ipwho.is' in url
        calls['n'] += 1
        if calls['n'] == 1:
            raise requests.exceptions.ConnectTimeout('mock cold connect timeout')
        return _ipwho_success()

    _setup_hostcheck_mocks(monkeypatch, doh, fake_get)
    result = _post_host('8.8.4.4')
    assert calls['n'] == 2
    assert result['error'] is None
    assert result['provider'] == 'Google LLC'
    assert result['hostname'] == 'dns.google'
    assert result['reverse_dns'] == 'dns.google'


def test_hostcheck_ptr_falls_back_to_ipapi_reverse(monkeypatch):
    """UDP fail + DoH không có PTR -> dùng trường `reverse` của ip-api.com."""
    doh = {}  # DoH không trả Answer

    def fake_get(url, **kwargs):
        if 'ip-api.com' in url:
            return _FakeResp(200, {'status': 'success', 'reverse': 'one.one.one.one'})
        assert 'ipwho.is' in url
        return _ipwho_success(isp='Cloudflare, Inc.')

    _setup_hostcheck_mocks(monkeypatch, doh, fake_get)
    result = _post_host('1.1.1.1')
    assert result['error'] is None
    assert result['hostname'] == 'one.one.one.one'
    assert result['reverse_dns'] == 'one.one.one.one'
    assert result['provider'] == 'Cloudflare, Inc.'


# ---------------------------------------------------------------------------
# Mục 8 — test mới cho đợt hardening timeout (01/12/2026). Chỉ mock, không
# mạng thật, không trình duyệt. Tiền tố tên test theo từng nhóm.
# ---------------------------------------------------------------------------
import http.server
import os
import socket
import ssl
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import whois_lookup as whoismod

# --- 8.1 SSL check retry ---------------------------------------------------
# api_check_ssl: _pre_resolve_host -> 7 port check song song -> main TLS
# fetch retry tối đa 2 lần khi socket.timeout. Để cô lập đúng vòng retry
# của main fetch: mock _pre_resolve_host, _check_ssl_port, requests.get
# (redirect), subprocess.run (openssl s_client) và chỉ để
# socket.create_connection timeout theo kịch bản.


def _make_example_cert_der():
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    cert = (
        _x509.CertificateBuilder()
        .subject_name(_x509.Name([_x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')]))
        .issuer_name(_x509.Name([_x509.NameAttribute(NameOID.COMMON_NAME, 'example.com')]))
        .public_key(key.public_key())
        .serial_number(_x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(_x509.SubjectAlternativeName([_x509.DNSName('example.com')]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class _FakeRawSock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeTlsSock:
    def __init__(self, der):
        self._der = der

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getpeercert(self, binary_form=False):
        return self._der

    def get_unverified_chain(self):
        return [self._der]


class _FakeRedirectResp:
    history = []
    url = 'https://example.com/'


def _setup_sslcheck_mocks(monkeypatch, der, timeouts_before_success):
    """Mock mọi phần phụ của /api/check-ssl; create_connection timeout
    `timeouts_before_success` lần đầu rồi trả socket giả."""
    calls = {'n': 0}
    monkeypatch.setattr(appmod, '_pre_resolve_host', lambda domain, port=443, timeout=5.0: (True, None))
    monkeypatch.setattr(appmod, '_check_ssl_port', lambda domain, port: {
        'port': port, 'ok': True, 'valid': True, 'days_remaining': 365,
        'valid_to': '2027-01-01T00:00:00+00:00', 'issuer': 'Test CA',
        'subject': 'example.com', 'matched': True, 'error': None, 'error_code': None,
    })
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))])
    monkeypatch.setattr(appmod.requests, 'get', lambda *a, **k: _FakeRedirectResp())
    monkeypatch.setattr(appmod.subprocess, 'run', lambda *a, **k: SimpleNamespace(stdout=b'', returncode=0))
    monkeypatch.setattr(ssl.SSLContext, 'wrap_socket', lambda self, sock, server_hostname=None, **kw: _FakeTlsSock(der))

    def _fake_create_connection(address, timeout=None, *a, **k):
        calls['n'] += 1
        if calls['n'] <= timeouts_before_success:
            raise socket.timeout('timed out')
        return _FakeRawSock()

    monkeypatch.setattr(socket, 'create_connection', _fake_create_connection)
    return calls


def _post_ssl(domain='example.com'):
    client = appmod.app.test_client()
    resp = client.post('/api/check-ssl', json={'domain': domain})
    assert resp.status_code == 200
    return resp.get_json()


def test_sslcheck_retry_succeeds_after_one_timeout(monkeypatch):
    """Main TLS fetch timeout lần 1 -> retry lần 2 thành công, valid=True."""
    der = _make_example_cert_der()
    calls = _setup_sslcheck_mocks(monkeypatch, der, timeouts_before_success=1)
    result = _post_ssl('example.com')
    assert calls['n'] == 2, f"phải thử connect đúng 2 lần (timeout + retry), thực tế {calls['n']}"
    assert result['valid'] is True
    assert result['error'] is None
    assert result['subject'] == 'example.com'
    assert len(result['port_checks']) == 7


def test_sslcheck_timeout_twice_reports_connection_timed_out(monkeypatch):
    """Main TLS fetch timeout cả 2 lần -> valid=False, error 'Connection timed out'."""
    der = _make_example_cert_der()
    calls = _setup_sslcheck_mocks(monkeypatch, der, timeouts_before_success=99)
    result = _post_ssl('example.com')
    assert calls['n'] == 2, f"chỉ retry 1 lần (tổng 2 lần thử), thực tế {calls['n']}"
    assert result['valid'] is False
    assert result['error'] == 'Connection timed out'
    assert len(result['port_checks']) == 7


# --- 8.2 _pre_resolve_host -------------------------------------------------
# Formalize test_preresolve_check.py (script tham khảo của nhóm
# _pre_resolve_host) thành pytest, dùng mock thay cho DNS thật.


def test_preresolve_hanging_getaddrinfo_returns_within_timeout(monkeypatch):
    """getaddrinfo treo -> hàm trả về sau ~5s (timeout), không kẹt theo thread.
    Script gốc sleep 30s; ở đây sleep 8s (vẫn > timeout 5s) để thread treo
    kết thúc trước khi pytest thoát, tránh atexit chờ thread nền."""
    def _hang(*a, **k):
        time.sleep(8)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('1.2.3.4', 443))]

    monkeypatch.setattr(socket, 'getaddrinfo', _hang)
    t0 = time.perf_counter()
    ok, msg = appmod._pre_resolve_host('example.com', 443, timeout=5.0)
    elapsed = time.perf_counter() - t0
    assert ok is False
    assert msg and ('timeout' in msg.lower() or 'không phân giải' in msg.lower())
    assert elapsed < 7, f"treo: trả về sau {elapsed:.2f}s, phải < 7s"
    assert elapsed >= 4.5, f"trả về quá nhanh ({elapsed:.2f}s), timeout 5s chưa chạy?"


def test_preresolve_gaierror_reports_domain_not_found(monkeypatch):
    """getaddrinfo raise gaierror ngay -> (False, 'Domain not found')."""
    def _raise(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')

    monkeypatch.setattr(socket, 'getaddrinfo', _raise)
    assert appmod._pre_resolve_host('khong-ton-tai-xyz123.com', 443) == (False, 'Domain not found')


def test_preresolve_success_mock(monkeypatch):
    """getaddrinfo trả về ngay -> (True, None). Dùng mock, không DNS thật."""
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))])
    # L6 (01/12): stub DoH cross-check để test không gọi mạng thật.
    monkeypatch.setattr(appmod, '_doh_nxdomain', lambda domain: False)
    assert appmod._pre_resolve_host('example.com', 443) == (True, None)


# --- 8.3 WHOIS ngân sách tổng ----------------------------------------------
# lookup_domain: mỗi bước chỉ được dùng phần ngân sách còn lại
# (WHOIS_TOTAL_BUDGET_SECONDS=20). Mock mỗi nguồn "chậm nhưng tôn trọng
# timeout": ngủ đúng timeout được cấp rồi trả lỗi — tổng cộng dồn hết
# ngân sách 20s thì hàm phải dừng và trả kết quả từng phần kèm note
# tiếng Việt, không crash, không gọi mạng thật.


def test_whois_budget_returns_partial_result_with_vietnamese_note(monkeypatch):
    def _fake_net_vn(domain, timeout=4):
        time.sleep(max(0.0, timeout))
        return (None, 'mock net.vn timeout')

    def _fake_rdap_services(deadline=None):
        if deadline is not None:
            time.sleep(max(0.0, min(8.0, deadline - time.monotonic())))
        else:
            time.sleep(8)
        return {}

    def _fake_socket(domain, server, timeout=5):
        time.sleep(max(0.0, timeout))
        return (None, 'mock socket timeout')

    def _fake_fetch_html(url, timeout=12):
        time.sleep(max(0.0, timeout))
        return (None, 'mock PA timeout')

    monkeypatch.setattr(whoismod, 'fetch_whois_net_vn', _fake_net_vn)
    monkeypatch.setattr(whoismod, '_rdap_services', _fake_rdap_services)
    monkeypatch.setattr(whoismod, 'lookup_whois_socket', _fake_socket)
    monkeypatch.setattr(whoismod, 'fetch_html', _fake_fetch_html)

    t0 = time.perf_counter()
    result = whoismod.lookup_domain('budget-test-xyz123.com', include_html=False)
    elapsed = time.perf_counter() - t0

    assert elapsed < 22, f"WHOIS phải trả trong ~20s, thực tế {elapsed:.2f}s"
    assert elapsed >= 19, f"trả về quá nhanh ({elapsed:.2f}s), ngân sách 20s chưa chạy hết?"
    assert result.domain == 'budget-test-xyz123.com'
    assert result.note and 'ngân sách' in result.note and '20 giây' in result.note, \
        f"phải có note tiếng Việt về ngân sách, nhận {result.note!r}"
    assert 'WHOIS source temporarily unavailable' in result.errors


# --- 8.4 DNS History deadline ----------------------------------------------
# /api/check-dns-history: deadline tổng DNS_HISTORY_TOTAL_TIMEOUT_SECONDS=20.
# Mock mnemonic treo 30s, các nguồn khác trả nhanh (robtex có 1 bản ghi A);
# đồng thời chặn mọi HTTP thật qua _DNS_HISTORY_HTTP.


def _empty_history_source(source_id):
    def _fetch(domain, *a, **k):
        return appmod._build_history_source(
            source_id, appmod._DNS_HISTORY_SOURCE_LABELS[source_id], [], endpoint='mock')
    return _fetch


class _NoNetworkHistorySession:
    def get(self, *a, **k):
        raise AssertionError('history test không được gọi mạng thật')


def test_dnshistory_deadline_returns_partial_results(monkeypatch):
    monkeypatch.setattr(appmod, 'cache_get', lambda key: None)
    monkeypatch.setattr(appmod, 'cache_set', lambda key, value: None)
    monkeypatch.setattr(appmod, 'dns_history_cache_get', lambda key: None)
    monkeypatch.setattr(appmod, 'dns_history_cache_set', lambda key, value: None)
    monkeypatch.setattr(appmod, '_DNS_HISTORY_HTTP', _NoNetworkHistorySession())

    def _slow_mnemonic(domain, limit=1000):
        time.sleep(30)
        return appmod._build_history_source('mnemonic', 'Mnemonic PDNS', [], endpoint='mock')

    def _fast_robtex(domain, *a, **k):
        record = appmod._normalize_history_record(
            source_id='robtex', source_label='Robtex PDNS', rrclass='IN',
            rrtype='A', query='example.com', answer='93.184.216.34',
            first_seen=None, last_seen=None)
        return appmod._build_history_source('robtex', 'Robtex PDNS', [record], endpoint='mock')

    monkeypatch.setattr(appmod, '_fetch_mnemonic_history', _slow_mnemonic)
    monkeypatch.setattr(appmod, '_fetch_robtex_history', _fast_robtex)
    for attr, source_id in {
        '_fetch_urlscan_history': 'urlscan',
        '_fetch_hackertarget_history': 'hackertarget',
        '_fetch_hackertarget_dns_history': 'hackertarget_dns',
        '_fetch_subdomain_center_history': 'subdomain_center',
        '_fetch_rapiddns_history': 'rapiddns',
        '_fetch_circl_history': 'circl',
    }.items():
        monkeypatch.setattr(appmod, attr, _empty_history_source(source_id))

    client = appmod.app.test_client()
    t0 = time.perf_counter()
    resp = client.post('/api/check-dns-history', json={'domain': 'example.com'})
    elapsed = time.perf_counter() - t0

    assert resp.status_code == 200
    assert elapsed < 22, f"history phải trả trong ~20s, thực tế {elapsed:.2f}s"
    assert elapsed >= 19, f"trả về quá nhanh ({elapsed:.2f}s), deadline 20s chưa chạy hết?"
    payload = resp.get_json()
    assert 'Một số nguồn chưa kịp trả' in (payload.get('note') or ''), \
        f"phải có note 'Một số nguồn chưa kịp trả', nhận {payload.get('note')!r}"
    by_id = {source['id']: source for source in payload['sources']}
    assert by_id['mnemonic']['status'] == 'error'
    assert 'Hết thời gian chờ (20 giây)' in by_id['mnemonic']['error']
    assert by_id['robtex']['record_count'] == 1, 'nguồn nhanh (robtex) vẫn phải có dữ liệu'
    assert payload['total_records'] >= 1


# --- 8.5 Watchdog dry-run --------------------------------------------------
# Dry-run watchdog.sh trên BẢN COPY trong thư mục tạm: BASE_URL trỏ sang
# port test, run_server.sh thật được thay bằng stub chỉ ghi dấu — tuyệt đối
# không đụng server live port 2803, không đụng watchdog.state/log thật
# trong repo (script dùng $PWD nên mọi state/log đều nằm trong thư mục tạm).


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def _stage_watchdog_copy(tmp_path, base_url):
    repo = os.path.dirname(os.path.abspath(appmod.__file__))
    dest = tmp_path / 'wd'
    dest.mkdir()
    text = open(os.path.join(repo, 'watchdog.sh'), encoding='utf-8').read()
    assert 'BASE_URL="http://127.0.0.1:2803"' in text
    text = text.replace('BASE_URL="http://127.0.0.1:2803"', f'BASE_URL="{base_url}"')
    (dest / 'watchdog.sh').write_text(text, encoding='utf-8')
    (dest / 'run_server.sh').write_text(
        '#!/usr/bin/env bash\n'
        'echo "STUB-RESTART $(date +%s)" >> "$PWD/restart.marker"\n'
        'exit 0\n', encoding='utf-8')
    os.chmod(dest / 'run_server.sh', 0o755)
    return dest


def _run_watchdog(wd_dir):
    return subprocess.run(['bash', 'watchdog.sh'], cwd=str(wd_dir),
                          capture_output=True, text=True, timeout=90)


def _read_state(wd_dir):
    state = {}
    for line in (wd_dir / 'watchdog.state').read_text(encoding='utf-8').splitlines():
        if '=' in line:
            key, value = line.split('=', 1)
            state[key] = value
    return state


def _restart_count(wd_dir):
    marker = wd_dir / 'restart.marker'
    return len(marker.read_text(encoding='utf-8').splitlines()) if marker.exists() else 0


def test_watchdog_ping_fail_twice_then_restarts_once(tmp_path):
    """Dry-run: /ping chết (port đóng) — lỗi 1 lần chỉ đếm, lỗi 2 lần liên
    tiếp mới restart (stub), đúng 1 lần, PING_FAIL reset về 0."""
    wd = _stage_watchdog_copy(tmp_path, f'http://127.0.0.1:{_free_port()}')
    first = _run_watchdog(wd)
    assert first.returncode == 0
    assert _restart_count(wd) == 0, 'lỗi 1 lần chưa được restart'
    assert _read_state(wd)['PING_FAIL'] == '1'
    second = _run_watchdog(wd)
    assert second.returncode == 0
    assert _restart_count(wd) == 1, 'lỗi 2 lần liên tiếp phải restart đúng 1 lần'
    assert _read_state(wd)['PING_FAIL'] == '0'
    log = (wd / 'watchdog.log').read_text(encoding='utf-8')
    assert 'PING-FAIL' in log and 'RESTART' in log


def test_watchdog_restart_loop_capped_at_3_per_hour(tmp_path):
    """Dry-run: state đã có 3 restart trong giờ qua — lần restart tiếp bị
    chặn (exit 2, log RESTART-BLOCKED), stub run_server.sh không chạy."""
    wd = _stage_watchdog_copy(tmp_path, f'http://127.0.0.1:{_free_port()}')
    now = int(time.time())
    (wd / 'watchdog.state').write_text(
        f'PING_FAIL=0\nSSL_FAIL=0\nRESTARTS={now} {now} {now}\n', encoding='utf-8')
    assert _run_watchdog(wd).returncode == 0  # lỗi 1: đếm, chưa restart
    blocked = _run_watchdog(wd)
    assert blocked.returncode == 2, 'đủ 3 restart/giờ thì lần restart tiếp phải bị chặn (exit 2)'
    assert _restart_count(wd) == 0, 'bị chặn thì stub run_server.sh không được chạy'
    log = (wd / 'watchdog.log').read_text(encoding='utf-8')
    assert 'RESTART-BLOCKED' in log


class _StubAppServer(http.server.BaseHTTPRequestHandler):
    """Server giả: /ping 200 nhưng /api/check-ssl 500 (sống nhưng SSL check lỗi)."""

    def do_GET(self):
        if self.path == '/ping':
            self._reply(200, b'OK')
        else:
            self._reply(404, b'not found')

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        self.rfile.read(length)
        if self.path == '/api/check-ssl':
            self._reply(500, b'{}')
        else:
            self._reply(404, b'not found')

    def _reply(self, code, body):
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_watchdog_ssl_fail_twice_then_restarts(tmp_path):
    """Dry-run: /ping 200 nhưng /api/check-ssl 500 — lỗi 1 lần chỉ đếm,
    lỗi 2 lần liên tiếp mới restart (stub), SSL_FAIL reset về 0."""
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _StubAppServer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        wd = _stage_watchdog_copy(tmp_path, f'http://127.0.0.1:{port}')
        first = _run_watchdog(wd)
        assert first.returncode == 0
        assert _restart_count(wd) == 0, 'lỗi SSL 1 lần chưa được restart'
        assert _read_state(wd)['SSL_FAIL'] == '1'
        second = _run_watchdog(wd)
        assert second.returncode == 0
        assert _restart_count(wd) == 1, 'lỗi SSL 2 lần liên tiếp phải restart đúng 1 lần'
        assert _read_state(wd)['SSL_FAIL'] == '0'
        log = (wd / 'watchdog.log').read_text(encoding='utf-8')
        assert 'PING-OK' in log and 'SSL-FAIL' in log and 'RESTART' in log
    finally:
        server.shutdown()
        server.server_close()
