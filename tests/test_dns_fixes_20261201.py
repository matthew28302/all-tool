"""Tests cho đợt sửa nhóm DNS 01/12/2026 — chỉ chạy local.

Phạm vi (theo báo cáo rà soát 01/12): N2 (Bulk DNS đếm "Không có IP"
ra số âm), L4 (cache giữ kết quả WHOIS lỗi từng phần 300s), L6
(domain không tồn tại không được nhận diện vì DNS máy ảo trả IP
wildcard — đối chiếu thêm với DoH).
Tên test có tiền tố dnsfix_ để không đụng test của agent khác.
"""
import os
import socket

import app as appmod
import whois_lookup as whoismod


# --- N2: Bulk DNS "Không có IP" -------------------------------------------
# Logic đếm nằm ở frontend (static/js/main.js); test này (a) khóa công thức
# đếm trực tiếp từng dòng bằng static check, (b) mô phỏng công thức đó
# trên đúng fixture gây lỗi trong bulk12_cold.json: cnn.com có IP nhưng
# NS lỗi nên lookup_error=true — công thức cũ (tổng − Có IP − lookup_err)
# trừ trùng ra số âm, công thức mới phải ra >= 0.

_BULK12_LIKE = [
    # domain, ip, lookup_error — 12 dòng, 6 có IP, 7 lookup_error,
    # overlap 3 dòng (cnn/nytimes/stackoverflow có IP nhưng NS lỗi).
    # Công thức cũ: 12 − 6 − 7 = −1 (khớp bulk12_cold.json: −1 qua API,
    # −3 trên trình duyệt). Công thức mới đếm trực tiếp: tiktok + yahoo.
    ("bbc.com", "151.101.0.81", False),
    ("cnn.com", "151.101.195.5", True),   # có IP nhưng NS lỗi -> bị trừ trùng
    ("nytimes.com", "151.101.193.164", True),
    ("reddit.com", "151.101.65.140", False),
    ("twitch.tv", "-", True),
    ("stackoverflow.com", "151.101.1.69", True),
    ("linkedin.com", "-", True),
    ("instagram.com", "157.240.211.174", False),
    ("tiktok.com", "-", False),
    ("bing.com", "-", True),
    ("yahoo.com", "-", False),
    ("ebay.com", "-", True),
]


def _missing_new(rows):
    """Mirror công thức mới trong main.js: đếm trực tiếp từng dòng."""
    return sum(1 for _d, ip, err in rows
               if (not ip or ip == '-') and not err)


def _missing_old(rows):
    """Công thức cũ trong main.js (trước 01/12) — chỉ để chứng minh bug."""
    resolved = sum(1 for _d, ip, _e in rows if ip and ip != '-')
    lookup_err = sum(1 for _d, _i, e in rows if e)
    return len(rows) - resolved - lookup_err


def test_dnsfix_n2_missing_count_never_negative():
    assert _missing_old(_BULK12_LIKE) == -1, "fixture phải tái hiện được số âm cũ"
    assert _missing_new(_BULK12_LIKE) == 2
    assert _missing_new(_BULK12_LIKE) >= 0


def test_dnsfix_n2_main_js_uses_direct_count():
    js_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           'static', 'js', 'main.js')
    src = open(js_path, encoding='utf-8').read()
    assert "aggregated.length - resolvedCount - lookupErrCount" not in src
    assert "(data.count || results.length || 0) - resolved - lookupErr" not in src
    assert "(!item.ip || item.ip === '-') && !item.lookup_error" in src


# --- L4: WHOIS lỗi từng phần không được cache -------------------------------
# Gọi /api/whois 2 lần cùng body: lần 1 mock trả kết quả từng phần
# (errors + note), lần 2 mock trả đủ dữ liệu. Nếu guard L4 đúng, lần 2
# phải trả dữ liệu tươi (cached=false), không dính kết quả lỗi lần 1.


def _whois_result(domain, *, errors, note, creation=None, expiry=None,
                  registrar=None):
    return whoismod.WhoisResult(
        domain=domain, source_url='https://whois.net.vn', status_line=None,
        creation_date=creation, expiry_date=expiry, delete_state_date=None,
        free_date=None, registrant_name=None, registrar_name=registrar,
        registrar_iana_id=None, registrar_abuse_contact_email=None,
        registrar_abuse_contact_phone=None, domain_status=None,
        registry_lock=None, name_servers=[], raw_html=None,
        errors=errors, note=note)


def test_dnsfix_l4_whois_partial_result_not_cached(monkeypatch):
    domain = 'l4-test-xyz123.com'
    calls = {'n': 0}

    def _fake_lookup(d, include_html=False):
        calls['n'] += 1
        if calls['n'] == 1:
            return _whois_result(d, errors=['WHOIS source temporarily unavailable'],
                                 note='Đã hết ngân sách 20 giây — kết quả từng phần.')
        return _whois_result(d, errors=[], note=None, creation='1997-09-15',
                             expiry='2028-09-14', registrar='MarkMonitor Inc.')

    monkeypatch.setattr(appmod.whois_lookup, 'lookup_domain', _fake_lookup)
    client = appmod.app.test_client()
    body = {'domain': domain, 'include_html': False}

    first = client.post('/api/whois', json=body).get_json()
    assert first.get('errors'), "lần 1 phải là kết quả lỗi từng phần"
    assert first.get('note')

    second = client.post('/api/whois', json=body).get_json()
    assert second.get('cached') is not True, "kết quả lỗi từng phần không được cache"
    assert second.get('creation_date') == '1997-09-15'
    assert second.get('expiry_date') == '2028-09-14'
    assert second.get('registrar_name') == 'MarkMonitor Inc.'
    assert second.get('errors') == []
    assert calls['n'] == 2, "lần 2 phải gọi lại lookup_domain thay vì trả cache"


def test_dnsfix_l4_whois_full_result_still_cached(monkeypatch):
    """Kết quả WHOIS đầy đủ (không errors/note) vẫn được cache như cũ."""
    domain = 'l4-full-xyz123.com'
    calls = {'n': 0}

    def _fake_lookup(d, include_html=False):
        calls['n'] += 1
        return _whois_result(d, errors=[], note=None, creation='1997-09-15',
                             expiry='2028-09-14', registrar='MarkMonitor Inc.')

    monkeypatch.setattr(appmod.whois_lookup, 'lookup_domain', _fake_lookup)
    client = appmod.app.test_client()
    body = {'domain': domain, 'include_html': False}

    client.post('/api/whois', json=body)
    second = client.post('/api/whois', json=body).get_json()
    assert second.get('cached') is True
    assert calls['n'] == 1


# --- L6 (cache): response bulk có item lỗi không được cache ---------------
# Guard E8 mở rộng: bất kỳ item nào trong `results` có `error`
# non-empty thì response là kết quả từng phần, không cache — nếu không,
# Bulk SSL tra domain không tồn tại đúng lúc DoH chập chờn sẽ cache lỗi
# 'connection reset' 300s dù DoH đã hồi phục. Test ở tầng decorator
# với endpoint giả để không cần mạng thật.


def test_dnsfix_l6_bulk_result_with_item_error_not_cached(monkeypatch):
    import flask

    calls = {'n': 0}
    dummy = flask.Flask(__name__)

    @dummy.route('/fake-bulk', methods=['POST'])
    @appmod._cached_post_api()
    def _fake_bulk():
        calls['n'] += 1
        return flask.jsonify({
            'results': [
                {'domain': 'khong-ton-tai-xyz123.com', 'error': 'Domain not found'},
                {'domain': 'google.com', 'error': None},
            ]}), 200

    # Chạy decorator trên cache thật của app (cache_get/cache_set dùng
    # chung _cache); body khác nhau giữa 2 test nên không đụng key.
    client = dummy.test_client()
    first = client.post('/fake-bulk', json={'domains': ['khong-ton-tai-xyz123.com']})
    assert first.status_code == 200
    second = client.post('/fake-bulk', json={'domains': ['khong-ton-tai-xyz123.com']})
    assert second.get_json().get('cached') is not True
    assert calls['n'] == 2, "response có item lỗi phải chạy lại, không trả cache"


def test_dnsfix_l6_bulk_result_all_ok_still_cached(monkeypatch):
    import flask

    calls = {'n': 0}
    dummy = flask.Flask(__name__)

    @dummy.route('/fake-bulk-ok', methods=['POST'])
    @appmod._cached_post_api()
    def _fake_bulk_ok():
        calls['n'] += 1
        return flask.jsonify({
            'results': [{'domain': 'google.com', 'error': None}]}), 200

    client = dummy.test_client()
    client.post('/fake-bulk-ok', json={'domains': ['google.com']})
    second = client.post('/fake-bulk-ok', json={'domains': ['google.com']})
    assert second.get_json().get('cached') is True
    assert calls['n'] == 1


# --- L6: _pre_resolve_host đối chiếu DoH ------------------------------------
# getaddrinfo mock trả về thành công (mô phỏng DNS máy ảo trả wildcard
# 198.18.68.x cho mọi tên); _doh_nxdomain mock quyết định kết quả.


def _ok_getaddrinfo(*a, **k):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '',
             ('198.18.68.153', 443))]


def test_dnsfix_l6_doh_nxdomain_reports_not_found(monkeypatch):
    monkeypatch.setattr(socket, 'getaddrinfo', _ok_getaddrinfo)
    monkeypatch.setattr(appmod, '_doh_nxdomain', lambda domain: True)
    assert appmod._pre_resolve_host('khong-ton-tai-xyz123.com', 443) == (False, 'Domain not found')


def test_dnsfix_l6_doh_has_answer_keeps_resolved(monkeypatch):
    monkeypatch.setattr(socket, 'getaddrinfo', _ok_getaddrinfo)
    monkeypatch.setattr(appmod, '_doh_nxdomain', lambda domain: False)
    assert appmod._pre_resolve_host('google.com', 443) == (True, None)


def test_dnsfix_l6_doh_inconclusive_fails_open(monkeypatch):
    """DoH lỗi/không kết luận được -> giữ kết quả resolve local (fail-open),
    không báo sai domain thật là không tồn tại."""
    monkeypatch.setattr(socket, 'getaddrinfo', _ok_getaddrinfo)
    monkeypatch.setattr(appmod, '_doh_nxdomain', lambda domain: None)
    assert appmod._pre_resolve_host('google.com', 443) == (True, None)


class _FakeDohResp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class _FakeDohSession:
    def __init__(self, payload=None, status_code=200, exc=None):
        self._payload = payload
        self._status_code = status_code
        self._exc = exc

    def get(self, url, params=None, **kwargs):
        if self._exc is not None:
            raise self._exc
        return _FakeDohResp(self._status_code, self._payload)


def test_dnsfix_l6_doh_nxdomain_status3(monkeypatch):
    monkeypatch.setattr(appmod, '_DOH_HTTP',
                        _FakeDohSession({'Status': 3, 'Question': []}))
    assert appmod._doh_nxdomain('khong-ton-tai-xyz123.com') is True


def test_dnsfix_l6_doh_nxdomain_status0_with_answer(monkeypatch):
    monkeypatch.setattr(appmod, '_DOH_HTTP',
                        _FakeDohSession({'Status': 0, 'Answer': [{'data': '142.251.214.174'}]}))
    assert appmod._doh_nxdomain('google.com') is False


def test_dnsfix_l6_doh_nxdomain_http_error_is_none(monkeypatch):
    monkeypatch.setattr(appmod, '_DOH_HTTP', _FakeDohSession({}, status_code=500))
    assert appmod._doh_nxdomain('google.com') is None


def test_dnsfix_l6_doh_nxdomain_nodata_is_none(monkeypatch):
    """Status 0 nhưng không có Answer (NODATA — domain có thể tồn tại
    nhưng không có A) -> không kết luận, fail-open."""
    monkeypatch.setattr(appmod, '_DOH_HTTP', _FakeDohSession({'Status': 0}))
    assert appmod._doh_nxdomain('google.com') is None
