"""Tests cho fallback DoH của query_dns_record detail mode (07/12/2026).

Bối cảnh: check_dns_fast() tra 25 public resolver bằng UDP trực tiếp.
Trên máy chặn UDP/53 (máy ảo demo) tất cả đều timeout nên bảng detail
hiện 0/25 và banner "Không kiểm tra được DNS" — kể cả domain có bản
ghi thật (neopay.vn có A 104.21.22.176 / 172.67.205.248 qua DoH).
Giờ UDP lỗi mạng thì thử lại qua DoH JSON công khai với các resolver
có hỗ trợ (Google 8.8.8.8/8.8.4.4, Cloudflare 1.1.1.1/1.0.0.1);
resolver khác không có DoH JSON thì vẫn lookup_error như cũ.

Các test này mock cả hai tầng (UDP qua dns.resolver.Resolver giả,
DoH qua appmod._DOH_HTTP giả) nên không cần mạng thật.
"""
import dns.exception
import dns.resolver

import app as appmod


class _FakeResp:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


def _resolver_cls(mode):
    """mode: 'answer' / 'noanswer' / 'nxdomain' / 'timeout'."""

    class _FakeResolver:
        def __init__(self, *args, **kwargs):
            self.cache = None
            self.nameservers = []
            self.timeout = 3
            self.lifetime = 3

        def resolve(self, domain, rdtype, *args, **kwargs):
            if mode == 'answer':
                return ['104.21.22.176', '172.67.205.248']
            if mode == 'noanswer':
                raise dns.resolver.NoAnswer("mock no answer")
            if mode == 'nxdomain':
                raise dns.resolver.NXDOMAIN("mock NXDOMAIN")
            if mode == 'timeout':
                raise dns.resolver.Timeout("mock UDP blocked")
            raise AssertionError(f"unknown mode {mode!r}")

    return _FakeResolver


def _run(monkeypatch, udp_mode, doh_payload=None, doh_status=200):
    monkeypatch.setattr(dns.resolver, 'Resolver', _resolver_cls(udp_mode))
    calls = []

    class _FakeHttp:
        def get(self, url, params=None, headers=None, timeout=None):
            calls.append((url, params))
            return _FakeResp(doh_status, doh_payload)

    monkeypatch.setattr(appmod, '_DOH_HTTP', _FakeHttp())
    return calls


def test_udp_timeout_google_falls_back_to_doh_success(monkeypatch):
    calls = _run(monkeypatch, 'timeout', {
        'Status': 0,
        'Answer': [
            {'name': 'neopay.vn.', 'type': 1, 'TTL': 300, 'data': '104.21.22.176'},
            {'name': 'neopay.vn.', 'type': 1, 'TTL': 300, 'data': '172.67.205.248'},
        ],
    })
    r = appmod.query_dns_record('neopay.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'success'
    assert r['records'] == ['104.21.22.176', '172.67.205.248']
    assert r['via'] == 'doh'
    assert calls and calls[0][0] == 'https://dns.google/resolve'
    assert calls[0][1] == {'name': 'neopay.vn', 'type': 'A'}


def test_udp_timeout_cloudflare_falls_back_to_doh(monkeypatch):
    calls = _run(monkeypatch, 'timeout', {
        'Status': 0,
        'Answer': [{'name': 'neopay.vn', 'type': 1, 'TTL': 300, 'data': '104.21.22.176'}],
    })
    r = appmod.query_dns_record('neopay.vn', 'A', '1.1.1.1', 'Cloudflare DNS')
    assert r['status'] == 'success'
    assert r['records'] == ['104.21.22.176']
    assert calls[0][0] == 'https://cloudflare-dns.com/dns-query'


def test_doh_no_answer_means_no_records(monkeypatch):
    _run(monkeypatch, 'timeout', {'Status': 0})
    r = appmod.query_dns_record('neopay.vn', 'TXT', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'no_records'
    assert r['records'] == []


def test_doh_nxdomain_means_no_records(monkeypatch):
    _run(monkeypatch, 'timeout', {'Status': 3})
    r = appmod.query_dns_record('khong-co-domain-nay-12345.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'no_records'


def test_doh_servfail_stays_lookup_error(monkeypatch):
    _run(monkeypatch, 'timeout', {'Status': 2})
    r = appmod.query_dns_record('neopay.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'lookup_error'


def test_doh_http_error_stays_lookup_error(monkeypatch):
    _run(monkeypatch, 'timeout', {}, doh_status=500)
    r = appmod.query_dns_record('neopay.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'lookup_error'


def test_non_doh_resolver_stays_lookup_error_without_doh_call(monkeypatch):
    calls = _run(monkeypatch, 'timeout', {'Status': 0, 'Answer': []})
    r = appmod.query_dns_record('neopay.vn', 'A', '208.67.222.222', 'OpenDNS')
    assert r['status'] == 'lookup_error'
    assert calls == []


def test_udp_success_never_calls_doh(monkeypatch):
    calls = _run(monkeypatch, 'answer')
    r = appmod.query_dns_record('neopay.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'success'
    assert r['records'] == ['104.21.22.176', '172.67.205.248']
    assert calls == []


def test_udp_nxdomain_never_calls_doh(monkeypatch):
    calls = _run(monkeypatch, 'nxdomain')
    r = appmod.query_dns_record('khong-co-domain-nay-12345.vn', 'A', '8.8.8.8', 'Google Public DNS')
    assert r['status'] == 'no_records'
    assert calls == []
