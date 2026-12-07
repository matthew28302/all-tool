"""Unit test cho parse/classification DNS + Email-auth (P1-6, P1-7, P3-8).

Nguyên tắc: mock ở biên mạng (dns.resolver / DoH HTTP), không gọi mạng thật.
"""
import json
import uuid
import warnings

import dns.exception
import dns.resolver
import pytest
import requests

import app as app_module


# ---------- helpers ----------

class FakeResolver:
    """Giả dns.resolver.Resolver: resolve() ném exception đã cấu hình."""

    def __init__(self, behavior, *args, **kwargs):
        self._behavior = behavior
        self.cache = None
        self.nameservers = []
        self.timeout = 3
        self.lifetime = 3

    def resolve(self, domain, record_type):
        outcome = self._behavior
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _patch_resolver(monkeypatch, behavior):
    monkeypatch.setattr(
        dns.resolver, 'Resolver',
        lambda *a, **k: FakeResolver(behavior, *a, **k),
    )


class _FailingHttp:
    """Giả _DOH_HTTP luôn lỗi — dùng khi test đường UDP lỗi mà không
    muốn fallback DoH gọi mạng thật (07/12/2026)."""

    def get(self, *a, **k):
        raise requests.ConnectionError("mock DoH down")


def _patch_doh_down(monkeypatch):
    monkeypatch.setattr(app_module, '_DOH_HTTP', _FailingHttp())


def _unique_domain():
    return f"test-{uuid.uuid4().hex[:12]}.invalid"


# ---------- P1-6: query_dns_record phân biệt no_record vs lookup_error ----------

def test_query_dns_record_nxdomain_is_no_records(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.NXDOMAIN())
    result = app_module.query_dns_record('khong-co-that.invalid', 'A', '8.8.8.8', 'Google')
    assert result['status'] == 'no_records'
    assert result['records'] == []


def test_query_dns_record_noanswer_is_no_records(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.NoAnswer())
    result = app_module.query_dns_record('example.invalid', 'MX', '8.8.8.8', 'Google')
    assert result['status'] == 'no_records'


def test_query_dns_record_timeout_is_lookup_error(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.LifetimeTimeout())
    _patch_doh_down(monkeypatch)
    result = app_module.query_dns_record('example.com', 'A', '8.8.8.8', 'Google')
    assert result['status'] == 'lookup_error'
    assert result['error_code'] == 'dns_timeout'


def test_query_dns_record_no_nameservers_is_lookup_error(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.NoNameservers())
    _patch_doh_down(monkeypatch)
    result = app_module.query_dns_record('example.com', 'A', '8.8.8.8', 'Google')
    assert result['status'] == 'lookup_error'
    assert result['error_code'] == 'dns_no_nameservers'


def test_query_dns_record_generic_exception_is_lookup_error(monkeypatch):
    _patch_resolver(monkeypatch, OSError('Operation not permitted'))
    _patch_doh_down(monkeypatch)
    result = app_module.query_dns_record('example.com', 'A', '8.8.8.8', 'Google')
    assert result['status'] == 'lookup_error'


def test_check_dns_fast_all_lookup_error_sets_flag(monkeypatch):
    monkeypatch.setattr(
        app_module, 'query_dns_record',
        lambda domain, rt, ip, name: {
            'server_name': name, 'ip': ip, 'record_type': rt,
            'status': 'lookup_error', 'records': [], 'error_code': 'dns_timeout',
        },
    )
    monkeypatch.setattr(
        app_module, 'check_dnssec_fast',
        lambda domain: {'enabled': False, 'valid': False, 'status': 'Check failed', 'details': {}},
    )
    result = app_module.check_dns_fast('example.com', ['A'])
    assert result['summary']['lookup_error'] is True
    assert result['summary']['responded_resolvers'] == 0
    assert result['dns_records']['A']['error_rate'] == f"{len(app_module.DNS_SERVERS)}/{len(app_module.DNS_SERVERS)}"
    assert result['dns_records']['A']['success_rate'] == f"0/{len(app_module.DNS_SERVERS)}"


def test_check_dns_fast_mixed_result_is_not_lookup_error(monkeypatch):
    def fake_query(domain, rt, ip, name):
        if name == 'Google Public DNS':
            return {'server_name': name, 'ip': ip, 'record_type': rt,
                    'status': 'success', 'records': ['93.184.216.34']}
        return {'server_name': name, 'ip': ip, 'record_type': rt,
                'status': 'lookup_error', 'records': [], 'error_code': 'dns_timeout'}

    monkeypatch.setattr(app_module, 'query_dns_record', fake_query)
    monkeypatch.setattr(
        app_module, 'check_dnssec_fast',
        lambda domain: {'enabled': False, 'valid': False, 'status': 'Not enabled', 'details': {}},
    )
    result = app_module.check_dns_fast('example.com', ['A'])
    assert result['summary']['lookup_error'] is False
    assert result['summary']['responded_resolvers'] == 1


# ---------- P1-6: check-dns-basic (DoH fallback) ----------

def test_build_dns_basic_result_doh_failure_is_lookup_error(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.LifetimeTimeout())
    monkeypatch.setattr(
        app_module._DOH_HTTP, 'get',
        lambda *a, **k: (_ for _ in ()).throw(requests.exceptions.ConnectionError('blocked')),
    )
    result = app_module.build_dns_basic_result(_unique_domain(), ['A', 'MX'],
                                              include_dnssec=False, include_ssl=False)
    assert result['records']['A']['status'] == 'lookup_error'
    assert result['records']['MX']['status'] == 'lookup_error'
    assert result['dns_lookup_error'] is True
    assert set(result['lookup_error_types']) == {'A', 'MX'}


def test_build_dns_basic_result_noanswer_is_no_record(monkeypatch):
    """UDP NoAnswer + DoH 200 không Answer -> 'no_record' (không phải lỗi)."""
    _patch_resolver(monkeypatch, dns.resolver.NoAnswer())

    class FakeResp:
        status_code = 200

        def json(self):
            return {'Status': 0}  # không có 'Answer'

    monkeypatch.setattr(app_module._DOH_HTTP, 'get', lambda *a, **k: FakeResp())
    result = app_module.build_dns_basic_result(_unique_domain(), ['A'],
                                              include_dnssec=False, include_ssl=False)
    assert result['records']['A']['status'] == 'no_record'
    assert result['dns_lookup_error'] is False


# ---------- P1-7: email-auth ----------

def test_resolve_email_auth_record_noanswer_is_not_found(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.NoAnswer())
    result = app_module._resolve_email_auth_record('example.com', 'TXT')
    assert result['status'] == 'not_found'


def test_resolve_email_auth_record_timeout_is_error_with_code(monkeypatch):
    _patch_resolver(monkeypatch, dns.resolver.LifetimeTimeout())
    result = app_module._resolve_email_auth_record('example.com', 'TXT')
    assert result['status'] == 'error'
    assert result['error_code'] == 'dns_timeout'
    assert 'error' not in result  # không lộ str(e)


def test_api_check_email_auth_all_dns_error(monkeypatch):
    """Cả SPF/DMARC/MX đều lỗi tầng DNS -> cờ dns_lookup_error, không kết luận not_found."""
    def fake_resolve(name, record_type):
        return {'name': name, 'type': record_type, 'status': 'error',
                'records': [], 'error_code': 'dns_timeout'}

    monkeypatch.setattr(app_module, '_resolve_email_auth_record', fake_resolve)
    client = app_module.app.test_client()
    resp = client.post('/api/check-email-auth', json={'domain': _unique_domain()})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['dns_lookup_error'] is True
    assert data['spf']['status'] == 'lookup_error'
    assert data['dmarc']['status'] == 'lookup_error'
    assert data['mx_status'] == 'lookup_error'  # E1 (30/11): thống nhất từ vựng — 'error' tầng DNS -> 'lookup_error' như SPF/DMARC
    assert data['auth_coverage']['found'] == 0


def test_api_check_dns_all_lookup_error(monkeypatch):
    """POST /api/check-dns khi 0 resolver phản hồi -> summary.lookup_error=True."""
    monkeypatch.setattr(
        app_module, 'query_dns_record',
        lambda domain, rt, ip, name: {
            'server_name': name, 'ip': ip, 'record_type': rt,
            'status': 'lookup_error', 'records': [], 'error_code': 'dns_timeout',
        },
    )
    monkeypatch.setattr(
        app_module, 'check_dnssec_fast',
        lambda domain: {'enabled': False, 'valid': False, 'status': 'Check failed', 'details': {}},
    )
    client = app_module.app.test_client()
    resp = client.post('/api/check-dns', json={'domain': _unique_domain(), 'record_types': ['A']})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['summary']['lookup_error'] is True
    assert data['summary']['responded_resolvers'] == 0


# ---------- P3-8: lỗi 500 có cấu trúc, không lộ nội bộ ----------

def test_api_error_is_structured_and_hides_detail():
    with app_module.app.test_request_context():
        resp, status = app_module._api_error(ValueError('DB password=hunter2 leaked?'), 'TEST')
        assert status == 500
        body = json.loads(resp.get_data(as_text=True))
        assert body['error']['code'] == 'TEST'
        assert body['error']['message']
        assert 'hunter2' not in json.dumps(body)
        assert 'DB password' not in json.dumps(body)
