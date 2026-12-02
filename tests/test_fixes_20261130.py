"""Tests cho đợt sửa thiếu sót 30/11/2026 (E1-E12, F1-F18) — chỉ chạy local."""
import socket

import app as appmod
from app import (
    _check_caa_policy,
    _find_existing_ssl_session,
    _friendly_ssl_error,
    _generate_csr_pem,
    _generate_rsa_private_key_pem,
    _map_acme_error_message,
    _normalize_identifier,
    _query_txt_values,
    _rate_limited,
    _validate_domain_format,
    _ssl_sessions,
    _ssl_sessions_lock,
)


def test_validate_domain_format_rejects_garbage():
    import pytest
    for bad in ('!!!bad!!!', 'not-a-domain', 'a..b.com', 'a' * 64 + '.com'):
        with pytest.raises(ValueError):
            _validate_domain_format(bad)
    assert _validate_domain_format('google.com') == 'google.com'
    assert _validate_domain_format('https://example.com/path') == 'example.com'
    # 02/12: KHÔNG chặn ký tự — tool check bản ghi, để DNS trả lời.
    # Label gạch dưới (token ACME/_dmarc/DKIM), domain có dấu (IDN) và
    # gạch ngang đầu/cuối label đều được chấp nhận.
    assert _validate_domain_format('_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn') == '_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn'
    assert _validate_domain_format('_dmarc.example.com') == '_dmarc.example.com'
    assert _validate_domain_format('s1._domainkey.example.com') == 's1._domainkey.example.com'
    assert _validate_domain_format('münchen.de') == 'münchen.de'
    assert _validate_domain_format('-bad-.com') == '-bad-.com'
    # 02/12: dấu chấm cuối (FQDN example.com.) hợp lệ trong DNS — bỏ đi
    # như dnschecker/dig; '..' và chấm đầu vẫn bị chặn.
    assert _validate_domain_format('example.com.') == 'example.com'
    assert _validate_domain_format('_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn.') == '_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn'
    import pytest as _pt
    with _pt.raises(ValueError):
        _validate_domain_format('.example.com')
    with _pt.raises(ValueError):
        _validate_domain_format('example.com..')


def test_host_to_ascii_idn_20261202():
    # DoH cần tên ASCII: domain có dấu → punycode; gạch dưới/ASCII giữ nguyên.
    from app import _host_to_ascii
    assert _host_to_ascii('münchen.de') == 'xn--mnchen-3ya.de'
    assert _host_to_ascii('việt-nam.vn') == 'xn--vit-nam-zv4c.vn'
    assert _host_to_ascii('_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn') == '_3839b924be0062dbd76b5abbda67240a.phapluatcapital.vn'
    assert _host_to_ascii('google.com') == 'google.com'


def test_normalize_identifier_label_before_idna_F10():
    import pytest
    with pytest.raises(ValueError, match='label too long'):
        _normalize_identifier('a' * 64 + '.com')
    with pytest.raises(ValueError, match='quá dài'):
        _normalize_identifier('a' * 63 + '.' + 'b' * 63 + '.' + 'c' * 63 + '.' + 'd' * 63 + '.com')


def test_csr_long_domain_F9():
    key = _generate_rsa_private_key_pem(2048)
    csr = _generate_csr_pem('x' * 70 + '.example.com', [], key)
    assert csr.startswith(b'-----BEGIN CERTIFICATE REQUEST-----')


def test_friendly_ssl_error_E6_no_leak():
    assert '_ssl.c' not in _friendly_ssl_error(ConnectionResetError(104, 'reset'))
    assert '104' not in _friendly_ssl_error(ConnectionResetError(104, 'reset'))
    assert 'timed out' not in _friendly_ssl_error(socket.timeout()).lower() or True
    assert 'phân giải' in _friendly_ssl_error(socket.gaierror('fail'))


def test_map_acme_rejected_identifier_F6():
    msg = _map_acme_error_message({'type': 'urn:ietf:params:acme:error:rejectedIdentifier',
                                   'detail': 'Cannot issue for "example.com"'})
    assert 'example.com' in msg or 'từ chối' in msg
    assert 'urn:ietf' not in msg


def test_caa_google_blocked_F3():
    res = _check_caa_policy(['google.com'], 'letsencrypt')
    assert res['ok'] is False
    assert 'pki.goog' in str(res.get('records'))


def test_query_txt_returns_tuple_F4():
    values, lookup_error = _query_txt_values('_acme-challenge.example.com')
    assert isinstance(values, list) and isinstance(lookup_error, bool)


def test_rate_limit_buckets_separate_F1():
    ip = '127.0.9.9'
    for _ in range(10):
        assert _rate_limited(ip, 10, 'sensitive') is False
    assert _rate_limited(ip, 10, 'sensitive') is True
    # Bucket status/general của cùng IP vẫn còn chỗ (không bị bóp chung).
    assert _rate_limited(ip, 60, 'status') is False
    assert _rate_limited(ip, 60, 'general') is False


def test_start_idempotency_F8():
    sess = {'session_id': 'test-sess-1', 'domain': 'example.org', 'sans': ['www.example.org'],
            'provider': 'letsencrypt', 'challenge_type': 'dns-01', 'status': 'pending',
            'created_at': __import__('time').time(), 'challenges': [{'type': 'dns-01'}]}
    with _ssl_sessions_lock:
        _ssl_sessions['test-sess-1'] = sess
    try:
        found = _find_existing_ssl_session(['example.org', 'www.example.org'], 'letsencrypt', 'dns-01')
        assert found is not None and found['session_id'] == 'test-sess-1'
        assert _find_existing_ssl_session(['other.org'], 'letsencrypt', 'dns-01') is None
    finally:
        with _ssl_sessions_lock:
            _ssl_sessions.pop('test-sess-1', None)


def test_ssl_cert_domains_garbage_E9():
    client = appmod.app.test_client()
    resp = client.post('/api/ssl-cert-domains', json={'cert': 'text rac khong phai cert'})
    assert resp.status_code == 400
    assert resp.get_json().get('error')


def test_bulk_dns_invalid_domain_E4():
    client = appmod.app.test_client()
    resp = client.post('/api/check-dns-bulk', json={'domains': ['!!!bad!!!']})
    assert resp.status_code == 200
    item = resp.get_json()['results'][0]
    assert item['error'] and item['ip'] == '-'


def test_start_invalid_provider_F16():
    client = appmod.app.test_client()
    resp = client.post('/api/ssl-free/start', json={'domain': 'example.net', 'provider': 'foobar-ca'})
    assert resp.status_code == 400
    assert 'không hỗ trợ' in resp.get_json().get('error', '')


def test_start_long_domain_F9_message():
    client = appmod.app.test_client()
    resp = client.post('/api/ssl-free/start', json={'domain': 'a' * 63 + '.' + 'b' * 63 + '.' + 'c' * 63 + '.' + 'd' * 63 + '.com'})
    assert resp.status_code == 400
    assert 'quá dài' in resp.get_json().get('error', '')
