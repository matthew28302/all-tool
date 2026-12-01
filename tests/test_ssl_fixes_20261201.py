"""Tests cho đợt sửa nhóm SSL 01/12/2026 (N1, L1, L2) — chỉ chạy local.

N1: /api/decode-cert decode được cert ECDSA/Ed25519 (forge client không
    đọc được khóa EC) và cert RSA như cũ.
L1: /api/check-ssl-bulk timeout 7s + retry 1 lần khi timeout (trước đây 3s,
    không retry, lúc qua lúc trượt).
L2: không có test backend trực tiếp (vendor file + JS) — kiểm bằng browser.
"""
import socket
import ssl
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

import app as app_module


def _build_cert(key, alg, cn='test.example.com'):
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'All-Tool Test'),
        x509.NameAttribute(NameOID.COUNTRY_NAME, 'VN'),
    ])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=89))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn), x509.DNSName('www.example.com')]),
            critical=False,
        )
    )
    return builder.sign(key, alg)


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


# ---------------- N1: /api/decode-cert ----------------

def test_decode_cert_ecdsa_p256():
    """N1: cert ECDSA P-256 decode đủ trường (forge client lỗi OID is not RSA)."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _build_cert(key, hashes.SHA256())
    client = app_module.app.test_client()
    resp = client.post('/api/decode-cert', json={'pem': _pem(cert)})
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    assert data['key_type'] == 'ECDSA P-256'
    assert data['subject']['CN'] == 'test.example.com'
    assert data['subject']['O'] == 'All-Tool Test'
    assert data['subject']['C'] == 'VN'
    assert data['issuer']['CN'] == 'test.example.com'
    assert data['sans'] == ['test.example.com', 'www.example.com']
    assert data['signature_algorithm'] == 'ECDSA-SHA256'
    assert data['version'] == 3
    assert 88 <= data['days_remaining'] <= 89
    assert ':' in data['serial']


def test_decode_cert_rsa_still_works():
    """N1: cert RSA vẫn decode bình thường."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _build_cert(key, hashes.SHA256())
    client = app_module.app.test_client()
    resp = client.post('/api/decode-cert', json={'pem': _pem(cert)})
    assert resp.status_code == 200, resp.get_json()
    data = resp.get_json()
    assert data['key_type'] == 'RSA 2048 bits'
    assert data['subject']['CN'] == 'test.example.com'
    assert data['signature_algorithm'] == 'SHA256withRSA'


def test_decode_cert_ed25519():
    """N1: cert Ed25519 cũng decode được (forge cũng không đọc được)."""
    key = ed25519.Ed25519PrivateKey.generate()
    cert = _build_cert(key, None)
    client = app_module.app.test_client()
    resp = client.post('/api/decode-cert', json={'pem': _pem(cert)})
    assert resp.status_code == 200, resp.get_json()
    assert resp.get_json()['key_type'] == 'Ed25519'


def test_decode_cert_garbage_400():
    client = app_module.app.test_client()
    resp = client.post('/api/decode-cert', json={'pem': 'hello world'})
    assert resp.status_code == 400
    resp = client.post('/api/decode-cert', json={})
    assert resp.status_code == 400


# ---------------- L1: bulk SSL timeout + retry ----------------

def _make_der_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _build_cert(key, hashes.SHA256(), cn='bulk.example.com')
    return cert.public_bytes(serialization.Encoding.DER)


class _FakeSSock:
    def __init__(self, der):
        self._der = der

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def getpeercert(self, binary_form=False):
        return self._der


class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeCtx:
    def __init__(self, der):
        self._der = der

    def wrap_socket(self, sock, server_hostname=None):
        return _FakeSSock(self._der)


def _patch_bulk_transport(monkeypatch, der, fail_times):
    """Giả lập TCP/TLS: create_connection timeout `fail_times` lần đầu rồi OK."""
    calls = {'n': 0, 'timeouts': []}

    def fake_create_connection(addr, timeout=None):
        calls['n'] += 1
        calls['timeouts'].append(timeout)
        if calls['n'] <= fail_times:
            raise socket.timeout('timed out')
        return _FakeSock()

    monkeypatch.setattr(app_module, '_pre_resolve_host',
                        lambda domain, port=443, timeout=5.0: (True, None))
    monkeypatch.setattr(socket, 'create_connection', fake_create_connection)
    monkeypatch.setattr(ssl, 'create_default_context', lambda: _FakeCtx(der))
    return calls


def test_bulk_ssl_retries_once_on_timeout(monkeypatch):
    """L1: timeout lần 1 -> retry -> thành công, không báo lỗi sai."""
    der = _make_der_cert()
    calls = _patch_bulk_transport(monkeypatch, der, fail_times=1)
    client = app_module.app.test_client()
    resp = client.post('/api/check-ssl-bulk', json={'domains': ['retry-test.example.com']})
    assert resp.status_code == 200
    result = resp.get_json()['results'][0]
    assert result['error'] is None, result
    assert result['days_remaining'] is not None
    assert calls['n'] == 2  # 1 lần timeout + 1 lần retry thành công
    assert calls['timeouts'] == [7, 7]  # timeout đã nâng từ 3s lên 7s


def test_bulk_ssl_timeout_twice_reports_timeout_not_other_error(monkeypatch):
    """L1: timeout cả 2 lần -> báo đúng thông báo timeout (tách khỏi lỗi khác)."""
    der = _make_der_cert()
    calls = _patch_bulk_transport(monkeypatch, der, fail_times=2)
    client = app_module.app.test_client()
    resp = client.post('/api/check-ssl-bulk', json={'domains': ['timeout-test.example.com']})
    assert resp.status_code == 200
    result = resp.get_json()['results'][0]
    assert result['error'] is not None
    assert 'timeout' in result['error'].lower()
    assert calls['n'] == 2  # đúng 1 lần retry, không retry vô hạn
