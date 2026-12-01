"""Unit test cho parse SSL / cert validity (P1-8 deprecation, P3-7).

Tạo cert tự ký bằng cryptography rồi kiểm tra helper _cert_validity và
_ssl_cert_domains — không cần mạng, không cần cert thật.
"""
import warnings
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import app as app_module


def _make_cert(domains):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domains[0]),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'All-Tool Test'),
    ])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=89))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(d) for d in domains]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


@pytest.fixture(scope='module')
def cert_and_pem():
    cert, _key = _make_cert(['example.com', 'www.example.com'])
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return cert, pem


def test_cert_validity_returns_aware_datetimes(cert_and_pem):
    cert, _pem = cert_and_pem
    valid_from, valid_to = app_module._cert_validity(cert)
    assert valid_from.tzinfo is not None
    assert valid_to.tzinfo is not None
    assert valid_to > valid_from
    assert (valid_to - valid_from).days == 90


def test_cert_validity_emits_no_deprecation_warning(cert_and_pem):
    """Truy cập *_utc không được kích hoạt CryptographyDeprecationWarning."""
    from cryptography.utils import CryptographyDeprecationWarning

    cert, _pem = cert_and_pem
    with warnings.catch_warnings():
        warnings.simplefilter('error', CryptographyDeprecationWarning)
        app_module._cert_validity(cert)


def test_ssl_cert_domains_extracts_san_and_expiry(cert_and_pem):
    _cert, pem = cert_and_pem
    domains, expiry = app_module._ssl_cert_domains(pem)
    assert 'example.com' in domains
    assert 'www.example.com' in domains
    assert expiry  # 'dd/mm/yyyy HH:MM UTC'


def test_ssl_cert_domains_empty_input():
    domains, expiry = app_module._ssl_cert_domains('')
    assert domains == []
    assert expiry == ''


def test_ssl_cert_domains_garbage_input_returns_empty():
    domains, expiry = app_module._ssl_cert_domains('not a certificate at all')
    assert domains == []
    assert expiry == ''
