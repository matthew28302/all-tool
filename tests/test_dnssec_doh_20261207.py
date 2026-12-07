"""Tests cho fallback DoH của DNSSEC (07/12/2026).

Bối cảnh: check_dnssec_fast() trước đây chỉ tra DNSKEY/DS qua UDP
resolver hệ thống. Trên máy chặn UDP/53 (máy ảo demo) cả hai query
đều lỗi ngay nên mọi domain đều báo "Không kiểm tra được" — kể cả
domain thật sự không ký DNSSEC (neopay.vn: DoH trả Status 0, không
Answer cho cả DNSKEY lẫn DS) lẫn domain đã ký (cloudflare.com:
DNSKEY + DS đều có). Giờ UDP lỗi thì thử lại qua DoH (dns.google);
chỉ khi cả hai đường đều lỗi mới giữ "unknown".

Các test này mock cả hai tầng (UDP qua dns.resolver.Resolver giả,
DoH qua appmod._doh_dnssec_query giả) nên không cần mạng thật.
"""
import dns.exception
import dns.resolver

import app as appmod


class _FakeAnswer(list):
    """Giả 1 response DNS có N bản ghi."""


def _resolver_cls(behavior):
    """behavior: {'DNSKEY': ..., 'DS': ...}, mỗi giá trị 'answer' /
    'noanswer' / 'nxdomain' / 'timeout' (giống test S4)."""

    class _FakeResolver:
        def __init__(self, *args, **kwargs):
            self.cache = None
            self.timeout = 3
            self.lifetime = 3

        def use_edns(self, *args, **kwargs):
            pass

        def resolve(self, domain, rdtype, *args, **kwargs):
            mode = behavior.get(rdtype, 'noanswer')
            if mode == 'answer':
                return _FakeAnswer(['rdata1', 'rdata2'])
            if mode == 'noanswer':
                raise dns.resolver.NoAnswer(f"mock no {rdtype}")
            if mode == 'nxdomain':
                raise dns.resolver.NXDOMAIN("mock NXDOMAIN")
            if mode == 'timeout':
                raise dns.resolver.Timeout("mock UDP blocked")
            raise AssertionError(f"unknown mode {mode!r}")

    return _FakeResolver


def _run_dnssec(monkeypatch, udp_behavior, doh_behavior):
    """doh_behavior: {'DNSKEY': (present, count, error), 'DS': (...)}."""
    calls = []
    monkeypatch.setattr(dns.resolver, 'Resolver', _resolver_cls(udp_behavior))

    def _fake_doh(domain, rtype):
        calls.append(rtype)
        return doh_behavior.get(rtype, (False, 0, True))

    monkeypatch.setattr(appmod, '_doh_dnssec_query', _fake_doh)
    result = appmod.check_dnssec_fast('example.com')
    return result, calls


# --- Fallback DoH cứu được kết quả khi UDP chặn ---

def test_dnssec_doh_udp_timeout_doh_signed_is_enabled(monkeypatch):
    # Đúng trường hợp cloudflare.com trên máy ảo: UDP timeout cả hai,
    # DoH trả DNSKEY + DS -> Enabled & Signed qua đường DoH.
    result, _ = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'timeout', 'DS': 'timeout'},
        {'DNSKEY': (True, 2, False), 'DS': (True, 1, False)})
    assert result['enabled'] is True
    assert result['valid'] is True
    assert result['status'] == 'Enabled & Signed'
    assert result['lookup_error'] is False
    assert result['details']['dnskey_via'] == 'doh'
    assert result['details']['ds_via'] == 'doh'


def test_dnssec_doh_udp_timeout_doh_absent_is_disabled(monkeypatch):
    # Đúng trường hợp neopay.vn trên máy ảo: UDP timeout cả hai, DoH
    # trả lời dứt khoát là không có DNSKEY lẫn DS -> Disabled (không
    # phải "Không kiểm tra được").
    result, _ = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'timeout', 'DS': 'timeout'},
        {'DNSKEY': (False, 0, False), 'DS': (False, 0, False)})
    assert result['enabled'] is False
    assert result['status'] == 'Not enabled'
    assert result['lookup_error'] is False


def test_dnssec_doh_dnskey_only_via_doh_is_enabled_no_ds(monkeypatch):
    result, _ = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'timeout', 'DS': 'timeout'},
        {'DNSKEY': (True, 2, False), 'DS': (False, 0, False)})
    assert result['enabled'] is True
    assert result['status'] == 'Enabled (no DS)'
    assert result['lookup_error'] is False


def test_dnssec_doh_ds_verified_via_doh(monkeypatch):
    # UDP trả DNSKEY, DS timeout -> DoH xác minh được DS -> Signed.
    result, _ = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'answer', 'DS': 'timeout'},
        {'DS': (True, 1, False)})
    assert result['enabled'] is True
    assert result['valid'] is True
    assert result['status'] == 'Enabled & Signed'
    assert result['details']['ds_via'] == 'doh'


def test_dnssec_doh_both_transports_error_is_unknown(monkeypatch):
    # UDP lỗi + DoH cũng lỗi -> vẫn unknown, không kết luận bừa.
    result, _ = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'timeout', 'DS': 'timeout'},
        {'DNSKEY': (False, 0, True), 'DS': (False, 0, True)})
    assert result['enabled'] is None
    assert result['status'] == 'unknown'
    assert result['lookup_error'] is True


def test_dnssec_doh_not_called_when_udp_definitive(monkeypatch):
    # UDP trả lời dứt khoát (NoAnswer) thì không cần gọi DoH.
    result, calls = _run_dnssec(
        monkeypatch,
        {'DNSKEY': 'noanswer', 'DS': 'noanswer'},
        {'DNSKEY': (True, 2, False), 'DS': (True, 1, False)})
    assert result['enabled'] is False
    assert result['status'] == 'Not enabled'
    assert calls == [], "UDP đã trả lời dứt khoát thì không gọi DoH"


# --- Unit test cho _doh_dnssec_query: parse đúng JSON của dns.google ---

class _FakeDohResp:
    def __init__(self, payload, status_code=200):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _run_helper(monkeypatch, payload, status_code=200):
    class _FakeDohSession:
        def get(self, url, params=None, **kwargs):
            assert params['type'] in ('DNSKEY', 'DS')
            return _FakeDohResp(payload, status_code)

    monkeypatch.setattr(appmod, '_DOH_HTTP', _FakeDohSession())
    return appmod._doh_dnssec_query('example.com', 'DNSKEY')


def test_dnssec_doh_helper_answer_is_present(monkeypatch):
    present, count, error = _run_helper(monkeypatch, {
        'Status': 0, 'AD': True,
        'Answer': [{'name': 'example.com.', 'type': 48, 'TTL': 300,
                    'data': '257 3 13 AAAA'},
                   {'name': 'example.com.', 'type': 48, 'TTL': 300,
                    'data': '256 3 13 BBBB'}]})
    assert (present, count, error) == (True, 2, False)


def test_dnssec_doh_helper_no_answer_is_absent(monkeypatch):
    # Status 0, không Answer (đúng neopay.vn) -> vắng mặt chắc chắn.
    assert _run_helper(monkeypatch, {'Status': 0, 'AD': False}) == (False, 0, False)


def test_dnssec_doh_helper_nxdomain_is_absent(monkeypatch):
    assert _run_helper(monkeypatch, {'Status': 3}) == (False, 0, False)


def test_dnssec_doh_helper_servfail_is_lookup_error(monkeypatch):
    # SERVFAIL (gồm lỗi validate DNSSEC) -> không kết luận được.
    assert _run_helper(monkeypatch, {'Status': 2}) == (False, 0, True)


def test_dnssec_doh_helper_http_error_is_lookup_error(monkeypatch):
    assert _run_helper(monkeypatch, {}, status_code=500) == (False, 0, True)
