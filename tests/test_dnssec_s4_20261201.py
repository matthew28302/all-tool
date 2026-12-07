"""Tests cho S4 (01/12/2026) — DNSSEC "Disabled" gây hiểu lầm.

Phạm vi: check_dnssec_fast() phải phân biệt "thật sự không có DNSSEC"
với "không tra cứu được":
- NoAnswer/NXDOMAIN = trả lời dứt khoát "không có bản ghi" -> Disabled.
- Timeout/NoNameservers/OSError = lỗi tra cứu -> enabled=None,
  status="unknown", lookup_error=True (frontend hiện "Không kiểm tra
  được", không phải "Disabled" đỏ).
- Kết quả DNSSEC "unknown" cũng không được cache (mở rộng guard E8),
  giống cách WHOIS lỗi từng phần đã xử lý ở L4.
Tên test có tiền tố dnssec_s4_ để không đụng test của agent khác.
"""
import dns.exception
import dns.resolver

import app as appmod


class _FakeAnswer(list):
    """Giả 1 response DNS có N bản ghi (len(list(response)) == N)."""


def _resolver_cls(behavior):
    """Tạo class Resolver giả: behavior là dict {'DNSKEY': ..., 'DS': ...},
    mỗi giá trị là 'answer' (trả 2 bản ghi), 'noanswer' (raise NoAnswer),
    'nxdomain' (raise NXDOMAIN) hoặc 'timeout' (raise Timeout)."""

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


def _run_dnssec(monkeypatch, behavior):
    monkeypatch.setattr(dns.resolver, 'Resolver', _resolver_cls(behavior))
    # 07/12/2026: check_dnssec_fast() có fallback DoH khi UDP lỗi — các
    # test S4 này kiểm tra logic quyết định theo kết quả UDP nên mock
    # luôn DoH về lỗi tra cứu, trừ khi test mới muốn kiểm tra fallback.
    monkeypatch.setattr(appmod, '_doh_dnssec_query',
                        lambda domain, rtype: (False, 0, True))
    return appmod.check_dnssec_fast('example.com')


# --- S4 cốt lõi: lỗi tra cứu cả hai loại -> unknown, không phải Disabled ---

def test_dnssec_s4_both_lookups_error_is_unknown(monkeypatch):
    # Đúng trường hợp cloudflare.com trên máy ảo: UDP bị chặn nên cả
    # DNSKEY và DS đều timeout, dù domain thật sự có DNSSEC.
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'timeout', 'DS': 'timeout'})
    assert result['enabled'] is None
    assert result['status'] == 'unknown'
    assert result['lookup_error'] is True
    assert result['details']['dnskey_error'] is True
    assert result['details']['ds_error'] is True


def test_dnssec_s4_both_noanswer_is_disabled(monkeypatch):
    # Đúng trường hợp google.com: resolver trả lời dứt khoát là không có
    # DS/DNSKEY -> Disabled như cũ.
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'noanswer', 'DS': 'noanswer'})
    assert result['enabled'] is False
    assert result['status'] == 'Not enabled'
    assert result['lookup_error'] is False
    assert result['details']['dnskey_error'] is False
    assert result['details']['ds_error'] is False


def test_dnssec_s4_nxdomain_is_disabled(monkeypatch):
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'nxdomain', 'DS': 'nxdomain'})
    assert result['enabled'] is False
    assert result['status'] == 'Not enabled'
    assert result['lookup_error'] is False


# --- S4: trường hợp lệch (một bên lỗi, một bên trả lời dứt khoát) ---

def test_dnssec_s4_dnskey_error_ds_noanswer_is_unknown(monkeypatch):
    # DS vắng mặt chắc chắn nhưng DNSKEY chưa tra được -> không kết luận
    # được zone có ký hay không (DS vắng không chứng minh zone unsigned).
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'timeout', 'DS': 'noanswer'})
    assert result['enabled'] is None
    assert result['status'] == 'unknown'
    assert result['lookup_error'] is True


def test_dnssec_s4_dnskey_noanswer_ds_error_is_disabled(monkeypatch):
    # DNSKEY vắng mặt chắc chắn -> zone không ký, bất kể DS tra được hay
    # lỗi (DS lỗi không đổi kết luận này).
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'noanswer', 'DS': 'timeout'})
    assert result['enabled'] is False
    assert result['status'] == 'Not enabled'
    assert result['lookup_error'] is False


# --- S4: các nhánh enabled vẫn đúng như cũ ---

def test_dnssec_s4_both_present_is_enabled_signed(monkeypatch):
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'answer', 'DS': 'answer'})
    assert result['enabled'] is True
    assert result['valid'] is True
    assert result['status'] == 'Enabled & Signed'
    assert result['lookup_error'] is False
    assert result['details']['dnskey_count'] == 2
    assert result['details']['ds_count'] == 2


def test_dnssec_s4_dnskey_only_is_enabled_no_ds(monkeypatch):
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'answer', 'DS': 'noanswer'})
    assert result['enabled'] is True
    assert result['status'] == 'Enabled (no DS)'
    assert result['lookup_error'] is False


def test_dnssec_s4_dnskey_present_ds_error_is_enabled_ds_unverified(monkeypatch):
    # DNSKEY có thật -> enabled chắc chắn; DS chưa tra được nên không
    # được ghi "(no DS)" như kết luận chắc chắn.
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'answer', 'DS': 'timeout'})
    assert result['enabled'] is True
    assert result['status'] == 'Enabled (DS unverified)'
    assert result['lookup_error'] is False


def test_dnssec_s4_ds_only_is_enabled(monkeypatch):
    # DS ở parent chứng tỏ zone được ký, dù DNSKEY vắng mặt (cấu hình lỗi).
    result = _run_dnssec(monkeypatch, {'DNSKEY': 'noanswer', 'DS': 'answer'})
    assert result['enabled'] is True
    assert result['status'] == 'Enabled (no DNSKEY)'
    assert result['lookup_error'] is False


# --- S4: guard E8 mở rộng — kết quả DNSSEC unknown không được cache ---

class _FakeDohResp:
    def __init__(self, payload, status_code=200):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


class _FakeDohSession:
    def get(self, url, params=None, **kwargs):
        return _FakeDohResp({'Answer': [{'data': '93.184.216.34'}]})


class _TimeoutResolver:
    """UDP bị chặn: _udp_query trả 'error' ngay để DoH fallback chạy."""

    def __init__(self, *args, **kwargs):
        pass

    def resolve(self, *args, **kwargs):
        raise dns.resolver.Timeout("mock UDP blocked")


def _run_basic(monkeypatch, dnssec_result):
    # 07/12/2026: bỏ cache kết quả check — không còn cache_get/cache_set
    # để theo dõi; đếm số lần DoH được gọi để chứng minh mỗi lần check
    # đều tra lại thật.
    doh_calls = {'n': 0}
    session = _FakeDohSession()
    orig_get = session.get

    def _counting_get(url, params=None, **kwargs):
        doh_calls['n'] += 1
        return orig_get(url, params=params, **kwargs)

    session.get = _counting_get
    monkeypatch.setattr(appmod, 'check_dnssec_fast',
                        lambda domain: dnssec_result)
    monkeypatch.setattr(appmod, '_DOH_HTTP', session)
    monkeypatch.setattr(dns.resolver, 'Resolver', _TimeoutResolver)
    result = appmod.build_dns_basic_result(
        'example.com', ['A'], include_dnssec=True, include_ssl=False)
    return result, doh_calls


def test_dnssec_s4_unknown_result_not_cached(monkeypatch):
    unknown = {"enabled": None, "valid": False, "status": "unknown",
               "lookup_error": True, "details": {}}
    result, _doh_calls = _run_basic(monkeypatch, unknown)
    assert result['dnssec']['enabled'] is None
    assert result['dnssec']['status'] == 'unknown'
    assert result.get('cached') is not True


def test_dnssec_s4_disabled_result_not_cached(monkeypatch):
    # 07/12/2026: bỏ cache — DNSSEC Disabled dứt khoát cũng tra lại mỗi
    # lần, không lấy từ cache.
    disabled = {"enabled": False, "valid": False, "status": "Not enabled",
                "lookup_error": False, "details": {}}
    result, doh_calls = _run_basic(monkeypatch, disabled)
    assert result['dnssec']['enabled'] is False
    assert result['dnssec']['status'] == 'Not enabled'
    assert result.get('cached') is not True
    first_calls = doh_calls['n']
    assert first_calls >= 1
    result2 = appmod.build_dns_basic_result(
        'example.com', ['A'], include_dnssec=True, include_ssl=False)
    assert result2.get('cached') is not True
    assert doh_calls['n'] > first_calls, \
        "không còn cache: lần 2 phải gọi DoH lại thay vì trả kết quả cũ"
