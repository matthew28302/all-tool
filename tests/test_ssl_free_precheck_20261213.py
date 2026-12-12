"""SSL Free pre-check fixes, 13/12/2026: check nhanh hơn, busy flag,
status trả last_check_results, unlock 100s + worker guard.
Seed fake session trực tiếp vào _ssl_sessions — KHÔNG gọi ACME thật,
không tạo order thật, không chạm acme_accounts.json.
"""
import os
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod


def _seed_session(**overrides):
    sid = str(uuid.uuid4())
    sess = {
        "session_id": sid,
        "storage_id": str(uuid.uuid4()),
        "domain": "example.com",
        "sans": ["www.example.com"],
        "email": "admin@example.com",
        "provider": "letsencrypt",
        "challenge_type": "dns-01",
        "domain_key_pem": "",
        "csr_pem": "",
        "account_key_pem": "",
        "order_url": None,
        "order_uri": None,
        "finalize_url": "",
        "auth_urls": [],
        "authz_list": [],
        "acme_client": None,
        "order": None,
        "domains": [
            {"domain": "example.com", "status": "pending"},
            {"domain": "www.example.com", "status": "pending"},
        ],
        "challenges": [
            {"domain": "example.com", "dns_name": "_acme-challenge.example.com",
             "dns_value": "EXPECTED_VALUE_1", "type": "dns-01"},
            {"domain": "www.example.com", "dns_name": "_acme-challenge.www.example.com",
             "dns_value": "EXPECTED_VALUE_2", "type": "dns-01"},
        ],
        "created_at": time.time(),
        "status": "pending",
        "worker_running": False,
        "progress_logs": [],
        "progress_text": "",
        "current_run_id": None,
        "last_check_results": [],
        "auth_ns_check": [],
        "dns_cache_clear": [],
    }
    sess.update(overrides)
    with appmod._ssl_sessions_lock:
        appmod._ssl_sessions[sid] = sess
    return sid, sess


def _drop_session(sid):
    with appmod._ssl_sessions_lock:
        appmod._ssl_sessions.pop(sid, None)


def _reset_rate_buckets():
    """Xóa budget rate-limit trong bộ nhớ (bucket sensitive 10/phút,
    chung cho mọi /api/ssl-free/* ghi + mail-test từ cùng IP 127.0.0.1).
    Suite chạy nhiều POST trong 1 cửa sổ 60s nên không reset thì test
    cuối file 429 dù code đúng — đây là trạng thái test, không đổi
    hành vi giới hạn thật."""
    with appmod._rate_lock:
        appmod._rate_buckets.clear()


def _post_check(client, sid):
    _reset_rate_buckets()
    return client.post('/api/ssl-free/check-challenge', json={'session_id': sid})


def test_check_challenge_no_txt_record_fast_and_complete():
    """example.com không có TXT _acme-challenge -> verdict pending,
    đủ 2 results + auth_ns_check (2 nhóm NS); phải xong nhanh (< 12s,
    trước đây ~17s với 5 resolver công cộng, phase 2 là 4.03s).
    Trên VM này UDP ra NS quản lý bị chặn nên các NS đều 'no_response'
    -> lookup_error (không kết luận), vẫn đủ 2 results, all ok False."""
    sid, _ = _seed_session()
    try:
        client = appmod.app.test_client()
        t0 = time.time()
        resp = _post_check(client, sid)
        elapsed = time.time() - t0
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('all_ok') is False
        assert data.get('status') == 'pending'
        results = data.get('results') or []
        assert len(results) == 2
        assert {r['domain'] for r in results} == {'example.com', 'www.example.com'}
        assert all(r['ok'] is False for r in results)
        assert all(r.get('detail') for r in results)
        assert 'auth_ns_check' in data and len(data['auth_ns_check']) == 2
        assert elapsed < 12, f"check-challenge quá chậm: {elapsed:.1f}s"
        # Kết quả được lưu vào session để status endpoint trả lại.
        with appmod._ssl_sessions_lock:
            stored = appmod._ssl_sessions[sid].get('last_check_results') or []
        assert len(stored) == 2
        # Status endpoint phải trả last_check_results + auth_ns_check.
        st = client.get(f'/api/ssl-free/session/{sid}/status')
        assert st.status_code == 200
        payload = st.get_json()
        assert len(payload.get('last_check_results') or []) == 2
        assert 'auth_ns_check' in payload
    finally:
        _drop_session(sid)


def test_check_challenge_busy_flag():
    """Session đang processing + worker chạy -> busy:true, kèm kết quả cũ,
    không phải 200 + results rỗng như trước."""
    old = [{"domain": "example.com", "type": "dns-01", "ok": False,
            "detail": "Chưa thấy giá trị đúng."}]
    sid, _ = _seed_session(status='processing', worker_running=True,
                           last_check_start_ts=time.time(),
                           last_check_results=old)
    try:
        client = appmod.app.test_client()
        resp = _post_check(client, sid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('busy') is True
        assert data.get('status') == 'processing'
        assert data.get('results') == []
        assert data.get('last_check_results') == old
    finally:
        _drop_session(sid)


def test_check_challenge_stale_processing_unlocks():
    """processing kẹt > 100s + worker không chạy -> mở khóa và chạy check
    thật (không trả busy)."""
    sid, _ = _seed_session(status='processing', worker_running=False,
                           last_check_start_ts=time.time() - 200)
    try:
        client = appmod.app.test_client()
        resp = _post_check(client, sid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('busy') is not True
        assert len(data.get('results') or []) == 2
    finally:
        _drop_session(sid)


def test_check_challenge_restored_processing_without_timestamp_unlocks():
    """Session khôi phục sau restart: status processing nhưng không có
    last_check_start_ts + worker không chạy -> mở khóa, không kẹt busy
    vĩnh viễn như trước."""
    sid, sess = _seed_session(status='processing', worker_running=False)
    sess.pop('last_check_start_ts', None)
    try:
        client = appmod.app.test_client()
        resp = _post_check(client, sid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('busy') is not True
        assert len(data.get('results') or []) == 2
    finally:
        _drop_session(sid)


def test_check_challenge_worker_running_never_unlocks_early():
    """Worker đang chạy (poll authz 90s) thì KHÔNG mở khóa dù đã > 100s
    kể từ lúc bắt đầu check — tránh race mở khóa đè lên worker."""
    sid, _ = _seed_session(status='processing', worker_running=True,
                           last_check_start_ts=time.time() - 200)
    try:
        client = appmod.app.test_client()
        resp = _post_check(client, sid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('busy') is True
    finally:
        _drop_session(sid)


def test_check_challenge_404_unknown_session():
    client = appmod.app.test_client()
    resp = _post_check(client, str(uuid.uuid4()))
    assert resp.status_code == 404


def test_status_returns_last_check_results():
    old = [{"domain": "example.com", "type": "dns-01", "ok": False, "detail": "x"}]
    anc = [{"dns_name": "_acme-challenge.example.com", "nameservers": []}]
    sid, _ = _seed_session(last_check_results=old, auth_ns_check=anc)
    try:
        client = appmod.app.test_client()
        resp = client.get(f'/api/ssl-free/session/{sid}/status')
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload.get('last_check_results') == old
        assert payload.get('auth_ns_check') == anc
    finally:
        _drop_session(sid)


def test_query_txt_values_nxdomain_mocked():
    """NoAnswer từ cả 2 resolver UDP -> ([], False), KHÔNG cần DoH.
    Mock ở biên mạng (UDP/53 trên VM này bị chặn nên không test live được)."""
    import dns.resolver as _dr
    from unittest.mock import patch

    class _FakeResolver:
        def __init__(self, *a, **k):
            self.cache = None
            self.nameservers = None
            self.timeout = None
            self.lifetime = None
        def resolve(self, name, rdtype, raise_on_no_answer=False):
            raise _dr.NoAnswer()

    doh_calls = []
    class _FakeDoH:
        def get(self, url, params=None, headers=None, timeout=None):
            doh_calls.append(url)
            raise AssertionError('không được gọi DoH khi đã có NoAnswer')

    with patch.object(appmod.dns.resolver, 'Resolver', _FakeResolver), \
         patch.object(appmod, '_DOH_HTTP', _FakeDoH()):
        vals, err = appmod._query_txt_values('_acme-challenge.definitely-not-exist-7f3a9.example.com')
    assert vals == []
    assert err is False
    assert doh_calls == []


def test_query_txt_values_doh_fallback_mocked():
    """UDP lỗi cả 2 resolver -> fallback DoH Google trả TXT -> có values."""
    import dns.resolver as _dr
    from unittest.mock import patch

    class _FakeResolver:
        def __init__(self, *a, **k):
            self.cache = None
            self.nameservers = None
            self.timeout = None
            self.lifetime = None
        def resolve(self, name, rdtype, raise_on_no_answer=False):
            raise _dr.NoNameservers()

    class _FakeResp:
        status_code = 200
        def json(self):
            return {'Status': 0, 'Answer': [{'data': '"abc123"'}]}

    doh_calls = []
    class _FakeDoH:
        def get(self, url, params=None, headers=None, timeout=None):
            doh_calls.append(url)
            return _FakeResp()

    with patch.object(appmod.dns.resolver, 'Resolver', _FakeResolver), \
         patch.object(appmod, '_DOH_HTTP', _FakeDoH()):
        vals, err = appmod._query_txt_values('_acme-challenge.example.com')
    assert vals == ['abc123']
    assert err is False
    assert doh_calls == ['https://dns.google/resolve']


def test_query_txt_values_doh_both_fail_mocked():
    """UDP lỗi + cả 2 DoH đều timeout -> ([], True) để caller báo rõ
    'không tra cứu được' thay vì 'chưa có bản ghi'."""
    import dns.resolver as _dr
    from unittest.mock import patch
    import requests as _req

    class _FakeResolver:
        def __init__(self, *a, **k):
            self.cache = None
            self.nameservers = None
            self.timeout = None
            self.lifetime = None
        def resolve(self, name, rdtype, raise_on_no_answer=False):
            raise _dr.NoNameservers()

    doh_calls = []
    class _FakeDoH:
        def get(self, url, params=None, headers=None, timeout=None):
            doh_calls.append(url)
            raise _req.exceptions.ReadTimeout('hang')

    with patch.object(appmod.dns.resolver, 'Resolver', _FakeResolver), \
         patch.object(appmod, '_DOH_HTTP', _FakeDoH()):
        vals, err = appmod._query_txt_values('_acme-challenge.example.com')
    assert vals == []
    assert err is True
    assert doh_calls == ['https://dns.google/resolve', 'https://cloudflare-dns.com/dns-query']


def test_cache_clear_targets_have_doh():
    """OpenDNS/Quad9 giờ có DoH fallback thay vì luôn timeout từ Render."""
    by_label = {t['label']: t for t in appmod.DNS_CACHE_CLEAR_TARGETS}
    assert by_label['208.67.222.222'].get('doh_url')
    assert by_label['9.9.9.9'].get('doh_url')


def test_concurrent_second_call_is_busy():
    """Lượt check thứ 2 trong lúc lượt 1 đang chạy DNS -> busy:true."""
    sid, _ = _seed_session()
    results = {}

    def _first():
        c = appmod.app.test_client()
        t0 = time.time()
        r = _post_check(c, sid)
        results['resp'] = r
        results['elapsed'] = time.time() - t0

    t = threading.Thread(target=_first, daemon=True)
    try:
        t.start()
        # Đợi lượt 1 set status processing (xảy ra trước khi tra DNS).
        deadline = time.time() + 5
        while time.time() < deadline:
            with appmod._ssl_sessions_lock:
                st = appmod._ssl_sessions.get(sid, {}).get('status')
            if st == 'processing':
                break
            time.sleep(0.05)
        assert st == 'processing', "lượt check đầu chưa chuyển sang processing"
        client = appmod.app.test_client()
        resp2 = _post_check(client, sid)
        assert resp2.status_code == 200
        data2 = resp2.get_json()
        assert data2.get('busy') is True
        t.join(timeout=20)
        assert 'resp' in results
        assert results['resp'].status_code == 200
        assert len((results['resp'].get_json() or {}).get('results') or []) == 2
    finally:
        t.join(timeout=20)
        _drop_session(sid)


def test_template_and_js_have_separate_containers():
    """Ô kết quả và ô progress là 2 phần tử riêng; renderDomainProgress
    ghi vào ô progress, không ghi đè ô kết quả."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    html = open(os.path.join(root, 'templates', 'tabs', 'tab_freessl.html'), encoding='utf-8').read()
    assert 'id="freesslCheckResults"' in html
    assert 'id="freesslAuthzProgress"' in html
    js = open(os.path.join(root, 'static', 'js', 'main.js'), encoding='utf-8').read()
    assert "getElementById('freesslAuthzProgress')" in js
    assert 'function freeSslRenderCheckResults' in js
    assert 'freeSslCheckInFlight' in js
    assert 'freeSslSessionGeneration' in js

# ---------------------------------------------------------------------------
# Phase 2 (13/12/2026): store-sync sau check, dedupe log, restore downgrade
# processing/finalizing -> pending, cleanup dedupe theo identity, delete
# xóa cả session trong bộ nhớ, worker-submit lỗi reset về pending, và
# kiểm tra tĩnh các guard mới ở frontend.
# ---------------------------------------------------------------------------
import json
import tempfile


def _use_temp_store():
    """Trỏ store SSL sang file tạm (không chạm store thật). Trả về
    (tmp_path, old_values) để khôi phục sau test."""
    fd, path = tempfile.mkstemp(prefix='issued_ssl_test_', suffix='.json')
    os.close(fd)
    with open(path, 'w', encoding='utf-8') as f:
        f.write('[]')
    old = {
        'ISSUED_SSL_STORE_PATH': appmod.ISSUED_SSL_STORE_PATH,
        'ISSUED_SSL_STORE_BACKUP_PATH': appmod.ISSUED_SSL_STORE_BACKUP_PATH,
        'DATABASE_URL': appmod.DATABASE_URL,
        'REPLIT_DB_URL': appmod.REPLIT_DB_URL,
    }
    appmod.ISSUED_SSL_STORE_PATH = path
    appmod.ISSUED_SSL_STORE_BACKUP_PATH = path + '.bak'
    appmod.DATABASE_URL = ''
    appmod.REPLIT_DB_URL = ''
    return path, old


def _restore_store(old):
    appmod.ISSUED_SSL_STORE_PATH = old['ISSUED_SSL_STORE_PATH']
    appmod.ISSUED_SSL_STORE_BACKUP_PATH = old['ISSUED_SSL_STORE_BACKUP_PATH']
    appmod.DATABASE_URL = old['DATABASE_URL']
    appmod.REPLIT_DB_URL = old['REPLIT_DB_URL']


def _cleanup_temp_store(path):
    for p in (path, path + '.bak'):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def _drop_session_all(sid, storage_id=None):
    with appmod._ssl_sessions_lock:
        appmod._ssl_sessions.pop(sid, None)
        if storage_id:
            appmod._ssl_sessions.pop(storage_id, None)


def test_sync_session_to_store_includes_last_check_results():
    """_sync_session_to_store(force=True) ghi cả last_check_results +
    auth_ns_check vào store — trước đây chỉ _patch trong
    check-challenge ghi 2 trường này, sync định kỳ thì không."""
    results = [{"domain": "example.com", "type": "dns-01", "ok": True, "detail": "ok"}]
    anc = [{"dns_name": "_acme-challenge.example.com", "nameservers": []}]
    sid, sess = _seed_session(last_check_results=results, auth_ns_check=anc)
    path, old = _use_temp_store()
    try:
        record = {"id": sess["storage_id"], "session_id": sid, "domain": "example.com",
                  "status": "pending", "created_at": time.strftime('%Y-%m-%d %H:%M:%S'),
                  "last_check_results": [], "auth_ns_check": []}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump([record], f)
        appmod._sync_session_to_store(sid, force=True)
        items = appmod._load_issued_ssl_store()
        assert len(items) == 1
        assert items[0].get('last_check_results') == results
        assert items[0].get('auth_ns_check') == anc
    finally:
        _drop_session_all(sid, sess["storage_id"])
        _restore_store(old)
        _cleanup_temp_store(path)


def test_append_session_log_dedupes_consecutive_duplicates():
    """Cùng 1 message + level lặp liên tiếp -> gộp thành 1 dòng (cập nhật
    thời gian); dòng khác xen vào rồi lặp lại dòng đầu thì KHÔNG gộp."""
    sid, _ = _seed_session()
    try:
        appmod._append_session_log(sid, 'Đang pre-check...', 'info')
        appmod._append_session_log(sid, 'Đang pre-check...', 'info')
        appmod._append_session_log(sid, 'Đang pre-check...', 'info')
        with appmod._ssl_sessions_lock:
            logs = list(appmod._ssl_sessions[sid].get('progress_logs', []))
        assert len(logs) == 1
        assert logs[0]['message'] == 'Đang pre-check...'
        appmod._append_session_log(sid, 'Pre-check chưa đạt', 'info')
        appmod._append_session_log(sid, 'Đang pre-check...', 'info')
        with appmod._ssl_sessions_lock:
            logs = list(appmod._ssl_sessions[sid].get('progress_logs', []))
        assert len(logs) == 3
        assert [x['message'] for x in logs] == [
            'Đang pre-check...', 'Pre-check chưa đạt', 'Đang pre-check...']
    finally:
        _drop_session(sid)


def test_restore_downgrades_processing_to_pending():
    """Store ghi 'processing' nhưng sau restart không còn worker nào chạy
    -> restore về 'pending' để user bấm Pre-check lại được (trước đây
    giữ 'processing' nên kẹt cứng)."""
    sid = str(uuid.uuid4())
    storage_id = str(uuid.uuid4())
    path, old = _use_temp_store()
    old_dir = appmod._get_cached_directory
    old_v2 = appmod.acme_client.ClientV2
    try:
        record = {"id": storage_id, "session_id": sid, "domain": "example.com",
                  "sans": [], "challenge_type": "dns-01", "provider": "letsencrypt",
                  "status": "processing", "created_at": time.strftime('%Y-%m-%d %H:%M:%S'),
                  "domains": [{"domain": "example.com", "status": "pending"}],
                  "challenges": [], "progress_logs": [], "account_key_pem": ""}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump([record], f)
        # Tránh chạm mạng ACME thật khi restore (directory + ClientV2).
        appmod._get_cached_directory = lambda net, url, provider: object()
        appmod.acme_client.ClientV2 = lambda directory, net: object()
        sess = appmod._get_or_restore_ssl_session(sid)
        assert sess is not None
        assert sess.get('status') == 'pending'
        assert 'khởi động lại' in (sess.get('progress_text') or '')
    finally:
        appmod._get_cached_directory = old_dir
        appmod.acme_client.ClientV2 = old_v2
        _drop_session_all(sid, storage_id)
        _restore_store(old)
        _cleanup_temp_store(path)


def test_cleanup_hard_cap_counts_distinct_sessions_not_alias_keys():
    """1 session đăng ký dưới 2 key + 1 session khác = 2 session thật.
    Hard cap 2 không được xóa gì (trước đây đếm theo key thành 3 > 2
    nên xóa lệch 1 key của session đang sống)."""
    sid, sess = _seed_session()
    storage_id = sess['storage_id']
    sid2, _ = _seed_session()
    old_cap = appmod.SSL_SESSION_MAX_COUNT
    try:
        with appmod._ssl_sessions_lock:
            appmod._ssl_sessions[storage_id] = sess  # key alias thứ 2
        appmod.SSL_SESSION_MAX_COUNT = 2
        appmod._cleanup_expired_ssl_sessions()
        with appmod._ssl_sessions_lock:
            assert sid in appmod._ssl_sessions
            assert storage_id in appmod._ssl_sessions
            assert sid2 in appmod._ssl_sessions
    finally:
        appmod.SSL_SESSION_MAX_COUNT = old_cap
        _drop_session_all(sid, storage_id)
        _drop_session(sid2)


def test_cleanup_expired_drops_all_alias_keys():
    """Session hết TTL (7 ngày) thì cleanup xóa cả 3 key alias, không
    để sót key trỏ tới session đã chết."""
    sid, sess = _seed_session()
    storage_id = sess['storage_id']
    try:
        with appmod._ssl_sessions_lock:
            appmod._ssl_sessions[storage_id] = sess
            appmod._ssl_sessions[sid]['created_at'] = time.time() - appmod.SSL_SESSION_TTL_SECONDS - 10
        appmod._cleanup_expired_ssl_sessions()
        with appmod._ssl_sessions_lock:
            assert sid not in appmod._ssl_sessions
            assert storage_id not in appmod._ssl_sessions
    finally:
        _drop_session_all(sid, storage_id)


def test_delete_item_removes_in_memory_session():
    """DELETE /api/ssl-free/item/<id> xóa cả bản ghi store lẫn session
    trong bộ nhớ (mọi key alias) — trước đây chỉ xóa store, session
    còn sống nên start lại domain đó reuse session đã xóa."""
    sid, sess = _seed_session()
    storage_id = sess['storage_id']
    path, old = _use_temp_store()
    try:
        record = {"id": storage_id, "session_id": sid, "domain": "example.com",
                  "status": "pending", "created_at": time.strftime('%Y-%m-%d %H:%M:%S')}
        with open(path, 'w', encoding='utf-8') as f:
            json.dump([record], f)
        with appmod._ssl_sessions_lock:
            appmod._ssl_sessions[storage_id] = sess  # alias như restore thật
        client = appmod.app.test_client()
        _reset_rate_buckets()
        resp = client.delete(f'/api/ssl-free/item/{storage_id}')
        assert resp.status_code == 200
        with appmod._ssl_sessions_lock:
            assert sid not in appmod._ssl_sessions
            assert storage_id not in appmod._ssl_sessions
        assert appmod._load_issued_ssl_store() == []
    finally:
        _drop_session_all(sid, storage_id)
        _restore_store(old)
        _cleanup_temp_store(path)


def test_check_challenge_worker_submit_failure_resets_to_pending():
    """TXT đã khớp (all_ok) nhưng pool submit worker lỗi -> session về
    'pending' thay vì kẹt 'processing' không có worker nào chạy; trả
    500 kèm đủ 2 results để UI vẫn vẽ được."""
    from unittest.mock import patch

    sid, _ = _seed_session()

    def _fake_auth_check(dns_name, expected_value, challenge_domain):
        vals = ['EXPECTED_VALUE_2'] if 'www' in dns_name else ['EXPECTED_VALUE_1']
        return {"group": {"dns_name": dns_name, "nameservers": [], "fallback": False,
                          "fallback_detail": ""},
                "values": vals, "lookup_error": False, "all_ok": True}

    class _BrokenPool:
        def submit(self, *a, **k):
            raise RuntimeError('pool đã đóng')

    old_pool = appmod._acme_worker_pool
    try:
        with patch.object(appmod, '_check_txt_authoritative', side_effect=_fake_auth_check):
            appmod._acme_worker_pool = _BrokenPool()
            client = appmod.app.test_client()
            resp = _post_check(client, sid)
        assert resp.status_code == 500
        data = resp.get_json()
        assert data.get('all_ok') is True
        assert data.get('status') == 'pending'
        assert len(data.get('results') or []) == 2
        with appmod._ssl_sessions_lock:
            sess = appmod._ssl_sessions.get(sid) or {}
        assert sess.get('status') == 'pending'
        assert sess.get('worker_running') is False
    finally:
        appmod._acme_worker_pool = old_pool
        _drop_session(sid)


def test_phase2_frontend_guards_present():
    """Kiểm tra tĩnh các guard mới ở main.js (rate-limit, expired,
    finalize in-flight, poller stale/valid, log key-set, terminal ×N)."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    js = open(os.path.join(root, 'static', 'js', 'main.js'), encoding='utf-8').read()
    # Item 3: rate-limit UX.
    assert 'freeSslRateLimitedUntil' in js
    assert 'function freeSslShowRateLimited' in js
    assert 'function freeSslCheckRateLimited' in js
    assert 'retryAfter' in js
    # Item 5: expired helper dùng chung.
    assert 'function freeSslHandleExpiredSession' in js
    assert js.count('freeSslHandleExpiredSession()') >= 3
    # Item 6: finalize in-flight.
    assert 'freeSslFinalizeInFlight' in js
    # Item 8: poller nhánh valid + phát hiện kẹt 120s.
    assert 'freeSslPollStatusSince' in js
    assert '120000' in js
    assert 'đang tự động finalize' in js
    # Item 2: log vẽ theo key-set, không còn con trỏ index cũ.
    assert 'freeSslRenderedLogKeys' in js
    assert 'freeSslLogCursor' not in js
    # Item 2: terminal gộp dòng lặp bằng ×N.
    assert 'freeSslLastTermCount' in js
    # Item 1: poller chỉ vẽ lại khi payload có dữ liệu thật.
    assert 'freeSslPollBackoffUntil' in js

# ---------------------------------------------------------------------------
# Phase 3 (13/12/2026): pre-check hỏi trực tiếp nameserver quản lý
# (authoritative) thay vì 5 resolver công cộng — đúng cách Let's Encrypt
# kiểm tra. Mock ở biên mạng (DoH + UDP), không gọi ACME thật.
# ---------------------------------------------------------------------------

def _fake_doh_factory(ns_records=None, a_records=None):
    """Fake _doh_record_query(domain, record_type, dns_server, server_name, doh_url).
    ns_records: {domain: [ns_host, ...]}; a_records: {ns_host: [ip, ...]}."""
    ns_records = ns_records or {}
    a_records = a_records or {}

    def _fake(domain, record_type, dns_server, server_name, doh_url):
        if record_type == 'NS':
            recs = ns_records.get(domain)
            if recs is None:
                return {"status": "no_records", "records": []}
            return {"status": "success", "records": list(recs)}
        if record_type in ('A', 'AAAA'):
            if record_type == 'AAAA':
                return {"status": "no_records", "records": []}
            recs = a_records.get(domain)
            if recs is None:
                return {"status": "no_records", "records": []}
            return {"status": "success", "records": list(recs)}
        return {"status": "lookup_error", "records": []}

    return _fake


class _FakeAuthRdata:
    def __init__(self, strings):
        self.strings = [s.encode() if isinstance(s, str) else s for s in strings]


def _fake_auth_resolver_factory(txt_by_ip):
    """Fake dns.resolver.Resolver: resolve() trả TXT theo IP nameserver.
    txt_by_ip: {ip: [values] | 'NOANSWER' | 'ERROR'}."""
    import dns.resolver as _dr

    class _FakeResolver:
        def __init__(self, *a, **k):
            self.cache = None
            self.nameservers = None
            self.timeout = None
            self.lifetime = None

        def resolve(self, name, rdtype, raise_on_no_answer=False):
            ip = (self.nameservers or [None])[0]
            behavior = txt_by_ip.get(ip, 'ERROR')
            if behavior == 'ERROR':
                raise _dr.NoNameservers()
            if behavior == 'NOANSWER':
                raise _dr.NoAnswer()
            return [_FakeAuthRdata(behavior)]

    return _FakeResolver


def _patch_auth_dns(ns_records, a_records, txt_by_ip):
    """Context manager giả cả 2 biên mạng của _check_txt_authoritative."""
    from unittest.mock import patch
    return (patch.object(appmod, '_doh_record_query',
                         side_effect=_fake_doh_factory(ns_records, a_records)),
            patch.object(appmod.dns.resolver, 'Resolver',
                         _fake_auth_resolver_factory(txt_by_ip)))


def test_auth_ns_all_ok():
    """Cả 2 NS quản lý đều trả TXT đúng -> all_ok True, lookup_error False."""
    from unittest.mock import patch
    ns = {'example.com': ['ns1.example.com.', 'ns2.example.com.']}
    a = {'ns1.example.com': ['192.0.2.1'], 'ns2.example.com': ['192.0.2.2']}
    txt = {'192.0.2.1': ['EXPECTED_VALUE_1'], '192.0.2.2': ['EXPECTED_VALUE_1']}
    p_doh, p_res = _patch_auth_dns(ns, a, txt)
    with p_doh, p_res:
        res = appmod._check_txt_authoritative('_acme-challenge.example.com',
                                              'EXPECTED_VALUE_1', 'example.com')
    assert res['lookup_error'] is False
    assert res['all_ok'] is True
    assert res['values'] == ['EXPECTED_VALUE_1']
    assert res['group']['fallback'] is False
    nss = res['group']['nameservers']
    assert [n['ns'] for n in nss] == ['ns1.example.com', 'ns2.example.com']
    assert all(n['ok'] is True and n['responded'] is True for n in nss)


def test_auth_ns_one_negative_fails():
    """NS1 có TXT đúng nhưng NS2 trả lời dứt khoát là không có (NoAnswer)
    -> NOT ok (LE lấy negative từ 1 server là đủ), không phải lookup_error."""
    ns = {'example.com': ['ns1.example.com.', 'ns2.example.com.']}
    a = {'ns1.example.com': ['192.0.2.1'], 'ns2.example.com': ['192.0.2.2']}
    txt = {'192.0.2.1': ['EXPECTED_VALUE_1'], '192.0.2.2': 'NOANSWER'}
    p_doh, p_res = _patch_auth_dns(ns, a, txt)
    with p_doh, p_res:
        res = appmod._check_txt_authoritative('_acme-challenge.example.com',
                                              'EXPECTED_VALUE_1', 'example.com')
    assert res['lookup_error'] is False
    assert res['all_ok'] is False
    nss = {n['ns']: n for n in res['group']['nameservers']}
    assert nss['ns1.example.com']['ok'] is True
    assert nss['ns2.example.com']['ok'] is False
    assert nss['ns2.example.com']['responded'] is True


def test_auth_ns_none_respond_lookup_error():
    """Không NS quản lý nào trả lời được (UDP lỗi cả 2) -> lookup_error
    (không kết luận), NOT ok, không được báo 'pass'."""
    ns = {'example.com': ['ns1.example.com.', 'ns2.example.com.']}
    a = {'ns1.example.com': ['192.0.2.1'], 'ns2.example.com': ['192.0.2.2']}
    txt = {'192.0.2.1': 'ERROR', '192.0.2.2': 'ERROR'}
    p_doh, p_res = _patch_auth_dns(ns, a, txt)
    with p_doh, p_res:
        res = appmod._check_txt_authoritative('_acme-challenge.example.com',
                                              'EXPECTED_VALUE_1', 'example.com')
    assert res['lookup_error'] is True
    assert res['all_ok'] is False
    assert res['values'] == []
    nss = res['group']['nameservers']
    assert all(n['responded'] is False and n['error'] for n in nss)


def test_auth_ns_discovery_failure_falls_back():
    """Không tìm được NS quản lý (cả 2 DoH đều lỗi) -> fallback về tra TXT
    qua DNS công cộng cũ để tool vẫn chạy thay vì hỏng hẳn."""
    from unittest.mock import patch

    def _fake_txt(dns_name):
        return (['EXPECTED_VALUE_1'], False)

    with patch.object(appmod, '_discover_zone_ns', return_value=([], False)), \
         patch.object(appmod, '_query_txt_values', side_effect=_fake_txt):
        res = appmod._check_txt_authoritative('_acme-challenge.example.com',
                                              'EXPECTED_VALUE_1', 'example.com')
    assert res['group']['fallback'] is True
    assert res['values'] == ['EXPECTED_VALUE_1']
    assert res['lookup_error'] is False
    assert res['all_ok'] is True


def test_discover_zone_ns_walks_up_labels():
    """NS query cho www.example.com trả no_records -> bóc label, lấy NS
    của example.com. Không bao giờ hỏi NS ở dưới 2 label."""
    from unittest.mock import patch

    calls = []

    def _fake(domain, record_type, dns_server, server_name, doh_url):
        calls.append(domain)
        if domain == 'example.com':
            return {"status": "success", "records": ['ns1.example.com.']}
        return {"status": "no_records", "records": []}

    with patch.object(appmod, '_doh_record_query', side_effect=_fake):
        hosts, ok = appmod._discover_zone_ns('www.example.com')
    assert ok is True
    assert hosts == ['ns1.example.com']
    assert calls == ['www.example.com', 'example.com']


def test_check_challenge_auth_ns_flow_mocked():
    """POST check-challenge end-to-end với DNS đã mock: NS1 có TXT đúng,
    NS2 trả NoAnswer -> all_ok False, status pending, auth_ns_check đủ
    2 nhóm với cờ ok từng NS, detail nêu rõ NS nào chưa có."""
    ns = {'example.com': ['ns1.example.com.', 'ns2.example.com.']}
    a = {'ns1.example.com': ['192.0.2.1'], 'ns2.example.com': ['192.0.2.2']}
    txt = {'192.0.2.1': ['EXPECTED_VALUE_1', 'EXPECTED_VALUE_2'],
           '192.0.2.2': 'NOANSWER'}
    # NS1 trả cả 2 giá trị (đủ cho cả example.com lẫn www.example.com),
    # NS2 trả NoAnswer cho cả 2 -> cả 2 domain đều NOT ok.
    sid, _ = _seed_session()
    p_doh, p_res = _patch_auth_dns(ns, a, txt)
    try:
        with p_doh, p_res:
            client = appmod.app.test_client()
            resp = _post_check(client, sid)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data.get('all_ok') is False
        assert data.get('status') == 'pending'
        results = data.get('results') or []
        assert len(results) == 2
        assert all(r['ok'] is False for r in results)
        assert all('ns2.example.com' in (r.get('detail') or '') for r in results)
        groups = data.get('auth_ns_check') or []
        assert len(groups) == 2
        for g in groups:
            assert g.get('fallback') is False
            by_ns = {n['ns']: n for n in g['nameservers']}
            assert by_ns['ns1.example.com']['ok'] is True
            assert by_ns['ns2.example.com']['ok'] is False
    finally:
        _drop_session(sid)


def test_phase3_frontend_auth_ns_renderer_present():
    """Kiểm tra tĩnh: renderer mới vẽ NS quản lý, không còn nhãn tra cứu
    DNS công cộng cũ; poller/item/busy đọc auth_ns_check."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    js = open(os.path.join(root, 'static', 'js', 'main.js'), encoding='utf-8').read()
    assert 'Nameserver quản lý (authoritative)' in js
    assert 'auth_ns_check' in js
    assert 'NS quản lý' in js
    assert 'Tra cứu DNS công cộng:' not in js
    assert 'dns_cache_clear' not in js
    assert "data.auth_ns_check || []" in js
