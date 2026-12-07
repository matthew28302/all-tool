"""Tab Chặn quốc tế (geo check, 07/12/2026): parse node check-host.net,
verdict logic, route /api/check-geo (mock network)."""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod


class _FakeResp:
    def __init__(self, text='', json_data=None, url='https://check-host.net/check-http'):
        self.text = text
        self._json = json_data
        self.url = url

    def json(self):
        return self._json


class _FakeSession:
    """Giả lập requests.Session cho flow check-host: GET1 trả form CSRF,
    GET2 trả request_id + nodes, poll trả kết quả."""

    def __init__(self, nodes, results):
        self.nodes = nodes
        self.results = results
        self.calls = []
        self.cookies = {'csrf_token': 'aa' * 20}

    def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append((url, params))
        if 'check-http' in url and not params.get('csrf_token'):
            return _FakeResp(text='<input name="csrf_token" value="bb">')
        if 'check-http' in url:
            return _FakeResp(json_data={'ok': 1, 'request_id': 'rid1', 'nodes': self.nodes})
        return _FakeResp(json_data=self.results)


NODES = {
    'us1.node.check-host.net': ['us', 'United States', 'Los Angeles'],
    'de1.node.check-host.net': ['de', 'Germany', 'Frankfurt'],
    'jp1.node.check-host.net': ['jp', 'Japan', 'Tokyo'],
}


def test_parse_nodes_blocked_ok_error():
    results = {
        'us1.node.check-host.net': [[1, 0.5, 'Forbidden', '403', '1.2.3.4']],
        'de1.node.check-host.net': [[1, 0.2, 'OK', '200', '1.2.3.5']],
        # 07/12/2026: connection timeout = chặn hẳn, không còn tính là lỗi.
        'jp1.node.check-host.net': [[0, 3.0, 'Connection timed out', None, None]],
    }
    rows = appmod._geo_parse_nodes(NODES, results)
    by_node = {r['node']: r for r in rows}
    assert by_node['us1.node.check-host.net']['verdict'] == 'blocked'
    assert by_node['us1.node.check-host.net']['code'] == '403'
    assert by_node['de1.node.check-host.net']['verdict'] == 'ok'
    assert by_node['jp1.node.check-host.net']['verdict'] == 'blocked'
    assert 'timed out' in by_node['jp1.node.check-host.net']['error']


def test_parse_nodes_text_without_code():
    """check-host không trả mã số, chỉ trả dòng chữ: suy mã từ chữ."""
    results = {
        # flag=0, text "Forbidden", code null -> 403 blocked (như ảnh
        # user gửi: cột mã "–" nhưng kết quả "Forbidden").
        'us1.node.check-host.net': [[0, None, 'Forbidden', None, None]],
        # flag=1 nhưng code null, text "Forbidden" -> cũng 403.
        'de1.node.check-host.net': [[1, None, 'Forbidden', None, None]],
        # "Not Found" -> 404, mã khác (không phải chặn).
        'jp1.node.check-host.net': [[0, None, 'Not Found', None, None]],
    }
    rows = appmod._geo_parse_nodes(NODES, results)
    by_node = {r['node']: r for r in rows}
    assert by_node['us1.node.check-host.net']['verdict'] == 'blocked'
    assert by_node['us1.node.check-host.net']['code'] == '403'
    assert by_node['de1.node.check-host.net']['verdict'] == 'blocked'
    assert by_node['de1.node.check-host.net']['code'] == '403'
    assert by_node['jp1.node.check-host.net']['verdict'] == 'other'
    assert by_node['jp1.node.check-host.net']['code'] == '404'


def test_parse_nodes_unmapped_error_stays_error():
    """Chữ không suy được (vd connection refused) thì vẫn là lỗi,
    không đoán bừa là chặn."""
    results = {
        'us1.node.check-host.net': [[0, None, 'Connection refused', None, None]],
        'de1.node.check-host.net': [[0, None, 'Name or service not known', None, None]],
        'jp1.node.check-host.net': [[1, 0.2, 'OK', '200', '1.2.3.5']],
    }
    rows = appmod._geo_parse_nodes(NODES, results)
    by_node = {r['node']: r for r in rows}
    assert by_node['us1.node.check-host.net']['verdict'] == 'error'
    assert by_node['de1.node.check-host.net']['verdict'] == 'error'
    assert by_node['jp1.node.check-host.net']['verdict'] == 'ok'


def test_verdict_forbidden_worldwide_blocked():
    """12 node Forbidden (không mã) + 1 node VN 301 -> kết luận chặn,
    mã 403. Trước fix: 12 node tính là lỗi nên verdict là unknown."""
    rows = []
    for i in range(12):
        rows.append({'verdict': 'blocked', 'code': '403', 'node': f'n{i}'})
    rows.append({'verdict': 'ok', 'code': '301', 'node': 'vn1'})
    v, reason = appmod._geo_verdict(rows)
    assert v == 'blocked'
    assert '403' in reason


def test_parse_nodes_redirect_is_ok():
    # 301 http->https là truy cập được, không phải bị chặn.
    rows = appmod._geo_parse_nodes(
        {'us1.node.check-host.net': ['us', 'United States', 'LA']},
        {'us1.node.check-host.net': [[1, 0.3, 'Moved Permanently', '301', '1.2.3.4']]})
    assert rows[0]['verdict'] == 'ok'


def test_verdict_blocked_open_mixed():
    def row(v):
        return {'verdict': v, 'code': '403' if v == 'blocked' else '200'}
    v, _ = appmod._geo_verdict([row('blocked'), row('blocked'), row('ok')])
    assert v == 'blocked'
    v, _ = appmod._geo_verdict([row('ok'), row('ok')])
    assert v == 'open'
    v, _ = appmod._geo_verdict([row('blocked'), row('ok'), row('ok'), row('ok')])
    assert v == 'mixed'
    v, _ = appmod._geo_verdict([{'verdict': 'timeout', 'code': None}])
    assert v == 'unknown'


def test_check_geo_direct_json_no_csrf(monkeypatch):
    """check-host.net thỉnh thoảng trả JSON thẳng, không cần form CSRF."""
    class _DirectSession:
        cookies = {}

        def get(self, url, params=None, headers=None, timeout=None):
            return _FakeResp(json_data={'ok': 1, 'request_id': 'rid9',
                                        'nodes': {'us1.node.check-host.net': ['us', 'United States', 'LA']}})
    monkeypatch.setattr(appmod.requests, 'Session', _DirectSession)
    monkeypatch.setattr(appmod, '_geo_checkhost_poll',
                        lambda s, rid: {'us1.node.check-host.net': [[1, 0.2, 'OK', '200', '1.2.3.4']]})
    monkeypatch.setattr(appmod, '_geo_direct_probe',
                        lambda d: {'status': 200, 'location': None, 'time': 0.3, 'error': None})
    client = appmod.app.test_client()
    resp = client.post('/api/check-geo', json={'domain': 'example.com'})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    assert resp.get_json()['verdict'] == 'open'


def test_check_geo_route_mocked(monkeypatch):
    nodes = NODES
    results = {
        'us1.node.check-host.net': [[1, 0.5, 'Forbidden', '403', '1.2.3.4']],
        'de1.node.check-host.net': [[1, 0.2, 'OK', '200', '1.2.3.5']],
        'jp1.node.check-host.net': [[1, 0.3, 'OK', '200', '1.2.3.6']],
    }
    monkeypatch.setattr(appmod.requests, 'Session', lambda: _FakeSession(nodes, results))
    monkeypatch.setattr(appmod, '_geo_direct_probe',
                        lambda d: {'status': 403, 'location': None, 'time': 0.4, 'error': None})
    client = appmod.app.test_client()
    resp = client.post('/api/check-geo', json={'domain': 'example.com'})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data['domain'] == 'example.com'
    assert data['verdict'] == 'mixed'  # 1 blocked / 3 answered
    assert data['summary']['blocked'] == 1
    assert data['summary']['ok'] == 2
    assert data['control']['status'] == 403
    assert data['source'] == 'check-host.net'


def test_check_geo_route_forbidden_no_code(monkeypatch):
    """Kịch bản ảnh user gửi 07/12: 12 node flag=0 text "Forbidden"
    (không mã/không IP/không time) + 1 node VN 301 -> API phải kết
    luận chặn với mã 403, không phải unknown."""
    nodes = {f'n{i}.node.check-host.net': ['xx', 'Country', 'City']
             for i in range(12)}
    nodes['vn1.node.check-host.net'] = ['vn', 'Vietnam', 'Ho Chi Minh City']
    results = {f'n{i}.node.check-host.net': [[0, None, 'Forbidden', None, None]]
               for i in range(12)}
    results['vn1.node.check-host.net'] = [[1, 2.28, 'Moved Permanently', '301', '103.77.162.10']]
    monkeypatch.setattr(appmod.requests, 'Session', lambda: _FakeSession(nodes, results))
    monkeypatch.setattr(appmod, '_geo_direct_probe',
                        lambda d: {'status': 301, 'location': None, 'time': 0.4, 'error': None})
    client = appmod.app.test_client()
    resp = client.post('/api/check-geo', json={'domain': 'example.com'})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data['verdict'] == 'blocked'
    assert '403' in data['verdict_reason']
    assert data['summary']['blocked'] == 12
    assert data['summary']['ok'] == 1
    by_node = {r['node']: r for r in data['nodes']}
    assert by_node['n0.node.check-host.net']['code'] == '403'
    assert by_node['n0.node.check-host.net']['verdict'] == 'blocked'
    assert by_node['vn1.node.check-host.net']['verdict'] == 'ok'


def test_check_geo_invalid_domain():
    client = appmod.app.test_client()
    resp = client.post('/api/check-geo', json={'domain': 'a..b.com'})
    assert resp.status_code == 400
