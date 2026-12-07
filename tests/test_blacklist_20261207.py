"""Tab Blacklist IP (07/12/2026): DNSBL query, verdict, route
/api/check-blacklist (mock network)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod


def _fake_dnsbl_factory(mapping):
    """mapping: zone -> (listed, values, error). Trả hàm thay _dnsbl_query."""
    def _fake(name, rtype='A', doh_base='google'):
        for zone, (listed, values, err) in mapping.items():
            if name.endswith('.' + zone):
                if rtype == 'TXT':
                    return (True, ['https://example.invalid/reason'], None) if listed else (False, [], None)
                return listed, values, err
        return False, [], None
    return _fake


def test_check_blacklist_listed_and_clean(monkeypatch):
    mapping = {
        'zen.spamhaus.org': (True, ['127.0.0.2'], None),
        'bl.spamcop.net': (True, ['127.0.0.2'], None),
        'b.barracudacentral.org': (False, [], None),
    }
    monkeypatch.setattr(appmod, '_dnsbl_query', _fake_dnsbl_factory(mapping))
    monkeypatch.setattr(appmod, '_DNSBL_ZONES', list(mapping.keys()) and [
        ('zen.spamhaus.org', 'Spamhaus ZEN'),
        ('bl.spamcop.net', 'SpamCop'),
        ('b.barracudacentral.org', 'Barracuda'),
    ])
    rows = appmod._check_blacklist('127.0.0.2')
    by_zone = {r['zone']: r for r in rows}
    assert by_zone['zen.spamhaus.org']['status'] == 'listed'
    assert by_zone['zen.spamhaus.org']['reason'] == 'https://example.invalid/reason'
    assert by_zone['bl.spamcop.net']['status'] == 'listed'
    assert by_zone['b.barracudacentral.org']['status'] == 'clean'


def test_check_blacklist_spamhaus_control_code_unavailable(monkeypatch):
    """Spamhaus trả mã điều khiển 127.255.255.254 (chặn query qua public
    resolver) thì báo 'unavailable', không tính là listed cũng không
    tính là sạch."""
    mapping = {'zen.spamhaus.org': (True, ['127.255.255.254'], None)}
    monkeypatch.setattr(appmod, '_dnsbl_query', _fake_dnsbl_factory(mapping))
    monkeypatch.setattr(appmod, '_DNSBL_ZONES', [('zen.spamhaus.org', 'Spamhaus ZEN')])
    rows = appmod._check_blacklist('1.2.3.4')
    assert rows[0]['status'] == 'unavailable'
    assert 'check.spamhaus.org' in rows[0]['reason']


def test_check_blacklist_route_listed(monkeypatch):
    mapping = {
        'zen.spamhaus.org': (True, ['127.0.0.4'], None),
        'bl.spamcop.net': (False, [], None),
    }
    monkeypatch.setattr(appmod, '_dnsbl_query', _fake_dnsbl_factory(mapping))
    monkeypatch.setattr(appmod, '_DNSBL_ZONES', [
        ('zen.spamhaus.org', 'Spamhaus ZEN'),
        ('bl.spamcop.net', 'SpamCop'),
    ])
    client = appmod.app.test_client()
    resp = client.post('/api/check-blacklist', json={'ip': '127.0.0.2'})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    data = resp.get_json()
    assert data['verdict'] == 'listed'
    assert data['listed_count'] == 1
    assert data['ip'] == '127.0.0.2'


def test_check_blacklist_route_domain(monkeypatch):
    monkeypatch.setattr(appmod, '_dnsbl_resolve_domain', lambda d: '8.8.8.8')
    monkeypatch.setattr(appmod, '_check_blacklist', lambda ip: [
        {'zone': 'zen.spamhaus.org', 'label': 'Spamhaus ZEN', 'status': 'clean',
         'code': None, 'reason': None, 'error': None}])
    client = appmod.app.test_client()
    resp = client.post('/api/check-blacklist', json={'ip': 'google.com'})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['verdict'] == 'clean'
    assert data['ip'] == '8.8.8.8'
    assert data['domain'] == 'google.com'


def test_check_blacklist_private_ip_rejected():
    client = appmod.app.test_client()
    resp = client.post('/api/check-blacklist', json={'ip': '192.168.1.1'})
    assert resp.status_code == 400
    resp = client.post('/api/check-blacklist', json={'ip': 'khong-phai-ip'})
    assert resp.status_code == 400
