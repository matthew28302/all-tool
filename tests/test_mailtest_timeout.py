"""Tests cho ngan sach tong /api/mail-test (muc 5, 01/12/2026) — chi chay local.

Can cu: MAIL_TEST_TIMEOUT=12s chi la timeout cho TUNG thao tac socket
(connect, banner, EHLO, login...). Moi giao thuc chay nhieu buoc noi tiep
nen server 'chay nho giot' (banner sau 11s roi im lang) keo 1 giao thuc
len ~23s du 3 giao thuc da chay song song. Ngan sach tong
MAIL_TEST_TOTAL_TIMEOUT (mac dinh 15s) phai chan response o ~15s va van
tra du ket qua tung phan, giu nguyen shape JSON + tieng Viet.
Khong gui mail that (smtp.send=false), chi dung server gia lap local.
"""
import socket
import threading
import time

import app as appmod


def _slow_drip_server(banner: bytes):
    """Listener local: chap nhan TCP, doi 11s moi gui banner, roi im lang.

    Tra ve (port, stop) — port chon tu dong (bind 0).
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def handle(conn):
        try:
            time.sleep(11)
            conn.sendall(banner)
            stop.wait(120)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def accept_loop():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
        try:
            srv.close()
        except OSError:
            pass

    threading.Thread(target=accept_loop, daemon=True).start()
    return port, stop


def _mail_test_payload(server, ports):
    return {
        "server": server,
        "username": "test@example.com",
        "password": "testpass123",
        "protocols": {
            "smtp": {"enabled": True, "security": "none", "port": ports["smtp"]},
            "pop": {"enabled": True, "security": "none", "port": ports["pop"]},
            "imap": {"enabled": True, "security": "none", "port": ports["imap"]},
        },
        "smtp": {"send": False},
    }


def test_mail_test_total_budget_caps_slow_drip():
    """Server nho giot (banner 11s + im lang) truoc day tra ve sau ~23s;
    nay response phai <= 20s, du 3 ket qua, dung shape JSON, tieng Viet."""
    servers = {}
    stops = []
    try:
        for name, banner in (
            ("smtp", b"220 slow.local ESMTP\r\n"),
            ("pop", b"+OK slow.local POP3 ready\r\n"),
            ("imap", b"* OK slow.local IMAP ready\r\n"),
        ):
            port, stop = _slow_drip_server(banner)
            servers[name] = port
            stops.append(stop)

        client = appmod.app.test_client()
        started = time.perf_counter()
        resp = client.post("/api/mail-test", json=_mail_test_payload("127.0.0.1", servers))
        elapsed = time.perf_counter() - started

        assert resp.status_code == 200
        assert elapsed < 20, f"tong thoi gian {elapsed:.2f}s vuot 20s"
        data = resp.get_json()
        assert data["total"] == 3 and len(data["results"]) == 3
        assert data["ok_count"] == 0
        by_protocol = {r["protocol"]: r for r in data["results"]}
        for protocol in ("smtp", "pop", "imap"):
            result = by_protocol[protocol]
            # Shape JSON giong _mail_test_protocol tra ve.
            assert set(
                ("ok", "stage", "message", "details", "protocol",
                 "server", "port", "security", "duration_ms")
            ) <= set(result)
            assert result["ok"] is False
            assert result["server"] == "127.0.0.1"
            assert result["port"] == servers[protocol]
            assert "Quá thời gian test" in result["message"]
            assert str(appmod.MAIL_TEST_TOTAL_TIMEOUT) in result["message"]
    finally:
        for stop in stops:
            stop.set()


def test_mail_test_fast_fail_keeps_original_message():
    """Port dong (connection refused): fail nhanh, giu nguyen thong bao goc."""
    closed_port = 59998
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        assert probe.connect_ex(("127.0.0.1", closed_port)) != 0

    client = appmod.app.test_client()
    started = time.perf_counter()
    resp = client.post(
        "/api/mail-test",
        json={
            "server": "127.0.0.1",
            "username": "test@example.com",
            "password": "testpass123",
            "protocols": {"smtp": {"enabled": True, "security": "none", "port": closed_port}},
            "smtp": {"send": False},
        },
    )
    elapsed = time.perf_counter() - started

    assert resp.status_code == 200
    assert elapsed < 5, f"fail nhanh phai < 5s, thuc te {elapsed:.2f}s"
    data = resp.get_json()
    assert data["total"] == 1 and data["ok_count"] == 0
    result = data["results"][0]
    assert result["protocol"] == "smtp" and result["ok"] is False
    assert result["stage"] == "connect"
    assert "từ chối kết nối" in result["message"]
