"""Smoke test Playwright cho 13 tab (P3-7).

Chạy server waitress thật trên cổng 2807 (không dùng 2803 đang chạy sẵn),
mở homepage bằng chromium_headless_shell đã cài sẵn trong máy, bấm từng tab
và kiểm tra panel tương ứng hiển thị. Không gọi API mạng ngoài.
"""
import glob
import os
import re
import subprocess
import sys
import time
import urllib.request

import pytest
from playwright.sync_api import sync_playwright

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_BIN = os.path.join(REPO_ROOT, '.venv-test', 'bin')
BASE_URL = 'http://127.0.0.1:2807'

TAB_IDS = ['dns', 'bulkdns', 'bulkssl', 'dnshistory', 'sslcheck', 'hostcheck',
           'geocheck', 'blacklist', 'emailauth', 'mailtest', 'ssl', 'ssldecoder', 'freessl']


def _headless_shell_path():
    candidates = glob.glob(os.path.expanduser(
        '~/.cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell'))
    if not candidates:
        # Fallback: đường dẫn cũ (chrome-linux/headless_shell)
        candidates = glob.glob(os.path.expanduser(
            '~/.cache/ms-playwright/chromium_headless_shell-*/chrome-linux/headless_shell'))
    if not candidates:
        pytest.skip('chromium_headless_shell chưa được cài trong máy')
    return sorted(candidates)[-1]


def _wait_for_ping(timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(BASE_URL + '/ping', timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    raise RuntimeError('server test không lên trong 60s')


@pytest.fixture(scope='session')
def server():
    proc = subprocess.Popen(
        [os.path.join(VENV_BIN, 'waitress-serve'),
         '--host=127.0.0.1', '--port=2807', '--threads=4', 'app:app'],
        cwd=REPO_ROOT,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_ping()
        yield BASE_URL
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_homepage_loads(server):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=_headless_shell_path())
        try:
            page = browser.new_page(viewport={'width': 1280, 'height': 800})
            page.goto(server + '/', wait_until='domcontentloaded')
            page.wait_for_selector('.tab-btn[data-tab="dns"]', timeout=10000)
            assert 'All-Tool' in page.title() or 'All-Tool' in page.content()
        finally:
            browser.close()


def test_all_thirteen_tabs_switch(server):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=_headless_shell_path())
        try:
            page = browser.new_page(viewport={'width': 1280, 'height': 800})
            page.goto(server + '/', wait_until='domcontentloaded')
            buttons = page.locator('.tab-btn[data-tab]')
            assert buttons.count() == 13, f'đếm được {buttons.count()} tab, kỳ vọng 13'
            for tab_id in TAB_IDS:
                page.locator(f'.tab-btn[data-tab="{tab_id}"]').click()
                panel = page.locator(f'#tab-{tab_id}')
                assert panel.is_visible(), f'panel tab-{tab_id} không hiển thị sau khi bấm'
        finally:
            browser.close()


def test_dns_tab_shows_lookup_error_banner(server):
    """Trên máy này UDP DNS bị chặn -> check DNS không được hiện bảng trống.
    Từ 07/12/2026 DoH fallback cứu được 4/25 resolver nên detail check
    trả kết quả từng phần (tỉ lệ N/25) thay vì banner lỗi; nếu DoH cũng
    chập chờn thì banner 'Không kiểm tra được DNS' phải hiện. Cả hai
    trường hợp đều phải có nội dung rõ ràng, không bảng trống."""
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=_headless_shell_path())
        try:
            page = browser.new_page(viewport={'width': 1280, 'height': 800})
            page.goto(server + '/', wait_until='domcontentloaded')
            page.locator('.tab-btn[data-tab="dns"]').click()
            page.fill('#domainInput', 'google.com')
            page.locator('#checkDnsBtn').click()
            # Chờ kết quả render (detail mode mặc định)
            page.wait_for_selector('#results.show', timeout=30000)
            body_text = page.locator('#tab-dns').inner_text()
            assert ('Không kiểm tra được DNS' in body_text
                    or re.search(r'\d+/25', body_text)), \
                'detail check phải hiện banner lỗi hoặc tỉ lệ N/25, không được bảng trống'
        finally:
            browser.close()
