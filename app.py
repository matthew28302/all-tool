#!/usr/bin/env python3
"""
DNS Checker Tool - Ultra Fast Version
Parallel queries, no WHOIS, minimal timeouts
"""

import logging
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] %(levelname)s in %(module)s: %(message)s')
logger = logging.getLogger(__name__)
logging.getLogger('urllib3').setLevel(logging.WARNING)

from flask import Flask, render_template, request, jsonify, Response, abort, make_response, send_file, stream_with_context
from werkzeug.exceptions import RequestEntityTooLarge
import os
import subprocess
import shutil
import gzip as _gzip
import mimetypes
import uuid
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from flask_cors import CORS
import dns.resolver
import dns.exception
import dns.rdatatype
from datetime import datetime, timezone
from typing import Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, TimeoutError as FuturesTimeoutError
import threading
import ssl
import tempfile
import socket
import smtplib
import poplib
import imaplib
import ipaddress
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
import requests
from requests.adapters import HTTPAdapter
import re
import json
import time
import hashlib
import hmac
from collections import deque
import base64
from urllib.parse import urlparse, quote
from dataclasses import asdict
import whois_lookup
import python_detector

# ACME / Let's Encrypt
import josepy as jose
import acme.messages
from acme import client as acme_client, messages as acme_messages

app = Flask(__name__, static_folder=None)
# CORS: mặc định SAME-ORIGIN (không bật CORS) — trình duyệt khác origin sẽ bị
# chặn. Chỉ mở khi chủ sở hữu đặt env, vd:
#   CORS_ORIGINS="https://a.com,https://b.com"  -> chỉ 2 origin đó
#   CORS_ORIGINS="*"                             -> mở hết (chỉ dùng khi cố ý)
_cors_config = os.environ.get('CORS_ORIGINS')
if _cors_config is not None and _cors_config.strip():
    if _cors_config.strip() == '*':
        CORS(app)
    else:
        CORS(app, origins=[o.strip() for o in _cors_config.split(',') if o.strip()])
# (Không đặt CORS_ORIGINS = không gọi CORS(app): same-origin, an toàn mặc định.)

# =====================================================================
# BẢO MẬT API (nhóm P0, 30/11/2026) — auth token + IP allowlist +
# rate-limit sliding-window in-memory + giới hạn kích thước upload.
# Áp dụng cho MỌI /api/* qua @app.before_request (kể cả route thêm sau).
# / , /ping và /static/* KHÔNG bị khóa (trang web + health-check vẫn mở).
#
# Hành vi khi env CHƯA đặt (mặc định): app chạy như cũ, KHÔNG yêu cầu
# token — để chủ sở hữu dùng local không bị khóa ngoài. Khi deploy cho
# người khác dùng / mở ra mạng, BẮT BUỘC đặt ALLTOOL_API_TOKEN.
#   ALLTOOL_API_TOKEN=<token dài ngẫu nhiên>   -> mọi /api/* yêu cầu
#       header "X-API-Token: <token>" (so sánh constant-time). Sai/thiếu
#       token -> 401. Token KHÔNG bao giờ được log.
#   ALLTOOL_API_ALLOW_IPS="127.0.0.1,::1,192.168.1.0/24"
#       -> chỉ các IP/CIDR này được gọi /api/*, IP khác -> 403. Không đặt
#       thì không giới hạn IP. Nên đặt kèm token khi mở ra LAN/mạng.
#   ALLTOOL_RATE_LIMIT_PER_MINUTE=60            (mặc định 60 req/phút/IP)
#   ALLTOOL_RATE_LIMIT_SENSITIVE_PER_MINUTE=10  (mặc định 10 req/phút/IP
#       cho /api/mail-test và /api/ssl-free/* — gửi mail/cấp cert thật)
#   ALLTOOL_MAX_UPLOAD_MB=50                   (mặc định 50 MB; vượt -> 413)
# Lưu ý: rate-limit lưu trong RAM của 1 process; nếu chạy nhiều process
# (nhiều worker) thì giới hạn nhân lên theo số process — chấp nhận được
# cho tool nội bộ, không dùng cho public quy mô lớn.
# =====================================================================
_API_TOKEN = os.environ.get('ALLTOOL_API_TOKEN') or ''
if not _API_TOKEN:
    logger.warning(
        'ALLTOOL_API_TOKEN chưa đặt: mọi /api/* đang MỞ không cần auth. '
        'Đặt env này trước khi cho người khác dùng / mở ra mạng.')
_API_ALLOW_NETWORKS = []
for _entry in (os.environ.get('ALLTOOL_API_ALLOW_IPS') or '').split(','):
    _entry = _entry.strip()
    if _entry:
        try:
            _API_ALLOW_NETWORKS.append(ipaddress.ip_network(_entry, strict=False))
        except ValueError:
            logger.warning('ALLTOOL_API_ALLOW_IPS: bỏ qua giá trị không hợp lệ: %r', _entry)


def _rate_limit_per_minute():
    try:
        return max(1, int(os.environ.get('ALLTOOL_RATE_LIMIT_PER_MINUTE', '60')))
    except ValueError:
        return 60


def _sensitive_rate_limit_per_minute():
    try:
        return max(1, int(os.environ.get('ALLTOOL_RATE_LIMIT_SENSITIVE_PER_MINUTE', '10')))
    except ValueError:
        return 10


def _max_upload_mb():
    try:
        return max(1, int(os.environ.get('ALLTOOL_MAX_UPLOAD_MB', '50')))
    except ValueError:
        return 50


app.config['MAX_CONTENT_LENGTH'] = _max_upload_mb() * 1024 * 1024

# Sliding-window in-memory: {(client_ip, bucket): deque[timestamp]} + lock.
# F1: bucket tách theo nhóm endpoint — trước đây 1 bucket/IP cho mọi /api/*
# nên monitor poll status (2s/lần) tự ăn hết budget 10/phút của /api/ssl-free/
# và bóp chết cả thao tác người dùng. Giờ: 'status' (poll session, read-only)
# có bucket riêng 60/phút; 'sensitive' (mail-test + ssl-free ghi) 10/phút;
# 'general' còn lại 60/phút.
_rate_buckets: dict = {}
_rate_lock = threading.Lock()
_RATE_WINDOW_SECONDS = 60
_SENSITIVE_API_PREFIXES = ('/api/mail-test', '/api/ssl-free/')
_STATUS_POLL_PREFIX = '/api/ssl-free/session/'
_STATUS_POLL_LIMIT_PER_MINUTE = 60


def _client_ip():
    return request.remote_addr or 'unknown'


def _rate_limited(client_ip, limit, bucket_name='general'):
    """True nếu IP đã vượt `limit` request trong cửa sổ 60s qua (theo bucket)."""
    now = time.monotonic()
    key = (client_ip, bucket_name)
    with _rate_lock:
        bucket = _rate_buckets.setdefault(key, deque())
        while bucket and bucket[0] <= now - _RATE_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= limit:
            return True
        bucket.append(now)
        return False


@app.before_request
def _api_security_gate():
    # Chặn sớm body vượt MAX_CONTENT_LENGTH: Flask/Werkzeug chỉ raise
    # RequestEntityTooLarge khi view đọc request, mà nhiều view bắt hết
    # Exception rồi trả 500 — nên kiểm tra Content-Length ở đây để luôn
    # trả 413 JSON gọn gàng. (Trường hợp không có Content-Length thì
    # errorhandler(413) bên dưới lo.)
    if request.content_length is not None and request.content_length > app.config['MAX_CONTENT_LENGTH']:
        return jsonify({'error': 'File/request quá lớn (tối đa %d MB)' % _max_upload_mb()}), 413
    if not request.path.startswith('/api/'):
        return None
    client_ip = _client_ip()
    # 1. IP allowlist (nếu có đặt) — chặn trước cả auth/rate-limit.
    if _API_ALLOW_NETWORKS:
        try:
            addr = ipaddress.ip_address(client_ip)
        except ValueError:
            addr = None
        if addr is None or not any(addr in net for net in _API_ALLOW_NETWORKS):
            logger.warning('API bị chặn theo IP allowlist: %s -> %s', client_ip, request.path)
            return jsonify({'error': 'Forbidden: IP không được phép'}), 403
    # 2. Rate-limit (trước auth để chống dò token bằng brute-force).
    # F1: bucket riêng theo nhóm — poll status (GET, read-only) không ăn
    # chung budget với các thao tác ssl-free nhạy cảm.
    if request.method == 'GET' and request.path.startswith(_STATUS_POLL_PREFIX) and request.path.endswith('/status'):
        bucket_name, limit = 'status', _STATUS_POLL_LIMIT_PER_MINUTE
    elif request.path.startswith(_SENSITIVE_API_PREFIXES):
        bucket_name, limit = 'sensitive', _sensitive_rate_limit_per_minute()
    else:
        bucket_name, limit = 'general', _rate_limit_per_minute()
    if _rate_limited(client_ip, limit, bucket_name):
        resp = jsonify({'error': 'Too many requests, thử lại sau 60 giây'})
        resp.headers['Retry-After'] = '60'
        return resp, 429
    # 3. Token auth — chỉ bắt buộc khi ALLTOOL_API_TOKEN đã đặt.
    if _API_TOKEN:
        token = request.headers.get('X-API-Token', '')
        if not hmac.compare_digest(token, _API_TOKEN):
            logger.warning('API bị chặn do thiếu/sai token: %s -> %s', client_ip, request.path)
            return jsonify({'error': 'Unauthorized: thiếu hoặc sai X-API-Token'}), 401
    return None


@app.errorhandler(413)
def _handle_request_too_large(exc):
    # Flask tự raise khi body vượt MAX_CONTENT_LENGTH (vd upload ZIP > 50MB).
    return jsonify({'error': 'File/request quá lớn (tối đa %d MB)' % _max_upload_mb()}), 413

# ==== Static files: cache 1 ngày + gzip (hiệu năng) ====
_static_cache: dict = {}
_static_cache_lock = threading.Lock()

@app.route('/static/<path:filename>', endpoint='static')
def custom_static(filename):
    static_root = os.path.abspath(os.path.join(app.root_path, 'static'))
    full_path = os.path.abspath(os.path.join(static_root, filename))
    # Chống path traversal
    if not full_path.startswith(static_root + os.sep) or not os.path.isfile(full_path):
        abort(404)

    try:
        mtime = os.path.getmtime(full_path)
    except OSError:
        abort(404)

    # Trả về cache nếu file không đổi (tránh đọc + gzip lại mỗi request)
    with _static_cache_lock:
        cached = _static_cache.get(full_path)
        if cached and cached['mtime'] == mtime:
            data, mimetype = cached['data'], cached['mimetype']
            compressed = cached.get('gz')
            gzip_ok = (
                cached.get('compressible')
                and compressed is not None
                and 'gzip' in request.headers.get('Accept-Encoding', '')
            )
            response = Response(compressed if gzip_ok else data, mimetype=mimetype)
            # File versioned (?v=) thì cho phép cache immutable — khỏi revalidate
            if request.args.get('v'):
                response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
            else:
                response.headers['Cache-Control'] = 'public, max-age=86400'
            if gzip_ok:
                response.headers['Content-Encoding'] = 'gzip'
                response.headers['Vary'] = 'Accept-Encoding'
            return response

    with open(full_path, 'rb') as handle:
        data = handle.read()

    mimetype = mimetypes.guess_type(full_path)[0] or 'application/octet-stream'
    compressible = full_path.endswith(('.js', '.css', '.svg', '.json')) and len(data) > 1024
    compressed = _gzip.compress(data, 6) if compressible else None

    with _static_cache_lock:
        _static_cache[full_path] = {
            'mtime': mtime, 'data': data, 'mimetype': mimetype,
            'compressible': compressible, 'gz': compressed,
        }

    response = Response(data, mimetype=mimetype)
    # File versioned (?v=) thì cho phép cache immutable — khỏi revalidate
    if request.args.get('v'):
        response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
    else:
        response.headers['Cache-Control'] = 'public, max-age=86400'

    if compressible and compressed is not None and len(compressed) < len(data):
        if 'gzip' in request.headers.get('Accept-Encoding', ''):
            response.set_data(compressed)
            response.headers['Content-Encoding'] = 'gzip'
            response.headers['Vary'] = 'Accept-Encoding'
    return response



@app.route('/ping')
def ping():
    return 'OK', 200  # Response siêu ngắn


@app.route('/api/python-info', methods=['GET'])
@app.route('/api/system-info', methods=['GET'])
def api_system_info():
    """Returns details about OS and detected Python environment."""
    return jsonify(python_detector.get_system_python_info()), 200


















def _pick_ssl_file(files: List[str], candidates: List[str], *, allow_generic: bool = True) -> Optional[str]:
    lowered = {name.lower(): name for name in files}
    for candidate in candidates:
        match = lowered.get(candidate.lower())
        if match:
            return match

    if not allow_generic:
        return None

    for name in files:
        lower_name = name.lower()
        if any(token in lower_name for token in ['cert', 'bundle', 'chain', 'fullchain']):
            if any(lower_name.endswith(ext) for ext in ['.crt', '.pem', '.cer', '.txt']):
                return name
    return None


def _read_text_file(path: str, max_bytes: int = 256 * 1024) -> str:
    if not os.path.isfile(path):
        return ''
    try:
        if os.path.getsize(path) > max_bytes:
            return ''
        with open(path, 'r', encoding='utf-8') as handle:
            return handle.read()
    except Exception:
        return ''


def _scan_ssl_catalog(base_dir: str) -> List[dict]:
    results: List[dict] = []
    if not os.path.isdir(base_dir):
        return results

    for root, dirs, files in os.walk(base_dir):
        dirs.sort()
        if root.count(os.sep) - base_dir.count(os.sep) > 1:
            dirs[:] = []

        folder_name = os.path.basename(root)
        server_value = ''
        for candidate in ['server.txt', 'server_ip.txt', 'server-host.txt']:
            path = os.path.join(root, candidate)
            if os.path.isfile(path):
                try:
                    with open(path, 'r', encoding='utf-8') as handle:
                        server_value = (handle.read() or '').strip()
                    if server_value:
                        break
                except Exception:
                    continue

        key_name = _pick_ssl_file(
            files,
            ['key.txt', 'key.pem', 'key.key', 'private.key', 'private.pem', 'privkey.pem', 'server.key', 'domain.key'],
            allow_generic=False,
        )
        cert_name = _pick_ssl_file(
            files,
            ['cert.txt', 'cert.crt', 'cert.pem', 'certificate.pem', 'certificate.crt', 'fullchain.pem', 'fullchain.crt'],
        )
        bundle_name = _pick_ssl_file(
            files,
            ['bundle.txt', 'bundle.crt', 'bundle.pem', 'ca-bundle.crt', 'ca-bundle.pem', 'cabundle.crt', 'cabundle.pem', 'fullchain.pem', 'fullchain.crt', 'chain.pem', 'chain.crt'],
        )

        if not cert_name and not bundle_name and not key_name:
            continue

        entry = {
            "name": folder_name,
            "path": root,
            "domain": folder_name,
            "server": server_value,
            "key": _read_text_file(os.path.join(root, key_name)) if key_name else '',
            "cert": _read_text_file(os.path.join(root, cert_name)) if cert_name else '',
            "bundle": _read_text_file(os.path.join(root, bundle_name)) if bundle_name else '',
        }
        entry['domains'], entry['not_after'] = _ssl_cert_domains(entry['cert'])
        results.append(entry)
    results.sort(key=lambda item: item['name'].lower())
    return results


SSL_CATALOG_DEFAULT_DIR = os.getenv('SSL_CATALOG_DIR', os.path.join(os.path.expanduser('~'), 'Desktop', 'ssl'))
SSL_DOWNLOADS_DEFAULT_DIR = os.getenv('SSL_DOWNLOADS_DIR', os.path.join(os.path.expanduser('~'), 'Downloads'))


def _allowed_scan_roots() -> List[str]:
    """Các thư mục gốc được phép quét: ~/Desktop/ssl + ~/Downloads + roots bổ sung qua env SSL_CATALOG_ALLOWED_ROOTS (cách nhau bằng ;)."""
    roots = [
        os.path.abspath(os.path.expanduser(SSL_CATALOG_DEFAULT_DIR)),
        os.path.abspath(os.path.expanduser(SSL_DOWNLOADS_DEFAULT_DIR)),
    ]
    for extra in os.environ.get('SSL_CATALOG_ALLOWED_ROOTS', '').split(';'):
        extra = extra.strip()
        if extra:
            roots.append(os.path.abspath(os.path.expanduser(extra)))
    # Loại trùng, giữ thứ tự
    seen = set()
    unique_roots = []
    for root in roots:
        if root not in seen:
            seen.add(root)
            unique_roots.append(root)
    return unique_roots


def _is_scan_path_allowed(candidate: str) -> bool:
    """Chỉ cho phép đọc file trong ~/Desktop/ssl, ~/Downloads, roots env hoặc thư mục upload tạm — chặn đọc file hệ thống tuỳ ý."""
    candidate = os.path.abspath(os.path.expanduser(candidate))
    # Thư mục upload tạm do chính server tạo qua tempfile.mkdtemp(prefix='alltool-ssl-upload-')
    upload_prefix = os.path.join(os.path.abspath(tempfile.gettempdir()), 'alltool-ssl-upload-')
    if candidate.startswith(upload_prefix):
        return True
    for root in _allowed_scan_roots():
        if candidate == root or candidate.startswith(root + os.sep):
            return True
    return False


def _format_file_size(size: int) -> str:
    try:
        size = int(size)
    except Exception:
        return '-'
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.1f} MB"


def _format_mtime(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime('%Y-%m-%d %H:%M')
    except Exception:
        return ''


def _list_download_zip_files(keyword: str = '') -> List[dict]:
    """Liệt kê file .zip trong ~/Downloads (top-level), mới nhất trước."""
    base_dir = os.path.abspath(os.path.expanduser(SSL_DOWNLOADS_DEFAULT_DIR))
    if not os.path.isdir(base_dir):
        return []
    keyword = (keyword or '').strip().lower()
    items = []
    try:
        with os.scandir(base_dir) as entries:
            for entry in entries:
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    name = entry.name
                    if not name.lower().endswith('.zip'):
                        continue
                    if keyword and keyword not in name.lower():
                        continue
                    stat = entry.stat(follow_symlinks=False)
                    items.append({
                        "name": name,
                        "path": os.path.join(base_dir, name),
                        "size": stat.st_size,
                        "size_str": _format_file_size(stat.st_size),
                        "mtime": stat.st_mtime,
                        "mtime_str": _format_mtime(stat.st_mtime),
                    })
                except Exception:
                    continue
    except Exception:
        return []
    items.sort(key=lambda item: item.get('mtime') or 0, reverse=True)
    return items


def _list_ssl_folders(keyword: str = '') -> List[dict]:
    """Liệt kê thư mục con trong ~/Desktop/ssl (top-level), mới nhất trước."""
    base_dir = os.path.abspath(os.path.expanduser(SSL_CATALOG_DEFAULT_DIR))
    if not os.path.isdir(base_dir):
        return []
    keyword = (keyword or '').strip().lower()
    items = []
    try:
        with os.scandir(base_dir) as entries:
            for entry in entries:
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    name = entry.name
                    if name.startswith('.'):
                        continue
                    if keyword and keyword not in name.lower():
                        continue
                    full_path = os.path.join(base_dir, name)
                    try:
                        file_count = sum(1 for _ in os.scandir(full_path) if _.is_file(follow_symlinks=False))
                    except Exception:
                        file_count = 0
                    stat = entry.stat(follow_symlinks=False)
                    items.append({
                        "name": name,
                        "path": full_path,
                        "file_count": file_count,
                        "mtime": stat.st_mtime,
                        "mtime_str": _format_mtime(stat.st_mtime),
                    })
                except Exception:
                    continue
    except Exception:
        return []
    items.sort(key=lambda item: item.get('mtime') or 0, reverse=True)
    return items


@app.route('/api/ssl-catalog', methods=['GET'])
def api_ssl_catalog():
    requested_dir = request.args.get('path', '').strip()
    if requested_dir:
        base_dir = os.path.abspath(os.path.expanduser(requested_dir))
        if not _is_scan_path_allowed(base_dir):
            return jsonify({"items": [], "error": f"Đường dẫn ngoài phạm vi cho phép: {base_dir}"}), 200
    else:
        base_dir = SSL_CATALOG_DEFAULT_DIR

    if not os.path.isdir(base_dir):
        return jsonify({"items": [], "error": f"Thư mục không tồn tại: {base_dir}"}), 200

    results = _scan_ssl_catalog(base_dir)
    return jsonify({
        "items": results,
        "base_dir": base_dir
    }), 200


@app.route('/api/ssl-quick-list', methods=['GET'])
def api_ssl_quick_list():
    """Danh sách nhanh cho popup 'Hiển thị SSL': kind=zip -> file .zip trong ~/Downloads; kind=folder -> thư mục trong ~/Desktop/ssl."""
    kind = (request.args.get('kind', '') or '').strip().lower()
    keyword = (request.args.get('q', '') or '').strip()
    if kind not in ('zip', 'folder'):
        kind = 'zip'
    if kind == 'zip':
        base_dir = os.path.abspath(os.path.expanduser(SSL_DOWNLOADS_DEFAULT_DIR))
        if not os.path.isdir(base_dir):
            return jsonify({"kind": kind, "base_dir": base_dir, "items": [], "error": f"Thư mục không tồn tại: {base_dir}"}), 200
        return jsonify({"kind": kind, "base_dir": base_dir, "items": _list_download_zip_files(keyword), "error": ""}), 200
    base_dir = os.path.abspath(os.path.expanduser(SSL_CATALOG_DEFAULT_DIR))
    if not os.path.isdir(base_dir):
        return jsonify({"kind": kind, "base_dir": base_dir, "items": [], "error": f"Thư mục không tồn tại: {base_dir}"}), 200
    return jsonify({"kind": kind, "base_dir": base_dir, "items": _list_ssl_folders(keyword), "error": ""}), 200


@app.route('/api/ssl-quick-zip', methods=['GET'])
def api_ssl_quick_zip():
    """Trả về bytes của 1 file .zip trong ~/Downloads để frontend phân giải như Upload ZIP."""
    raw_path = (request.args.get('path', '') or '').strip()
    if not raw_path:
        return jsonify({"error": "Thiếu tham số path"}), 400
    full_path = os.path.abspath(os.path.expanduser(raw_path))
    if not _is_scan_path_allowed(full_path):
        return jsonify({"error": f"Đường dẫn ngoài phạm vi cho phép: {full_path}"}), 403
    if not os.path.isfile(full_path) or not full_path.lower().endswith('.zip'):
        return jsonify({"error": f"File ZIP không tồn tại: {full_path}"}), 404
    try:
        return send_file(full_path, as_attachment=True, download_name=os.path.basename(full_path))
    except Exception as exc:
        logger.exception('Error in /api/ssl-quick-zip')
        return _api_error(exc)


@app.route('/api/ssl-quick-folder', methods=['GET'])
def api_ssl_quick_folder():
    """Trả về nội dung text của 1 thư mục trong ~/Desktop/ssl để frontend phân giải như Scan Folder."""
    raw_path = (request.args.get('path', '') or '').strip()
    if not raw_path:
        return jsonify({"error": "Thiếu tham số path"}), 400
    full_path = os.path.abspath(os.path.expanduser(raw_path))
    if not _is_scan_path_allowed(full_path):
        return jsonify({"error": f"Đường dẫn ngoài phạm vi cho phép: {full_path}"}), 403
    if not os.path.isdir(full_path):
        return jsonify({"error": f"Thư mục không tồn tại: {full_path}"}), 404

    files: dict = {}
    total_bytes = 0
    file_count = 0
    # Đọc tối đa 200 file text, tổng tối đa ~8MB để tránh payload quá lớn
    for root, dirs, filenames in os.walk(full_path):
        dirs.sort()
        depth = root.count(os.sep) - full_path.count(os.sep)
        if depth > 1:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        for filename in sorted(filenames):
            if file_count >= 200 or total_bytes >= 8 * 1024 * 1024:
                break
            abs_path = os.path.join(root, filename)
            try:
                if os.path.getsize(abs_path) > 2 * 1024 * 1024:
                    continue
                with open(abs_path, 'r', encoding='utf-8', errors='strict') as handle:
                    content = handle.read()
            except Exception:
                continue
            rel_path = os.path.relpath(abs_path, full_path).replace(os.sep, '/')
            files[rel_path] = content
            total_bytes += len(content)
            file_count += 1

    if not files:
        return jsonify({"path": full_path, "files": {}, "error": "Không tìm thấy file text hợp lệ trong thư mục"}), 200
    return jsonify({"path": full_path, "files": files, "error": ""}), 200


def _secure_relative_path(path: str) -> str:
    # Keep browser uploads safe by stripping out traversal components.
    components = []
    for part in path.replace('\\', '/').split('/'):
        if part in ('', '.', '..'):
            continue
        components.append(os.path.basename(part))
    return os.path.join(*components) if components else ''


@app.route('/api/ssl-upload', methods=['POST'])
def api_ssl_upload():
    try:
        files = request.files.getlist('files')
        if not files:
            return jsonify({"error": "No files uploaded"}), 400

        target_dir = tempfile.mkdtemp(prefix='alltool-ssl-upload-')
        saved_count = 0
        for uploaded in files:
            rel_path = uploaded.filename or ''
            rel_path = _secure_relative_path(rel_path)
            if not rel_path:
                continue
            dest_path = os.path.join(target_dir, rel_path)
            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            uploaded.save(dest_path)
            saved_count += 1

        if saved_count == 0:
            return jsonify({"error": "Uploaded files were empty or invalid"}), 400

        results = _scan_ssl_catalog(target_dir)
        # E9: ZIP/file không khớp tên chuẩn thì items=[] im lặng. Báo rõ để
        # caller biết server không giải nén ZIP (việc đó do client làm bằng JSZip).
        resp = {
            "items": results,
            "base_dir": target_dir,
            "saved_files": saved_count,
        }
        if not results:
            resp["error"] = ("Không tìm thấy file certificate hợp lệ trong các file đã tải lên. "
                             "Server chỉ nhận file PEM/CRT tên chuẩn (cert/key/bundle...); "
                             "file .zip cần được giải nén ở client trước khi tải lên.")
        return jsonify(resp), 200
    except RequestEntityTooLarge:
        raise  # để errorhandler(413) trả JSON gọn, không bị nuốt thành 500
    except Exception as exc:
        logger.exception('Error in /api/ssl-upload')
        return _api_error(exc)



# ==== SSL helpers: decode cert -> domains + API /api/ssl-cert-domains ====
def _ssl_cert_domains(cert_text: str):
    """Decode certificate đầu tiên trong text -> (domain SAN/CN, ngày hết hạn).
    Dùng cho: hiển thị 'SSL trong cert: ...' ngay dưới ô domain và catalog."""
    blocks = _PEM_CERT_BLOCK_RE.findall(cert_text or '')
    if not blocks:
        return [], ''
    try:
        cert = x509.load_pem_x509_certificate(
            (_canonical_cert_block(blocks[0]) + '\n').encode('utf-8'), default_backend())
    except Exception:
        return [], ''
    domains = _cert_dns_entries(cert)
    expiry = ''
    try:
        expiry = _cert_validity(cert)[1].strftime('%d/%m/%Y %H:%M UTC')
    except Exception:
        expiry = ''
    return domains, expiry


@app.route('/api/ssl-cert-domains', methods=['POST'])
def api_ssl_cert_domains():
    # E9: trước đây text rác trả {'domains': [], 'not_after': ''} im lặng (200)
    # khiến caller tưởng thành công mà rỗng. Giờ trả trường 'error' rõ ràng.
    data = request.get_json(silent=True) or {}
    cert_text = data.get('cert', '') or ''
    if not cert_text.strip():
        return jsonify({'domains': [], 'not_after': '',
                        'error': 'Thiếu nội dung certificate (field "cert" trống).'}), 400
    domains, expiry = _ssl_cert_domains(cert_text)
    if not domains:
        return jsonify({'domains': [], 'not_after': '',
                        'error': 'Không đọc được certificate hợp lệ trong nội dung đã gửi (không có khối PEM CERTIFICATE hợp lệ).'}), 400
    return jsonify({'domains': domains, 'not_after': expiry})


# ==== SSL helpers: PEM/key/cert-domain checks ====

_PEM_CERT_BLOCK_RE = re.compile(
    r'-----BEGIN (?:(?:TRUSTED |X509 )?)CERTIFICATE-----.*?-----END (?:(?:TRUSTED |X509 )?)CERTIFICATE-----',
    re.DOTALL)


def _canonical_cert_block(block: str) -> str:
    """Đưa khối certificate về marker chuẩn 'CERTIFICATE' (openssl/pyca đọc được)."""
    block = block.strip()
    block = re.sub(r'^-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----$', '-----BEGIN CERTIFICATE-----', block)
    block = re.sub(r'-----END (?:TRUSTED |X509 )?CERTIFICATE-----$', '-----END CERTIFICATE-----', block)
    return block


def _normalize_pem_text(text: str) -> str:
    """LF\n + mỗi khối PEM luôn kết thúc bằng newline — chống dính marker."""
    return (text or '').replace('\r\n', '\n').replace('\r', '\n').strip() + '\n'


def _check_key_matches_cert(key_text: str, leaf_block: str) -> None:
    """So public key của private key với public key của certificate (leaf).
    Báo lỗi rõ cho: key có passphrase, key OpenSSH, key sai định dạng."""
    if not (key_text or '').strip():
        raise ValueError('Private Key: bị trống')
    if not (leaf_block or '').strip():
        raise ValueError('Certificate (leaf): bị trống')
    try:
        key_obj = serialization.load_pem_private_key(
            (key_text.strip() + '\n').encode('utf-8'), password=None)
    except TypeError:
        raise ValueError('Private Key có passphrase; hãy xuất key không passphrase '
                         '(-----BEGIN PRIVATE KEY-----) rồi thử lại')
    except Exception as exc:
        raise ValueError(f'Private Key không đọc được [{type(exc).__name__}]: '
                         f'{str(exc)[:200]} — kiểm tra định dạng key '
                         '(chấp nhận BEGIN PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY)')
    try:
        cert_obj = x509.load_pem_x509_certificate(
            (leaf_block.strip() + '\n').encode('utf-8'), default_backend())
    except Exception as exc:
        raise ValueError(f'Certificate (leaf) không đọc được [{type(exc).__name__}]: {str(exc)[:200]}')
    key_pub = key_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    cert_pub = cert_obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if key_pub != cert_pub:
        raise ValueError('Private key không khớp certificate (leaf). '
                         'Kiểm tra lại bộ key/cert — ngưỡng chặn này bảo vệ cả mail lẫn webserver.')


def _host_to_ascii(host: str) -> str:
    """Chuẩn hoá domain: lowercase + unicode IDN → punycode (so SAN chính xác)."""
    host = (host or '').strip().lower()
    if not host:
        return ''
    try:
        return host.encode('idna').decode('ascii').lower()
    except (UnicodeError, UnicodeDecodeError):
        return host


def _cert_dns_entries(cert_obj) -> list:
    """Hostname trong certificate: SAN DNS, fallback CN khi cert không có SAN."""
    names = []
    try:
        san = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = [str(n).strip() for n in san.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass
    if not names:
        for attr in cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            val = str(attr.value).strip()
            if val:
                names.append(val)
    return names


def _wildcard_covered(pattern: str, host: str) -> bool:
    """RFC 6125: wildcard '*.example.com' chỉ thay đúng 1 label trái nhất —
    phủ foo.example.com (1 cấp), KHÔNG phủ domain gốc, KHÔNG phủ a.b.example.com."""
    if not pattern.startswith('*.') or '.' not in pattern[2:]:
        return False
    rest = pattern[2:]
    if host == rest:
        return False
    return host.endswith('.' + rest) and host.count('.') == rest.count('.') + 1


def _check_cert_covers_domain(cert_obj, domain: str) -> None:
    """Cert (leaf) phải phủ đúng domain như trình duyệt kiểm (RFC 6125):
    match exact SAN/CN, hoặc wildcard '*.example.com' thay đúng 1 label trái
    (phủ cả mail.example.com lẫn subdomain 1 cấp). Wildcard KHÔNG phủ domain
    gốc — cần SAN riêng chứa domain gốc."""
    host = _host_to_ascii(domain)
    if not host:
        raise ValueError('Thiếu domain để kiểm tra cert↔domain')
    entries = [_host_to_ascii(e) for e in _cert_dns_entries(cert_obj)]
    if not entries:
        raise ValueError('Certificate không có SAN DNS/CN để xác minh domain ' + host)

    # 1) Quét match trước — cert có thể có vừa wildcard vừa exact SAN.
    for entry in entries:
        if entry == host:
            return
        if _wildcard_covered(entry, host):
            return

    # 2) Không match nào — chẩn đoán lý do rõ nhất để báo lỗi.
    for entry in entries:
        if entry.startswith('*.') and entry[2:] == host:
            raise ValueError('Wildcard ' + entry + ' KHÔNG bao phủ domain gốc ' + host +
                             ' (wildcard chỉ phủ subdomain 1 cấp). '
                             'Cần SAN riêng chứa ' + host + ', hoặc nhập subdomain.')

    raise ValueError('Certificate KHÔNG phủ domain ' + host +
                     ' — SAN hiện có: ' + ', '.join(entries[:5]) + (', ...' if len(entries) > 5 else ''))


def _pem_format_issues(text: str, context: str, require_content: bool = True) -> str:
    """Kiểm tra chặt cấu trúc PEM của nội dung/file đã ghi.

    Trả về chuỗi rỗng khi hợp lệ, ngược lại là mô tả lỗi. Chặn đặc biệt các
    trường hợp từng làm sập web server: marker BEGIN/END dính vào nhau
    (thiếu newline khi gộp cert + CA bundle) và cặp marker không cân bằng.
    """
    if require_content and not (text or '').strip():
        return f'{context}: bị trống'
    if not (text or '').strip():
        return ''  # rỗng được phép (caller tự quyết)
    if '-----BEGIN' not in text:
        return f'{context}: không có PEM header -----BEGIN -----'
    if '-----END' not in text:
        return f'{context}: PEM thiếu footer -----END -----'

    begins: Dict[str, int] = {}
    for m in re.finditer(r'-----BEGIN ([A-Z0-9 ]+?)-----', text):
        begins[m.group(1)] = begins.get(m.group(1), 0) + 1
    ends: Dict[str, int] = {}
    for m in re.finditer(r'-----END ([A-Z0-9 ]+?)-----', text):
        ends[m.group(1)] = ends.get(m.group(1), 0) + 1
    if begins != ends:
        return (f'{context}: PEM BEGIN/END không cân bằng (BEGIN={begins}, END={ends}) '
                '— đầu vào có thể bị cắt khối')

    for m in re.finditer(r'-----END [A-Z0-9 ]+-----', text):
        nxt = text[m.end():m.end() + 1]
        if nxt == '':
            break
        if nxt == '\r' and text[m.end() + 1:m.end() + 2] == '\n':
            continue
        if nxt != '\n':
            return (f'{context}: footer "-----END ---" không kết thúc bằng newline — '
                    'khối cert dính vào nhau (nguyên nhân từng làm sập web server)')
    for m in re.finditer(r'-----BEGIN [A-Z0-9 ]+-----', text):
        nxt = text[m.end():m.end() + 1]
        if nxt and nxt != '\n':
            if nxt == '\r' and text[m.end() + 1:m.end() + 2] == '\n':
                continue
            return f'{context}: header "-----BEGIN ---" không kết thúc bằng newline'
    return ''


@app.route('/api/check-cert-file', methods=['POST'])
def api_check_cert_file():
    """Check and parse 3 certificate files: cert domain, ca bundle 1, ca bundle 2"""
    logger.debug("Received request: /api/check-cert-file")
    try:
        data = request.get_json(silent=True) or {}
        cert_path = data.get('cert_path', '').strip()
        ca_bundle1_path = data.get('ca_bundle1_path', '').strip()
        ca_bundle2_path = data.get('ca_bundle2_path', '').strip()

        if not (cert_path and ca_bundle1_path and ca_bundle2_path):
            logger.warning("Missing one or more file paths in request body")
            return jsonify({"error": "cert_path, ca_bundle1_path, ca_bundle2_path are required"}), 400

        # Chỉ cho phép đọc file trong thư mục SSL được cấu hình / thư mục upload tạm
        for path_value in (cert_path, ca_bundle1_path, ca_bundle2_path):
            if not _is_scan_path_allowed(path_value):
                return jsonify({"error": f"Đường dẫn ngoài phạm vi cho phép: {path_value}"}), 400

        def load_cert_info(path):
            logger.debug(f"Loading cert info from: {path}")
            if not os.path.isfile(path):
                logger.error(f"File not found: {path}")
                return {"error": f"File not found: {path}"}
            try:
                if os.path.getsize(path) > 5 * 1024 * 1024:
                    return {"error": f"File quá lớn (>5MB): {path}"}
                with open(path, 'rb') as f:
                    data = f.read()
                logger.debug(f"Read {len(data)} bytes from {path}")
                # Có thể file chứa nhiều cert, lấy tất cả
                certs = []
                for cert in re.findall(b'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', data, re.DOTALL):
                    pem = b'-----BEGIN CERTIFICATE-----' + cert + b'-----END CERTIFICATE-----'
                    x = x509.load_pem_x509_certificate(pem, default_backend())
                    certs.append(x)
                logger.debug(f"Found {len(certs)} cert(s) in {path}")
                if not certs:
                    # Có thể là 1 cert duy nhất
                    x = x509.load_pem_x509_certificate(data, default_backend())
                    certs.append(x)
                infos = []
                for c in certs:
                    infos.append({
                        "subject": c.subject.rfc4514_string(),
                        "issuer": c.issuer.rfc4514_string(),
                        "not_valid_before": _cert_validity(c)[0].strftime('%Y-%m-%d %H:%M:%S'),
                        "not_valid_after": _cert_validity(c)[1].strftime('%Y-%m-%d %H:%M:%S'),
                        "serial_number": str(c.serial_number),
                        "signature_algorithm": c.signature_hash_algorithm.name if c.signature_hash_algorithm else None,
                        "version": c.version.name
                    })
                logger.debug(f"Parsed {len(infos)} cert(s) from {path}")
                return {"certs": infos}
            except Exception as e:
                logger.error(f"Error parsing {path}: {e}")
                return {"error": str(e)}

        result = {
            "cert_domain": load_cert_info(cert_path),
            "ca_bundle1": load_cert_info(ca_bundle1_path),
            "ca_bundle2": load_cert_info(ca_bundle2_path)
        }
        logger.debug("Returning result for /api/check-cert-file")
        return jsonify(result), 200
    except Exception as e:
        logger.error(f"Exception in /api/check-cert-file: {e}")
        return _api_error(e)

# Disable caching for API responses (static files keep long-lived cache headers)
@app.after_request
def add_header(response):
    try:
        if request.path.startswith('/static/'):
            return response
    except Exception:
        pass
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

# DNS Servers configuration
DNS_SERVERS = {
    "Google Public DNS": "8.8.8.8",
    "Google Public DNS Secondary": "8.8.4.4",
    "Cloudflare DNS": "1.1.1.1",
    "Cloudflare DNS Secondary": "1.0.0.1",
    "OpenDNS": "208.67.222.222",
    "OpenDNS Secondary": "208.67.220.220",
    "Quad9": "9.9.9.9",
    "Quad9 Secondary": "149.112.112.112",
    "AdGuard DNS": "94.140.14.14",
    "AdGuard DNS Secondary": "94.140.15.15",
    "CleanBrowsing": "185.228.168.9",
    "CleanBrowsing Secondary": "185.228.169.9",
    "Comodo Secure DNS": "8.26.56.26",
    "Neustar UltraDNS": "156.154.70.1",
    "Verisign Public DNS": "64.6.64.6",
    "Verisign Public DNS Secondary": "64.6.65.6",
    "Level3 DNS": "209.244.0.3",
    "Level3 DNS Secondary": "209.244.0.4",
    "Gcore Public DNS": "95.85.95.85",
    "Oracle Cloud DNS": "216.146.35.35",
    "Yandex DNS": "77.88.8.8",
    "Yandex DNS Secondary": "77.88.8.1",
    "Hurricane Electric": "74.82.42.42",
    "CIRA Canadian Shield": "149.112.121.10",
    "NextDNS": "45.90.28.0",
}

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]

# Thread pool for parallel queries (P3-21, tăng 32 -> 64 ngày 07/12/2026:
# một detail check đã chiếm 26 future, bulk-100 chiếm 16, email-auth 12 —
# hai user cùng lúc là đầy pool 32, task chờ lượt rồi bị đánh lookup_error
# oan ở wait(timeout=10). I/O-bound nên 64 thread vẫn nhẹ.
executor = ThreadPoolExecutor(max_workers=64)


def _cert_validity(cert_obj):
    """Trả (not_valid_before, not_valid_after) dạng aware datetime (UTC).

    Dùng *_utc để tránh CryptographyDeprecationWarning; chỉ chạm tới thuộc
    tính naive cũ khi chạy trên cryptography quá cũ không có *_utc.
    """
    try:
        return cert_obj.not_valid_before_utc, cert_obj.not_valid_after_utc
    except AttributeError:
        return (cert_obj.not_valid_before.replace(tzinfo=timezone.utc),
                cert_obj.not_valid_after.replace(tzinfo=timezone.utc))


# N1 (01/12/2026): bảng tên rút gọn cho /api/decode-cert.
_CERT_ATTR_NAMES = {
    '2.5.4.3': 'CN', '2.5.4.10': 'O', '2.5.4.11': 'OU', '2.5.4.6': 'C',
    '2.5.4.8': 'ST', '2.5.4.7': 'L', '1.2.840.113549.1.9.1': 'emailAddress',
    '2.5.4.5': 'SERIALNUMBER', '2.5.4.4': 'SN', '2.5.4.42': 'GN',
    '2.5.4.12': 'T', '2.5.4.9': 'STREET', '2.5.4.17': 'POSTALCODE',
}
_CERT_SIG_NAMES = {
    '1.2.840.113549.1.1.4': 'MD5withRSA',
    '1.2.840.113549.1.1.5': 'SHA1withRSA',
    '1.2.840.113549.1.1.14': 'SHA224withRSA',
    '1.2.840.113549.1.1.11': 'SHA256withRSA',
    '1.2.840.113549.1.1.12': 'SHA384withRSA',
    '1.2.840.113549.1.1.13': 'SHA512withRSA',
    '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.10045.4.3.1': 'ECDSA-SHA1',
    '1.2.840.10045.4.3.2': 'ECDSA-SHA256',
    '1.2.840.10045.4.3.3': 'ECDSA-SHA384',
    '1.2.840.10045.4.3.4': 'ECDSA-SHA512',
    '1.3.101.112': 'Ed25519',
    '1.3.101.113': 'Ed448',
}
_EC_CURVE_NAMES = {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}


def _cert_key_type(pub) -> str:
    """Mô tả khóa công khai: 'RSA 2048 bits', 'ECDSA P-256', 'Ed25519'..."""
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA {pub.key_size} bits"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA {_EC_CURVE_NAMES.get(pub.curve.name, pub.curve.name)}"
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA {pub.key_size} bits"
    return "Unknown"


def _dns_error_code(exc):
    """Mã lỗi DNS ngắn gọn cho client — không lộ str(e) nội bộ."""
    if isinstance(exc, dns.resolver.NXDOMAIN):
        return 'nxdomain'
    if isinstance(exc, dns.resolver.NoAnswer):
        return 'no_answer'
    if isinstance(exc, dns.exception.Timeout):
        return 'dns_timeout'
    if isinstance(exc, dns.resolver.NoNameservers):
        return 'dns_no_nameservers'
    return 'dns_error'


def _api_error(exc, code='INTERNAL_ERROR'):
    """Lỗi 500 có cấu trúc {error: {code, message}}; chi tiết chỉ ghi log server."""
    logger.exception('API internal error [%s]', code)
    return jsonify({'error': {'code': code,
                              'message': 'Đã xảy ra lỗi nội bộ. Vui lòng thử lại sau.'}}), 500


# Resolver có DoH JSON công khai (07/12/2026 — đã kiểm chứng live bằng
# curl: Google + Cloudflare trả JSON đầy đủ; Quad9/AdGuard không trả
# JSON qua GET nên không đưa vào).
_DOH_RESOLVER_MAP = {
    '8.8.8.8': 'https://dns.google/resolve',
    '8.8.4.4': 'https://dns.google/resolve',
    '1.1.1.1': 'https://cloudflare-dns.com/dns-query',
    '1.0.0.1': 'https://cloudflare-dns.com/dns-query',
}
_DOH_TYPE_NUM = {'A': 1, 'AAAA': 28, 'MX': 15, 'NS': 2, 'TXT': 16,
                 'CNAME': 5, 'SOA': 6, 'CAA': 257}


def _doh_record_query(domain: str, record_type: str, dns_server: str,
                      server_name: str, doh_url: str) -> Dict:
    """Tra cứu 1 bản ghi qua DoH JSON — fallback khi UDP tới resolver bị chặn.

    Cùng hợp đồng status với query_dns_record: Status 0 + Answer đúng
    type -> success; Status 0 không Answer hoặc Status 3 (NXDOMAIN) ->
    no_records (trả lời dứt khoát); còn lại -> lookup_error.
    """
    base = {
        "server_name": server_name,
        "ip": dns_server,
        "record_type": record_type,
        "records": [],
        "via": "doh",
    }
    try:
        resp = _DOH_HTTP.get(
            doh_url,
            params={'name': _host_to_ascii(domain), 'type': record_type},
            headers={'Accept': 'application/dns-json'},
            timeout=5,
        )
        if resp.status_code != 200:
            return {**base, "status": "lookup_error", "error_code": "dns_error"}
        data = resp.json()
        status = data.get('Status')
        if status == 3:
            return {**base, "status": "no_records"}
        if status != 0:
            return {**base, "status": "lookup_error", "error_code": "dns_error"}
        type_num = _DOH_TYPE_NUM.get(record_type)
        records = [a.get('data') for a in data.get('Answer', [])
                   if a.get('type') == type_num and a.get('data')]
        if records:
            return {**base, "status": "success", "records": records}
        return {**base, "status": "no_records"}
    except Exception:
        return {**base, "status": "lookup_error", "error_code": "dns_error"}


def query_dns_record(domain: str, record_type: str, dns_server: str, server_name: str) -> Dict:
    """Query DNS record from specific server - returns result dict"""
    try:
        # configure=False: bỏ qua đọc /etc/resolv.conf mỗi query (nameservers đã set thủ công)
        resolver = dns.resolver.Resolver(configure=False)
        resolver.cache = None
        resolver.nameservers = [dns_server]
        # Keep fast checks, but avoid overly aggressive timeouts that create false negatives.
        resolver.timeout = 3
        resolver.lifetime = 3
        
        answers = resolver.resolve(domain, record_type)
        results = []
        for rdata in answers:
            if record_type == "MX":
                results.append(f"{rdata.preference} {rdata.exchange}")
            else:
                results.append(str(rdata))

        return {
            "server_name": server_name,
            "ip": dns_server,
            "record_type": record_type,
            "status": "success",
            "records": results
        }
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        # Resolver trả lời dứt khoát: domain/type này thật sự không có bản ghi.
        return {
            "server_name": server_name,
            "ip": dns_server,
            "record_type": record_type,
            "status": "no_records",
            "records": []
        }
    except (dns.exception.Timeout, dns.resolver.NoNameservers, OSError) as exc:
        # Không liên lạc được với resolver / hết timeout: đây là LỖI TRA CỨU,
        # không phải "không có bản ghi" — frontend phải báo, không được hiển
        # thị bảng trống như fact (P1-6).
        # Fallback DoH (07/12/2026): trên máy chặn UDP/53 (như VM demo),
        # Google/Cloudflare có DoH JSON công khai — thử qua đó trước khi
        # kết luận lookup_error, để bảng detail vẫn hiện bản ghi thật.
        # DoH cũng lỗi thì giữ mã lỗi gốc của UDP để chẩn đoán đúng nguyên nhân.
        doh_url = _DOH_RESOLVER_MAP.get(dns_server)
        if doh_url:
            doh_result = _doh_record_query(domain, record_type, dns_server,
                                           server_name, doh_url)
            if doh_result['status'] != 'lookup_error':
                return doh_result
            doh_result['error_code'] = _dns_error_code(exc)
            return doh_result
        return {
            "server_name": server_name,
            "ip": dns_server,
            "record_type": record_type,
            "status": "lookup_error",
            "records": [],
            "error_code": _dns_error_code(exc),
        }
    except Exception as exc:
        return {
            "server_name": server_name,
            "ip": dns_server,
            "record_type": record_type,
            "status": "lookup_error",
            "records": [],
            "error_code": _dns_error_code(exc),
        }


def _doh_dnssec_query(domain: str, rtype: str) -> tuple:
    """Tra cứu DNSKEY/DS qua DoH (dns.google) — fallback khi UDP/53 bị chặn.

    Trả (present, count, lookup_error), cùng hợp đồng với check_dnskey/
    check_ds bên dưới:
    - Status 0 + có Answer đúng type -> (True, N, False).
    - Status 0 không Answer, hoặc Status 3 (NXDOMAIN) -> (False, 0,
      False): trả lời dứt khoát là không có bản ghi đó.
    - Status khác (2 SERVFAIL — gồm cả lỗi validate DNSSEC, 5 REFUSED),
      HTTP != 200, timeout -> (False, 0, True): không kết luận được.
    """
    type_num = {'DNSKEY': 48, 'DS': 43}[rtype]
    try:
        resp = _DOH_HTTP.get(
            'https://dns.google/resolve',
            params={'name': _host_to_ascii(domain), 'type': rtype},
            timeout=5,
        )
        if resp.status_code != 200:
            return False, 0, True
        j = resp.json()
        status = j.get('Status')
        if status == 3:
            return False, 0, False
        if status != 0:
            return False, 0, True
        answers = [a for a in (j.get('Answer') or [])
                   if a.get('type') == type_num]
        if answers:
            return True, len(answers), False
        return False, 0, False
    except Exception:
        return False, 0, True


def check_dnssec_fast(domain: str) -> Dict:
    """Check DNSSEC status - fast version.

    07/12/2026: thêm fallback DoH cho DNSKEY/DS (giống doh_query() của
    build_dns_basic_result). Trước đây chỉ tra qua UDP resolver hệ
    thống; trên máy chặn UDP/53 (vd máy ảo demo) cả hai query đều lỗi
    ngay nên mọi domain đều báo "Không kiểm tra được" — kể cả domain
    thật sự không ký DNSSEC (vd neopay.vn: Google DoH trả Status 0,
    không Answer cho cả DNSKEY lẫn DS) lẫn domain đã ký (vd
    cloudflare.com: DNSKEY + DS đều có). Giờ UDP lỗi thì thử DoH;
    chỉ khi cả hai đường đều lỗi mới giữ "unknown".


    S4 (01/12/2026): phân biệt "thật sự không có DNSSEC" với "không tra
    cứu được". Trước đây mọi lỗi tra cứu (timeout, UDP bị chặn) đều bị
    gộp thành (False, 0) nên kết quả luôn là "Not enabled" — gây hiểu
    lầm với domain thật sự có DNSSEC (vd cloudflare.com có DS + DNSKEY
    thật theo Google DoH). Giờ mỗi loại bản ghi trả về 3 trạng thái:
    - có bản ghi / không có bản ghi (NoAnswer/NXDOMAIN: trả lời dứt
      khoát) / lỗi tra cứu (timeout, NoNameservers, OSError...).
    - Chỉ kết luận "Not enabled" khi có câu trả lời dứt khoát (DNSKEY
      vắng mặt chắc chắn, hoặc cả hai đều vắng mặt chắc chắn); còn
      không thì enabled=None, status="unknown", lookup_error=True để
      frontend hiện "Không kiểm tra được" thay vì "Disabled".
    """
    result = {
        "enabled": None,
        "valid": False,
        "status": "unknown",
        "lookup_error": True,
        "details": {}
    }

    try:
        resolver = dns.resolver.Resolver()
        resolver.cache = None
        # 07/12/2026: UDP timeout 1s thay vì 3s (lý do như basic path:
        # DoH fallback trả trong ~0,1s nên không mất chính xác).
        resolver.timeout = 1
        resolver.lifetime = 1
        resolver.use_edns(0, dns.flags.DO, 4096)

        # Trả về (present, count, lookup_error, via):
        # - present=True: có bản ghi.
        # - present=False, lookup_error=False: NoAnswer/NXDOMAIN — trả lời
        #   dứt khoát là không có bản ghi đó.
        # - present=False, lookup_error=True: timeout / không liên lạc được
        #   resolver — KHÔNG kết luận được gì về bản ghi đó.
        # - via: 'udp' (resolver hệ thống) hay 'doh' (fallback dns.google).
        def check_dnskey():
            try:
                response = resolver.resolve(domain, 'DNSKEY')
                return True, len(list(response)), False, 'udp'
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                return False, 0, False, 'udp'
            except (dns.exception.DNSException, OSError):
                pass
            # UDP lỗi (vd máy chặn UDP/53): thử lại qua DoH, giống
            # doh_query() của build_dns_basic_result.
            present, count, error = _doh_dnssec_query(domain, 'DNSKEY')
            return present, count, error, 'doh'

        def check_ds():
            try:
                response = resolver.resolve(domain, 'DS')
                return True, len(list(response)), False, 'udp'
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
                return False, 0, False, 'udp'
            except (dns.exception.DNSException, OSError):
                pass
            # UDP lỗi (vd máy chặn UDP/53): thử lại qua DoH, giống
            # doh_query() của build_dns_basic_result.
            present, count, error = _doh_dnssec_query(domain, 'DS')
            return present, count, error, 'doh'

        dnskey_future = executor.submit(check_dnskey)
        ds_future = executor.submit(check_ds)

        # result() không timeout sẽ treo vô hạn nếu executor toàn cục kẹt
        # (hàng đợi 64 thread đầy, task chưa được chạy) dù resolver bên
        # trong đã giới hạn 1s — hết 7s thì coi như lỗi tra cứu, không
        # được kết luận "không có bản ghi" (S4). 7s = UDP lifetime 1s +
        # DoH 5s + dư 1s, vẫn trong deadline 10s của caller.
        try:
            dnskey_result = dnskey_future.result(timeout=7)
        except FuturesTimeoutError:
            dnskey_result = (False, 0, True, 'udp')
            result["details"]["dnskey_timeout"] = True
        try:
            ds_result = ds_future.result(timeout=7)
        except FuturesTimeoutError:
            ds_result = (False, 0, True, 'udp')
            result["details"]["ds_timeout"] = True

        dnskey_present, dnskey_count, dnskey_error, dnskey_via = dnskey_result
        ds_present, ds_count, ds_error, ds_via = ds_result

        result["details"]["dnskey"] = dnskey_present
        result["details"]["dnskey_count"] = dnskey_count
        result["details"]["dnskey_error"] = dnskey_error
        result["details"]["dnskey_via"] = dnskey_via
        result["details"]["ds"] = ds_present
        result["details"]["ds_count"] = ds_count
        result["details"]["ds_error"] = ds_error
        result["details"]["ds_via"] = ds_via

        # Determine DNSSEC status — chỉ kết luận khi có câu trả lời dứt
        # khoát; lỗi tra cứu thì giữ "unknown" (enabled=None).
        if dnskey_present and ds_present:
            result["enabled"] = True
            result["valid"] = True
            result["status"] = "Enabled & Signed"
            result["lookup_error"] = False
        elif dnskey_present:
            result["enabled"] = True
            result["valid"] = False
            result["status"] = "Enabled (DS unverified)" if ds_error else "Enabled (no DS)"
            result["lookup_error"] = False
        elif ds_present:
            # DS ở parent chứng tỏ zone được ký, dù DNSKEY chưa xác minh
            # được (lỗi tra cứu) hoặc vắng mặt (cấu hình lỗi).
            result["enabled"] = True
            result["valid"] = False
            result["status"] = "Enabled (DNSKEY unverified)" if dnskey_error else "Enabled (no DNSKEY)"
            result["lookup_error"] = False
        elif not dnskey_error:
            # DNSKEY vắng mặt chắc chắn -> zone không ký DNSSEC, bất kể
            # DS tra cứu được hay lỗi (DS lỗi không đổi kết luận này).
            result["enabled"] = False
            result["valid"] = False
            result["status"] = "Not enabled"
            result["lookup_error"] = False
        # Còn lại: DNSKEY lỗi tra cứu và DS vắng mặt hoặc lỗi -> không
        # kết luận được gì, giữ nguyên unknown (enabled=None).

    except Exception:
        result["status"] = "Check failed"

    return result


def check_dns_fast(domain: str, record_types: List[str]) -> Dict:
    """Ultra-fast DNS check using parallel queries"""
    results = {
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "dns_records": {},
        "dnssec": {},
        "summary": {}
    }
    
    # Initialize results structure
    for record_type in record_types:
        results["dns_records"][record_type] = {
            "servers": {},
            "success_rate": f"0/{len(DNS_SERVERS)}"
        }
        for server_name, server_ip in DNS_SERVERS.items():
            results["dns_records"][record_type]["servers"][server_name] = {
                "ip": server_ip,
                "status": "pending",
                "records": []
            }
    
    # Create all tasks for parallel execution
    futures = []
    
    # DNS queries - all in parallel
    for record_type in record_types:
        for server_name, server_ip in DNS_SERVERS.items():
            future = executor.submit(query_dns_record, domain, record_type, server_ip, server_name)
            futures.append(future)
    
    # DNSSEC check in parallel
    dnssec_future = executor.submit(check_dnssec_fast, domain)
    
    # Collect DNS results
    # as_completed() không timeout sẽ treo vô hạn nếu một task kẹt (vd
    # executor toàn cục đầy, task chờ lượt chạy); mỗi query đã giới hạn
    # lifetime 3s nên deadline tổng 10s là đủ — task chưa xong giữ
    # 'pending' và được đổi thành lookup_error ở dưới.
    _done, _not_done = wait(futures, timeout=10)
    # 07/12/2026: ghi log khi có future bị bỏ qua vì hết 10s (dấu hiệu
    # executor đầy) thay vì lặng lẽ đánh lookup_error.
    if _not_done:
        logger.warning('check_dns_fast: %d/%d futures chưa xong sau 10s — đánh lookup_error (executor có thể đã đầy)',
                       len(_not_done), len(futures))
    for future in _done:
        try:
            result = future.result()
            record_type = result["record_type"]
            server_name = result["server_name"]

            results["dns_records"][record_type]["servers"][server_name] = {
                "ip": result["ip"],
                "status": result["status"],
                "records": result["records"]
            }
        except Exception:
            pass

    for record_type in record_types:
        for server_data in results["dns_records"][record_type]["servers"].values():
            if server_data["status"] == "pending":
                # Future lỗi giữa chừng: không kết luận được gì -> lookup_error,
                # không được ghi "no_records" (P1-6).
                server_data["status"] = "lookup_error"
                server_data["error_code"] = "dns_error"

    # Get DNSSEC result (result() không timeout sẽ treo nếu task DNSSEC
    # còn kẹt trong hàng đợi executor toàn cục — hết 10s thì báo lỗi).
    try:
        results["dnssec"] = dnssec_future.result(timeout=10)
    except FuturesTimeoutError:
        # S4: timeout = không kiểm tra được, không phải "Disabled".
        results["dnssec"] = {"enabled": None, "valid": False, "status": "Check failed", "lookup_error": True, "details": {"timeout": True}}

    # Calculate success rates
    for record_type in record_types:
        servers = results["dns_records"][record_type]["servers"]
        success_count = sum(1 for s in servers.values() if s["status"] == "success")
        error_count = sum(1 for s in servers.values() if s["status"] == "lookup_error")
        results["dns_records"][record_type]["success_rate"] = f"{success_count}/{len(DNS_SERVERS)}"
        results["dns_records"][record_type]["error_rate"] = f"{error_count}/{len(DNS_SERVERS)}"

    # Summary: lookup_error=True khi KHÔNG resolver nào trả lời dứt khoát
    # (success hoặc no_records) ở bất kỳ loại record nào — lúc đó toàn bộ
    # kết quả là "không kiểm tra được", không phải "không có bản ghi".
    responded = set()
    for record_type in record_types:
        for name, s in results["dns_records"][record_type]["servers"].items():
            if s["status"] in ("success", "no_records"):
                responded.add(name)
    results["summary"] = {
        "dnssec_enabled": results["dnssec"]["enabled"],
        "resolver_count": len(DNS_SERVERS),
        "responded_resolvers": len(responded),
        "lookup_error": len(responded) == 0,
    }
    
    return results


def _normalize_domain_input(domain: str) -> str:
    domain = (domain or '').strip().lower()
    domain = domain.replace('http://', '').replace('https://', '')
    domain = domain.split('/')[0].split(':')[0]
    # Dấu chấm cuối (FQDN dạng example.com.) hợp lệ trong DNS — bỏ đi để
    # các bước sau làm việc với dạng thường (dnschecker/dig đều chấp nhận
    # và tự bỏ dấu chấm này). '..' thì KHÔNG bỏ, để validate chặn sau.
    if domain.endswith('.') and not domain.endswith('..'):
        domain = domain[:-1]
    return domain


def _validate_domain_format(domain: str) -> str:
    """E4: validate FQDN sau khi normalize. Trả domain đã chuẩn hoá, hoặc
    raise ValueError với thông báo rõ (thay vì đem đi query rồi lookup_error).
    Dùng chung cho check-dns / basic / bulk / history / email-auth / ssl.
    CHỈ chặn lỗi cấu trúc (rỗng, quá dài, sai dấu chấm, label rỗng/dài) —
    KHÔNG chặn ký tự: tool để check bản ghi nên để DNS trả lời. Label gạch
    dưới (_dmarc, _acme-challenge, token ACME...) và domain có dấu (IDN)
    đều hợp lệ trong DNS (02/12)."""
    domain = _normalize_domain_input(domain)
    if not domain:
        raise ValueError('Domain is required')
    if len(domain) > 253:
        raise ValueError(f'Domain quá dài ({len(domain)} ký tự, tối đa 253): {domain}')
    if '.' not in domain:
        raise ValueError(f'Domain không hợp lệ (phải là FQDN, vd example.com): {domain}')
    if '..' in domain or domain.startswith('.') or domain.endswith('.'):
        raise ValueError(f'Domain không hợp lệ (dấu chấm sai vị trí): {domain}')
    labels = domain.split('.')
    for label in labels:
        if not label:
            raise ValueError(f'Domain không hợp lệ (label rỗng): {domain}')
        if len(label) > 63:
            raise ValueError(f'Label quá dài ({len(label)} ký tự, tối đa 63): {label}')
    return domain


def build_dns_basic_result(domain: str, record_types: List[str], include_dnssec: bool = True, include_ssl: bool = True) -> Dict:
    domain = _normalize_domain_input(domain)
    if not domain:
        return {"error": "Domain is required"}

    valid_types = [rt for rt in record_types if rt in RECORD_TYPES]
    if not valid_types:
        valid_types = ['A', 'TXT', 'MX', 'SOA', 'NS']


    resolver_ip = '8.8.8.8'
    records_out = {}
    url = 'https://dns.google/resolve'

    def _udp_query(record_type: str):
        """Trả (status, records): 'success' | 'no_record' | 'error'.

        Chỉ NXDOMAIN/NoAnswer mới là "không có bản ghi" dứt khoát; timeout
        hay lỗi mạng là 'error' để tầng DoH thử lại và để caller phân biệt.
        """
        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [resolver_ip, '1.1.1.1']
            # 07/12/2026: UDP timeout 1s thay vì 2s — UDP trả trong <100ms
            # khi mạng lành; quá 1s thì DoH (fallback ngay sau) trả lời
            # trong ~0,1s, nên không mất chính xác mà đỡ 1-2s mỗi check.
            resolver.timeout = 1
            resolver.lifetime = 1
            answers = resolver.resolve(domain, record_type)
            results = []
            for rdata in answers:
                if record_type == 'MX':
                    results.append(f"{rdata.preference} {rdata.exchange}".strip())
                else:
                    results.append(str(rdata))
            return ('success', results) if results else ('no_record', [])
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return ('no_record', [])
        except Exception:
            return ('error', None)

    def doh_query(record_type: str) -> tuple:
        try:
            udp_status, udp_answers = _udp_query(record_type)
            if udp_status == 'success':
                return record_type, {"status": "success", "records": udp_answers}

            # DoH: tên phải là ASCII (punycode) — domain có dấu gửi thô bị 400.
            resp = _DOH_HTTP.get(url, params={'name': _host_to_ascii(domain), 'type': record_type}, timeout=3)
            if resp.status_code != 200:
                # DoH không trả lời được: lỗi tra cứu, KHÔNG phải "no_record".
                return record_type, {"status": "lookup_error", "records": [],
                                     "error_code": f"doh_http_{resp.status_code}"}
            j = resp.json()
            answers = []
            if 'Answer' in j and isinstance(j['Answer'], list) and len(j['Answer']) > 0:
                for answer_item in j['Answer']:
                    data_value = answer_item.get('data')
                    if data_value is not None:
                        answers.append(data_value)
            if answers:
                return record_type, {"status": "success", "records": answers}
            return record_type, {"status": "no_record", "records": []}
        except Exception as exc:
            return record_type, {"status": "lookup_error", "records": [],
                                 "error_code": _dns_error_code(exc) if isinstance(exc, dns.exception.DNSException) else "doh_error"}

    def _get_dnssec():
        return check_dnssec_fast(domain)

    def _get_ssl():
        ssl_info = {
            "issuer": None,
            "valid_from": None,
            "valid_to": None,
            "days_remaining": None,
            "error": None
        }
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            cert_der = None
            try:
                with socket.create_connection((domain, 443), timeout=3) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert_der = ssock.getpeercert(binary_form=True)
            except Exception:
                cert_der = None

            if cert_der:
                cert_obj = x509.load_der_x509_certificate(cert_der, default_backend())
                issuer_cn = cert_obj.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                issuer_org = cert_obj.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                valid_from, valid_to = _cert_validity(cert_obj)
                now_utc = datetime.now(timezone.utc)

                ssl_info.update({
                    "issuer": issuer_cn[0].value if issuer_cn else (issuer_org[0].value if issuer_org else 'Unknown'),
                    "valid_from": valid_from.isoformat(),
                    "valid_to": valid_to.isoformat(),
                    "days_remaining": int((valid_to - now_utc).total_seconds() // 86400)
                })
        except Exception:
            ssl_info["error"] = "Không lấy được chứng chỉ SSL (kết nối :443 lỗi)"
        return ssl_info

    futures = [executor.submit(doh_query, rt) for rt in valid_types]
    
    dnssec_future = executor.submit(_get_dnssec) if include_dnssec else None
    ssl_future = executor.submit(_get_ssl) if include_ssl else None

    # as_completed() không timeout sẽ treo vô hạn nếu một task kẹt trong
    # hàng đợi executor toàn cục; mỗi DoH query đã giới hạn ~5s nên
    # deadline tổng 10s là đủ — loại record chưa xong sẽ vắng mặt và được
    # tính vào lookup_error_types ở dưới.
    _done, _not_done = wait(futures, timeout=10)
    for f in _done:
        try:
            rt, payload = f.result()
            records_out[rt] = payload
        except Exception:
            continue

    for f, rt in zip(futures, valid_types):
        if f not in _done:
            # Task quá deadline tổng: ghi lookup_error để không bị hiểu
            # nhầm thành "không có bản ghi" và không bị cache như đủ.
            records_out[rt] = {"status": "lookup_error", "records": [],
                               "error_code": "timeout"}

    # result() không timeout sẽ treo nếu task DNSSEC/SSL còn kẹt trong hàng
    # đợi executor — hết hạn thì trả kết quả lỗi từng phần thay vì treo.
    try:
        dnssec = dnssec_future.result(timeout=10) if dnssec_future else {"enabled": False, "valid": False, "status": "Skipped", "details": {}}
    except FuturesTimeoutError:
        # S4: timeout = không kiểm tra được, không phải "Disabled".
        dnssec = {"enabled": None, "valid": False, "status": "Check failed", "lookup_error": True, "details": {"timeout": True}}
    try:
        ssl_info = ssl_future.result(timeout=5) if ssl_future else {
            "issuer": None,
            "valid_from": None,
            "valid_to": None,
            "days_remaining": None,
            "error": None
        }
    except FuturesTimeoutError:
        ssl_info = {
            "issuer": None,
            "valid_from": None,
            "valid_to": None,
            "days_remaining": None,
            "error": "Quá thời gian lấy chứng chỉ SSL (timeout)"
        }

    # Toàn bộ loại record đều lỗi tra cứu -> frontend phải báo banner
    # "không kiểm tra được DNS" thay vì hiển thị "No record" (P1-6).
    lookup_error_types = [rt for rt in valid_types
                          if (records_out.get(rt) or {}).get('status') == 'lookup_error']
    result = {
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "records": records_out,
        "dnssec": dnssec,
        "ssl": ssl_info,
        "resolver_used": {"name": "Google Public DNS", "ip": resolver_ip},
        "dns_lookup_error": bool(records_out) and len(lookup_error_types) == len(valid_types),
        "lookup_error_types": lookup_error_types,
    }

    return result


DNS_HISTORY_RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 'CAA', 'SUBDOMAIN']

_DOH_HTTP = requests.Session()
_DOH_HTTP.headers.update({'accept': 'application/dns-json', 'User-Agent': 'all-tool/1.0'})
# 07/12/2026: pool 32 như _DNSBL_HTTP — trước đây pool mặc định 10 nên
# bulk/email-auth fan-out (tới ~48 query song song) xếp hàng chờ connect
# rồi chạm timeout DoH 3s, báo lookup_error oan.
_DOH_HTTP.mount('https://dns.google',
                HTTPAdapter(pool_connections=32, pool_maxsize=32))
_DOH_HTTP.mount('https://cloudflare-dns.com',
                HTTPAdapter(pool_connections=8, pool_maxsize=8))


def _warmup_doh():
    """Một query DoH rẻ lúc khởi động để TLS/keep-alive sẵn sàng — lần
    check đầu tiên của user không phải trả chi phí bắt tay TLS lạnh
    (detail DNS lần đầu 2,9s, các lần sau 0,1s)."""
    try:
        _DOH_HTTP.get('https://dns.google/resolve',
                      params={'name': 'example.com', 'type': 'A'}, timeout=5)
    except Exception:
        pass


threading.Thread(target=_warmup_doh, daemon=True).start()

_DNS_HISTORY_HTTP = requests.Session()
_DNS_HISTORY_HTTP.headers.update({'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) all-tool/1.0'})


# ==== Secrets: ưu tiên biến môi trường, fallback sang local_secrets.json (không commit) ====
def _load_local_secrets() -> dict:
    """Đọc local_secrets.json (nằm cạnh app.py, đã được .gitignore) — không lưu key trong source."""
    path = os.path.join(app.root_path, 'local_secrets.json')
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


_LOCAL_SECRETS = _load_local_secrets()


def _secret(env_key: str, default: str = '') -> str:
    """Lấy secret theo thứ tự: env var -> local_secrets.json -> default."""
    return os.environ.get(env_key) or str(_LOCAL_SECRETS.get(env_key, '')) or default


CIRCL_PDNS_USER = _secret('CIRCL_PDNS_USER')
CIRCL_PDNS_PASS = _secret('CIRCL_PDNS_PASS')


def _fetch_urlscan_history(domain: str) -> dict:
    """urlscan.io searchable domain API — free, no API key required.

    Derived records are approximate: page/domain -> IP mappings observed in scans.
    """
    endpoint = 'https://urlscan.io/api/v1/search/'
    try:
        resp = _DNS_HISTORY_HTTP.get(
            endpoint,
            params={'q': f'domain:{domain}', 'size': 100},
            timeout=12,
        )
        payload = resp.json() if resp.content else {}
        if resp.status_code != 200 or not isinstance(payload, dict):
            message = payload.get('message') if isinstance(payload, dict) else None
            return _build_history_source('urlscan', 'urlscan.io', [], error=message or f'HTTP {resp.status_code}', endpoint=endpoint)

        records = []
        for item in payload.get('results', []) or []:
            page = (item.get('page') or {})
            hostname = (page.get('domain') or '').strip().rstrip('.').lower()
            ip_addr = (item.get('page', {}).get('ip') or item.get('ip') or '').strip()
            scan_time = item.get('task', {}).get('time')
            if not hostname or not _is_history_domain_related(hostname, domain):
                hostname = domain
            if not ip_addr:
                continue
            rrtype = 'AAAA' if ':' in ip_addr else 'A'
            records.append(_normalize_history_record(
                source_id='urlscan',
                source_label='urlscan.io',
                rrclass='IN',
                rrtype=rrtype,
                query=hostname,
                answer=ip_addr,
                first_seen=scan_time,
                last_seen=scan_time,
                note='observed in scan',
            ))
        return _build_history_source('urlscan', 'urlscan.io', records, endpoint=endpoint)
    except Exception as exc:
        return _build_history_source('urlscan', 'urlscan.io', [], error=str(exc), endpoint=endpoint)


def _history_subdomain_records(source_id: str, source_label: str, domain: str, names: List[str], endpoint: str, note: str) -> dict:
    records = []
    seen = set()
    for name in names:
        hostname = (name or '').strip().lower().rstrip('.')
        if not _is_history_domain_related(hostname, domain) or hostname in seen:
            continue
        seen.add(hostname)
        records.append(_normalize_history_record(
            source_id=source_id,
            source_label=source_label,
            rrclass='IN',
            rrtype='SUBDOMAIN',
            query=hostname,
            answer='observed subdomain',
            first_seen=None,
            last_seen=None,
            note=note,
        ))
    return _build_history_source(source_id, source_label, records, endpoint=endpoint)


def _fetch_hackertarget_history(domain: str) -> dict:
    """HackerTarget hostsearch: free DNS A/subdomain observations."""
    endpoint = f'https://api.hackertarget.com/hostsearch/?q={quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=12)
        if resp.status_code != 200:
            return _build_history_source('hackertarget', 'HackerTarget', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        names = [line.split(',', 1)[0].strip() for line in resp.text.splitlines() if line.strip()]
        return _history_subdomain_records('hackertarget', 'HackerTarget', domain, names, endpoint, 'DNS hostsearch')
    except Exception as exc:
        return _build_history_source('hackertarget', 'HackerTarget', [], error=str(exc), endpoint=endpoint)


def _fetch_bufferover_history(domain: str) -> dict:
    """BufferOver DNS dataset: free forward DNS observations."""
    endpoint = f'https://dns.bufferover.run/dns?q=.{quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=12)
        payload = resp.json() if resp.content else {}
        if resp.status_code != 200 or not isinstance(payload, dict):
            return _build_history_source('bufferover', 'BufferOver', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        names = []
        for item in (payload.get('FDNS_A') or []) + (payload.get('FDNS_CNAME') or []):
            parts = str(item).split(',', 1)
            if len(parts) == 2:
                names.append(parts[1])
        return _history_subdomain_records('bufferover', 'BufferOver', domain, names, endpoint, 'forward DNS dataset')
    except Exception as exc:
        return _build_history_source('bufferover', 'BufferOver', [], error=str(exc), endpoint=endpoint)


def _fetch_anubis_history(domain: str) -> dict:
    """Anubis subdomain dataset: free passive DNS/subdomain observations."""
    endpoint = f'https://jldc.me/anubis/subdomains/{quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=15)
        payload = resp.json() if resp.content else []
        if resp.status_code != 200 or not isinstance(payload, list):
            return _build_history_source('anubis', 'Anubis', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        return _history_subdomain_records('anubis', 'Anubis', domain, payload, endpoint, 'subdomain dataset')
    except Exception as exc:
        return _build_history_source('anubis', 'Anubis', [], error=str(exc), endpoint=endpoint)


def _fetch_rapiddns_history(domain: str) -> dict:
    """RapidDNS public subdomain page: free DNS observations."""
    endpoint = f'https://rapiddns.io/subdomain/{quote(domain)}?full=1'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=15)
        if resp.status_code != 200:
            return _build_history_source('rapiddns', 'RapidDNS', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        pattern = r'(?<![A-Za-z0-9_-])(?:[A-Za-z0-9_-]+\.)+' + re.escape(domain) + r'\b'
        names = re.findall(pattern, resp.text, flags=re.IGNORECASE)
        return _history_subdomain_records('rapiddns', 'RapidDNS', domain, names, endpoint, 'public DNS subdomain list')
    except Exception as exc:
        return _build_history_source('rapiddns', 'RapidDNS', [], error=str(exc), endpoint=endpoint)


def _fetch_subdomain_center_history(domain: str) -> dict:
    """Subdomain Center public dataset: free discovered DNS hosts."""
    endpoint = f'https://api.subdomain.center/?domain={quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=15)
        payload = resp.json() if resp.content else []
        if resp.status_code != 200 or not isinstance(payload, list):
            return _build_history_source('subdomain_center', 'Subdomain Center', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        return _history_subdomain_records('subdomain_center', 'Subdomain Center', domain, payload, endpoint, 'public subdomain dataset')
    except Exception as exc:
        return _build_history_source('subdomain_center', 'Subdomain Center', [], error=str(exc), endpoint=endpoint)


def _fetch_hackertarget_dns_history(domain: str) -> dict:
    """HackerTarget DNS lookup: free current A/AAAA/MX/NS/TXT observations."""
    endpoint = f'https://api.hackertarget.com/dnslookup/?q={quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, timeout=12)
        if resp.status_code != 200:
            return _build_history_source('hackertarget_dns', 'HackerTarget DNS', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)
        records = []
        for line in resp.text.splitlines():
            parts = [part.strip() for part in line.split(':', 1)]
            if len(parts) != 2:
                continue
            rrtype, answer = parts
            rrtype = rrtype.upper()
            if rrtype not in DNS_HISTORY_RECORD_TYPES or not answer:
                continue
            records.append(_normalize_history_record(
                source_id='hackertarget_dns',
                source_label='HackerTarget DNS',
                rrclass='IN',
                rrtype=rrtype,
                query=domain,
                answer=answer,
                first_seen=None,
                last_seen=None,
                note='current DNS lookup',
            ))
        return _build_history_source('hackertarget_dns', 'HackerTarget DNS', records, endpoint=endpoint)
    except Exception as exc:
        return _build_history_source('hackertarget_dns', 'HackerTarget DNS', [], error=str(exc), endpoint=endpoint)


def _parse_history_timestamp(value) -> Optional[datetime]:
    try:
        if value in (None, '', 0):
            return None
        if isinstance(value, str) and not value.strip().replace('.', '', 1).isdigit():
            normalized = value.strip().replace('Z', '+00:00')
            parsed = datetime.fromisoformat(normalized)
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
        ts = float(value)
        if ts > 10**12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, timezone.utc)
    except Exception:
        return None


def _history_bucket_key(dt: Optional[datetime]) -> str:
    if not dt:
        return 'unknown'
    return str(int(dt.timestamp()))


def _history_bucket_label(dt: Optional[datetime]) -> str:
    if not dt:
        return 'Không rõ thời gian'
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC')


def _format_history_time(dt: Optional[datetime]) -> str:
    if not dt:
        return '-'
    return dt.strftime('%Y-%m-%d %H:%M:%S UTC')


def _is_history_domain_related(candidate: str, domain: str) -> bool:
    candidate = (candidate or '').strip().rstrip('.').lower()
    domain = (domain or '').strip().rstrip('.').lower()
    if not candidate or not domain:
        return False
    return candidate == domain or candidate.endswith('.' + domain)


def _normalize_history_record(
    *,
    source_id: str,
    source_label: str,
    rrclass: str,
    rrtype: str,
    query: str,
    answer: str,
    first_seen,
    last_seen,
    created_ts=None,
    updated_ts=None,
    count=None,
    ttl_min=None,
    ttl_max=None,
    flags=None,
    tlp=None,
    customer=None,
    note: str = '',
) -> dict:
    first_dt = _parse_history_timestamp(first_seen) or _parse_history_timestamp(created_ts)
    last_dt = _parse_history_timestamp(last_seen) or _parse_history_timestamp(updated_ts)
    if not last_dt:
        last_dt = first_dt

    return {
        'source_id': source_id,
        'source_label': source_label,
        'rrclass': (rrclass or 'in').upper(),
        'rrtype': (rrtype or '').upper(),
        'query': query or '',
        'answer': answer or '',
        'first_seen': first_dt.isoformat() if first_dt else None,
        'last_seen': last_dt.isoformat() if last_dt else None,
        'first_seen_ts': int(first_dt.timestamp()) if first_dt else None,
        'last_seen_ts': int(last_dt.timestamp()) if last_dt else None,
        'count': int(count) if count not in (None, '') else None,
        'ttl_min': ttl_min,
        'ttl_max': ttl_max,
        'flags': flags or [],
        'tlp': tlp,
        'customer': customer,
        'note': note,
    }


def _group_history_records(records: List[dict]) -> List[dict]:
    buckets: dict = {}

    for record in records:
        last_dt = _parse_history_timestamp(record.get('last_seen_ts')) or _parse_history_timestamp(record.get('first_seen_ts'))
        bucket_key = _history_bucket_key(last_dt)
        bucket_label = _history_bucket_label(last_dt)

        bucket = buckets.setdefault(bucket_key, {
            'bucket_key': bucket_key,
            'bucket_label': bucket_label,
            'record_count': 0,
            'type_counts': {},
            'records': [],
        })

        bucket['record_count'] += 1
        rrtype = (record.get('rrtype') or 'UNKNOWN').upper()
        bucket['type_counts'][rrtype] = bucket['type_counts'].get(rrtype, 0) + 1
        bucket['records'].append(record)

    ordered_buckets = []
    ordered_keys = sorted([key for key in buckets.keys() if key != 'unknown'], reverse=True)
    if 'unknown' in buckets:
        ordered_keys.append('unknown')

    for bucket_key in ordered_keys:
        bucket = buckets[bucket_key]
        bucket['records'] = sorted(
            bucket['records'],
            key=lambda item: (
                item.get('last_seen_ts') or 0,
                item.get('first_seen_ts') or 0,
                item.get('count') or 0,
            ),
            reverse=True,
        )
        bucket['type_counts'] = dict(sorted(bucket['type_counts'].items(), key=lambda item: item[0]))
        ordered_buckets.append(bucket)

    return ordered_buckets


def _summarize_history_records(records: List[dict]) -> dict:
    summary: dict = {}
    for record in records:
        rrtype = (record.get('rrtype') or 'UNKNOWN').upper()
        summary[rrtype] = summary.get(rrtype, 0) + 1
    return dict(sorted(summary.items(), key=lambda item: item[0]))


def _build_history_source(source_id: str, source_label: str, records: List[dict], *, error: str = '', endpoint: str = '') -> dict:
    ordered_records = sorted(
        records,
        key=lambda item: (
            item.get('last_seen_ts') or 0,
            item.get('first_seen_ts') or 0,
            item.get('count') or 0,
        ),
        reverse=True,
    )

    return {
        'id': source_id,
        'label': source_label,
        'endpoint': endpoint,
        'status': 'error' if error else 'ok',
        'error': error,
        'record_count': len(ordered_records),
        'type_counts': _summarize_history_records(ordered_records),
        'timeline': _group_history_records(ordered_records),
        'records': ordered_records,
    }


def _fetch_circl_history(domain: str) -> dict:
    """CIRCL Passive DNS — JSONL rows via basic auth."""
    endpoint = f'https://www.circl.lu/pdns/query/{quote(domain)}'
    if not (CIRCL_PDNS_USER and CIRCL_PDNS_PASS):
        return _build_history_source(
            'circl', 'CIRCL PDNS', [],
            error='Thiếu CIRCL_PDNS_USER / CIRCL_PDNS_PASS (env hoặc local_secrets.json)',
            endpoint=endpoint,
        )
    try:
        resp = _DNS_HISTORY_HTTP.get(
            endpoint,
            auth=(CIRCL_PDNS_USER, CIRCL_PDNS_PASS),
            timeout=15,
        )
        if resp.status_code != 200:
            return _build_history_source('circl', 'CIRCL PDNS', [], error=f'HTTP {resp.status_code}', endpoint=endpoint)

        records = []
        for line in (resp.text or '').splitlines():
            line = line.strip()
            if not line or not line.startswith('{'):
                continue
            try:
                item = json.loads(line)
            except Exception:
                continue
            rrtype = (item.get('rrtype') or '').upper()
            if rrtype and rrtype not in DNS_HISTORY_RECORD_TYPES:
                continue
            rrname = (item.get('rrname') or '').strip().rstrip('.')
            rdata = (item.get('rdata') or '').strip().rstrip('.')
            # CIRCL matches query on both rrname and rdata; anchor to the queried name.
            if rdata.lower() == domain.lower() or rdata.lower().endswith('.' + domain.lower()):
                query, answer = rdata, rrname
            else:
                query, answer = rrname, rdata
            records.append(_normalize_history_record(
                source_id='circl',
                source_label='CIRCL PDNS',
                rrclass='IN',
                rrtype=rrtype,
                query=query or domain,
                answer=answer,
                first_seen=item.get('time_first'),
                last_seen=item.get('time_last'),
                count=item.get('count'),
            ))

        return _build_history_source('circl', 'CIRCL PDNS', records, endpoint=endpoint)
    except Exception as exc:
        return _build_history_source('circl', 'CIRCL PDNS', [], error=str(exc), endpoint=endpoint)


def _fetch_mnemonic_history(domain: str, limit: int = 200) -> dict:
    endpoint = f'https://api.mnemonic.no/pdns/v3/{quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, params={'limit': min(max(limit, 1), 1000)}, timeout=12)
        payload = resp.json() if resp.content else {}
        if resp.status_code != 200:
            message = None
            if isinstance(payload, dict):
                messages = payload.get('messages') or []
                if messages and isinstance(messages, list):
                    message = messages[0].get('message') or messages[0].get('messageTemplate')
                if not message and payload.get('responseCode'):
                    message = f"HTTP {payload.get('responseCode')}"
            return _build_history_source('mnemonic', 'Mnemonic PDNS', [], error=message or f'HTTP {resp.status_code}', endpoint=endpoint)

        data = payload.get('data') if isinstance(payload, dict) else []
        records = []
        for item in data or []:
            rrtype = (item.get('rrtype') or '').upper()
            if rrtype and rrtype not in DNS_HISTORY_RECORD_TYPES:
                continue
            records.append(_normalize_history_record(
                source_id='mnemonic',
                source_label='Mnemonic PDNS',
                rrclass=item.get('rrclass', 'in'),
                rrtype=rrtype,
                query=item.get('query', domain),
                answer=item.get('answer', ''),
                first_seen=item.get('firstSeenTimestamp'),
                last_seen=item.get('lastSeenTimestamp'),
                created_ts=item.get('createdTimestamp'),
                updated_ts=item.get('lastUpdatedTimestamp'),
                count=item.get('times'),
                ttl_min=item.get('minTtl'),
                ttl_max=item.get('maxTtl'),
                flags=item.get('flags') or [],
                tlp=item.get('tlp'),
                customer=item.get('customer'),
            ))

        return _build_history_source('mnemonic', 'Mnemonic PDNS', records, endpoint=endpoint)
    except Exception as exc:
        # E7: không lộ raw exception Python (vd lỗi parse JSON 'Expecting
        # value: line 1 column 1...') ra API — map sang thông báo chung.
        logger.warning('Mnemonic PDNS lỗi: %s', exc)
        return _build_history_source('mnemonic', 'Mnemonic PDNS', [], error='Không lấy được dữ liệu từ Mnemonic PDNS (nguồn không phản hồi hoặc trả về dữ liệu không hợp lệ).', endpoint=endpoint)


def _fetch_robtex_history(domain: str) -> dict:
    endpoint = f'https://freeapi.robtex.com/pdns/forward/{quote(domain)}'
    try:
        resp = _DNS_HISTORY_HTTP.get(endpoint, params={'format': 'json'}, timeout=12)
        payload = resp.json() if resp.content else {}
        if resp.status_code != 200 or (isinstance(payload, dict) and payload.get('status') not in (None, 'ok')):
            message = None
            if isinstance(payload, dict):
                message = payload.get('message') or payload.get('status')
            return _build_history_source('robtex', 'Robtex PDNS', [], error=message or f'HTTP {resp.status_code}', endpoint=endpoint)

        records = []
        for item in payload.get('records', []) if isinstance(payload, dict) else []:
            rrtype = (item.get('rrtype') or '').upper()
            if rrtype and rrtype not in DNS_HISTORY_RECORD_TYPES:
                continue
            records.append(_normalize_history_record(
                source_id='robtex',
                source_label='Robtex PDNS',
                rrclass='IN',
                rrtype=rrtype,
                query=item.get('rrname', domain),
                answer=item.get('rrdata', ''),
                first_seen=item.get('time_first'),
                last_seen=item.get('time_last'),
                count=item.get('count'),
            ))

        return _build_history_source('robtex', 'Robtex PDNS', records, endpoint=endpoint)
    except Exception as exc:
        return _build_history_source('robtex', 'Robtex PDNS', [], error=str(exc), endpoint=endpoint)


# Deadline tổng cho toàn bộ DNS History (phase 1 song song + augment nối tiếp):
# trước đây mỗi nguồn chờ riêng 12-15s và augment chạy nối tiếp tới 6 lookup x 12s,
# nên tổng có thể lên 45s+. Deadline này cắt toàn bộ ở ~20s, trả kết quả từng phần.
DNS_HISTORY_TOTAL_TIMEOUT_SECONDS = int(os.environ.get('DNS_HISTORY_TOTAL_TIMEOUT_SECONDS', '12'))
_DNS_HISTORY_SOURCE_LABELS = {
    'mnemonic': 'Mnemonic PDNS',
    'robtex': 'Robtex PDNS',
    'urlscan': 'urlscan.io',
    'hackertarget': 'HackerTarget',
    'hackertarget_dns': 'HackerTarget DNS',
    'subdomain_center': 'Subdomain Center',
    'rapiddns': 'RapidDNS',
    'circl': 'CIRCL PDNS',
}


def _merge_history_sources(domain: str, sources: List[dict]) -> dict:
    combined_records = []
    seen = {}
    source_labels_by_key = {}

    for source in sources:
        for record in source.get('records', []):
            # Dedupe theo (rrtype, query, answer) — mở rộng first/last seen khi trùng
            signature = (
                record.get('rrtype'),
                (record.get('query') or '').strip().rstrip('.').lower(),
                (record.get('answer') or '').strip(),
            )
            existing = seen.get(signature)
            if existing is not None:
                prev = combined_records[existing]
                prev_first = prev.get('first_seen_ts') or 0
                prev_last = prev.get('last_seen_ts') or 0
                cur_first = record.get('first_seen_ts') or 0
                cur_last = record.get('last_seen_ts') or 0
                if cur_first and (not prev_first or cur_first < prev_first):
                    prev['first_seen'] = record.get('first_seen')
                    prev['first_seen_ts'] = record.get('first_seen_ts')
                if cur_last and (not prev_last or cur_last > prev_last):
                    prev['last_seen'] = record.get('last_seen')
                    prev['last_seen_ts'] = record.get('last_seen_ts')
                labels = source_labels_by_key.setdefault(signature, set())
                labels.add(record.get('source_label') or record.get('source_id') or '')
                prev_count = prev.get('count') or 0
                cur_count = record.get('count') or 0
                prev['count'] = max(prev_count, cur_count) if (prev_count or cur_count) else None
                continue
            seen[signature] = len(combined_records)
            source_labels_by_key.setdefault(signature, set()).add(record.get('source_label') or record.get('source_id') or '')
            combined_records.append(dict(record))

    # Ghi nhãn nguồn tổng hợp sau khi dedupe
    for idx, record in enumerate(combined_records):
        labels = source_labels_by_key.get((
            record.get('rrtype'),
            (record.get('query') or '').strip().rstrip('.').lower(),
            (record.get('answer') or '').strip(),
        ))
        if labels:
            record['source_label'] = ' + '.join(sorted(filter(None, labels)))

    return _build_history_source('combined', 'Tổng hợp', combined_records, endpoint='mnemonic + robtex + urlscan + hackertarget + hackertarget_dns + subdomain_center + rapiddns + circl')


def _augment_history_sources(domain: str, sources: List[dict], deadline: float = None) -> List[dict]:
    robtex_source = next((item for item in sources if item.get('id') == 'robtex'), None)
    if not robtex_source:
        return sources

    related_queries = []
    seen_targets = set()
    for record in robtex_source.get('records', []):
        rrtype = (record.get('rrtype') or '').upper()
        answer = (record.get('answer') or '').strip()
        if not answer:
            continue

        lookup_type = None
        lookup_endpoint = None
        lookup_params = None

        if rrtype in ('A', 'AAAA'):
            lookup_type = 'ip'
            lookup_endpoint = f'https://freeapi.robtex.com/pdns/reverse-historic/{quote(answer)}'
            lookup_params = {'type': 'a', 'format': 'json'}
        elif rrtype == 'NS':
            lookup_type = 'ns'
            lookup_endpoint = f'https://freeapi.robtex.com/historic_reverse_lookup_ns'
            lookup_params = {'nameserver': answer, 'format': 'json'}
        elif rrtype == 'MX':
            lookup_type = 'mx'
            lookup_endpoint = f'https://freeapi.robtex.com/historic_reverse_lookup_mx'
            lookup_params = {'mx_server': answer, 'format': 'json'}
        elif rrtype == 'CNAME':
            lookup_type = 'cname'
            lookup_endpoint = f'https://freeapi.robtex.com/historic_reverse_lookup_cname'
            lookup_params = {'target': answer, 'format': 'json'}

        if not lookup_endpoint or not lookup_type:
            continue

        target_key = (lookup_type, answer.lower())
        if target_key in seen_targets:
            continue
        seen_targets.add(target_key)
        related_queries.append((lookup_type, answer, lookup_endpoint, lookup_params))

    related_queries = related_queries[:6]
    if not related_queries:
        return sources

    related_records = []
    for lookup_type, answer, endpoint, params in related_queries:
        # Cắt theo deadline tổng: hết deadline thì dừng, giữ kết quả từng phần
        # (trước đây vòng này chạy nối tiếp tới 6 lookup x 12s = tối đa 72s).
        remaining = deadline - time.monotonic() if deadline is not None else 12
        if remaining <= 0:
            break
        try:
            resp = _DNS_HISTORY_HTTP.get(endpoint, params=params, timeout=min(12, remaining))
            payload = resp.json() if resp.content else {}
            if resp.status_code != 200:
                continue

            if isinstance(payload, dict) and payload.get('records'):
                for item in payload.get('records', []):
                    rrtype = (item.get('rrtype') or '').upper()
                    if rrtype and rrtype not in DNS_HISTORY_RECORD_TYPES:
                        continue
                    rrname = item.get('rrname', '')
                    if not _is_history_domain_related(rrname, domain):
                        continue
                    related_records.append(_normalize_history_record(
                        source_id='robtex_related',
                        source_label='Robtex Historic Reverse',
                        rrclass='IN',
                        rrtype=rrtype,
                        query=item.get('rrname', domain),
                        answer=item.get('rrdata', ''),
                        first_seen=item.get('time_first'),
                        last_seen=item.get('time_last'),
                        count=item.get('count'),
                        note=f'{lookup_type}:{answer}',
                    ))
            elif isinstance(payload, list):
                for item in payload:
                    rrtype = (item.get('rrtype') or '').upper()
                    if rrtype and rrtype not in DNS_HISTORY_RECORD_TYPES:
                        continue
                    rrname = item.get('rrname', '')
                    if not _is_history_domain_related(rrname, domain):
                        continue
                    related_records.append(_normalize_history_record(
                        source_id='robtex_related',
                        source_label='Robtex Historic Reverse',
                        rrclass='IN',
                        rrtype=rrtype,
                        query=item.get('rrname', domain),
                        answer=item.get('rrdata', ''),
                        first_seen=item.get('time_first'),
                        last_seen=item.get('time_last'),
                        count=item.get('count'),
                        note=f'{lookup_type}:{answer}',
                    ))
        except Exception:
            continue

    if related_records:
        sources.append(_build_history_source('robtex_related', 'Robtex Historic Reverse', related_records, endpoint='pdns/reverse-historic + historic reverse lookup'))

    return sources


@app.route('/api/check-dns-history', methods=['POST'])
def api_check_dns_history():
    try:
        data = request.get_json(silent=True) or {}
        try:
            domain = _validate_domain_format(data.get('domain', ''))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400


        # Query free DNS/passive-DNS sources in parallel (no API keys required).
        # Deadline tổng ~20s cho toàn bộ 8 nguồn: trước đây .result() không timeout
        # nên phải chờ nguồn chậm nhất (mnemonic ~15,7s) rồi augment nối tiếp thêm
        # ~11,6s, tổng live 34,45s (stress 45,66s). Hết deadline trả từng phần.
        from concurrent.futures import wait as _futures_wait, FIRST_COMPLETED
        deadline = time.monotonic() + DNS_HISTORY_TOTAL_TIMEOUT_SECONDS
        source_fetchers = {
            'mnemonic': _fetch_mnemonic_history,
            'robtex': _fetch_robtex_history,
            'urlscan': _fetch_urlscan_history,
            'hackertarget': _fetch_hackertarget_history,
            'hackertarget_dns': _fetch_hackertarget_dns_history,
            'subdomain_center': _fetch_subdomain_center_history,
            'rapiddns': _fetch_rapiddns_history,
            'circl': _fetch_circl_history,
        }
        pool = ThreadPoolExecutor(max_workers=min(16, len(source_fetchers)))
        try:
            futures = {
                source_id: pool.submit(fetcher, domain)
                for source_id, fetcher in source_fetchers.items()
            }
            # Thu kết quả theo thứ tự hoàn thành (wait/FIRST_COMPLETED): nguồn nào
            # xong trước lấy trước — nguồn chậm đầu danh sách (vd mnemonic) không
            # được ăn hết deadline rồi làm mất kết quả của các nguồn đã xong.
            fut_to_id = {fut: source_id for source_id, fut in futures.items()}
            results = {}
            pending = set(futures.values())
            while pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                done, pending = _futures_wait(pending, timeout=remaining, return_when=FIRST_COMPLETED)
                for fut in done:
                    source_id = fut_to_id[fut]
                    try:
                        results[source_id] = fut.result()
                    except Exception as exc:
                        results[source_id] = _build_history_source(
                            source_id, _DNS_HISTORY_SOURCE_LABELS[source_id], [],
                            error=str(exc),
                        )
            incomplete = False
            sources = []
            for source_id in source_fetchers:
                if source_id in results:
                    sources.append(results[source_id])
                else:
                    incomplete = True
                    sources.append(_build_history_source(
                        source_id, _DNS_HISTORY_SOURCE_LABELS[source_id], [],
                        error=f'Hết thời gian chờ ({DNS_HISTORY_TOTAL_TIMEOUT_SECONDS} giây) — nguồn chưa kịp trả.',
                    ))
        finally:
            # Không chờ thread chậm trong pool (with-block cũ chờ hết) — trả ngay,
            # thread nền tự kết thúc, kết quả của chúng bị bỏ.
            pool.shutdown(wait=False, cancel_futures=True)

        sources = _augment_history_sources(domain, sources, deadline=deadline)
        if time.monotonic() >= deadline:
            incomplete = True
        combined_source = _merge_history_sources(domain, sources)

        payload = {
            'domain': domain,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'sources': [combined_source] + sources,
            'total_records': combined_source.get('record_count', 0),
                'provider_count': len(source_fetchers),
        }
        if incomplete:
            payload['note'] = f'Một số nguồn chưa kịp trả trong {DNS_HISTORY_TOTAL_TIMEOUT_SECONDS} giây — kết quả chỉ gồm các nguồn đã trả kịp.'

        return jsonify(payload), 200

    except Exception as exc:
        logger.error(f'Exception in /api/check-dns-history: {exc}', exc_info=True)
        return _api_error(exc)


# 07/12/2026: asset_version tính MỘT LẦN khi khởi động (từ mtime mới
# nhất của static/) thay vì int(time.time()) mỗi request — trước đây mỗi
# lần tải trang là một ?v= khác nhau nên trình duyệt không bao giờ dùng
# cache, tải lại ~350 KB asset mỗi lần dù server đã gửi max-age=1 năm.
def _compute_asset_version():
    try:
        newest = 0.0
        _static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
        for _root, _dirs, _files in os.walk(_static_dir):
            for _f in _files:
                try:
                    newest = max(newest, os.path.getmtime(os.path.join(_root, _f)))
                except OSError:
                    pass
        return str(int(newest)) if newest else str(int(time.time()))
    except Exception:
        return str(int(time.time()))


_ASSET_VERSION = _compute_asset_version()


@app.context_processor
def inject_asset_version():
    return {'asset_version': _ASSET_VERSION}


@app.route('/')
def index():
    # HTML luôn phải lấy bản mới nhất (static assets đã có ?v= cache-busting)
    response = make_response(render_template('index.html'))
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/api/check-dns', methods=['POST'])
def api_check_dns():
    try:
        data = request.get_json(silent=True) or {}
        domain = data.get('domain', '').strip().lower()
        record_types = data.get('record_types', ['A'])

        try:
            domain = _validate_domain_format(domain)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        domain = domain.replace('http://', '').replace('https://', '').split('/')[0]
        
        valid_types = [rt for rt in record_types if rt in RECORD_TYPES]
        if not valid_types:
            valid_types = ['A']
        
        results = check_dns_fast(domain, valid_types)
        return jsonify(results), 200
        
    except Exception as e:
        return _api_error(e)


@app.route('/api/check-dns-basic', methods=['POST'])
def api_check_dns_basic():
    """Quick DNS basic mode: query a single reliable resolver (Google) for A/MX/TXT,
    include a fast DNSSEC check and a lightweight SSL probe (issuer + validity).
    Returns only one representative record per type to keep it fast.
    """
    try:
        data = request.get_json(silent=True) or {}
        try:
            domain = _validate_domain_format(data.get('domain', ''))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        # Basic mode default record types: A, TXT, MX, SOA, NS
        record_types = data.get('record_types', ['A', 'TXT', 'MX', 'SOA', 'NS'])

        result = build_dns_basic_result(domain, record_types, include_dnssec=True, include_ssl=True)
        if result.get("error"):
            return jsonify(result), 400
        return jsonify(result), 200
    except Exception as e:
        return _api_error(e)


# ==== Geo check: kiểm tra chặn quốc tế qua check-host.net (07/12/2026) ====
# Ý tưởng: request tới domain từ ~20 vị trí quốc tế (node của check-host.net
# ở Mỹ, EU, châu Á...) rồi xem mã HTTP từng nơi: 403/401/429 = bị chặn,
# 2xx/3xx = truy cập được. Cộng 1 lần kiểm tra trực tiếp từ máy chủ này
# (IP ngoài VN) qua HTTPS để đối chiếu.
_GEO_CHECKHOST_BASE = 'https://check-host.net'
_GEO_BROWSER_UA = ('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 '
                  '(KHTML, like Gecko) Chrome/120.0 Safari/537.36')
_GEO_BLOCKED_CODES = {401, 403, 429}

# Reason phrase HTTP -> (mã, verdict) khi check-host không trả mã số.
# "gateway timeout" phải đứng trước vì nó chứa chữ "timeout" nhưng là
# lỗi gateway (504), không phải chặn.
_GEO_TEXT_CODE = [
    ('gateway timeout', '504', 'other'),
    ('forbidden', '403', 'blocked'),
    ('unauthorized', '401', 'blocked'),
    ('too many requests', '429', 'blocked'),
    ('not found', '404', 'other'),
    ('method not allowed', '405', 'other'),
    ('gone', '410', 'other'),
    ('internal server error', '500', 'other'),
    ('bad gateway', '502', 'other'),
    ('service unavailable', '503', 'other'),
]
_GEO_MAX_NODES = 20


def _geo_checkhost_start(session, domain, max_nodes=_GEO_MAX_NODES):
    """Mở trang check-http để lấy csrf_token (cookie + form), gửi lại kèm
    token để nhận request_id + danh sách node. Trả (request_id, nodes)."""
    url = f'{_GEO_CHECKHOST_BASE}/check-http'
    params = {'host': domain, 'max_nodes': str(max_nodes)}
    headers = {'User-Agent': _GEO_BROWSER_UA, 'Accept': 'application/json'}
    r1 = session.get(url, params=params, headers=headers, timeout=20)
    # check-host.net thỉnh thoảng trả JSON thẳng (không cần CSRF), thỉnh
    # thoảng trả form xác minh — xử lý cả hai.
    try:
        data = r1.json()
    except ValueError:
        data = None
    if data and data.get('ok') and data.get('request_id'):
        return data['request_id'], data.get('nodes') or {}
    token = session.cookies.get('csrf_token')
    if not token:
        m = re.search(r'csrf_token[^>]*value="([a-f0-9]+)"', r1.text or '')
        token = m.group(1) if m else None
    if not token:
        raise RuntimeError('check-host.net không trả form xác minh (có thể đã đổi giao diện)')
    headers2 = dict(headers)
    headers2['Referer'] = r1.url
    r2 = session.get(url, params={**params, 'csrf_token': token},
                     headers=headers2, timeout=20)
    data = r2.json()
    if not data.get('ok') or not data.get('request_id'):
        raise RuntimeError('check-host.net từ chối yêu cầu kiểm tra')
    return data['request_id'], data.get('nodes') or {}


def _geo_checkhost_poll(session, request_id, deadline_s=25, interval_s=1):
    """Poll /check-result/<id> tới khi mọi node trả kết quả hoặc hết hạn.
    07/12/2026: poll 1s thay vì 3s (đỡ tới 2s chờ thừa sau khi node đã
    trả xong) và deadline 25s thay vì 40s."""
    url = f'{_GEO_CHECKHOST_BASE}/check-result/{request_id}'
    headers = {'User-Agent': _GEO_BROWSER_UA, 'Accept': 'application/json'}
    end = time.monotonic() + deadline_s
    last = {}
    while True:
        r = session.get(url, headers=headers, timeout=20)
        last = r.json() or {}
        if last and all(v is not None for v in last.values()):
            break
        if time.monotonic() >= end:
            break
        time.sleep(interval_s)
    return last


def _geo_text_verdict(text):
    """Suy (code, verdict) từ dòng chữ mô tả khi check-host không trả
    mã HTTP (07/12/2026, theo cách user phán đoán):
    - "Forbidden" = 403, thường là chặn bằng .htaccess -> blocked.
    - timeout kết nối = chặn hẳn (firewall drop) -> blocked.
    - các reason phrase HTTP khác -> suy mã tương ứng.
    Trả (None, None) nếu không suy được."""
    t = (text or '').lower()
    for phrase, code, verdict in _GEO_TEXT_CODE:
        if phrase in t:
            return code, verdict
    if 'timed out' in t or 'timeout' in t:
        return None, 'blocked'
    return None, None


def _geo_parse_nodes(nodes, results):
    """Chuẩn hoá kết quả từng node: [flag, time, text, code, ip] ->
    {verdict: ok|blocked|other|error|timeout}."""
    out = []
    for node_id, meta in (nodes or {}).items():
        meta = list(meta or []) + [None, None, None]
        entry = {'node': node_id, 'country_code': meta[0], 'country': meta[1],
                 'city': meta[2], 'status': None, 'code': None, 'time': None,
                 'ip': None, 'error': None, 'verdict': 'pending'}
        vals = (results or {}).get(node_id)
        if not vals:
            entry['verdict'] = 'timeout'
            entry['error'] = 'Node chưa trả kết quả'
        else:
            first = vals[0] if isinstance(vals, list) and vals else None
            if not first:
                entry['verdict'] = 'error'
                entry['error'] = 'Không có dữ liệu'
            elif not first[0]:
                text = first[2] if len(first) > 2 else 'Lỗi kết nối'
                code, verdict = _geo_text_verdict(text)
                if verdict:
                    entry['verdict'] = verdict
                    entry['code'] = code
                    entry['error'] = None if code else text
                else:
                    entry['verdict'] = 'error'
                    entry['error'] = text
            else:
                entry['time'] = first[1] if len(first) > 1 else None
                entry['code'] = str(first[3]) if len(first) > 3 else None
                entry['ip'] = first[4] if len(first) > 4 else None
                try:
                    code_int = int(entry['code'])
                except (TypeError, ValueError):
                    code_int = None
                if code_int in _GEO_BLOCKED_CODES:
                    entry['verdict'] = 'blocked'
                elif code_int is not None and 200 <= code_int < 400:
                    entry['verdict'] = 'ok'
                elif code_int is not None:
                    entry['verdict'] = 'other'
                else:
                    text = first[2] if len(first) > 2 else None
                    code, verdict = _geo_text_verdict(text)
                    if verdict:
                        entry['verdict'] = verdict
                        entry['code'] = code
                        entry['error'] = None if code else text
                    else:
                        entry['verdict'] = 'error'
                        entry['error'] = 'Không đọc được mã HTTP'
        out.append(entry)
    return out


def _geo_verdict(rows):
    """Kết luận từ các node đã trả lời. Ngưỡng: >= 50% số node bị chặn
    thì kết luận chặn; 0 node bị chặn + có node OK thì kết luận mở."""
    answered = [r for r in rows if r['verdict'] not in ('pending', 'timeout')]
    blocked = [r for r in rows if r['verdict'] == 'blocked']
    ok = [r for r in rows if r['verdict'] == 'ok']
    if not answered:
        return 'unknown', 'Không node nào trả kết quả — thử lại sau.'
    if blocked and len(blocked) * 2 >= len(answered):
        codes = sorted({r['code'] for r in blocked if r['code']})
        return ('blocked',
                f"{len(blocked)}/{len(answered)} vị trí quốc tế bị chặn "
                f"(mã {', '.join(codes)}) — site có dấu hiệu chặn quốc tế.")
    if not blocked and ok:
        return ('open',
                f"{len(ok)}/{len(answered)} vị trí truy cập được, không vị trí "
                f"nào bị chặn — site không chặn quốc tế.")
    if blocked:
        return ('mixed',
                f"{len(blocked)}/{len(answered)} vị trí bị chặn, {len(ok)} vị trí "
                f"truy cập được — kết quả không đồng nhất, cần kiểm tra thêm.")
    return 'unknown', 'Không đủ dữ liệu để kết luận.'


def _geo_direct_probe(domain):
    """Kiểm tra trực tiếp từ máy chủ này (IP ngoài VN) qua HTTPS,
    không theo redirect — để đối chiếu với các node quốc tế."""
    try:
        r = requests.get(f'https://{domain}/',
                         headers={'User-Agent': _GEO_BROWSER_UA},
                         allow_redirects=False, timeout=10)
        return {'status': r.status_code, 'location': r.headers.get('Location'),
                'time': round(r.elapsed.total_seconds(), 2), 'error': None}
    except Exception as exc:
        return {'status': None, 'location': None, 'time': None,
                'error': str(exc)[:200]}


@app.route('/api/check-geo', methods=['POST'])
def api_check_geo():
    """Kiểm tra chặn quốc tế: request tới domain từ ~20 vị trí quốc tế qua
    check-host.net, cộng 1 lần kiểm tra trực tiếp từ máy chủ này."""
    try:
        data = request.get_json(silent=True) or {}
        try:
            domain = _validate_domain_format(data.get('domain', ''))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        session = requests.Session()
        try:
            request_id, nodes = _geo_checkhost_start(session, domain)
            # 07/12/2026: chạy probe trực tiếp song song với poll (trước
            # đây probe chạy nối tiếp sau poll, tốn thêm tới 10s).
            probe_fut = executor.submit(_geo_direct_probe, domain)
            results = _geo_checkhost_poll(session, request_id)
        except Exception as exc:
            logger.warning('Geo check check-host.net lỗi: %s', exc)
            return jsonify({"domain": domain,
                            "error": f'Không liên hệ được dịch vụ kiểm tra quốc tế: {exc}'}), 502
        rows = _geo_parse_nodes(nodes, results)
        verdict, reason = _geo_verdict(rows)
        try:
            control = probe_fut.result(timeout=12)
        except Exception:
            control = {'status': None, 'location': None, 'time': None,
                       'error': 'timeout'}
        # 07/12/2026: verdict 'open' có thể đọc nhầm khi site trả trang
        # chặn với mã 200/302 về trang lỗi (vd maybomnuocdailoan.com 302
        # mọi request về /loi404.html nhưng geo vẫn báo 'open'). Nếu
        # probe trực tiếp bị chuyển hướng tới URL giống trang lỗi thì
        # ghi rõ cảnh báo vào lý do để kiểm chứng thêm.
        if verdict == 'open':
            _loc = (control.get('location') or '').lower()
            if any(_tok in _loc for _tok in ('404', 'error', 'loi', 'block',
                                            'forbidden', 'captcha', 'denied')):
                reason += (f" Lưu ý: kiểm tra trực tiếp bị chuyển hướng tới "
                           f"{control.get('location')} — có thể là trang lỗi, "
                           f"nên kiểm chứng thêm trước khi kết luận mở.")
        summary = {
            'total': len(rows),
            'answered': len([r for r in rows if r['verdict'] not in ('pending', 'timeout')]),
            'ok': len([r for r in rows if r['verdict'] == 'ok']),
            'blocked': len([r for r in rows if r['verdict'] == 'blocked']),
            'other': len([r for r in rows if r['verdict'] == 'other']),
            'error': len([r for r in rows if r['verdict'] in ('error', 'timeout')]),
        }
        return jsonify({"domain": domain, "verdict": verdict,
                        "verdict_reason": reason, "summary": summary,
                        "nodes": rows, "control": control,
                        "source": "check-host.net",
                        "checked_at": datetime.now(timezone.utc).isoformat()}), 200
    except Exception as e:
        return _api_error(e)


# ==== Blacklist IP: kiểm tra IP có trong DNSBL không (07/12/2026) ====
# Kiểu MXToolbox: query <ip-đảo-ngược>.<zone> qua DoH — zone trả A record
# (thường 127.0.0.x) nghĩa là IP bị liệt vào blacklist đó. Chỉ có A record
# dương tính mới tính là listed; zone trả "không có record" = sạch; lỗi
# truy vấn thì báo error chứ không kết luận bừa.
_DNSBL_ZONES = [
    ('zen.spamhaus.org', 'Spamhaus ZEN'),
    ('bl.spamcop.net', 'SpamCop'),
    ('b.barracudacentral.org', 'Barracuda'),
    ('dnsbl-1.uceprotect.net', 'UCEPROTECT Level 1'),
    ('dnsbl-2.uceprotect.net', 'UCEPROTECT Level 2'),
    ('dnsbl-3.uceprotect.net', 'UCEPROTECT Level 3'),
    ('cbl.abuseat.org', 'Abuseat CBL'),
    ('psbl.surriel.com', 'PSBL'),
    ('bl.mailspike.net', 'Mailspike'),
    ('dnsbl.dronebl.org', 'DroneBL'),
    ('ix.dnsbl.manitu.net', 'Manitu'),
    ('bl.blocklist.de', 'Blocklist.de'),
    ('dnsbl.sorbs.net', 'SORBS'),
]


def _dnsbl_query(name, rtype='A', doh_base='google'):
    """Trả (listed, values, error): True = zone có answer, False = zone trả
    lời không có record, None = lỗi truy vấn (không kết luận được).
    doh_base 'cloudflare' dùng cho Spamhaus ZEN (xem _check_blacklist)."""
    if doh_base == 'cloudflare':
        url = 'https://cloudflare-dns.com/dns-query'
        headers = {'Accept': 'application/dns-json'}
    else:
        url = 'https://dns.google/resolve'
        headers = {}
    try:
        resp = _DNSBL_HTTP.get(url, params={'name': name, 'type': rtype},
                               headers=headers, timeout=5)
        if resp.status_code != 200:
            return None, [], f'HTTP {resp.status_code}'
        j = resp.json() or {}
        if j.get('Status') == 0 and j.get('Answer'):
            return True, [str(a.get('data', '')) for a in j['Answer']], None
        return False, [], None
    except Exception as exc:
        return None, [], str(exc)[:120]


def _dnsbl_resolve_domain(domain):
    """Resolve domain ra IPv4 qua DoH (UDP/53 bị chặn trên máy này)."""
    try:
        listed, values, _err = _dnsbl_query(_host_to_ascii(domain), 'A')
        if listed and values:
            return values[0]
    except Exception:
        pass
    return None


# Session riêng cho DNSBL: 13 zone query song song, session DoH chung
# (_DOH_HTTP) chỉ có pool 10 connection nên tràn pool -> timeout hàng loạt.
_DNSBL_HTTP = requests.Session()
_DNSBL_HTTP.mount('https://dns.google',
                  HTTPAdapter(pool_connections=32, pool_maxsize=32))
_DNSBL_HTTP.mount('https://cloudflare-dns.com',
                  HTTPAdapter(pool_connections=8, pool_maxsize=8))
# Mã điều khiển của Spamhaus (không phải listing): 252 = query quá nhiều,
# 253 = query qua public resolver bị hạn chế, 254 = query qua public
# resolver không được phép — đều nghĩa là "không kiểm được qua đường này".
_SPAMHAUS_CONTROL_CODES = {'127.255.255.252', '127.255.255.253', '127.255.255.254'}


def _check_blacklist(ip):
    """Query song song tất cả zone; zone nào listed thì lấy thêm TXT để
    lấy lý do/link tra cứu. Spamhaus ZEN đi qua Cloudflare DoH (Google DoH
    trả NXDOMAIN vì Spamhaus chặn public resolver); nếu trả về mã điều
    khiển 127.255.255.x thì báo 'unavailable' chứ không kết luận bừa."""
    rev = '.'.join(reversed(ip.split('.')))

    def _one(zone, label):
        qname = f'{rev}.{zone}'
        doh_base = 'cloudflare' if zone == 'zen.spamhaus.org' else 'google'
        listed, values, err = _dnsbl_query(qname, 'A', doh_base)
        reason = None
        if listed and values and values[0] in _SPAMHAUS_CONTROL_CODES:
            return {'zone': zone, 'label': label, 'status': 'unavailable',
                    'code': values[0], 'reason': ('Spamhaus chặn query qua '
                    'public resolver — kiểm tra tay tại check.spamhaus.org'),
                    'error': None}
        if listed:
            _l, txts, _e = _dnsbl_query(qname, 'TXT', doh_base)
            if txts:
                reason = txts[0].strip('"')
        status = 'listed' if listed else ('error' if listed is None else 'clean')
        return {'zone': zone, 'label': label, 'status': status,
                'code': values[0] if values else None,
                'reason': reason, 'error': err}

    pool = ThreadPoolExecutor(max_workers=16)
    futs = {pool.submit(_one, z, l): (z, l) for z, l in _DNSBL_ZONES}
    rows = []
    try:
        done, _pending = wait(list(futs), timeout=30)
        for fut in done:
            try:
                rows.append(fut.result())
            except Exception as exc:
                z, l = futs[fut]
                rows.append({'zone': z, 'label': l, 'status': 'error',
                             'code': None, 'reason': None, 'error': str(exc)[:120]})
        for fut, (z, l) in futs.items():
            if fut not in done:
                rows.append({'zone': z, 'label': l, 'status': 'error',
                             'code': None, 'reason': None, 'error': 'Timeout'})
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    order = {z: i for i, (z, _l) in enumerate(_DNSBL_ZONES)}
    rows.sort(key=lambda r: order.get(r['zone'], 99))
    return rows


@app.route('/api/check-blacklist', methods=['POST'])
def api_check_blacklist():
    """Kiểm tra IP (hoặc domain -> resolve ra IP) có trong các DNSBL
    phổ biến không, kiểu MXToolbox."""
    try:
        data = request.get_json(silent=True) or {}
        raw = (data.get('ip') or data.get('domain') or '').strip()
        ip = None
        domain = None
        try:
            ip = str(ipaddress.IPv4Address(raw))
        except ValueError:
            try:
                domain = _validate_domain_format(raw)
            except ValueError as exc:
                return jsonify({"error": str(exc)}), 400
            ip = _dnsbl_resolve_domain(domain)
            if not ip:
                return jsonify({"error": f'Không resolve được {domain} ra địa chỉ IP'}), 400
        addr = ipaddress.IPv4Address(ip)
        if addr.is_private and not addr.is_loopback:
            return jsonify({"error": 'IP private không có trong blacklist công khai'}), 400
        rows = _check_blacklist(ip)
        listed = [r for r in rows if r['status'] == 'listed']
        errors = [r for r in rows if r['status'] == 'error']
        unavailable = [r for r in rows if r['status'] == 'unavailable']
        if listed:
            verdict = 'listed'
            reason = f'IP {ip} bị liệt vào {len(listed)}/{len(rows)} blacklist đã kiểm tra.'
        elif errors and len(errors) == len(rows):
            verdict = 'unknown'
            reason = 'Không truy vấn được blacklist nào — thử lại sau.'
        elif errors:
            verdict = 'clean'
            reason = (f'IP {ip} không nằm trong blacklist nào đã kiểm tra '
                      f'({len(errors)} zone lỗi truy vấn, chưa kết luận được hết).')
        else:
            verdict = 'clean'
            reason = f'IP {ip} sạch — không nằm trong {len(rows)} blacklist đã kiểm tra.'
        if unavailable:
            reason += (f" {len(unavailable)} zone không kiểm được qua đường "
                       f"này ({', '.join(r['label'] for r in unavailable)}).")
        return jsonify({"ip": ip, "domain": domain, "verdict": verdict,
                        "verdict_reason": reason, "total": len(rows),
                        "listed_count": len(listed), "error_count": len(errors),
                        "unavailable_count": len(unavailable),
                        "zones": rows,
                        "checked_at": datetime.now(timezone.utc).isoformat()}), 200
    except Exception as e:
        return _api_error(e)


@app.route('/api/check-dns-bulk', methods=['POST'])
def api_check_dns_bulk():
    """Bulk DNS basic checks for a list of domains."""
    try:
        data = request.get_json(silent=True) or {}
        domains_input = data.get('domains', [])

        if isinstance(domains_input, str):
            domains_input = re.split(r'[\s,]+', domains_input.strip())

        domains: list[str] = []
        seen = set()
        invalid: dict = {}
        for item in domains_input:
            cleaned = _normalize_domain_input(item)
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            # E4: domain sai định dạng vẫn giữ trong kết quả kèm lỗi rõ,
            # thay vì đem đi query rồi gộp thành lookup_error.
            try:
                _validate_domain_format(cleaned)
            except ValueError as exc:
                invalid[cleaned] = str(exc)
                continue
            domains.append(cleaned)

        if not domains and not invalid:
            return jsonify({"error": "Domain list is required"}), 400

        # Giới hạn mỗi request để khỏi chiếm hết thread pool (frontend chia batch 60)
        if len(domains) > 100:
            return jsonify({"error": f"Tối đa 100 domain/request (nhận {len(domains)}). Hãy chia nhỏ."}), 413

        # Bulk uses the fast record set only: A, MX, NS.
        record_types = ['A', 'MX', 'NS']
        max_workers = min(16, len(domains)) if domains else 1

        ordered_results = []
        # Không dùng `with ThreadPoolExecutor`: __exit__ gọi shutdown(wait=True)
        # sẽ kẹt tới khi task treo xong dù result() đã timeout; pool tạo tay +
        # shutdown(wait=False, cancel_futures=True) trả quyền ngay (mẫu đã
        # dùng ở _pre_resolve_host). Deadline tổng 60s cho cả batch.
        pool = ThreadPoolExecutor(max_workers=max_workers)
        try:
            future_map = {
                pool.submit(build_dns_basic_result, domain, record_types, False, False): domain
                for domain in domains
            }
            results_map = {}
            _done, _not_done = wait(future_map, timeout=60)
            for future in _done:
                domain = future_map[future]
                try:
                    results_map[domain] = future.result()
                except Exception as exc:
                    results_map[domain] = {
                        "domain": domain,
                        "error": str(exc),
                        "records": {},
                        "dnssec": {},
                        "ssl": {},
                        "resolver_used": {"name": "Google Public DNS", "ip": '8.8.8.8'}
                    }
            for future in _not_done:
                domain = future_map[future]
                results_map[domain] = {
                    "domain": domain,
                    "error": "Quá thời gian kiểm tra DNS (timeout) — thử lại với ít domain hơn.",
                    "records": {},
                    "dnssec": {},
                    "ssl": {},
                    "dns_lookup_error": True,
                    "resolver_used": {"name": "Google Public DNS", "ip": '8.8.8.8'}
                }
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        for domain in domains:
            result = results_map.get(domain) or {"domain": domain, "error": "No result"}
            records = result.get('records') or {}
            a_records = records.get('A', {}).get('records', []) if isinstance(records.get('A'), dict) else []
            mx_records = records.get('MX', {}).get('records', []) if isinstance(records.get('MX'), dict) else []
            ns_records = records.get('NS', {}).get('records', []) if isinstance(records.get('NS'), dict) else []
            # E2: lookup_error phải xuống tới từng dòng — trước đây error=None
            # và frontend chỉ hiện item.error nên domain lỗi tra cứu hiển thị
            # y như "không có IP".
            lookup_error = bool(result.get('dns_lookup_error')) or any(
                isinstance(records.get(rt), dict) and records[rt].get('status') == 'lookup_error'
                for rt in records)
            ordered_results.append({
                "domain": domain,
                "ip": a_records[0] if a_records else '-',
                "mx": mx_records,
                "nameserver": ns_records,
                "records": records,
                "error": result.get('error'),
                "lookup_error": lookup_error,
                "dns_lookup_error": lookup_error,
                "cached": bool(result.get('cached'))
            })
        # Domain sai định dạng (E4): trả về kèm lỗi rõ, không query.
        for domain, message in invalid.items():
            ordered_results.append({
                "domain": domain, "ip": '-', "mx": [], "nameserver": [],
                "records": {}, "error": message, "lookup_error": False,
                "dns_lookup_error": False, "invalid_domain": True, "cached": False,
            })

        return jsonify({
            "count": len(domains),
            "results": ordered_results,
            "record_types": record_types,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }), 200
    except Exception as e:
        return _api_error(e)


@app.route('/api/check-ssl-bulk', methods=['POST'])
def api_check_ssl_bulk():
    """Bulk SSL expiry/issuer checks for a list of domains."""
    try:
        data = request.get_json(silent=True) or {}
        domains_input = data.get('domains', [])

        if isinstance(domains_input, str):
            domains_input = re.split(r'[\s,]+', domains_input.strip())

        domains: list[str] = []
        seen = set()
        for item in domains_input:
            cleaned = _normalize_domain_input(item)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                domains.append(cleaned)

        if not domains:
            return jsonify({"error": "Domain list is required"}), 400

        # Giới hạn mỗi request để khỏi chiếm hết thread pool (frontend chia batch 60)
        if len(domains) > 100:
            return jsonify({"error": f"Tối đa 100 domain/request (nhận {len(domains)}). Hãy chia nhỏ."}), 413

        def _check_one(domain: str) -> dict:

            result = {
                "domain": domain,
                "issuer": None,
                "issuer_org": None,
                "valid_to": None,
                "days_remaining": None,
                "error": None,
            }
            # E5: pre-resolve để phân biệt domain không tồn tại với timeout.
            ok_dns, dns_err = _pre_resolve_host(domain, 443)
            if not ok_dns:
                result["error"] = dns_err
                return result
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                # L1 (01/12/2026): timeout 3s nằm đúng ngưỡng bắt tay TLS
                # (đo 0,80–3,02s tới self-signed.badssl.com) nên lúc qua lúc
                # trượt -> nâng lên 7s như check-ssl lẻ, retry 1 lần khi
                # timeout rồi mới kết luận lỗi.
                cert_der = None
                last_timeout_exc = None
                for _attempt in range(2):
                    try:
                        with socket.create_connection((domain, 443), timeout=7) as sock:
                            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                                cert_der = ssock.getpeercert(binary_form=True)
                        break
                    except (socket.timeout, TimeoutError) as exc:
                        last_timeout_exc = exc
                if cert_der is None:
                    raise last_timeout_exc

                result = dict(result)
                if not cert_der:
                    result["error"] = "Không có chứng chỉ được trình bày (server không gửi cert)"
                    return result

                cert_obj = x509.load_der_x509_certificate(cert_der, default_backend())

                issuer_cn = cert_obj.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                issuer_org = cert_obj.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                valid_to_dt = _cert_validity(cert_obj)[1]

                result.update({
                    "issuer": issuer_cn[0].value if issuer_cn else (issuer_org[0].value if issuer_org else 'Unknown'),
                    "issuer_org": issuer_org[0].value if issuer_org else None,
                    "valid_to": valid_to_dt.isoformat() if valid_to_dt else None,
                    "days_remaining": int((valid_to_dt - datetime.now(timezone.utc)).total_seconds() // 86400) if valid_to_dt else None,
                })
            except Exception as exc:
                # E6: không trả str(exc) trực tiếp ra UI.
                result["error"] = _friendly_ssl_error(exc)

            return result

        ordered = []
        # Như bulk DNS: không dùng `with` (shutdown(wait=True) ở __exit__
        # kẹt theo task treo); deadline tổng 60s cho cả batch.
        pool = ThreadPoolExecutor(max_workers=min(16, len(domains)))
        try:
            future_map = {pool.submit(_check_one, domain): domain for domain in domains}
            results_map = {}
            _done, _not_done = wait(future_map, timeout=60)
            for future in _done:
                domain = future_map[future]
                try:
                    results_map[domain] = future.result()
                except Exception as exc:
                    results_map[domain] = {"domain": domain, "error": _friendly_ssl_error(exc), "issuer": None, "issuer_org": None, "valid_to": None, "days_remaining": None}
            for future in _not_done:
                domain = future_map[future]
                results_map[domain] = {"domain": domain, "error": "Quá thời gian kiểm tra SSL (timeout) — thử lại với ít domain hơn.", "issuer": None, "issuer_org": None, "valid_to": None, "days_remaining": None}
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        for domain in domains:
            ordered.append(results_map.get(domain) or {"domain": domain, "error": "No result"})

        return jsonify({
            "count": len(ordered),
            "results": ordered,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), 200
    except Exception as e:
        return _api_error(e)


@app.route('/api/decode-cert', methods=['POST'])
def api_decode_cert():
    """Decode một certificate PEM phía server.

    N1 (01/12/2026): forge 0.10.0 phía client không đọc được khóa EC
    (``Cannot read public key. OID is not RSA.``) nên cert ECDSA — vd cert
    thật của google.com — decode lỗi. Python ``cryptography`` đọc được
    RSA/ECDSA/Ed25519/DSA nên decode ở đây; client gọi API này trước, chỉ
    fallback sang forge khi server không với tới được.
    """
    try:
        data = request.get_json(silent=True) or {}
        pem = (data.get('pem') or '').strip()
        if not pem:
            return jsonify({"error": "Certificate PEM is required"}), 400
        # Chỉ lấy block CERTIFICATE đầu tiên (paste có thể kèm key/chain).
        m = re.search(
            r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----', pem)
        if not m:
            return jsonify({"error": "Không tìm thấy block CERTIFICATE trong nội dung đã paste"}), 400
        try:
            cert = x509.load_pem_x509_certificate(m.group(0).encode(), default_backend())
        except Exception:
            return jsonify({"error": "Không parse được certificate. Kiểm tra lại định dạng PEM."}), 400

        def _attrs(name):
            out = {}
            for attr in name:
                oid = attr.oid
                key = _CERT_ATTR_NAMES.get(oid.dotted_string, oid.dotted_string)
                out.setdefault(key, attr.value)
            return out

        valid_from, valid_to = _cert_validity(cert)
        now = datetime.now(timezone.utc)
        days_remaining = int((valid_to - now).total_seconds() // 86400)

        pub = cert.public_key()
        key_type = _cert_key_type(pub)

        sig_oid = cert.signature_algorithm_oid.dotted_string
        sig_name = _CERT_SIG_NAMES.get(sig_oid, sig_oid)

        try:
            sans = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            sans = []

        serial_hex = format(cert.serial_number, 'X')
        serial_hex = serial_hex if len(serial_hex) % 2 == 0 else '0' + serial_hex
        serial = ':'.join(serial_hex[i:i + 2] for i in range(0, len(serial_hex), 2))

        return jsonify({
            "subject": _attrs(cert.subject),
            "issuer": _attrs(cert.issuer),
            "not_before": valid_from.date().isoformat(),
            "not_after": valid_to.date().isoformat(),
            "days_remaining": days_remaining,
            "key_type": key_type,
            "serial": serial,
            "signature_algorithm": sig_name,
            "version": cert.version.value + 1,
            "sans": sans,
        }), 200
    except Exception as e:
        return _api_error(e)


@app.route('/api/whois', methods=['POST'])
def api_whois():
    """Return WHOIS information for a domain using whois_lookup.py logic.
    Returns the same JSON schema as `python3 whois_lookup.py <domain> --json`.
    """
    try:
        data = request.get_json(silent=True) or {}
        domain = (data.get('domain') or '').strip()
        include_html = bool(data.get('include_html', False))

        if not domain:
            return jsonify({"error": "Domain is required"}), 400

        try:
            result = whois_lookup.lookup_domain(domain, include_html=include_html)
        except ValueError as ve:
            return jsonify({"error": str(ve)}), 400

        payload = asdict(result)
        return jsonify(payload), 200
    except Exception as e:
        return _api_error(e)


@app.route('/api/record-types', methods=['GET'])
def api_record_types():
    return jsonify({"record_types": RECORD_TYPES}), 200


@app.route('/api/dns-servers', methods=['GET'])
def api_dns_servers():
    return jsonify({"dns_servers": DNS_SERVERS}), 200




EMAIL_AUTH_DEFAULT_SELECTORS = [
    'default', 'selector1', 'selector2', 'google', 'dkim', 'mail', 's1', 's2', 'x', 'k1',
    'mandrill', 'sendgrid', 'zoho', 'protonmail', '20230601', '20221201', '20240101', '20240201'
]

EMAIL_AUTH_SYSTEM_CATALOG = {
    'IredMail': ['dkim'],
    'cPanel / WHM': ['default'],
    'MDaemon': ['default', 'mail'],
    'Google Workspace': ['google'],
    'Microsoft 365': ['selector1', 'selector2'],
    'Mailcow': ['dkim'],
    'Kerio Connect': ['default'],
    'DirectAdmin': ['x', 'default'],
}


def _resolve_email_auth_record(name: str, record_type: str) -> dict:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4
    resolver.lifetime = 6
    try:
        answers = resolver.resolve(name, record_type)
        values = []
        for answer in answers:
            if record_type == 'TXT':
                chunks = getattr(answer, 'strings', None)
                value = ''.join(chunk.decode('utf-8', errors='replace') if isinstance(chunk, bytes) else str(chunk) for chunk in chunks) if chunks else str(answer)
            elif record_type == 'MX':
                value = f'{answer.preference} {answer.exchange}'.rstrip('.')
            else:
                value = str(answer).rstrip('.')
            if value not in values:
                values.append(value)
        return {'name': name, 'type': record_type, 'status': 'found', 'records': values}
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return {'name': name, 'type': record_type, 'status': 'not_found', 'records': []}
    except Exception as exc:
        # Lỗi tầng DNS (timeout/không liên lạc được resolver): ghi mã lỗi,
        # không lộ str(e) nội bộ; caller phân biệt với 'not_found' (P1-7).
        return {'name': name, 'type': record_type, 'status': 'error', 'records': [],
                'error_code': _dns_error_code(exc)}


@app.route('/api/check-email-auth', methods=['POST'])
def api_check_email_auth():
    """Check SPF, DKIM, DMARC and common mail-platform DNS fingerprints."""
    try:
        data = request.get_json(silent=True) or {}
        try:
            domain = _validate_domain_format(data.get('domain', ''))
        except ValueError as exc:
            return jsonify({'error': str(exc)}), 400
        raw_selectors = data.get('selectors') or []
        if isinstance(raw_selectors, str):
            raw_selectors = re.split(r'[\s,]+', raw_selectors)
        selectors = []
        for selector in list(raw_selectors) + EMAIL_AUTH_DEFAULT_SELECTORS:
            cleaned = re.sub(r'[^a-zA-Z0-9_.-]', '', str(selector or '').strip()).lower()
            if cleaned and cleaned not in selectors:
                selectors.append(cleaned)
        selectors = selectors[:30]
        queries = [('spf', domain, 'TXT'), ('dmarc', f'_dmarc.{domain}', 'TXT'), ('mx', domain, 'MX')]
        for selector in selectors:
            queries.extend([(f'dkim:{selector}', f'{selector}._domainkey.{domain}', 'TXT'), (f'dkim-cname:{selector}', f'{selector}._domainkey.{domain}', 'CNAME')])
        resolved = {}
        # Như bulk: không dùng `with` (shutdown(wait=True) ở __exit__ kẹt
        # theo task treo); deadline tổng 60s — mỗi query đã giới hạn
        # lifetime 6s, 63 query tối đa / 12 worker ≈ 6 lượt ≈ 36s.
        query_by_key = {key: (name, record_type) for key, name, record_type in queries}
        pool = ThreadPoolExecutor(max_workers=12)
        try:
            future_map = {pool.submit(_resolve_email_auth_record, name, record_type): key for key, name, record_type in queries}
            _done, _not_done = wait(future_map, timeout=60)
            for future in _done:
                resolved[future_map[future]] = future.result()
            for future in _not_done:
                key = future_map[future]
                name, record_type = query_by_key[key]
                # Query quá deadline: ghi lỗi tầng DNS để caller báo
                # lookup_error thay vì kết luận 'not_found'.
                resolved[key] = {'name': name, 'type': record_type, 'status': 'error',
                                 'records': [], 'error_code': 'timeout'}
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        spf = resolved.get('spf', {'records': []})
        dmarc = resolved.get('dmarc', {'records': []})
        mx = resolved.get('mx', {'records': []})
        dkim = []
        dkim_error_selectors = set()
        for selector in selectors:
            txt_result = resolved.get(f'dkim:{selector}', {'name': f'{selector}._domainkey.{domain}', 'type': 'TXT', 'status': 'not_found', 'records': []})
            cname_result = resolved.get(f'dkim-cname:{selector}', {'name': f'{selector}._domainkey.{domain}', 'type': 'CNAME', 'status': 'not_found', 'records': []})
            if txt_result.get('status') == 'error' and cname_result.get('status') == 'error':
                # Cả TXT lẫn CNAME đều lỗi tầng DNS: không kết luận được gì.
                dkim_error_selectors.add(selector)
            records = txt_result.get('records', []) + cname_result.get('records', [])
            if records:
                dkim.append({'selector': selector, 'name': txt_result['name'], 'status': 'found', 'records': list(dict.fromkeys(records)), 'txt': txt_result, 'cname': cname_result})
        spf_records = [record for record in spf.get('records', []) if record.lower().startswith('v=spf1')]
        dmarc_records = [record for record in dmarc.get('records', []) if record.lower().startswith('v=dmarc1')]
        fingerprints = (' '.join(mx.get('records', [])) + ' ' + ' '.join(spf_records) + ' ' + ' '.join(record for item in dkim for record in item.get('records', []))).lower()
        def _auth_status(query_result, records):
            # Lỗi tầng DNS -> 'lookup_error', đừng kết luận 'not_found' (P1-7).
            if (query_result or {}).get('status') == 'error':
                return 'lookup_error'
            return 'found' if records else 'not_found'

        systems = []
        for system_name, system_selectors in EMAIL_AUTH_SYSTEM_CATALOG.items():
            expected = []
            for selector in system_selectors:
                if any(item.get('selector') == selector for item in dkim):
                    sel_status = 'found'
                elif selector in dkim_error_selectors:
                    sel_status = 'lookup_error'
                else:
                    sel_status = 'not_found'
                expected.append({
                    'type': 'DKIM',
                    'name': f'{selector}._domainkey.{domain}',
                    'selector': selector,
                    'status': sel_status,
                    'records': next((item.get('records', []) for item in dkim if item.get('selector') == selector), []),
                })
            expected.extend([
                {'type': 'SPF', 'name': domain, 'status': _auth_status(spf, spf_records), 'records': spf_records},
                {'type': 'DMARC', 'name': f'_dmarc.{domain}', 'status': _auth_status(dmarc, dmarc_records), 'records': dmarc_records},
            ])
            found_count = sum(item['status'] == 'found' for item in expected)
            systems.append({
                'name': system_name,
                'expected_records': expected,
                'found_count': found_count,
                'total_count': len(expected),
                'complete': found_count == len(expected),
            })
        raw_records = [spf, dmarc, mx] + [item['txt'] for item in dkim] + [item['cname'] for item in dkim]
        auth_count = int(bool(spf_records)) + int(bool(dmarc_records)) + int(bool(dkim))
        # Cả 3 truy vấn gốc (SPF/DMARC/MX) đều lỗi tầng DNS -> toàn bộ kết
        # luận "not found" đều vô nghĩa: báo cờ để frontend hiện banner.
        core_errors = [key for key, result in (('spf', spf), ('dmarc', dmarc), ('mx', mx))
                       if result.get('status') == 'error']
        dns_lookup_error = len(core_errors) == 3
        # E1: backend trả mx status 'error' nhưng frontend chỉ nhận riêng
        # 'lookup_error' -> mọi status khác đều render 'Not found'. Thống nhất
        # từ vựng: 'error' tầng DNS => 'lookup_error' ở mọi nơi.
        mx_status = mx.get('status', 'found' if mx.get('records') else 'not_found')
        if mx_status == 'error':
            mx_status = 'lookup_error'
        return jsonify({'domain': domain, 'email_likely': bool(mx.get('records') or auth_count), 'auth_coverage': {'found': auth_count, 'total': 3, 'complete': auth_count == 3}, 'spf': {'status': _auth_status(spf, spf_records), 'records': spf_records, 'query': domain}, 'dmarc': {'status': _auth_status(dmarc, dmarc_records), 'records': dmarc_records, 'query': f'_dmarc.{domain}'}, 'dkim': dkim, 'mx': mx.get('records', []), 'mx_status': mx_status, 'dkim_error_selectors': sorted(dkim_error_selectors), 'dns_lookup_error': dns_lookup_error, 'lookup_error_detail': core_errors, 'systems': systems, 'raw_records': raw_records, 'selectors_checked': selectors, 'timestamp': datetime.now(timezone.utc).isoformat()}), 200
    except Exception as exc:
        return _api_error(exc, 'EMAIL_AUTH_ERROR')


# ==== [MAIL TEST] SMTP / POP3 / IMAP connection + auth test ====
MAIL_TEST_TIMEOUT = max(3, int(os.environ.get('MAIL_TEST_TIMEOUT_SECONDS', '12')))
# Tổng ngân sách cho một lần gọi /api/mail-test: MAIL_TEST_TIMEOUT chỉ là
# timeout cho từng thao tác socket (connect, đọc banner, EHLO, login...),
# mỗi giao thức chạy nhiều bước nối tiếp nên một server trả chậm từng bước
# vẫn kéo một giao thức lên tới ~23s (banner 11s + lệnh sau 12s) dù 3 giao
# thức đã chạy song song. Ngân sách tổng chặn response ở mức này; giao thức
# chưa xong được báo timeout từng phần (giữ nguyên shape JSON), task nền tự
# kết thúc khi socket timeout của nó tới.
MAIL_TEST_TOTAL_TIMEOUT = max(
    MAIL_TEST_TIMEOUT + 3,
    int(os.environ.get('MAIL_TEST_TOTAL_TIMEOUT_SECONDS', '15')),
)
MAIL_TEST_DEFAULT_PORTS = {
    'smtp': {'ssl': 465, 'starttls': 587, 'none': 25},
    'pop': {'ssl': 995, 'starttls': 110, 'none': 110},
    'imap': {'ssl': 993, 'starttls': 143, 'none': 143},
}
MAIL_TEST_SECURITY_LABELS = {
    'ssl': 'SSL/TLS',
    'starttls': 'STARTTLS',
    'none': 'Không mã hóa',
}


class MailTestFailure(Exception):
    """Lỗi có stage rõ ràng để frontend hiển thị đúng bước thất bại."""

    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


def _mail_test_text(value) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode('utf-8', errors='replace')
    if isinstance(value, BaseException):
        args = getattr(value, 'args', ())
        if args:
            return ' '.join(_mail_test_text(arg) for arg in args)
        return str(value)
    return str(value or '')


def _mail_test_short(value, limit: int = 220) -> str:
    text = _mail_test_text(value).replace('\r', ' ').replace('\n', ' ').strip()
    if len(text) > limit:
        return text[:limit] + '…'
    return text


def _mail_test_redact(value, password: str):
    """Ẩn password trong message/details/logs nếu server echo lại."""
    if isinstance(value, str):
        return value.replace(password, '***')
    if isinstance(value, list):
        return [_mail_test_redact(item, password) for item in value]
    if isinstance(value, dict):
        return {key: _mail_test_redact(item, password) for key, item in value.items()}
    return value


def _mail_test_clean_header(value) -> str:
    """Chặn header injection qua CR/LF trong From/To/Subject."""
    return re.sub(r'[\r\n]+', ' ', str(value or '')).strip()


def _mail_test_clean_server(value) -> str:
    server = str(value or '').strip()
    server = re.sub(r'^[a-z][a-z0-9+.-]*://', '', server, flags=re.IGNORECASE)
    server = server.split('/')[0].strip()
    if server.startswith('[') and ']' in server:
        server = server[1:server.index(']')]
    elif server.count(':') == 1:
        host, maybe_port = server.rsplit(':', 1)
        if maybe_port.isdigit():
            server = host
    return server.strip()


def _mail_test_tls_context():
    return ssl.create_default_context()


def _mail_test_socket_error(exc, server: str, port: int) -> str:
    if isinstance(exc, socket.gaierror):
        return f'Không phân giải được server "{server}". Kiểm tra lại server name.'
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return f'Quá thời gian kết nối tới {server}:{port} sau {MAIL_TEST_TIMEOUT}s.'
    if isinstance(exc, ConnectionRefusedError):
        return f'Server từ chối kết nối tại {server}:{port} (port có thể đóng hoặc sai).'
    return f'Không kết nối được tới {server}:{port}: {_mail_test_text(exc)}'


def _mail_test_tls_error(exc, security: str) -> str:
    if isinstance(exc, ssl.SSLCertVerificationError):
        reason = getattr(exc, 'verify_message', '') or _mail_test_text(exc)
        return f'Chứng chỉ TLS không hợp lệ: {reason}'
    label = MAIL_TEST_SECURITY_LABELS.get(security, 'TLS')
    return f'Lỗi {label}: {_mail_test_text(exc)}'


def _mail_test_log(details: dict, step: str, status: str, message: str,
                   started: Optional[float] = None) -> None:
    """Ghi một bước xử lý vào nhật ký chi tiết của từng giao thức."""
    if not isinstance(details, dict):
        return
    logs = details.get('logs')
    if not isinstance(logs, list):
        logs = []
        details['logs'] = logs
    entry = {
        'step': step,
        'status': status if status in ('ok', 'fail', 'warn', 'info') else 'info',
        'message': _mail_test_short(message, 500),
    }
    if started:
        entry['duration_ms'] = max(0, int((time.perf_counter() - started) * 1000))
    logs.append(entry)


def _mail_test_ok(message: str, details: dict) -> dict:
    _mail_test_log(details, 'done', 'ok', message)
    return {'ok': True, 'stage': 'done', 'message': message, 'details': details}


def _mail_test_fail(stage: str, message: str, details: dict) -> dict:
    _mail_test_log(details, stage, 'fail', message)
    return {'ok': False, 'stage': stage, 'message': message, 'details': details}


def _mail_test_smtp_auth_error(exc) -> str:
    code = getattr(exc, 'smtp_code', '')
    text = _mail_test_text(getattr(exc, 'smtp_error', exc))
    prefix = f'Đăng nhập SMTP thất bại ({code})' if code else 'Đăng nhập SMTP thất bại'
    return f'{prefix}: {text}'


def _mail_test_smtp(server: str, port: int, security: str, username: str,
                    password: str, send_mail: bool, to_addr: str) -> dict:
    details = {
        'port': port,
        'security': security,
        'from': username,
        'send_mail': bool(send_mail),
        'logs': [],
    }
    stage = 'connect'
    step_started = time.perf_counter()
    client = None
    _mail_test_log(
        details, 'start', 'info',
        f'Bắt đầu SMTP tới {server}:{port} · '
        f'{MAIL_TEST_SECURITY_LABELS.get(security, security)}.',
        0,
    )
    try:
        context = _mail_test_tls_context() if security in ('ssl', 'starttls') else None
        if security == 'ssl':
            step_started = time.perf_counter()
            client = smtplib.SMTP_SSL(server, port, timeout=MAIL_TEST_TIMEOUT, context=context)
            details['tls'] = 'SSL/TLS'
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP và hoàn tất SSL/TLS tới {server}:{port}.',
                step_started,
            )
            _mail_test_log(details, 'tls', 'ok', 'SSL/TLS handshake thành công.', step_started)
        else:
            step_started = time.perf_counter()
            client = smtplib.SMTP(server, port, timeout=MAIL_TEST_TIMEOUT)
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP tới {server}:{port}.',
                step_started,
            )

        stage = 'greeting'
        step_started = time.perf_counter()
        try:
            _code, banner = client.ehlo()
            details['banner'] = _mail_test_short(banner)
            _mail_test_log(
                details, 'greeting', 'ok',
                f'EHLO OK: {details["banner"]}',
                step_started,
            )
        except smtplib.SMTPException as exc:
            # Một số server không trả EHLO đẹp, vẫn có thể login bình thường.
            _mail_test_log(
                details, 'greeting', 'warn',
                f'EHLO thất bại, tiếp tục thử đăng nhập: {_mail_test_text(exc)}',
                step_started,
            )

        if security == 'starttls':
            stage = 'tls'
            step_started = time.perf_counter()
            if not client.has_extn('starttls'):
                raise MailTestFailure(
                    'tls',
                    'Server không hỗ trợ STARTTLS trên port này. Hãy thử SSL/TLS hoặc đổi port.',
                )
            _mail_test_log(
                details, 'tls', 'info',
                'Server hỗ trợ STARTTLS, bắt đầu nâng cấp kết nối TLS.',
                0,
            )
            client.starttls(context=context)
            details['tls'] = 'STARTTLS'
            _code, banner = client.ehlo()
            details['banner'] = _mail_test_short(banner)
            _mail_test_log(
                details, 'tls', 'ok',
                'STARTTLS handshake thành công, đã gửi lại EHLO.',
                step_started,
            )
        elif security == 'none':
            details['tls'] = 'Không mã hóa'
            _mail_test_log(
                details, 'tls', 'info',
                'Không dùng TLS theo cấu hình.',
                0,
            )

        stage = 'auth'
        step_started = time.perf_counter()
        client.login(username, password)
        details['auth'] = 'OK'
        _mail_test_log(
            details, 'auth', 'ok',
            f'Đăng nhập thành công với username "{username}".',
            step_started,
        )

        if send_mail:
            stage = 'send'
            step_started = time.perf_counter()
            from_addr = _mail_test_clean_header(username)
            recipient = _mail_test_clean_header(to_addr) or from_addr
            message_id = make_msgid()
            _mail_test_log(
                details, 'send', 'info',
                f'Chuẩn bị gửi email tới {recipient}.',
                0,
            )
            msg = EmailMessage()
            msg['Subject'] = _mail_test_clean_header('send email for check SMTP/POP/IMAP')
            msg['From'] = from_addr
            msg['To'] = recipient
            msg['Date'] = formatdate(localtime=True)
            msg['Message-ID'] = message_id
            msg.set_content(
                'send email for check SMTP/POP/IMAP\n\n'
                f'Server: {server}:{port}\n'
                f'Security: {MAIL_TEST_SECURITY_LABELS.get(security, security)}\n'
                f'Username: {username}\n'
                f'Time: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}\n'
            )
            client.send_message(msg, from_addr=from_addr, to_addrs=[recipient])
            details['sent_to'] = recipient
            details['message_id'] = message_id
            _mail_test_log(
                details, 'send', 'ok',
                f'Đã gửi email tới {recipient} · Message-ID: {message_id}',
                step_started,
            )
            message = f'SMTP OK — đã gửi email test tới {recipient}.'
        else:
            _mail_test_log(
                details, 'send', 'info',
                'Bỏ qua gửi email SMTP theo cấu hình.',
                0,
            )
            message = 'SMTP OK — kết nối và đăng nhập thành công (không gửi email test).'

        stage = 'done'
        return _mail_test_ok(message, details)
    except MailTestFailure as exc:
        return _mail_test_fail(exc.stage, exc.message, details)
    except smtplib.SMTPAuthenticationError as exc:
        return _mail_test_fail('auth', _mail_test_smtp_auth_error(exc), details)
    except smtplib.SMTPSenderRefused as exc:
        return _mail_test_fail(
            'send',
            f'Server từ chối địa chỉ gửi "{exc.sender}": {_mail_test_text(exc.smtp_error)}',
            details,
        )
    except smtplib.SMTPRecipientsRefused as exc:
        recipients = ', '.join(exc.recipients.keys()) if isinstance(exc.recipients, dict) else _mail_test_text(exc.recipients)
        return _mail_test_fail('send', f'Server từ chối người nhận ({recipients}).', details)
    except smtplib.SMTPDataError as exc:
        return _mail_test_fail(
            'send',
            f'Server từ chối nội dung mail ({exc.smtp_code}): {_mail_test_text(exc.smtp_error)}',
            details,
        )
    except smtplib.SMTPResponseException as exc:
        return _mail_test_fail(
            stage,
            f'SMTP trả về lỗi {exc.smtp_code}: {_mail_test_text(exc.smtp_error)}',
            details,
        )
    except smtplib.SMTPException as exc:
        return _mail_test_fail(stage, f'Lỗi SMTP: {_mail_test_text(exc)}', details)
    except ssl.SSLError as exc:
        return _mail_test_fail('tls', _mail_test_tls_error(exc, security), details)
    except (socket.timeout, TimeoutError) as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except socket.gaierror as exc:
        return _mail_test_fail('connect', _mail_test_socket_error(exc, server, port), details)
    except OSError as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except Exception as exc:
        return _mail_test_fail(stage, f'Lỗi SMTP: {type(exc).__name__}: {_mail_test_text(exc)}', details)
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:
                try:
                    client.close()
                except Exception:
                    pass


def _mail_test_pop(server: str, port: int, security: str,
                   username: str, password: str) -> dict:
    details = {'port': port, 'security': security, 'logs': []}
    stage = 'connect'
    step_started = time.perf_counter()
    connection = None
    _mail_test_log(
        details, 'start', 'info',
        f'Bắt đầu POP3 tới {server}:{port} · '
        f'{MAIL_TEST_SECURITY_LABELS.get(security, security)}.',
        0,
    )
    try:
        context = _mail_test_tls_context() if security in ('ssl', 'starttls') else None
        if security == 'ssl':
            step_started = time.perf_counter()
            connection = poplib.POP3_SSL(server, port, timeout=MAIL_TEST_TIMEOUT, context=context)
            details['tls'] = 'SSL/TLS'
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP và hoàn tất SSL/TLS tới {server}:{port}.',
                step_started,
            )
            _mail_test_log(details, 'tls', 'ok', 'SSL/TLS handshake thành công.', step_started)
        else:
            step_started = time.perf_counter()
            connection = poplib.POP3(server, port, timeout=MAIL_TEST_TIMEOUT)
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP tới {server}:{port}.',
                step_started,
            )

        stage = 'greeting'
        step_started = time.perf_counter()
        banner = connection.getwelcome()
        details['banner'] = _mail_test_short(banner)
        _mail_test_log(
            details, 'greeting', 'ok',
            f'Banner: {details["banner"]}',
            step_started,
        )

        if security == 'starttls':
            stage = 'tls'
            step_started = time.perf_counter()
            _mail_test_log(
                details, 'tls', 'info',
                'Kiểm tra CAPA và bắt đầu nâng cấp STARTTLS.',
                0,
            )
            connection.stls(context=context)
            details['tls'] = 'STARTTLS'
            _mail_test_log(
                details, 'tls', 'ok',
                'STARTTLS handshake thành công.',
                step_started,
            )
        elif security == 'none':
            details['tls'] = 'Không mã hóa'
            _mail_test_log(
                details, 'tls', 'info',
                'Không dùng TLS theo cấu hình.',
                0,
            )

        stage = 'auth'
        step_started = time.perf_counter()
        connection.user(username)
        connection.pass_(password)
        details['auth'] = 'OK'
        _mail_test_log(
            details, 'auth', 'ok',
            f'Đăng nhập thành công với username "{username}".',
            step_started,
        )

        stage = 'mailbox'
        step_started = time.perf_counter()
        count, size = connection.stat()
        details['messages'] = int(count)
        details['size_bytes'] = int(size)
        _mail_test_log(
            details, 'mailbox', 'ok',
            f'STAT OK: {int(count)} thư · {int(size)} bytes.',
            step_started,
        )
        stage = 'done'
        return _mail_test_ok(
            f'POP3 OK — đăng nhập thành công, hộp thư có {int(count)} thư.',
            details,
        )
    except MailTestFailure as exc:
        return _mail_test_fail(exc.stage, exc.message, details)
    except poplib.error_proto as exc:
        message = _mail_test_text(exc)
        upper = message.upper()
        if stage == 'auth' or '-ERR [AUTH]' in upper or 'AUTHENTICATION' in upper or 'AUTH ' in upper:
            return _mail_test_fail('auth', f'Đăng nhập POP3 thất bại: {message}', details)
        return _mail_test_fail(stage, f'POP3 trả về lỗi: {message}', details)
    except ssl.SSLError as exc:
        return _mail_test_fail('tls', _mail_test_tls_error(exc, security), details)
    except (socket.timeout, TimeoutError) as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except socket.gaierror as exc:
        return _mail_test_fail('connect', _mail_test_socket_error(exc, server, port), details)
    except OSError as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except Exception as exc:
        return _mail_test_fail(stage, f'Lỗi POP3: {type(exc).__name__}: {_mail_test_text(exc)}', details)
    finally:
        if connection is not None:
            try:
                connection.quit()
            except Exception:
                try:
                    connection.close()
                except Exception:
                    pass


def _mail_test_imap(server: str, port: int, security: str,
                    username: str, password: str) -> dict:
    details = {'port': port, 'security': security, 'logs': []}
    stage = 'connect'
    step_started = time.perf_counter()
    connection = None
    _mail_test_log(
        details, 'start', 'info',
        f'Bắt đầu IMAP tới {server}:{port} · '
        f'{MAIL_TEST_SECURITY_LABELS.get(security, security)}.',
        0,
    )
    try:
        context = _mail_test_tls_context() if security in ('ssl', 'starttls') else None
        if security == 'ssl':
            step_started = time.perf_counter()
            connection = imaplib.IMAP4_SSL(
                server, port, ssl_context=context, timeout=MAIL_TEST_TIMEOUT)
            details['tls'] = 'SSL/TLS'
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP và hoàn tất SSL/TLS tới {server}:{port}.',
                step_started,
            )
            _mail_test_log(details, 'tls', 'ok', 'SSL/TLS handshake thành công.', step_started)
        else:
            step_started = time.perf_counter()
            connection = imaplib.IMAP4(server, port, timeout=MAIL_TEST_TIMEOUT)
            _mail_test_log(
                details, 'connect', 'ok',
                f'Đã kết nối TCP tới {server}:{port}.',
                step_started,
            )

        stage = 'greeting'
        step_started = time.perf_counter()
        welcome = getattr(connection, 'welcome', '')
        details['banner'] = _mail_test_short(welcome)
        _mail_test_log(
            details, 'greeting', 'ok',
            f'Banner: {details["banner"]}' if details['banner'] else 'Đã nhận greeting từ server.',
            step_started,
        )

        if security == 'starttls':
            stage = 'tls'
            step_started = time.perf_counter()
            _mail_test_log(
                details, 'tls', 'info',
                'Bắt đầu nâng cấp STARTTLS.',
                0,
            )
            connection.starttls(ssl_context=context)
            details['tls'] = 'STARTTLS'
            _mail_test_log(
                details, 'tls', 'ok',
                'STARTTLS handshake thành công.',
                step_started,
            )
        elif security == 'none':
            details['tls'] = 'Không mã hóa'
            _mail_test_log(
                details, 'tls', 'info',
                'Không dùng TLS theo cấu hình.',
                0,
            )

        stage = 'auth'
        step_started = time.perf_counter()
        connection.login(username, password)
        details['auth'] = 'OK'
        _mail_test_log(
            details, 'auth', 'ok',
            f'Đăng nhập thành công với username "{username}".',
            step_started,
        )
        details['mailbox'] = 'INBOX'

        stage = 'mailbox'
        step_started = time.perf_counter()
        try:
            _mail_test_log(
                details, 'mailbox', 'info',
                'Đọc INBOX ở chế độ chỉ đọc (EXAMINE).',
                0,
            )
            status, data = connection.select('INBOX', readonly=True)
            if status == 'OK' and data:
                match = re.search(r'(\d+)\s*$', _mail_test_text(data[0]).strip())
                if match:
                    details['messages'] = int(match.group(1))
                    _mail_test_log(
                        details, 'mailbox', 'ok',
                        f'EXAMINE INBOX OK: {details["messages"]} thư.',
                        step_started,
                    )
                else:
                    _mail_test_log(
                        details, 'mailbox', 'warn',
                        f'EXAMINE INBOX trả về dữ liệu không có số thư: {_mail_test_text(data[0])}',
                        step_started,
                    )
            else:
                _mail_test_log(
                    details, 'mailbox', 'warn',
                    f'EXAMINE INBOX không thành công (status={status}).',
                    step_started,
                )
        except imaplib.IMAP4.error as exc:
            # Login đã OK; lỗi INBOX chỉ là thông tin phụ, không đánh fail cả test.
            details['mailbox_error'] = _mail_test_text(exc)
            _mail_test_log(
                details, 'mailbox', 'warn',
                f'Không đọc được INBOX: {details["mailbox_error"]}',
                step_started,
            )

        stage = 'done'
        count = details.get('messages')
        if count is None:
            message = 'IMAP OK — đăng nhập thành công.'
        else:
            message = f'IMAP OK — đăng nhập thành công, INBOX có {count} thư.'
        return _mail_test_ok(message, details)
    except MailTestFailure as exc:
        return _mail_test_fail(exc.stage, exc.message, details)
    except imaplib.IMAP4.error as exc:
        message = _mail_test_text(exc)
        if stage == 'auth':
            return _mail_test_fail('auth', f'Đăng nhập IMAP thất bại: {message}', details)
        return _mail_test_fail(stage, f'IMAP trả về lỗi: {message}', details)
    except ssl.SSLError as exc:
        return _mail_test_fail('tls', _mail_test_tls_error(exc, security), details)
    except (socket.timeout, TimeoutError) as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except socket.gaierror as exc:
        return _mail_test_fail('connect', _mail_test_socket_error(exc, server, port), details)
    except OSError as exc:
        return _mail_test_fail(stage, _mail_test_socket_error(exc, server, port), details)
    except Exception as exc:
        return _mail_test_fail(stage, f'Lỗi IMAP: {type(exc).__name__}: {_mail_test_text(exc)}', details)
    finally:
        if connection is not None:
            try:
                connection.logout()
            except Exception:
                try:
                    connection.shutdown()
                except Exception:
                    pass


def _mail_test_parse_protocol_config(protocol: str, raw_config) -> Optional[dict]:
    if isinstance(raw_config, bool):
        raw_config = {'enabled': raw_config}
    if not isinstance(raw_config, dict) or not raw_config.get('enabled'):
        return None

    aliases = {
        'ssl': 'ssl', 'ssl/tls': 'ssl', 'implicit': 'ssl',
        'tls': 'starttls', 'starttls': 'starttls', 'start_tls': 'starttls',
        'none': 'none', 'plain': 'none', 'no': 'none',
    }
    security = str(raw_config.get('security') or 'ssl').strip().lower()
    security = aliases.get(security)
    if security not in MAIL_TEST_DEFAULT_PORTS[protocol]:
        raise ValueError(
            f'Bảo mật của {protocol.upper()} không hợp lệ. '
            'Chọn SSL/TLS, STARTTLS hoặc Không mã hóa.'
        )

    raw_port = raw_config.get('port')
    if raw_port in (None, ''):
        port = MAIL_TEST_DEFAULT_PORTS[protocol][security]
    else:
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            raise ValueError(f'Port của {protocol.upper()} phải là số từ 1 đến 65535.')
        if not 1 <= port <= 65535:
            raise ValueError(f'Port của {protocol.upper()} phải nằm trong khoảng 1–65535.')

    return {'port': port, 'security': security}


def _mail_test_protocol(protocol: str, server: str, username: str, password: str,
                        config: dict, smtp_send: bool, smtp_to: str) -> dict:
    started = time.perf_counter()
    try:
        if protocol == 'smtp':
            result = _mail_test_smtp(
                server, config['port'], config['security'],
                username, password, smtp_send, smtp_to)
        elif protocol == 'pop':
            result = _mail_test_pop(
                server, config['port'], config['security'], username, password)
        else:
            result = _mail_test_imap(
                server, config['port'], config['security'], username, password)
    except Exception as exc:
        result = _mail_test_fail(
            'error',
            f'Lỗi {protocol.upper()}: {type(exc).__name__}: {_mail_test_text(exc)}',
            {'port': config['port'], 'security': config['security']},
        )

    result['protocol'] = protocol
    result['server'] = server
    result['port'] = config['port']
    result['security'] = config['security']
    result['duration_ms'] = max(0, int((time.perf_counter() - started) * 1000))

    # Không trả password về client nếu server echo lại trong lỗi.
    # Chỉ redact password đủ dài để tránh thay nhầm ký tự trong tên/địa chỉ ngắn.
    if len(password) >= 4:
        result['message'] = str(result.get('message') or '').replace(password, '***')
        details = result.get('details')
        if isinstance(details, dict):
            result['details'] = _mail_test_redact(details, password)
    return result


@app.route('/api/mail-test', methods=['POST'])
def api_mail_test():
    """Test đồng thời SMTP/POP3/IMAP: kết nối, TLS, đăng nhập và gửi mail SMTP."""
    try:
        data = request.get_json(silent=True) or {}
        server = _mail_test_clean_server(data.get('server'))
        username = _mail_test_clean_header(data.get('username'))
        password = str(data.get('password') or '')

        if not server:
            return jsonify({'error': 'Server name là bắt buộc.'}), 400
        if not username:
            return jsonify({'error': 'Username là bắt buộc.'}), 400
        if not password:
            return jsonify({'error': 'Password là bắt buộc.'}), 400

        raw_protocols = data.get('protocols')
        if not isinstance(raw_protocols, dict):
            return jsonify({'error': 'Thiếu cấu hình protocols.'}), 400

        tasks = []
        for protocol in ('smtp', 'pop', 'imap'):
            config = _mail_test_parse_protocol_config(protocol, raw_protocols.get(protocol))
            if config:
                tasks.append((protocol, config))
        if not tasks:
            return jsonify({'error': 'Chọn ít nhất một giao thức để test (SMTP, POP hoặc IMAP).'}), 400

        smtp_options = data.get('smtp') if isinstance(data.get('smtp'), dict) else {}
        smtp_send = bool(smtp_options.get('send', True))
        smtp_to = _mail_test_clean_header(smtp_options.get('to')) or username

        results = []
        finished = set()
        request_started = time.perf_counter()
        pool = ThreadPoolExecutor(max_workers=len(tasks))
        try:
            future_map = {
                pool.submit(
                    _mail_test_protocol,
                    protocol, server, username, password, config,
                    smtp_send if protocol == 'smtp' else False,
                    smtp_to if protocol == 'smtp' else '',
                ): protocol
                for protocol, config in tasks
            }
            try:
                for future in as_completed(future_map, timeout=MAIL_TEST_TOTAL_TIMEOUT):
                    finished.add(future_map[future])
                    results.append(future.result())
            except TimeoutError:
                # Hết ngân sách tổng: giao thức còn kẹt được báo timeout
                # từng phần bên dưới thay vì chờ thêm.
                pass
            for protocol, config in tasks:
                if protocol in finished:
                    continue
                details = {'port': config['port'], 'security': config['security'], 'logs': []}
                _mail_test_log(
                    details, 'error', 'fail',
                    f'Quá thời gian test {protocol.upper()} sau {MAIL_TEST_TOTAL_TIMEOUT}s.',
                    request_started,
                )
                results.append({
                    'ok': False,
                    'stage': 'error',
                    'message': (
                        f'Quá thời gian test {protocol.upper()} '
                        f'sau {MAIL_TEST_TOTAL_TIMEOUT}s. '
                        'Server phản hồi quá chậm hoặc không phản hồi.'
                    ),
                    'details': details,
                    'protocol': protocol,
                    'server': server,
                    'port': config['port'],
                    'security': config['security'],
                    'duration_ms': max(0, int((time.perf_counter() - request_started) * 1000)),
                })
        finally:
            # Không chờ task còn kẹt trong socket timeout (tối đa thêm
            # MAIL_TEST_TIMEOUT): trả response ngay, thread nền tự kết thúc.
            pool.shutdown(wait=False, cancel_futures=True)

        order = {'smtp': 0, 'pop': 1, 'imap': 2}
        results.sort(key=lambda item: order.get(item.get('protocol'), 9))
        ok_count = sum(1 for item in results if item.get('ok'))
        return jsonify({
            'server': server,
            'username': username,
            'ok_count': ok_count,
            'total': len(results),
            'results': results,
            'timestamp': datetime.now(timezone.utc).isoformat(),
        }), 200
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except Exception as exc:
        logger.exception('Exception in /api/mail-test')
        return jsonify({'error': f'Lỗi test mail: {type(exc).__name__}: {exc}'}), 500


def _friendly_ssl_error(exc) -> str:
    """E6: map exception thô (vd '_ssl.c:983...', '[Errno 104]...') sang thông
    báo thân thiện, không lộ chi tiết nội bộ / tên file C / errno."""
    if isinstance(exc, socket.gaierror):
        return 'Không phân giải được domain (domain không tồn tại hoặc DNS lỗi)'
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return 'Quá thời gian kết nối (timeout) — server không phản hồi kịp'
    if isinstance(exc, ConnectionRefusedError):
        return 'Kết nối bị từ chối (port 443 không mở)'
    if isinstance(exc, ConnectionResetError):
        return 'Kết nối bị đặt lại bởi server (connection reset)'
    if isinstance(exc, ssl.SSLError):
        return 'Lỗi bắt tay TLS (handshake) — server không hoàn tất SSL'
    if isinstance(exc, OSError):
        return 'Không kết nối được tới server (lỗi mạng)'
    return 'Không kiểm tra được SSL (lỗi kết nối)'


def _doh_nxdomain(domain: str):
    """DoH cross-check (dns.google/resolve, type A): True = NXDOMAIN chắc
    chắn (Status 3), False = có Answer, None = không kết luận được
    (lỗi mạng/HTTP/NODATA). Dùng khi DNS máy local trả IP wildcard
    (198.18.68.x) cho cả tên không tồn tại — lúc đó getaddrinfo luôn
    "thành công" nên _pre_resolve_host không phát hiện được (L6, 01/12).
    Chỉ kết quả True mới được dùng để kết luận; mọi trường hợp còn lại
    fail-open về kết quả resolve local."""
    try:
        resp = _DOH_HTTP.get(
            "https://dns.google/resolve",
            params={'name': _host_to_ascii(domain), 'type': 'A'}, timeout=3)
        if resp.status_code != 200:
            return None
        j = resp.json() or {}
        if j.get('Status') == 3:
            return True
        if j.get('Status') == 0 and j.get('Answer'):
            return False
        return None
    except Exception:
        return None


def _pre_resolve_host(domain: str, port: int = 443, timeout: float = 5.0):
    """E5: pre-resolve DNS trước khi connect. Trả (True, None) nếu resolve
    được, (False, message) nếu gaierror/timeout. Tách riêng bước resolve để
    'domain không tồn tại' không bị báo nhầm thành 'Connection timed out'
    khi create_connection stall tới hết timeout."""
    def _do_resolve():
        return socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    # Không dùng `with ThreadPoolExecutor(...)`: khi getaddrinfo treo,
    # fut.result(timeout) hết hạn nhưng __exit__ gọi shutdown(wait=True)
    # và kẹt luôn thread request tới khi getaddrinfo tự trả về.
    # shutdown(wait=False) trả quyền điều khiển ngay; thread treo chạy nền
    # rồi tự kết thúc, không chặn request.
    pool = ThreadPoolExecutor(max_workers=1)
    fut = pool.submit(_do_resolve)
    try:
        fut.result(timeout=timeout)
        # L6 (01/12): DNS máy ảo trả IP wildcard cho cả tên không tồn tại
        # nên getaddrinfo thành công không chứng minh domain tồn tại —
        # đối chiếu DoH; chỉ NXDOMAIN chắc chắn mới kết luận không tồn tại.
        if _doh_nxdomain(domain):
            return False, 'Domain not found'
        return True, None
    except socket.gaierror:
        return False, 'Domain not found'
    except Exception:
        return False, 'Không phân giải được domain (DNS timeout hoặc lỗi DNS)'
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _check_ssl_port(domain: str, port: int) -> dict:
    """Kiểm tra nhanh certificate trên một port (không lấy chain/full details)."""
    summary = {
        'port': port,
        'ok': False,
        'valid': False,
        'days_remaining': None,
        'valid_to': None,
        'issuer': None,
        'subject': None,
        'matched': False,
        'error': None,
        'error_code': None,
    }
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        # 07/12/2026: cổng không phải 443 (465/993/995/...) mà bị lọc
        # (filtered, không RST) thì trước đây tốn trọn 3s mỗi cổng;
        # 1,5s là đủ để cổng mở trả lời, cổng 443 giữ 3s.
        _port_timeout = 3 if port == 443 else 1.5
        with socket.create_connection((domain, port), timeout=_port_timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
        if not cert_der:
            summary['error'] = 'Không lấy được certificate'
            return summary
        certificate = x509.load_der_x509_certificate(cert_der, default_backend())
        valid_from, valid_to = _cert_validity(certificate)
        now_utc = datetime.now(timezone.utc)
        issuer_cn = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        issuer_org = certificate.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        subject_cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        subject_org = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        san_names = []
        try:
            san_ext = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            san_names = list(san_ext.value.get_values_for_type(x509.DNSName))
        except x509.ExtensionNotFound:
            san_names = []
        candidate_names = san_names or ([subject_cn[0].value] if subject_cn else [])
        matched = any(
            (name or '').strip().lower() == domain.strip().lower() or
            ((name or '').strip().lower().startswith('*.') and domain.strip().lower().endswith((name or '').strip().lower()[1:]))
            for name in candidate_names
        )
        summary.update({
            'ok': True,
            'valid': valid_from <= now_utc <= valid_to,
            'days_remaining': (valid_to - now_utc).days,
            'valid_to': valid_to.isoformat(),
            'issuer': issuer_cn[0].value if issuer_cn else (issuer_org[0].value if issuer_org else 'Unknown'),
            'subject': subject_cn[0].value if subject_cn else (subject_org[0].value if subject_org else domain),
            'matched': matched,
        })
    except socket.timeout:
        summary['error'] = 'Timeout'
        summary['error_code'] = 'timeout'
    except ConnectionRefusedError:
        summary['error'] = 'Connection refused'
        summary['error_code'] = 'refused'
    except Exception as exc:
        # E11: port không phục vụ SSL (vd đóng port / không TLS) thì ghi rõ
        # 'no_ssl' để frontend hiện 'Không phục vụ SSL' thay vì 'Fail/Timeout'.
        summary['error'] = _friendly_ssl_error(exc)
        summary['error_code'] = 'no_ssl'
    return summary


@app.route('/api/check-ssl', methods=['POST'])
def api_check_ssl():
    """Check SSL certificate for a domain"""
    try:
        data = request.get_json(silent=True) or {}
        try:
            domain = _validate_domain_format(data.get('domain', ''))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        # E5: pre-resolve DNS trước khi connect — domain không tồn tại thì
        # báo 'Domain not found' ngay thay vì stall 7s rồi 'Connection timed out'.
        _dns_ok, _dns_err = _pre_resolve_host(domain, 443)
        if not _dns_ok:
            return jsonify({
                "domain": domain, "requested_domain": domain, "valid": False,
                "issuer": None, "issuer_org": None, "subject": None,
                "subject_alt_names": [], "presented_names": [], "matched_name": None,
                "valid_from": None, "valid_to": None, "days_remaining": None,
                "serial_number": None, "signature_algorithm": None, "version": None,
                "redirect_detected": False, "redirect_chain": [], "final_url": None,
                "final_host": None, "error": _dns_err,
                "port_checks": [
                    {"port": port, "ok": False, "valid": False, "days_remaining": None,
                     "valid_to": None, "issuer": None, "subject": None, "matched": False,
                     "error": _dns_err, "error_code": "dns"}
                    for port in [443, 465, 993, 995, 1000, 2083, 2096]
                ],
            }), 200
        
        result = {
            "domain": domain,
            "requested_domain": domain,
            "valid": False,
            "issuer": None,
            "issuer_org": None,
            "subject": None,
            "subject_alt_names": [],
            "presented_names": [],
            "matched_name": None,
            "valid_from": None,
            "valid_to": None,
            "days_remaining": None,
            "serial_number": None,
            "signature_algorithm": None,
            "version": None,
            "redirect_detected": False,
            "redirect_chain": [],
            "final_url": None,
            "final_host": None,
            "error": None
        }

        # Chạy 7 port check SONG SONG với main fetch (chúng độc lập nhau) để
        # tổng thời gian giảm: trước đây port check chạy nối tiếp sau main
        # fetch nên cộng thêm ~3s. Pool được gom kết quả ở cuối hàm, kể cả
        # khi main fetch lỗi sớm — port check không bị bỏ sót hay treo.
        ssl_ports = [443, 465, 993, 995, 1000, 2083, 2096]
        _port_pool = ThreadPoolExecutor(max_workers=len(ssl_ports))
        _port_futures = {
            _port_pool.submit(_check_ssl_port, domain, port): port
            for port in ssl_ports
        }

        try:
            def _collect_redirect_info(host: str) -> dict:
                urls = [f"https://{host}", f"http://{host}"]
                for url in urls:
                    try:
                        # 07/12/2026: stream=True + close() ngay sau khi
                        # đọc header — chỉ cần redirect chain + final URL
                        # (đều nằm ở header), không cần tải body trang chủ
                        # (vd google.com ~200KB qua proxy mất thêm ~2s).
                        resp = requests.get(
                            url,
                            timeout=5,
                            allow_redirects=True,
                            verify=False,
                            stream=True,
                            headers={"User-Agent": "SSLTool/1.0"}
                        )
                        chain = []
                        for r in resp.history:
                            if r.url and (not chain or chain[-1] != r.url):
                                chain.append(r.url)
                        if resp.url and (not chain or chain[-1] != resp.url):
                            chain.append(resp.url)

                        final_url = chain[-1] if chain else resp.url or url
                        final_host = (urlparse(final_url).hostname or '').lower() if final_url else None
                        resp.close()

                        return {
                            "redirect_chain": chain,
                            "final_url": final_url,
                            "final_host": final_host,
                        }
                    except Exception:
                        continue
                return {
                    "redirect_chain": [],
                    "final_url": None,
                    "final_host": None,
                }

            # 07/12/2026: chạy redirect info SONG SONG với TLS fetch (GET
            # qua proxy mất ~2,3s) — lấy kết quả ở cuối hàm.
            _redirect_fut = executor.submit(_collect_redirect_info, domain)

            # Use multiple TLS context profiles to support both modern and legacy endpoints.
            def _build_tls_contexts() -> List[tuple]:
                contexts: List[tuple] = []

                modern_ctx = ssl.create_default_context()
                modern_ctx.check_hostname = False
                modern_ctx.verify_mode = ssl.CERT_NONE
                contexts.append((modern_ctx, "modern"))

                legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                legacy_ctx.check_hostname = False
                legacy_ctx.verify_mode = ssl.CERT_NONE
                try:
                    legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1
                except Exception:
                    pass
                try:
                    legacy_ctx.set_ciphers('DEFAULT:@SECLEVEL=1')
                except Exception:
                    pass
                if hasattr(ssl, 'OP_LEGACY_SERVER_CONNECT'):
                    try:
                        legacy_ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
                    except Exception:
                        pass
                contexts.append((legacy_ctx, "legacy"))

                # 07/12/2026: bỏ context "compat" (SECLEVEL=0, TLS rất cũ)
                # — legacy đã phủ TLSv1 + SECLEVEL=1; còn 2 context x 2 lần
                # thử x 5s thay vì 3 x 2 x 7s (đuôi xấu nhất 42s -> 20s).
                return contexts

            cert_der = None
            chain_der = []
            last_handshake_error = None
            tls_profile = None

            # Retry 1 lần khi socket.timeout: mỗi lần thử resolve DNS mới +
            # socket mới; chỉ khi lần thứ 2 vẫn timeout mới báo
            # 'Connection timed out' (except socket.timeout bên ngoài).
            for _tls_attempt in range(2):
                _tls_timed_out = False
                try:
                    socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
                except Exception:
                    pass
                for context, profile in _build_tls_contexts():
                    try:
                        with socket.create_connection((domain, 443), timeout=5) as sock:
                            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                                cert_der = ssock.getpeercert(binary_form=True)
                                if hasattr(ssock, 'get_unverified_chain'):
                                    try:
                                        chain_der = list(ssock.get_unverified_chain() or [])
                                    except Exception:
                                        chain_der = []
                                if not chain_der and cert_der:
                                    chain_der = [cert_der]
                                tls_profile = profile
                                break
                    except socket.timeout:
                        _tls_timed_out = True
                        break
                    except ssl.SSLError as handshake_err:
                        last_handshake_error = handshake_err
                        continue
                if cert_der or not _tls_timed_out:
                    break
                if _tls_attempt == 1:
                    raise socket.timeout('timed out')

            if not cert_der:
                if last_handshake_error:
                    raise last_handshake_error
                raise ValueError("Cannot complete TLS handshake")

            def _hostname_matches(pattern: str, host: str) -> bool:
                p = (pattern or '').strip().lower()
                h = (host or '').strip().lower()
                if not p or not h:
                    return False
                if p.startswith('*.'):
                    suffix = p[1:]
                    return h.endswith(suffix) and h.count('.') >= p.count('.')
                return h == p
            
            cert_obj = x509.load_der_x509_certificate(cert_der, default_backend())
            now_utc = datetime.now(timezone.utc)

            def _certificate_summary(certificate: x509.Certificate, index: int) -> dict:
                cert_valid_from, cert_valid_to = _cert_validity(certificate)
                cert_subject_cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                cert_subject_org = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                cert_issuer_cn = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
                cert_issuer_org = certificate.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
                cert_sans = []
                try:
                    san_ext = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                    cert_sans = list(san_ext.value.get_values_for_type(x509.DNSName))
                except x509.ExtensionNotFound:
                    pass
                return {
                    'index': index,
                    'label': 'Leaf certificate' if index == 0 else f'Chain {index}',
                    'subject': certificate.subject.rfc4514_string(),
                    'subject_common_name': cert_subject_cn[0].value if cert_subject_cn else '',
                    'subject_org': cert_subject_org[0].value if cert_subject_org else '',
                    'issuer': certificate.issuer.rfc4514_string(),
                    'issuer_common_name': cert_issuer_cn[0].value if cert_issuer_cn else '',
                    'issuer_org': cert_issuer_org[0].value if cert_issuer_org else '',
                    'subject_alt_names': cert_sans[:50],
                    'valid_from': cert_valid_from.isoformat(),
                    'valid_to': cert_valid_to.isoformat(),
                    'serial_number': format(certificate.serial_number, 'X'),
                    'signature_algorithm': certificate.signature_hash_algorithm.name if certificate.signature_hash_algorithm else None,
                    'version': certificate.version.value + 1,
                    'valid': cert_valid_from <= now_utc <= cert_valid_to,
                }

            def _fetch_ssl_chain_pems(host: str) -> list:
                try:
                    proc = subprocess.run(
                        ['openssl', 's_client', '-connect', f'{host}:443',
                         '-servername', host, '-showcerts'],
                        input=b'', stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        timeout=10,
                    )
                except (OSError, subprocess.TimeoutExpired):
                    return []
                text = proc.stdout.decode('ascii', errors='ignore')
                return re.findall(
                    r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',
                    text, re.S,
                )

            chain_cert_objects = []
            seen_chain_serials = set()
            # 07/12/2026: dùng chain_der đã lấy trong TLS fetch trước
            # (get_unverified_chain, Python 3.13+) — chỉ khi chain có
            # hơn 1 cert. chain_der = [leaf] nghĩa là get_unverified_chain
            # không có/không trả gì (vd Python 3.12 ở đây), thì chạy
            # openssl s_client như trước để đủ chain. Trước đây luôn chạy
            # subprocess openssl (~1,5-2s qua proxy) dù chain đã có sẵn.
            if len(chain_der or []) > 1:
                for _der in chain_der:
                    try:
                        chain_certificate = x509.load_der_x509_certificate(
                            _der, default_backend())
                    except Exception:
                        continue
                    if chain_certificate.serial_number in seen_chain_serials:
                        continue
                    seen_chain_serials.add(chain_certificate.serial_number)
                    chain_cert_objects.append(chain_certificate)
            if not chain_cert_objects:
                for pem in _fetch_ssl_chain_pems(domain):
                    try:
                        chain_certificate = x509.load_pem_x509_certificate(
                            pem.encode('ascii'), default_backend())
                    except Exception:
                        continue
                    if chain_certificate.serial_number in seen_chain_serials:
                        continue
                    seen_chain_serials.add(chain_certificate.serial_number)
                    chain_cert_objects.append(chain_certificate)

            if not chain_cert_objects:
                chain_cert_objects = [cert_obj]

            parsed_chain = []
            seen_parsed_serials = set()
            for chain_certificate in chain_cert_objects:
                try:
                    if chain_certificate.serial_number in seen_parsed_serials:
                        continue
                    seen_parsed_serials.add(chain_certificate.serial_number)
                    parsed_chain.append(_certificate_summary(chain_certificate, len(parsed_chain)))
                except Exception:
                    continue
            if not parsed_chain:
                parsed_chain = [_certificate_summary(cert_obj, 0)]

            valid_from, valid_to = _cert_validity(cert_obj)

            issuer_cn = cert_obj.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
            issuer_org = cert_obj.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
            subject_cn = cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            subject_org = cert_obj.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)

            san_names: List[str] = []
            try:
                san_ext = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                san_names = list(san_ext.value.get_values_for_type(x509.DNSName))
            except x509.ExtensionNotFound:
                san_names = []

            candidate_names = san_names or [subject_cn[0].value] if subject_cn else san_names
            hostname_ok = any(_hostname_matches(name, domain) for name in candidate_names)
            matched_name = next((name for name in candidate_names if _hostname_matches(name, domain)), None)

            # 07/12/2026: redirect info đã chạy song song với TLS fetch
            # từ đầu hàm — chỉ chờ kết quả ở đây (tối đa 6s).
            try:
                redirect_info = _redirect_fut.result(timeout=6)
            except Exception:
                redirect_info = {"redirect_chain": [], "final_url": None,
                                 "final_host": None}
            redirect_chain = redirect_info.get("redirect_chain", [])
            final_url = redirect_info.get("final_url")
            final_host = redirect_info.get("final_host")

            result["redirect_chain"] = redirect_chain
            result["final_url"] = final_url
            result["final_host"] = final_host
            result["redirect_detected"] = bool(redirect_chain and len(redirect_chain) > 1)

            result["issuer"] = issuer_cn[0].value if issuer_cn else (issuer_org[0].value if issuer_org else 'Unknown')
            result["issuer_org"] = issuer_org[0].value if issuer_org else ''
            result["subject"] = subject_cn[0].value if subject_cn else domain
            result["subject_org"] = subject_org[0].value if subject_org else ''
            result["subject_alt_names"] = san_names[:20]
            result["presented_names"] = candidate_names[:20]
            result["matched_name"] = matched_name
            result["valid_from"] = valid_from.isoformat()
            result["valid_to"] = valid_to.isoformat()
            result["days_remaining"] = int((valid_to - now_utc).total_seconds() // 86400)
            result["serial_number"] = format(cert_obj.serial_number, 'X')
            result["signature_algorithm"] = cert_obj.signature_hash_algorithm.name if cert_obj.signature_hash_algorithm else None
            result["version"] = cert_obj.version.value + 1
            result["certificate_chain"] = parsed_chain

            time_ok = valid_from <= now_utc <= valid_to
            result["valid"] = bool(time_ok and hostname_ok)

            if not time_ok:
                if now_utc > valid_to:
                    result["error"] = "Certificate has expired"
                else:
                    result["error"] = "Certificate is not valid yet"
            elif not hostname_ok:
                cert_names_preview = ', '.join(candidate_names[:5]) if candidate_names else '(no SAN/CN)'
                result["error"] = f"Certificate hostname mismatch (requested: {domain}; cert: {cert_names_preview})"

                if final_host and final_host != domain:
                    redirect_match = any(_hostname_matches(name, final_host) for name in candidate_names)
                    if redirect_match:
                        result["error"] = (
                            f"Certificate hostname mismatch for {domain}. "
                            f"Domain appears to redirect to {final_host}, and certificate matches redirect target."
                        )
            elif tls_profile and tls_profile != "modern":
                result["error"] = f"Connected with fallback TLS profile: {tls_profile}"

        except socket.timeout:
            result["error"] = "Connection timed out"
        except socket.gaierror:
            result["error"] = "Domain not found"
        except ConnectionRefusedError:
            result["error"] = "Connection refused (port 443)"
        except Exception:
            result["error"] = "Không kiểm tra được cổng SSL (lỗi kết nối)"

        # Gom kết quả port check đã chạy song song với main fetch ở trên.
        # future.result() chờ nốt phần còn chạy (tối đa ~3s timeout mỗi
        # port) nên main fetch lỗi sớm cũng vẫn có đủ port_checks.
        try:
            port_results = [future.result() for future in _port_futures]
            port_results.sort(key=lambda item: item['port'])
            result['port_checks'] = port_results
        except Exception:
            result['port_checks'] = []
        finally:
            _port_pool.shutdown(wait=False)

        return jsonify(result), 200

    except Exception as e:
        return _api_error(e)


@app.route('/api/check-host', methods=['POST'])
def api_check_host():
    """Check hosting information for IP or domain"""
    try:
        data = request.get_json(silent=True) or {}
        host = data.get('host', '').strip()
        
        if not host:
            return jsonify({"error": "Host is required"}), 400
        
        # Clean input
        host = host.replace('http://', '').replace('https://', '').split('/')[0].split(':')[0]
        
        result = {
            "input": host,
            "ip": None,
            "hostname": None,
            "reverse_dns": None,
            "provider": None,
            "org": None,
            "asn": None,
            "country": None,
            "city": None,
            "region": None,
            "error": None
        }
        
        # Check if input is IP or domain
        ip_pattern = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
        is_ip = ip_pattern.match(host)

        def _doh_first_answer(name: str, rtype: str) -> Optional[str]:
            """Tra cứu DNS qua DoH (dns.google) — fallback khi UDP/53 bị chặn."""
            try:
                resp = _DOH_HTTP.get(
                    "https://dns.google/resolve",
                    params={'name': _host_to_ascii(name), 'type': rtype}, timeout=3)
                if resp.status_code != 200:
                    return None
                answers = (resp.json() or {}).get('Answer') or []
                if answers:
                    return str(answers[0].get('data') or '').rstrip('.') or None
                return None
            except Exception:
                return None

        def _reverse_dns_lookup(ip_value: str) -> Optional[str]:
            # 1) dnspython UDP tới 8.8.8.8/1.1.1.1
            try:
                rev_name = dns.reversename.from_address(ip_value)
                resolver = dns.resolver.Resolver(configure=False)
                resolver.cache = None
                resolver.nameservers = ['8.8.8.8', '1.1.1.1']
                resolver.timeout = 3
                resolver.lifetime = 3
                answers = resolver.resolve(rev_name, 'PTR')
                ptr = str(answers[0]).rstrip('.') if answers else None
                if ptr:
                    return ptr
            except Exception:
                pass
            # 2) DoH (dns.google) — UDP/53 bị chặn trên máy này nên PTR hay fail
            ptr = _doh_first_answer(str(dns.reversename.from_address(ip_value)), 'PTR')
            if ptr:
                return ptr
            # 3) trường `reverse` của ip-api.com
            try:
                resp = requests.get(
                    f"http://ip-api.com/json/{ip_value}?fields=status,reverse",
                    timeout=3)
                if resp.status_code == 200:
                    data = resp.json()
                    if data.get('status') == 'success':
                        return (data.get('reverse') or '').rstrip('.') or None
            except Exception:
                pass
            return None

        try:
            if is_ip:
                result["ip"] = host
            else:
                # Get IP from domain using DNS (not local resolver)
                result["hostname"] = host
                try:
                    # Use public DNS to resolve, not local hosts file
                    # configure=False: bỏ qua đọc resolv.conf (nameservers đã set)
                    resolver = dns.resolver.Resolver(configure=False)
                    resolver.nameservers = ['8.8.8.8']  # Google DNS
                    resolver.timeout = 2
                    resolver.lifetime = 2
                    answers = resolver.resolve(host, 'A')
                    result["ip"] = str(answers[0])
                except (dns.exception.DNSException, OSError):
                    # UDP/53 có thể bị chặn — thử DoH trước khi báo lỗi
                    doh_ip = _doh_first_answer(host, 'A')
                    if doh_ip:
                        result["ip"] = doh_ip
                    else:
                        result["error"] = "Cannot resolve domain"
                        return jsonify(result), 200
            
            # Get hosting details via HTTPS endpoint.
            if result["ip"]:
                # ipwho.is timeout 3s quá chặt cho kết nối lạnh qua proxy —
                # tăng lên 8s và retry 1 lần khi timeout.
                ip_data = None
                for _attempt in range(2):
                    try:
                        resp = requests.get(
                            f"https://ipwho.is/{result['ip']}",
                            timeout=8
                        )
                        if resp.status_code == 200:
                            ip_data = resp.json()
                        break
                    except requests.exceptions.Timeout:
                        continue
                    except (requests.exceptions.RequestException, ValueError, KeyError):
                        break
                try:
                    if isinstance(ip_data, dict) and ip_data.get('success') is True:
                        conn = ip_data.get('connection', {}) or {}
                        result["provider"] = conn.get('isp', '')
                        result["org"] = conn.get('org', '')
                        result["asn"] = conn.get('asn', '')
                        result["country"] = ip_data.get('country', '')
                        result["city"] = ip_data.get('city', '')
                        result["region"] = ip_data.get('region', '')
                except (ValueError, KeyError):
                    pass
                # PTR/reverse DNS: chạy độc lập với ipwho.is để hostname
                # vẫn có khi ipwho.is lỗi.
                reverse = _reverse_dns_lookup(result["ip"])
                result["reverse_dns"] = reverse
                if reverse:
                    # hostname thống nhất = PTR đầy đủ khi có
                    result["hostname"] = reverse
                elif is_ip:
                    result["hostname"] = None
                # nhập domain mà không có PTR thì hostname giữ nguyên domain
                    
        except Exception:
            result["error"] = "Không kiểm tra được host (lỗi nội bộ)"

        return jsonify(result), 200
        
    except Exception as e:
        return _api_error(e)


# ============================================================
#  FREE SSL  –  Let's Encrypt ACME (v2)
# ============================================================

LETSENCRYPT_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
LETSENCRYPT_STAGING   = "https://acme-staging-v02.api.letsencrypt.org/directory"
ZEROSSL_DIRECTORY     = "https://acme.zerossl.com/v2/DV90"
SSLCOM_DIRECTORY      = "https://acme.ssl.com/sslcom-dv-rsa"

# ZeroSSL EAB credentials (env hoặc local_secrets.json — không lưu trong source)
ZEROSSL_EAB_KID      = _secret('ZEROSSL_EAB_KID')
ZEROSSL_EAB_HMAC_KEY = _secret('ZEROSSL_EAB_HMAC_KEY')

# SSL.com EAB credentials (env hoặc local_secrets.json — không lưu trong source)
SSLCOM_EAB_KID      = _secret('SSLCOM_EAB_KID')
SSLCOM_EAB_HMAC_KEY = _secret('SSLCOM_EAB_HMAC_KEY')

ACME_PROVIDER_DIRECTORIES = {
    'letsencrypt': LETSENCRYPT_DIRECTORY,
    'zerossl':     ZEROSSL_DIRECTORY,
    'sslcom':      SSLCOM_DIRECTORY,
}

DNS_CACHE_CLEAR_TARGETS = [
    {
        "provider": "Google Public DNS",
        "label": "8.8.8.8",
        "resolver_ip": "8.8.8.8",
        "doh_url": "https://dns.google/resolve",
    },
    {
        "provider": "Google Public DNS",
        "label": "8.8.4.4",
        "resolver_ip": "8.8.4.4",
        "doh_url": "https://dns.google/resolve",
    },
    {
        "provider": "Cloudflare DNS",
        "label": "1.1.1.1",
        "resolver_ip": "1.1.1.1",
        "doh_url": "https://cloudflare-dns.com/dns-query",
    },
    {
        "provider": "OpenDNS (Cisco)",
        "label": "208.67.222.222",
        "resolver_ip": "208.67.222.222",
        # 13/12/2026: trước đây không có DoH nên từ Render luôn timeout
        # (UDP 208.67.222.222 bị chặn) -> luôn báo fail. OpenDNS có DoH
        # JSON API tại doh.opendns.com.
        "doh_url": "https://doh.opendns.com/dns-query",
    },
    {
        "provider": "Quad9",
        "label": "9.9.9.9",
        "resolver_ip": "9.9.9.9",
        # 13/12/2026: như OpenDNS — Quad9 có DoH JSON tại dns.quad9.net.
        "doh_url": "https://dns.quad9.net/dns-query",
    },
]

ISSUED_SSL_STORE_PATH = os.environ.get(
    'ISSUED_SSL_STORE_PATH',
    os.path.join(app.root_path, 'acme', 'issued_ssl_store.json'),
)
ISSUED_SSL_STORE_BACKUP_PATH = f"{ISSUED_SSL_STORE_PATH}.bak"

# Replit Database (legacy KV) — persistent store for issued SSL list (filesystem on Replit deployments is ephemeral).
REPLIT_DB_URL = os.environ.get('REPLIT_DB_URL', '').rstrip('/')
REPLIT_DB_STORE_KEY = os.environ.get('REPLIT_DB_STORE_KEY', 'issued_ssl_store')

# Postgres (DATABASE_URL) — persistent store chủ lực khi deploy cloud (Render/Replit):
# Replit Postgres (Helium/Neon) tự có DATABASE_URL; Render thì trỏ sang Neon/Supabase free.
# Ưu tiên đọc: Postgres -> Replit KV -> file. Ghi: đồng thời cả 3 nơi có sẵn.
DATABASE_URL = _secret('DATABASE_URL', '').strip()
_PG_STORE_KEY = os.environ.get('PG_STORE_KEY', 'issued_ssl_store')
_pg_conn = None
_pg_conn_lock = threading.Lock()
_pg_last_fail_at = 0.0
_PG_FAIL_COOLDOWN = 60


def _pg_connect():
    """Kết nối Postgres lười (lazy), tự reconnect, thất bại thì thôi (fallback backend khác)."""
    global _pg_conn, _pg_last_fail_at
    if not DATABASE_URL:
        return None
    with _pg_conn_lock:
        if _pg_conn is not None:
            try:
                with _pg_conn.cursor() as cur:
                    cur.execute('SELECT 1')
                return _pg_conn
            except Exception:
                try:
                    _pg_conn.close()
                except Exception:
                    pass
                _pg_conn = None
        if time.time() - _pg_last_fail_at < _PG_FAIL_COOLDOWN:
            return None
        try:
            import psycopg
            _pg_conn = psycopg.connect(DATABASE_URL, connect_timeout=5, autocommit=True)
            with _pg_conn.cursor() as cur:
                cur.execute('CREATE TABLE IF NOT EXISTS alltool_kv (k TEXT PRIMARY KEY, v TEXT)')
            return _pg_conn
        except Exception as exc:
            _pg_last_fail_at = time.time()
            logger.warning(f"Postgres store unavailable: {exc}")
            _pg_conn = None
            return None


def _pg_get(key: str):
    conn = _pg_connect()
    if conn is None:
        return None
    try:
        with _pg_conn_lock:
            with conn.cursor() as cur:
                cur.execute('SELECT v FROM alltool_kv WHERE k = %s', (key,))
                row = cur.fetchone()
        return row[0] if row else None
    except Exception as exc:
        logger.warning(f"Postgres GET failed: {exc}")
        with _pg_conn_lock:
            global _pg_conn
            try:
                conn.close()
            except Exception:
                pass
            if _pg_conn is conn:
                _pg_conn = None
        return None


def _pg_set(key: str, value: str) -> bool:
    conn = _pg_connect()
    if conn is None:
        return False
    try:
        with _pg_conn_lock:
            with conn.cursor() as cur:
                cur.execute(
                    'INSERT INTO alltool_kv (k, v) VALUES (%s, %s) '
                    'ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v',
                    (key, value),
                )
        return True
    except Exception as exc:
        logger.warning(f"Postgres SET failed: {exc}")
        with _pg_conn_lock:
            global _pg_conn
            try:
                conn.close()
            except Exception:
                pass
            if _pg_conn is conn:
                _pg_conn = None
        return False

# In-memory session store  { session_id -> {...} }
_ssl_sessions: Dict[str, dict] = {}
_ssl_sessions_lock = threading.RLock()
_issued_ssl_store_lock = threading.RLock()
_acme_worker_pool = ThreadPoolExecutor(max_workers=10)

SSL_SESSION_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 ngày (thời hạn tối đa của ACME Order RFC 8555)
SSL_SESSION_MAX_COUNT = 1000
SSL_STORE_SYNC_MIN_INTERVAL_SECONDS = 1.5


def _gen_session_id() -> str:
    return str(uuid.uuid4())


def _gen_run_id(prefix: str = 'run') -> str:
    return f"{prefix}-{int(time.time() * 1000)}"


_ACME_CACHED_ACCOUNTS: Dict[str, tuple] = {}
_ACME_ACCOUNT_LOCK = threading.RLock()

_ACME_ACCOUNTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'acme', 'acme_accounts.json')


_ACME_DIRECTORY_CACHE: Dict[str, tuple] = {}
_ACME_DIRECTORY_TTL = 3600 * 12

def _get_cached_directory(net, directory_url: str, provider: str):
    now = time.time()
    with _ACME_ACCOUNT_LOCK:
        if provider in _ACME_DIRECTORY_CACHE:
            d_obj, ts = _ACME_DIRECTORY_CACHE[provider]
            if now - ts < _ACME_DIRECTORY_TTL:
                return d_obj
    d_json = net.get(directory_url).json()
    d_obj = acme_messages.Directory.from_json(d_json)
    with _ACME_ACCOUNT_LOCK:
        _ACME_DIRECTORY_CACHE[provider] = (d_obj, now)
    return d_obj

def _apply_acme_accounts_dict(data: dict):
    with _ACME_ACCOUNT_LOCK:
        for prov, acc_info in data.items():
            if prov not in _ACME_CACHED_ACCOUNTS and isinstance(acc_info, dict):
                k_pem = acc_info.get('account_key_pem', '').encode('utf-8')
                regr_data = acc_info.get('regr')
                if k_pem and regr_data:
                    try:
                        regr = acme_messages.RegistrationResource.from_json(regr_data)
                        _ACME_CACHED_ACCOUNTS[prov] = (k_pem, regr)
                    except Exception as err:
                        logger.warning(f"Lỗi parse regr {prov}: {err}")

def _load_persisted_acme_accounts():
    loaded = False
    if os.path.exists(_ACME_ACCOUNTS_FILE):
        try:
            with open(_ACME_ACCOUNTS_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            _apply_acme_accounts_dict(data)
            loaded = True
        except Exception as e:
            logger.warning(f"Không thể đọc {_ACME_ACCOUNTS_FILE}: {e}")

    # Fallback đọc từ Postgres (Render cloud / ephemeral container)
    if not loaded and DATABASE_URL:
        try:
            raw = _pg_get('acme_accounts_v1')
            if raw and raw.strip():
                data = json.loads(raw)
                _apply_acme_accounts_dict(data)
                try:
                    os.makedirs(os.path.dirname(_ACME_ACCOUNTS_FILE), exist_ok=True)
                    with open(_ACME_ACCOUNTS_FILE, 'w', encoding='utf-8') as f:
                        f.write(raw)
                except Exception:
                    pass
        except Exception as e:
            logger.warning(f"Không thể tải acme_accounts từ Postgres: {e}")


def _save_persisted_acme_accounts():
    try:
        os.makedirs(os.path.dirname(_ACME_ACCOUNTS_FILE), exist_ok=True)
        dump_data = {}
        with _ACME_ACCOUNT_LOCK:
            for prov, (k_pem, regr) in _ACME_CACHED_ACCOUNTS.items():
                dump_data[prov] = {
                    "account_key_pem": k_pem.decode('utf-8') if isinstance(k_pem, bytes) else str(k_pem),
                    "regr": regr.to_json(),
                }
        raw_json = json.dumps(dump_data, indent=2)
        with open(_ACME_ACCOUNTS_FILE, 'w', encoding='utf-8') as f:
            f.write(raw_json)

        # Lưu đồng bộ vào Postgres nếu đang chạy trên cloud (Render/Heroku)
        if DATABASE_URL:
            try:
                _pg_set('acme_accounts_v1', raw_json)
            except Exception as e:
                logger.warning(f"Không thể lưu acme_accounts vào Postgres: {e}")
    except Exception as e:
        logger.warning(f"Không thể ghi {_ACME_ACCOUNTS_FILE}: {e}")



def _get_acme_client(email: str, provider: str = 'letsencrypt', eab_kid: str = '', eab_hmac: str = '') -> tuple:
    """Create or reuse an ACME client with cached account key and registration per provider.
    Supports: letsencrypt, zerossl (EAB), sslcom (EAB).
    F2: EAB lấy theo thứ tự: giá trị user nhập trên UI (request) -> env ->
    local_secrets.json. Không log/giá trị EAB không được lưu vào session/store.
    """
    directory_url = ACME_PROVIDER_DIRECTORIES.get(provider, LETSENCRYPT_DIRECTORY)
    _load_persisted_acme_accounts()
    with _ACME_ACCOUNT_LOCK:
        cached = _ACME_CACHED_ACCOUNTS.get(provider)
        if cached:
            account_key_pem_bytes, cached_regr = cached
            account_key = jose.JWKRSA.load(account_key_pem_bytes)
            net = acme_client.ClientNetwork(account_key, user_agent="SSLTool/1.0", verify_ssl=True)
            net.account = cached_regr
            directory = _get_cached_directory(net, directory_url, provider)
            client = acme_client.ClientV2(directory, net)
            return client, account_key_pem_bytes

        account_key_pem_bytes = _generate_rsa_private_key_pem(2048)
        account_key = jose.JWKRSA.load(account_key_pem_bytes)
        net = acme_client.ClientNetwork(account_key, user_agent="SSLTool/1.0", verify_ssl=True)
        directory = _get_cached_directory(net, directory_url, provider)
        client = acme_client.ClientV2(directory, net)

        # Build registration kwargs
        new_reg_kwargs: dict = dict(email=email, terms_of_service_agreed=True)
        # ZeroSSL requires External Account Binding (EAB)
        if provider == 'zerossl':
            kid = (eab_kid or '').strip() or ZEROSSL_EAB_KID
            hmac = (eab_hmac or '').strip() or ZEROSSL_EAB_HMAC_KEY
            if not (kid and hmac):
                raise ValueError("Thiếu EAB của ZeroSSL (KID/HMAC). Nhập EAB trên tab Free SSL (lấy ở dashboard ZeroSSL) hoặc cấu hình ZEROSSL_EAB_KID / ZEROSSL_EAB_HMAC_KEY trên server (env hoặc local_secrets.json).")
            eab = acme_messages.ExternalAccountBinding.from_data(
                account_public_key=account_key.public_key(),
                kid=kid,
                hmac_key=hmac,
                directory=directory,
            )
            new_reg_kwargs['external_account_binding'] = eab
        # SSL.com also requires External Account Binding (EAB)
        elif provider == 'sslcom':
            kid = (eab_kid or '').strip() or SSLCOM_EAB_KID
            hmac = (eab_hmac or '').strip() or SSLCOM_EAB_HMAC_KEY
            if not kid or not hmac or '...' in hmac:
                raise ValueError("SSL.com EAB chưa đầy đủ. Nhập EAB trên tab Free SSL (lấy ở dashboard SSL.com) hoặc cập nhật SSLCOM_EAB_KID và SSLCOM_EAB_HMAC_KEY trên server (env hoặc local_secrets.json).")
            eab = acme_messages.ExternalAccountBinding.from_data(
                account_public_key=account_key.public_key(),
                kid=kid,
                hmac_key=hmac,
                directory=directory,
            )
            new_reg_kwargs['external_account_binding'] = eab

        try:
            regr = client.new_account(
                acme_messages.NewRegistration.from_data(**new_reg_kwargs)
            )
        except acme_messages.Error as reg_err:
            err_str = str(reg_err).lower()
            if 'invalidcontact' in err_str or 'forbidden' in err_str or 'contact email' in err_str:
                logger.warning(f"ACME email bị từ chối ({reg_err}), sinh key mới đăng ký không kèm email.")
                new_reg_kwargs.pop('email', None)
                account_key_pem_bytes = _generate_rsa_private_key_pem(2048)
                account_key = jose.JWKRSA.load(account_key_pem_bytes)
                net = acme_client.ClientNetwork(account_key, user_agent="SSLTool/1.0", verify_ssl=True)
                client = acme_client.ClientV2(directory, net)
                regr = client.new_account(
                    acme_messages.NewRegistration.from_data(**new_reg_kwargs)
                )
            else:
                raise
        _ACME_CACHED_ACCOUNTS[provider] = (account_key_pem_bytes, regr)
        _save_persisted_acme_accounts()
        return client, account_key_pem_bytes


import queue

_PREWARMED_RSA_KEYS = queue.Queue(maxsize=3)

def _prewarm_key_worker():
    while _PREWARMED_RSA_KEYS.qsize() < 2:
        try:
            k = _raw_generate_rsa_private_key_pem(2048)
            _PREWARMED_RSA_KEYS.put_nowait(k)
        except Exception:
            break

def _raw_generate_rsa_private_key_pem(key_size: int = 2048) -> bytes:
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

try:
    _acme_worker_pool.submit(_prewarm_key_worker)
except Exception:
    pass


def _generate_rsa_private_key_pem(key_size: int = 2048) -> bytes:
    """Trả về RSA Private Key PEM siêu tốc nhờ hàng đợi pre-warmed keys."""
    if key_size == 2048:
        try:
            key = _PREWARMED_RSA_KEYS.get_nowait()
            if '_acme_worker_pool' in globals():
                _acme_worker_pool.submit(_prewarm_key_worker)
            return key
        except queue.Empty:
            if '_acme_worker_pool' in globals():
                _acme_worker_pool.submit(_prewarm_key_worker)
    return _raw_generate_rsa_private_key_pem(key_size)


def _generate_csr_pem(domain: str, sans: list, private_key_pem: bytes) -> bytes:
    """Generate a CSR for the given domain + SANs."""
    private_key = serialization.load_pem_private_key(private_key_pem, password=None, backend=default_backend())
    alt_names = []
    all_domains = list(dict.fromkeys([domain] + [s for s in sans if s and s != domain]))
    for d in all_domains:
        alt_names.append(x509.DNSName(d))
    # F9: CN giới hạn 64 ký tự (cryptography) — domain 65-253 ký tự hợp lệ
    # theo DNS trước đây không bao giờ cấp được. CA (LE) đã bỏ qua CN, chỉ
    # dùng SAN nên CN cắt ngắn 64 ký tự là đủ; SAN vẫn mang domain đầy đủ.
    csr_cn = domain if len(domain) <= 64 else domain[:64]
    builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, csr_cn),
        ]))
        .add_extension(
            x509.SubjectAlternativeName(alt_names),
            critical=False
        )
    )
    csr = builder.sign(private_key, hashes.SHA256(), default_backend())
    return csr.public_bytes(serialization.Encoding.PEM)


def _b64_jose(data: bytes) -> str:
    """Base64url encode (no padding) – JOSE style."""
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _split_identifier_tokens(raw_value) -> List[str]:
    """Split identifiers from string/list input by comma/space/newline/semicolon."""
    if raw_value is None:
        return []
    if isinstance(raw_value, (list, tuple, set)):
        raw_items = [str(x) for x in raw_value if str(x).strip()]
    else:
        raw_items = [str(raw_value)]

    tokens: List[str] = []
    for item in raw_items:
        for part in re.split(r'[\s,;]+', item.strip()):
            if part:
                tokens.append(part)
    return tokens


def _normalize_identifier(raw_identifier: str) -> str:
    """
    Normalize & validate domain identifier for ACME.
    Supports wildcard only in form *.example.com
    """
    value = (raw_identifier or '').strip().lower().rstrip('.')
    if not value:
        raise ValueError("Identifier is empty")

    # Remove URL scheme/path/port if user pasted full URL
    if '://' in value:
        parsed = urlparse(value)
        value = parsed.netloc or parsed.path
    value = value.split('/')[0]
    if ':' in value and value.count(':') == 1:
        value = value.split(':')[0]

    wildcard = value.startswith('*.')
    if '*' in value and not wildcard:
        raise ValueError(f"Invalid wildcard format: {raw_identifier}")

    host = value[2:] if wildcard else value
    if not host or '.' not in host:
        raise ValueError(f"Invalid domain (must be FQDN): {raw_identifier}")
    if '..' in host:
        raise ValueError(f"Invalid domain (double dots): {raw_identifier}")

    # F10: kiểm tra độ dài label / ký tự / gạch ngang TRƯỚC khi encode idna —
    # trước đây codec idna ném lỗi trước nên label 64 ký tự bị báo sai thành
    # 'Invalid internationalized domain'.
    for label in host.split('.'):
        if not label:
            raise ValueError(f"Invalid domain label in: {raw_identifier}")
        if len(label) > 63:
            raise ValueError(f"Domain label too long (tối đa 63 ký tự): {label} trong {raw_identifier}")
        if label.startswith('-') or label.endswith('-'):
            raise ValueError(f"Invalid hyphen position in: {raw_identifier}")
        if not re.fullmatch(r'[a-z0-9-]+', label, flags=re.IGNORECASE):
            # Ký tự không ASCII: để idna xử lý (IDN); ký tự lạ khác báo luôn.
            if not any(ord(c) > 127 for c in label):
                raise ValueError(f"Invalid characters in: {raw_identifier}")

    # IDN support (unicode -> punycode)
    try:
        host_ascii = host.encode('idna').decode('ascii')
    except Exception:
        raise ValueError(f"Invalid internationalized domain: {raw_identifier}")

    # F9: tổng độ dài domain tối đa 253 ký tự (DNS) — kiểm tra ở đây để
    # domain dài không lọt tới bước CSR mới vỡ với lỗi khó hiểu của cryptography.
    if len(host_ascii) > 253:
        raise ValueError(f"Domain quá dài ({len(host_ascii)} ký tự, tối đa 253): {raw_identifier}")

    labels = host_ascii.split('.')
    for label in labels:
        if not label:
            raise ValueError(f"Invalid domain label in: {raw_identifier}")
        if len(label) > 63:
            raise ValueError(f"Domain label too long (tối đa 63 ký tự): {label} trong {raw_identifier}")
        if label.startswith('-') or label.endswith('-'):
            raise ValueError(f"Invalid hyphen position in: {raw_identifier}")
        if not re.fullmatch(r'[a-z0-9-]+', label):
            raise ValueError(f"Invalid characters in: {raw_identifier}")

    if wildcard and host_ascii.startswith('*.'):
        raise ValueError(f"Invalid wildcard format: {raw_identifier}")

    return ('*.' + host_ascii) if wildcard else host_ascii


def _parse_identifiers(domain_input, sans_input) -> tuple:
    """Return (primary_domain, sans_list) from mixed domain/sans inputs."""
    domain_tokens = _split_identifier_tokens(domain_input)
    sans_tokens = _split_identifier_tokens(sans_input)

    if not domain_tokens:
        raise ValueError("domain is required")

    normalized: List[str] = []
    for token in domain_tokens + sans_tokens:
        normalized.append(_normalize_identifier(token))

    # Deduplicate while preserving order
    uniq = list(dict.fromkeys([x for x in normalized if x]))
    primary = uniq[0]
    sans = [x for x in uniq[1:] if x != primary]
    return primary, sans


def _is_likely_apex_domain(host: str) -> bool:
    """Heuristic: detect apex/root domain to auto-add www for single-domain requests."""
    if not host or host.startswith('*.'):
        return False
    labels = host.split('.')
    if len(labels) <= 2:
        return True

    # common 2-level public suffixes (practical subset)
    two_level_suffixes = {
        'com.vn', 'net.vn', 'org.vn', 'edu.vn', 'gov.vn', 'id.vn',
        'co.uk', 'org.uk', 'com.au', 'co.jp', 'co.kr', 'com.sg'
    }
    suffix2 = '.'.join(labels[-2:])
    if suffix2 in two_level_suffixes and len(labels) == 3:
        return True
    return False


def _ensure_issued_ssl_store() -> None:
    os.makedirs(os.path.dirname(ISSUED_SSL_STORE_PATH), exist_ok=True)
    if not os.path.isfile(ISSUED_SSL_STORE_PATH):
        with open(ISSUED_SSL_STORE_PATH, 'w', encoding='utf-8') as f:
            json.dump([], f, ensure_ascii=False, indent=2)


def _replit_db_get(key: str):
    if not REPLIT_DB_URL:
        return None
    try:
        resp = requests.get(f"{REPLIT_DB_URL}/{key}", timeout=5)
        if resp.status_code == 200:
            return resp.text
    except Exception as exc:
        logger.warning(f"Replit DB GET failed: {exc}")
    return None


def _replit_db_set(key: str, value: str) -> bool:
    if not REPLIT_DB_URL:
        return False
    try:
        resp = requests.post(REPLIT_DB_URL, data={key: value}, timeout=5)
        return resp.status_code in (200, 201, 204)
    except Exception as exc:
        logger.warning(f"Replit DB SET failed: {exc}")
        return False


def _load_issued_ssl_store() -> List[dict]:
    _ensure_issued_ssl_store()

    # Postgres là authoritative khi có DATABASE_URL (Render/Replit cloud).
    pg_raw = _pg_get(_PG_STORE_KEY)
    if pg_raw and pg_raw.strip():
        try:
            data = json.loads(pg_raw)
            if isinstance(data, list):
                # Refresh local file cache so offline restarts still have a copy.
                try:
                    _save_issued_ssl_store(data, _skip_replit_db=True)
                except Exception:
                    pass
                return data
        except Exception as exc:
            logger.warning(f"Invalid JSON in Postgres store: {exc}")

    # Replit DB is authoritative when available (filesystem is ephemeral on Replit deployments).
    db_raw = _replit_db_get(REPLIT_DB_STORE_KEY)
    if db_raw and db_raw.strip():
        try:
            data = json.loads(db_raw)
            if isinstance(data, list):
                # Refresh local file cache so offline restarts still have a copy.
                try:
                    _save_issued_ssl_store(data, _skip_replit_db=True)
                except Exception:
                    pass
                # Backfill Postgres để lần sau đọc nhanh từ 1 nguồn chính.
                try:
                    _pg_set(_PG_STORE_KEY, json.dumps(data, ensure_ascii=False))
                except Exception:
                    pass
                return data
        except Exception as exc:
            logger.warning(f"Invalid JSON in Replit DB store: {exc}")

    # One-way migration: if the local file still has data but Replit DB does not, backfill DB.
    try:
        with open(ISSUED_SSL_STORE_PATH, 'r', encoding='utf-8') as f:
            disk_data = json.loads(f.read() or '[]')
        if isinstance(disk_data, list) and disk_data and REPLIT_DB_URL and not (db_raw and db_raw.strip()):
            _replit_db_set(REPLIT_DB_STORE_KEY, json.dumps(disk_data, ensure_ascii=False))
            logger.info('Migrated issued SSL store to Replit DB')
        # One-way migration file -> Postgres (deploy cloud lần đầu).
        if isinstance(disk_data, list) and disk_data and DATABASE_URL and not (pg_raw and pg_raw.strip()):
            if _pg_set(_PG_STORE_KEY, json.dumps(disk_data, ensure_ascii=False)):
                logger.info('Migrated issued SSL store to Postgres')
    except Exception:
        pass

    try:
        with open(ISSUED_SSL_STORE_PATH, 'r', encoding='utf-8') as f:
            content = f.read()
        if not content.strip():
            raise ValueError("SSL store file is empty")
        data = json.loads(content)
        if isinstance(data, list):
            return data
    except Exception as exc:
        logger.warning(f"Failed to load SSL store from main file: {exc}")

    try:
        with open(ISSUED_SSL_STORE_BACKUP_PATH, 'r', encoding='utf-8') as f:
            content = f.read()
        if not content.strip():
            raise ValueError("SSL store backup file is empty")
        data = json.loads(content)
        if isinstance(data, list):
            logger.warning("Recovered SSL store from backup file")
            return data
    except Exception as backup_exc:
        logger.warning(f"Failed to load SSL store from backup file: {backup_exc}")

    return []


def _current_store_items() -> List[dict]:
    """Best-effort read of the current store without triggering a save."""
    pg_raw = _pg_get(_PG_STORE_KEY) if DATABASE_URL else None
    if pg_raw and pg_raw.strip():
        try:
            data = json.loads(pg_raw)
            if isinstance(data, list):
                return data
        except Exception:
            pass
    db_raw = _replit_db_get(REPLIT_DB_STORE_KEY) if REPLIT_DB_URL else None
    if db_raw and db_raw.strip():
        try:
            data = json.loads(db_raw)
            if isinstance(data, list):
                return data
        except Exception:
            pass
    try:
        with open(ISSUED_SSL_STORE_PATH, 'r', encoding='utf-8') as f:
            data = json.loads(f.read() or '[]')
        if isinstance(data, list):
            return data
    except Exception:
        pass
    return []


def _save_issued_ssl_store(
    items: List[dict],
    _skip_replit_db: bool = False,
    _merge: bool = False,
    _allow_empty: bool = False,
) -> None:
    _ensure_issued_ssl_store()

    # Safety guard: never silently wipe a non-empty store with an empty list.
    if not items and not _allow_empty:
        existing = _current_store_items()
        if existing:
            logger.warning('Blocked overwriting non-empty SSL store with empty list')
            return

    # Merge by id so concurrent sessions / multi-instance writers don't lose records.
    if _merge:
        merged = {}
        for item in _current_store_items():
            if isinstance(item, dict) and item.get('id'):
                merged[item['id']] = item
        for item in items:
            if isinstance(item, dict):
                merged[item.get('id') or _gen_session_id()] = item
        items = list(merged.values())

    # Persist to Replit DB when available (survives redeploys/restarts).
    if not _skip_replit_db and REPLIT_DB_URL:
        try:
            _replit_db_set(REPLIT_DB_STORE_KEY, json.dumps(items, ensure_ascii=False))
        except Exception as exc:
            logger.warning(f"Unable to persist SSL store to Replit DB: {exc}")

    # Persist to Postgres when DATABASE_URL is set (Render/Replit cloud).
    if DATABASE_URL:
        try:
            _pg_set(_PG_STORE_KEY, json.dumps(items, ensure_ascii=False))
        except Exception as exc:
            logger.warning(f"Unable to persist SSL store to Postgres: {exc}")

    if os.path.isfile(ISSUED_SSL_STORE_PATH):
        try:
            with open(ISSUED_SSL_STORE_PATH, 'r', encoding='utf-8') as f:
                existing_content = f.read()
            with open(ISSUED_SSL_STORE_BACKUP_PATH, 'w', encoding='utf-8') as f:
                f.write(existing_content)
        except Exception as exc:
            logger.warning(f"Unable to backup SSL store before write: {exc}")

    tmp_path = f"{ISSUED_SSL_STORE_PATH}.tmp"
    try:
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(items, f, ensure_ascii=False, separators=(',', ':'))
            f.flush()
        os.replace(tmp_path, ISSUED_SSL_STORE_PATH)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    _maybe_snapshot_ssl_store()


_SSL_STORE_SNAPSHOT_DIR = os.path.join(app.root_path, 'acme', 'store_backups')
_SSL_STORE_SNAPSHOT_KEEP = 20
_SSL_STORE_SNAPSHOT_MIN_INTERVAL = 3600


def _maybe_snapshot_ssl_store() -> None:
    """Chụp snapshot file lịch sử theo giờ, giữ tối đa 20 bản — chống mất trắng khi file bị ghi đè/lỗi."""
    try:
        os.makedirs(_SSL_STORE_SNAPSHOT_DIR, exist_ok=True)
        snaps = sorted(
            (os.path.join(_SSL_STORE_SNAPSHOT_DIR, name)
             for name in os.listdir(_SSL_STORE_SNAPSHOT_DIR)
             if name.startswith('issued_ssl_store-') and name.endswith('.json')),
            key=lambda p: os.path.getmtime(p),
        )
        now = time.time()
        if snaps and (now - os.path.getmtime(snaps[-1]) < _SSL_STORE_SNAPSHOT_MIN_INTERVAL):
            return
        stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
        dest = os.path.join(_SSL_STORE_SNAPSHOT_DIR, f"issued_ssl_store-{stamp}.json")
        with open(ISSUED_SSL_STORE_PATH, 'r', encoding='utf-8') as src:
            content = src.read()
        with open(dest, 'w', encoding='utf-8') as out:
            out.write(content)
        for old_snap in snaps[:max(0, len(snaps) + 1 - _SSL_STORE_SNAPSHOT_KEEP)]:
            try:
                os.remove(old_snap)
            except Exception:
                pass
    except Exception as exc:
        logger.warning(f"Unable to snapshot SSL store: {exc}")


def _ensure_ssl_store_writable() -> None:
    target_dir = os.path.dirname(ISSUED_SSL_STORE_PATH)
    os.makedirs(target_dir, exist_ok=True)
    if not os.access(target_dir, os.W_OK):
        raise PermissionError(f"Không có quyền ghi file tại: {target_dir}")


def _extract_cert_summary(cert_pem: str) -> dict:
    summary = {
        "subject": None,
        "issuer": None,
        "valid_from": None,
        "valid_to": None,
        "serial_number": None,
    }
    if not cert_pem:
        return summary
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
        summary.update({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "valid_from": _cert_validity(cert)[0].strftime('%Y-%m-%d %H:%M:%S'),
            "valid_to": _cert_validity(cert)[1].strftime('%Y-%m-%d %H:%M:%S'),
            "serial_number": str(cert.serial_number),
        })
    except Exception:
        pass
    return summary


def _request_public_dns_cache_clear(dns_name: str) -> List[dict]:
    """
    F5: tên cũ gây hiểu lầm — hàm này KHÔNG flush/purge cache của Google hay
    Cloudflare (họ không có API flush công khai kiểu này). Nó chỉ tra cứu lại
    bản ghi TXT từ DNS công cộng để xem bản ghi đã lan truyền chưa. 'ok' =
    'tra cứu được (resolver trả lời)', không phải 'cache đã được làm mới'.
    """
    def _query_single_target(target: dict) -> dict:
        provider = target.get("provider")
        label = target.get("label")
        resolver_ip = target.get("resolver_ip")
        doh_url = target.get("doh_url")

        entry = {
            "provider": provider,
            "resolver": label,
            "dns_name": dns_name,
            "dns_query": "skipped",
            "doh_query": "skipped",
            "ok": False,
            "note": "Chỉ tra cứu lại từ DNS công cộng (không flush cache của resolver).",
        }

        # 1) Direct DNS query to target resolver
        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.cache = None
            resolver.nameservers = [resolver_ip]
            resolver.timeout = 1.2
            resolver.lifetime = 1.2
            resolver.resolve(dns_name, 'TXT', raise_on_no_answer=False)
            entry["dns_query"] = "ok"
        except Exception as e:
            entry["dns_query"] = f"fail: {str(e)}"

        # 2) DoH query (where available)
        if doh_url:
            try:
                params = {
                    "name": dns_name,
                    "type": "TXT",
                    "cd": "0",
                    "do": "1",
                    "ts": str(int(time.time() * 1000)),
                }
                headers = {
                    "accept": "application/dns-json"
                }
                resp = _DOH_HTTP.get(doh_url, params=params, headers=headers, timeout=1.8)
                if resp.status_code < 400:
                    entry["doh_query"] = "ok"
                else:
                    entry["doh_query"] = f"fail: HTTP {resp.status_code}"
            except Exception as e:
                entry["doh_query"] = f"fail: {str(e)}"

        entry["ok"] = entry["dns_query"] == "ok" or entry["doh_query"] == "ok"
        return entry

    # pool.map() không timeout + `with` shutdown(wait=True) sẽ kẹt theo
    # task treo; mỗi target đã giới hạn DNS 1.2s + DoH 1.8s nên deadline
    # tổng 4s là đủ — target quá hạn ghi fail/timeout thay vì treo.
    # 13/12/2026: 10s -> 4s (hàm này chỉ mang tính tham khảo, không ảnh
    # hưởng verdict; đừng để nó kéo dài cả lượt pre-check).
    pool = ThreadPoolExecutor(max_workers=len(DNS_CACHE_CLEAR_TARGETS))
    try:
        future_map = {pool.submit(_query_single_target, target): target
                      for target in DNS_CACHE_CLEAR_TARGETS}
        _done, _not_done = wait(future_map, timeout=4)
        results = {}
        for future in _done:
            results[id(future_map[future])] = future.result()
        for future in _not_done:
            target = future_map[future]
            results[id(target)] = {
                "provider": target.get("provider"),
                "resolver": target.get("label"),
                "dns_name": dns_name,
                "dns_query": "fail: timeout (quá thời gian tra cứu)",
                "doh_query": "fail: timeout (quá thời gian tra cứu)",
                "ok": False,
                "note": "Chỉ tra cứu lại từ DNS công cộng (không flush cache của resolver).",
            }
        return [results[id(target)] for target in DNS_CACHE_CLEAR_TARGETS]
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def _extract_acme_error_payload(err: Exception) -> dict:
    payload = {
        "type": "acme:error:unknown",
        "detail": str(err),
    }

    for attr_name in ("problem", "error"):
        obj = getattr(err, attr_name, None)
        if obj is None:
            continue
        typ = getattr(obj, "typ", None) or getattr(obj, "type", None)
        detail = getattr(obj, "detail", None)
        if typ:
            payload["type"] = str(typ)
        if detail:
            payload["detail"] = str(detail)

    text = str(err)
    if payload["detail"] == text:
        json_match = re.search(r'\{.*\}', text)
        if json_match:
            try:
                parsed = json.loads(json_match.group(0))
                payload["type"] = str(parsed.get("type") or payload["type"])
                payload["detail"] = str(parsed.get("detail") or payload["detail"])
            except Exception:
                pass
    return payload


def _map_acme_error_message(acme_error: dict) -> str:
    err_type = (acme_error or {}).get("type", "").lower()
    detail = (acme_error or {}).get("detail", "Lỗi ACME").strip()

    if "rejectedidentifier" in err_type or "rejectedidentifier" in detail.lower():
        return ("Nhà cung cấp SSL từ chối cấp cho domain này theo chính sách "
                "(vd domain ví dụ/dự trữ như example.com, hoặc domain giá trị cao). "
                "Hãy dùng domain thật của bạn.")
    if "caa" in err_type or "caa" in detail.lower():
        return "Domain chặn SSL (CAA). Kiểm tra lại CAA record."
    if "dns" in err_type or "nxdomain" in detail.lower():
        return "DNS chưa đúng hoặc chưa propagate."
    if "rate" in err_type or "rate" in detail.lower():
        return "Vượt giới hạn cấp phát. Hãy thử lại sau."
    if "malformed" in err_type:
        return "Request không hợp lệ (malformed). Kiểm tra lại trạng thái challenge/order."
    if "unauthorized" in err_type:
        return "Xác thực thất bại: CA không xác minh được quyền sở hữu domain. Kiểm tra lại bản ghi xác thực."
    if "badnonce" in err_type:
        return "Lỗi phiên làm việc với CA (bad nonce). Hãy thử lại."
    # Cắt ngắn detail thô của thư viện ACME (trước đây cả khối ~1000 ký tự
    # tiếng Anh lọt nguyên văn ra UI, lặp 3 lần).
    short = detail.strip()
    if len(short) > 300:
        short = short[:300].rstrip() + "…"
    return short or "Lỗi từ nhà cung cấp SSL."


def _resolve_caa_records(domain: str) -> tuple:
    """F3: trả (records, lookup_error). Trước đây trả [] cho cả 2 trường hợp
    'không có CAA' và 'tra cứu lỗi' -> _check_caa_policy fail-open, domain bị
    CAA cấm (vd google.com chỉ cho pki.goog) vẫn lọt qua. DoH timeout tăng
    0.6s -> 2.5s vì độ trễ thực qua proxy ~1.0s. Chỉ NoAnswer/NXDOMAIN mới
    là 'không có CAA' dứt khoát."""
    records: List[str] = []
    # 1. Thử local resolver trước (cực nhanh nếu có DNS cục bộ)
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 0.3
        resolver.lifetime = 0.4
        answers = resolver.resolve(domain, 'CAA')
        for rdata in answers:
            records.append(str(rdata))
        if records:
            return list(dict.fromkeys(records)), False
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], False
    except Exception:
        pass

    # 2. DoH qua Google DNS (HTTPS port 443 — 100% không bị chặn port 53 UDP trên cloud/Render)
    try:
        resp = _DOH_HTTP.get(
            "https://dns.google/resolve",
            params={"name": _host_to_ascii(domain), "type": "CAA"},
            timeout=2.5
        )
        if resp.status_code == 200:
            data = resp.json()
            # Status 0 (NOERROR) không có Answer = không có CAA (dứt khoát);
            # Status 3 (NXDOMAIN) cũng vậy.
            if data.get('Status') in (0, 3):
                for ans in data.get("Answer", []):
                    if ans.get("type") == 257 or ans.get("name"):
                        data_val = str(ans.get("data", ""))
                        if data_val:
                            records.append(data_val)
                return list(dict.fromkeys(records)), False
    except Exception:
        pass

    # 3. Fallback UDP 8.8.8.8 với timeout 0.3s
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.cache = None
        resolver.nameservers = ['8.8.8.8']
        resolver.timeout = 0.3
        resolver.lifetime = 0.4
        answers = resolver.resolve(domain, 'CAA')
        for rdata in answers:
            records.append(str(rdata))
        return list(dict.fromkeys(records)), False
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return [], False
    except Exception:
        pass

    logger.warning('Không tra cứu được CAA cho %s (cả 3 đường lookup đều lỗi)', domain)
    return [], True


def _check_caa_policy(domains: List[str], provider: str) -> dict:
    allowed_issue_map = {
        'letsencrypt': ['letsencrypt.org'],
        'zerossl': ['sectigo.com', 'zerossl.com'],
        'sslcom': ['ssl.com'],
    }
    allowed = allowed_issue_map.get(provider, allowed_issue_map['letsencrypt'])

    checked_domains = []
    for d in domains:
        host = (d or '').replace('*.', '', 1)
        if not host:
            continue
        checked_domains.append(host)
    unique_hosts = list(dict.fromkeys(checked_domains))

    with ThreadPoolExecutor(max_workers=min(4, len(unique_hosts) or 1)) as pool:
        host_to_caa = dict(zip(unique_hosts, pool.map(_resolve_caa_records, unique_hosts)))

    for host, (caa_records, lookup_error) in host_to_caa.items():
        # F3 fail-closed: không tra được CAA thì CHẶN (không coi như 'không có
        # CAA') để domain bị CAA cấm không lọt qua rồi mới bị CA từ chối sau.
        if lookup_error:
            return {
                "ok": False,
                "domain": host,
                "records": [],
                "caa_lookup_error": True,
                "message": f"Không tra cứu được bản ghi CAA cho {host} (lỗi DNS). Không thể xác nhận nhà cung cấp được phép cấp — hãy kiểm tra lại mạng DNS rồi thử lại.",
            }
        if not caa_records:
            continue

        normalized = [r.lower() for r in caa_records]
        if any(' issue "' in r or ' issuewild "' in r for r in normalized):
            if not any(any(issuer in r for issuer in allowed) for r in normalized):
                return {
                    "ok": False,
                    "domain": host,
                    "records": caa_records,
                    "message": f"CAA record không cho phép nhà cung cấp {provider}",
                }

    return {"ok": True, "message": "CAA check passed"}


def _get_or_restore_ssl_session(session_id: str) -> Optional[dict]:
    if not session_id:
        return None
    with _ssl_sessions_lock:
        sess = _ssl_sessions.get(session_id)
        if sess:
            return sess

    # Khôi phục từ persistent store
    record = None
    for item in _current_store_items():
        if isinstance(item, dict) and (item.get('session_id') == session_id or item.get('id') == session_id):
            record = item
            break

    if not record or record.get('status') in ('issued', 'cancelled'):
        return None

    # Kiểm tra hạn 7 ngày
    created_at_val = time.time()
    created_str = record.get('created_at')
    if created_str:
        try:
            created_at_val = datetime.strptime(created_str, '%Y-%m-%d %H:%M:%S').timestamp()
        except Exception:
            pass
    if (time.time() - created_at_val) > SSL_SESSION_TTL_SECONDS:
        return None

    account_key_pem = record.get('account_key_pem')
    provider = record.get('provider', 'letsencrypt')
    order_url = record.get('order_url')

    try:
        if account_key_pem:
            key_bytes = account_key_pem.encode('utf-8') if isinstance(account_key_pem, str) else account_key_pem
            account_key = jose.JWKRSA.load(key_bytes)
        else:
            key_bytes = _generate_rsa_private_key_pem(2048)
            account_key = jose.JWKRSA.load(key_bytes)

        directory_url = ACME_PROVIDER_DIRECTORIES.get(provider, LETSENCRYPT_DIRECTORY)
        net = acme_client.ClientNetwork(account_key, user_agent="SSLTool/1.0", verify_ssl=True)
        with _ACME_ACCOUNT_LOCK:
            cached = _ACME_CACHED_ACCOUNTS.get(provider)
            if cached:
                net.account = cached[1]
        directory = _get_cached_directory(net, directory_url, provider)
        acme_cl = acme_client.ClientV2(directory, net)

        order = None
        if order_url:
            order = acme_messages.OrderResource(uri=order_url)

        auth_urls = record.get('auth_urls') or []
        authz_list = [acme_messages.AuthorizationResource(uri=u) for u in auth_urls if u]

        restored_session = {
            "session_id": record.get('session_id') or session_id,
            "storage_id": record.get('id'),
            "domain": record.get('domain'),
            "sans": record.get('sans', []),
            "email": record.get('email'),
            "provider": provider,
            "challenge_type": record.get('challenge_type', 'dns-01'),
            "domain_key_pem": record.get('domain_key_pem', ''),
            "csr_pem": record.get('csr_pem', ''),
            "account_key_pem": account_key_pem or '',
            "order_url": order_url,
            "order_uri": order_url,
            "finalize_url": record.get('finalize_url', ''),
            "auth_urls": auth_urls,
            "authz_list": authz_list,
            "acme_client": acme_cl,
            "order": order,
            "domains": record.get('domains', []),
            "challenges": record.get('challenges', []),
            "created_at": created_at_val,
            "status": record.get('status', 'pending'),
            "worker_running": False,
            "progress_logs": record.get('progress_logs', []),
            "progress_text": record.get('progress_text', 'Đã khôi phục phiên'),
            "current_run_id": record.get('current_run_id') or _gen_run_id('restore'),
            # 13/12/2026: mang theo kết quả lần check trước để status
            # endpoint trả lại cho poller sau khi server restart.
            "last_check_results": record.get('last_check_results') or [],
            "auth_ns_check": record.get('auth_ns_check') or [],
            "dns_cache_clear": record.get('dns_cache_clear') or [],
        }

        # 13/12/2026: sau restart không còn worker nào chạy, nên session
        # đang 'processing'/'finalizing' trong store thực chất đã dừng —
        # trả về 'pending' để user bấm Pre-check lại được. Trước đây
        # restore giữ nguyên 'processing': poller cứ poll mãi mà không
        # có worker nào cập nhật, còn nút Verify thì bị guard chặn nên
        # kẹt cứng (reload cũng không thoát được). Chỉ đổi trong bộ nhớ;
        # store sẽ được đồng bộ lại ở lần check/log tiếp theo.
        _restored_status = restored_session.get('status')
        if _restored_status in ('processing', 'finalizing'):
            restored_session['status'] = 'pending'
            restored_session['progress_text'] = ('Phiên được khôi phục sau khi server khởi động lại — '
                'trạng thái xử lý đã reset về chờ xác thực, bấm Pre-check để tiếp tục.')
            logger.info(f"SSL session {session_id} khôi phục từ trạng thái {_restored_status} về pending (không còn worker chạy).")

        with _ssl_sessions_lock:
            _ssl_sessions[session_id] = restored_session
            if record.get('session_id') and record.get('session_id') != session_id:
                _ssl_sessions[record['session_id']] = restored_session
            if record.get('id'):
                _ssl_sessions[record['id']] = restored_session
        logger.info(f"Khôi phục thành công SSL session {session_id} từ persistent store")
        return restored_session
    except Exception as e:
        logger.warning(f"Không thể khôi phục SSL session {session_id}: {e}")
        return None

def _set_session_status(session_id: str, status: str, extra: Optional[dict] = None) -> Optional[dict]:
    with _ssl_sessions_lock:
        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return None
        sess['status'] = status
        if extra:
            sess.update(extra)
        _ssl_sessions[session_id] = sess
        return sess


def _cleanup_expired_ssl_sessions() -> None:
    # 13/12/2026: 1 session có thể đăng ký dưới 3 key (session_id,
    # record session_id, record id) nên đếm/xóa phải theo session
    # (identity), không theo key — trước đây hard cap đếm trùng 1
    # session thành 3 và có thể xóa lệch key.
    now = time.time()
    with _ssl_sessions_lock:
        if not _ssl_sessions:
            return

        by_obj = {}
        for key, sess in list(_ssl_sessions.items()):
            by_obj.setdefault(id(sess), [sess, []])[1].append(key)

        def _drop(entry):
            sess, keys = entry
            for k in keys:
                _ssl_sessions.pop(k, None)
            by_obj.pop(id(sess), None)

        for entry in list(by_obj.values()):
            sess = entry[0]
            created_at = float(sess.get('created_at', now))
            status = sess.get('status', 'pending')
            if (now - created_at > SSL_SESSION_TTL_SECONDS
                    and status != 'finalizing'
                    and not sess.get('worker_running')):
                _drop(entry)

        # Hard cap to avoid memory growth on high traffic.
        if len(by_obj) > SSL_SESSION_MAX_COUNT:
            ordered = sorted(by_obj.values(), key=lambda e: float(e[0].get('created_at', now)))
            for entry in ordered[:len(by_obj) - SSL_SESSION_MAX_COUNT]:
                _drop(entry)


def _query_txt_values(dns_name: str, resolvers: Optional[List[str]] = None) -> tuple:
    """F4: trả (values, lookup_error). Thêm fallback DoH (như CAA đã có) vì
    UDP có thể bị chặn; khi cả UDP lẫn DoH đều lỗi thì caller báo rõ 'không
    tra cứu được DNS' thay vì 'Tìm được: Không có' (gộp lookup lỗi với
    'chưa có bản ghi'). NoAnswer/NXDOMAIN = chưa có bản ghi (lookup_error=False)."""
    values: List[str] = []
    resolver_ips = resolvers or ['8.8.8.8', '1.1.1.1']
    # 13/12/2026: hỏi song song thay vì tuần tự — trước đây 8.8.8.8 timeout
    # 1.5s/2.0s rồi mới tới 1.1.1.1, cộng dồn tới ~4s + DoH 3s. Hỏi song
    # song thì tệ nhất cũng chỉ ~2s rồi mới fallback DoH (timeout 2s).
    def _query_one(resolver_ip: str):
        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.cache = None
            resolver.nameservers = [resolver_ip]
            resolver.timeout = 1.5
            resolver.lifetime = 2.0
            answers = resolver.resolve(dns_name, 'TXT')
            found = []
            for rdata in answers:
                for s in rdata.strings:
                    found.append(s.decode() if isinstance(s, bytes) else str(s))
            return ('values', found)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return ('no_answer', [])
        except Exception:
            return ('error', [])

    saw_no_answer = False
    with ThreadPoolExecutor(max_workers=max(1, len(resolver_ips))) as pool:
        futs = {pool.submit(_query_one, ip): ip for ip in resolver_ips}
        _done, _not_done = wait(futs, timeout=2.5)
        for fut in _done:
            kind, found = fut.result()
            if kind == 'values':
                values.extend(found)
            elif kind == 'no_answer':
                saw_no_answer = True
    if values:
        return list(dict.fromkeys(values)), False
    if saw_no_answer:
        return [], False
    # Fallback DoH: thử Google rồi Cloudflare (mỗi bên 2s). Chỉ khi cả
    # hai đều lỗi mới báo lookup_error — tránh kết luận sai "không tra
    # cứu được" chỉ vì 1 resolver DoH chậm/timeout (gặp trên VM khi
    # connection còn lạnh qua egress proxy).
    for doh_url in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            resp = _DOH_HTTP.get(doh_url,
                                 params={"name": _host_to_ascii(dns_name), "type": "TXT"}, timeout=2)
            if resp.status_code == 200:
                data = resp.json()
                if data.get('Status') in (0, 3):
                    for ans in data.get('Answer', []) or []:
                        raw = str(ans.get('data', '')).strip().strip('"')
                        if raw:
                            values.append(raw)
                    return list(dict.fromkeys(values)), False
        except Exception:
            continue
    return [], True


def _doh_first_success(domain: str, record_type: str) -> List[str]:
    """Tra cứu 1 bản ghi qua DoH JSON — thử Google trước, chỉ khi lỗi
    mạng/HTTP mới thử Cloudflare. Trả [] khi trả lời dứt khoát là
    không có bản ghi (no_records) hoặc cả 2 đều lỗi. Không cache qua
    request (quy tắc không cache kết quả check)."""
    for doh_url, server_ip, server_name in (
            ('https://dns.google/resolve', '8.8.8.8', 'Google Public DNS'),
            ('https://cloudflare-dns.com/dns-query', '1.1.1.1', 'Cloudflare DNS')):
        res = _doh_record_query(domain, record_type, server_ip, server_name, doh_url)
        if res['status'] == 'success':
            return [str(r).strip() for r in (res.get('records') or []) if str(r).strip()]
        if res['status'] == 'no_records':
            return []
    return []


def _discover_zone_ns(challenge_domain: str) -> tuple:
    """Tìm nameserver quản lý (authoritative) của zone chứa domain.
    Trả (ns_hostnames, True) khi tìm được, ([], False) khi không.
    Hỏi NS qua DoH (Google rồi Cloudflare khi lỗi mạng). NS query cho
    tên không phải apex trả no_records dứt khoát nên bóc dần label
    trái (www.example.com -> example.com), dừng ở 2 label — không
    bao giờ hỏi NS của public suffix. Không cache qua request."""
    labels = [l for l in _host_to_ascii(challenge_domain).strip().rstrip('.').split('.') if l]
    if len(labels) < 2:
        return [], False
    for start in range(len(labels) - 1):
        candidate = '.'.join(labels[start:])
        hosts = _doh_first_success(candidate, 'NS')
        if hosts:
            return [h.rstrip('.') for h in hosts], True
        # [] cả khi no_records lẫn khi cả 2 provider đều lỗi — cứ bóc
        # tiếp label; tới apex mà vẫn [] thì discovery coi như thất bại.
    return [], False


def _resolve_ns_ips(ns_host: str) -> List[str]:
    """IP (A rồi AAAA) của 1 NS hostname qua DoH. Trả [] khi không
    tra được IP nào — NS đó sẽ được ghi 'no_ip' ở kết quả."""
    for rtype in ('A', 'AAAA'):
        ips = _doh_first_success(ns_host, rtype)
        if ips:
            return ips
    return []


def _query_one_auth_ns(dns_name: str, ns_ip: str) -> tuple:
    """Hỏi TXT trực tiếp 1 NS IP (authoritative, không qua resolver
    đệ quy). Trả (kind, values): 'values' = có TXT; 'negative' =
    trả lời dứt khoát không có TXT (NoAnswer/NXDOMAIN); 'error' =
    timeout/không liên lạc được."""
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.cache = None
        resolver.nameservers = [ns_ip]
        resolver.timeout = 1.5
        resolver.lifetime = 2.0
        answers = resolver.resolve(dns_name, 'TXT')
        found = []
        for rdata in answers:
            for s in rdata.strings:
                found.append(s.decode() if isinstance(s, bytes) else str(s))
        return ('values', found)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return ('negative', [])
    except Exception:
        return ('error', [])


def _check_txt_authoritative(dns_name: str, expected_value: str, challenge_domain: str) -> dict:
    """Pre-check TXT đúng cách Let's Encrypt kiểm tra: hỏi trực tiếp
    nameserver quản lý (authoritative) của zone, KHÔNG qua resolver
    công cộng (Google 8.8.8.8, Cloudflare 1.1.1.1, OpenDNS, Quad9 —
    LE không dùng chúng). LE chạy resolver đệ quy riêng (Unbound qua
    Boulder/bdns), đi từ root xuống zone rồi hỏi thẳng NS quản lý;
    chỉ quan sát TTL tối đa 60s nên không có cache nào để purge —
    NS quản lý là nguồn sự thật (source of truth).
    Quy tắc verdict (theo LE community/docs):
    - ok khi giá trị TXT đúng có trên MỌI NS quản lý đã trả lời;
    - NS nào trả lời dứt khoát là không có (NOERROR không TXT đúng,
      hoặc NXDOMAIN) -> NOT ok (LE lấy negative từ 1 server là đủ);
    - không NS nào trả lời được -> lookup_error (không kết luận).
    Trả {"group", "values", "lookup_error", "all_ok"}; "group" là
    {"dns_name", "nameservers": [{"ns", "ips", "ip", "ok", "values",
    "error", "responded"}], "fallback", "fallback_detail"} để
    frontend vẽ từng NS. Khi không tìm được NS quản lý (cả 2 DoH
    đều lỗi) thì fallback về tra TXT qua DNS công cộng cũ để tool
    vẫn chạy thay vì hỏng hẳn."""
    group = {"dns_name": dns_name, "nameservers": [], "fallback": False, "fallback_detail": ""}
    ns_hosts, found_ns = _discover_zone_ns(challenge_domain)
    if not found_ns or not ns_hosts:
        vals, lookup_err = _query_txt_values(dns_name)
        group["fallback"] = True
        group["fallback_detail"] = ("Không tra được nameserver quản lý của zone (lỗi DNS), "
                                     "đã kiểm tra qua DNS công cộng thay thế — kết quả này "
                                     "không phản ánh đúng những gì Let's Encrypt thấy.")
        return {"group": group, "values": vals, "lookup_error": lookup_err,
                "all_ok": (expected_value in vals) and not lookup_err}
    # IP của từng NS (song song) rồi hỏi TXT trực tiếp từng IP (song song).
    with ThreadPoolExecutor(max_workers=max(1, len(ns_hosts))) as pool:
        ip_map = dict(zip(ns_hosts, pool.map(_resolve_ns_ips, ns_hosts)))
    per_ns = {}
    for host in ns_hosts:
        per_ns[host] = {"ns": host, "ips": ip_map.get(host) or [], "ip": None,
                        "ok": False, "values": [], "error": None, "responded": False}
    jobs = [(host, ip) for host in ns_hosts for ip in (ip_map.get(host) or [])]
    if jobs:
        def _one(job):
            host, ip = job
            return host, ip, _query_one_auth_ns(dns_name, ip)

        with ThreadPoolExecutor(max_workers=max(1, len(jobs))) as pool:
            futs = {pool.submit(_one, j): j for j in jobs}
            _done, _not_done = wait(futs, timeout=2.5)
            for fut in _done:
                host, ip, (kind, vals) = fut.result()
                entry = per_ns[host]
                if kind == 'error':
                    continue
                entry["responded"] = True
                if entry["ip"] is None:
                    entry["ip"] = ip
                for v in vals:
                    if v not in entry["values"]:
                        entry["values"].append(v)
    values = []
    for host in ns_hosts:
        entry = per_ns[host]
        if not entry["responded"]:
            entry["error"] = "no_response" if entry["ips"] else "no_ip"
        else:
            entry["ok"] = expected_value in entry["values"]
        values.extend(entry["values"])
    values = list(dict.fromkeys(values))
    responded = [per_ns[h] for h in ns_hosts if per_ns[h]["responded"]]
    lookup_error = len(responded) == 0
    all_ok = (not lookup_error) and all(e["ok"] for e in responded)
    group["nameservers"] = [per_ns[h] for h in ns_hosts]
    return {"group": group, "values": values, "lookup_error": lookup_error, "all_ok": all_ok}


def _acme_status_to_str(status_obj) -> str:
    if status_obj is None:
        return 'pending'
    for attr in ('name', 'value'):
        value = getattr(status_obj, attr, None)
        if value:
            return str(value).lower()
    raw = str(status_obj).strip().lower()
    if raw.startswith('status(') and raw.endswith(')'):
        raw = raw[len('status('):-1]
    return raw


def _poll_authorizations_until_done(sess: dict, timeout_seconds: int = 90) -> tuple:
    acme_cl: acme_client.ClientV2 = sess['acme_client']
    authz_list = sess.get('authz_list', [])
    deadline = time.time() + timeout_seconds

    while time.time() < deadline:
        all_valid = True
        any_invalid = False
        updated_authz_list = []
        domain_statuses = []

        for authz in authz_list:
            updated = acme_cl.poll(authz)
            if isinstance(updated, tuple):
                updated_auth = updated[0]
            else:
                updated_auth = updated
            updated_authz_list.append(updated_auth)

            auth_status = _acme_status_to_str(getattr(updated_auth.body, 'status', 'pending'))
            auth_domain = updated_auth.body.identifier.value
            domain_statuses.append({"domain": auth_domain, "status": auth_status})

            if auth_status == 'invalid':
                any_invalid = True
                all_valid = False
            elif auth_status != 'valid':
                all_valid = False

        sess['authz_list'] = updated_authz_list
        sess['domains'] = [
            {
                **d,
                "status": next((x['status'] for x in domain_statuses if x['domain'] == d.get('domain')), d.get('status', 'pending')),
            }
            for d in sess.get('domains', [])
        ]

        if any_invalid:
            return False, "invalid", domain_statuses
        if all_valid:
            return True, "valid", domain_statuses
        time.sleep(2)

    return False, "timeout", [{"domain": d.get('domain'), "status": d.get('status', 'pending')} for d in sess.get('domains', [])]


def _finalize_order_and_collect_cert(session_id: str, sess: dict) -> tuple:
    acme_cl: acme_client.ClientV2 = sess['acme_client']
    order = sess['order']

    _set_session_status(session_id, 'finalizing')
    _append_session_log(session_id, 'Đang finalize order và chờ cấp chứng chỉ...', 'loading', force_sync=True)
    _patch_issued_ssl_record_by_session(session_id, {"status": "finalizing"})

    deadline = time.time() + 90
    finalized_order = None
    while time.time() < deadline:
        try:
            order_resource = acme_cl.poll_and_finalize(order)
            if order_resource.fullchain_pem:
                finalized_order = order_resource
                break
        except Exception as poll_err:
            acme_error = _extract_acme_error_payload(poll_err)
            _set_session_status(session_id, 'invalid', {"last_error": acme_error})
            _append_session_log(session_id, _map_acme_error_message(acme_error), 'error', force_sync=True)
            _patch_issued_ssl_record_by_session(session_id, {
                "status": "invalid",
                "last_error": acme_error,
            })
            return None, acme_error
        time.sleep(2)

    if not finalized_order:
        acme_error = {
            "type": "acme:error:timeout",
            "detail": "Timeout while waiting order status to become valid",
        }
        _set_session_status(session_id, 'pending', {"last_error": acme_error})
        _append_session_log(session_id, 'Timeout khi chờ cấp chứng chỉ. Có thể retry.', 'error', force_sync=True)
        _patch_issued_ssl_record_by_session(session_id, {
            "status": "pending",
            "last_error": acme_error,
        })
        return None, acme_error

    fullchain = finalized_order.fullchain_pem
    cert_blocks = re.findall(
        r'(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)',
        fullchain, re.DOTALL
    )
    leaf_cert = cert_blocks[0] if cert_blocks else ''
    ca_bundle = '\n'.join(cert_blocks[1:]) if len(cert_blocks) > 1 else ''

    result = {
        "certificate": leaf_cert,
        "private_key": sess['domain_key_pem'],
        "ca_bundle": ca_bundle,
        "full_chain": fullchain,
        "domain": sess['domain'],
    }
    return result, None


def _run_acme_background_flow(session_id: str) -> None:
    try:
        with _ssl_sessions_lock:
            sess = _ssl_sessions.get(session_id)
            if not sess:
                return
        _append_session_log(session_id, 'Đã gửi challenge tới ACME. Đang polling authorization...', 'loading')

        auth_ok, auth_status, auth_domains = _poll_authorizations_until_done(sess, timeout_seconds=90)
        sess['domains'] = [
            {
                **d,
                "status": next((x['status'] for x in auth_domains if x['domain'] == d.get('domain')), d.get('status', 'pending')),
            }
            for d in sess.get('domains', [])
        ]

        if not auth_ok:
            next_status = 'invalid' if auth_status == 'invalid' else 'pending'
            _set_session_status(session_id, next_status, {"domains": sess.get('domains', [])})
            if auth_status == 'invalid':
                _append_session_log(session_id, 'Authorization invalid. Kiểm tra lại DNS/CAA rồi retry.', 'error')
            else:
                _append_session_log(session_id, 'Authorization chưa hoàn tất. Bạn có thể bấm Verify lại.', 'info')
            _sync_session_to_store(session_id)
            return

        _set_session_status(session_id, 'valid', {"domains": sess.get('domains', [])})
        _append_session_log(session_id, 'Tất cả authorization đã valid.', 'success', force_sync=True)
        _sync_session_to_store(session_id, force=True)

        finalize_result, finalize_error = _finalize_order_and_collect_cert(session_id, sess)
        if finalize_error:
            _set_session_status(session_id, 'invalid', {"last_error": finalize_error})
            _sync_session_to_store(session_id, force=True)
            return

        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['status'] = 'issued'
                _ssl_sessions[session_id]['result'] = finalize_result

        _ensure_ssl_store_writable()
        _upsert_issued_ssl_record(_build_issued_ssl_record(sess, finalize_result))
        _append_session_log(session_id, 'Đã cấp cert thành công.', 'success', force_sync=True)
        _sync_session_to_store(session_id, force=True)
    except Exception as e:
        acme_error = _extract_acme_error_payload(e)
        _set_session_status(session_id, 'invalid', {"last_error": acme_error})
        _append_session_log(session_id, _map_acme_error_message(acme_error), 'error', force_sync=True)
        _sync_session_to_store(session_id, force=True)
    finally:
        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['worker_running'] = False


def _upsert_issued_ssl_record(record: dict) -> dict:
    with _issued_ssl_store_lock:
        items = _load_issued_ssl_store()

        # Priority 1: match by explicit id
        existing_idx = None
        record_id = record.get('id')
        if record_id:
            existing_idx = next((i for i, item in enumerate(items) if item.get('id') == record_id), None)

        # Priority 2: match by session_id (for in-progress records)
        if existing_idx is None and record.get('session_id'):
            sess_id = record.get('session_id')
            existing_idx = next((i for i, item in enumerate(items) if item.get('session_id') == sess_id), None)

        if existing_idx is not None:
            existing_id = items[existing_idx].get('id')
            record['id'] = existing_id or record.get('id') or _gen_session_id()
            record['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            items[existing_idx] = record
        else:
            record['id'] = record.get('id') or _gen_session_id()
            record['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            items.insert(0, record)
        _save_issued_ssl_store(items, _merge=True)
        return record


def _patch_issued_ssl_record_by_session(session_id: str, updates: dict) -> Optional[dict]:
    with _issued_ssl_store_lock:
        items = _load_issued_ssl_store()
        idx = next((i for i, item in enumerate(items) if item.get('session_id') == session_id), None)
        if idx is None:
            return None
        item = dict(items[idx])
        item.update(updates or {})
        item['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        items[idx] = item
        _save_issued_ssl_store(items, _merge=True)
        return item


def _sync_session_to_store(session_id: str, force: bool = False) -> None:
    with _ssl_sessions_lock:
        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return
        now = time.time()
        last_sync = float(sess.get("last_store_sync_at", 0.0) or 0.0)
        if not force and (now - last_sync) < SSL_STORE_SYNC_MIN_INTERVAL_SECONDS:
            return
        sess["last_store_sync_at"] = now
        _ssl_sessions[session_id] = sess
        updates = {
            "status": sess.get("status", "pending"),
            "domains": sess.get("domains", []),
            "last_error": sess.get("last_error"),
            "progress_logs": sess.get("progress_logs", []),
            "progress_text": sess.get("progress_text"),
            # 13/12/2026: đồng bộ cả kết quả check lần trước để sau
            # restart/reload poller vẫn vẽ lại được (trước đây chỉ có
            # _patch trực tiếp trong check-challenge ghi 2 trường này).
            "last_check_results": sess.get("last_check_results", []),
            "auth_ns_check": sess.get("auth_ns_check", []),
        }
    _patch_issued_ssl_record_by_session(session_id, updates)


def _append_session_log(session_id: str, message: str, level: str = "info", force_sync: bool = False, run_id: Optional[str] = None) -> None:
    log_item = {
        "time": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "level": level,
        "message": message,
    }
    with _ssl_sessions_lock:
        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return
        active_run_id = run_id or sess.get("current_run_id") or "default"
        log_item["run_id"] = active_run_id
        logs = list(sess.get("progress_logs", []))
        # 13/12/2026: gộp dòng log giống hệt nhau liên tiếp (vd mỗi vòng
        # pre-check đều ghi 'Đang pre-check...' rồi 'Pre-check chưa đạt')
        # thành 1 dòng — cập nhật lại thời gian thay vì để panel đầy
        # những dòng lặp lại. Chỉ gộp khi liên tiếp nhau; các vòng khác
        # nhau xen kẽ dòng khác vẫn giữ nguyên lịch sử.
        if logs and logs[-1].get("message") == message and logs[-1].get("level") == level:
            logs[-1] = dict(logs[-1], time=log_item["time"], run_id=active_run_id)
        else:
            logs.append(log_item)
        sess["progress_logs"] = logs[-80:]
        sess["progress_text"] = message
        _ssl_sessions[session_id] = sess
    _sync_session_to_store(session_id, force=force_sync)


def _build_pending_ssl_record(sess: dict, session_id: str) -> dict:
    return {
        "id": sess.get('storage_id'),
        "session_id": session_id,
        "domain": sess.get('domain'),
        "sans": sess.get('sans', []),
        "challenge_type": sess.get('challenge_type'),
        "issued_at": None,
        "status": "pending",
        "certificate": "",
        "private_key": "",
        "ca_bundle": "",
        "full_chain": "",
        "valid_from": None,
        "valid_to": None,
        "subject": None,
        "issuer": None,
        "serial_number": None,
        "provider": sess.get('provider', 'letsencrypt'),
        "email": sess.get('email'),
        "domain_key_pem": sess.get('domain_key_pem'),
        "csr_pem": sess.get('csr_pem'),
        "account_key_pem": sess.get('account_key_pem'),
        "challenges": sess.get('challenges', []),
        "order_url": sess.get('order_url') or sess.get('order_uri'),
        "finalize_url": sess.get('finalize_url'),
        "auth_urls": sess.get('auth_urls', []),
        "domains": sess.get('domains', []),
        "created_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "last_check_at": None,
        "last_check_results": [],
        "auth_ns_check": [],
        "dns_cache_clear": [],
        "progress_logs": sess.get('progress_logs', []),
        "progress_text": sess.get('progress_text', 'Đang chờ xác thực'),
        "last_error": sess.get('last_error'),
        "current_run_id": sess.get('current_run_id'),
    }


def _build_issued_ssl_record(sess: dict, result: dict) -> dict:
    cert_summary = _extract_cert_summary(result.get('certificate', ''))
    return {
        "id": sess.get('storage_id'),
        "session_id": sess.get('session_id'),
        "domain": sess.get('domain'),
        "sans": sess.get('sans', []),
        "challenge_type": sess.get('challenge_type'),
        "issued_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "status": "issued",
        "certificate": result.get('certificate', ''),
        "private_key": result.get('private_key', ''),
        "ca_bundle": result.get('ca_bundle', ''),
        "full_chain": result.get('full_chain', ''),
        "valid_from": cert_summary.get('valid_from'),
        "valid_to": cert_summary.get('valid_to'),
        "subject": cert_summary.get('subject'),
        "issuer": cert_summary.get('issuer'),
        "serial_number": cert_summary.get('serial_number'),
        "provider": sess.get('provider', 'letsencrypt'),
        "email": sess.get('email'),
        "order_url": sess.get('order_url') or sess.get('order_uri'),
        "finalize_url": sess.get('finalize_url'),
        "auth_urls": sess.get('auth_urls', []),
        "domains": sess.get('domains', []),
        "progress_logs": sess.get('progress_logs', []),
        "progress_text": 'Đã cấp chứng chỉ thành công',
        "last_error": sess.get('last_error'),
        "current_run_id": sess.get('current_run_id'),
    }


def _find_existing_ssl_session(identifiers, provider: str, challenge_type: str):
    """F8 idempotency: tìm session pending/processing/valid/finalizing cùng
    (provider, challenge_type, tập identifiers) còn hạn 7 ngày. Trả session
    dict hoặc None."""
    wanted = set(identifiers)
    now = time.time()
    with _ssl_sessions_lock:
        # 13/12/2026: 1 session có 3 key alias — chỉ xét mỗi session
        # 1 lần, tránh đếm/trùng lặp.
        seen = set()
        for sess in list(_ssl_sessions.values()):
            if id(sess) in seen:
                continue
            seen.add(id(sess))
            if sess.get('status') not in ('pending', 'processing', 'valid', 'finalizing'):
                continue
            if sess.get('provider') != provider or sess.get('challenge_type') != challenge_type:
                continue
            if now - float(sess.get('created_at', now)) > SSL_SESSION_TTL_SECONDS:
                continue
            have = set([sess.get('domain')] + list(sess.get('sans') or []))
            if have == wanted and sess.get('challenges'):
                return sess
    return None


@app.route('/api/ssl-free/start', methods=['POST'])
def api_ssl_free_start():
    """
    Step 1 & 2: Generate RSA key + CSR, send ACME order, get challenges.
    Body: { domain, sans (optional list), challenge_type: "dns-01"|"http-01", email, provider: "letsencrypt"|"zerossl"|"sslcom" }
    Returns: { session_id, challenges: [{type, domain, token, key_auth, dns_name, dns_value, file_path, file_content}] }
    """
    try:
        _cleanup_expired_ssl_sessions()
        data = request.get_json(silent=True) or {}
        domain_input = data.get('domain', '')
        sans_raw = data.get('sans', [])
        challenge_type = data.get('challenge_type', 'dns-01')  # dns-01 | http-01
        email = (data.get('email') or '').strip()
        provider = data.get('provider', 'letsencrypt')
        # F16: provider lạ thì báo lỗi rõ thay vì ép ngầm thành letsencrypt.
        if provider not in ACME_PROVIDER_DIRECTORIES:
            return jsonify({"error": f"Nhà cung cấp SSL không hỗ trợ: {provider}. Chỉ hỗ trợ: {', '.join(sorted(ACME_PROVIDER_DIRECTORIES))}."}), 400
        # F2: EAB user nhập trên UI (không log, không lưu vào session/store).
        eab_kid = str(data.get('eab_kid') or '').strip()
        eab_hmac = str(data.get('eab_hmac') or '').strip()

        domain, sans = _parse_identifiers(domain_input, sans_raw)
        all_identifiers = [domain] + sans

        # Provider capability rules
        if provider == 'sslcom':
            if any(x.startswith('*.') for x in all_identifiers):
                return jsonify({"error": "SSL.com không hỗ trợ wildcard domain"}), 400
            if len(all_identifiers) > 1:
                return jsonify({"error": "SSL.com chỉ hỗ trợ 1 domain (không multi-domain/SAN)"}), 400

        if provider == 'zerossl' and any(x.startswith('*.') for x in all_identifiers):
            return jsonify({"error": "ZeroSSL không hỗ trợ wildcard domain"}), 400

        # Default behavior (Let's Encrypt + ZeroSSL):
        # if only apex primary domain is provided, automatically include www.<domain>
        if (
            provider in ('letsencrypt', 'zerossl')
            and len(sans) == 0
            and not domain.startswith('*.')
            and not domain.startswith('www.')
            and _is_likely_apex_domain(domain)
        ):
            sans = [f'www.{domain}']
            all_identifiers = [domain] + sans

        if any(x.startswith('*.') for x in all_identifiers) and challenge_type != 'dns-01':
            return jsonify({"error": "Wildcard domain chỉ hỗ trợ với DNS-01 challenge"}), 400

        # F8: đã có session pending cùng identifiers thì trả về session đó
        # thay vì tạo order/key/CSR mới (2 start song song trước đây tạo 2
        # session + 2 key cho cùng 1 LE order, session finalize sau lệch key).
        existing = _find_existing_ssl_session(all_identifiers, provider, challenge_type)
        if existing is not None:
            return jsonify({
                "session_id": existing.get('session_id'),
                "storage_id": existing.get('storage_id'),
                "domain": existing.get('domain'),
                "challenge_type": existing.get('challenge_type'),
                "order_url": existing.get('order_url') or existing.get('order_uri'),
                "finalize_url": existing.get('finalize_url', ''),
                "auth_urls": existing.get('auth_urls', []),
                "domains": existing.get('domains', []),
                "challenges": existing.get('challenges', []),
                "csr_pem": existing.get('csr_pem', ''),
                "reused": True,
                "message": "Đã có order đang xử lý cho domain này — dùng lại order cũ thay vì tạo mới.",
            }), 200

        if not email:
            non_wildcard = next((d for d in [domain] + sans if not d.startswith('*.')), domain)
            email = 'admin@' + non_wildcard.replace('www.', '', 1).replace('*.', '', 1)

        caa_check = _check_caa_policy([domain] + sans, provider)
        if not caa_check.get("ok"):
            return jsonify({
                "error": caa_check.get("message") or "CAA check failed",
                "acme_error": {
                    "type": "acme:error:caa",
                    "detail": caa_check.get("message") or "CAA policy blocks issuance",
                },
                "caa": caa_check,
            }), 400

        logger.info(f"[ACME] start: domain={domain} sans={sans} type={challenge_type} provider={provider}")

        # 1. Generate domain private key
        domain_key_pem = _generate_rsa_private_key_pem(2048)

        # 2. Generate CSR
        csr_pem = _generate_csr_pem(domain, sans, domain_key_pem)

        # 3. Create ACME client + place order
        acme_cl, account_key_pem = _get_acme_client(email, provider=provider, eab_kid=eab_kid, eab_hmac=eab_hmac)
        order = acme_cl.new_order(csr_pem)

        # 4. Extract challenges
        challenge_infos = []
        authz_list = list(order.authorizations)
        domain_states = []

        for authz in authz_list:
            authz_domain = authz.body.identifier.value
            for ch in authz.body.challenges:
                ch_type = ch.chall.typ
                if ch_type != challenge_type:
                    continue
                token = ch.chall.token
                key_auth = ch.chall.key_authorization(jose.JWKRSA.load(account_key_pem))

                if challenge_type == 'dns-01':
                    # SHA256 of key_auth, base64url
                    digest = hashlib.sha256(key_auth.encode()).digest()
                    dns_value = _b64_jose(digest)
                    challenge_url = getattr(ch, 'uri', None)
                    challenge_infos.append({
                        "type": "dns-01",
                        "domain": authz_domain,
                        "token": _b64_jose(token),
                        "key_auth": key_auth,
                        "dns_name": f"_acme-challenge.{authz_domain}",
                        "dns_value": dns_value,
                        "auth_url": getattr(authz, 'uri', None),
                        "challenge_url": challenge_url,
                        "status": "pending",
                    })
                else:  # http-01
                    token_str = _b64_jose(token)
                    challenge_url = getattr(ch, 'uri', None)
                    challenge_infos.append({
                        "type": "http-01",
                        "domain": authz_domain,
                        "token": token_str,
                        "key_auth": key_auth,
                        "file_path": f"/.well-known/acme-challenge/{token_str}",
                        "file_content": key_auth,
                        "auth_url": getattr(authz, 'uri', None),
                        "challenge_url": challenge_url,
                        "status": "pending",
                    })
                    
                domain_states.append({
                    "domain": authz_domain,
                    "auth_url": getattr(authz, 'uri', None),
                    "challenge_url": challenge_url,
                    "status": "pending",
                    "last_error": None,
                })
                break  # one challenge per authz

        if not challenge_infos:
            return jsonify({"error": f"No {challenge_type} challenges found in authorization"}), 400

        # 5. Store session
        session_id = _gen_session_id()
        with _ssl_sessions_lock:
            _ssl_sessions[session_id] = {
                "session_id": session_id,
                "domain": domain,
                "sans": sans,
                "email": email,
                "provider": provider,
                "challenge_type": challenge_type,
                "domain_key_pem": domain_key_pem.decode(),
                "csr_pem": csr_pem.decode(),
                "account_key_pem": account_key_pem.decode(),
                "order_url": order.uri,
                "order_uri": order.uri,
                "finalize_url": str(getattr(order.body, 'finalize', '') or ''),
                "auth_urls": [getattr(a, 'uri', None) for a in authz_list],
                "authz_list": authz_list,
                "acme_client": acme_cl,
                "order": order,
                "domains": domain_states,
                "challenges": challenge_infos,
                "created_at": time.time(),
                "status": "pending",
                "worker_running": False,
                "progress_logs": [],
                "progress_text": "Đang chờ bạn cấu hình bản ghi xác thực",
                "current_run_id": _gen_run_id('init'),
            }

        storage_id = _gen_session_id()
        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['storage_id'] = storage_id
            pending_sess = _ssl_sessions.get(session_id)

        pending_record = _build_pending_ssl_record(pending_sess, session_id)
        pending_record['id'] = storage_id
        _acme_worker_pool.submit(_upsert_issued_ssl_record, pending_record)

        _append_session_log(session_id, 'Order ACME đã tạo. Vui lòng thêm bản ghi xác thực.', 'success', force_sync=False)

        return jsonify({
            "session_id": session_id,
            "storage_id": pending_record.get('id'),
            "domain": domain,
            "challenge_type": challenge_type,
            "order_url": order.uri,
            "finalize_url": str(getattr(order.body, 'finalize', '') or ''),
            "auth_urls": [getattr(a, 'uri', None) for a in authz_list],
            "domains": domain_states,
            "challenges": challenge_infos,
            "csr_pem": csr_pem.decode(),
        }), 200

    except ValueError as e:
        logger.warning(f"[ACME] start 400 (ValueError): {request.get_json(silent=True)} -> {e}")
        return jsonify({"error": str(e)}), 400
    except requests.exceptions.RequestException as e:
        logger.error(f"[ACME] Network error: {e}", exc_info=True)
        return jsonify({"error": f"Không thể kết nối đến API của nhà cung cấp SSL (Timeout/Network Error). Vui lòng thử lại sau."}), 504
    except acme.messages.Error as e:
        # F6: không trả str(e) nguyên văn của thư viện ACME (dài, tiếng Anh,
        # lặp sub-problem) — map qua _map_acme_error_message như check/finalize.
        logger.error(f"[ACME] Lỗi từ Let's Encrypt/ZeroSSL: {e}", exc_info=True)
        acme_error = _extract_acme_error_payload(e)
        return jsonify({"error": _map_acme_error_message(acme_error),
                        "acme_error": acme_error}), 400
    except Exception as e:
        logger.error(f"[ACME] start error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/check-challenge', methods=['POST'])
def api_ssl_free_check_challenge():
    """
    Step 3: Pre-check challenge (DNS TXT or HTTP file) before telling LE to validate.
    Body: { session_id }
    Returns: { results: [{domain, type, ok, detail}] }
    """
    try:
        _cleanup_expired_ssl_sessions()
        data = request.get_json(silent=True) or {}
        session_id = data.get('session_id', '')

        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return jsonify({"error": "Session not found or expired"}), 404

        if sess.get('status') in ('processing', 'finalizing'):
            now_ts = time.time()
            last_ts = float(sess.get('last_check_start_ts', 0) or 0)
            # 13/12/2026: tự động mở khóa chỉ khi kẹt quá 100s VÀ worker
            # background không còn chạy. Trước đây mở ở 75s trong khi
            # worker poll authorization tới 90s -> check sau tự mở khóa
            # rồi chạy đè lên worker đang chạy (race). Khi worker còn
            # chạy thì luôn trả busy để client chờ, không mở khóa.
            worker_running = bool(sess.get('worker_running'))
            # last_ts <= 0: session được khôi phục sau khi server restart
            # nên không còn mốc bắt đầu -> coi như kẹt, mở khóa luôn
            # (worker không chạy thì không có gì đang xử lý thật).
            if (not worker_running) and (last_ts <= 0 or (now_ts - last_ts > 100)):
                logger.warning(f"Session {session_id} kẹt processing quá 100s, tự động mở khóa về pending.")
                _set_session_status(session_id, 'pending')
                sess['status'] = 'pending'
            else:
                # 13/12/2026: trả cờ busy riêng (không phải 200 + results
                # rỗng) để client phân biệt "đang bận" với "check xong
                # nhưng 0 kết quả", và kèm kết quả lần check trước để UI
                # không bị xóa trắng trong lúc chờ.
                return jsonify({
                    "status": sess.get('status'),
                    "busy": True,
                    "message": "Session đang xử lý ở background. Vui lòng chờ vài giây...",
                    "results": [],
                    "last_check_results": sess.get('last_check_results') or [],
                    "auth_ns_check": sess.get('auth_ns_check') or [],
                    "domains": sess.get('domains', []),
                    "progress_logs": sess.get('progress_logs', []),
                    "current_run_id": sess.get('current_run_id'),
                }), 200

        new_run_id = _gen_run_id('verify')
        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['current_run_id'] = new_run_id

        challenges = sess['challenges']
        challenge_type = sess['challenge_type']
        results = []
        auth_ns_results = []

        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['last_check_start_ts'] = time.time()
        _set_session_status(session_id, 'processing')
        _append_session_log(session_id, 'Đang pre-check bản ghi xác thực...', 'loading')
        _patch_issued_ssl_record_by_session(session_id, {
            "status": "processing",
        })

        # 13/12/2026 (phase 3): pre-check hỏi trực tiếp nameserver quản
        # lý (authoritative) — đúng cách Let's Encrypt kiểm tra (LE chạy
        # resolver riêng, hỏi thẳng NS quản lý, không dùng Google/
        # Cloudflare/OpenDNS/Quad9). Bỏ hẳn vòng tra 5 resolver công
        # cộng + cache-clear khỏi đường check (chúng chậm — OpenDNS/
        # Quad9 hay timeout — mà LE không bao giờ hỏi tới).
        auth_lookup: Dict[str, dict] = {}
        if challenge_type == 'dns-01':
            dns_info = {}
            for ch in challenges:
                if ch.get('dns_name'):
                    dns_info[ch['dns_name']] = (ch.get('domain') or '', ch.get('dns_value') or '')

            def _check_single_challenge(dname: str):
                ch_domain, expected = dns_info.get(dname, ('', ''))
                return dname, _check_txt_authoritative(dname, expected, ch_domain)

            with ThreadPoolExecutor(max_workers=max(1, len(dns_info))) as pool:
                for dname, res in pool.map(_check_single_challenge, sorted(dns_info)):
                    auth_ns_results.append(res["group"])
                    auth_lookup[dname] = res

        for ch in challenges:
            ch_domain = ch['domain']
            ok = False
            detail = ''

            if challenge_type == 'dns-01':
                expected_value = ch['dns_value']
                dns_name = ch['dns_name']
                try:
                    info = auth_lookup.get(dns_name) or {"values": [], "lookup_error": False,
                                                         "all_ok": False, "group": {}}
                    found_values = info["values"]
                    lookup_error = info["lookup_error"]
                    group = info.get("group") or {}
                    if group.get("fallback"):
                        # Không tìm được NS quản lý: verdict theo DNS công cộng cũ.
                        if lookup_error:
                            # F4: lookup lỗi thì báo rõ, đừng nói 'Tìm được: Không có'.
                            detail = ("Không tra cứu được bản ghi TXT (lỗi DNS — không liên lạc được "
                                      "resolver). Chưa kết luận được bản ghi đã có hay chưa; kiểm tra "
                                      "lại mạng DNS rồi bấm Pre-check lại.")
                        elif expected_value in found_values:
                            ok = True
                            detail = f"Tìm thấy TXT record đúng: {expected_value}"
                        else:
                            detail = f"Chưa thấy giá trị đúng. Tìm được: {found_values or 'Không có'} | Cần: {expected_value}"
                    elif lookup_error:
                        detail = ("Không liên lạc được nameserver quản lý nào của zone "
                                  "(lỗi DNS/timeout). Chưa kết luận được bản ghi đã có hay chưa; "
                                  "kiểm tra lại mạng DNS rồi bấm Pre-check lại.")
                    elif info.get("all_ok"):
                        ok = True
                        ns_list = group.get("nameservers") or []
                        detail = (f"Tìm thấy TXT đúng trên mọi nameserver quản lý "
                                  f"({len(ns_list)} NS): {expected_value}")
                    else:
                        ns_list = group.get("nameservers") or []
                        missing = [n.get("ns") for n in ns_list
                                   if n.get("responded") and not n.get("ok")]
                        detail = (f"Chưa có giá trị đúng trên mọi nameserver quản lý "
                                  f"({', '.join(missing) or '—'} chưa có). "
                                  f"Tìm được: {found_values or 'Không có'} | Cần: {expected_value}")
                except Exception as e:
                    detail = "Không tra cứu được bản ghi TXT (lỗi DNS)."

            else:  # http-01
                file_url = f"http://{ch_domain}{ch['file_path']}"
                expected_content = ch['key_auth']
                try:
                    # 13/12/2026: thử lại 1 lần khi lỗi mạng thoáng qua
                    # (timeout/mất kết nối) — 1 lần chập chờn không được
                    # làm hỏng cả lượt check.
                    resp = None
                    for _attempt in range(2):
                        try:
                            resp = requests.get(file_url, timeout=8, allow_redirects=True)
                            break
                        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                            if _attempt == 1:
                                raise
                            continue
                    if resp.status_code == 404:
                        detail = f"File xác thực không tồn tại (HTTP 404): {file_url}"
                    elif resp.status_code >= 400:
                        detail = f"Truy cập file xác thực lỗi HTTP {resp.status_code}: {file_url}"
                    else:
                        actual = (resp.text or '').strip()
                        if actual == expected_content.strip():
                            ok = True
                            detail = "File truy cập được và nội dung đúng"
                        else:
                            snippet = actual[:120] if actual else '(rỗng)'
                            detail = f"File truy cập được nhưng nội dung sai. Nhận được: {snippet} | Cần: {expected_content[:80]}"
                except requests.exceptions.ConnectionError:
                    detail = f"Không kết nối được tới {file_url}"
                except requests.exceptions.Timeout:
                    detail = f"Timeout khi truy cập {file_url}"
                except Exception as e:
                    detail = f"Lỗi HTTP: {str(e)}"

            results.append({"domain": ch_domain, "type": challenge_type, "ok": ok, "detail": detail,
                            "lookup_error": bool(challenge_type == 'dns-01' and (auth_lookup.get(ch.get('dns_name')) or {}).get('lookup_error'))})

        all_ok = all(r['ok'] for r in results)
        if not all_ok:
            _append_session_log(session_id, f'Pre-check chưa đạt ({sum(1 for x in results if x.get("ok"))}/{len(results)}).', 'error')
            _set_session_status(session_id, 'pending', {
                "last_check_results": results,
                "auth_ns_check": auth_ns_results,
            })
            _patch_issued_ssl_record_by_session(session_id, {
                "status": "pending",
                "last_check_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                "last_check_results": results,
                "auth_ns_check": auth_ns_results,
            })
            # 13/12/2026: ép đồng bộ store ngay (kèm progress_logs) để
            # restart/reload sau đó vẫn còn đủ dữ liệu cho poller.
            _sync_session_to_store(session_id, force=True)
            return jsonify({
                "results": results,
                "all_ok": False,
                "auth_ns_check": auth_ns_results,
                "status": "pending",
            }), 200

        # Step 3b: call challenge only for pending authorizations to avoid malformed
        acme_cl: acme_client.ClientV2 = sess['acme_client']
        authz_list = sess['authz_list']
        account_key = jose.JWKRSA.load(sess['account_key_pem'].encode())

        for authz in authz_list:
            authz_domain = authz.body.identifier.value
            domain_state = next((d for d in sess.get('domains', []) if d.get('domain') == authz_domain), None)
            if domain_state and domain_state.get('status') != 'pending':
                continue
            for ch in authz.body.challenges:
                if ch.chall.typ != challenge_type:
                    continue
                try:
                    acme_cl.answer_challenge(ch, ch.chall.response(account_key))
                except Exception as e:
                    acme_error = _extract_acme_error_payload(e)
                    user_msg = _map_acme_error_message(acme_error)
                    _set_session_status(session_id, 'invalid', {"last_error": acme_error})
                    _append_session_log(session_id, user_msg, 'error')
                    _patch_issued_ssl_record_by_session(session_id, {
                        "status": "invalid",
                        "last_error": acme_error,
                        "last_check_results": results,
                        "auth_ns_check": auth_ns_results,
                    })
                    # 13/12/2026: ép đồng bộ store ngay (xem nhánh trên).
                    _sync_session_to_store(session_id, force=True)
                    return jsonify({
                        "error": user_msg,
                        "acme_error": acme_error,
                        "results": results,
                        "all_ok": False,
                        "status": "invalid",
                    }), 400
                break
        _append_session_log(session_id, 'Pre-check đạt. Đã gửi challenge, bắt đầu xác thực tự động...', 'success')
        _set_session_status(session_id, 'processing', {
            "last_check_results": results,
            "auth_ns_check": auth_ns_results,
        })
        _patch_issued_ssl_record_by_session(session_id, {
            "status": "processing",
            "last_check_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "last_check_results": results,
            "auth_ns_check": auth_ns_results,
        })
        # 13/12/2026: ép đồng bộ store ngay (xem nhánh trên).
        _sync_session_to_store(session_id, force=True)

        try:
            with _ssl_sessions_lock:
                if session_id in _ssl_sessions:
                    if not _ssl_sessions[session_id].get('worker_running'):
                        _ssl_sessions[session_id]['worker_running'] = True
                        _acme_worker_pool.submit(_run_acme_background_flow, session_id)
        except Exception as submit_err:
            # 13/12/2026: pool submit lỗi (vd pool đầy/shutdown) thì trả
            # session về pending thay vì để kẹt ở 'processing' không có
            # worker nào chạy — trước đây user bấm Verify lại cũng bị
            # guard processing chặn nên kẹt cứng.
            logger.error(f"[ACME] không khởi động được worker cho session {session_id}: {submit_err}", exc_info=True)
            with _ssl_sessions_lock:
                if session_id in _ssl_sessions:
                    _ssl_sessions[session_id]['worker_running'] = False
            _set_session_status(session_id, 'pending', {"last_error": {"type": "acme:error:server", "detail": str(submit_err)}})
            _patch_issued_ssl_record_by_session(session_id, {"status": "pending"})
            return jsonify({
                "error": "Không khởi động được tiến trình xác thực nền, vui lòng bấm Pre-check lại.",
                "results": results,
                "all_ok": True,
                "status": "pending",
            }), 500

        return jsonify({
            "results": results,
            "all_ok": True,
            "auth_ok": False,
            "auto_finalized": False,
            "status": "processing",
            "domains": sess.get('domains', []),
            "auth_ns_check": auth_ns_results,
            "progress_logs": sess.get('progress_logs', []),
            "current_run_id": new_run_id,
        }), 200

    except Exception as e:
        logger.error(f"[ACME] check-challenge error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/clear-dns-cache', methods=['POST'])
def api_ssl_free_clear_dns_cache():
    """
    Trigger best-effort DNS cache refresh requests for DNS-01 challenges.
    Body: { session_id }
    """
    try:
        data = request.get_json(silent=True) or {}
        session_id = data.get('session_id', '')

        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return jsonify({"error": "Session not found or expired"}), 404

        if sess.get('challenge_type') != 'dns-01':
            return jsonify({"results": [], "note": "Challenge type is not dns-01"}), 200

        challenges = sess.get('challenges', [])
        dns_names = sorted(set(ch.get('dns_name') for ch in challenges if ch.get('dns_name')))
        refresh_results = []

        for dns_name in dns_names:
            refresh_results.append({
                "dns_name": dns_name,
                "targets": _request_public_dns_cache_clear(dns_name),
            })

        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['dns_cache_clear'] = refresh_results

        _patch_issued_ssl_record_by_session(session_id, {
            "dns_cache_clear": refresh_results,
        })

        return jsonify({"results": refresh_results}), 200
    except Exception as e:
        logger.error(f"[ACME] clear-dns-cache error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/finalize', methods=['POST'])
def api_ssl_free_finalize():
    """
    Step 4: Tell ACME server to validate, poll until valid, download cert.
    Body: { session_id }
    Returns: { certificate, private_key, ca_bundle, full_chain }
    """
    try:
        _cleanup_expired_ssl_sessions()
        data = request.get_json(silent=True) or {}
        session_id = data.get('session_id', '')

        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return jsonify({"error": "Session not found or expired"}), 404

        if sess.get('status') not in ('valid', 'processing', 'finalizing', 'issued'):
            return jsonify({
                "error": "Lỗi: Bạn chưa xác thực bản ghi DNS (Verify). Vui lòng bấm Kiểm tra xác thực (Pre-check) trước khi hoàn tất (finalize)."
            }), 400

        result, finalize_error = _finalize_order_and_collect_cert(session_id, sess)
        if finalize_error:
            mapped_msg = _map_acme_error_message(finalize_error)
            code = 408 if finalize_error.get('type') == 'acme:error:timeout' else 400
            return jsonify({
                "error": mapped_msg,
                "acme_error": finalize_error,
            }), code

        with _ssl_sessions_lock:
            if session_id in _ssl_sessions:
                _ssl_sessions[session_id]['status'] = 'issued'
                _ssl_sessions[session_id]['result'] = result

        _ensure_ssl_store_writable()
        stored_record = _upsert_issued_ssl_record(_build_issued_ssl_record(sess, result))
        result["storage_id"] = stored_record["id"]

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"[ACME] finalize error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/list', methods=['GET'])
def api_ssl_free_list():
    try:
        keyword = request.args.get('q', '').strip().lower()
        with _issued_ssl_store_lock:
            items = _load_issued_ssl_store()

        def _matches(item: dict) -> bool:
            if not keyword:
                return True
            haystacks = [item.get('domain', ''), item.get('issuer', ''), item.get('subject', '')]
            haystacks.extend(item.get('sans', []))
            return any(keyword in (h or '').lower() for h in haystacks)

        filtered = [
            {
                "id": item.get("id"),
                "domain": item.get("domain"),
                "sans": item.get("sans", []),
                "issued_at": item.get("issued_at"),
                "valid_to": item.get("valid_to"),
                "issuer": item.get("issuer"),
                "challenge_type": item.get("challenge_type"),
                "provider": item.get("provider", "letsencrypt"),
                "status": item.get("status", "issued"),
                "session_id": item.get("session_id"),
                "created_at": item.get("created_at"),
            }
            for item in items if _matches(item)
        ]
        return jsonify({"items": filtered, "count": len(filtered)}), 200
    except Exception as e:
        logger.error(f"[ACME] list error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/item/<item_id>', methods=['GET'])
def api_ssl_free_get_item(item_id):
    try:
        with _issued_ssl_store_lock:
            items = _load_issued_ssl_store()
        item = next((x for x in items if x.get('id') == item_id), None)
        if not item:
            return jsonify({"error": "Stored SSL item not found"}), 404
        return jsonify(item), 200
    except Exception as e:
        logger.error(f"[ACME] get-item error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/item/<item_id>', methods=['DELETE'])
def api_ssl_free_delete_item(item_id):
    try:
        with _issued_ssl_store_lock:
            items = _load_issued_ssl_store()
            deleted = next((x for x in items if x.get('id') == item_id), None)
            if deleted is None:
                return jsonify({"error": "Stored SSL item not found"}), 404
            new_items = [x for x in items if x.get('id') != item_id]
            _save_issued_ssl_store(new_items, _allow_empty=True)
        # 13/12/2026: xóa luôn session trong bộ nhớ (mọi key alias) để
        # session đã xóa thật sự biến mất — trước đây chỉ xóa bản ghi
        # store, session trong bộ nhớ còn sống nên start lại domain đó
        # sẽ reuse session đã xóa (idempotency) và restore sau restart
        # mới thấy nó mất. (Ngoại lệ hiếm: worker đang chạy cho session
        # này vẫn giữ tham chiếu riêng và có thể tạo lại bản ghi khi
        # cấp cert xong — chấp nhận được vì cert đã cấp thành công.)
        _deleted_sid = deleted.get('session_id')
        with _ssl_sessions_lock:
            target = next((s for s in _ssl_sessions.values()
                           if s.get('storage_id') == item_id
                           or (_deleted_sid and s.get('session_id') == _deleted_sid)), None)
            if target is not None:
                for _k in [k for k, v in _ssl_sessions.items() if v is target]:
                    _ssl_sessions.pop(_k, None)
        return jsonify({"message": "Deleted successfully"}), 200
    except Exception as e:
        logger.error(f"[ACME] delete-item error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/save-to-catalog', methods=['POST'])
def api_ssl_free_save_to_catalog():
    """Lưu 3 file (private.key / cert.crt / cabundle.crt) của SSL miễn phí vào
    ~/Desktop/ssl/<domain> — đúng chuẩn thư mục SSL khác để tab Cài SSL dùng ngay.
    Ưu tiên dữ liệu trong store theo item_id; fallback payload client gửi lên."""
    try:
        data = request.get_json(silent=True) or {}
        item_id = str(data.get('item_id') or '').strip()
        domain = str(data.get('domain') or '').strip().lower().rstrip('.')
        cert_text = str(data.get('certificate') or '')
        key_text = str(data.get('private_key') or '')
        bundle_text = str(data.get('ca_bundle') or '')

        # Có item_id → lấy từ store (nguồn chuẩn); không có → dùng payload
        if item_id:
            with _issued_ssl_store_lock:
                items = _load_issued_ssl_store()
            item = next((x for x in items if str(x.get('id')) == item_id), None)
            if not item:
                return jsonify({"error": "Stored SSL item not found"}), 404
            domain = str(item.get('domain') or '').strip().lower().rstrip('.') or domain
            cert_text = item.get('certificate') or cert_text
            key_text = item.get('private_key') or key_text
            bundle_text = item.get('ca_bundle') or bundle_text

        # Tên thư mục phải là hostname an toàn (chặn path traversal)
        if not re.fullmatch(r'(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+', domain or ''):
            return jsonify({"error": f"Domain không hợp lệ để đặt tên thư mục: {domain!r}"}), 400

        cert_blocks = [_canonical_cert_block(m.group(0))
                       for m in _PEM_CERT_BLOCK_RE.finditer(cert_text or '')]
        if not cert_blocks:
            return jsonify({"error": "Certificate không có khối PEM hợp lệ để lưu."}), 400
        if not (key_text or '').strip():
            return jsonify({"error": "Thiếu Private Key để lưu."}), 400
        try:
            _check_key_matches_cert(key_text, cert_blocks[0])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        # Cert phải phủ domain — cùng chuẩn kiểm tra như luồng cài SSL
        leaf_obj = x509.load_pem_x509_certificate(
            (cert_blocks[0] + '\n').encode('utf-8'), default_backend())
        try:
            _check_cert_covers_domain(leaf_obj, domain)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        # ca_bundle: bỏ khối trùng leaf / trùng nhau — mỗi thư mục SSL khác cũng chỉ chứa chain sạch
        leaf_der = leaf_obj.public_bytes(serialization.Encoding.DER)
        bundle_blocks, seen_der = [], set()
        for match in _PEM_CERT_BLOCK_RE.finditer(bundle_text or ''):
            block = _canonical_cert_block(match.group(0))
            try:
                der = x509.load_pem_x509_certificate(
                    (block + '\n').encode('utf-8'), default_backend()
                ).public_bytes(serialization.Encoding.DER)
            except Exception:
                continue
            if der == leaf_der or der in seen_der:
                continue
            seen_der.add(der)
            bundle_blocks.append(block)

        base_dir = os.path.abspath(os.path.expanduser(SSL_CATALOG_DEFAULT_DIR))
        folder = os.path.join(base_dir, domain)
        overwritten = os.path.isdir(folder)

        outgoing = (
            ('private.key', _normalize_pem_text(key_text), 0o600),
            ('cert.crt', '\n'.join(cert_blocks) + '\n', 0o644),
            ('cabundle.crt', ('\n'.join(bundle_blocks) + '\n') if bundle_blocks else '', 0o644),
        )
        try:
            os.makedirs(folder, exist_ok=True)
            for name, content, mode in outgoing:
                path = os.path.join(folder, name)
                tmp_path = path + '.tmp-save'
                with open(tmp_path, 'w', encoding='utf-8', newline='\n') as handle:
                    handle.write(content)
                os.chmod(tmp_path, mode)
                os.replace(tmp_path, path)
            # Đọc lại xác nhận ghi đúng + key khớp cert đã ghi (cùng chuẩn kiểm tra luồng cài SSL)
            with open(os.path.join(folder, 'cert.crt'), 'r', encoding='utf-8') as handle:
                wrote_cert = handle.read()
            with open(os.path.join(folder, 'private.key'), 'r', encoding='utf-8') as handle:
                wrote_key = handle.read()
            _check_key_matches_cert(wrote_key, wrote_cert)
        except Exception as exc:
            return jsonify({"error": f"Không ghi được vào {folder}: {exc}"}), 500

        domains, not_after = _ssl_cert_domains(cert_text)
        logger.info(f"[ACME] save-to-catalog: {domain} -> {folder} (overwrite={overwritten})")
        return jsonify({
            "ok": True,
            "folder": folder,
            "domain": domain,
            "files": [name for name, _, _ in outgoing],
            "overwritten": overwritten,
            "domains": domains,
            "not_after": not_after,
        }), 200
    except Exception as e:
        logger.error(f"[ACME] save-to-catalog error: {e}", exc_info=True)
        return _api_error(e)


@app.route('/api/ssl-free/session/<session_id>/status', methods=['GET'])
def api_ssl_free_session_status(session_id):
    try:
        _cleanup_expired_ssl_sessions()
        sess = _get_or_restore_ssl_session(session_id)
        if not sess:
            return jsonify({"error": "Session not found or expired"}), 404

        payload = {
            "session_id": session_id,
            "storage_id": sess.get('storage_id'),
            "status": sess.get('status', 'pending'),
            "domains": sess.get('domains', []),
            "progress_logs": sess.get('progress_logs', []),
            "progress_text": sess.get('progress_text'),
            "last_error": sess.get('last_error'),
            "current_run_id": sess.get('current_run_id'),
            # 13/12/2026: poller cần kết quả lần check trước để vẽ lại
            # sau mỗi lần poll — trước đây status không trả 2 trường này
            # nên kết quả pre-check bị poller xóa sau ~2s.
            "last_check_results": sess.get('last_check_results') or [],
            "auth_ns_check": sess.get('auth_ns_check') or [],
            "result": sess.get('result') if sess.get('status') == 'issued' else None,
        }
        return jsonify(payload), 200
    except Exception as e:
        logger.error(f"[ACME] session-status error: {e}", exc_info=True)
        return _api_error(e)


if __name__ == '__main__':
    print("⚡ DNS Checker Tool - Ultra Fast Mode")
    port = int(os.environ.get('PORT', 2803))
    debug_mode = os.environ.get('FLASK_DEBUG', '0') == '1'
    print(f"📍 Open: http://localhost:{port}")
    app.run(debug=debug_mode, host='0.0.0.0', port=port, threaded=True, use_reloader=False)
