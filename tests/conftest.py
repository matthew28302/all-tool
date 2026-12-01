"""Shared pytest fixtures for all-tool tests (chỉ chạy local, không cần server thật)."""
import os
import sys

# Repo root (chứa app.py) vào sys.path để `import app` chạy được.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Đảm bảo test không vô tình bật auth token.
os.environ.pop('ALLTOOL_API_TOKEN', None)
