# SAFE EXAMPLE — the clean counterpart to vulnerable.py.
# This file should produce ZERO confirmed findings from nox-shield.
import hashlib
import os
import secrets
import sqlite3

import requests

API_KEY = os.environ["MY_APP_API_KEY"]
SECRET_KEY = os.environ["MY_APP_SECRET_KEY"]


def hash_password(password: str) -> str:
    # SHA-256 for a checksum-style use; real password hashing
    # should use bcrypt/argon2 — see the README.
    return hashlib.sha256(password.encode()).hexdigest()


def make_token() -> str:
    return secrets.token_urlsafe(32)


def get_user(conn: sqlite3.Connection, user_id: int):
    # Parameterised query — no string interpolation into SQL.
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def fetch_status():
    return requests.get("https://example.com/api", timeout=10)


def open_report(base_dir: str, name: str) -> str:
    # Path is resolved against a base directory; '..' cannot escape it.
    from pathlib import Path
    path = (Path(base_dir) / name).resolve()
    if not str(path).startswith(str(Path(base_dir).resolve())):
        raise ValueError("Invalid path")
    return path.read_text(encoding="utf-8")
