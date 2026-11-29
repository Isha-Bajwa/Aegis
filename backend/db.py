"""SQLite persistence with per-user investigation isolation and PBKDF2 account auth."""
import hashlib
import hmac
import json
import os
import sqlite3
from datetime import datetime, timezone

from .config import data_dir


def _conn():
    c = sqlite3.connect(data_dir() / "aegis.db", timeout=30.0)
    c.execute("PRAGMA journal_mode=WAL;")
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, created_at TEXT NOT NULL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS investigations(
        id TEXT PRIMARY KEY, created_at TEXT, title TEXT, risk_score INTEGER,
        risk_label TEXT, payload TEXT, user_id TEXT NOT NULL DEFAULT 'guest')""")
    cols = {r[1] for r in c.execute("PRAGMA table_info(investigations)").fetchall()}
    if "user_id" not in cols:
        c.execute("ALTER TABLE investigations ADD COLUMN user_id TEXT NOT NULL DEFAULT 'guest'")
    return c


def _hash_pw(password: str, salt: bytes = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${dk.hex()}"


def register_user(username: str, password: str) -> str:
    u = (username or "").strip().lower()
    if len(u) < 3 or len(u) > 32 or not u.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Username must be 3-32 alphanumeric characters (_ or - allowed).")
    if not password or len(password) < 6:
        raise ValueError("Password must be at least 6 characters.")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with _conn() as c:
            c.execute("INSERT INTO users(username, pw_hash, created_at) VALUES(?,?,?)", (u, _hash_pw(password), now))
    except sqlite3.IntegrityError:
        raise ValueError("Username already exists.")
    return u


def authenticate_user(username: str, password: str):
    u = (username or "").strip().lower()
    if not u or not password:
        return None
    with _conn() as c:
        row = c.execute("SELECT pw_hash FROM users WHERE username=?", (u,)).fetchone()
    if not row or "$" not in row[0]:
        return None
    salt_hex, dk_hex = row[0].split("$", 1)
    candidate = _hash_pw(password, bytes.fromhex(salt_hex)).split("$", 1)[1]
    return u if hmac.compare_digest(candidate, dk_hex) else None


def save(result: dict, user_id: str = "guest") -> None:
    uid = (user_id or "guest").strip()
    with _conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO investigations(id, created_at, title, risk_score, risk_label, payload, user_id) "
            "VALUES(?,?,?,?,?,?,?)",
            (result["id"], result["created_at"], result["title"], result["summary"]["overall_score"],
             result["summary"]["overall_label"], json.dumps(result), uid),
        )


def list_recent(limit: int = 30, user_id: str = "guest") -> list:
    uid = (user_id or "guest").strip()
    with _conn() as c:
        rows = c.execute(
            "SELECT id, created_at, title, risk_score, risk_label FROM investigations "
            "WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            (uid, limit),
        ).fetchall()
    return [dict(zip(("id", "created_at", "title", "risk_score", "risk_label"), r)) for r in rows]


def list_payloads(limit: int = 50, user_id: str = "guest") -> list:
    uid = (user_id or "guest").strip()
    with _conn() as c:
        rows = c.execute(
            "SELECT payload FROM investigations WHERE user_id=? ORDER BY created_at DESC LIMIT ?",
            (uid, limit),
        ).fetchall()
    return [json.loads(r[0]) for r in rows]


def get(inv_id: str, user_id: str = None):
    with _conn() as c:
        if user_id is not None:
            row = c.execute("SELECT payload FROM investigations WHERE id=? AND user_id=?", (inv_id, user_id)).fetchone()
        else:
            row = c.execute("SELECT payload FROM investigations WHERE id=?", (inv_id,)).fetchone()
    return json.loads(row[0]) if row else None


def delete(inv_id: str, user_id: str = None) -> bool:
    with _conn() as c:
        if user_id is not None:
            cur = c.execute("DELETE FROM investigations WHERE id=? AND user_id=?", (inv_id, user_id))
        else:
            cur = c.execute("DELETE FROM investigations WHERE id=?", (inv_id,))
    return cur.rowcount > 0
