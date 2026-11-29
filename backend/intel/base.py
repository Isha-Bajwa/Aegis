"""Shared HTTP helper, caching and the normalised result format for all intel sources."""
import threading
import time
from datetime import datetime, timezone

import requests

from ..config import cfg_int

_session = requests.Session()
_session.headers["User-Agent"] = "AEGIS-ThreatIntel/1.0"
_cache: dict = {}
_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def epoch_iso(ts):
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, OSError):
        return None


def make_result(source, ind, status, summary="", signals=None, details=None,
                related=None, error=None, simulated=False) -> dict:
    """status: ok | not_found | error | rate_limited | not_configured | skipped"""
    return {
        "source": source, "indicator_id": ind["id"], "status": status,
        "queried_at": now_iso(), "summary": summary, "signals": signals or {},
        "details": details or {}, "related": related or [], "error": error,
        "simulated": simulated,
    }


def request_json(method, url, **kw):
    """Return (http_code | None, json | None, error | None). Never raises."""
    kw.setdefault("timeout", cfg_int("AEGIS_HTTP_TIMEOUT", 15))
    kw.setdefault("allow_redirects", False)
    try:
        r = _session.request(method, url, **kw)
    except requests.Timeout:
        return None, None, "request timed out"
    except requests.RequestException as e:
        return None, None, f"network error: {type(e).__name__}"
    if len(r.content) > 2_000_000:
        return r.status_code, None, "response exceeded 2 MB safety limit"
    try:
        js = r.json()
    except ValueError:
        js = None
    return r.status_code, js, None


def status_from_http(code, err):
    if err:
        return "error", err
    if code == 200:
        return "ok", None
    if code == 404:
        return "not_found", None
    if code in (401, 403):
        return "error", "authentication failed - check the API key"
    if code == 429:
        return "rate_limited", "API rate limit reached"
    return "error", f"unexpected HTTP status {code}"


def cached(source, ind, fn):
    key = (source, ind["type"], ind["value"])
    ttl = cfg_int("AEGIS_CACHE_TTL", 600)
    with _lock:
        hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    res = fn(ind)
    if res["status"] in ("ok", "not_found"):
        with _lock:
            _cache[key] = (time.time(), res)
    return res
