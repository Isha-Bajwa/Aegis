"""Central configuration. Secrets come only from environment variables / .env."""
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / ".env")
except ImportError:  # python-dotenv optional
    pass

ROOT = Path(__file__).resolve().parent.parent


def data_dir() -> Path:
    p = Path(os.getenv("AEGIS_DATA_DIR", ROOT / "data"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def cfg(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def cfg_int(name: str, default: int) -> int:
    try:
        return int(cfg(name, str(default)))
    except ValueError:
        return default


def cfg_bool(name: str, default: bool = False) -> bool:
    return cfg(name, str(default)).lower() in {"1", "true", "yes", "on"}


SOURCE_KEYS = {
    "VirusTotal": "VIRUSTOTAL_API_KEY",
    "URLhaus": "URLHAUS_API_KEY",
    "AbuseIPDB": "ABUSEIPDB_API_KEY",
}


def configured_sources() -> list:
    return [s for s, k in SOURCE_KEYS.items() if cfg(k)]


def demo_mode() -> bool:
    """AEGIS_DEMO=true/false forces a mode; 'auto' uses demo only if no keys exist."""
    v = cfg("AEGIS_DEMO", "auto").lower()
    if v in {"1", "true", "yes", "on"}:
        return True
    if v in {"0", "false", "no", "off"}:
        return False
    return not configured_sources()


# Project-defined (NOT a universal standard) risk model. Override via AEGIS_RISK_WEIGHTS.
DEFAULT_WEIGHTS = {
    "vt_malicious_per_engine": 8,
    "vt_malicious_cap": 40,
    "vt_suspicious_per_engine": 3,
    "vt_suspicious_cap": 10,
    "urlhaus_listed": 35,
    "urlhaus_online": 10,
    "abuse_confidence_factor": 0.4,
    "abuse_cap": 40,
    "abuse_recent_report": 5,
    "recent_days": 30,
    "neighbor_high_risk": 10,
    "neighbor_cap": 15,
    "neighbor_threshold": 60,
    "ml_cap": 35,
    "ml_confidence_weight": 40,
}

BANDS = [(80, "Critical"), (60, "High"), (30, "Medium"), (0, "Low")]


def risk_weights() -> dict:
    w = dict(DEFAULT_WEIGHTS)
    raw = cfg("AEGIS_RISK_WEIGHTS")
    if raw:
        try:
            w.update({k: v for k, v in json.loads(raw).items() if k in w})
        except (ValueError, AttributeError):
            pass
    return w


def session_secret() -> bytes:
    """Return a persistent server-side HMAC secret for signing session tokens."""
    env = cfg("AEGIS_SESSION_SECRET")
    if env:
        return env.encode("utf-8")
    sec_file = data_dir() / ".session_secret"
    if sec_file.exists():
        return sec_file.read_text(encoding="utf-8").strip().encode("utf-8")
    val = secrets.token_hex(32)
    sec_file.write_text(val, encoding="utf-8")
    return val.encode("utf-8")


def sign_session(user_id: str) -> str:
    uid = (user_id or "guest").strip()
    sig = hmac.new(session_secret(), uid.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{uid}.{sig}"


def verify_session(token: str):
    if not token or "." not in token:
        return None
    uid, sig = token.rsplit(".", 1)
    expected = hmac.new(session_secret(), uid.encode("utf-8"), hashlib.sha256).hexdigest()
    return uid if hmac.compare_digest(sig, expected) else None
