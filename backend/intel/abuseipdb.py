"""AbuseIPDB connector: IP reputation reports."""
from ..config import cfg
from .base import make_result, request_json, status_from_http

SOURCE = "AbuseIPDB"
SUPPORTS = {"ip"}
URL = "https://api.abuseipdb.com/api/v2/check"


def configured() -> bool:
    return bool(cfg("ABUSEIPDB_API_KEY"))


def lookup(ind):
    code, js, err = request_json(
        "GET", URL, headers={"Key": cfg("ABUSEIPDB_API_KEY"), "Accept": "application/json"},
        params={"ipAddress": ind["value"], "maxAgeInDays": 90})
    status, msg = status_from_http(code, err)
    if status != "ok":
        return make_result(SOURCE, ind, status, msg or "", error=msg)
    d = (js or {}).get("data") or {}
    score, reports = int(d.get("abuseConfidenceScore") or 0), int(d.get("totalReports") or 0)
    signals = {"confidence": score, "total_reports": reports, "last_reported": d.get("lastReportedAt")}
    details = {k: d.get(k) for k in ("countryCode", "isp", "usageType", "domain", "isTor") if d.get(k) is not None}
    status = "ok" if reports or score else "not_found"
    summary = (f"Abuse confidence {score}% from {reports} report(s) in the last 90 days."
               if status == "ok" else "No abuse reports in the last 90 days.")
    return make_result(SOURCE, ind, status, summary, signals, details)
