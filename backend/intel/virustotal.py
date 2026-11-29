"""VirusTotal v3 connector (URL / domain / IP / file hash reputation + passive DNS)."""
import base64

from ..config import cfg
from .base import epoch_iso, make_result, request_json, status_from_http

SOURCE = "VirusTotal"
SUPPORTS = {"url", "domain", "ip", "hash"}
BASE = "https://www.virustotal.com/api/v3/"


def configured() -> bool:
    return bool(cfg("VIRUSTOTAL_API_KEY"))


def lookup(ind):
    headers = {"x-apikey": cfg("VIRUSTOTAL_API_KEY"), "accept": "application/json"}
    t, v = ind["type"], ind["value"]
    path = {
        "url": "urls/" + base64.urlsafe_b64encode(v.encode()).decode().strip("="),
        "domain": f"domains/{v}", "ip": f"ip_addresses/{v}", "hash": f"files/{v}",
    }[t]
    code, js, err = request_json("GET", BASE + path, headers=headers)
    status, msg = status_from_http(code, err)
    if status != "ok":
        s = "No record found for this indicator." if status == "not_found" else (msg or "")
        return make_result(SOURCE, ind, status, summary=s, error=msg)
    attrs = ((js or {}).get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    num = lambda k: int(stats.get(k, 0) or 0)  # noqa: E731
    mal, sus, har, und = num("malicious"), num("suspicious"), num("harmless"), num("undetected")
    total = mal + sus + har + und + num("timeout")
    signals = {"malicious": mal, "suspicious": sus, "harmless": har, "undetected": und, "total": total,
               "reputation": attrs.get("reputation"), "last_analysis": epoch_iso(attrs.get("last_analysis_date"))}
    details = {k: attrs.get(k) for k in ("as_owner", "country", "categories", "tags", "meaningful_name") if attrs.get(k)}
    related = []
    if t in ("domain", "ip"):
        rp = f"domains/{v}/resolutions" if t == "domain" else f"ip_addresses/{v}/resolutions"
        c2, j2, _ = request_json("GET", BASE + rp, headers=headers, params={"limit": 10})
        if c2 == 200 and isinstance(j2, dict):
            for item in (j2.get("data") or [])[:10]:
                a = item.get("attributes") or {}
                if t == "domain" and a.get("ip_address"):
                    related.append({"type": "ip", "value": a["ip_address"], "relation": "resolves_to",
                                    "from_input": True, "timestamp": epoch_iso(a.get("date")),
                                    "confidence": "reported", "evidence": "VirusTotal passive-DNS resolution"})
                elif t == "ip" and a.get("host_name"):
                    related.append({"type": "domain", "value": a["host_name"], "relation": "resolves_to",
                                    "from_input": False, "timestamp": epoch_iso(a.get("date")),
                                    "confidence": "reported", "evidence": "VirusTotal passive-DNS resolution"})
    summary = f"{mal} malicious / {sus} suspicious out of {total} engines."
    return make_result(SOURCE, ind, "ok", summary, signals, details, related)
