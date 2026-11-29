"""SIMULATED intelligence for offline demos/tests. Never mixed with live data; always flagged."""
import hashlib

from .base import make_result, now_iso

BAD_WORDS = ("malicious", "phish", "evil", "malware", "badhost", "suspicious", "scam")


def _seed(v):
    return int(hashlib.sha256(v.encode()).hexdigest()[:8], 16)


def _bad_text(v):
    return any(w in v.lower() for w in BAD_WORDS)


def ip_for_domain(domain):
    base = 10 + (_seed(domain) % 100) * 2  # even
    return f"203.0.113.{base if _bad_text(domain) else base + 1}"


def _ip_bad(ip):
    return int(ip.rsplit(".", 1)[-1]) % 2 == 0


def _is_bad(ind):
    v = ind["value"]
    return _ip_bad(v) if ind["type"] == "ip" else _bad_text(v)


def lookup(source, ind):
    bad, t, v = _is_bad(ind), ind["type"], ind["value"]
    s = _seed(v)
    src = f"{source} (simulated)"
    ts = now_iso()
    if source == "VirusTotal":
        mal = 6 + s % 9 if bad else 0
        sus = 2 if bad else 0
        sig = {"malicious": mal, "suspicious": sus, "harmless": 62 - mal, "undetected": 12, "total": 76,
               "reputation": -20 if bad else 0, "last_analysis": ts}
        related = []
        if t == "domain":
            related.append({"type": "ip", "value": ip_for_domain(v), "relation": "resolves_to", "from_input": True,
                            "timestamp": ts, "confidence": "reported", "evidence": "Simulated passive-DNS record"})
        if t == "ip" and bad:
            for n in (1, 2):
                related.append({"type": "domain", "value": f"promo-{s % 90 + n}.badhost.example", "relation": "resolves_to",
                                "from_input": False, "timestamp": ts, "confidence": "reported",
                                "evidence": "Simulated passive-DNS record"})
        return make_result(src, ind, "ok" if bad else "not_found",
                           f"{mal} malicious / {sus} suspicious of 76 engines." if bad else "No detections (simulated).",
                           sig, {"note": "SIMULATED DATA"}, related, simulated=True)
    if source == "URLhaus":
        if not bad:
            return make_result(src, ind, "not_found", "Not listed (simulated).", simulated=True)
        return make_result(src, ind, "ok", "Listed in URLhaus (simulated, status: online, threat: malware_download).",
                           {"listed": True, "online": True}, {"note": "SIMULATED DATA"}, simulated=True)
    if source == "AbuseIPDB":
        if not bad:
            return make_result(src, ind, "not_found", "No abuse reports (simulated).", simulated=True)
        return make_result(src, ind, "ok", "Abuse confidence 87% from 41 reports (simulated).",
                           {"confidence": 87, "total_reports": 41, "last_reported": ts}, {"note": "SIMULATED DATA"},
                           simulated=True)
    return make_result(src, ind, "not_found", "", simulated=True)
