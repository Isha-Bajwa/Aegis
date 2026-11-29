"""Threat-intelligence engine: fan-out to every applicable source, never raise."""
from ..config import demo_mode
from . import abuseipdb, demo, ml_classifier, urlhaus, virustotal
from .base import cached, make_result

PROVIDERS = [virustotal, urlhaus, abuseipdb]


def collect(ind: dict) -> list:
    sim = demo_mode()
    if not ind.get("lookup_allowed", True) and not sim:
        return [make_result("AEGIS", ind, "skipped", ind.get("note") or "Lookup skipped.")]
    out = []
    for p in PROVIDERS:
        if ind["type"] not in p.SUPPORTS:
            continue
        try:
            if sim:
                out.append(demo.lookup(p.SOURCE, ind))
            elif not p.configured():
                out.append(make_result(p.SOURCE, ind, "not_configured", "API key not configured."))
            else:
                out.append(cached(p.SOURCE, ind, p.lookup))
        except Exception as e:  # a connector bug must never break an investigation
            out.append(make_result(p.SOURCE, ind, "error", f"connector failure: {type(e).__name__}",
                                   error=type(e).__name__))

    # ML phishing classifier — URL only, never makes network requests
    if ind["type"] == "url":
        try:
            ml_result = ml_classifier.query(ind["value"], ind["type"])
            if ml_result is not None:
                out.append(ml_result)
        except Exception:
            pass  # ML errors must never break an investigation

    return out
