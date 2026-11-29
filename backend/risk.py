"""Transparent, rule-based risk scoring. Every point added carries a reason, source and time."""
from datetime import datetime, timedelta, timezone

from .config import BANDS, risk_weights

ANSWERED = ("ok", "not_found")
GAP = ("error", "rate_limited", "not_configured")
EICAR_HASHES = {
    "44d88612fea8a8a36de82e1278abb02f",
    "3395856ce81f2b7382dee72602f798b642f14140",
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
}


def label_for(score: int) -> str:
    return next(lbl for floor, lbl in BANDS if score >= floor)


def _recent(ts, days):
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - dt <= timedelta(days=days)
    except (TypeError, ValueError):
        return False


def score_indicator(ind: dict, results: list, w: dict = None) -> dict:
    w = w or risk_weights()
    reasons, gaps = [], []
    answered = [r for r in results if r["status"] in ANSWERED]
    for r in results:
        if r["status"] in GAP:
            gaps.append({"source": r["source"], "status": r["status"], "text": r.get("error") or r["summary"]})
        elif r["status"] == "skipped":
            gaps.append({"source": r["source"], "status": "skipped", "text": r["summary"]})

    def add(points, text, r):
        if points > 0:
            reasons.append({"points": round(points), "text": text, "source": r["source"], "time": r["queried_at"]})

    for r in answered:
        s = r["signals"]
        name = r["source"].split(" (")[0]
        if name == "VirusTotal" and s:
            m, sus, tot = s.get("malicious", 0), s.get("suspicious", 0), s.get("total", 0)
            add(min(w["vt_malicious_cap"], m * w["vt_malicious_per_engine"]),
                f"{m} of {tot} VirusTotal engines flagged it as malicious", r)
            add(min(w["vt_suspicious_cap"], sus * w["vt_suspicious_per_engine"]),
                f"{sus} VirusTotal engines flagged it as suspicious", r)
        elif name == "URLhaus" and s.get("listed"):
            add(w["urlhaus_listed"], "Listed in URLhaus as associated with malware distribution", r)
            if s.get("online"):
                add(w["urlhaus_online"], "URLhaus reports malicious content currently online", r)
        elif name == "AbuseIPDB" and s:
            c = s.get("confidence", 0)
            add(min(w["abuse_cap"], c * w["abuse_confidence_factor"]),
                f"AbuseIPDB abuse confidence {c}% ({s.get('total_reports', 0)} reports)", r)
            if c > 0 and s.get("total_reports") and _recent(s.get("last_reported"), w["recent_days"]):
                add(w["abuse_recent_report"], f"Reported within the last {w['recent_days']} days", r)
        elif name == "AEGIS ML" and s.get("phishing_prob") is not None:
            p = s["phishing_prob"]
            if p >= 0.55:
                pts = min(w.get("ml_cap", 35), round(p * w.get("ml_confidence_weight", 40)))
                add(pts, f"ML classifier (PhiUSIIL): {p*100:.0f}% phishing probability", r)
    flagged_sources = {r["source"] for r in reasons}
    clean_sources = [r["source"] for r in answered if r["source"] not in flagged_sources]
    conflicts = []
    if flagged_sources and clean_sources:
        conflicts.append(
            f"Flagged by {', '.join(sorted(flagged_sources))}, while {', '.join(sorted(clean_sources))} reported no findings."
        )
    out = _finish(reasons, gaps, answered, conflicts)
    if ind.get("type") == "hash" and ind.get("value") in EICAR_HASHES:
        eicar_note = "Standard EICAR antivirus test-file signature (benign test string, not real malware)."
        out["note"] = f"{eicar_note} {out['note']}".strip()
    return out


def _finish(reasons, gaps, answered, conflicts):
    score = min(100, sum(r["points"] for r in reasons))
    n = len({r["source"] for r in answered})
    if not answered:
        label, note, conf = "Unknown", "No source answered, so no risk assessment is possible. This is NOT a safety verdict.", "None"
    else:
        label = label_for(score)
        conf = "High" if (n >= 2 and not conflicts) else ("Medium" if n >= 2 or not conflicts else "Low")
        note = (f"No malicious reports found in {n} queried source(s). Absence of reports is not proof of safety."
                if score == 0 else "")
        if conflicts:
            note = (note + " " if note else "") + "Conflicting intelligence detected across sources."
    return {"score": score, "label": label, "reasons": reasons, "gaps": gaps, "conflicts": conflicts,
            "sources_answered": n, "data_confidence": conf, "note": note}


def apply_neighbor_risk(scores: dict, relations: list, w: dict = None) -> None:
    """Add bounded risk for links to high-risk indicators without double-counting already high-risk items."""
    w = w or risk_weights()
    snapshot = {k: v["score"] for k, v in scores.items() if v["label"] != "Unknown"}
    seen_pairs = set()
    for rel in relations:
        if rel["evidence_source"] in ("parsing", "submitted log"):
            continue
        for me, other in ((rel["source_id"], rel["target_id"]), (rel["target_id"], rel["source_id"])):
            if (me, other) in seen_pairs:
                continue
            if me in scores and scores[me]["label"] != "Unknown" and snapshot.get(me, 0) < w["neighbor_threshold"] and snapshot.get(other, 0) >= w["neighbor_threshold"]:
                seen_pairs.add((me, other))
                sc = scores[me]
                used = sum(r["points"] for r in sc["reasons"] if r["source"] == "AEGIS correlation")
                pts = min(w["neighbor_high_risk"], w["neighbor_cap"] - used)
                if pts > 0:
                    sc["reasons"].append({
                        "points": pts, "source": "AEGIS correlation", "time": rel.get("timestamp") or "",
                        "text": f"Linked ({rel['relation'].replace('_', ' ')}, {rel['confidence']}) to a high-risk indicator",
                        "linked_to": other})
                    sc["score"] = min(100, sc["score"] + pts)
                    sc["label"] = label_for(sc["score"])
                    if sc["label"] != "Unknown":
                        sc["label"] = label_for(sc["score"])
