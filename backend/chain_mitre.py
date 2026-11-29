"""Evidence-based Attack Timeline Reconstruction and conservative MITRE ATT&CK Mapping.

Stages are marked Observed, Inferred, or Unknown — never presented as a confirmed chronological attack.
MITRE techniques are only assigned when direct behavioral evidence supports them.
"""


def build_attack_chain(indicators: list, relations: list, events: list, patterns: list, evidence: list = None) -> list:
    """Map collected evidence into a 5-stage evidence timeline (Observed / Inferred / Unknown)."""
    by_type = {}
    for i in indicators:
        by_type.setdefault(i["type"], []).append(i)

    has_email_lure = any(p["category"] in ("Email Header", "Language") for p in patterns)
    has_attachment = any(p["category"] == "Attachment" for p in patterns)
    high_risk = [i for i in indicators if (i.get("risk") or {}).get("score", 0) >= 60]
    high_risk_ids = {i["id"] for i in high_risk}
    inferred_rels = [r for r in relations if r.get("confidence") == "inferred"]

    # Impact requires actual log-event activity involving a flagged high-risk indicator — never score alone.
    impact_events = [
        r for r in relations
        if r.get("relation") == "appears_in" and r.get("source_id") in high_risk_ids
    ]

    ev_list = evidence or []

    def _ev_ids(types):
        ids = {i["id"] for t in types for i in by_type.get(t, [])}
        return [e["id"] for e in ev_list if e["indicator_id"] in ids][:6]

    def _top_label(items):
        if not items:
            return None
        best = max(items, key=lambda x: (x.get("risk") or {}).get("score", -1))
        sc = (best.get("risk") or {}).get("score", 0)
        lbl = (best.get("risk") or {}).get("label", "Unknown")
        return f"{best['value'][:28]} ({lbl} {sc}/100)"

    infra_items = by_type.get("domain", []) + by_type.get("ip", [])
    infra_status = "Observed" if infra_items else ("Inferred" if inferred_rels else "Unknown")

    if impact_events:
        impact_status = "Inferred"
        impact_detail = f"High-risk indicator(s) appeared in {len(impact_events)} log event(s); inspect internal logs to confirm impact"
    elif high_risk:
        impact_status = "Unknown"
        impact_detail = f"{len(high_risk)} high-risk indicator(s) flagged, but no internal log or post-compromise impact was observed"
    else:
        impact_status = "Unknown"
        impact_detail = "No confirmed post-compromise impact observed"

    stages = [
        {
            "stage": "1. Initial Access",
            "status": "Observed" if (has_email_lure or events) else "Unknown",
            "detail": (
                "Phishing/urgency cues observed in text" if has_email_lure
                else (f"{len(events)} log event(s) recorded" if events else "No initial access evidence observed")
            ),
            "evidence_ids": [e["id"] for e in ev_list if e["kind"] == "relationship" and "appears in" in e["text"]][:6],
        },
        {
            "stage": "2. Execution or Delivery",
            "status": "Observed" if (by_type.get("url") or has_attachment) else "Unknown",
            "detail": (
                _top_label(by_type.get("url"))
                or ("Risky attachment referenced" if has_attachment else "No delivery URL or attachment observed")
            ),
            "evidence_ids": _ev_ids(["url"]),
        },
        {
            "stage": "3. Infrastructure",
            "status": infra_status,
            "detail": _top_label(infra_items) or "No domain or IP infrastructure observed",
            "evidence_ids": _ev_ids(["domain", "ip"]),
        },
        {
            "stage": "4. Payload",
            "status": "Observed" if by_type.get("hash") else ("Inferred" if has_attachment else "Unknown"),
            "detail": (
                _top_label(by_type.get("hash"))
                or ("Attachment filename referenced; hash not observed" if has_attachment else "No payload hash observed")
            ),
            "evidence_ids": _ev_ids(["hash"]),
        },
        {
            "stage": "5. Impact / Follow-up",
            "status": impact_status,
            "detail": impact_detail,
            "evidence_ids": [e["id"] for e in ev_list if e["indicator_id"] in high_risk_ids][:6],
        },
    ]
    return stages


def map_mitre(indicators: list, relations: list, patterns: list) -> list:
    """Map observed behaviors to MITRE ATT&CK only when direct evidence supports the mapping."""
    mappings = []
    seen = set()

    def add(tid, name, tactic, evidence, confidence):
        if tid not in seen:
            seen.add(tid)
            mappings.append({
                "id": tid,
                "name": name,
                "tactic": tactic,
                "evidence": evidence,
                "confidence": confidence,
            })

    has_email = any(p["category"] in ("Email Header", "Language") for p in patterns)
    has_url = any(i["type"] == "url" for i in indicators)
    has_attachment = any(p["category"] == "Attachment" for p in patterns)

    if has_email and has_url:
        add("T1566.002", "Spearphishing Link", "Initial Access",
            "Email phishing/header cues combined with an extracted delivery URL.", "Medium")
    elif has_email and has_attachment:
        add("T1566.001", "Spearphishing Attachment", "Initial Access",
            "Email phishing/header cues combined with a risky attachment reference.", "Medium")
    elif has_email:
        add("T1566", "Phishing", "Initial Access",
            "Urgency phrasing or sender header mismatch observed in submitted text.", "Low")

    return mappings
