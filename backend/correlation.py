"""Explainable Threat Relationship Intelligence.

Analyzes why indicators are connected, detects shared infrastructure hubs,
highlights temporal correlations, and explains risk propagation without
overclaiming common attacker ownership.
"""


def analyze_relationships(indicators: list, relations: list, events: list, scores: dict, graph_dict: dict) -> dict:
    """Return structured relationship intelligence: provenance, shared infra, temporal cues, and propagation."""
    by_id = {i["id"]: i for i in indicators}
    nodes = {n["id"]: n for n in (graph_dict or {}).get("nodes", [])}

    # 1. Connection provenance
    provenance = []
    for r in relations:
        src_val = by_id[r["source_id"]]["value"] if r["source_id"] in by_id else nodes.get(r["source_id"], {}).get("value", r["source_id"])
        dst_val = by_id[r["target_id"]]["value"] if r["target_id"] in by_id else nodes.get(r["target_id"], {}).get("value", r["target_id"])
        provenance.append({
            "from": src_val,
            "to": dst_val,
            "relation": r["relation"].replace("_", " "),
            "confidence": r["confidence"],
            "source": r["evidence_source"],
            "timestamp": r.get("timestamp") or "—",
            "explanation": r.get("detail") or f"{src_val} {r['relation'].replace('_', ' ')} {dst_val} ({r['confidence']})",
        })

    # 2. Shared infrastructure / hub detection
    inbound = {}
    for e in (graph_dict or {}).get("edges", []):
        if e.get("relation") in ("resolves_to", "belongs_to") and e["to"] in by_id:
            inbound.setdefault(e["to"], set()).add(e["from"])

    shared_infra = []
    for hub_id, children in inbound.items():
        if len(children) >= 2:
            hub = by_id[hub_id]
            child_vals = sorted(by_id[c]["value"] for c in children if c in by_id)
            shared_infra.append({
                "hub": hub["value"],
                "hub_type": hub["type"],
                "connected_count": len(child_vals),
                "connected": child_vals,
                "caveat": "Shared hosting or CDN infrastructure does not prove common attacker ownership.",
            })

    # 3. Temporal correlation
    temporal = []
    ts_events = [ev for ev in events if ev.get("timestamp")]
    if ts_events:
        times = sorted(ev["timestamp"] for ev in ts_events)
        temporal.append(f"{len(ts_events)} timestamped log event(s) observed ({times[0]} to {times[-1]}).")
    multi_line_events = [ev for ev in events if sum(1 for r in relations if r["target_id"] == ev["id"]) >= 2]
    if multi_line_events:
        temporal.append(f"{len(multi_line_events)} log line(s) co-occur with multiple indicators in the same event.")

    # 4. Risk propagation explanation
    propagation = []
    for iid, sc in (scores or {}).items():
        for reason in sc.get("reasons", []):
            if reason.get("source") == "AEGIS correlation":
                linked = by_id.get(reason.get("linked_to"), {}).get("value", "a high-risk indicator")
                propagation.append({
                    "indicator": by_id[iid]["value"] if iid in by_id else iid,
                    "points_added": reason["points"],
                    "linked_to": linked,
                    "reason": reason["text"],
                })

    # 5. Graph anomalies
    anomalies = []
    if shared_infra:
        anomalies.append(f"Infrastructure hub detected: {shared_infra[0]['hub']} links {shared_infra[0]['connected_count']} indicators.")
    corroborated = [i["value"] for i in indicators if (i.get("risk") or {}).get("score", 0) >= 60 and (i.get("risk") or {}).get("data_confidence") == "High"]
    if corroborated:
        anomalies.append(f"Multi-source corroborated high-risk indicator(s): {', '.join(corroborated[:4])}.")

    if provenance:
        summary = (f"Mapped {len(provenance)} evidence-backed connection(s) across {len(indicators)} indicator(s), "
                   f"with {len(shared_infra)} shared infrastructure hub(s) and {len(propagation)} risk propagation link(s).")
    else:
        summary = "No cross-indicator relationships were established from the submitted input or external intelligence."

    return {
        "summary": summary,
        "provenance": provenance,
        "shared_infra": shared_infra,
        "temporal": temporal,
        "risk_propagation": propagation,
        "anomalies": anomalies,
    }
