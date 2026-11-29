"""AEGIS Campaign DNA — Cross-investigation threat memory and similarity engine.

Compares a new investigation against previously saved cases in the same session
to surface recurring indicators, shared infrastructure, and behavioral overlap
without overclaiming common attacker attribution.
"""


def build_fingerprint(result: dict) -> dict:
    """Extract a structured threat fingerprint from a completed investigation."""
    inds = result.get("indicators") or []
    by_type = lambda t: sorted({i["value"] for i in inds if i.get("type") == t})
    return {
        "id": result.get("id", ""),
        "title": result.get("title", ""),
        "created_at": result.get("created_at", ""),
        "risk_score": (result.get("summary") or {}).get("overall_score", 0),
        "risk_label": (result.get("summary") or {}).get("overall_label", "Unknown"),
        "domains": by_type("domain"),
        "ips": by_type("ip"),
        "urls": by_type("url"),
        "hashes": by_type("hash"),
        "email_patterns": sorted({p["title"] for p in (result.get("patterns") or [])}),
        "mitre_techniques": sorted({m["id"] for m in (result.get("mitre") or [])}),
    }


def _pair_similarity(fp_a: dict, fp_b: dict) -> dict | None:
    """Compare two fingerprints and return weighted overlap details, or None if unrelated."""
    shared_domains = sorted(set(fp_a["domains"]) & set(fp_b["domains"]))
    shared_ips = sorted(set(fp_a["ips"]) & set(fp_b["ips"]))
    shared_urls = sorted(set(fp_a["urls"]) & set(fp_b["urls"]))
    shared_hashes = sorted(set(fp_a["hashes"]) & set(fp_b["hashes"]))
    shared_patterns = sorted(set(fp_a["email_patterns"]) & set(fp_b["email_patterns"]))
    shared_mitre = sorted(set(fp_a["mitre_techniques"]) & set(fp_b["mitre_techniques"]))

    score = (
        len(shared_hashes) * 40
        + len(shared_urls) * 35
        + len(shared_domains) * 30
        + len(shared_ips) * 20
        + len(shared_patterns) * 10
        + len(shared_mitre) * 10
    )
    if score <= 0:
        return None

    reasons = []
    if shared_hashes:
        reasons.append(f"Same file hash(es): {', '.join(shared_hashes[:3])}")
    if shared_urls:
        reasons.append(f"Same URL(s): {', '.join(shared_urls[:3])}")
    if shared_domains:
        reasons.append(f"Same domain(s): {', '.join(shared_domains[:3])}")
    if shared_ips:
        reasons.append(f"Shared IP(s): {', '.join(shared_ips[:3])}")
    if shared_patterns:
        reasons.append(f"Repeated text/email cues: {', '.join(shared_patterns[:2])}")
    if shared_mitre:
        reasons.append(f"Shared MITRE technique(s): {', '.join(shared_mitre[:3])}")

    ind_hits = len(shared_hashes) + len(shared_urls) + len(shared_domains) + len(shared_ips)
    if ind_hits >= 2 or shared_hashes or shared_urls:
        confidence = "High"
    elif shared_domains or (shared_ips and (shared_patterns or shared_mitre)):
        confidence = "Medium"
    else:
        confidence = "Low"

    caveat = (
        "Shared IP alone does not confirm common attacker ownership (could be shared hosting or CDN)."
        if shared_ips and not (shared_domains or shared_hashes or shared_urls)
        else "Overlap indicates related indicators or patterns; it is not confirmed attacker attribution."
    )

    return {
        "case_id": fp_b["id"],
        "title": fp_b["title"],
        "created_at": fp_b["created_at"],
        "risk_score": fp_b["risk_score"],
        "risk_label": fp_b["risk_label"],
        "similarity_score": min(100, score),
        "confidence": confidence,
        "shared_indicators": shared_hashes + shared_urls + shared_domains + shared_ips,
        "shared_patterns": shared_patterns,
        "shared_mitre": shared_mitre,
        "reasons": reasons,
        "caveat": caveat,
    }


def compare_investigations(current: dict, history_payloads: list) -> dict:
    """Compare current investigation against previous saved cases in the same session."""
    cur_fp = build_fingerprint(current)
    matches = []
    recurring = set()

    for past in history_payloads:
        if past.get("id") == current.get("id"):
            continue
        past_fp = build_fingerprint(past)
        rel = _pair_similarity(cur_fp, past_fp)
        if rel:
            matches.append(rel)
            recurring.update(rel["shared_indicators"])

    matches.sort(key=lambda m: m["similarity_score"], reverse=True)
    if any(m["confidence"] == "High" for m in matches) or len(matches) >= 2:
        status = "Possible Campaign"
    elif matches:
        status = "Related Activity"
    else:
        status = "Isolated Case"

    if matches:
        summary = (
            f"Linked to {len(matches)} previous investigation(s) in this session "
            f"across {len(recurring)} recurring indicator(s) ({status})."
        )
    else:
        summary = "No overlap with previous investigations in this session yet."

    return {
        "fingerprint": cur_fp,
        "cluster_status": status,
        "matches": matches,
        "recurring_indicators": sorted(recurring),
        "summary": summary,
    }


def campaign_overview(history_payloads: list) -> dict:
    """Summarize all campaign clusters across saved investigations in a session."""
    fps = [build_fingerprint(p) for p in history_payloads]
    edges = []
    recurring = {}

    for i, a in enumerate(fps):
        for b in fps[i + 1:]:
            rel = _pair_similarity(a, b)
            if rel and rel["shared_indicators"]:
                edges.append((a["id"], b["id"], rel))
                for ind in rel["shared_indicators"]:
                    recurring.setdefault(ind, set()).update([a["id"], b["id"]])

    # Connected components as campaign clusters
    adj = {fp["id"]: set() for fp in fps}
    for u, v, _ in edges:
        adj[u].add(v)
        adj[v].add(u)

    seen, clusters = set(), []
    by_id = {fp["id"]: fp for fp in fps}
    for fp in fps:
        if fp["id"] in seen or not adj[fp["id"]]:
            continue
        stack, comp = [fp["id"]], []
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            comp.append(by_id[cur])
            stack.extend(adj[cur] - seen)
        if len(comp) >= 2:
            comp_ids = {c["id"] for c in comp}
            shared = sorted(ind for ind, cids in recurring.items() if len(cids & comp_ids) >= 2)
            clusters.append({
                "name": f"Cluster {chr(65 + len(clusters))} — {comp[0]['title'][:24]}",
                "case_count": len(comp),
                "cases": [{"id": c["id"], "title": c["title"], "risk_label": c["risk_label"], "risk_score": c["risk_score"]} for c in comp],
                "recurring_indicators": shared,
                "status": "Needs Review" if len(shared) >= 2 or len(comp) >= 3 else "Unconfirmed",
            })

    return {
        "investigations_stored": len(fps),
        "cluster_count": len(clusters),
        "recurring_count": len(recurring),
        "link_count": len(edges),
        "clusters": clusters,
        "recurring_indicators": sorted(recurring),
        "graph": build_campaign_graph(fps, recurring),
    }


def build_campaign_graph(fps: list, recurring: dict) -> dict:
    """Build a cross-investigation graph linking cases to recurring indicators."""
    if not recurring:
        return {"nodes": [], "edges": []}
    nodes, edges, added = [], [], set()
    for fp in fps:
        cid = f"case:{fp['id']}"
        has_link = any(fp["id"] in cids for cids in recurring.values())
        if not has_link:
            continue
        nodes.append({
            "id": cid, "type": "event", "value": fp["title"][:28],
            "origin": "case", "label": fp["risk_label"], "score": fp["risk_score"],
        })
        for ind, cids in recurring.items():
            if fp["id"] in cids:
                iid = f"rec:{ind}"
                if iid not in added:
                    added.add(iid)
                    itype = "ip" if ind in fp["ips"] else ("url" if ind in fp["urls"] else ("hash" if ind in fp["hashes"] else "domain"))
                    nodes.append({"id": iid, "type": itype, "value": ind, "origin": "recurring", "label": "High", "score": None})
                edges.append({
                    "from": cid, "to": iid, "relation": "contains",
                    "source": "Campaign DNA", "confidence": "confirmed", "detail": "Indicator appears in multiple cases",
                })
    return {"nodes": nodes, "edges": edges}
