"""End-to-end investigation workflow (Stages 1-7)."""
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import ai, campaign, chain_mitre, correlation, db, heuristics, intel, response_planner
from .config import cfg_int, demo_mode
from .graph import build_graph, graph_to_dict
from .indicators import classify, extract_indicators, make_indicator
from .risk import GAP, apply_neighbor_risk, score_indicator
from .intel.base import make_result

PER_SOURCE_REL_CAP = 10


def _lookup_all(inds):
    with ThreadPoolExecutor(max_workers=cfg_int("AEGIS_WORKERS", 4)) as ex:
        futs = [(i["id"], ex.submit(intel.collect, i)) for i in inds]
        return {iid: f.result() for iid, f in futs}


def _intel_relations(ind, results):
    rels, found, synthetic = [], [], {}
    for r in results:
        for item in (r.get("related") or [])[:PER_SOURCE_REL_CAP]:
            cand = classify(str(item.get("value", "")))
            if not cand or cand["type"] != item.get("type"):
                continue  # external data is untrusted: must validate as the claimed type
            found.append(cand)
            a, b = (ind, cand) if item.get("from_input", True) else (cand, ind)
            rels.append({"source_id": a["id"], "target_id": b["id"], "relation": item["relation"],
                         "evidence_source": r["source"], "timestamp": item.get("timestamp") or r["queried_at"],
                         "confidence": item.get("confidence", "reported"), "detail": item.get("evidence", "")})
            if item.get("signals"):
                synthetic[cand["id"]] = make_result(r["source"], cand, "ok", "Reported via host record of a related indicator",
                                                    item["signals"], simulated=r.get("simulated", False))
    return rels, found, synthetic


def _dedupe(rels):
    seen, out = set(), []
    for r in rels:
        k = (r["source_id"], r["target_id"], r["relation"], r["evidence_source"])
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def investigate(raw: str, expand: bool = True, use_ai: bool = True, user_id: str = "guest") -> dict:
    t0 = time.time()
    inds, relations, events, meta = extract_indicators(raw)  # Stages 1-2
    known = {i["id"]: i for i in inds}
    results = _lookup_all(inds)  # Stage 3
    discovered, synthetic = {}, {}

    def harvest(ind):
        rels, found, syn = _intel_relations(ind, results[ind["id"]])
        relations.extend(rels)
        synthetic.update(syn)
        for c in found:
            if c["id"] not in known:
                discovered.setdefault(c["id"], dict(c, origin="discovered"))

    for i in list(inds):
        harvest(i)
    expanded = []
    if expand:  # one-hop expansion of discovered IPs/domains, capped to respect API limits
        cands = sorted((d for d in discovered.values() if d["type"] in ("ip", "domain") and d["lookup_allowed"] or
                        (d["type"] in ("ip", "domain") and demo_mode())),
                       key=lambda d: d["type"] != "ip")[: cfg_int("AEGIS_MAX_EXPAND", 5)]
        results.update(_lookup_all(cands))
        expanded = cands
        for c in cands:
            harvest(c)
    max_nodes = cfg_int("AEGIS_MAX_NODES", 60)
    all_inds = inds + [d for d in discovered.values()][: max(0, max_nodes - len(inds))]
    for iid, res in synthetic.items():
        results.setdefault(iid, [res])
    relations = _dedupe([r for r in relations if r["source_id"] in {i["id"] for i in all_inds} | {e["id"] for e in events}
                         and r["target_id"] in {i["id"] for i in all_inds} | {e["id"] for e in events}])

    scores = {i["id"]: score_indicator(i, results[i["id"]]) for i in all_inds if i["id"] in results}  # Stage 4
    apply_neighbor_risk(scores, relations)
    for i in all_inds:
        i["intel"] = results.get(i["id"], [])
        i["risk"] = scores.get(i["id"])

    evidence, n = [], 0

    def ev(kind, iid, source, time_, text):
        nonlocal n
        n += 1
        evidence.append({"id": f"E{n}", "kind": kind, "indicator_id": iid, "source": source, "time": time_, "text": text})

    by_id = {i["id"]: i for i in all_inds}
    for i in all_inds:
        if i["risk"]:
            for r in i["risk"]["reasons"]:
                ev("risk_reason", i["id"], r["source"], r["time"], f"{i['value']}: {r['text']} (+{r['points']})")
            for g in i["risk"]["gaps"]:
                ev("data_gap", i["id"], g["source"], "", f"{g['source']} {g['status']} for {i['value']}: {g['text']}")
    for r in relations:  # Stage 5
        if r["source_id"] in by_id and r["target_id"] in by_id:
            a, b = by_id[r["source_id"]], by_id[r["target_id"]]
            ev("relationship", r["source_id"], r["evidence_source"], r["timestamp"] or "",
               f"{a['value']} {r['relation'].replace('_', ' ')} {b['value']} ({r['confidence']}, source: {r['evidence_source']})")

    G = build_graph(all_inds, relations, events, scores, results)  # Stage 6
    scored = [i["risk"] for i in all_inds if i["risk"] and i["risk"]["label"] != "Unknown"]
    top = max(scored, key=lambda r: r["score"], default=None)
    top_ind = next((i for i in all_inds if i["risk"] is top), None) if top else None
    overall = {"overall_score": top["score"] if top else 0, "overall_label": top["label"] if top else "Unknown",
               "highest_indicator": top_ind["value"] if top_ind else None}

    sim = demo_mode()
    limits = []
    if sim:
        limits.append("DEMO MODE: all intelligence is SIMULATED and must not be used for real decisions.")
    if meta["truncated"]:
        limits.append(f"Input truncated to {cfg_int('AEGIS_MAX_INDICATORS', 15)} indicators.")
    if meta["invalid_tokens"]:
        limits.append(f"{len(meta['invalid_tokens'])} input token(s) were not valid indicators and were ignored.")
    skipped = [i["value"] for i in all_inds if not i["lookup_allowed"] and not sim]
    if skipped:
        limits.append("Non-public indicators were not sent to external services: " + ", ".join(skipped[:5]))
    if discovered and not expand:
        limits.append("Related-indicator expansion was disabled; discovered indicators were not investigated.")
    if len(discovered) > len(expanded):
        limits.append("Only a capped number of discovered indicators were investigated to respect API limits.")
    if not relations:
        limits.append("No additional evidence-supported relationships were found for the submitted indicators.")
    limits.append("Risk scores are project-defined heuristics; missing data is never treated as proof of safety.")

    src_status = {}
    for i in all_inds:
        for r in i["intel"]:
            src_status.setdefault(r["source"], {}).setdefault(r["status"], 0)
            src_status[r["source"]][r["status"]] += 1

    first = inds[0]["value"]
    graph_dict = graph_to_dict(G)
    patterns = heuristics.analyze_patterns(raw, all_inds)
    attack_chain = chain_mitre.build_attack_chain(all_inds, relations, events, patterns, evidence=evidence)
    mitre = chain_mitre.map_mitre(all_inds, relations, patterns)
    rel_intel = correlation.analyze_relationships(all_inds, relations, events, scores, graph_dict)
    resp_plan = response_planner.build_response_plan(all_inds, relations, patterns, evidence)
    result = {
        "id": uuid.uuid4().hex[:12], "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "title": first if len(inds) == 1 else f"{first} (+{len(inds) - 1} more)",
        "mode": "demo" if sim else "live", "input_meta": meta, "indicators": all_inds,
        "relationships": relations, "events": events, "graph": graph_dict, "evidence": evidence,
        "relationship_intel": rel_intel, "response_plan": resp_plan,
        "patterns": patterns, "attack_chain": attack_chain, "mitre": mitre,
        "summary": overall, "sources": src_status, "limitations": limits,
    }
    try:
        past_cases = db.list_payloads(limit=50, user_id=user_id)
    except Exception:
        past_cases = []
    result["campaign_dna"] = campaign.compare_investigations(result, past_cases)
    result["ai"] = ai.summarize(result, use_ai)  # Stage 7
    result["duration_s"] = round(time.time() - t0, 2)
    try:
        db.save(result, user_id=user_id)
    except Exception as e:  # history failure must not lose the investigation
        result["limitations"].append(f"Could not save to history ({type(e).__name__}).")
    return result
