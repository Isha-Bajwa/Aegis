"""Automated Defensive Response Planner (safe simulation mode).

Generates prioritized, evidence-grounded defensive recommendations for analyst
review. Never executes automatic blocking or destructive actions.
"""

PRIORITY_ORDER = {"Immediate": 0, "High": 1, "Medium": 2, "Informational": 3}


def build_response_plan(indicators: list, relations: list, patterns: list, evidence: list) -> list:
    """Build a prioritized list of defensive recommendations tied to collected evidence."""
    ev_by_ind = {}
    for e in evidence:
        if e["kind"] == "risk_reason":
            ev_by_ind.setdefault(e["indicator_id"], []).append(e["id"])

    actions = []
    seen = set()

    def add(priority: str, title: str, target: str, rationale: str, ev_ids: list, category: str):
        key = (title, target)
        if key in seen:
            return
        seen.add(key)
        actions.append({
            "id": f"ACT-{len(actions) + 1}",
            "priority": priority,
            "category": category,
            "title": title,
            "target": target,
            "rationale": rationale,
            "evidence_ids": ev_ids[:5],
            "safe_note": "Simulation recommendation only — requires analyst approval before enforcement.",
        })

    for ind in indicators:
        rk = ind.get("risk") or {}
        score, label = rk.get("score", 0), rk.get("label", "Unknown")
        ev_ids = ev_by_ind.get(ind["id"], [])
        t, val = ind["type"], ind["value"]

        if score >= 60:
            if t == "url":
                add("Immediate", "Add URL to web-proxy blocklist after verification", val,
                    f"URL scored {score}/100 ({label}) across threat-intelligence sources.", ev_ids, "Network Containment")
            elif t == "domain":
                add("Immediate", "Audit DNS/proxy logs and stage domain block", val,
                    f"Domain scored {score}/100 ({label}); check for internal DNS queries.", ev_ids, "DNS & Proxy")
            elif t == "ip":
                add("High", "Search firewall and NetFlow logs for IP traffic", val,
                    f"IP scored {score}/100 ({label}); verify whether any internal host communicated with it.", ev_ids, "Firewall & Logs")
            elif t == "hash":
                add("Immediate", "Hunt EDR/endpoint telemetry for file hash", val,
                    f"File hash scored {score}/100 ({label}); isolate any endpoint where this binary executed.", ev_ids, "Endpoint Detection")
        elif score >= 30:
            add("Medium", f"Monitor and triage {t.upper()} indicator", val,
                f"Scored {score}/100 ({label}); review source records before taking containment action.", ev_ids, "Triage")

    if any(p["category"] in ("Email Header", "Language") for p in patterns):
        add("High", "Review SPF/DKIM/DMARC & quarantine matching emails", "Submitted email lure",
            "Header domain mismatch or phishing urgency phrasing was observed in the submitted text.", [], "Email Security")

    if any(p["category"] == "Attachment" for p in patterns):
        add("High", "Block or detonate referenced attachment in an isolated sandbox", "Referenced attachment",
            "A potentially risky attachment filename was referenced; never open on a production host.", [], "Malware Triage")

    if not actions:
        add("Informational", "Collect additional internal telemetry", "Submitted indicators",
            "No high-risk external detections were found; absence of reports does not guarantee safety.", [], "Verification")

    actions.sort(key=lambda a: PRIORITY_ORDER.get(a["priority"], 9))
    return actions


def generate_hunt_queries(indicators: list) -> dict:
    """Generate ready-to-use Sigma, KQL, and Splunk hunt queries for investigated indicators."""
    domains = sorted({i["value"] for i in indicators if i.get("type") == "domain"})[:8]
    ips = sorted({i["value"] for i in indicators if i.get("type") == "ip"})[:8]
    urls = sorted({i["value"] for i in indicators if i.get("type") == "url"})[:5]
    hashes = sorted({i["value"] for i in indicators if i.get("type") == "hash"})[:5]

    kql_parts, spl_parts = [], []
    if domains:
        d_list = ", ".join(f'"{d}"' for d in domains)
        kql_parts.append(f'DnsEvents | where Name in ({d_list})')
        spl_parts.append(" OR ".join(f'query="{d}"' for d in domains))
    if ips:
        ip_list = ", ".join(f'"{ip}"' for ip in ips)
        kql_parts.append(f'DeviceNetworkEvents | where RemoteIP in ({ip_list})')
        spl_parts.append(" OR ".join(f'dest_ip="{ip}"' for ip in ips))
    if hashes:
        h_list = ", ".join(f'"{h}"' for h in hashes)
        kql_parts.append(f'DeviceFileEvents | where SHA256 in ({h_list}) or MD5 in ({h_list})')
        spl_parts.append(" OR ".join(f'file_hash="{h}"' for h in hashes))

    sigma_lines = [
        "title: AEGIS Investigated Indicators Hunt",
        "status: experimental",
        "logsource:",
        "    category: dns",
        "detection:",
        "    selection:",
    ]
    if domains:
        sigma_lines.append("        query|contains:")
        sigma_lines.extend(f"            - '{d}'" for d in domains)
    if ips:
        sigma_lines.append("        dst_ip:")
        sigma_lines.extend(f"            - '{ip}'" for ip in ips)
    if urls:
        sigma_lines.append("        cs_uri|contains:")
        sigma_lines.extend(f"            - '{u}'" for u in urls)
    sigma_lines.append("    condition: selection")

    return {
        "sigma": "\n".join(sigma_lines),
        "kql": "\n// Run in Microsoft Sentinel / Defender\n" + ("\nunion (\n  " + "\n), (\n  ".join(kql_parts) + "\n)" if kql_parts else "// No domain, IP, or hash indicators"),
        "splunk": " OR ".join(f"({p})" for p in spl_parts) if spl_parts else "# No domain, IP, or hash indicators",
    }


def build_stix_bundle(result: dict) -> dict:
    """Export investigated indicators and MITRE mappings as a STIX 2.1 JSON bundle."""
    import uuid
    from datetime import datetime, timezone

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    objects = []
    ind_stix_ids = {}

    for ind in result.get("indicators") or []:
        t, v = ind.get("type"), ind.get("value", "").replace("'", "\\'")
        if t == "domain":
            pat = f"[domain-name:value = '{v}']"
        elif t == "ip":
            key = "ipv6-addr" if ":" in v else "ipv4-addr"
            pat = f"[{key}:value = '{v}']"
        elif t == "url":
            pat = f"[url:value = '{v}']"
        elif t == "hash":
            algo = "SHA-256" if len(v) == 64 else ("SHA-1" if len(v) == 40 else "MD5")
            pat = f"[file:hashes.'{algo}' = '{v}']"
        else:
            continue
        sid = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'aegis:{t}:{v}')}"
        ind_stix_ids[ind["id"]] = sid
        rk = ind.get("risk") or {}
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": sid,
            "created": now,
            "modified": now,
            "name": f"{t.upper()}: {ind['value']}",
            "description": f"AEGIS risk {rk.get('score', 0)}/100 ({rk.get('label', 'Unknown')})",
            "pattern": pat,
            "pattern_type": "stix",
            "valid_from": now,
        })

    for m in result.get("mitre") or []:
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, m['id'])}",
            "created": now,
            "modified": now,
            "name": f"{m['id']} {m['name']}",
            "description": m["evidence"],
            "external_references": [{"source_name": "mitre-attack", "external_id": m["id"]}],
        })

    for r in result.get("relationships") or []:
        s_id, t_id = ind_stix_ids.get(r["source_id"]), ind_stix_ids.get(r["target_id"])
        if s_id and t_id:
            objects.append({
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "relationship_type": r["relation"].replace("_", "-"),
                "source_ref": s_id,
                "target_ref": t_id,
            })

    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
