"""Evidence-linked relationship graph (NetworkX) and interactive rendering (PyVis)."""
import json

import networkx as nx

COLORS = {"Critical": "#b71c1c", "High": "#e65100", "Medium": "#f9a825", "Low": "#2e7d32",
          "Unknown": "#78909c", None: "#90a4ae"}
SHAPES = {"url": "box", "domain": "dot", "ip": "diamond", "hash": "triangle", "event": "square", "report": "star"}


def _short(s, n=34):
    return s if len(s) <= n else s[: n - 1] + "…"


def build_graph(indicators, relations, events, scores, results) -> nx.MultiDiGraph:
    G = nx.MultiDiGraph()
    for i in indicators:
        sc = scores.get(i["id"])
        G.add_node(i["id"], type=i["type"], value=i["value"], origin=i["origin"],
                   label=sc["label"] if sc else None, score=sc["score"] if sc else None)
    for e in events:
        G.add_node(e["id"], type="event", value=f"log line {e['line']}", origin="log", label=None, score=None,
                   timestamp=e["timestamp"])
    for r in relations:
        if r["source_id"] in G and r["target_id"] in G:
            G.add_edge(r["source_id"], r["target_id"], relation=r["relation"], source=r["evidence_source"],
                       timestamp=r["timestamp"], confidence=r["confidence"], detail=r.get("detail", ""))
    # third-party reports that actually flagged an indicator
    for iid, sc in scores.items():
        for src in {x["source"] for x in sc["reasons"] if x["source"] != "AEGIS correlation"}:
            rid = f"report:{src}:{iid}"
            txt = "; ".join(x["text"] for x in sc["reasons"] if x["source"] == src)
            G.add_node(rid, type="report", value=f"{src} report", origin="intel", label=None, score=None, detail=txt)
            G.add_edge(rid, iid, relation="reports", source=src, timestamp=None, confidence="reported", detail=txt)
    # inferred: domains resolving to the same IP are possibly related infrastructure
    by_ip = {}
    for u, v, d in G.edges(data=True):
        if d["relation"] == "resolves_to" and G.nodes[v]["type"] == "ip" and G.nodes[u]["type"] == "domain":
            by_ip.setdefault(v, set()).add(u)
    for ip, doms in by_ip.items():
        doms = sorted(doms)
        for a, b in zip(doms, doms[1:]):
            G.add_edge(a, b, relation="shares_infrastructure", source="AEGIS correlation", timestamp=None,
                       confidence="inferred", detail=f"Both resolve to {G.nodes[ip]['value']}; shared hosting is not proof of common control")
    return G


def graph_to_dict(G) -> dict:
    nodes = [{"id": n, **{k: v for k, v in d.items()}} for n, d in G.nodes(data=True)]
    edges = [{"from": u, "to": v, **d} for u, v, d in G.edges(data=True)]
    return {"nodes": nodes, "edges": edges}


def render_html(graph: dict, height: int = 600) -> str:
    from pyvis.network import Network
    net = Network(height=f"{height}px", width="100%", directed=True, cdn_resources="in_line",
                  bgcolor="#070D19", font_color="#F8FAFC")
    for n in graph["nodes"]:
        t = n["type"]
        color = COLORS.get(n.get("label")) if t not in ("event", "report") else ("#7e57c2" if t == "event" else "#26a69a")
        title = f"{t.upper()}: {n['value']}\nOrigin: {n.get('origin')}"
        if n.get("score") is not None:
            title += f"\nRisk: {n['score']} ({n['label']})"
        if n.get("detail"):
            title += f"\n{n['detail']}"
        net.add_node(n["id"], label=_short(n["value"]), title=title, color=color, shape=SHAPES.get(t, "dot"),
                     size=26 if n.get("origin") == "submitted" else 18)
    for e in graph["edges"]:
        net.add_edge(e["from"], e["to"], label=e["relation"].replace("_", " "), dashes=e["confidence"] == "inferred",
                     title=f"{e['relation']}\nSource: {e['source']}\nConfidence: {e['confidence']}\n{e.get('detail', '')}",
                     color={"confirmed": "#90caf9", "reported": "#b0bec5", "inferred": "#ffb74d"}.get(e["confidence"], "#b0bec5"),
                     arrows="to")
    net.set_options(json.dumps({
        "physics": {"solver": "forceAtlas2Based", "stabilization": {"iterations": 150}},
        "interaction": {"hover": True, "navigationButtons": True},
        "edges": {"font": {"size": 10, "color": "#b0bec5", "strokeWidth": 0}, "smooth": {"type": "dynamic"}},
    }))
    return net.generate_html(notebook=False)
