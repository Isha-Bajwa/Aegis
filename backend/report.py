"""PDF investigation report (ReportLab) - Stage 8."""
import io
import re
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

LABEL_COLORS = {"Critical": "#b71c1c", "High": "#e65100", "Medium": "#f9a825", "Low": "#2e7d32", "Unknown": "#78909c"}


def _graph_png(graph):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import networkx as nx
        from .graph import COLORS
        if not graph["edges"]:
            return None
        G = nx.DiGraph()
        for n in graph["nodes"]:
            G.add_node(n["id"], **n)
        for e in graph["edges"]:
            G.add_edge(e["from"], e["to"])
        pos = nx.spring_layout(G, seed=7, k=0.9)
        fig, ax = plt.subplots(figsize=(7.5, 4.6), dpi=130)
        nx.draw_networkx_edges(G, pos, ax=ax, edge_color="#90a4ae", arrows=True, arrowsize=10)
        nx.draw_networkx_nodes(G, pos, ax=ax, node_color=[COLORS.get(G.nodes[n].get("label"), "#90a4ae")
                                                         if G.nodes[n]["type"] not in ("event", "report")
                                                         else "#7e57c2" for n in G], node_size=380)
        nx.draw_networkx_labels(G, pos, {n: (G.nodes[n]["value"][:22]) for n in G}, font_size=6, ax=ax)
        ax.axis("off")
        buf = io.BytesIO()
        fig.savefig(buf, format="png", bbox_inches="tight")
        plt.close(fig)
        buf.seek(0)
        return buf
    except Exception:
        return None


def _md(text, st):
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        t = escape(line.strip())
        t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
        t = re.sub(r"`(.+?)`", r"<font face='Courier'>\1</font>", t)
        if line.startswith("## "):
            out.append(Paragraph(t[3:], st["h3"]))
        elif line.lstrip().startswith("- "):
            out.append(Paragraph("&bull; " + t.lstrip()[2:], st["bullet"]))
        else:
            out.append(Paragraph(t, st["body"]))
    return out


def build_pdf(result: dict) -> bytes:
    ss = getSampleStyleSheet()
    st = {"title": ParagraphStyle("t", parent=ss["Title"], fontSize=22, textColor=colors.HexColor("#0d47a1")),
          "h2": ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0d47a1"), spaceBefore=10),
          "h3": ParagraphStyle("h3", parent=ss["Heading3"], spaceBefore=6),
          "body": ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12),
          "bullet": ParagraphStyle("bl", parent=ss["BodyText"], fontSize=9, leading=12, leftIndent=12),
          "small": ParagraphStyle("s", parent=ss["BodyText"], fontSize=7.5, leading=9.5)}
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=15 * mm,
                            bottomMargin=15 * mm, title=f"AEGIS report {result['id']}", author="AEGIS")
    P = lambda t, s="body": Paragraph(escape(str(t)), st[s])  # noqa: E731
    s = result["summary"]
    el = [Paragraph("AEGIS Investigation Report", st["title"]),
          P("See the Threat. Connect the Evidence. Strengthen the Defense.", "small"), Spacer(1, 6)]
    if result["mode"] == "demo":
        el.append(Paragraph("<b>DEMO MODE - all intelligence in this report is SIMULATED.</b>", st["body"]))
    el += [P("1. Investigation summary", "h2"),
           P(f"Investigation ID: {result['id']}   |   Created (UTC): {result['created_at']}   |   Duration: {result.get('duration_s', '?')} s"),
           P(f"Input: {result['title']}   |   Indicators analysed: {len(result['indicators'])}   |   Relationships: {len(result['relationships'])}"),
           Paragraph(f"Overall risk: <b><font color='{LABEL_COLORS.get(s['overall_label'], '#000')}'>{s['overall_label']} "
                     f"({s['overall_score']}/100)</font></b> - project-defined score, not a universal standard.", st["body"]),
           P("2. Indicator analysis", "h2")]
    rows = [[P("Type", "small"), P("Indicator", "small"), P("Origin", "small"), P("Risk", "small"), P("Source findings", "small")]]
    for i in result["indicators"]:
        findings = "; ".join(f"{r['source']}: {r['summary']}" for r in i["intel"] if r["summary"]) or "-"
        rk = f"{i['risk']['score']} ({i['risk']['label']})" if i.get("risk") else "not investigated"
        rows.append([P(i["type"], "small"), P(i["value"][:90], "small"), P(i["origin"], "small"), P(rk, "small"), P(findings[:400], "small")])
    tbl = Table(rows, colWidths=[14 * mm, 52 * mm, 20 * mm, 22 * mm, 70 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e3f2fd")),
                             ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#b0bec5")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    el += [tbl, P("3. Risk assessment - why each score", "h2")]
    for i in result["indicators"]:
        if i.get("risk"):
            r = i["risk"]
            el.append(P(f"{i['value'][:90]} - {r['score']} ({r['label']}), data confidence: {r['data_confidence']}", "h3"))
            for x in r["reasons"]:
                el.append(P(f"+{x['points']}  {x['text']}  [{x['source']}, {x['time']}]", "bullet"))
            if r["note"]:
                el.append(P(r["note"], "small"))
    el.append(P("4. Relationship analysis", "h2"))
    img = _graph_png(result["graph"])
    if img:
        el.append(Image(img, width=170 * mm, height=104 * mm))
    ev = [e for e in result["evidence"] if e["kind"] == "relationship"]
    el += [P(f"[{e['id']}] {e['text']}", "bullet") for e in ev] or [P("No evidence-supported relationships were found.")]
    el += [P("5. AI-generated explanation", "h2")]
    a = result["ai"]
    el.append(P(f"Generated by: {a['generated_by']}" + (f" ({a['model']})" if a.get("model") else "") +
                ". AI text only restates supplied evidence; verify cited sources.", "small"))
    el += _md(a["text"], st)
    el.append(P("6. Recommended defensive response plan (simulation)", "h2"))
    for act in result.get("response_plan") or []:
        ev_str = f" [{', '.join(act['evidence_ids'])}]" if act.get("evidence_ids") else ""
        el.append(P(f"[{act['priority']}] {act['title']} — Target: {act['target']}{ev_str}. {act['rationale']}", "bullet"))
    el.append(P("7. Data sources and limitations", "h2"))
    for src, c in result["sources"].items():
        el.append(P(f"{src}: " + ", ".join(f"{k}={v}" for k, v in c.items()), "bullet"))
    el += [P(x, "bullet") for x in result["limitations"]]
    el.append(P("Evidence log", "h2"))
    el += [P(f"[{e['id']}] ({e['kind']}, {e['source']}) {e['text']}", "small") for e in result["evidence"]]
    doc.build(el)
    return buf.getvalue()
