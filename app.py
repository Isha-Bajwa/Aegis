"""AEGIS Dashboard — Clean, user-friendly threat investigation interface."""
import json
import uuid

import pandas as pd
import streamlit as st

import client
from backend.graph import render_html
from backend.response_planner import build_stix_bundle, generate_hunt_queries

st.set_page_config(page_title="AEGIS | Cyber Threat Investigation", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}
code, pre, .stCodeBlock {
    font-family: 'JetBrains Mono', monospace !important;
}

.stApp {
    background: radial-gradient(circle at 85% 15%, rgba(20, 184, 166, 0.08) 0%, transparent 45%),
                #060B14 !important;
}

header[data-testid="stHeader"] {
    background: transparent !important;
}
.stAppDeployButton {
    display: none !important;
}

.block-container {
    padding-top: 1.1rem;
    padding-bottom: 3rem;
    max-width: 1180px;
}

/* ── Reference Sidebar: Deep Teal-Navy Gradient ────────────────────────────── */
[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #07161E 0%, #050B12 72%, #072227 100%) !important;
    border-right: 1px solid rgba(52, 245, 197, 0.12);
}
[data-testid="stSidebar"] hr {
    border-color: rgba(148, 163, 184, 0.14) !important;
}
[data-testid="stSidebar"] .stButton > button[kind="secondary"] {
    background-color: #0D1926 !important;
    color: #E2E8F0 !important;
    border: 1px solid rgba(52, 245, 197, 0.18) !important;
    border-radius: 10px !important;
    font-weight: 500 !important;
    font-size: 0.88rem !important;
    white-space: nowrap !important;
    justify-content: flex-start !important;
    padding: 0.58rem 0.9rem !important;
}
[data-testid="stSidebar"] .stButton > button[kind="secondary"]:hover {
    background-color: #132538 !important;
    color: #F8FAFC !important;
    border-color: rgba(52, 245, 197, 0.38) !important;
}
[data-testid="stSidebar"] .stButton > button[kind="primary"] {
    background: linear-gradient(90deg, #34F5C5 0%, #14B8A6 100%) !important;
    color: #042F2E !important;
    border: none !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
    font-size: 0.88rem !important;
    white-space: nowrap !important;
    justify-content: flex-start !important;
    padding: 0.58rem 0.9rem !important;
    box-shadow: 0 4px 18px rgba(52, 245, 197, 0.22);
}

/* ── Main Buttons & Popovers ───────────────────────────────────────────────── */
.stButton > button[kind="primary"] {
    background: linear-gradient(90deg, #34F5C5 0%, #2DD4BF 100%) !important;
    color: #042F2E !important;
    border: none !important;
    border-radius: 10px !important;
    font-weight: 700 !important;
    box-shadow: 0 4px 16px rgba(52, 245, 197, 0.2);
}
.stButton > button[kind="primary"]:hover {
    filter: brightness(1.06);
}
.stButton > button[kind="secondary"],
[data-testid="stPopover"] > button {
    background-color: #0D1926 !important;
    color: #E2E8F0 !important;
    border: 1px solid rgba(52, 245, 197, 0.18) !important;
    border-radius: 10px !important;
    font-weight: 500 !important;
}
.stButton > button[kind="secondary"]:hover,
[data-testid="stPopover"] > button:hover {
    background-color: #132538 !important;
    border-color: rgba(52, 245, 197, 0.38) !important;
    color: #F8FAFC !important;
}

/* ── Metrics, Tabs, Inputs, Expanders ──────────────────────────────────────── */
[data-testid="stMetric"] {
    background: #0B1422;
    border: 1px solid rgba(52, 245, 197, 0.15);
    border-radius: 12px;
    padding: 0.9rem 1.1rem;
}
[data-testid="stMetricLabel"] {
    font-size: 0.74rem !important;
    font-weight: 600 !important;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #94A3B8 !important;
}
[data-testid="stMetricValue"] {
    font-size: 1.5rem !important;
    font-weight: 700 !important;
    color: #F8FAFC !important;
}

[data-baseweb="tab-list"] {
    background: #0B1422;
    border: 1px solid rgba(52, 245, 197, 0.14);
    border-radius: 10px;
    padding: 0.28rem;
    gap: 0.2rem;
}
[data-baseweb="tab"] {
    border-radius: 8px !important;
    padding: 0.45rem 0.85rem !important;
    font-weight: 500 !important;
    font-size: 0.85rem !important;
    color: #94A3B8 !important;
}
[data-baseweb="tab"][aria-selected="true"] {
    background: rgba(52, 245, 197, 0.14) !important;
    color: #34F5C5 !important;
    font-weight: 600 !important;
}
[data-baseweb="tab-highlight"] {
    display: none !important;
}

[data-testid="stExpander"],
[data-testid="stVerticalBlockBorderWrapper"] {
    background: #0B1422 !important;
    border: 1px solid rgba(52, 245, 197, 0.16) !important;
    border-radius: 14px !important;
}

.stTextArea textarea {
    background-color: #070D17 !important;
    border: 1px solid rgba(52, 245, 197, 0.2) !important;
    border-radius: 10px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.88rem !important;
    color: #F8FAFC !important;
}
.stTextArea textarea:focus {
    border-color: #34F5C5 !important;
    box-shadow: 0 0 0 2px rgba(52, 245, 197, 0.18) !important;
}

/* ── Reference Hero, Feature Cards & Status Box ────────────────────────────── */
.aegis-hero {
    display: flex; justify-content: space-between; align-items: center;
    background: radial-gradient(circle at 82% 50%, rgba(52, 245, 197, 0.16) 0%, rgba(11, 20, 34, 0.95) 60%),
                #0B1422;
    border: 1px solid rgba(52, 245, 197, 0.2);
    border-radius: 16px;
    padding: 1.55rem 1.9rem;
    margin-bottom: 1rem;
    box-shadow: 0 8px 30px rgba(0, 0, 0, 0.35);
}
.hero-title {
    font-size: 2rem; font-weight: 800; color: #F8FAFC; margin: 0; letter-spacing: -0.025em;
}
.hero-accent { color: #34F5C5; }
.hero-sub { font-size: 1.05rem; font-weight: 500; color: #E2E8F0; margin-top: 0.2rem; }
.hero-bar {
    width: 44px; height: 3px; border-radius: 2px;
    background: #34F5C5; margin: 0.7rem 0;
}
.hero-desc { font-size: 0.88rem; color: #94A3B8; margin: 0; }

.feat-card {
    display: flex; align-items: center; gap: 0.85rem;
    background: #0B1422;
    border: 1px solid rgba(52, 245, 197, 0.15);
    border-radius: 12px;
    padding: 0.95rem 1.05rem;
    margin-bottom: 1.1rem;
    min-height: 76px;
}
.feat-card-active {
    background: linear-gradient(135deg, rgba(20, 184, 166, 0.16) 0%, rgba(11, 20, 34, 0.95) 100%);
    border-color: rgba(52, 245, 197, 0.32);
}
.feat-icon {
    font-size: 1.35rem; color: #34F5C5; flex-shrink: 0;
}
.feat-label { font-size: 0.86rem; font-weight: 600; color: #F8FAFC; line-height: 1.25; }
.feat-sub { font-size: 0.74rem; color: #94A3B8; margin-top: 0.12rem; }

.sidebar-status {
    background: rgba(11, 20, 34, 0.85);
    border: 1px solid rgba(52, 245, 197, 0.18);
    border-radius: 10px;
    padding: 0.7rem 0.85rem;
    margin-top: 0.6rem;
}
.status-dot {
    display: inline-block; width: 8px; height: 8px; border-radius: 50%;
    background: #34F5C5; margin-right: 6px;
    box-shadow: 0 0 8px #34F5C5;
}

.aegis-badge {
    padding: 0.25rem 0.7rem; border-radius: 999px; font-size: 0.72rem;
    font-weight: 600; letter-spacing: 0.04em;
}
.badge-live { background: rgba(52, 245, 197, 0.12); color: #34F5C5; border: 1px solid rgba(52, 245, 197, 0.3); }
.badge-demo { background: rgba(245, 158, 11, 0.12); color: #FBBF24; border: 1px solid rgba(251, 191, 36, 0.3); }

.verdict-hero {
    display: flex; align-items: center; gap: 1.2rem;
    border-radius: 14px; padding: 1.2rem 1.45rem; margin: 1.25rem 0 1.1rem 0;
    background: #0B1422; border: 1px solid rgba(52, 245, 197, 0.16);
}
.verdict-title { font-size: 1.18rem; font-weight: 700; margin-bottom: 0.25rem; }
.verdict-desc { font-size: 0.9rem; color: #CBD5E1; line-height: 1.55; }

.chain-step {
    border-radius: 10px; padding: 0.9rem; height: 100%;
    background: #0B1422; border: 1px solid rgba(148, 163, 184, 0.16);
}
.chain-obs { border-color: rgba(52, 245, 197, 0.5); background: rgba(20, 184, 166, 0.08); }
.chain-miss { opacity: 0.55; border-style: dashed; }

.hist-card {
    border-radius: 10px; padding: 0.9rem 1.1rem; margin-bottom: 0.55rem;
    background: #0B1422; border: 1px solid rgba(52, 245, 197, 0.14);
}
</style>
""", unsafe_allow_html=True)

ICON = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢", "Unknown": "⚪"}
BAND_HEX = {"Critical": "#EF4444", "High": "#F97316", "Medium": "#F59E0B", "Low": "#34F5C5", "Unknown": "#64748B"}

SHIELD_SVG = """
<svg width="52" height="58" viewBox="0 0 64 72" fill="none" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient id="aegisGrad" x1="0" y1="0" x2="64" y2="72" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#34F5C5"/>
      <stop offset="100%" stop-color="#0EA5E9"/>
    </linearGradient>
  </defs>
  <path d="M32 4L8 14V33C8 49.5 18.4 64.2 32 68C45.6 64.2 56 49.5 56 33V14L32 4Z"
        stroke="url(#aegisGrad)" stroke-width="3.2" fill="rgba(52,245,197,0.08)"/>
  <path d="M32 19L21 47H26.5L28.8 40.5H35.2L37.5 47H43L32 19ZM30.3 36L32 30.8L33.7 36H30.3Z"
        fill="url(#aegisGrad)"/>
  <ellipse cx="32" cy="36" rx="28" ry="9" transform="rotate(-18 32 36)"
           stroke="rgba(52,245,197,0.45)" stroke-width="1.5" fill="none"/>
</svg>
"""


def _plain_verdict(result: dict) -> str:
    s = result["summary"]
    lbl, score = s["overall_label"], s["overall_score"]
    n_ind, n_rel = len(result["indicators"]), len(result["relationships"])
    if lbl in ("Critical", "High"):
        return (f"Threat-intelligence sources flagged high-risk activity (score {score}/100) across {n_ind} indicator(s) "
                f"with {n_rel} connection(s). Do not visit or open these items outside an isolated environment.")
    if lbl == "Medium":
        return (f"Moderate risk signals were found (score {score}/100) across {n_ind} indicator(s). "
                "Review the evidence and pattern cues below before trusting this source.")
    if lbl == "Low":
        return (f"No malicious reports were found in the sources that answered ({n_ind} indicator(s) checked). "
                "Note: no reports does not guarantee an item is safe.")
    return (f"No external threat source could assess these {n_ind} indicator(s) (e.g., private IP or reserved test domain). "
            "Check the Pattern Cues and Evidence tabs for local analysis.")


if "user_id" not in st.session_state:
    st.session_state.user_id = f"session:{uuid.uuid4().hex[:12]}"

stat = client.status()
hist = client.history(user_id=st.session_state.user_id)

if stat["demo"]:
    SAMPLES = {
        "Suspicious Domain": "login-secure-update.malicious-example.com",
        "Campaign Case 2 (Overlapping)": "From: alert@account-example.test\nReply-To: actor@evil-drop.com\nSubject: Urgent! Verify your account\nURL: http://login-secure-update.malicious-example.com/auth",
        "Suspicious Link": "hxxp://promo.phish-example.com/verify/account.php",
        "IP Address": "203.0.113.50",
        "Security Log": (
            "2026-11-28 09:30:12 ALLOW src=192.0.2.10 dst=198.51.100.20 host=suspicious-example.com\n"
            "2026-11-28 09:31:40 ALLOW src=192.0.2.14 GET http://malware-drop.example/payload.bin\n"
            "2026-11-28 09:35:02 DENY src=192.0.2.10 dst=203.0.113.50"
        ),
    }
else:
    SAMPLES = {
        "Phishing Email": (
            "From: security-alert@account-example.test\n"
            "Reply-To: unknown-sender@external-example.test\n"
            "Subject: Urgent! Your account will be suspended\n\n"
            "Your account has been temporarily restricted. Verify your identity immediately.\n"
            "Attachment: payment_invoice.zip\n"
            "URL: http://account-example.test/verify"
        ),
        "Public IP (8.8.8.8)": "8.8.8.8",
        "Domain (example.com)": "example.com",
        "Antivirus Test Hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    }

if "result" not in st.session_state:
    st.session_state.result = None
if "text" not in st.session_state:
    st.session_state.text = ""
if "qa_history" not in st.session_state:
    st.session_state.qa_history = []
if "replay_step" not in st.session_state:
    st.session_state.replay_step = None
if "action_decisions" not in st.session_state:
    st.session_state.action_decisions = {}
if "page" not in st.session_state:
    st.session_state.page = "Investigate"
if "opt_expand" not in st.session_state:
    st.session_state.opt_expand = True
if "opt_ai" not in st.session_state:
    st.session_state.opt_ai = True

# ── Sidebar (Reference Design) ────────────────────────────────────────────────
with st.sidebar:
    st.markdown(
        f"<div style='text-align:center;padding:0.6rem 0 0.9rem 0;'>"
        f"{SHIELD_SVG}"
        f"<div style='font-size:1.45rem;font-weight:800;color:#F8FAFC;letter-spacing:0.06em;margin-top:0.25rem'>AEGIS</div>"
        f"<div style='font-size:0.78rem;color:#94A3B8;margin-top:0.1rem'>Threat Investigator</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

    if st.button(
        "🔍  Investigate",
        width="stretch",
        type="primary" if st.session_state.page == "Investigate" else "secondary",
    ):
        st.session_state.page = "Investigate"
        st.rerun()

    if st.button(
        f"🕒  Previous Investigations ({len(hist)})",
        width="stretch",
        type="primary" if st.session_state.page == "Previous Investigations" else "secondary",
    ):
        st.session_state.page = "Previous Investigations"
        st.rerun()

    if st.button(
        "ℹ️  About",
        width="stretch",
        type="primary" if st.session_state.page == "About" else "secondary",
    ):
        st.session_state.page = "About"
        st.rerun()

    if st.button(
        "⚙️  Settings",
        width="stretch",
        type="primary" if st.session_state.page == "Settings" else "secondary",
    ):
        st.session_state.page = "Settings"
        st.rerun()

    st.divider()
    mode_lbl = "Demo Mode" if stat["demo"] else "Live Intel"
    st.markdown(
        f"<div class='sidebar-status'>"
        f"<div style='font-size:0.82rem;font-weight:600;color:#F8FAFC'>"
        f"<span class='status-dot'></span>System Online</div>"
        f"<div style='font-size:0.73rem;color:#94A3B8;margin-top:0.2rem'>"
        f"All systems operational · {mode_lbl}</div>"
        f"</div>",
        unsafe_allow_html=True,
    )

# ── Dedicated Page: About ─────────────────────────────────────────────────────
if st.session_state.page == "About":
    st.subheader("About AEGIS")
    st.markdown(
        "<div class='verdict-hero'>"
        f"{SHIELD_SVG}"
        "<div>"
        "<div class='verdict-title' style='color:#34F5C5'>AEGIS — Autonomous Threat Investigation Platform</div>"
        "<div class='verdict-desc'>Analyze. Detect. Investigate. AEGIS transforms disconnected security indicators "
        "(URLs, domains, IPs, hashes, phishing emails, and server logs) into explainable threat investigations "
        "with relationship graphs, Campaign DNA memory, MITRE ATT&amp;CK timelines, SIEM hunt queries, and offline ML classification.</div>"
        "</div></div>",
        unsafe_allow_html=True,
    )
    a1, a2, a3 = st.columns(3)
    a1.markdown("<div class='feat-card'><div class='feat-icon'>🛡️</div><div><div class='feat-label'>Zero-Fetch Safety</div><div class='feat-sub'>Never opens or executes suspicious URLs or attachments.</div></div></div>", unsafe_allow_html=True)
    a2.markdown("<div class='feat-card'><div class='feat-icon'>🧠</div><div><div class='feat-label'>PhiUSIIL ML Classifier</div><div class='feat-sub'>Offline 21-feature RandomForest URL model (99.69% test acc).</div></div></div>", unsafe_allow_html=True)
    a3.markdown("<div class='feat-card'><div class='feat-icon'>🧬</div><div><div class='feat-label'>Campaign DNA</div><div class='feat-sub'>Links recurring infrastructure across saved investigations.</div></div></div>", unsafe_allow_html=True)
    st.stop()

# ── Dedicated Page: Settings ──────────────────────────────────────────────────
if st.session_state.page == "Settings":
    st.subheader("Settings & System Status")
    s1, s2 = st.columns(2)
    with s1:
        st.markdown("**Default Investigation Options**")
        st.session_state.opt_expand = st.checkbox("Expand connected IPs & domains", value=st.session_state.opt_expand)
        st.session_state.opt_ai = st.checkbox("Generate AI explanation", value=st.session_state.opt_ai)
    with s2:
        st.markdown("**Connected Intelligence & Engine**")
        st.write(f"- **Backend:** {'FastAPI (:8000)' if stat['api'] else 'Embedded'}")
        st.write(f"- **Mode:** {'Demo (simulated)' if stat['demo'] else 'Live Intel'}")
        st.write(f"- **Sources:** {', '.join(stat['sources']) if stat['sources'] else 'Demo Engine'} + AEGIS ML (PhiUSIIL)")
    st.stop()

# ── Dedicated Page: Previous Investigations ───────────────────────────────────
if st.session_state.page == "Previous Investigations":
    h_top1, h_top2 = st.columns([3.5, 1])
    h_top1.subheader("Previous Investigations")
    if h_top2.button("➕ New Investigation", type="primary", width="stretch"):
        st.session_state.page = "Investigate"
        st.session_state.result = None
        st.session_state.text = ""
        st.rerun()

    if not hist:
        st.info("No saved investigations yet in this session. Start a new check to see your investigation history here.")
        st.stop()

    m1, m2, m3 = st.columns(3)
    high_crit = sum(1 for x in hist if x.get("risk_label") in ("Critical", "High"))
    avg_score = round(sum(x.get("risk_score", 0) for x in hist) / max(len(hist), 1))
    m1.metric("Saved Investigations", len(hist))
    m2.metric("High / Critical", high_crit)
    m3.metric("Average Risk Score", f"{avg_score}/100")

    f1, f2 = st.columns([3, 1.2])
    q_hist = f1.text_input("Search investigations", placeholder="Filter by title, domain, URL, IP, or hash...", label_visibility="collapsed")
    risk_filter = f2.selectbox("Risk level", ["All", "Critical", "High", "Medium", "Low", "Unknown"], label_visibility="collapsed")

    filtered = [
        x for x in hist
        if (not q_hist or q_hist.lower() in x["title"].lower())
        and (risk_filter == "All" or x.get("risk_label") == risk_filter)
    ]

    if not filtered:
        st.warning("No investigations match your current search or filter.")
        st.stop()

    st.caption(f"Showing {len(filtered)} of {len(hist)} investigation(s)")
    for h in filtered:
        lbl = h.get("risk_label", "Unknown")
        color = BAND_HEX.get(lbl, "#64748B")
        c_info, c_open, c_del = st.columns([5.5, 1.1, 1.1])
        with c_info:
            st.markdown(
                f"<div class='hist-card' style='border-left: 4px solid {color};'>"
                f"<div style='display:flex;justify-content:space-between;align-items:center;gap:0.75rem'>"
                f"<div style='font-weight:600;color:#F3F4F6;word-break:break-word'>{ICON.get(lbl, '⚪')} {h['title']}</div>"
                f"<span style='font-weight:700;color:{color};white-space:nowrap;font-size:0.88rem'>{lbl} ({h['risk_score']}/100)</span>"
                f"</div>"
                f"<div style='font-size:0.78rem;color:#9CA3AF;margin-top:0.25rem'>Saved: {h['created_at']}</div>"
                f"</div>",
                unsafe_allow_html=True,
            )
        with c_open:
            if st.button("Open", key=f"page_load_{h['id']}", width="stretch", type="primary"):
                st.session_state.result = client.load(h["id"], user_id=st.session_state.user_id)
                st.session_state.qa_history = []
                st.session_state.replay_step = None
                st.session_state.page = "Investigate"
                st.rerun()
        with c_del:
            if st.button("Delete", key=f"page_del_{h['id']}", width="stretch"):
                client.delete_investigation(h["id"], user_id=st.session_state.user_id)
                if st.session_state.result and st.session_state.result.get("id") == h["id"]:
                    st.session_state.result = None
                st.rerun()

    st.stop()

# ── Investigate Page (Reference Design) ───────────────────────────────────────
def _load_uploaded():
    f = st.session_state.get("log_uploader")
    if f is not None:
        st.session_state.text = f.read(1_000_000).decode("utf-8", errors="replace")

# Hero Banner
hero_shield = SHIELD_SVG.replace('width="52" height="58"', 'width="110" height="122"')
st.markdown(
    f"<div class='aegis-hero'>"
    f"<div>"
    f"<h1 class='hero-title'>Welcome to <span class='hero-accent'>AEGIS</span></h1>"
    f"<div class='hero-sub'>Analyze. Detect. Investigate.</div>"
    f"<div class='hero-bar'></div>"
    f"<p class='hero-desc'>Check suspicious links, emails, IPs, files, or logs — and uncover the truth.</p>"
    f"</div>"
    f"<div>{hero_shield}</div>"
    f"</div>",
    unsafe_allow_html=True,
)

# 4 Feature Cards Row
fc1, fc2, fc3, fc4 = st.columns(4)
fc1.markdown(
    "<div class='feat-card feat-card-active'><div class='feat-icon'>🔗</div>"
    "<div><div class='feat-label'>Investigate Now</div><div class='feat-sub'>URL, IP, email, log</div></div></div>",
    unsafe_allow_html=True,
)
fc2.markdown(
    f"<div class='feat-card'><div class='feat-icon'>📄</div>"
    f"<div><div class='feat-label'>Previous Investigations</div><div class='feat-sub'>{len(hist)} saved case(s)</div></div></div>",
    unsafe_allow_html=True,
)
fc3.markdown(
    "<div class='feat-card'><div class='feat-icon'>🛡️</div>"
    "<div><div class='feat-label'>Security First</div><div class='feat-sub'>Zero-fetch URL safety</div></div></div>",
    unsafe_allow_html=True,
)
fc4.markdown(
    "<div class='feat-card'><div class='feat-icon'>⚡</div>"
    "<div><div class='feat-label'>Smarter Detection</div><div class='feat-sub'>Multi-source + ML</div></div></div>",
    unsafe_allow_html=True,
)

# Intake Box
with st.container(border=True):
    st.markdown("##### 🔍 Paste a URL, domain, IP, hash, email, or log")
    st.text_area(
        "Paste a URL, domain, IP, hash, email, or log",
        key="text",
        height=105,
        label_visibility="collapsed",
        placeholder="e.g. http://login-secure-update.malicious-example.com/verify",
    )

    col_go, col_samp, col_file, col_opt = st.columns([1.4, 1.2, 1.0, 0.8])
    go = col_go.button("🔍 Investigate Now →", type="primary", width="stretch")

    with col_samp.popover("🧪 Or try a sample", width="stretch"):
        for name, val in SAMPLES.items():
            st.button(
                name,
                key=f"s_{name}",
                width="stretch",
                on_click=lambda v=val: st.session_state.update(text=v),
            )

    with col_file.popover("📁 Upload Log", width="stretch"):
        st.file_uploader(
            "Choose a .log, .txt, .csv, or .json file",
            type=["log", "txt", "csv", "json"],
            key="log_uploader",
            on_change=_load_uploaded,
        )

    with col_opt.popover("⚙️ Options", width="stretch"):
        expand = st.checkbox("Find connected IPs & domains", value=st.session_state.opt_expand)
        use_ai = st.checkbox("Generate AI explanation", value=st.session_state.opt_ai)

if go:
    if not (st.session_state.text or "").strip():
        st.warning("Please enter a URL, domain, IP address, file hash, email, or log to investigate.")
    else:
        try:
            with st.spinner("Investigating…"):
                st.session_state.result = client.investigate(
                    st.session_state.text, expand, use_ai, user_id=st.session_state.user_id
                )
                st.session_state.qa_history = []
                st.session_state.replay_step = None
                st.rerun()
        except ValueError as e:
            st.warning(str(e))
        except Exception:
            st.error("Something went wrong while running the investigation. Please check your input and try again.")

r = st.session_state.result

if not r:
    st.stop()

# Results View — Clean & Simple
s = r["summary"]
lbl = s["overall_label"]
score_val = int(s["overall_score"])
color = BAND_HEX.get(lbl, "#6B7280")

if r["mode"] == "demo":
    st.warning("Demo Mode: results below use simulated data and should not be used for real security decisions.")

st.markdown(
    f"<div class='verdict-hero' style='border-left: 5px solid {color};'>"
    f"<div>"
    f"<div class='verdict-title' style='color:{color}'>{ICON.get(lbl, '⚪')} {lbl} Risk ({score_val}/100)</div>"
    f"<div class='verdict-desc'>{_plain_verdict(r)}</div>"
    f"</div>"
    f"</div>",
    unsafe_allow_html=True,
)

m1, m2, m3, m4 = st.columns(4)
m1.metric("Risk Score", f"{score_val} / 100")
m2.metric("Indicators", len(r["indicators"]))
m3.metric("Connections", len(r["relationships"]))
m4.metric("Time", f"{r.get('duration_s', '?')} s")

# Interactive Investigation Replay (for step-by-step walkthrough & live demos)
rc1, rc2 = st.columns([1.4, 4])
if st.session_state.replay_step is None:
    if rc1.button("▶ Replay Investigation", width="stretch"):
        st.session_state.replay_step = 1
        st.rerun()
else:
    step = st.session_state.replay_step
    REPLAY_STEPS = [
        "1. Artifacts Extracted",
        "2. Threat Intel Collected",
        "3. Relationships Discovered",
        "4. Risk & Confidence Assessed",
        "5. Attack Timeline Reconstructed",
        "6. Response Plan Ready",
    ]
    with st.container(border=True):
        rh1, rh2, rh3, rh4 = st.columns([3, 1, 1, 1])
        rh1.markdown(f"**▶ Investigation Replay — Step {step}/6: {REPLAY_STEPS[step - 1]}**")
        if rh2.button("⬅ Back", disabled=step <= 1, width="stretch"):
            st.session_state.replay_step = step - 1
            st.rerun()
        if rh3.button("Next ➡", disabled=step >= 6, type="primary", width="stretch"):
            st.session_state.replay_step = step + 1
            st.rerun()
        if rh4.button("✖ Exit", width="stretch"):
            st.session_state.replay_step = None
            st.rerun()
        st.progress(step / 6)
        if step == 1:
            st.write(f"Extracted **{len(r['indicators'])}** indicator(s): " + ", ".join(f"`{i['value']}` ({i['type']})" for i in r["indicators"][:8]))
        elif step == 2:
            st.write("Queried threat-intelligence sources: " + (", ".join(f"**{k}**" for k in r.get("sources", {})) or "Local/Demo only"))
        elif step == 3:
            st.write((r.get("relationship_intel") or {}).get("summary", f"Found {len(r['relationships'])} relationship(s)."))
        elif step == 4:
            st.write(f"Overall risk assessed at **{s['overall_score']}/100 ({s['overall_label']})** across **{len(r['evidence'])}** evidence item(s).")
        elif step == 5:
            obs = [c["stage"] for c in (r.get("attack_chain") or []) if c["status"] == "Observed"]
            st.write("Observed attack stages: " + (", ".join(obs) if obs else "None confirmed directly from input."))
        else:
            st.write(f"Generated **{len(r.get('response_plan') or [])}** prioritized defensive recommendation(s). See the **🛡️ Response Plan** tab.")

# Clean, Full-Width Tabs
tab_sum, tab_graph, tab_dna, tab_chain, tab_resp, tab_ev, tab_rep = st.tabs([
    "📖 Summary & Ask AEGIS",
    "🕸️ Threat Graph",
    "🧬 Campaign DNA",
    "⛓️ Attack Chain & MITRE",
    "🛡️ Response Plan",
    "📋 Detailed Evidence",
    "📄 Export Report",
])

with tab_sum:
    col_left, col_right = st.columns([1.35, 1])
    with col_left:
        st.subheader("Investigation Summary")
        st.caption(f"Generated by: {r['ai']['generated_by']}" + (f" ({r['ai']['model']})" if r["ai"].get("model") else ""))
        st.markdown(r["ai"]["text"])

        patterns = r.get("patterns") or []
        if patterns:
            st.subheader("Suspicious Language & Pattern Cues")
            st.caption("These are pattern observations from your text—not proof of malware.")
            for p in patterns:
                (st.warning if p["level"] == "warning" else st.info)(f"**{p['title']}:** {p['detail']}")

    with col_right:
        st.subheader("💬 Ask AEGIS")
        st.caption("Ask a plain-English question about this result. Answers use only the collected evidence.")
        q1, q2 = st.columns(2)
        quick_q = None
        if q1.button("Why is this risky?", width="stretch"):
            quick_q = "Why are these indicators suspicious?"
        if q2.button("What should I do next?", width="stretch"):
            quick_q = "What should I investigate next?"
        q3, q4 = st.columns(2)
        if q3.button("Show connected indicators", width="stretch"):
            quick_q = "Show me all connected indicators and supporting evidence."
        if q4.button("Connected past cases?", width="stretch"):
            quick_q = "What evidence connects this investigation to past cases?"

        typed_q = st.chat_input("Ask a question about this investigation...")
        active_q = quick_q or typed_q
        if active_q:
            ans = client.ask(r, active_q)
            st.session_state.qa_history.append({"q": active_q, "a": ans["answer"]})

        for item in st.session_state.qa_history[-4:]:
            with st.container(border=True):
                st.markdown(f"**You:** {item['q']}")
                st.markdown(item["a"])

        with st.expander("Limitations & Data Gaps"):
            for lim in r["limitations"]:
                st.markdown(f"- {lim}")

with tab_graph:
    st.caption("🟢 Low · 🟡 Medium · 🟠 High · 🔴 Critical · ⚪ Unknown  |  Solid line = Confirmed/Reported · Dashed = Inferred")
    all_nodes = r["graph"]["nodes"]
    all_edges = r["graph"]["edges"]
    gf1, gf2 = st.columns(2)
    f_types = gf1.multiselect("Filter node types", sorted({n["type"] for n in all_nodes}), default=[])
    f_confs = gf2.multiselect("Filter edge confidence", sorted({e["confidence"] for e in all_edges}), default=[])

    vis_nodes = [n for n in all_nodes if not f_types or n["type"] in f_types]
    vis_ids = {n["id"] for n in vis_nodes}
    vis_edges = [e for e in all_edges if e["from"] in vis_ids and e["to"] in vis_ids and (not f_confs or e["confidence"] in f_confs)]
    vis_graph = {"nodes": vis_nodes, "edges": vis_edges}

    if vis_nodes:
        st.iframe(render_html(vis_graph, height=560), height=580)
        if not vis_edges:
            st.caption("Showing isolated indicator(s) — no edges matched the current data or filter.")
    else:
        st.info("No nodes match the current filter.")

    nodes = {n["id"]: n for n in vis_nodes}
    if nodes:
        with st.expander("Inspect a node or connection"):
            pick = st.selectbox("Choose indicator", list(nodes), format_func=lambda k: f"{nodes[k]['type'].upper()}: {nodes[k]['value']}")
            st.json({k: v for k, v in nodes[pick].items() if v is not None})
            links = [e for e in vis_edges if pick in (e["from"], e["to"])]
            if links:
                st.dataframe(pd.DataFrame([{
                    "From": nodes[e["from"]]["value"], "Relationship": e["relation"], "To": nodes[e["to"]]["value"],
                    "Confidence": e["confidence"], "Source": e["source"], "Timestamp": e.get("timestamp") or "—",
                } for e in links]), width="stretch", hide_index=True)

    rel_intel = r.get("relationship_intel") or {}
    if rel_intel:
        st.divider()
        st.subheader("Explainable Relationship Intelligence")
        st.write(rel_intel.get("summary", ""))
        ri1, ri2 = st.columns(2)
        with ri1:
            st.markdown("**Shared Infrastructure & Hubs**")
            hubs = rel_intel.get("shared_infra") or []
            if hubs:
                for h in hubs:
                    st.warning(f"**{h['hub']}** ({h['hub_type']}) connects {h['connected_count']} indicators: {', '.join(h['connected'][:4])}. *{h['caveat']}*")
            else:
                st.caption("No shared infrastructure hubs detected.")
        with ri2:
            st.markdown("**Risk Propagation & Temporal Cues**")
            for p in rel_intel.get("risk_propagation") or []:
                st.info(f"`{p['indicator']}` received **+{p['points_added']}** via `{p['linked_to']}` ({p['reason']}).")
            for t in rel_intel.get("temporal") or []:
                st.caption(f"⏱️ {t}")
            if not (rel_intel.get("risk_propagation") or rel_intel.get("temporal")):
                st.caption("No risk propagation or temporal clusters detected.")

with tab_dna:
    st.subheader("🧬 AEGIS Campaign DNA — Cross-Investigation Memory")
    dna = r.get("campaign_dna") or {}
    status = dna.get("cluster_status", "Isolated Case")
    st.info(f"**Status: {status}** — {dna.get('summary', 'Run multiple investigations in this session to detect recurring threats.')}")

    matches = dna.get("matches") or []
    if matches:
        st.markdown("**Linked Previous Investigations**")
        for m in matches:
            with st.container(border=True):
                st.markdown(
                    f"**{m['title']}** (`{m['case_id']}`) · Similarity: **{m['similarity_score']}%** · Confidence: **{m['confidence']}**"
                )
                for rsn in m["reasons"]:
                    st.markdown(f"- {rsn}")
                st.caption(f"⚠️ {m['caveat']}")
    else:
        st.caption("No overlap with earlier investigations in this session yet. Try running **Campaign Case 2 (Overlapping)** from *Try a Sample* to see Campaign DNA link cases automatically.")

    ov = client.campaigns(user_id=st.session_state.user_id)
    st.divider()
    st.markdown("**Session Campaign Memory Overview**")
    cm1, cm2, cm3, cm4 = st.columns(4)
    cm1.metric("Investigations Stored", ov.get("investigations_stored", 0))
    cm2.metric("Campaign Clusters", ov.get("cluster_count", 0))
    cm3.metric("Recurring Indicators", ov.get("recurring_count", 0))
    cm4.metric("Cross-Case Links", ov.get("link_count", 0))
    if (ov.get("graph") or {}).get("edges"):
        st.markdown("**Cross-Case Campaign Graph** (Purple squares = Investigations · Colored nodes = Recurring Indicators)")
        st.iframe(render_html(ov["graph"], height=400), height=420)
    for cl in ov.get("clusters") or []:
        with st.expander(f"🔗 {cl['name']} — {cl['case_count']} cases ({cl['status']})"):
            st.write("Recurring indicators: " + (", ".join(f"`{x}`" for x in cl["recurring_indicators"]) or "None"))
            for c in cl["cases"]:
                st.caption(f"- {c['title']} ({c['risk_label']} {c['risk_score']}/100)")

with tab_chain:
    st.subheader("Evidence-Based Attack Timeline")
    st.caption("Stages are marked **Observed**, **Inferred**, or **Unknown** — never presented as a confirmed attack sequence without evidence.")
    chain = r.get("attack_chain") or []
    ev_by_id = {e["id"]: e for e in r.get("evidence", [])}
    cols = st.columns(len(chain) or 1)
    for col, stg in zip(cols, chain):
        st_lbl = stg["status"]
        cls = "chain-obs" if st_lbl == "Observed" else ("chain-miss" if st_lbl == "Unknown" else "")
        badge_txt = {"Observed": "🟢 Observed", "Inferred": "🟡 Inferred", "Unknown": "⚪ Unknown"}.get(st_lbl, st_lbl)
        col.markdown(
            f"<div class='chain-step {cls}'>"
            f"<div style='font-weight:700;font-size:0.88rem;color:#F3F4F6'>{stg['stage']}</div>"
            f"<div style='font-size:0.75rem;color:#2DD4BF;margin:0.2rem 0'>{badge_txt}</div>"
            f"<div style='font-size:0.78rem;color:#9CA3AF;word-break:break-word'>{stg['detail']}</div>"
            f"</div>",
            unsafe_allow_html=True,
        )
        eids = stg.get("evidence_ids") or []
        if eids:
            with col.expander(f"Evidence ({len(eids)})"):
                for eid in eids:
                    if eid in ev_by_id:
                        st.caption(f"**[{eid}]** {ev_by_id[eid]['text']}")

    st.divider()
    st.subheader("MITRE ATT&CK Mapping")
    mitre = r.get("mitre") or []
    if not mitre:
        st.info("No MITRE ATT&CK techniques were mapped from the current evidence.")
    else:
        for m in mitre:
            st.markdown(f"- **{m['id']} — {m['name']}** (*{m['tactic']}*, {m['confidence']}): {m['evidence']}")

with tab_resp:
    st.subheader("Defensive Response Planner (Safe Simulation)")
    st.caption("Prioritized recommendations grounded in collected evidence. Actions are simulated — approve or dismiss for your analyst workflow.")
    plan = r.get("response_plan") or []
    PRIO_ICON = {"Immediate": "🔴", "High": "🟠", "Medium": "🟡", "Informational": "⚪"}
    for act in plan:
        aid = f"{r['id']}:{act['id']}"
        status = st.session_state.action_decisions.get(aid, "Pending")
        with st.container(border=True):
            c_info, c_btn1, c_btn2 = st.columns([4.5, 1, 1])
            ev_tags = " ".join(f"`[{eid}]`" for eid in act.get("evidence_ids") or [])
            c_info.markdown(
                f"{PRIO_ICON.get(act['priority'], '⚪')} **{act['priority']} — {act['title']}**  \n"
                f"Target: `{act['target']}` · Category: *{act['category']}* · Status: **{status}**  \n"
                f"{act['rationale']} {ev_tags}"
            )
            if c_btn1.button("✅ Approve", key=f"app_{aid}", width="stretch"):
                st.session_state.action_decisions[aid] = "Approved"
                st.rerun()
            if c_btn2.button("🚫 Dismiss", key=f"dis_{aid}", width="stretch"):
                st.session_state.action_decisions[aid] = "Dismissed"
                st.rerun()

    st.divider()
    with st.expander("🔍 Ready-to-Use SIEM Hunt Queries (Sigma / KQL / Splunk)", expanded=True):
        hq = generate_hunt_queries(r["indicators"])
        qt1, qt2, qt3 = st.tabs(["Sigma (YAML)", "Microsoft Sentinel (KQL)", "Splunk (SPL)"])
        qt1.code(hq["sigma"], language="yaml")
        qt2.code(hq["kql"], language="sql")
        qt3.code(hq["splunk"], language="text")

with tab_ev:
    rows = [{
        "Risk Score": i["risk"]["score"] if i.get("risk") else 0,
        "Rating": f"{ICON.get(i['risk']['label'], '⚪')} {i['risk']['label']}" if i.get("risk") else "—",
        "Type": i["type"].upper(),
        "Value": i["value"],
        "Origin": i["origin"],
    } for i in r["indicators"]]
    st.dataframe(
        pd.DataFrame(rows), width="stretch", hide_index=True,
        column_config={"Risk Score": st.column_config.ProgressColumn("Risk Score", min_value=0, max_value=100, format="%d/100")},
    )
    for i in r["indicators"]:
        if not i.get("risk"):
            continue
        rk = i["risk"]
        with st.expander(f"{ICON.get(rk['label'], '⚪')} {i['value']} — {rk['score']}/100 ({rk['label']})"):
            if rk["note"]:
                st.info(rk["note"])
            st.markdown("**Why this score:**")
            for x in rk["reasons"] or [{"points": 0, "text": "No scoring evidence", "source": "-", "time": ""}]:
                st.markdown(f"- `+{x['points']}` {x['text']} — *{x['source']}* {x['time']}")
            st.dataframe(pd.DataFrame([{
                "Source": q["source"], "Status": q["status"], "Checked (UTC)": q["queried_at"],
                "Result": q["summary"] or q.get("error") or "",
            } for q in i["intel"]]), width="stretch", hide_index=True)

with tab_rep:
    st.subheader("Download Investigation Report")
    st.write("Export a full PDF report, Markdown brief, raw JSON, or STIX 2.1 threat-intelligence bundle.")
    d1, d2, d3, d4 = st.columns(4)
    d1.download_button("⬇️ PDF Report", client.report_pdf(r), file_name=f"aegis-{r['id']}.pdf",
                       mime="application/pdf", type="primary", width="stretch")
    d2.download_button("📝 Summary (.md)", r["ai"]["text"], file_name=f"aegis-{r['id']}-summary.md",
                       mime="text/markdown", width="stretch")
    d3.download_button("📦 Raw Data (.json)", json.dumps(r, indent=2), file_name=f"aegis-{r['id']}.json",
                       mime="application/json", width="stretch")
    d4.download_button("🔗 STIX 2.1 (.json)", json.dumps(build_stix_bundle(r), indent=2), file_name=f"aegis-{r['id']}-stix.json",
                       mime="application/json", width="stretch")
