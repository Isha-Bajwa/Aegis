# 🛡️ AEGIS — AI-Powered Cyber Threat Intelligence & Investigation Platform
*See the Threat. Connect the Evidence. Strengthen the Defense.*

## Problem & Solution Summary
- **Problem:** Security analysts investigating suspicious URLs, domains, IPs, hashes, or logs often have to jump between disconnected tools, manually correlate scattered results, and interpret dense technical outputs—making investigations slow and relationships easy to miss.
- **Solution:** **AEGIS** unifies the investigation workflow into one platform. Submit an indicator or security log → AEGIS validates and normalizes indicators, queries threat-intelligence sources, calculates a transparent rule-based risk score, maps evidence-supported relationships in an interactive graph, generates an evidence-cited AI explanation, and exports a structured PDF report.

> **Important:** AEGIS supports human analysts; it does not replace them or declare an indicator "safe" solely because no threat source reported it.

---

## Tech Stack
| Layer | Technology |
|---|---|
| Frontend Dashboard | Streamlit |
| Backend API | FastAPI + Uvicorn |
| Indicator & Log Processing | Python, `ipaddress`, `urllib.parse`, Pandas |
| Threat Intelligence | VirusTotal, URLhaus (abuse.ch), AbuseIPDB (+ offline Demo Mode) |
| Graph Analysis & Visualization | NetworkX + PyVis |
| AI Investigation Assistant | Gemini / Anthropic / OpenAI API (with deterministic `[E#]` template fallback) |
| PDF Reports | ReportLab + Matplotlib |
| Persistence | SQLite |
| Testing | Pytest + FastAPI TestClient |

---

## Folder Structure
```text
aegis/
├── app.py                  # Streamlit interactive dashboard (UI)
├── client.py               # API client with automatic embedded-engine fallback
├── run.py                  # One-command launcher (FastAPI :8000 + Streamlit :8501)
├── requirements.txt        # Production dependencies
├── requirements-dev.txt    # Dev/test dependencies (pytest, httpx)
├── .env.example            # Environment variable template (never commit .env)
├── Dockerfile              # Container image for deployment
├── docker-compose.yml      # Local multi-service setup
├── data/                   # SQLite history & intel cache (git-ignored)
├── backend/
│   ├── main.py             # FastAPI endpoints & rate limiting
│   ├── config.py           # Env configuration & risk weights
│   ├── db.py               # SQLite investigation history & cache
│   ├── indicators.py       # Stage 1-2: Parsing, refanging, validation, log extraction
│   ├── risk.py             # Stage 4: Explainable 0-100 risk scoring & neighbor propagation
│   ├── graph.py            # Stage 5-6: NetworkX graph + PyVis HTML rendering
│   ├── pipeline.py         # End-to-end investigation orchestrator
│   ├── ai.py               # Stage 7: Evidence-only LLM assistant + template fallback
│   ├── report.py           # Stage 8: ReportLab PDF generator
│   └── intel/              # Stage 3: Threat-intel connectors
│       ├── base.py         # Shared HTTP helper, caching, rate-limit handling
│       ├── virustotal.py   # VirusTotal v3 connector
│       ├── urlhaus.py      # abuse.ch URLhaus connector
│       ├── abuseipdb.py    # AbuseIPDB v2 connector
│       └── demo.py         # Deterministic offline simulator for Demo Mode
└── tests/
    └── test_core.py        # Unit, pipeline, security, PDF, graph & API tests
```

---

## Quick Start & Demo Notes
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env              # Optional: add API keys
python run.py                     # Starts FastAPI (:8000) + Streamlit (:8501)
```
Open **http://127.0.0.1:8501**.

### Demo Mode (No API Keys Required)
With no API keys configured, AEGIS automatically runs in clearly labelled **DEMO MODE** using simulated intelligence (`TEST-NET` IPs and `.example` domains) so the full end-to-end workflow can be tested immediately without external credentials:
- Click any **Try an example** button (`Malicious Domain`, `Phishing URL`, `Suspicious IP`, `Security Log`, `File Hash`), or upload a `.log`/`.txt` file.
- No login is required.

### Standalone / Streamlit Community Cloud Deployment
`streamlit run app.py` works standalone—`client.py` automatically falls back to the embedded Python engine when the FastAPI service is not running separately.

---

## Going Live (Optional API Keys)
Add keys to `.env` (or your hosting provider's Secrets manager—never commit `.env`):
- `VIRUSTOTAL_API_KEY`
- `URLHAUS_API_KEY` (free abuse.ch Auth-Key)
- `ABUSEIPDB_API_KEY`
- `GEMINI_API_KEY` (or `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`) for LLM-generated explanations

Set `AEGIS_DEMO=false` to force live mode. Free API tiers are rate-limited; AEGIS caches responses, caps 1-hop expansion (`AEGIS_MAX_EXPAND`), and surfaces `rate_limited` as a data gap rather than crashing.

---

## Design Guarantees
- **Safe by default:** Suspicious URLs and files are **never opened or executed**; indicators are only queried via intel APIs. No active DNS lookups.
- **Untrusted input & responses:** All user inputs and API responses are strictly validated; URL credentials are stripped; private/reserved IPs (`10.x`, `192.168.x`, etc.) and internal TLDs (`.local`, `.corp`, `.internal`) are **never** sent to external services.
- **Evidence-linked graph:** Every edge stores its source, timestamp, and confidence (`confirmed`, `reported`, or `inferred` dashed links).
- **No reports ≠ safe:** Labels are `Unknown` when no source answered; `Low` carries an explicit not-proof-of-safety notice.
- **Grounded AI:** The AI assistant receives only structured evidence (never raw logs), must cite `[E#]` evidence IDs, and unknown citations are flagged.

---

## Risk Model (Project-Defined Heuristic)
Bands: `0–29` Low · `30–59` Medium · `60–79` High · `80–100` Critical.
Default weights: VirusTotal `8`/malicious engine (cap `40`) + `3`/suspicious (cap `10`); URLhaus listed `35` (`+10` if online); AbuseIPDB `confidence × 0.4` (cap `40`) `+5` if reported in 30 days; `+10` per link to a high-risk indicator (cap `15`). Override via `AEGIS_RISK_WEIGHTS`.

---

## Running Tests
```bash
pip install -r requirements-dev.txt
python -m pytest -v
```
