# 🛡️ AEGIS — AI-Powered Cyber Threat Intelligence & Investigation Platform

*Analyze. Detect. Investigate. — Transform disconnected security artifacts into evidence-backed threat investigations.*

[![Live App](https://img.shields.io/badge/Live%20Demo-Streamlit%20Cloud-34F5C5?style=for-the-badge&logo=streamlit&logoColor=042F2E)](https://ckyx4g6cwqv7qvcpuqgxph.streamlit.app/)
[![Demo Video](https://img.shields.io/badge/Demo%20Video-Google%20Drive-4285F4?style=for-the-badge&logo=google-drive&logoColor=white)](https://docs.google.com/videos/d/16Muzp9ZarKJLBW6aLC2FG-q2khWGambrHiFM_78xRhc/play?usp=sharing)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

**Live Deployed App:** [https://ckyx4g6cwqv7qvcpuqgxph.streamlit.app/](https://ckyx4g6cwqv7qvcpuqgxph.streamlit.app/)
**Demo Video:** [Watch on Google Drive](https://docs.google.com/videos/d/16Muzp9ZarKJLBW6aLC2FG-q2khWGambrHiFM_78xRhc/play?usp=sharing)

---

## 📹 Demo Video

> Watch a full walkthrough of AEGIS in action — from submitting a suspicious URL to exploring the Threat Graph, Campaign DNA, MITRE ATT&CK chain, and AI-generated investigation summary.

**[▶ Watch Demo on Google Drive](https://docs.google.com/videos/d/16Muzp9ZarKJLBW6aLC2FG-q2khWGambrHiFM_78xRhc/play?usp=sharing)**

---

## Overview

Security analysts investigating suspicious URLs, domains, IP addresses, file hashes, phishing emails, or server logs often have to pivot manually across disconnected tools and interpret dense raw outputs. **AEGIS** unifies that workflow into a single, safe, explainable investigation platform.

Paste an indicator, email, or log file and AEGIS automatically:
1. **Extracts & normalizes** indicators (defanged URLs like `hxxps://`, domains, IPv4/IPv6, MD5/SHA1/SHA256 hashes, log events).
2. **Collects multi-source threat intelligence** from VirusTotal, abuse.ch URLhaus, and AbuseIPDB (or offline Demo Mode).
3. **Runs an offline ML phishing classifier** (21-feature RandomForest trained on the PhiUSIIL dataset) on URLs without ever fetching or opening them.
4. **Calculates a transparent, explainable risk score (0–100)** with per-reason point attribution, conflict detection, and bounded neighbor-risk propagation.
5. **Builds an interactive Threat Graph** (NetworkX + PyVis) and **Investigation Replay** timeline.
6. **Maps Attack Chain & MITRE ATT&CK** techniques conservatively from observed and inferred evidence.
7. **Links Campaign DNA** across saved investigations to surface recurring infrastructure.
8. **Generates an evidence-cited AI Summary & Ask AEGIS Q&A** (Gemini / Anthropic / OpenAI, with a deterministic template fallback) and **exports PDF reports, STIX 2.1 bundles, and SIEM hunt queries**.

> **Important:** AEGIS assists human analysts—it never replaces human judgment and never declares an indicator "safe" solely because external sources returned no reports.

---

## Key Capabilities

| Capability | Description |
|---|---|
| **Multi-Source Intel Fan-Out** | Queries VirusTotal v3, abuse.ch URLhaus, and AbuseIPDB v2 concurrently with SQLite response caching and graceful rate-limit handling. |
| **Offline ML Phishing Classifier** | 21 pure URL-string structural features (`URLLength`, `NoOfSubDomain`, `IsHTTPS`, `TLDLegitimateProb`, obfuscation signals, etc.) using `scikit-learn` RandomForest trained on PhiUSIIL (`GroupShuffleSplit` by domain) with a known-safe domain allowlist. |
| **Explainable Risk Scoring** | Transparent 0–100 scoring across 4 bands (`Low`, `Medium`, `High`, `Critical`) with explicit reason breakdown, source conflict detection, and `Unknown` state when no source answers. |
| **Evidence-Grounded AI & Ask AEGIS** | Summarizes findings and answers plain-English analyst questions using strictly `<evidence>` payloads with `[E#]` citation validation. |
| **Interactive Threat Graph & Replay** | Visualizes confirmed, reported, and inferred relationships with type/confidence filters and a 6-step Investigation Replay mode. |
| **Campaign DNA** | Compares indicators and infrastructure across saved investigations in SQLite to detect recurring campaigns. |
| **Response Plan, STIX & PDF Export** | Generates prioritized defensive actions, ready-to-run SIEM hunt queries, STIX 2.1 JSON bundles, and formatted ReportLab PDF reports. |

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Frontend Dashboard** | Streamlit (`app.py`) |
| **Backend API** | FastAPI + Uvicorn (`backend/main.py`) |
| **ML Classification** | `scikit-learn` RandomForest + `numpy` (`backend/phishing_model.py`, `train_model.py`) |
| **Threat Intelligence** | VirusTotal v3, URLhaus (abuse.ch), AbuseIPDB v2 + Demo Simulator |
| **Graph & Visualization** | NetworkX + PyVis |
| **AI Assistant** | Google Gemini (`gemini-3.5-flash` / `gemini-3.5-flash-lite`), Anthropic, or OpenAI + deterministic fallback |
| **Reporting & Export** | ReportLab (PDF), Matplotlib, STIX 2.1 JSON |
| **Persistence** | SQLite (`data/aegis.db`) with signed per-session isolation |
| **Testing** | Pytest + FastAPI TestClient (`tests/test_core.py`) |

---

## Project Structure

```text
aegis/
├── app.py                      # Streamlit web dashboard (Investigate, Previous Investigations, About, Settings)
├── client.py                   # Frontend API client with automatic embedded-engine fallback
├── run.py                      # Unified launcher (FastAPI :8000 + Streamlit :8501)
├── train_model.py              # Trains the 21-feature PhiUSIIL RandomForest phishing model
├── download_dataset.py         # Downloads the PhiUSIIL dataset for local model training
├── requirements.txt            # Production dependencies
├── requirements-dev.txt        # Development & test dependencies
├── Dockerfile                  # Production container image
├── docker-compose.yml          # Container orchestration
├── .env.example                # Environment variable template (never commit .env)
├── .streamlit/config.toml      # Midnight Navy + Mint-Teal UI theme
├── backend/
│   ├── main.py                 # FastAPI routes, rate limiting, and signed session auth
│   ├── config.py               # Environment config, demo mode toggle, and risk weights
│   ├── db.py                   # SQLite persistence for investigations and intel cache
│   ├── indicators.py           # Parsing, refanging, validation, and log extraction
│   ├── heuristics.py           # Email header, urgency language, and URL structural cues
│   ├── phishing_model.py       # Offline 21-feature URL phishing classifier + safe-domain allowlist
│   ├── risk.py                 # Transparent 0–100 risk scoring & neighbor propagation
│   ├── correlation.py          # Relationship inference across indicators and log events
│   ├── graph.py                # NetworkX graph builder + PyVis HTML renderer
│   ├── campaign.py             # Cross-case Campaign DNA matching
│   ├── chain_mitre.py          # Attack chain reconstruction & MITRE ATT&CK mapping
│   ├── response_planner.py     # Defensive recommendations, SIEM hunt queries & STIX 2.1 export
│   ├── ai.py                   # Evidence-grounded LLM summarizer, Ask AEGIS Q&A & template fallback
│   ├── report.py               # ReportLab PDF report generator
│   ├── pipeline.py             # End-to-end investigation orchestrator
│   └── intel/
│       ├── __init__.py         # Multi-source intelligence fan-out
│       ├── base.py             # Shared HTTP client, caching, and error normalization
│       ├── virustotal.py       # VirusTotal v3 connector
│       ├── urlhaus.py          # abuse.ch URLhaus connector
│       ├── abuseipdb.py        # AbuseIPDB v2 connector
│       ├── ml_classifier.py    # Offline ML intel source wrapper
│       └── demo.py             # Deterministic offline simulator for Demo Mode
└── tests/
    └── test_core.py            # 31 unit, pipeline, security, ML, PDF, graph & API tests
```

---

## Quick Start

### 1. Local Setup
```bash
git clone https://github.com/Isha-Bajwa/Aegis.git
cd Aegis

python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
cp .env.example .env
python run.py
```
Open **http://127.0.0.1:8501** in your browser (FastAPI docs are available at **http://127.0.0.1:8000/docs**).

### 2. Optional: Train the ML Phishing Classifier Locally
The repository excludes large raw datasets and model binaries (`data/*.pkl`, `datasets/`). To enable the offline ML URL classifier locally:
```bash
python download_dataset.py
python train_model.py
```
This saves the trained model bundle to `data/phishing_model.pkl`. If the file is absent, AEGIS skips the ML source cleanly without affecting investigations.

### 3. Docker Deployment
```bash
cp .env.example .env
# Add your API keys inside .env
docker compose up -d --build
```
- Dashboard: `http://localhost:8501`
- API: `http://localhost:8000`

### 4. Streamlit Community Cloud
Deploy `app.py` directly on Streamlit Community Cloud. Because `client.py` automatically falls back to the in-process engine when FastAPI is not running separately, no separate backend service is required. Add your keys in **App Settings → Secrets** (TOML format):
```toml
GEMINI_API_KEY = "your-key"
VIRUSTOTAL_API_KEY = "your-key"
ABUSEIPDB_API_KEY = "your-key"
URLHAUS_API_KEY = "your-key"
AEGIS_DEMO = "auto"
```

---

## Configuration & Modes

| Variable | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal v3 API key |
| `URLHAUS_API_KEY` | abuse.ch URLhaus Auth-Key |
| `ABUSEIPDB_API_KEY` | AbuseIPDB v2 API key |
| `GEMINI_API_KEY` | Google Gemini API key for AI summaries & Ask AEGIS (or use `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`) |
| `AEGIS_DEMO` | `auto` (demo only when no intel keys are set), `true` (always simulated), or `false` (live) |
| `AEGIS_MAX_EXPAND` | Maximum 1-hop discovered IPs/domains to expand (default `5`) |
| `AEGIS_RISK_WEIGHTS` | Optional JSON overrides for risk scoring weights |

---

## Risk Scoring Model

- **Risk Bands:** `0–29` **Low** · `30–59` **Medium** · `60–79` **High** · `80–100` **Critical** (or **Unknown** when no source answered).
- **Default Weights:**
  - **VirusTotal:** `+8` per malicious engine (cap `40`), `+3` per suspicious engine (cap `10`)
  - **URLhaus:** `+35` if listed, `+10` if actively online
  - **AbuseIPDB:** `confidence × 0.4` (cap `40`), `+5` if `confidence > 0` and reported within `30` days
  - **AEGIS ML (PhiUSIIL):** up to `35` points when URL `phishing_prob >= 0.55`
  - **Correlation:** `+10` per link to a high-risk indicator (cap `15`)

---

## Security & Design Guarantees

- **Zero-Fetch URL Safety:** Suspicious URLs and attachments are never opened, rendered, or executed.
- **Private Network Protection:** Private/reserved IPs (`10.x`, `192.168.x`, loopback) and internal TLDs (`.local`, `.corp`, `.internal`) are never sent to external threat-intel APIs.
- **Credential Hygiene:** URL credentials (`user:pass@host`) are stripped during normalization; `.env`, `.session_secret`, and local SQLite databases are git-ignored.
- **Prompt-Injection Defense:** The AI assistant receives only sanitized, structured `<evidence>` JSON (never raw untrusted logs) and validates `[E#]` citations.

---

## Running Tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/test_core.py -v
```
All **31 tests** cover indicator parsing, private-IP blocking, risk scoring, ML feature extraction & classification, Campaign DNA, MITRE mapping, PDF/graph rendering, signed session isolation, and FastAPI endpoints.
