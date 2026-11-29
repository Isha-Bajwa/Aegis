"""Frontend client: uses the FastAPI backend when reachable, otherwise runs the engine in-process."""
import os

import requests

API_URL = os.getenv("AEGIS_API_URL", "http://127.0.0.1:8000").rstrip("/")


def api_up() -> bool:
    try:
        return requests.get(f"{API_URL}/health", timeout=1.5).status_code == 200
    except requests.RequestException:
        return False


def _headers(user_id: str) -> dict:
    from backend.config import sign_session
    return {"X-Session-Token": sign_session(user_id or "guest")}


def investigate(text, expand=True, use_ai=True, user_id="guest") -> dict:
    if api_up():
        r = requests.post(
            f"{API_URL}/investigate",
            json={"input": text, "expand": expand, "use_ai": use_ai},
            headers=_headers(user_id),
            timeout=300,
        )
        if r.status_code in (422, 429):
            detail = r.json().get("detail", "Request rejected")
            if isinstance(detail, list):
                msgs = [d.get("msg", "Invalid input") for d in detail if isinstance(d, dict)]
                if any("at least 1 character" in m for m in msgs):
                    raise ValueError("Please enter a URL, domain, IP address, file hash, email, or log to investigate.")
                raise ValueError("; ".join(msgs) or "Invalid input. Please check what you entered and try again.")
            raise ValueError(str(detail))
        r.raise_for_status()
        return r.json()
    from backend.pipeline import investigate as run
    return run(text, expand, use_ai, user_id=user_id)


def history(user_id="guest") -> list:
    if api_up():
        try:
            r = requests.get(
                f"{API_URL}/investigations",
                headers=_headers(user_id),
                timeout=10,
            )
            if r.status_code == 200:
                return r.json()
        except requests.RequestException:
            pass
    from backend import db
    return db.list_recent(user_id=user_id)


def campaigns(user_id="guest") -> dict:
    if api_up():
        try:
            r = requests.get(f"{API_URL}/campaigns", headers=_headers(user_id), timeout=10)
            if r.status_code == 200:
                return r.json()
        except requests.RequestException:
            pass
    from backend import campaign, db
    return campaign.campaign_overview(db.list_payloads(limit=50, user_id=user_id))


def load(inv_id, user_id=None):
    from backend import db
    return db.get(inv_id, user_id=user_id)


def delete_investigation(inv_id: str, user_id: str = None) -> bool:
    if api_up():
        headers = _headers(user_id) if user_id else {}
        r = requests.delete(f"{API_URL}/investigations/{inv_id}", headers=headers, timeout=10)
        return r.status_code == 200
    from backend import db
    return db.delete(inv_id, user_id=user_id)


def ask(result: dict, question: str, user_id: str = "guest") -> dict:
    if api_up() and result.get("id"):
        try:
            r = requests.post(
                f"{API_URL}/investigations/{result['id']}/ask",
                json={"question": question},
                headers=_headers(user_id),
                timeout=60,
            )
            if r.status_code == 200:
                return r.json()
        except requests.RequestException:
            pass
    from backend.ai import ask_question
    return ask_question(result, question)


def report_pdf(result) -> bytes:
    from backend.report import build_pdf
    return build_pdf(result)


def status() -> dict:
    from backend.config import configured_sources, demo_mode
    return {"api": api_up(), "demo": demo_mode(), "sources": configured_sources()}
