"""FastAPI service. Bind to localhost by default; add auth before any public deployment."""
import threading
import time
from collections import defaultdict, deque

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from . import campaign, db
from .config import cfg_int, configured_sources, demo_mode, sign_session, verify_session
from .graph import render_html
from .pipeline import investigate
from .report import build_pdf

app = FastAPI(title="AEGIS API", version="1.0.0")
_hits = defaultdict(deque)
_hits_lock = threading.Lock()


class InvestigateRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=1_000_000)
    expand: bool = True
    use_ai: bool = True


def _rate_limit(request: Request):
    limit, now = cfg_int("AEGIS_RATE_LIMIT_PER_MIN", 20), time.time()
    host = request.client.host if request.client else "?"
    with _hits_lock:
        q = _hits[host]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Too many investigations; slow down.")
        q.append(now)


def _user_id(request: Request) -> str:
    tok = request.headers.get("X-Session-Token")
    if tok is not None:
        uid = verify_session(tok)
        if not uid:
            raise HTTPException(401, "Invalid or tampered session token.")
        return uid
    return "guest"


@app.get("/health")
def health():
    return {"status": "ok", "mode": "demo" if demo_mode() else "live", "sources": configured_sources()}


@app.post("/session")
def create_session():
    import uuid
    uid = f"session:{uuid.uuid4().hex[:12]}"
    return {"user_id": uid, "token": sign_session(uid)}


@app.post("/investigate")
def post_investigate(req: InvestigateRequest, request: Request):
    _rate_limit(request)
    uid = _user_id(request)
    try:
        return investigate(req.input, req.expand, req.use_ai, user_id=uid)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/investigations")
def list_investigations(request: Request):
    return db.list_recent(user_id=_user_id(request))


@app.get("/campaigns")
def list_campaigns(request: Request):
    return campaign.campaign_overview(db.list_payloads(limit=50, user_id=_user_id(request)))


def _get(inv_id, request: Request = None):
    uid = _user_id(request) if request else None
    r = db.get(inv_id, user_id=uid)
    if not r:
        raise HTTPException(404, "Investigation not found")
    return r


@app.get("/investigations/{inv_id}")
def get_investigation(inv_id: str, request: Request):
    return _get(inv_id, request)


@app.delete("/investigations/{inv_id}")
def delete_investigation(inv_id: str, request: Request):
    uid = _user_id(request)
    if not db.delete(inv_id, user_id=uid):
        raise HTTPException(404, "Investigation not found")
    return {"deleted": inv_id}


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=1000)


@app.post("/investigations/{inv_id}/ask")
def ask_investigation(inv_id: str, req: AskRequest, request: Request):
    from .ai import ask_question
    r = _get(inv_id, request)
    try:
        return ask_question(r, req.question)
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.get("/investigations/{inv_id}/graph", response_class=HTMLResponse)
def get_graph(inv_id: str, request: Request):
    return render_html(_get(inv_id, request)["graph"])


@app.get("/investigations/{inv_id}/report.pdf")
def get_report(inv_id: str, request: Request):
    return Response(build_pdf(_get(inv_id, request)), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="aegis-{inv_id}.pdf"'})
