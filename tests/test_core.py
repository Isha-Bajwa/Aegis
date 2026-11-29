import os

import numpy as np
import pytest

os.environ.setdefault("AEGIS_DEMO", "true")
os.environ["ANTHROPIC_API_KEY"] = ""
os.environ["GEMINI_API_KEY"] = ""
os.environ["OPENAI_API_KEY"] = ""

from backend.indicators import classify, extract_indicators  # noqa: E402
from backend.risk import label_for, score_indicator  # noqa: E402


@pytest.fixture(autouse=True)
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("AEGIS_DEMO", "true")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("OPENAI_API_KEY", "")


def test_classify_types():
    assert classify("8.8.8.8")["type"] == "ip"
    assert classify("Example.COM.")["value"] == "example.com"
    assert classify("hxxps://evil[.]com/a?b=1#frag")["value"] == "https://evil.com/a?b=1"
    assert classify("d41d8cd98f00b204e9800998ecf8427e")["type"] == "hash"
    assert classify("http://user:pw@evil.com/x")["value"] == "http://evil.com/x"  # credentials stripped
    for bad in ["", "not a domain", "javascript:alert(1)", "999.1.1.1.1", "http://", "ftp//x"]:
        assert classify(bad) is None


def test_private_not_looked_up():
    assert classify("10.0.0.5")["lookup_allowed"] is False
    assert classify("intranet.corp")["lookup_allowed"] is False
    assert classify("http://account-example.test/verify")["lookup_allowed"] is False


def test_eicar_signature_note():
    ind = classify("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    sc = score_indicator(ind, [{"source": "VirusTotal", "status": "ok", "summary": "", "queried_at": "t",
                                "signals": {"malicious": 65, "suspicious": 0, "total": 67}}])
    assert "EICAR" in sc["note"]


def test_url_derives_host_and_relation():
    inds, rels, _, _ = extract_indicators("http://bad.example.net/x")
    assert {i["type"] for i in inds} == {"url", "domain"}
    assert rels[0]["relation"] == "belongs_to" and rels[0]["confidence"] == "confirmed"


def test_log_extraction():
    log = "2026-11-28 09:30 ALLOW src=192.0.2.10 dst=198.51.100.20 host=suspicious-example.com file=index.html"
    inds, rels, events, _ = extract_indicators(log)
    values = {i["value"] for i in inds}
    assert {"192.0.2.10", "198.51.100.20", "suspicious-example.com"} <= values
    assert "index.html" not in values and len(events) == 1 and events[0]["timestamp"].startswith("2026-11-28")
    assert sum(r["relation"] == "appears_in" for r in rels) == 3


def test_empty_and_invalid():
    for t in ["", "   ", "!!!"]:
        with pytest.raises(ValueError):
            extract_indicators(t)


def test_risk_bands_and_unknown():
    assert [label_for(x) for x in (0, 29, 30, 59, 60, 79, 80, 100)] == \
        ["Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]
    ind = classify("example.com")
    unknown = score_indicator(ind, [{"source": "VirusTotal", "status": "not_configured", "summary": "", "error": None,
                                     "signals": {}, "queried_at": "t"}])
    assert unknown["label"] == "Unknown" and "NOT a safety verdict" in unknown["note"]
    clean = score_indicator(ind, [{"source": "VirusTotal", "status": "not_found", "summary": "", "error": None,
                                   "signals": {}, "queried_at": "t"}])
    assert clean["score"] == 0 and "not proof of safety" in clean["note"]


def test_risk_scoring_reasons():
    ind = classify("evil.com")
    res = [{"source": "VirusTotal", "status": "ok", "summary": "", "queried_at": "2026-11-28T00:00:00+00:00",
            "signals": {"malicious": 3, "suspicious": 1, "total": 70}},
           {"source": "URLhaus", "status": "ok", "summary": "", "queried_at": "t", "signals": {"listed": True, "online": True}}]
    sc = score_indicator(ind, res)
    assert sc["score"] == 24 + 3 + 35 + 10 and sc["label"] == "High"
    assert all(r["source"] and r["text"] for r in sc["reasons"])


def test_pipeline_demo_malicious_domain():
    from backend.pipeline import investigate
    r = investigate("login.malicious-example.com")
    assert r["mode"] == "demo" and r["summary"]["overall_score"] >= 60
    kinds = {e["confidence"] for e in r["relationships"]}
    assert "reported" in kinds
    assert any(i["type"] == "ip" for i in r["indicators"])
    assert r["graph"]["edges"] and r["evidence"] and r["ai"]["generated_by"] == "template"
    assert any("SIMULATED" in x for x in r["limitations"])


def test_pipeline_benign_is_not_declared_safe():
    from backend.pipeline import investigate
    r = investigate("friendly-site.com")
    assert r["summary"]["overall_label"] == "Low"
    ind = r["indicators"][0]
    assert "not proof of safety" in ind["risk"]["note"]


def test_pipeline_no_relationship_still_useful():
    from backend.pipeline import investigate
    r = investigate("d41d8cd98f00b204e9800998ecf8427e")
    assert r["indicators"] and any("No additional" in x for x in r["limitations"])


def test_pdf_and_graph_render():
    from backend.graph import render_html
    from backend.pipeline import investigate
    from backend.report import build_pdf
    r = investigate("http://x.malicious-example.com/a")
    pdf = build_pdf(r)
    assert pdf[:4] == b"%PDF" and len(pdf) > 3000
    assert "vis" in render_html(r["graph"]).lower()


def test_html_in_indicator_is_inert():
    from backend.pipeline import investigate
    from backend.report import build_pdf
    r = investigate("http://a.example.com/<script>alert(1)</script>")
    assert build_pdf(r)[:4] == b"%PDF"


def test_api_endpoints():
    from fastapi.testclient import TestClient
    from backend.main import app
    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    assert c.post("/investigate", json={"input": "!!!"}).status_code == 422
    r = c.post("/investigate", json={"input": "evil-phish.example.org"})
    assert r.status_code == 200
    iid = r.json()["id"]
    assert c.get(f"/investigations/{iid}").status_code == 200
    assert c.get(f"/investigations/{iid}/report.pdf").content[:4] == b"%PDF"
    assert "html" in c.get(f"/investigations/{iid}/graph").text.lower()
    assert c.get("/investigations/nope").status_code == 404
    assert any(h["id"] == iid for h in c.get("/investigations").json())
    assert c.delete(f"/investigations/{iid}").status_code == 200
    assert c.get(f"/investigations/{iid}").status_code == 404


def test_heuristics_email_patterns():
    from backend.pipeline import investigate
    email = ("From: security-alert@account-example.test\n"
             "Reply-To: unknown-sender@external-example.test\n"
             "Subject: Urgent! Your account will be suspended\n"
             "Attachment: payment_invoice.zip\n"
             "URL: http://account-example.test/verify")
    r = investigate(email, use_ai=False)
    titles = {p["title"] for p in r["patterns"]}
    assert "From / Reply-To domain mismatch" in titles
    assert "Urgency or credential-action phrasing detected" in titles
    assert "Potentially risky attachment filename referenced" in titles
    # Heuristics never mark indicators malicious (only ML/intel sources can add risk points)
    assert all(
        reason["source"] != "AEGIS heuristics"
        for ind in r["indicators"]
        for reason in ind["risk"]["reasons"]
    )
    assert any(s["stage"] == "1. Initial Access" and s["status"] == "Observed" for s in r["attack_chain"])
    assert any(m["id"] == "T1566.002" and m["confidence"] == "Medium" for m in r["mitre"])

    from backend.ai import ask_question
    ans = ask_question(r, "What MITRE techniques and attack chain stages were observed?")
    assert "T1566.002" in ans["answer"]


def test_conflict_detection_and_conservative_mitre():
    from backend.chain_mitre import map_mitre
    ind = classify("8.8.8.8")
    sc = score_indicator(ind, [
        {"source": "VirusTotal", "status": "ok", "summary": "", "queried_at": "t",
         "signals": {"malicious": 3, "suspicious": 0, "total": 70}},
        {"source": "AbuseIPDB", "status": "not_found", "summary": "", "queried_at": "t", "signals": {}},
    ])
    assert sc["conflicts"] and sc["data_confidence"] == "Medium"
    assert map_mitre([dict(ind, risk=sc)], [], []) == []  # no broad MITRE guess from IP score alone


def test_ipv6_private_and_oversized_input():
    assert classify("fe80::1")["lookup_allowed"] is False
    assert classify("fc00::1")["lookup_allowed"] is False
    assert classify("2001:db8::1")["lookup_allowed"] is False
    big = "example.com\n" * 100
    inds, _, _, meta = extract_indicators(big)
    assert len(inds) == 1  # deduplicated


def test_per_user_isolation_and_auth():
    from backend import db
    from backend.pipeline import investigate

    u1 = db.register_user("alice", "secret123")
    u2 = db.register_user("bob", "secret456")
    assert db.authenticate_user("alice", "secret123") == u1
    assert db.authenticate_user("alice", "wrongpass") is None

    r1 = investigate("example.com", use_ai=False, user_id=f"user:{u1}")
    assert any(h["id"] == r1["id"] for h in db.list_recent(user_id=f"user:{u1}"))
    assert db.list_recent(user_id=f"user:{u2}") == []
    assert db.get(r1["id"], user_id=f"user:{u2}") is None
    assert db.delete(r1["id"], user_id=f"user:{u2}") is False


def test_untrusted_intel_validated(monkeypatch):
    from backend import pipeline
    ind = classify("example.com")
    res = [{"source": "VirusTotal", "queried_at": "t", "related": [
        {"type": "ip", "value": "not-an-ip", "relation": "resolves_to"},
        {"type": "domain", "value": "1.2.3.4", "relation": "resolves_to"}]}]
    rels, found, _ = pipeline._intel_relations(ind, res)
    assert rels == [] and found == []


def test_ai_gemini_provider_and_citation_check(monkeypatch):
    from backend import ai
    from backend.pipeline import investigate

    r = investigate("login.malicious-example.com", use_ai=False)
    first_ev = r["evidence"][0]["id"]

    class FakeResp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"candidates": [{"content": {"parts": [{"text": f"## Summary\nFlagged [{first_ev}] and [E999]."}]}}]}

    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setattr(ai.requests, "post", lambda *a, **kw: FakeResp())
    out = ai.summarize(r, use_ai=True)
    assert out["generated_by"] == "llm"
    assert out["model"] == "gemini-3.5-flash"
    assert any("E999" in w for w in out["warnings"])


def test_signed_session_tokens_and_tamper_rejection():
    from fastapi.testclient import TestClient
    from backend.config import sign_session, verify_session
    from backend.main import app

    tok = sign_session("session:abc123")
    assert verify_session(tok) == "session:abc123"
    assert verify_session(tok + "tampered") is None

    c = TestClient(app)
    assert c.get("/investigations", headers={"X-Session-Token": "session:abc.bad"}).status_code == 401
    r = c.post("/investigate", json={"input": "example.com"}, headers={"X-Session-Token": tok})
    assert r.status_code == 200
    assert any(h["id"] == r.json()["id"] for h in c.get("/investigations", headers={"X-Session-Token": tok}).json())


def test_impact_stage_not_inferred_without_logs_and_response_plan():
    from backend.pipeline import investigate

    r = investigate("login.malicious-example.com", use_ai=False)
    impact = next(s for s in r["attack_chain"] if s["stage"].startswith("5."))
    assert impact["status"] == "Unknown"  # high risk alone without log events must not infer impact
    assert r["relationship_intel"]["provenance"]
    assert r["response_plan"] and r["response_plan"][0]["priority"] in ("Immediate", "High")


def test_campaign_dna_cross_case_matching():
    from backend.pipeline import investigate

    r1 = investigate("login-secure-update.malicious-example.com", use_ai=False, user_id="session:camp1")
    assert r1["campaign_dna"]["cluster_status"] == "Isolated Case"

    r2 = investigate("http://login-secure-update.malicious-example.com/auth", use_ai=False, user_id="session:camp1")
    assert r2["campaign_dna"]["matches"]
    assert r2["campaign_dna"]["matches"][0]["case_id"] == r1["id"]
    assert "login-secure-update.malicious-example.com" in r2["campaign_dna"]["recurring_indicators"]

    # Separate session must remain isolated and not see camp1
    r3 = investigate("login-secure-update.malicious-example.com", use_ai=False, user_id="session:camp2")
    assert r3["campaign_dna"]["matches"] == []


def test_hunt_queries_stix_and_campaign_graph():
    from backend import campaign, db
    from backend.pipeline import investigate
    from backend.response_planner import build_stix_bundle, generate_hunt_queries

    investigate("login-secure-update.malicious-example.com", use_ai=False, user_id="session:g1")
    r2 = investigate("http://login-secure-update.malicious-example.com/auth", use_ai=False, user_id="session:g1")

    ov = campaign.campaign_overview(db.list_payloads(user_id="session:g1"))
    assert ov["graph"]["edges"]

    hq = generate_hunt_queries(r2["indicators"])
    assert "login-secure-update.malicious-example.com" in hq["sigma"]
    assert "DnsEvents" in hq["kql"]

    stix = build_stix_bundle(r2)
    assert stix["type"] == "bundle"
    assert any(o["type"] == "indicator" for o in stix["objects"])


# ── ML Phishing Classifier Tests ───────────────────────────────────────────────

def test_ml_feature_extraction_returns_21_features():
    """extract_url_features should always return a 21-element float32 array."""
    from backend.phishing_model import extract_url_features, FEATURE_NAMES
    assert len(FEATURE_NAMES) == 21

    for url in [
        "http://login-secure-update.malicious-example.com/verify",
        "https://www.google.com/search?q=test",
        "http://192.168.1.1/admin",
        "xn--pypal-4ve.com",
        "https://paypal.com",
    ]:
        feat = extract_url_features(url)
        assert feat is not None, f"extract_url_features returned None for {url}"
        assert feat.shape == (21,), f"Expected shape (21,) for {url}, got {feat.shape}"
        assert feat.dtype == np.float32


def test_ml_feature_extraction_known_signals():
    """Key URL signals should produce expected feature values."""
    from backend.phishing_model import extract_url_features, FEATURE_NAMES
    idx = {n: i for i, n in enumerate(FEATURE_NAMES)}

    # HTTPS URL
    feat_https = extract_url_features("https://example.com/path")
    assert feat_https[idx["IsHTTPS"]] == 1.0, "IsHTTPS should be 1 for https://"

    # HTTP URL
    feat_http = extract_url_features("http://example.com/path")
    assert feat_http[idx["IsHTTPS"]] == 0.0, "IsHTTPS should be 0 for http://"

    # IP domain
    feat_ip = extract_url_features("http://1.2.3.4/admin")
    assert feat_ip[idx["IsDomainIP"]] == 1.0, "IsDomainIP should be 1 for IP-based URL"

    # Many subdomains -> higher NoOfSubDomain
    feat_sub = extract_url_features("http://a.b.c.evil.com/x")
    assert feat_sub[idx["NoOfSubDomain"]] >= 2.0, "Should detect multiple subdomains"

    # Punycode obfuscation
    feat_obf = extract_url_features("http://xn--pypal-4ve.com/signin")
    assert feat_obf[idx["HasObfuscation"]] == 1.0, "HasObfuscation should be 1 for punycode"


def test_ml_predict_phishing_without_model():
    """predict_phishing should return None gracefully when model file is absent."""
    import os
    from unittest.mock import patch
    from backend import phishing_model

    # Temporarily reset cached model
    orig = phishing_model._bundle
    phishing_model._bundle = None

    with patch("os.path.exists", return_value=False):
        result = phishing_model.predict_phishing("http://evil.example.com")
    assert result is None, "Should return None when model file not found"

    # Restore
    phishing_model._bundle = orig


def test_ml_predict_phishing_with_model():
    """If model is trained, predict_phishing should return a valid result dict."""
    import os
    import pytest
    from backend.phishing_model import predict_phishing

    model_path = os.path.join(os.path.dirname(__file__), "..", "data", "phishing_model.pkl")
    if not os.path.exists(os.path.normpath(model_path)):
        pytest.skip("Model not trained yet — run python train_model.py first")

    phish = predict_phishing("http://login-secure-update.malicious-example.com/verify")
    assert phish is not None
    assert phish["label"] == "Phishing"
    assert phish["phishing_prob"] >= 0.55

    legit = predict_phishing("https://www.google.com")
    assert legit is not None
    assert legit["label"] == "Legitimate"
    assert legit["phishing_prob"] < 0.35


def test_ml_intel_source_skips_non_url():
    """ML intel source should return None for ip/hash/domain indicator types."""
    from backend.intel.ml_classifier import query
    assert query("1.2.3.4", "ip") is None
    assert query("44d88612fea8a8a36de82e1278abb02f", "hash") is None
    assert query("friendly-site.com", "domain") is None


def test_ml_intel_source_url():
    """ML intel source returns a valid result dict for url type (or None if model absent)."""
    from backend.intel.ml_classifier import query
    result = query("http://login-verify-secure.evil.example.com/auth", "url")
    # If model not present result is None — that's also valid
    if result is not None:
        assert result["source"] == "AEGIS ML (PhiUSIIL)"
        assert result["status"] in ("ok", "error")
        if result["status"] == "ok":
            assert "phishing_prob" in result["signals"]
            assert result["signals"]["phishing_prob"] >= 0.0


def test_ml_risk_scoring_adds_points():
    """score_indicator must add bounded ML risk points when AEGIS ML flags phishing."""
    ind = {"id": "u1", "value": "http://evil-login.xyz/auth", "type": "url"}
    results = [
        {"source": "AEGIS ML (PhiUSIIL)", "status": "ok", "queried_at": "2026-01-01T00:00:00Z",
         "signals": {"phishing_prob": 0.95}, "summary": "Phishing"}
    ]
    sc = score_indicator(ind, results)
    assert sc["score"] == 35
    assert any("ML classifier" in r["text"] for r in sc["reasons"])
