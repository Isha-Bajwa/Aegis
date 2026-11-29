"""URLhaus (abuse.ch) connector: URLs and hosts associated with malware distribution."""
from ..config import cfg
from .base import make_result, request_json, status_from_http

SOURCE = "URLhaus"
SUPPORTS = {"url", "domain", "ip"}
BASE = "https://urlhaus-api.abuse.ch/v1/"


def configured() -> bool:
    return bool(cfg("URLHAUS_API_KEY"))


def lookup(ind):
    headers = {"Auth-Key": cfg("URLHAUS_API_KEY")}
    if ind["type"] == "url":
        code, js, err = request_json("POST", BASE + "url/", headers=headers, data={"url": ind["value"]})
    else:
        code, js, err = request_json("POST", BASE + "host/", headers=headers, data={"host": ind["value"]})
    status, msg = status_from_http(code, err)
    if status != "ok":
        return make_result(SOURCE, ind, status, msg or "", error=msg)
    js = js or {}
    qs = js.get("query_status")
    if qs in ("no_results", "invalid_url", "invalid_host"):
        return make_result(SOURCE, ind, "not_found", "Not listed in URLhaus.")
    if qs != "ok":
        return make_result(SOURCE, ind, "error", f"URLhaus query_status={qs}", error=str(qs))
    related, signals, details = [], {"listed": True}, {}
    if ind["type"] == "url":
        signals["online"] = js.get("url_status") == "online"
        details = {"url_status": js.get("url_status"), "threat": js.get("threat"),
                   "tags": js.get("tags"), "date_added": js.get("date_added")}
        summary = f"Listed in URLhaus (status: {js.get('url_status')}, threat: {js.get('threat')})."
    else:
        urls = js.get("urls") or []
        n = int(js.get("url_count") or len(urls) or 0)
        online = sum(1 for u in urls if u.get("url_status") == "online")
        signals.update({"url_count": n, "online": online > 0, "online_count": online})
        details = {"first_seen": js.get("firstseen"), "blacklists": js.get("blacklists")}
        summary = f"Host serves {n} URL(s) listed in URLhaus ({online} online in the sample)."
        for u in urls[:5]:
            if u.get("url"):
                related.append({
                    "type": "url", "value": u["url"], "relation": "hosts", "from_input": True,
                    "timestamp": u.get("date_added"), "confidence": "reported",
                    "evidence": "URLhaus host record",
                    "signals": {"listed": True, "online": u.get("url_status") == "online"}})
    return make_result(SOURCE, ind, "ok", summary, signals, details, related)
