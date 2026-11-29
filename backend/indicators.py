"""Indicator parsing, validation, normalisation and extraction. All input is untrusted."""
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from .config import cfg_int

MAX_CHARS = 1_000_000
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})$"
)
HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)
URL_FIND = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']+")
IP_FIND = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)")
DOMAIN_FIND = re.compile(
    r"(?i)(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{1,59})(?![\w@-])"
)
HASH_FIND = re.compile(r"(?i)(?<![a-f0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-f0-9])")
TS_FIND = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?")
FILE_EXT = set("""txt log html htm php js css json xml csv png jpg jpeg gif exe dll zip pdf py sh bat doc docx
xls xlsx tmp conf cfg ini yaml yml md sys bin dat db gz tar rar 7z jar so ps1 vbs lnk iso img pyc java class svg""".split())
NON_PUBLIC_TLDS = {"local", "internal", "lan", "corp", "home", "localdomain", "test", "example", "invalid", "localhost"}


def refang(text: str) -> str:
    t = re.sub(r"(?i)\bhxxp(s?)://", r"http\1://", text)
    return t.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":")


def make_indicator(itype: str, value: str, origin: str = "submitted", **extra) -> dict:
    allowed, note = True, ""
    if itype == "ip":
        if not ipaddress.ip_address(value).is_global:
            allowed, note = False, "Non-public address: not sent to external services."
    elif itype == "domain" and value.rsplit(".", 1)[-1] in NON_PUBLIC_TLDS:
        allowed, note = False, "Reserved/non-public TLD: not sent to external services."
    ind = {
        "id": hashlib.sha256(f"{itype}:{value}".encode()).hexdigest()[:12],
        "type": itype, "value": value, "origin": origin,
        "lookup_allowed": allowed, "note": note,
    }
    ind.update(extra)
    return ind


def _domain(v: str):
    v = v.lower().rstrip(".")
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return v if DOMAIN_RE.match(v) else None


def _url(v: str):
    try:
        p = urlsplit(v)
        host, port = p.hostname, p.port
    except ValueError:
        return None
    if not host or p.scheme.lower() not in {"http", "https", "ftp"}:
        return None
    h = classify(host)
    if not h or h["type"] not in {"ip", "domain"}:
        return None
    netloc = (f"[{h['value']}]" if ":" in h["value"] else h["value"]) + (f":{port}" if port else "")
    value = urlunsplit((p.scheme.lower(), netloc, p.path, p.query, ""))  # userinfo + fragment dropped
    return make_indicator(
        "url", value, host=h["value"], host_type=h["type"],
        lookup_allowed=h["lookup_allowed"], note=h["note"],
    )


def classify(raw):
    """Return a normalised indicator dict or None if `raw` is not a valid indicator."""
    v = refang((raw or "").strip()).strip("'\"<>,;()[] ")
    if not v or len(v) > 2048 or any(c.isspace() for c in v):
        return None
    try:
        return make_indicator("ip", str(ipaddress.ip_address(v)))
    except ValueError:
        pass
    if HASH_RE.match(v):
        return make_indicator("hash", v.lower())
    if re.match(r"^([a-z][a-z0-9+.-]*)://", v, re.I):
        return _url(v)
    d = _domain(v)
    if d:
        return make_indicator("domain", d)
    if "/" in v:
        head = v.split("/", 1)[0].rsplit(":", 1)[0]
        if _domain(head) or classify(head):
            return _url("http://" + v)
    return None


def extract_indicators(text: str):
    """Parse a single indicator, a list, or a security log.

    Returns (indicators, relations, events, meta). Raises ValueError if nothing valid is found.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Please enter a URL, domain, IP address, hash, list or log.")
    cap = cfg_int("AEGIS_MAX_INDICATORS", 15)
    text = refang(text[:MAX_CHARS])
    lines = [l for l in text.splitlines() if l.strip()]
    inds, relations, events = {}, [], []
    meta = {"lines": len(lines), "truncated": False, "invalid_tokens": []}

    def add(ind, origin="submitted"):
        if ind["id"] in inds:
            return inds[ind["id"]]
        if len(inds) >= cap:
            meta["truncated"] = True
            return None
        ind = dict(ind, origin=origin)
        inds[ind["id"]] = ind
        return ind

    for n, line in enumerate(lines, 1):
        line_inds = []
        tokens = line.split()
        if len(tokens) == 1:
            ind = classify(tokens[0])
            if ind:
                line_inds.append(ind)
            else:
                meta["invalid_tokens"].append(tokens[0][:80])
        else:
            rest = line
            for m in URL_FIND.finditer(line):
                u = classify(m.group(0).rstrip(".,;:!?)]}'\""))
                if u:
                    line_inds.append(u)
            rest = URL_FIND.sub(" ", rest)
            for m in HASH_FIND.finditer(rest):
                line_inds.append(make_indicator("hash", m.group(0).lower()))
            rest = HASH_FIND.sub(" ", rest)
            for m in IP_FIND.finditer(rest):
                try:
                    line_inds.append(make_indicator("ip", str(ipaddress.ip_address(m.group(0)))))
                except ValueError:
                    pass
            rest = IP_FIND.sub(" ", rest)
            for m in DOMAIN_FIND.finditer(rest):
                d = _domain(m.group(0))
                if d and d.rsplit(".", 1)[-1] not in FILE_EXT:
                    line_inds.append(make_indicator("domain", d))
        ids_here = []
        for ind in line_inds:
            added = add(ind)
            if not added:
                continue
            ids_here.append(added["id"])
            if ind["type"] == "url":
                host = add(make_indicator(ind["host_type"], ind["host"]), origin="derived")
                if host:
                    relations.append({
                        "source_id": added["id"], "target_id": host["id"], "relation": "belongs_to",
                        "evidence_source": "parsing", "timestamp": None, "confidence": "confirmed",
                        "detail": "Host component of the submitted URL"})
        ts = TS_FIND.search(line)
        if ids_here and (ts or len(set(ids_here)) >= 2) and len(tokens) > 1 and len(events) < 50:
            ev = {"id": f"event:{n}", "line": n, "timestamp": ts.group(0) if ts else None}
            events.append(ev)
            for i in ids_here:
                relations.append({
                    "source_id": i, "target_id": ev["id"], "relation": "appears_in",
                    "evidence_source": "submitted log", "timestamp": ev["timestamp"],
                    "confidence": "confirmed", "detail": f"Found on log line {n}"})
    if not inds:
        raise ValueError("No valid indicators were found in the input.")
    return list(inds.values()), relations, events, meta
