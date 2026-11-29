"""Heuristic pattern analysis for emails, URLs, and logs.

These signals highlight suspicious language or structural anomalies for analyst review.
They are NEVER treated as verified threat intelligence and do NOT label indicators malicious.
"""
import re

URGENCY_PATTERNS = [
    r"\b(urgent|immediately|action required|suspended|restricted|locked|unauthorized|unusual login|verify your identity|overdue)\b",
    r"\b(reset your password|confirm your account|update your billing|click below|within 24 hours)\b",
]
RISKY_ATTACHMENTS = re.compile(r"\b[\w.-]+\.(?:zip|rar|7z|exe|dll|ps1|vbs|bat|scr|iso|lnk|hta|js)\b", re.I)
EMAIL_FROM = re.compile(r"(?im)^from:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})")
EMAIL_REPLY = re.compile(r"(?im)^reply-to:\s*.*?@([a-z0-9.-]+\.[a-z]{2,})")


def analyze_patterns(raw_text: str, indicators: list) -> list:
    """Return a list of heuristic pattern observations (category, severity, title, detail)."""
    signals = []
    text = raw_text or ""

    # 1. Email header mismatch (From vs Reply-To)
    from_m = EMAIL_FROM.search(text)
    reply_m = EMAIL_REPLY.search(text)
    if from_m and reply_m:
        f_dom, r_dom = from_m.group(1).lower(), reply_m.group(1).lower()
        if f_dom != r_dom:
            signals.append({
                "category": "Email Header",
                "level": "warning",
                "title": "From / Reply-To domain mismatch",
                "detail": f"Sender domain `{f_dom}` differs from Reply-To domain `{r_dom}`.",
            })

    # 2. Phishing / social-engineering urgency language
    hits = []
    for pat in URGENCY_PATTERNS:
        hits.extend(m.group(0).lower() for m in re.finditer(pat, text, re.I))
    unique_hits = sorted(set(hits))
    if unique_hits:
        signals.append({
            "category": "Language",
            "level": "warning",
            "title": "Urgency or credential-action phrasing detected",
            "detail": f"Matched phrases: {', '.join(unique_hits[:6])}. Common in phishing lures; verify sender authenticity.",
        })

    # 3. Risky attachment filenames in text/emails
    attachments = sorted(set(RISKY_ATTACHMENTS.findall(text)))
    if attachments:
        signals.append({
            "category": "Attachment",
            "level": "warning",
            "title": "Potentially risky attachment filename referenced",
            "detail": f"Referenced file(s): {', '.join(attachments[:5])}. Do not open or execute outside a sandbox.",
        })

    # 4. Structural URL/domain anomalies
    for ind in indicators:
        if ind["type"] == "url":
            if ind.get("host_type") == "ip":
                signals.append({
                    "category": "URL Structure",
                    "level": "info",
                    "title": "IP-literal URL",
                    "detail": f"`{ind['value']}` uses a raw IP address instead of a domain name.",
                })
            if "xn--" in ind["value"]:
                signals.append({
                    "category": "URL Structure",
                    "level": "warning",
                    "title": "Punycode / IDN domain in URL",
                    "detail": f"`{ind['value']}` contains `xn--` (internationalized domain), which can be used in lookalike attacks.",
                })
        elif ind["type"] == "domain" and "xn--" in ind["value"]:
            signals.append({
                "category": "Domain Structure",
                "level": "warning",
                "title": "Punycode / IDN domain",
                "detail": f"`{ind['value']}` contains `xn--`; inspect for homograph lookalikes.",
            })

    return signals

