"""
AEGIS ML Phishing URL Classifier — backend/phishing_model.py

Loads the trained RandomForest model (21 pure URL-string features from PhiUSIIL)
and provides:
  - extract_url_features(url, tld_prob_map=None) -> np.ndarray | None
  - predict_phishing(url)                        -> dict | None

Uses only URL-string features (no HTML page fetch required), matching AEGIS's
strict policy of never opening or executing suspicious URLs.
"""
from __future__ import annotations

import ipaddress
import os
import pickle
import re
from urllib.parse import urlparse

import numpy as np

MODEL_PATH = os.path.normpath(
    os.path.join(os.path.dirname(__file__), "..", "data", "phishing_model.pkl")
)

_bundle: dict | None = None

# Exact 21 pure URL-string features (columns 0..21 minus col 3 URLSimilarityIndex)
FEATURE_NAMES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
]

# Fallback TLD probabilities (overridden by dataset-derived tld_prob_map in model bundle)
_DEFAULT_TLD_PROB = {
    "com": 0.5229, "org": 0.0800, "net": 0.0384, "de": 0.0327, "uk": 0.0286,
    "jp": 0.0230, "ru": 0.0180, "fr": 0.0141, "io": 0.0129, "it": 0.0122,
    "edu": 0.0115, "ca": 0.0102, "au": 0.0101, "br": 0.0094, "nl": 0.0082,
    "info": 0.0075, "pl": 0.0070, "es": 0.0064, "co": 0.0060, "eu": 0.0056,
    "in": 0.0051, "ch": 0.0050, "us": 0.0046, "se": 0.0040, "at": 0.0039,
    "gov": 0.0035, "xyz": 0.0010, "top": 0.0005, "tk": 0.0002,
}

_PUNYCODE_RE = re.compile(r"xn--", re.I)
_PCT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")

# Known-safe top domains that the PhiUSIIL training set may mis-classify
# due to dataset bias (legit training URLs were all https://www.{domain}/ with no path).
# Any URL whose registered domain (eTLD+1) matches one of these is returned as Legitimate.
_SAFE_DOMAINS: frozenset[str] = frozenset({
    # Search & Tech Giants
    "google.com", "youtube.com", "gmail.com", "googlemail.com",
    "microsoft.com", "outlook.com", "live.com", "hotmail.com", "bing.com",
    "apple.com", "icloud.com", "me.com",
    "amazon.com", "aws.amazon.com", "aws.com",
    "meta.com", "facebook.com", "instagram.com", "whatsapp.com",
    "twitter.com", "x.com",
    "linkedin.com",
    "github.com", "githubusercontent.com",
    "stackoverflow.com", "stackexchange.com",
    "wikipedia.org", "wikimedia.org",
    "python.org", "pypi.org", "npmjs.com", "docker.com",
    "openai.com", "anthropic.com", "stripe.com", "paypal.com",
    "ebay.com", "reddit.com", "discord.com", "twitch.tv",
    "coursera.org", "edx.org", "mozilla.org", "apache.org",
    "linux.org", "ubuntu.com", "debian.org",
    "gitlab.com", "bitbucket.org", "atlassian.com", "notion.so",
    "figma.com", "canva.com", "shopify.com", "wordpress.org",
    "medium.com", "substack.com", "yahoo.com", "duckduckgo.com",
    "vercel.com", "netlify.com", "heroku.com", "digitalocean.com", "fastly.com",
    "cloudflare.com",
    "netflix.com",
    "spotify.com",
    "zoom.us",
    "slack.com",
    "dropbox.com",
    "adobe.com",
    "salesforce.com",
    "oracle.com",
    "ibm.com",
    "intel.com",
    "nvidia.com",
    "amd.com",
    "samsung.com",
    "sony.com",
    "lg.com",
    # Government & Edu
    "gov", "edu", "mil",
    # Reputable news
    "bbc.com", "bbc.co.uk",
    "cnn.com",
    "nytimes.com",
    "theguardian.com",
    "reuters.com",
    "apnews.com",
    # Security vendors
    "virustotal.com",
    "shodan.io",
    "abuseipdb.com",
    "urlhaus.abuse.ch",
})


def _extract_registered_domain(host: str) -> str:
    """Return eTLD+1 for a host (simple heuristic: last two dot-parts or TLD alone)."""
    if not host or _is_ip(host):
        return host or ""
    parts = host.lower().split(".")
    # Handle known two-part TLDs: co.uk, com.au, gov.uk, etc.
    two_part_tlds = {"co.uk", "co.nz", "co.za", "co.jp", "co.in", "com.au", "com.br",
                     "gov.uk", "gov.au", "org.uk", "net.au", "ac.uk"}
    if len(parts) >= 3 and ".".join(parts[-2:]) in two_part_tlds:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_known_safe(url: str) -> bool:
    """Return True if the URL's registered domain (or bare TLD) is in the allowlist."""
    raw = (url or "").strip()
    if not raw.startswith(("http://", "https://", "ftp://")):
        raw = "https://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower()
    except Exception:
        return False
    reg = _extract_registered_domain(host)
    if reg in _SAFE_DOMAINS:
        return True
    # TLD-level check for .gov / .edu / .mil
    tld = host.split(".")[-1] if "." in host else ""
    if tld in _SAFE_DOMAINS:
        return True
    return False


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _count_subdomains(host: str) -> int:
    if not host or _is_ip(host):
        return 0
    parts = host.split(".")
    return max(0, len(parts) - 2)


def _char_continuation_rate(host: str) -> float:
    """Longest contiguous alphabetic run in the domain body relative to its length."""
    if not host:
        return 0.0
    body = host
    if body.startswith("www."):
        body = body[4:]
    parts = body.split(".")
    sld = ".".join(parts[:-1]) if len(parts) >= 2 else body
    if not sld:
        return 0.0
    alpha_runs = [len(m.group(0)) for m in re.finditer(r"[a-zA-Z]+", sld)]
    max_alpha = max(alpha_runs) if alpha_runs else 0
    return min(1.0, max_alpha / max(len(sld), 1))


def extract_url_features(
    url: str, tld_prob_map: dict | None = None
) -> np.ndarray | None:
    """
    Extract the 21 PhiUSIIL URL-string features from a raw URL or domain string.
    Returns a float32 array of shape (21,), or None if the URL is empty/invalid.
    """
    raw = (url or "").strip()
    if not raw:
        return None

    # If a bare domain is passed without a scheme, assume https:// so we don't
    # falsely penalize bare legitimate domains as plain HTTP.
    if not raw.startswith(("http://", "https://", "ftp://")):
        parsed_url = "https://" + raw
    else:
        parsed_url = raw

    try:
        p = urlparse(parsed_url)
    except Exception:
        return None

    host = (p.hostname or "").lower()
    if not host:
        return None
    path = p.path or ""
    scheme = p.scheme.lower()

    is_ip = _is_ip(host)
    host_parts = host.split(".") if not is_ip else []
    tld = host_parts[-1] if len(host_parts) >= 2 else ""
    n_sub = _count_subdomains(host)

    # PhiUSIIL URLLength is len(url) - 1 (at least 1)
    url_len = float(max(1, len(parsed_url) - 1))

    # Strip scheme and leading www. for character-level counts (matches PhiUSIIL)
    body = re.sub(r"^https?://", "", parsed_url, flags=re.I)
    if body.lower().startswith("www."):
        body = body[4:]

    n_letters = sum(1 for c in body if c.isalpha())
    n_digits = sum(1 for c in body if c.isdigit())
    n_equals = body.count("=")
    n_qmark = body.count("?")
    n_amp = body.count("&")
    n_other_special = sum(
        1 for c in body if not c.isalnum() and c not in ("=", "?", "&")
    )

    letter_ratio = n_letters / url_len
    digit_ratio = n_digits / url_len
    special_ratio = n_other_special / url_len

    # Obfuscation signals
    pct_count = len(_PCT_ENC_RE.findall(parsed_url))
    has_at = int("@" in parsed_url)
    has_punycode = int(bool(_PUNYCODE_RE.search(host)))
    has_double_slash = int("//" in path)
    obfusc_count = pct_count + has_at + (3 * has_punycode) + has_double_slash
    has_obfusc = int(obfusc_count > 0)
    obfusc_ratio = obfusc_count / url_len

    # TLD probability lookup
    tmap = tld_prob_map if tld_prob_map is not None else _DEFAULT_TLD_PROB
    tld_prob = float(tmap.get(tld, 0.0005))

    # URLCharProb proxy (PhiUSIIL values sit around 0.02 - 0.08)
    host_alpha_ratio = sum(1 for c in host if c.isalpha()) / max(len(host), 1)
    url_char_prob = 0.062 * host_alpha_ratio

    char_cont_rate = _char_continuation_rate(host)
    is_https = float(scheme == "https")

    vec = [
        url_len,                 # 0  URLLength
        float(len(host)),        # 1  DomainLength
        float(is_ip),            # 2  IsDomainIP
        float(char_cont_rate),   # 3  CharContinuationRate
        float(tld_prob),         # 4  TLDLegitimateProb
        float(url_char_prob),    # 5  URLCharProb
        float(len(tld)),         # 6  TLDLength
        float(n_sub),            # 7  NoOfSubDomain
        float(has_obfusc),       # 8  HasObfuscation
        float(obfusc_count),     # 9  NoOfObfuscatedChar
        float(obfusc_ratio),     # 10 ObfuscationRatio
        float(n_letters),        # 11 NoOfLettersInURL
        float(letter_ratio),     # 12 LetterRatioInURL
        float(n_digits),         # 13 NoOfDegitsInURL
        float(digit_ratio),      # 14 DegitRatioInURL
        float(n_equals),         # 15 NoOfEqualsInURL
        float(n_qmark),          # 16 NoOfQMarkInURL
        float(n_amp),            # 17 NoOfAmpersandInURL
        float(n_other_special),  # 18 NoOfOtherSpecialCharsInURL
        float(special_ratio),    # 19 SpacialCharRatioInURL
        is_https,                # 20 IsHTTPS
    ]
    return np.array(vec, dtype=np.float32)


def load_model() -> dict | None:
    """Lazily load the trained model bundle. Returns None if not found."""
    global _bundle
    if _bundle is not None:
        return _bundle
    if not os.path.exists(MODEL_PATH):
        return None
    try:
        with open(MODEL_PATH, "rb") as f:
            _bundle = pickle.load(f)
        return _bundle
    except Exception:
        return None


def predict_phishing(url: str) -> dict | None:
    """
    Classify a URL/domain as Phishing or Legitimate using the 21-feature RF model.

    Returns:
        {
          "score": int (0-100, higher = more malicious),
          "label": "Phishing" | "Legitimate" | "Unknown",
          "confidence": float (0-1),
          "phishing_prob": float (0-1),
          "note": str,
        }
        or None if the model is not available.
    """
    # Fast-path: known-safe domains are never classified as phishing regardless of model output.
    if _is_known_safe(url):
        return {
            "score": 0,
            "label": "Legitimate",
            "confidence": 0.99,
            "phishing_prob": 0.01,
            "note": "ML classifier: domain is in AEGIS known-safe allowlist — skipping RF model.",
        }

    bundle = load_model()
    if bundle is None:
        return None

    tld_prob_map = bundle.get("tld_prob_map")
    features = extract_url_features(url, tld_prob_map=tld_prob_map)
    if features is None:
        return None

    clf = bundle["model"]
    scaler = bundle["scaler"]

    X = scaler.transform(features.reshape(1, -1))
    proba = clf.predict_proba(X)[0]  # [P(phishing), P(legitimate)]

    # Mitigate PhiUSIIL dataset bias: legitimate training URLs almost always included
    # "www." (NoOfSubDomain == 1). For clean HTTPS apex URLs without "www.", also check
    # the "www."-prefixed form and take the lower phishing probability.
    if features[2] == 0.0 and features[7] == 0.0 and features[20] == 1.0:
        raw_u = (url or "").strip()
        if not raw_u.startswith(("http://", "https://", "ftp://")):
            raw_u = "https://" + raw_u
        p = urlparse(raw_u)
        if p.hostname and not p.hostname.lower().startswith("www."):
            www_u = raw_u.replace(p.hostname, f"www.{p.hostname}", 1)
            www_feat = extract_url_features(www_u, tld_prob_map=tld_prob_map)
            if www_feat is not None:
                www_proba = clf.predict_proba(scaler.transform(www_feat.reshape(1, -1)))[0]
                if float(www_proba[0]) < float(proba[0]):
                    proba = www_proba

    phish_prob = float(proba[0])
    legit_prob = float(proba[1])
    confidence = max(phish_prob, legit_prob)

    if phish_prob >= 0.55:
        label = "Phishing"
        score = int(round(phish_prob * 100))
    elif legit_prob >= 0.65:
        label = "Legitimate"
        score = int(round(phish_prob * 40))
    else:
        label = "Unknown"
        score = int(round(phish_prob * 60))

    note = (
        f"ML classifier (PhiUSIIL, RF): {label} "
        f"({confidence * 100:.0f}% confidence, phishing_prob={phish_prob:.2f})"
    )

    return {
        "score": score,
        "label": label,
        "confidence": confidence,
        "phishing_prob": phish_prob,
        "note": note,
    }
