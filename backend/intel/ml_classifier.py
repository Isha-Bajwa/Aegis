"""
AEGIS ML Intel Source — backend/intel/ml_classifier.py

Wraps backend.phishing_model.predict_phishing() as a standard intel source.
Only activated for `url` type indicators when the trained model file exists.
"""
from __future__ import annotations

from datetime import datetime, timezone


def query(ioc: str, ioc_type: str, demo: bool = False, **kwargs) -> dict | None:
    """
    Returns an intel result dict compatible with the standard pipeline format,
    or None if this source is not applicable.

    - Only handles url indicators.
    - Returns None (skipped) if model file is not found.
    - Never makes network requests.
    """
    if ioc_type != "url":
        return None

    try:
        from backend.phishing_model import predict_phishing, load_model
        if load_model() is None:
            return None          # model not trained yet — skip silently

        result = predict_phishing(ioc)
        if result is None:
            return None

        label       = result["label"]
        phish_prob  = result["phishing_prob"]
        confidence  = result["confidence"]
        score       = result["score"]

        # Map to standard verdict colour
        if label == "Phishing":
            verdict = "malicious"
        elif label == "Legitimate":
            verdict = "clean"
        else:
            verdict = "unknown"

        summary = (
            f"ML classifier: **{label}** "
            f"({confidence * 100:.0f}% confidence, {phish_prob * 100:.0f}% phishing probability)"
        )

        return {
            "source":     "AEGIS ML (PhiUSIIL)",
            "status":     "ok",
            "verdict":    verdict,
            "signals": {
                "phishing_prob": phish_prob,
                "prediction":    label,
                "confidence":    confidence,
                "ml_score":      score,
            },
            "summary":    summary,
            "queried_at": datetime.now(timezone.utc).isoformat(),
            "related":    [],
            "simulated":  False,
        }

    except Exception as exc:
        return {
            "source":     "AEGIS ML (PhiUSIIL)",
            "status":     "error",
            "error":      str(exc),
            "signals":    {},
            "summary":    f"ML classifier error: {exc}",
            "queried_at": datetime.now(timezone.utc).isoformat(),
            "related":    [],
            "simulated":  False,
        }
