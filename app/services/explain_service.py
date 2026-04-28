from typing import Dict, List

from app.ml.predict import models_available


BADGE_AR = {
    "Safe": "Safe",
    "Suspicious": "Suspicious",
    "Phishing": "Phishing",
}

# Per-label risk weighting used to convert confidence to a 0..100 risk score
LABEL_RISK_BASE = {
    "Safe": 0,
    "Suspicious": 50,
    "Phishing": 70,
}


def compute_risk_score(label: str, confidence: float, reasons: List[str]) -> int:
    """Map (label, confidence, signals) to a 0..100 risk score."""
    base = LABEL_RISK_BASE.get(label, 0)
    conf_pct = max(0.0, min(1.0, float(confidence))) * 100.0
    if label == "Safe":
        # Even safe results carry a small floor of risk for visibility
        risk = min(30.0, conf_pct * 0.25)
    elif label == "Suspicious":
        risk = base + (conf_pct - 50.0) * 0.4
    else:
        risk = base + (conf_pct - 50.0) * 0.6
    # Reasons add a small weighted bump, capped
    risk += min(15.0, len(reasons) * 1.8)
    return int(max(0, min(100, round(risk))))


def build_summary(label: str, confidence: float, version: str = "v1") -> str:
    badge = BADGE_AR.get(label, label)
    engine = "AI Engine" if models_available() else "Rule Engine"
    return f'<span translate="no">{badge}</span> • {round(confidence * 100, 1)}% • {engine} ({version})'


def build_explanation(label: str, confidence: float, reasons: list) -> str:
    """Backward-compatible string explanation kept for legacy callers."""
    badge = BADGE_AR.get(label, label)
    engine = "AI Model (ML)" if models_available() else "Rule-Based"
    reasons_txt = "\n".join(f"  - {r}" for r in reasons) if reasons else "  - لا توجد مؤشرات قوية."
    return (
        f'<div translate="no">التصنيف: {badge}</div>\n'
        f'الثقة: {round(confidence * 100, 1)}%\n'
        f'المحرك: {engine}\n\n'
        f'الأسباب:\n{reasons_txt}'
    )


def build_structured_explanation(label: str, confidence: float, reasons: List[str]) -> Dict:
    """Return a JSON-friendly structured explanation payload."""
    risk_score = compute_risk_score(label, confidence, reasons)
    return {
        "label": label,
        "label_ar": BADGE_AR.get(label, label),
        "confidence": round(float(confidence), 4),
        "risk_score": risk_score,
        "engine": "ml" if models_available() else "rules",
        "summary": build_summary(label, confidence),
        "reasons": list(reasons or []),
        "text": build_explanation(label, confidence, reasons),
    }
