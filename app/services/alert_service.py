from typing import Optional

from app.core.config import settings
from app.db.database import create_alert


def maybe_trigger_alert(
    log_id: Optional[int],
    user_id: Optional[int],
    label: str,
    risk_score: int,
    summary: str,
) -> Optional[int]:
    """Create an alert when risk_score crosses the configured threshold."""
    if int(risk_score) < settings.ALERT_RISK_THRESHOLD:
        return None
    if label not in ("Phishing", "Suspicious"):
        return None
    message = f"High-risk {label.lower()} detected ({risk_score}/100): {summary}"
    return create_alert(
        log_id=log_id,
        user_id=user_id,
        label=label,
        risk_score=risk_score,
        message=message[:512],
    )
