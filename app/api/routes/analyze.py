import time
from typing import Optional, Tuple

from fastapi import APIRouter, Depends, HTTPException, Request

# Input validation limits to prevent DoS and memory exhaustion
MAX_EMAIL_LENGTH = 10240  # 10KB
MAX_URL_LENGTH = 2048     # 2KB

from app.api.deps import get_current_user_optional
from app.core.config import settings
from app.schemas import (
    AnalyzeEmailRequest,
    AnalyzeUrlRequest,
    AnalyzeCombinedRequest,
)
from app.services.email_service import score_email
from app.services.url_service import score_url
from app.services.ensemble_service import combine
from app.services.explain_service import build_structured_explanation
from app.services.alert_service import maybe_trigger_alert
from app.db.database import log_analysis
from app.ml.predict import model_version


router = APIRouter(prefix="/api", tags=["analysis"])


def _client_info(request: Request) -> Tuple[Optional[str], Optional[str]]:
    return (
        request.client.host if request.client else None,
        request.headers.get("user-agent"),
    )


def _ensure_access(user) -> None:
    """Block guests when guest analysis is disabled."""
    if user is None and not settings.ALLOW_GUEST_ANALYZE:
        raise HTTPException(status_code=401, detail="Authentication required")


def _persist(input_type, email_text, url, payload, elapsed, request, user) -> int:
    ip, ua = _client_info(request)
    user_id = user["id"] if user else None
    return log_analysis(
        input_type=input_type,
        email_text=email_text,
        url=url,
        label=payload["label"],
        confidence=payload["confidence"],
        explanation=payload["text"],
        response_time=elapsed,
        client_ip=ip,
        user_agent=ua,
        risk_score=payload["risk_score"],
        user_id=user_id,
    )


def _envelope(payload: dict, elapsed: float, log_id: int) -> dict:
    return {
        "log_id": log_id,
        "label": payload["label"],
        "label_ar": payload["label_ar"],
        "confidence": payload["confidence"],
        "risk_score": payload["risk_score"],
        "engine": payload["engine"],
        "model_version": model_version(),
        "summary": payload["summary"],
        "reasons": payload["reasons"],
        "explanation": payload["text"],
        "response_time": round(elapsed, 4),
    }


@router.post("/analyze-email")
def analyze_email(
    payload: AnalyzeEmailRequest,
    request: Request,
    user=Depends(get_current_user_optional),
):
    _ensure_access(user)
    
    # Input validation to prevent DoS and memory exhaustion
    if len(payload.text or "") > MAX_EMAIL_LENGTH:
        raise HTTPException(
            status_code=413, 
            detail=f"Email text too long. Maximum {MAX_EMAIL_LENGTH} characters allowed."
        )
    
    t0 = time.perf_counter()
    label, conf, reasons = score_email(payload.text)
    structured = build_structured_explanation(label, conf, reasons)
    elapsed = time.perf_counter() - t0
    log_id = _persist("email", payload.text, None, structured, elapsed, request, user)
    maybe_trigger_alert(log_id, user["id"] if user else None,
                        structured["label"], structured["risk_score"], structured["summary"])
    return _envelope(structured, elapsed, log_id)


@router.post("/analyze-url")
def analyze_url(
    payload: AnalyzeUrlRequest,
    request: Request,
    user=Depends(get_current_user_optional),
):
    _ensure_access(user)
    
    # Input validation to prevent DoS and memory exhaustion
    if len(payload.url or "") > MAX_URL_LENGTH:
        raise HTTPException(
            status_code=413, 
            detail=f"URL too long. Maximum {MAX_URL_LENGTH} characters allowed."
        )
    
    t0 = time.perf_counter()
    label, conf, reasons = score_url(payload.url)
    structured = build_structured_explanation(label, conf, reasons)
    elapsed = time.perf_counter() - t0
    log_id = _persist("url", None, payload.url, structured, elapsed, request, user)
    maybe_trigger_alert(log_id, user["id"] if user else None,
                        structured["label"], structured["risk_score"], structured["summary"])
    return _envelope(structured, elapsed, log_id)


@router.post("/analyze")
def analyze_combined(
    payload: AnalyzeCombinedRequest,
    request: Request,
    user=Depends(get_current_user_optional),
):
    _ensure_access(user)
    
    email_text = (payload.text or "").strip()
    url = (payload.url or "").strip()
    
    # Input validation to prevent DoS and memory exhaustion
    if len(email_text) > MAX_EMAIL_LENGTH:
        raise HTTPException(
            status_code=413, 
            detail=f"Email text too long. Maximum {MAX_EMAIL_LENGTH} characters allowed."
        )
    if len(url) > MAX_URL_LENGTH:
        raise HTTPException(
            status_code=413, 
            detail=f"URL too long. Maximum {MAX_URL_LENGTH} characters allowed."
        )
    
    if not email_text and not url:
        raise HTTPException(status_code=422, detail="Provide text or URL")
    
    t0 = time.perf_counter()

    if email_text and not url:
        label, conf, reasons = score_email(email_text)
    elif url and not email_text:
        label, conf, reasons = score_url(url)
    else:
        label, conf, reasons = combine(score_email(email_text), score_url(url))

    structured = build_structured_explanation(label, conf, reasons)
    elapsed = time.perf_counter() - t0
    log_id = _persist(
        "combined",
        email_text or None,
        url or None,
        structured,
        elapsed,
        request,
        user,
    )
    maybe_trigger_alert(log_id, user["id"] if user else None,
                        structured["label"], structured["risk_score"], structured["summary"])
    return _envelope(structured, elapsed, log_id)
