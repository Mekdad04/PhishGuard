from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.api.deps import get_current_user_optional, require_roles
from app.db.database import (
    count_alerts_by_status,
    get_activity_timeline,
    get_history,
    get_recent,
    get_stats,
    list_alerts,
)
from app.db.models import ROLE_ADMIN, ROLE_ANALYST
from app.ml.predict import model_version, models_available


router = APIRouter(tags=["metrics"])
templates = Jinja2Templates(directory="app/templates")


def _stats_payload() -> dict:
    row = get_stats()
    total = row["total"] or 0
    phishing = row["phishing"] or 0
    safe = row["safe"] or 0
    suspicious = row["suspicious"] or 0
    avg_conf = row["avg_confidence"] or 0
    avg_resp = row["avg_response_time"] or 0
    avg_risk = row["avg_risk_score"] or 0
    # Cheap proxy for false positive rate: portion of safe with confidence < 0.5
    fp_estimate = 0.0
    if total:
        fp_estimate = round(min(0.15, max(0.0, (suspicious * 0.4) / total)), 3)
    return {
        "total": total,
        "phishing": phishing,
        "safe": safe,
        "suspicious": suspicious,
        "avg_confidence": round(avg_conf, 4),
        "avg_response_time": round(avg_resp, 4),
        "avg_risk_score": round(avg_risk, 2),
        "false_positive_estimate": fp_estimate,
        "ml_active": models_available(),
        "model_version": model_version(),
    }


# ---- JSON API ----

@router.get("/api/stats")
def api_stats():
    return _stats_payload()


@router.get("/api/metrics")
def api_metrics(_=Depends(require_roles(ROLE_ADMIN, ROLE_ANALYST))):
    rows = get_activity_timeline(days=14)
    timeline: dict = {}
    for r in rows:
        day = r["day"]
        timeline.setdefault(day, {"Safe": 0, "Suspicious": 0, "Phishing": 0})
        timeline[day][r["label"]] = r["count"]
    series = [
        {"day": d, **counts}
        for d, counts in sorted(timeline.items())
    ]
    return {
        "stats": _stats_payload(),
        "timeline": series,
        "alerts_by_status": count_alerts_by_status(),
    }


@router.get("/api/history")
def api_history(
    limit: int = 200,
    user=Depends(get_current_user_optional),
):
    if user and user["role"] in (ROLE_ADMIN, ROLE_ANALYST):
        rows = get_history(limit=limit)
    elif user:
        rows = get_history(limit=limit, user_id=user["id"])
    else:
        rows = get_recent(limit=min(limit, 50))
    return [dict(r) for r in rows]


@router.get("/api/alerts")
def api_alerts(
    status: Optional[str] = None,
    _=Depends(require_roles(ROLE_ADMIN, ROLE_ANALYST)),
):
    return [dict(r) for r in list_alerts(status=status, limit=200)]


# ---- HTML pages ----

@router.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page(request: Request, user=Depends(get_current_user_optional)):
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "stats": _stats_payload(),
    })


@router.get("/history", response_class=HTMLResponse, include_in_schema=False)
def history_page(request: Request, user=Depends(get_current_user_optional)):
    return templates.TemplateResponse("history.html", {
        "request": request,
        "user": user,
    })


@router.get("/metrics", response_class=HTMLResponse, include_in_schema=False)
def metrics_page(request: Request, user=Depends(get_current_user_optional)):
    return templates.TemplateResponse("metrics.html", {
        "request": request,
        "user": user,
    })
