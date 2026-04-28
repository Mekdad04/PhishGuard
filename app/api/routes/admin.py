from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.api.deps import require_roles
from app.db.database import (
    list_users,
    update_user_role,
    set_user_active,
    list_alerts,
    update_alert_status,
)
from app.db.models import ROLE_ADMIN, VALID_ROLES


router = APIRouter(prefix="/api/admin", tags=["admin"])


class RoleUpdate(BaseModel):
    role: str


class ActiveUpdate(BaseModel):
    is_active: bool


@router.get("/users")
def admin_list_users(_=Depends(require_roles(ROLE_ADMIN))):
    rows = list_users()
    return [
        {
            "id": r["id"],
            "email": r["email"],
            "role": r["role"],
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
            "last_login": r["last_login"],
        }
        for r in rows
    ]


@router.patch("/users/{user_id}/role")
def admin_update_role(user_id: int, payload: RoleUpdate,
                      _=Depends(require_roles(ROLE_ADMIN))):
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail="Invalid role")
    update_user_role(user_id, payload.role)
    return {"ok": True}


@router.patch("/users/{user_id}/active")
def admin_set_active(user_id: int, payload: ActiveUpdate,
                     _=Depends(require_roles(ROLE_ADMIN))):
    set_user_active(user_id, 1 if payload.is_active else 0)
    return {"ok": True}


@router.get("/alerts")
def admin_list_alerts(status: Optional[str] = None,
                      _=Depends(require_roles(ROLE_ADMIN))):
    rows = list_alerts(status=status, limit=200)
    return [dict(r) for r in rows]


@router.post("/alerts/{alert_id}/resolve")
def admin_resolve_alert(alert_id: int,
                        _=Depends(require_roles(ROLE_ADMIN))):
    update_alert_status(alert_id, "resolved")
    return {"ok": True}
