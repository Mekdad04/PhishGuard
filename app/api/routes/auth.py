import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, validator

from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    verify_password,
)
from app.db.database import (
    create_user,
    get_user_by_email,
    update_last_login,
)
from app.db.models import ROLE_VIEWER, VALID_ROLES
from app.api.deps import get_current_user


router = APIRouter(prefix="/api/auth", tags=["auth"])
templates = Jinja2Templates(directory="app/templates")


PASSWORD_MIN_LEN = 8
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _validate_email(value: str) -> str:
    v = (value or "").strip().lower()
    if not EMAIL_RE.match(v):
        raise ValueError("Invalid email address")
    if len(v) > 254:
        raise ValueError("Email too long")
    return v


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=PASSWORD_MIN_LEN, max_length=128)

    @validator("email")
    def _norm_email(cls, v):
        return _validate_email(v)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @validator("email")
    def _norm_email(cls, v):
        return _validate_email(v)


def _issue_token_response(user_row, response: Response) -> dict:
    """Create JWT, set an HTTP-only cookie, and return the auth payload."""
    token = create_access_token({"sub": str(user_row["id"]), "role": user_row["role"]})
    update_last_login(user_row["id"])
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=settings.JWT_EXPIRE_MIN * 60,
        path="/",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user_row["id"],
            "email": user_row["email"],
            "role": user_row["role"],
        },
    }


@router.post("/register")
def register(payload: RegisterRequest, response: Response):
    if not settings.ALLOW_PUBLIC_REGISTER:
        raise HTTPException(status_code=403, detail="Public registration is disabled")

    email = payload.email.lower().strip()
    if get_user_by_email(email):
        raise HTTPException(status_code=409, detail="Email already registered")

    user_id = create_user(email, hash_password(payload.password), role=ROLE_VIEWER)
    user_row = get_user_by_email(email)
    return _issue_token_response(user_row, response)


@router.post("/login")
def login(payload: LoginRequest, response: Response):
    user = get_user_by_email(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user["is_active"]:
        raise HTTPException(status_code=403, detail="Account is disabled")
    return _issue_token_response(user, response)


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("access_token", path="/")
    return {"ok": True}


@router.get("/me")
def me(user=Depends(get_current_user)):
    return {
        "id": user["id"],
        "email": user["email"],
        "role": user["role"],
        "created_at": user["created_at"],
        "last_login": user["last_login"],
    }


# ---- HTML page routes (for browser navigation) ----

@router.get("/login-page", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request):
    return templates.TemplateResponse("auth_login.html", {
        "request": request,
        "allow_register": settings.ALLOW_PUBLIC_REGISTER,
    })


@router.get("/register-page", response_class=HTMLResponse, include_in_schema=False)
def register_page(request: Request):
    if not settings.ALLOW_PUBLIC_REGISTER:
        return RedirectResponse("/login")
    return templates.TemplateResponse("auth_register.html", {"request": request})
