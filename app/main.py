from fastapi import FastAPI, Request, Depends
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from app.core.config import settings
from app.core.security import hash_password
from app.db.database import init_db, get_user_by_email, create_user
from app.db.models import ROLE_ADMIN
from app.api.deps import get_current_user_optional
from app.api.routes.analyze import router as analyze_router
from app.api.routes.metrics import router as metrics_router
from app.api.routes.auth import router as auth_router
from app.api.routes.admin import router as admin_router
from app.api.routes.retrain import router as retrain_router


# Global rate limiter (shared instance referenced by routes via app.state)
limiter = Limiter(key_func=get_remote_address, default_limits=[])


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url=None,
)

app.state.limiter = limiter

templates = Jinja2Templates(directory="app/templates")
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Routers
app.include_router(auth_router)
app.include_router(analyze_router)
app.include_router(metrics_router)
app.include_router(admin_router)
app.include_router(retrain_router)


# ---- Middlewares ----

@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    return response


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(
        status_code=429,
        content={"detail": "Rate limit exceeded. Please slow down."},
    )


# ---- Startup ----

@app.on_event("startup")
def startup():
    init_db()
    _bootstrap_admin()


def _bootstrap_admin() -> None:
    """Create the default admin from .env on first startup if missing."""
    email = (settings.ADMIN_EMAIL or "").strip().lower()
    password = settings.ADMIN_PASSWORD or ""
    if not email or not password:
        return
    if get_user_by_email(email):
        return
    create_user(email, hash_password(password), role=ROLE_ADMIN)


# ---- Pages ----

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home_page(request: Request, user=Depends(get_current_user_optional)):
    return templates.TemplateResponse("index.html", {
        "request": request,
        "user": user,
    })


@app.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request):
    return templates.TemplateResponse("auth_login.html", {
        "request": request,
        "allow_register": settings.ALLOW_PUBLIC_REGISTER,
    })


@app.get("/register", response_class=HTMLResponse, include_in_schema=False)
def register_page(request: Request):
    if not settings.ALLOW_PUBLIC_REGISTER:
        return templates.TemplateResponse("auth_login.html", {
            "request": request,
            "allow_register": False,
        })
    return templates.TemplateResponse("auth_register.html", {"request": request})
