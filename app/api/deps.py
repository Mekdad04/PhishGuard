from typing import Optional, Sequence

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

from app.core.security import decode_access_token
from app.db.database import get_user_by_id


# OAuth2 bearer scheme. We disable auto_error so guests can still hit endpoints
# that allow anonymous access; routes enforce auth explicitly when needed.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)


def _read_token(request: Request, token: Optional[str]) -> Optional[str]:
    """Read JWT from Authorization header or fall back to access_token cookie."""
    if token:
        return token
    cookie = request.cookies.get("access_token")
    if cookie:
        # Support both raw and "Bearer xxx" cookie forms
        if cookie.lower().startswith("bearer "):
            return cookie.split(" ", 1)[1]
        return cookie
    return None


def get_current_user_optional(
    request: Request,
    token: Optional[str] = Depends(oauth2_scheme),
):
    """Return the current user row, or None if no/invalid token."""
    raw = _read_token(request, token)
    if not raw:
        return None
    claims = decode_access_token(raw)
    if not claims:
        return None
    sub = claims.get("sub")
    if sub is None:
        return None
    try:
        user_id = int(sub)
    except (TypeError, ValueError):
        return None
    user = get_user_by_id(user_id)
    if not user or not user["is_active"]:
        return None
    return user


def get_current_user(
    user=Depends(get_current_user_optional),
):
    """Require a valid authenticated user."""
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed: str):
    """Dependency factory that allows only listed roles."""
    allowed_set = set(allowed)

    def _checker(user=Depends(get_current_user)):
        if user["role"] not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return user

    return _checker


def role_in(user, roles: Sequence[str]) -> bool:
    return bool(user) and user["role"] in set(roles)
