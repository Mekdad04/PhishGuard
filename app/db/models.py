from dataclasses import dataclass
from typing import Optional


# Role constants
ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"
VALID_ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER)


@dataclass
class User:
    id: int
    email: str
    password_hash: str
    role: str
    is_active: int
    created_at: str
    last_login: Optional[str] = None


@dataclass
class AnalysisLog:
    id: int
    user_id: Optional[int]
    input_type: str
    label: str
    confidence: float
    risk_score: int
    risk_level: str
    response_time: float
    input_length: int
    created_at: str


@dataclass
class Alert:
    id: int
    log_id: Optional[int]
    user_id: Optional[int]
    label: str
    risk_score: int
    message: str
    status: str
    created_at: str
