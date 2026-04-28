import os
from pydantic import BaseModel

# Load .env file automatically if python-dotenv is installed
try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass


def _bool(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("true", "1", "yes", "on")


class Settings(BaseModel):
    # App identity
    APP_NAME: str = "PhishGuard"
    APP_VERSION: str = "3.0.0"

    # Storage
    DB_PATH: str = os.getenv("PHISHGUARD_DB_PATH", "data/phishguard.sqlite3")
    MODELS_DIR: str = os.getenv("PHISHGUARD_MODELS_DIR", "models")

    # Server
    DEBUG: bool = _bool("PHISHGUARD_DEBUG", "false")
    HOST: str = os.getenv("PHISHGUARD_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("PHISHGUARD_PORT", "8000"))

    # ML ensemble weights
    EMAIL_WEIGHT: float = float(os.getenv("EMAIL_WEIGHT", "0.60"))
    URL_WEIGHT: float = float(os.getenv("URL_WEIGHT", "0.40"))

    # Decision thresholds
    HIGH_CONFIDENCE_OVERRIDE: float = float(os.getenv("HIGH_CONFIDENCE_OVERRIDE", "0.85"))
    PHISHING_THRESHOLD: float = float(os.getenv("PHISHING_THRESHOLD", "0.65"))
    SUSPICIOUS_THRESHOLD: float = float(os.getenv("SUSPICIOUS_THRESHOLD", "0.35"))

    # Risk score band that triggers an alert (0..100)
    ALERT_RISK_THRESHOLD: int = int(os.getenv("ALERT_RISK_THRESHOLD", "80"))

    # Authentication / JWT
    JWT_SECRET: str = os.getenv("JWT_SECRET", "change-me")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRE_MIN: int = int(os.getenv("JWT_EXPIRE_MIN", "720"))

    # Bootstrap admin
    ADMIN_EMAIL: str = os.getenv("ADMIN_EMAIL", "admin@phishguard.local")
    ADMIN_PASSWORD: str = os.getenv("ADMIN_PASSWORD", "Admin@12345")

    # Rate limiting
    RATE_LIMIT_ANALYZE: str = os.getenv("RATE_LIMIT_ANALYZE", "30/minute")
    RATE_LIMIT_LOGIN: str = os.getenv("RATE_LIMIT_LOGIN", "5/minute")

    # Access policies
    ALLOW_GUEST_ANALYZE: bool = _bool("ALLOW_GUEST_ANALYZE", "true")
    ALLOW_PUBLIC_REGISTER: bool = _bool("ALLOW_PUBLIC_REGISTER", "true")


settings = Settings()
