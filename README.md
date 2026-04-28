# PhishGuard v3.0 — AI-Powered Phishing Detection & Threat Intelligence Platform

A full-featured, production-grade SaaS cybersecurity platform combining machine
learning, structured explainability, role-based access, real-time alerting, and
a modern dark-glass UI.

## Highlights

- **Dual ML Engine** — Email (word + char TF-IDF + Logistic Regression) and URL
  (13-feature extractor + RandomForest), with rule-based fallback when models
  are missing.
- **Ensemble + Override** — Weighted fusion (60% email / 40% URL) plus
  high-confidence override at ≥ 0.85.
- **Structured Explainability** — Top contributing words, triggered URL
  features, Arabic + English reasons, and a 0–100 risk score.
- **Authentication & RBAC** — JWT (HTTP-only cookie) auth with three roles:
  `admin`, `analyst`, `viewer`. Default admin auto-created from `.env`.
- **Alert Engine** — Automatic alert creation when `risk_score ≥ 80`, viewable
  by analysts and admins.
- **Metrics Dashboard** — KPIs, doughnut + line + pie charts (Chart.js),
  14-day activity timeline, false-positive estimate.
- **History** — Filterable, searchable, CSV-exportable scan log.
- **Hardening** — bcrypt password hashing, security headers, SlowAPI rate
  limiting hooks, input validation, parameterized SQLite queries, FK constraints
  + indexes.
- **Production-Ready** — Docker + docker-compose, `.env`-driven settings,
  healthcheck, non-root container user, persistent volumes for DB & models.

## Project Structure

```
app/
  main.py                        # FastAPI app, middleware, routers, startup
  core/
    config.py                    # Settings loaded from .env (pydantic)
    security.py                  # bcrypt + JWT helpers
  db/
    database.py                  # SQLite, indexes, FK, CRUD helpers
    models.py                    # Roles, dataclasses
  api/
    deps.py                      # Auth/role dependencies
    routes/
      auth.py                    # /api/auth/* (register, login, logout, me)
      analyze.py                 # /api/analyze, /api/analyze-email, /api/analyze-url
      metrics.py                 # /api/stats, /api/metrics, /api/history, /api/alerts, pages
      admin.py                   # /api/admin/* (users, alerts) - admin only
      retrain.py                 # /api/retrain (admin)
  services/
    email_service.py             # Email scoring (ML + rules)
    url_service.py               # URL scoring (ML + rules)
    ensemble_service.py          # Weighted ensemble + overrides
    explain_service.py           # Structured explanations + risk score
    alert_service.py             # Alert trigger logic
  ml/
    model_manager.py             # Singleton lazy-loaded model cache + reload
    predict.py                   # Thin wrapper over ModelManager
    train_email_model.py         # Email model training script
    train_url_model.py           # URL model training script
  utils/
    feature_extractor.py         # URL features
  templates/                     # _layout.html + index/dashboard/history/metrics + auth pages
  static/
    css/app.css                  # Full SaaS dark theme
    js/                          # common.js, analyze.js, dashboard.js, history.js, metrics.js, auth.js
models/                          # Trained .pkl files (+ optional VERSION file)
data/                            # SQLite DB + training CSVs
```

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
# Train ML models (optional but recommended)
python -m app.ml.train_email_model
python -m app.ml.train_url_model
# Run
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000

The default admin (configured in `.env`) is created on first start:

- **Email:** `admin@phishguard.local`
- **Password:** `Admin@12345`

> ⚠️ Change `ADMIN_PASSWORD` and `JWT_SECRET` in `.env` before deploying.

## Pages

| URL | Page | Access |
|---|---|---|
| `/` | Smart analyzer (with scanning animation) | Public (or auth, configurable) |
| `/dashboard` | KPI dashboard, alerts, recent scans | Public view, alerts gated |
| `/history` | Filterable scan log + CSV export | Auth (own data) / Analyst+ (all) |
| `/metrics` | Charts + alert breakdown | Analyst / Admin |
| `/login` | Sign in | Public |
| `/register` | Sign up (if enabled) | Public |
| `/docs` | OpenAPI schema | Only when `PHISHGUARD_DEBUG=true` |

## API

| Method | Path | Auth |
|---|---|---|
| `POST` | `/api/auth/register` | Public (if enabled) |
| `POST` | `/api/auth/login` | Public |
| `POST` | `/api/auth/logout` | Public |
| `GET`  | `/api/auth/me` | Authenticated |
| `POST` | `/api/analyze` | Guest or auth |
| `POST` | `/api/analyze-email` | Guest or auth |
| `POST` | `/api/analyze-url` | Guest or auth |
| `GET`  | `/api/stats` | Public |
| `GET`  | `/api/metrics` | Analyst / Admin |
| `GET`  | `/api/history` | Public (limited) / Auth (own) / Analyst+ (all) |
| `GET`  | `/api/alerts` | Analyst / Admin |
| `GET`  | `/api/admin/users` | Admin |
| `PATCH`| `/api/admin/users/{id}/role` | Admin |
| `PATCH`| `/api/admin/users/{id}/active` | Admin |
| `POST` | `/api/admin/alerts/{id}/resolve` | Admin |
| `POST` | `/api/retrain` | Admin |

### Sample analyze response

```json
{
  "log_id": 38,
  "label": "Phishing",
  "label_ar": "تصيّد",
  "confidence": 0.9832,
  "risk_score": 100,
  "engine": "ml",
  "model_version": "v1",
  "summary": "تصيّد • 98.3% • AI Engine (v1)",
  "reasons": ["..."],
  "explanation": "...",
  "response_time": 0.0375
}
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PHISHGUARD_DB_PATH` | `data/phishguard.sqlite3` | SQLite database path |
| `PHISHGUARD_MODELS_DIR` | `models` | ML model directory |
| `PHISHGUARD_DEBUG` | `false` | Enable `/docs` endpoint |
| `PHISHGUARD_HOST` | `0.0.0.0` | Server bind host |
| `PHISHGUARD_PORT` | `8000` | Server bind port |
| `JWT_SECRET` | _change-me_ | JWT signing secret (REQUIRED in production) |
| `JWT_ALGORITHM` | `HS256` | JWT signing algorithm |
| `JWT_EXPIRE_MIN` | `720` | Token expiry in minutes |
| `ADMIN_EMAIL` | `admin@phishguard.local` | Bootstrap admin email |
| `ADMIN_PASSWORD` | `Admin@12345` | Bootstrap admin password |
| `RATE_LIMIT_ANALYZE` | `30/minute` | Rate limit for analyze endpoints |
| `RATE_LIMIT_LOGIN` | `5/minute` | Rate limit for login |
| `ALLOW_GUEST_ANALYZE` | `true` | Allow unauthenticated analysis |
| `ALLOW_PUBLIC_REGISTER` | `true` | Allow public user registration |
| `ALERT_RISK_THRESHOLD` | `80` | Risk score threshold to trigger alert |

## Docker

```bash
docker compose up --build
```

Volumes persist `./data` (DB) and `./models` across rebuilds.

## Retraining

The `/api/retrain` endpoint reloads the on-disk model artifacts into memory.
To rebuild models, run the training scripts (which write fresh `.pkl` files
into `models/`):

```bash
python -m app.ml.train_email_model
python -m app.ml.train_url_model
```

You may optionally write a `models/VERSION` file containing a string like `v2`
to surface a custom version label across the UI and API.

## Security Notes

- Passwords hashed with bcrypt (cost factor managed by passlib).
- Tokens are signed JWTs delivered via HTTP-only cookies.
- Security headers enabled by default: `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy`.
- All SQLite queries are parameterized; FK constraints enforced; indexes on
  hot columns (`email`, `created_at`, `label`, `user_id`, `risk_score`,
  `status`).
- SlowAPI is wired in; route-level decorators can be added (`@limiter.limit(...)`)
  for granular throttling.

## License

MIT (or as appropriate for your context).
