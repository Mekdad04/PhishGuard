import sqlite3
from pathlib import Path
from contextlib import contextmanager
from typing import Optional, List, Dict, Any

from app.core.config import settings


def _get_conn():
    db_path = Path(settings.DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path.as_posix(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    # Enforce foreign keys
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def get_db():
    conn = _get_conn()
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _safe_alter(conn, sql: str) -> None:
    try:
        conn.execute(sql)
    except Exception:
        pass


def init_db() -> None:
    """Create all tables and indexes if missing, and migrate legacy columns."""
    with get_db() as conn:
        # Users
        conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login DATETIME
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_role ON users(role)")

        # Analysis logs
        conn.execute("""
        CREATE TABLE IF NOT EXISTS analysis_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            input_type TEXT NOT NULL,
            email_text TEXT,
            url TEXT,
            label TEXT NOT NULL,
            confidence REAL NOT NULL,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'low',
            explanation TEXT NOT NULL,
            response_time REAL DEFAULT 0,
            input_length INTEGER DEFAULT 0,
            input_size INTEGER DEFAULT 0,
            client_ip TEXT,
            user_agent TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        """)
        # Migrate legacy installations
        for sql in (
            "ALTER TABLE analysis_logs ADD COLUMN user_id INTEGER",
            "ALTER TABLE analysis_logs ADD COLUMN risk_score INTEGER DEFAULT 0",
            "ALTER TABLE analysis_logs ADD COLUMN risk_level TEXT DEFAULT 'low'",
            "ALTER TABLE analysis_logs ADD COLUMN response_time REAL DEFAULT 0",
            "ALTER TABLE analysis_logs ADD COLUMN input_length INTEGER DEFAULT 0",
            "ALTER TABLE analysis_logs ADD COLUMN input_size INTEGER DEFAULT 0",
        ):
            _safe_alter(conn, sql)

        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_created_at ON analysis_logs(created_at)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_label ON analysis_logs(label)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_user_id ON analysis_logs(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_risk_score ON analysis_logs(risk_score)")

        # Alerts
        conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            log_id INTEGER,
            user_id INTEGER,
            label TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            message TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'new',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (log_id) REFERENCES analysis_logs(id) ON DELETE SET NULL,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at)")


# ----- Users CRUD -----

def create_user(email: str, password_hash: str, role: str = "viewer") -> int:
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)",
            (email.strip().lower(), password_hash, role),
        )
        return int(cur.lastrowid)


def get_user_by_email(email: str) -> Optional[sqlite3.Row]:
    with get_db() as conn:
        return conn.execute(
            "SELECT id, email, password_hash, role, is_active, created_at, last_login "
            "FROM users WHERE email = ?",
            (email.strip().lower(),),
        ).fetchone()


def get_user_by_id(user_id: int) -> Optional[sqlite3.Row]:
    with get_db() as conn:
        return conn.execute(
            "SELECT id, email, password_hash, role, is_active, created_at, last_login "
            "FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()


def update_last_login(user_id: int) -> None:
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
            (user_id,),
        )


def list_users() -> List[sqlite3.Row]:
    with get_db() as conn:
        return conn.execute(
            "SELECT id, email, role, is_active, created_at, last_login "
            "FROM users ORDER BY id DESC"
        ).fetchall()


def update_user_role(user_id: int, role: str) -> None:
    with get_db() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def set_user_active(user_id: int, is_active: int) -> None:
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET is_active = ? WHERE id = ?",
            (1 if is_active else 0, user_id),
        )


# ----- Analysis logs -----

def log_analysis(
    input_type: str,
    email_text: Optional[str],
    url: Optional[str],
    label: str,
    confidence: float,
    explanation: str,
    response_time: float,
    client_ip: Optional[str],
    user_agent: Optional[str],
    risk_score: int = 0,
    user_id: Optional[int] = None,
) -> int:
    input_length = len(email_text or "") + len(url or "")
    risk_map = {"Phishing": "high", "Suspicious": "medium", "Safe": "low"}
    risk_level = risk_map.get(label, "low")
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO analysis_logs "
            "(user_id, input_type, email_text, url, label, confidence, risk_score, risk_level, "
            " explanation, response_time, input_length, input_size, client_ip, user_agent) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                user_id, input_type, email_text, url, label, confidence,
                int(risk_score), risk_level, explanation,
                round(response_time, 4), input_length, input_length,
                client_ip, user_agent,
            ),
        )
        return int(cur.lastrowid)


def get_stats() -> sqlite3.Row:
    with get_db() as conn:
        return conn.execute("""
            SELECT
                COUNT(*) as total,
                SUM(CASE WHEN label='Phishing' THEN 1 ELSE 0 END) as phishing,
                SUM(CASE WHEN label='Safe' THEN 1 ELSE 0 END) as safe,
                SUM(CASE WHEN label='Suspicious' THEN 1 ELSE 0 END) as suspicious,
                AVG(confidence) as avg_confidence,
                AVG(response_time) as avg_response_time,
                AVG(risk_score) as avg_risk_score
            FROM analysis_logs
        """).fetchone()


def get_recent(limit: int = 20) -> List[sqlite3.Row]:
    with get_db() as conn:
        return conn.execute(
            "SELECT id, label, confidence, risk_score, created_at, input_type, response_time, risk_level "
            "FROM analysis_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def get_history(limit: int = 200, user_id: Optional[int] = None) -> List[sqlite3.Row]:
    with get_db() as conn:
        if user_id is not None:
            return conn.execute(
                "SELECT id, input_type, label, confidence, risk_score, created_at, "
                "substr(email_text,1,120) as email_preview, "
                "substr(url,1,120) as url_preview, "
                "response_time, risk_level "
                "FROM analysis_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        return conn.execute(
            "SELECT id, input_type, label, confidence, risk_score, created_at, "
            "substr(email_text,1,120) as email_preview, "
            "substr(url,1,120) as url_preview, "
            "response_time, risk_level "
            "FROM analysis_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def get_activity_timeline(days: int = 14) -> List[sqlite3.Row]:
    """Daily counts grouped by label for the last N days."""
    with get_db() as conn:
        return conn.execute(
            "SELECT date(created_at) as day, label, COUNT(*) as count "
            "FROM analysis_logs "
            "WHERE created_at >= datetime('now', ?) "
            "GROUP BY day, label ORDER BY day ASC",
            (f"-{int(days)} days",),
        ).fetchall()


def get_high_confidence_logs(min_confidence: float = 0.85, limit: int = 5000) -> List[sqlite3.Row]:
    with get_db() as conn:
        return conn.execute(
            "SELECT input_type, email_text, url, label "
            "FROM analysis_logs WHERE confidence >= ? "
            "ORDER BY id DESC LIMIT ?",
            (float(min_confidence), int(limit)),
        ).fetchall()


# ----- Alerts -----

def create_alert(log_id: Optional[int], user_id: Optional[int], label: str,
                 risk_score: int, message: str) -> int:
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO alerts (log_id, user_id, label, risk_score, message, status) "
            "VALUES (?, ?, ?, ?, ?, 'new')",
            (log_id, user_id, label, int(risk_score), message),
        )
        return int(cur.lastrowid)


def list_alerts(status: Optional[str] = None, limit: int = 100) -> List[sqlite3.Row]:
    with get_db() as conn:
        if status:
            return conn.execute(
                "SELECT id, log_id, user_id, label, risk_score, message, status, created_at "
                "FROM alerts WHERE status = ? ORDER BY id DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        return conn.execute(
            "SELECT id, log_id, user_id, label, risk_score, message, status, created_at "
            "FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()


def update_alert_status(alert_id: int, status: str) -> None:
    with get_db() as conn:
        conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))


def count_alerts_by_status() -> Dict[str, int]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) as count FROM alerts GROUP BY status"
        ).fetchall()
    return {row["status"]: row["count"] for row in rows}
