import hmac
import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import wraps
from flask import session, redirect, url_for, flash, request, abort

# In production, load these from environment variables (.env)
APP_SECRET_KEY = "change-this-session-secret-key-before-demo"
HMAC_SIGNING_KEY = b"super-secret-university-signing-key-2026"
DB_PATH = "certguard.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def generate_hmac_signature(cert_code: str, student_id: str, student_name: str, event_name: str, issue_date: str) -> str:
    """Creates a tamper-evident HMAC-SHA256 fingerprint of the certificate fields."""
    payload = f"{cert_code}|{student_id.strip()}|{student_name.strip()}|{event_name.strip()}|{issue_date.strip()}"
    return hmac.new(HMAC_SIGNING_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_signature(cert_row) -> bool:
    """Recalculates the HMAC and uses constant-time comparison to prevent timing attacks."""
    expected_sig = generate_hmac_signature(
        cert_row["cert_code"],
        cert_row["student_id"],
        cert_row["student_name"],
        cert_row["event_name"],
        cert_row["issue_date"],
    )
    return hmac.compare_digest(expected_sig, cert_row["signature_hmac"])


def log_audit(actor: str, action: str, details: str):
    """Writes an immutable audit trail entry for security monitoring."""
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_logs (timestamp, actor, action, details, ip_address) VALUES (?, ?, ?, ?, ?)",
        (
            datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            actor,
            action,
            details,
            request.remote_addr or "127.0.0.1",
        ),
    )
    conn.commit()
    conn.close()


def role_required(required_role: str):
    """RBAC middleware decorator to block unauthorized URL access."""
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if "user_id" not in session or not session.get("2fa_verified"):
                flash("Please log in to access this page.", "warning")
                return redirect(url_for("login"))
            if session.get("role") != required_role:
                log_audit(session.get("username", "unknown"), "UNAUTHORIZED_ACCESS", f"Tried accessing {request.path}")
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def generate_csrf_token() -> str:
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


def validate_csrf():
    token = request.form.get("csrf_token")
    if not token or token != session.get("_csrf_token"):
        abort(400, description="Invalid or missing CSRF token.")