import secrets
from datetime import date
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_bcrypt import Bcrypt
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pyotp

from security import (
    APP_SECRET_KEY,
    get_db,
    generate_hmac_signature,
    verify_hmac_signature,
    log_audit,
    role_required,
    generate_csrf_token,
    validate_csrf,
)

app = Flask(__name__)
app.secret_key = APP_SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

bcrypt = Bcrypt(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://",
)

app.jinja_env.globals["csrf_token"] = generate_csrf_token


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('organizer', 'student')),
            totp_secret TEXT
        );

        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cert_code TEXT UNIQUE NOT NULL,
            student_id TEXT NOT NULL,
            student_name TEXT NOT NULL,
            event_name TEXT NOT NULL,
            issue_date TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'VALID',
            signature_hmac TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            ip_address TEXT NOT NULL
        );
        """
    )

    # Seed default demo accounts if users table is empty
    existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing == 0:
        admin_pw = bcrypt.generate_password_hash("Admin@1234").decode("utf-8")
        student_pw = bcrypt.generate_password_hash("Student@1234").decode("utf-8")
        totp_secret = pyotp.random_base32()

        conn.execute(
            "INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
            ("admin", admin_pw, "organizer", totp_secret),
        )
        conn.execute(
            "INSERT INTO users (username, password_hash, role, totp_secret) VALUES (?, ?, ?, ?)",
            ("B230001C", student_pw, "student", None),
        )
        conn.commit()
    conn.close()


# ---------------- PUBLIC VERIFICATION ----------------
@app.route("/", methods=["GET", "POST"])
@limiter.limit("15 per minute")  # Prevents certificate ID enumeration / brute-force
def verify():
    result = None
    cert = None

    if request.method == "POST":
        cert_code = request.form.get("cert_code", "").strip().upper()
        conn = get_db()
        # Parameterized query (?) prevents SQL Injection
        cert = conn.execute("SELECT * FROM certificates WHERE cert_code = ?", (cert_code,)).fetchone()
        conn.close()

        if not cert:
            result = "NOT_FOUND"
            log_audit("public_visitor", "VERIFY_NOT_FOUND", f"Queried unknown ID: {cert_code}")
        elif not verify_hmac_signature(cert):
            result = "TAMPERED"
            log_audit("public_visitor", "TAMPER_ALERT", f"Signature mismatch detected on {cert_code}!")
        elif cert["status"] == "REVOKED":
            result = "REVOKED"
        else:
            result = "VALID"

    return render_template("verify.html", result=result, cert=cert)


# ---------------- AUTHENTICATION & 2FA ----------------
@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")  # Brute-force login protection
def login():
    if request.method == "POST":
        validate_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and bcrypt.check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            if user["role"] == "organizer":
                session["2fa_verified"] = False
                totp = pyotp.TOTP(user["totp_secret"])
                # Prints live OTP to terminal so no email server is needed during demo
                print(f"\n[2FA SECURITY CODE] Enter OTP for '{username}': {totp.now()}\n")
                return redirect(url_for("verify_2fa"))
            else:
                session["2fa_verified"] = True
                log_audit(username, "LOGIN_SUCCESS", "Student logged in")
                return redirect(url_for("student_portal"))

        log_audit(username or "unknown", "LOGIN_FAILED", "Invalid username or password")
        flash("Invalid credentials.", "danger")

    return render_template("login.html")


@app.route("/verify-2fa", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def verify_2fa():
    if "user_id" not in session or session.get("role") != "organizer":
        return redirect(url_for("login"))

    if request.method == "POST":
        validate_csrf()
        otp_input = request.form.get("otp", "").strip()
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()

        totp = pyotp.TOTP(user["totp_secret"])
        if totp.verify(otp_input, valid_window=1):
            session["2fa_verified"] = True
            log_audit(user["username"], "2FA_LOGIN_SUCCESS", "Organizer completed 2FA login")
            return redirect(url_for("organizer_dashboard"))

        log_audit(user["username"], "2FA_FAILED", "Wrong OTP entered")
        flash("Invalid or expired 6-digit OTP code.", "danger")

    return render_template("verify_2fa.html")


@app.route("/logout")
def logout():
    actor = session.get("username", "unknown")
    session.clear()
    log_audit(actor, "LOGOUT", "User logged out")
    return redirect(url_for("login"))


# ---------------- ORGANIZER DASHBOARD (RBAC PROTECTED) ----------------
@app.route("/dashboard", methods=["GET", "POST"])
@role_required("organizer")
def organizer_dashboard():
    conn = get_db()

    if request.method == "POST":
        validate_csrf()
        student_id = request.form.get("student_id", "").strip().upper()
        student_name = request.form.get("student_name", "").strip()
        event_name = request.form.get("event_name", "").strip()
        issue_date = date.today().isoformat()
        cert_code = f"CERT-2026-{secrets.token_hex(3).upper()}"

        sig = generate_hmac_signature(cert_code, student_id, student_name, event_name, issue_date)

        conn.execute(
            """INSERT INTO certificates
               (cert_code, student_id, student_name, event_name, issue_date, status, signature_hmac)
               VALUES (?, ?, ?, ?, ?, 'VALID', ?)""",
            (cert_code, student_id, student_name, event_name, issue_date, sig),
        )
        conn.commit()
        log_audit(session["username"], "ISSUE_CERT", f"Issued {cert_code} to {student_id}")
        flash(f"Certificate {cert_code} issued and cryptographically signed.", "success")

    certs = conn.execute("SELECT * FROM certificates ORDER BY id DESC").fetchall()
    logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20").fetchall()
    conn.close()
    return render_template("dashboard.html", certs=certs, logs=logs)


@app.route("/revoke/<cert_code>", methods=["POST"])
@role_required("organizer")
def revoke_cert(cert_code):
    validate_csrf()
    conn = get_db()
    conn.execute("UPDATE certificates SET status = 'REVOKED' WHERE cert_code = ?", (cert_code,))
    conn.commit()
    conn.close()
    log_audit(session["username"], "REVOKE_CERT", f"Revoked {cert_code}")
    flash(f"Certificate {cert_code} has been revoked.", "warning")
    return redirect(url_for("organizer_dashboard"))


# ---------------- STUDENT PORTAL (RBAC PROTECTED) ----------------
@app.route("/student")
@role_required("student")
def student_portal():
    conn = get_db()
    # Student can ONLY view certificates matching their own logged-in Student ID
    my_certs = conn.execute(
        "SELECT * FROM certificates WHERE student_id = ? ORDER BY id DESC",
        (session["username"],),
    ).fetchall()
    conn.close()
    return render_template("student.html", certs=my_certs)


if __name__ == "__main__":
    init_db()
    app.run(debug=False)  # debug=False prevents Werkzeug console RCE vulnerability