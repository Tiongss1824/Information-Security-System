# CertGuard — Tamper-Evident Certificate Verification Portal (BTIS2073)

**CertGuard** is a secure, web-based digital certificate issuance and verification system built with Python and Flask. It prevents certificate forgery and unauthorized database tampering by signing every issued certificate with a cryptographic **HMAC-SHA256** fingerprint.

---

## 🎯 What Does This Project Do?

Instead of relying on easily forged PDFs or static images, CertGuard provides a centralized portal where:
1. **Event Organizers** can issue digitally signed certificates to students, revoke invalid certificates, and monitor a live security audit trail.
2. **Students** can log in to view and copy the unique verification codes for their earned certificates.
3. **Anyone (Employers / Public)** can verify a certificate's authenticity in real time without needing an account. If someone alters a student's name or event directly inside the SQLite database (`certguard.db`), CertGuard detects the signature mismatch and flags the certificate as **`TAMPERED`**.

---

## 👥 User Roles & Features

| Role | Access Level | Key Capabilities |
| :--- | :--- | :--- |
| **Public Visitor** | Open (`/`) | Enter a Certificate ID (e.g., `CERT-2026-2612BE`) to verify if it is `VALID`, `REVOKED`, `NOT_FOUND`, or `TAMPERED`. |
| **Student** | Login Required (`/student`) | View a personal list of certificates tied strictly to their own Student ID. |
| **Organizer (Admin)** | Login + 2FA (`/dashboard`) | Issue new cryptographically signed certificates, revoke existing ones, and view the live security audit log. |

---

## 🛡️ Security Features Built-In (BTIS2073 Focus)

* **Tamper-Evident Cryptographic Signing (HMAC-SHA256):** Combines `cert_code`, `student_id`, `student_name`, `event_name`, and `issue_date` with a server-side secret key. Uses constant-time comparison (`hmac.compare_digest`) to prevent timing attacks.
* **Two-Factor Authentication (2FA):** Organizers must verify a time-based 6-digit OTP (`pyotp`) after entering their password. *(Note: During local demos, the OTP prints directly in your terminal so no email/SMS setup is required).*
* **Role-Based Access Control (RBAC):** Custom `@role_required` decorators prevent students from accessing `/dashboard` and block unauthenticated users.
* **Brute-Force & Enumeration Protection:** Rate limiting (`Flask-Limiter`) restricts login attempts (5/min) and public verification lookups (15/min).
* **Injection & CSRF Defense:** Parameterized SQLite queries prevent SQL Injection, custom session tokens validate all `POST` forms against CSRF, and passwords are hashed with `bcrypt`.
* **Security Audit Logging:** Records all logins, failed attempts, 2FA events, certificate issuances, revocations, and tamper alerts with timestamps and IP addresses.

---

## 🚀 Setup & Run

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Run the application:**
   ```bash
   python app.py
   ```
   *(On first run, `certguard.db` is automatically created and seeded with demo accounts).*
3. **Open in browser:**
   Navigate to `http://127.0.0.1:5000`

---

## 🔑 Demo Credentials

* **Organizer (Admin):**
  * **Username:** `admin`
  * **Password:** `Admin@1234`
  * **2FA Code:** Check your terminal/console output right after clicking Login to see `[2FA SECURITY CODE]`.
* **Student:**
  * **Username:** `B230001C`
  * **Password:** `Student@1234`

---

## 🧪 How to Demo the Tamper-Detection Feature

To show your teammates or lecturer how CertGuard catches database tampering:
1. Log in as `admin`, complete 2FA, and issue a certificate (or copy an existing valid code like `CERT-2026-2612BE`).
2. Verify it on the home page (`/`) — it will show as **`VALID`**.
3. Open `certguard.db` using a SQLite viewer (like *DB Browser for SQLite*) and manually edit the `student_name` or `event_name` in the `certificates` table, then save.
4. Search that same Certificate ID on the home page again — CertGuard will recalculate the HMAC signature, detect the mismatch, and display a **`TAMPERED`** security alert.

---

## 📁 Project Structure

```text
├── app.py              # Main Flask routes, database setup, and rate limiting
├── security.py         # HMAC signing/verification, RBAC decorators, CSRF, and audit logging
├── requirements.txt    # Python dependencies
├── certguard.db        # Auto-generated SQLite database
└── templates/          # HTML templates (verify, login, verify_2fa, dashboard, student)
```