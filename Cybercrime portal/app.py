import os

# ================================================================
#  LOAD .env FIRST — before anything else!
# ================================================================
try:
    from dotenv import load_dotenv
    load_dotenv()
    print("[Startup] .env file loaded!")
except ImportError:
    print("[Startup] python-dotenv not found. Run: pip install python-dotenv")

# ================================================================
#  STANDARD IMPORTS
# ================================================================
import json
import re
import sqlite3
import secrets
import traceback
import urllib.request
import urllib.error
from collections import Counter
from datetime import datetime, timedelta, timezone

# Timezone-aware UTC helper
def utcnow() -> datetime:
    return datetime.now(timezone.utc)

from flask import (
    Flask, request, redirect, session,
    send_from_directory, render_template,
    jsonify, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_mail import Mail, Message
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import Talisman

# ================================================================
#  GROQ AI SETUP
#  Key is loaded from .env file → GROQ_API_KEY=gsk_...
# ================================================================
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GROQ_MODEL   = "llama-3.3-70b-versatile"
GROQ_URL     = "https://api.groq.com/openai/v1/chat/completions"
AI_AVAILABLE = bool(GROQ_API_KEY and GROQ_API_KEY.startswith("gsk_"))

# ================================================================
#  SQL INJECTION PROTECTION
# ================================================================
SQL_INJECTION_PATTERNS = [
    r"\b(SELECT)\s+[\w\*\(]",
    r"\b(INSERT)\s+INTO\b",
    r"\b(UPDATE)\s+\w+\s+SET\b",
    r"\b(DELETE)\s+FROM\b",
    r"\b(DROP|TRUNCATE|ALTER|CREATE)\s+(TABLE|DATABASE|INDEX|VIEW|PROCEDURE)\b",
    r"\b(EXEC|EXECUTE)\s*\(",
    r"\bUNION\s+(ALL\s+)?SELECT\b",
    r"(--|#\s|/\*|\*/)",
    r"['\"];?\s*(--|#)",
    r"\bxp_\w+",
    r"\bINFORMATION_SCHEMA\b",
    r"\bSYSOBJECTS\b|\bSYSCOLUMNS\b",
    r"\bCHAR\s*\(\s*\d+\s*\)",
    r"\bWAITFOR\s+DELAY\b",
    r"\bSLEEP\s*\(\s*\d+\s*\)",
    r"\bBENCHMARK\s*\(",
    r"\bLOAD_FILE\s*\(|\bINTO\s+OUTFILE\b",
]

COMPILED_SQL_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in SQL_INJECTION_PATTERNS
]

def is_sql_injection(value: str) -> bool:
    if not isinstance(value, str):
        return False
    for pattern in COMPILED_SQL_PATTERNS:
        if pattern.search(value):
            return True
    return False

def sanitize_input(value: str, max_length: int = 500) -> str:
    if not isinstance(value, str):
        return ""
    value = value.replace("\x00", "")
    value = value[:max_length]
    return value

def check_form_inputs(*values) -> bool:
    return any(is_sql_injection(v) for v in values if isinstance(v, str))

def log_sql_attempt(endpoint: str, offending_value: str):
    print(
        f"[SECURITY] SQL injection attempt blocked | "
        f"endpoint={endpoint} | "
        f"ip={request.remote_addr} | "
        f"value_snippet={offending_value[:80]!r}"
    )

# ================================================================
#  PASSWORD POLICY
# ================================================================
def is_strong_password(password: str) -> tuple:
    """
    Enforces minimum password policy.
    Returns (True, "") if valid, or (False, reason) if not.
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password):
        return False, "Password must contain at least one special character."
    return True, ""

# ================================================================
#  FLASK APP SETUP
# ================================================================
app = Flask(__name__)

# Secret key from .env or generate random one
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))

# Session config
app.config["SESSION_PERMANENT"]             = False
app.permanent_session_lifetime              = timedelta(hours=2)

# Database
app.config["SQLALCHEMY_DATABASE_URI"]       = "sqlite:///database.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# File uploads
app.config["UPLOAD_FOLDER"]                 = "uploads"

# Email config — loaded from .env
app.config["MAIL_SERVER"]                   = "smtp.gmail.com"
app.config["MAIL_PORT"]                     = 465
app.config["MAIL_USERNAME"]                 = os.environ.get("MAIL_USERNAME", "")
app.config["MAIL_PASSWORD"]                 = os.environ.get("MAIL_PASSWORD", "")
app.config["MAIL_USE_SSL"]                  = True
app.config["MAIL_USE_TLS"]                  = False

# Create uploads folder if not exists
os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Initialize extensions
db   = SQLAlchemy(app)
mail = Mail(app)

# ================================================================
#  RATE LIMITER
# ================================================================
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)

# ================================================================
#  SECURITY HEADERS
# ================================================================
@app.after_request
def add_security_headers(response):
    response.headers["X-Frame-Options"]        = "SAMEORIGIN"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"]        = "strict-origin-when-cross-origin"
    response.headers["X-XSS-Protection"]       = "1; mode=block"
    return response

# ================================================================
#  BEFORE REQUEST HOOKS
# ================================================================
@app.before_request
def log_ip():
    """Logs every request IP to file"""
    ip = request.remote_addr
    try:
        with open("ip_logs.txt", "a") as f:
            f.write(
                f"{datetime.now()} | {ip} | "
                f"{request.method} {request.path}\n"
            )
    except Exception:
        pass


@app.before_request
def global_sql_injection_guard():
    """Blocks SQL injection attempts in all POST requests"""
    if request.method != "POST":
        return

    content_type = request.content_type or ""

    # Check form data
    if "application/x-www-form-urlencoded" in content_type or \
       "multipart/form-data" in content_type:
        SHORT_FIELDS = {
            "name", "email", "city", "category",
            "username", "investigator", "status"
        }
        suspicious = []
        for key, value in request.form.items():
            if key in SHORT_FIELDS and (
                is_sql_injection(value) or is_sql_injection(key)
            ):
                suspicious.append(f"POST[{key}]={value}")
        if suspicious:
            log_sql_attempt(request.path, suspicious[0])
            return """
                <h2 style='color:red;font-family:sans-serif;margin:40px'>
                ⛔ Invalid input detected. Request blocked for security reasons.
                </h2>
                <a href='javascript:history.back()'
                   style='font-family:sans-serif;margin:40px;display:block'>
                ← Go Back
                </a>
            """, 400

    # Check JSON data
    elif "application/json" in content_type:
        SHORT_JSON_KEYS = {"ip", "type", "hash", "filename"}
        try:
            body = request.get_json(silent=True) or {}
            suspicious = []
            for key, value in body.items():
                if key in SHORT_JSON_KEYS and isinstance(value, str) and (
                    is_sql_injection(value) or is_sql_injection(key)
                ):
                    suspicious.append(f"JSON[{key}]={value}")
            if suspicious:
                log_sql_attempt(request.path, suspicious[0])
                return jsonify({
                    "status":  "error",
                    "message": "Invalid input detected. Request blocked."
                }), 400
        except Exception:
            pass

# ================================================================
#  DATABASE MODELS
# ================================================================
class User(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    name     = db.Column(db.String(100))
    email    = db.Column(db.String(100), unique=True)
    password = db.Column(db.String(200))   # always hashed


class Complaint(db.Model):
    id           = db.Column(db.Integer, primary_key=True)
    name         = db.Column(db.String(100),  nullable=False)
    city         = db.Column(db.String(100),  nullable=True)
    category     = db.Column(db.String(100),  nullable=False)
    description  = db.Column(db.Text,         nullable=False)
    evidence     = db.Column(db.String(255),  nullable=True)
    investigator = db.Column(db.String(100),  default="Unassigned")
    status       = db.Column(db.String(50),   default="Under Review")
    created_at   = db.Column(db.DateTime,     default=utcnow)


class Admin(db.Model):
    id       = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100))
    password = db.Column(db.String(200))   # always hashed

# ================================================================
#  MIGRATIONS & DATABASE SEED
# ================================================================
def run_migrations():
    """Adds missing columns to existing database"""
    db_path = os.path.join("instance", "database.db")
    if not os.path.exists(db_path):
        return
    conn   = sqlite3.connect(db_path)
    cursor = conn.cursor()
    try:
        cursor.execute("PRAGMA table_info(complaint)")
        existing_cols = {row[1] for row in cursor.fetchall()}
    except Exception:
        conn.close()
        return
    migrations = [
        ("created_at",   "ALTER TABLE complaint ADD COLUMN created_at DATETIME"),
        ("city",         "ALTER TABLE complaint ADD COLUMN city VARCHAR(100)"),
        ("investigator", "ALTER TABLE complaint ADD COLUMN investigator VARCHAR(100) DEFAULT 'Unassigned'"),
        ("status",       "ALTER TABLE complaint ADD COLUMN status VARCHAR(50) DEFAULT 'Under Review'"),
        ("evidence",     "ALTER TABLE complaint ADD COLUMN evidence VARCHAR(255)"),
    ]
    for col_name, sql in migrations:
        if col_name not in existing_cols:
            try:
                cursor.execute(sql)
                print(f"[Migration] Added column: {col_name}")
            except Exception as e:
                print(f"[Migration] Skipped '{col_name}': {e}")
    conn.commit()
    conn.close()


def backfill_created_at():
    """Sets created_at for old records that don't have it"""
    try:
        db_path = os.path.join("instance", "database.db")
        if not os.path.exists(db_path):
            return
        conn    = sqlite3.connect(db_path)
        cursor  = conn.cursor()
        now     = utcnow().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute(
            "UPDATE complaint SET created_at = ? WHERE created_at IS NULL",
            (now,)
        )
        updated = cursor.rowcount
        conn.commit()
        conn.close()
        if updated:
            print(f"[Backfill] Set created_at for {updated} record(s).")
    except Exception as e:
        print(f"[Backfill] Error: {e}")


# Run on startup
with app.app_context():
    db.create_all()
    run_migrations()
    backfill_created_at()

    # Create default admin if not exists
    if not Admin.query.filter_by(username="admin").first():
        db.session.add(Admin(
            username="admin",
            password=generate_password_hash("Vansh@#123")
        ))
        db.session.commit()
        print("[Seed] Default admin created → username: admin / password: Vansh@#123")

# ================================================================
#  GROQ AI HELPER FUNCTIONS
# ================================================================
def extract_json_from_text(text: str) -> dict:
    """Extracts JSON from Groq response text"""
    text = re.sub(r"```(?:json)?\s*", "", text)
    text = re.sub(r"```", "", text)
    text = text.strip()
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        return json.loads(match.group())
    return json.loads(text)


def call_groq(prompt: str) -> tuple:
    """
    Calls Groq API with given prompt
    Returns (parsed_json, raw_text)
    """
    if not AI_AVAILABLE:
        raise RuntimeError(
            "Groq AI is not configured. "
            "Add GROQ_API_KEY=gsk_... to your .env file and restart."
        )

    payload = json.dumps({
        "model": GROQ_MODEL,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity AI assistant. "
                    "Always respond with valid JSON only. "
                    "No markdown, no explanation outside JSON."
                )
            },
            {"role": "user", "content": prompt}
        ],
        "temperature": 0.2,
        "max_tokens":  1024,
    }).encode("utf-8")

    req = urllib.request.Request(
        GROQ_URL,
        data=payload,
        headers={
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {GROQ_API_KEY}",
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0.0.0 Safari/537.36"
            ),
            "Accept":          "application/json",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            "Connection":      "keep-alive",
        },
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw_bytes = resp.read()
            content_encoding = resp.headers.get("Content-Encoding", "")
            if content_encoding == "gzip":
                import gzip
                raw_bytes = gzip.decompress(raw_bytes)
            elif content_encoding == "deflate":
                import zlib
                raw_bytes = zlib.decompress(raw_bytes)
            body = json.loads(raw_bytes.decode("utf-8"))

    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Groq API error {e.code}: {err_body}")

    try:
        raw_text = body["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as exc:
        raise RuntimeError(f"Unexpected Groq response: {body}") from exc

    try:
        return extract_json_from_text(raw_text), raw_text
    except (json.JSONDecodeError, ValueError):
        return None, raw_text


def ai_json_route(parsed, raw_text):
    """Returns AI response as JSON"""
    if parsed is not None:
        return jsonify({"status": "success", "data": parsed})
    return jsonify({"status": "success", "raw": raw_text})

# ================================================================
#  PUBLIC ROUTES
# ================================================================
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """User registration with password hashing"""
    error = success = None
    if request.method == "POST":
        name     = sanitize_input(request.form.get("name", ""), max_length=100)
        email    = sanitize_input(request.form.get("email", ""), max_length=100)
        password = request.form.get("password", "")

        if check_form_inputs(name, email):
            log_sql_attempt("/register", name + email)
            error = "Invalid characters detected in input."
        elif not name or not email or not password:
            error = "All fields are required."
        else:
            ok, reason = is_strong_password(password)
            if not ok:
                error = reason
            elif User.query.filter_by(email=email).first():
                error = "This email is already registered."
            else:
                db.session.add(User(
                    name=name,
                    email=email,
                    password=generate_password_hash(password)
                ))
                db.session.commit()
                success = "Account created! You can now log in."

    return render_template("register.html", error=error, success=success)


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    """User login with hashed password verification"""
    if request.method == "GET":
        session.clear()

    error = None
    if request.method == "POST":
        email    = sanitize_input(request.form.get("email", ""), max_length=100)
        password = request.form.get("password", "")

        if check_form_inputs(email):
            log_sql_attempt("/login", email)
            error = "Invalid characters detected in input."
        elif not email or not password:
            error = "Email and password are required."
        else:
            user = User.query.filter_by(email=email).first()
            if user and check_password_hash(user.password, password):
                session.clear()
                session.permanent    = False
                session["user_id"]   = user.id
                session["user_name"] = user.name
                return redirect("/complaint")
            error = "Invalid email or password."

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/complaint", methods=["GET", "POST"])
def complaint():
    """Submit a cybercrime complaint (requires login)"""
    if "user_id" not in session:
        return redirect("/login")

    error = success = None
    if request.method == "POST":
        name        = sanitize_input(request.form.get("name", ""),        max_length=100)
        city        = sanitize_input(request.form.get("city", ""),        max_length=100)
        category    = sanitize_input(request.form.get("category", ""),    max_length=100)
        description = sanitize_input(request.form.get("description", ""), max_length=5000)

        if check_form_inputs(name, city, category):
            log_sql_attempt("/complaint", f"{name} {city} {category}")
            error = "Invalid characters detected in input."
            return render_template("complaint.html", error=error, success=success)

        if not name or not category or not description:
            error = "Name, category and description are required."
            return render_template("complaint.html", error=error, success=success)

        # Handle file upload
        file     = request.files.get("evidence")
        filename = None
        if file and file.filename:
            filename = secure_filename(file.filename)
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

        # Save complaint to database
        db.session.add(Complaint(
            name=name,
            city=city,
            category=category,
            description=description,
            evidence=filename,
            investigator="Unassigned",
            status="Under Review",
            created_at=utcnow()
        ))
        db.session.commit()

        # Send email notification
        try:
            msg = Message(
                subject=f"New Cyber Crime Complaint — {category}",
                sender=app.config["MAIL_USERNAME"],
                recipients=[app.config["MAIL_USERNAME"]],
                body=(
                    f"Name     : {name}\n"
                    f"City     : {city}\n"
                    f"Category : {category}\n"
                    f"Date     : {utcnow().strftime('%d %b %Y %H:%M')} UTC\n\n"
                    f"Description:\n{description}"
                )
            )
            mail.send(msg)
        except Exception as e:
            print(f"[Mail] Could not send alert: {e}")

        success = "Complaint submitted successfully. We will review it shortly."

    return render_template("complaint.html", error=error, success=success)

# ================================================================
#  ADMIN AUTH
# ================================================================
@app.route("/admin-login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def admin_login():
    """Admin login with rate limiting"""
    if request.method == "GET":
        session.clear()

    error = None
    if request.method == "POST":
        username = sanitize_input(request.form.get("username", ""), max_length=100)
        password = request.form.get("password", "")

        if check_form_inputs(username):
            log_sql_attempt("/admin-login", username)
            error = "Invalid input detected."
        else:
            admin = Admin.query.filter_by(username=username).first()
            if admin and check_password_hash(admin.password, password):
                session.clear()
                session.permanent     = False
                session["admin"]      = admin.username
                session["login_time"] = utcnow().isoformat()
                return redirect("/admin-dashboard")
            error = "Invalid username or password."

    return render_template("admin_login.html", error=error)


@app.route("/admin-logout")
def admin_logout():
    session.clear()
    return redirect("/admin-login")

# ================================================================
#  ADMIN DASHBOARD
# ================================================================
@app.route("/admin-dashboard")
def admin_dashboard():
    """Main admin dashboard with statistics"""
    if "admin" not in session:
        return redirect("/admin-login")

    all_complaints = Complaint.query.order_by(Complaint.id.desc()).all()
    total          = len(all_complaints)
    under_review   = sum(1 for c in all_complaints if c.status == "Under Review")
    investigating  = sum(1 for c in all_complaints if c.status == "Investigating")
    resolved       = sum(1 for c in all_complaints if c.status == "Resolved")

    # City with most complaints
    cities         = [c.city for c in all_complaints if c.city and c.city.strip()]
    predicted_city = Counter(cities).most_common(1)[0][0] if cities else "—"

    # Category breakdown
    category_counts = dict(Counter(c.category for c in all_complaints))

    # Monthly stats (last 6 months)
    months         = ["Jan","Feb","Mar","Apr","May","Jun",
                      "Jul","Aug","Sep","Oct","Nov","Dec"]
    monthly_counts = {m: 0 for m in months}
    for c in all_complaints:
        if c.created_at:
            m = c.created_at.strftime("%b")
            if m in monthly_counts:
                monthly_counts[m] += 1

    current_month_idx  = utcnow().month - 1
    last_6             = months[max(0, current_month_idx - 5): current_month_idx + 1]
    monthly_counts_6   = {m: monthly_counts[m] for m in last_6}

    # Complaints as JSON for frontend
    complaints_json = []
    for c in all_complaints:
        complaints_json.append({
            "id":           c.id,
            "name":         c.name or "",
            "city":         c.city or "",
            "category":     c.category or "",
            "description":  c.description or "",
            "evidence":     c.evidence or "",
            "investigator": c.investigator or "Unassigned",
            "status":       c.status or "Under Review",
            "created_at":   c.created_at.strftime("%d %b %Y") if c.created_at else "",
        })

    return render_template(
        "admin_dashboard.html",
        complaints=all_complaints,
        complaints_json=complaints_json,
        total=total,
        under_review=under_review,
        investigating=investigating,
        resolved=resolved,
        predicted_city=predicted_city,
        category_counts=category_counts,
        monthly_counts=monthly_counts_6,
        claude_available=AI_AVAILABLE,
    )

# ================================================================
#  ADMIN COMPLAINT MANAGEMENT
# ================================================================
@app.route("/assign-investigator/<int:id>", methods=["POST"])
def assign_investigator(id):
    """Assign investigator to a complaint"""
    if "admin" not in session:
        return redirect("/admin-login")

    investigator = sanitize_input(
        request.form.get("investigator", "Unassigned"),
        max_length=100
    )

    if check_form_inputs(investigator):
        log_sql_attempt("/assign-investigator", investigator)
        return redirect("/admin-dashboard")

    obj = db.session.get(Complaint, id)
    if obj:
        obj.investigator = investigator
        db.session.commit()
    return redirect("/admin-dashboard")


# Status cycle: clicking cycles through these statuses
STATUS_CYCLE = {
    "Under Review":  "Investigating",
    "Investigating": "Resolved",
    "Resolved":      "Pending",
    "Pending":       "Under Review",
}

STATUS_NORMALIZE = {
    "under-review":  "Under Review",
    "investigating": "Investigating",
    "resolved":      "Resolved",
    "pending":       "Pending",
    "Under Review":  "Under Review",
    "Investigating": "Investigating",
    "Resolved":      "Resolved",
    "Pending":       "Pending",
}


@app.route("/update-status/<int:id>/<path:status>")
def update_status(id, status):
    """Update complaint status"""
    if "admin" not in session:
        return redirect("/admin-login")

    current = STATUS_NORMALIZE.get(status)
    if not current:
        return redirect("/admin-dashboard")

    obj = db.session.get(Complaint, id)
    if obj:
        obj.status = STATUS_CYCLE.get(current, "Under Review")
        db.session.commit()
    return redirect("/admin-dashboard")


@app.route("/delete-complaint/<int:id>")
def delete_complaint(id):
    """Delete a complaint"""
    if "admin" not in session:
        return redirect("/admin-login")
    obj = db.session.get(Complaint, id)
    if obj:
        db.session.delete(obj)
        db.session.commit()
    return redirect("/admin-dashboard")


@app.route("/send_alert")
def send_alert():
    """Send manual security alert email"""
    if "admin" not in session:
        return redirect("/admin-login")
    try:
        msg = Message(
            subject="Cyber Crime Alert",
            sender=app.config["MAIL_USERNAME"],
            recipients=[app.config["MAIL_USERNAME"]],
            body="Suspicious cyber activity detected."
        )
        mail.send(msg)
        return "Alert Sent"
    except Exception as e:
        return f"Failed to send alert: {e}", 500


@app.route("/uploads/<filename>")
def uploaded_file(filename):
    """Serve uploaded evidence files"""
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

# ================================================================
#  AI API ROUTES — Powered by Groq
# ================================================================
def _require_admin():
    """Helper: returns error if not logged in as admin"""
    if "admin" not in session:
        return jsonify({"status": "error", "message": "Unauthorized"}), 401
    return None


@app.route("/api/analyze-threat", methods=["POST"])
def analyze_threat():
    """
    AI Threat Detection
    Analyzes suspicious content (emails, URLs, logs)
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    data        = request.get_json(silent=True) or {}
    content     = sanitize_input(data.get("content", ""), max_length=5000)
    threat_type = sanitize_input(data.get("type", "general"), max_length=50)

    if not content:
        return jsonify({"status": "error", "message": "No content provided"}), 400

    prompt = f"""Analyze the following {threat_type} content for cybersecurity threats.
Respond ONLY with a valid JSON object — no markdown, no extra text.

{{
  "verdict": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "SAFE",
  "threat_type": "<short threat type>",
  "confidence": <integer 0-100>,
  "summary": "<2-3 sentence explanation>",
  "recommended_action": "<one clear action>",
  "mitre_tactic": "<MITRE ATT&CK tactic or empty string>",
  "indicators": [
    {{"label": "<name>", "value": "<value>", "risk": "critical"|"high"|"medium"|"low"}}
  ]
}}

Provide 3-5 indicators.

Content:
{content}
"""
    try:
        parsed, raw = call_groq(prompt)
        return ai_json_route(parsed, raw)
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 503
    except Exception as e:
        traceback.print_exc()
        return jsonify({"status": "error", "message": f"AI analysis failed: {str(e)}"}), 500


@app.route("/api/analyze-malware", methods=["POST"])
def analyze_malware():
    """
    AI Malware Analysis
    Analyzes file hashes, filenames, or code snippets
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    data      = request.get_json(silent=True) or {}
    file_hash = sanitize_input(data.get("hash", ""),     max_length=200)
    filename  = sanitize_input(data.get("filename", ""), max_length=255)
    code      = sanitize_input(data.get("code", ""),     max_length=5000)
    mtype     = sanitize_input(data.get("type", "auto"), max_length=50)

    if not file_hash and not filename and not code:
        return jsonify({
            "status": "error",
            "message": "Provide a hash, filename, or code snippet"
        }), 400

    parts = []
    if file_hash: parts.append(f"File Hash: {file_hash}")
    if filename:  parts.append(f"File Name: {filename}")
    if mtype and mtype != "auto": parts.append(f"Suspected Type: {mtype}")
    if code:      parts.append(f"Code/Behavior:\n{code}")
    context = "\n".join(parts)

    prompt = f"""Analyze the following sample for malware.
Respond ONLY with a valid JSON object — no markdown, no extra text.

{{
  "verdict": "MALICIOUS" | "SUSPICIOUS" | "POTENTIALLY_UNWANTED" | "CLEAN" | "UNKNOWN",
  "malware_family": "<family name or Unknown>",
  "classification": "<Ransomware / Trojan / Spyware / Rootkit / Cryptominer / Clean / etc>",
  "confidence": <integer 0-100>,
  "summary": "<2-3 sentence analysis>",
  "capabilities": ["<cap1>", "<cap2>"],
  "iocs": ["<ioc1>", "<ioc2>"],
  "remediation": "<recommended remediation>",
  "indicators": [
    {{"label": "<name>", "value": "<value>", "risk": "critical"|"high"|"medium"|"low"}}
  ]
}}

Provide 3-5 indicators, 2-4 capabilities.

Sample:
{context}
"""
    try:
        parsed, raw = call_groq(prompt)
        return ai_json_route(parsed, raw)
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 503
    except Exception as e:
        traceback.print_exc()
        return jsonify({"status": "error", "message": f"AI analysis failed: {str(e)}"}), 500


@app.route("/api/analyze-ip", methods=["POST"])
def analyze_ip():
    """
    AI IP Reputation Analysis
    Checks IP for threat categories, risk score, abuse history
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    data = request.get_json(silent=True) or {}
    ip   = sanitize_input(data.get("ip", ""), max_length=50)

    if not ip:
        return jsonify({"status": "error", "message": "No IP address provided"}), 400

    if not re.match(r"^[\d\.a-fA-F:]+$", ip):
        return jsonify({"status": "error", "message": "Invalid IP address format"}), 400

    prompt = f"""Analyze the reputation of IP address {ip}.
Respond ONLY with a valid JSON object — no markdown, no extra text.

{{
  "verdict": "MALICIOUS" | "SUSPICIOUS" | "NEUTRAL" | "TRUSTED",
  "risk_score": <integer 0-100>,
  "ip_type": "<Tor Exit Node / VPN / Data Center / Residential ISP / CDN / Government / etc>",
  "country": "<country name or Unknown>",
  "isp": "<ISP name or Unknown>",
  "summary": "<2-3 sentence reputation analysis>",
  "threat_categories": ["<category1>", "<category2>"],
  "abuse_history": "<brief abuse history or empty string>",
  "recommendation": "<one clear recommended action>",
  "indicators": [
    {{"label": "<name>", "value": "<value>", "risk": "critical"|"high"|"medium"|"low"}}
  ]
}}

Provide 3-5 indicators.

IP: {ip}
"""
    try:
        parsed, raw = call_groq(prompt)
        return ai_json_route(parsed, raw)
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 503
    except Exception as e:
        traceback.print_exc()
        return jsonify({"status": "error", "message": f"AI analysis failed: {str(e)}"}), 500


@app.route("/api/ai-status")
def ai_status():
    """Returns current AI configuration status"""
    return jsonify({
        "configured": AI_AVAILABLE,
        "provider":   f"Groq ({GROQ_MODEL})"
    })


@app.route("/api/debug-key")
def debug_key():
    """Debug endpoint to check if API key is loaded"""
    return jsonify({
        "ai_available": AI_AVAILABLE,
        "key_set":      bool(GROQ_API_KEY and GROQ_API_KEY.startswith("gsk_")),
        "provider":     f"Groq ({GROQ_MODEL})"
    })


@app.route("/api/analyze-evidence", methods=["POST"])
def analyze_evidence():
    """
    AI Evidence Analysis
    Analyzes uploaded screenshots, images, text files
    Extracts suspicious URLs, emails, patterns
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    data        = request.get_json(silent=True) or {}
    evidence    = sanitize_input(data.get("text", ""),     max_length=5000)
    file_type   = sanitize_input(data.get("file_type", "text"), max_length=50)
    context     = sanitize_input(data.get("context", ""), max_length=500)

    if not evidence:
        return jsonify({
            "status" : "error",
            "message": "No evidence content provided"
        }), 400

    prompt = f"""You are a digital forensics expert.
Analyze this {file_type} evidence from a cybercrime case.
Context: {context if context else "General cybercrime investigation"}

Respond ONLY with valid JSON — no markdown, no extra text.

{{
  "evidence_type"     : "<Email / Screenshot / Log / Document / Chat / URL / Code>",
  "verdict"           : "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "CLEAN",
  "confidence"        : <integer 0-100>,
  "summary"           : "<2-3 sentence analysis>",
  "extracted_urls"    : ["<url1>", "<url2>"],
  "extracted_emails"  : ["<email1>", "<email2>"],
  "extracted_phones"  : ["<phone1>"],
  "extracted_ips"     : ["<ip1>", "<ip2>"],
  "suspicious_patterns": ["<pattern1>", "<pattern2>"],
  "social_engineering": true | false,
  "recommended_action": "<one clear action>",
  "crime_category"    : "<Phishing / Fraud / Harassment / Identity Theft / Malware / Other>",
  "indicators": [
    {{"label": "<name>", "value": "<value>", "risk": "critical"|"high"|"medium"|"low"}}
  ]
}}

Evidence Content:
{evidence}
"""
    try:
        parsed, raw = call_groq(prompt)
        return ai_json_route(parsed, raw)
    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 503
    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "status" : "error",
            "message": f"Evidence analysis failed: {str(e)}"
        }), 500


# ================================================================
#  CHATBOT — Multi-language support
# ================================================================

# Store chat history per session
chat_histories = {}

# Languages supported by the chatbot
ALLOWED_LANGUAGES = {
    "English", "Hindi", "Tamil", "Telugu", "Bengali",
    "Marathi", "Gujarati", "Kannada", "Malayalam", "Punjabi"
}

# Fallback welcome messages (used when Groq AI is unavailable)
FALLBACK_MESSAGES = {
    "English": "Hello! I'm the cybercrime assistance bot. If you've been a victim of cybercrime, please register your complaint using the button above. For urgent help, call 1930 (Cyber Crime Helpline).",
    "Hindi": "नमस्ते! मैं साइबर क्राइम सहायता बॉट हूं। यदि आप साइबर क्राइम के शिकार हुए हैं, तो ऊपर दिए गए बटन का उपयोग करके अपनी शिकायत दर्ज करें। तत्काल सहायता के लिए 1930 पर कॉल करें।",
    "Tamil": "வணக்கம்! நான் சைபர் கிரைம் உதவி பாட். நீங்கள் சைபர் கிரைமுக்கு பாதிக்கப்பட்டிருந்தால், மேலே உள்ள பொத்தானைப் பயன்படுத்தி உங்கள் புகாரைப் பதிவு செய்யவும். அவசர உதவிக்கு 1930ஐ அழைக்கவும்.",
    "Telugu": "నమస్కారం! నేను సైబర్ క్రైమ్ సహాయ బాట్. మీరు సైబర్ క్రైమ్ బాధితులైతే, పైన ఉన్న బటన్ ఉపయోగించి మీ ఫిర్యాదు నమోదు చేయండి. తక్షణ సహాయం కోసం 1930కి కాల్ చేయండి.",
    "Bengali": "নমস্কার! আমি সাইবার ক্রাইম সহায়তা বট। আপনি যদি সাইবার ক্রাইমের শিকার হন, উপরের বাটন ব্যবহার করে আপনার অভিযোগ নিবন্ধন করুন। জরুরি সাহায্যের জন্য 1930 নম্বরে কল করুন।",
    "Marathi": "नमस्कार! मी सायबर क्राइम सहाय्यता बॉट आहे. जर तुम्ही सायबर क्राइमचे बळी असाल, तर वरील बटण वापरून तुमची तक्रार नोंदवा. त्वरित मदतीसाठी 1930 वर कॉल करा.",
    "Gujarati": "નમસ્તે! હું સાયબર ક્રાઇમ સહાય બોટ છું. જો તમે સાયબર ક્રાઇમનો ભોગ બન્યા હોવ, તો ઉપરના બટનનો ઉપયોગ કરીને તમારી ફરિયાદ નોંધાવો. તાત્કાલિક મદદ માટે 1930 પર કૉલ કરો.",
    "Kannada": "ನಮಸ್ಕಾರ! ನಾನು ಸೈಬರ್ ಕ್ರೈಮ್ ಸಹಾಯ ಬಾಟ್. ನೀವು ಸೈಬರ್ ಕ್ರೈಮ್‌ಗೆ ಬಲಿಯಾಗಿದ್ದರೆ, ಮೇಲಿನ ಬಟನ್ ಬಳಸಿ ನಿಮ್ಮ ದೂರು ನೋಂದಾಯಿಸಿ. ತುರ್ತು ಸಹಾಯಕ್ಕಾಗಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
    "Malayalam": "നമസ്കാരം! ഞാൻ സൈബർ ക്രൈം സഹായ ബോട്ടാണ്. നിങ്ങൾ സൈബർ ക്രൈമിന് ഇരയായിട്ടുണ്ടെങ്കിൽ, മുകളിലുള്ള ബട്ടൺ ഉപയോഗിച്ച് നിങ്ങളുടെ പരാതി രജിസ്റ്റർ ചെയ്യുക. അടിയന്തിര സഹായത്തിന് 1930 എന്ന നമ്പറിൽ വിളിക്കുക.",
    "Punjabi": "ਸਤ ਸ੍ਰੀ ਅਕਾਲ! ਮੈਂ ਸਾਈਬਰ ਕ੍ਰਾਈਮ ਸਹਾਇਤਾ ਬੋਟ ਹਾਂ। ਜੇ ਤੁਸੀਂ ਸਾਈਬਰ ਕ੍ਰਾਈਮ ਦੇ ਪੀੜਤ ਹੋ, ਤਾਂ ਉਪਰ ਦਿੱਤੇ ਬਟਨ ਦੀ ਵਰਤੋਂ ਕਰਕੇ ਆਪਣੀ ਸ਼ਿਕਾਇਤ ਦਰਜ ਕਰੋ। ਤੁਰੰਤ ਮਦਦ ਲਈ 1930 'ਤੇ ਕਾਲ ਕਰੋ।",
}

# Fallback quick tips (used when Groq AI is unavailable)
FALLBACK_TIPS = {
    "English": ["Call 1930 for urgent help", "Don't share OTP with anyone", "File complaint at cybercrime.gov.in"],
    "Hindi": ["तत्काल सहायता के लिए 1930 पर कॉल करें", "किसी के साथ OTP साझा न करें", "cybercrime.gov.in पर शिकायत दर्ज करें"],
    "Tamil": ["அவசர உதவிக்கு 1930ஐ அழைக்கவும்", "OTP ஐ யாரிடமும் பகிர வேண்டாம்", "cybercrime.gov.in இல் புகார் பதிவு செய்யவும்"],
    "Telugu": ["తక్షణ సహాయం కోసం 1930కి కాల్ చేయండి", "OTPని ఎవరితోనూ షేర్ చేయవద్దు", "cybercrime.gov.in లో ఫిర్యాదు చేయండి"],
    "Bengali": ["জরুরি সাহায্যের জন্য 1930 নম্বরে কল করুন", "কারো সাথে OTP শেয়ার করবেন না", "cybercrime.gov.in এ অভিযোগ করুন"],
    "Marathi": ["त्वरित मदतीसाठी 1930 वर कॉल करा", "कोणाशीही OTP शेअर करू नका", "cybercrime.gov.in वर तक्रार करा"],
    "Gujarati": ["તાત્કાલિક મદદ માટે 1930 પર કૉલ કરો", "કોઈની સાથે OTP શેર ન કરો", "cybercrime.gov.in પર ફરિયાદ કરો"],
    "Kannada": ["ತುರ್ತು ಸಹಾಯಕ್ಕಾಗಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ", "OTP ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ", "cybercrime.gov.in ನಲ್ಲಿ ದೂರು ಸಲ್ಲಿಸಿ"],
    "Malayalam": ["അടിയന്തിര സഹായത്തിന് 1930 വിളിക്കുക", "OTP ആരുമായും പങ്കിടരുത്", "cybercrime.gov.in ൽ പരാതി നൽകുക"],
    "Punjabi": ["ਤੁਰੰਤ ਮਦਦ ਲਈ 1930 'ਤੇ ਕਾਲ ਕਰੋ", "ਕਿਸੇ ਨਾਲ OTP ਸਾਂਝਾ ਨਾ ਕਰੋ", "cybercrime.gov.in 'ਤੇ ਸ਼ਿਕਾਇਤ ਦਰਜ ਕਰੋ"],
}


@app.route("/api/chatbot", methods=["POST"])
def chatbot():
    """
    AI Chatbot for public users
    Helps victims understand cybercrime
    and guides them to file complaints.
    Supports multiple Indian languages via the "language" field.
    """
    data       = request.get_json(silent=True) or {}
    user_msg   = sanitize_input(
        data.get("message", ""), max_length=1000
    )
    language   = sanitize_input(data.get("language", "English"), max_length=30)
    session_id = request.remote_addr  # Use IP as session ID

    if not user_msg:
        return jsonify({
            "status" : "error",
            "message": "No message provided"
        }), 400

    # Validate language, default to English if unknown
    if language not in ALLOWED_LANGUAGES:
        language = "English"

    # Get or create chat history
    if session_id not in chat_histories:
        chat_histories[session_id] = []

    history = chat_histories[session_id]

    # Keep only last 10 messages
    if len(history) > 10:
        history = history[-10:]

    # Build conversation context
    history.append({
        "role"   : "user",
        "content": user_msg
    })

    prompt = f"""You are a helpful cybercrime assistance chatbot for India.
Your job is to:
1. Help victims understand what type of cybercrime happened to them
2. Guide them to file a complaint on this portal
3. Give basic safety advice
4. Be empathetic and supportive

Rules:
- Respond ENTIRELY in {language} language (including the "message" and "quick_tips" fields). The "crime_type" and "urgency" values must remain in English for system processing.
- Always respond in simple, clear language
- If they describe a crime, identify the crime type
- Guide them to click "Register Complaint" button
- For emergencies, mention cybercrime helpline: 1930
- Keep responses short (2-4 sentences max)
- Do NOT give legal advice
- Do NOT ask for personal details

Respond ONLY with JSON:
{{
  "message"     : "<your response to user, written in {language}>",
  "crime_type"  : "<identified crime type or null, in English>",
  "should_file" : true | false,
  "urgency"     : "high" | "medium" | "low",
  "quick_tips"  : ["<tip1 in {language}>", "<tip2 in {language}>"]
}}

User said: {user_msg}
"""
    try:
        parsed, raw = call_groq(prompt)

        if parsed:
            history.append({
                "role"   : "assistant",
                "content": parsed.get("message", "")
            })
            chat_histories[session_id] = history
            return jsonify({
                "status": "success",
                "data"  : parsed
            })
        else:
            return jsonify({
                "status": "success",
                "data"  : {
                    "message"    : "I'm here to help. Please describe what happened.",
                    "crime_type" : None,
                    "should_file": False,
                    "urgency"    : "low",
                    "quick_tips" : []
                }
            })
    except RuntimeError as e:
        # Fallback response when AI not available (multi-language)
        return jsonify({
            "status": "success",
            "data"  : {
                "message"    : FALLBACK_MESSAGES.get(language, FALLBACK_MESSAGES["English"]),
                "crime_type" : None,
                "should_file": True,
                "urgency"    : "medium",
                "quick_tips" : FALLBACK_TIPS.get(language, FALLBACK_TIPS["English"])
            }
        })
    except Exception as e:
        return jsonify({
            "status" : "error",
            "message": str(e)
        }), 500


@app.route("/api/chatbot/clear", methods=["POST"])
def clear_chat():
    """Clears chat history for current user"""
    session_id = request.remote_addr
    if session_id in chat_histories:
        del chat_histories[session_id]
    return jsonify({"status": "success"})


@app.route("/api/osint-lookup", methods=["POST"])
def osint_lookup():
    """
    OSINT Investigation Tool
    Analyzes IPs, domains, emails, phone numbers
    Uses free public APIs + Groq AI analysis
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    data        = request.get_json(silent=True) or {}
    target      = sanitize_input(data.get("target", ""), max_length=200)
    target_type = sanitize_input(data.get("type", "auto"), max_length=20)

    if not target:
        return jsonify({
            "status" : "error",
            "message": "No target provided"
        }), 400

    results = {"target": target, "type": target_type, "data": {}}

    # Auto-detect type
    if target_type == "auto":
        if re.match(r"^[\d\.]+$", target):
            target_type = "ip"
        elif re.match(r"^[^@]+@[^@]+\.[^@]+$", target):
            target_type = "email"
        elif re.match(r"^[\d\+\-\(\) ]+$", target):
            target_type = "phone"
        else:
            target_type = "domain"

    results["type"] = target_type

    # IP Lookup — using free ip-api.com
    if target_type == "ip":
        try:
            url = f"http://ip-api.com/json/{target}?fields=status,country,countryCode,region,regionName,city,isp,org,as,proxy,hosting,mobile,query"
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=5) as resp:
                ip_data = json.loads(resp.read().decode())
            if ip_data.get("status") == "success":
                results["data"]["geolocation"] = {
                    "country" : ip_data.get("country"),
                    "city"    : ip_data.get("city"),
                    "region"  : ip_data.get("regionName"),
                    "isp"     : ip_data.get("isp"),
                    "org"     : ip_data.get("org"),
                    "proxy"   : ip_data.get("proxy", False),
                    "hosting" : ip_data.get("hosting", False),
                    "mobile"  : ip_data.get("mobile", False),
                }
        except Exception as e:
            results["data"]["geolocation_error"] = str(e)

    # Domain WHOIS — using free whois.freeaiapi.com
    if target_type == "domain":
        try:
            domain = target.replace("http://", "").replace("https://", "").split("/")[0]
            results["data"]["domain"] = domain
        except Exception as e:
            results["data"]["domain_error"] = str(e)

    # AI OSINT Analysis using Groq
    prompt = f"""You are a cybercrime OSINT analyst in India.
Analyze this target for a cybercrime investigation.

Target: {target}
Type: {target_type}
Known data: {json.dumps(results.get('data', {}), indent=2)}

Respond ONLY with valid JSON:
{{
  "threat_level"      : "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN",
  "risk_score"        : <integer 0-100>,
  "summary"           : "<2-3 sentence OSINT analysis>",
  "known_threats"     : ["<threat1>", "<threat2>"],
  "associated_crimes" : ["<crime type>"],
  "recommended_actions": ["<action1>", "<action2>"],
  "investigation_tips" : ["<tip1>", "<tip2>"],
  "related_indicators" : [
    {{"type": "<type>", "value": "<value>", "confidence": <0-100>}}
  ],
  "dark_web_mentions" : "<assessment or N/A>",
  "report_to"         : "<which authority to report to>"
}}
"""
    try:
        parsed, raw = call_groq(prompt)
        if parsed:
            results["ai_analysis"] = parsed
    except Exception as e:
        results["ai_analysis"] = {
            "threat_level": "UNKNOWN",
            "summary"     : f"AI analysis unavailable: {str(e)}"
        }

    # Check if target appears in previous complaints
    try:
        related_complaints = []
        all_c = Complaint.query.all()
        for c in all_c:
            if target.lower() in (c.description or "").lower():
                related_complaints.append({
                    "id"      : c.id,
                    "category": c.category,
                    "date"    : c.created_at.strftime("%d %b %Y") if c.created_at else "",
                    "status"  : c.status
                })
        results["related_complaints"] = related_complaints[:5]
    except Exception:
        results["related_complaints"] = []

    return jsonify({"status": "success", "data": results})


@app.route("/api/predictive-analytics", methods=["GET"])
def predictive_analytics():
    """
    AI Predictive Analytics
    Analyzes complaint patterns and predicts future trends
    """
    auth_err = _require_admin()
    if auth_err:
        return auth_err

    try:
        # Gather data from database
        all_complaints = Complaint.query.all()

        # Category counts
        category_counts = dict(
            Counter(c.category for c in all_complaints)
        )

        # City counts
        city_counts = dict(
            Counter(c.city for c in all_complaints
                    if c.city and c.city.strip())
        )

        # Monthly trend
        monthly = {}
        for c in all_complaints:
            if c.created_at:
                key = c.created_at.strftime("%Y-%m")
                monthly[key] = monthly.get(key, 0) + 1

        # Status breakdown
        status_counts = dict(
            Counter(c.status for c in all_complaints)
        )

        # Top investigators
        investigator_counts = dict(
            Counter(c.investigator for c in all_complaints
                    if c.investigator != "Unassigned")
        )

        stats = {
            "total_complaints"   : len(all_complaints),
            "category_counts"    : category_counts,
            "city_counts"        : dict(
                sorted(city_counts.items(),
                       key=lambda x: x[1], reverse=True)[:10]
            ),
            "monthly_trend"      : dict(sorted(monthly.items())[-6:]),
            "status_counts"      : status_counts,
            "investigator_counts": investigator_counts
        }

        # AI Prediction using Groq
        prompt = f"""You are a cybercrime analyst for India.
Analyze this complaint data and provide predictions.

Data: {json.dumps(stats, indent=2)}

Respond ONLY with valid JSON:
{{
  "trend_summary"       : "<2-3 sentence overall trend analysis>",
  "predicted_next_month": <predicted complaint count as integer>,
  "fastest_growing"     : "<fastest growing crime category>",
  "hotspot_city"        : "<city with most complaints>",
  "risk_forecast"       : "INCREASING" | "STABLE" | "DECREASING",
  "seasonal_pattern"    : "<any seasonal pattern observed>",
  "recommendations"     : [
    "<recommendation for law enforcement 1>",
    "<recommendation 2>",
    "<recommendation 3>"
  ],
  "predictions": [
    {{
      "category"   : "<crime category>",
      "trend"      : "INCREASING" | "STABLE" | "DECREASING",
      "confidence" : <integer 0-100>,
      "reason"     : "<brief reason>"
    }}
  ],
  "alert_cities": ["<city1>", "<city2>"],
  "prevention_tips": ["<tip1>", "<tip2>", "<tip3>"]
}}
"""
        parsed, raw = call_groq(prompt)

        return jsonify({
            "status"    : "success",
            "stats"     : stats,
            "prediction": parsed or {
                "trend_summary"       : "Insufficient data for prediction",
                "predicted_next_month": 0,
                "risk_forecast"       : "STABLE",
                "recommendations"     : [],
                "predictions"         : [],
                "prevention_tips"     : []
            }
        })

    except RuntimeError as e:
        return jsonify({"status": "error", "message": str(e)}), 503
    except Exception as e:
        traceback.print_exc()
        return jsonify({
            "status" : "error",
            "message": f"Analytics failed: {str(e)}"
        }), 500

# ================================================================
#  RUN APPLICATION
# ================================================================
if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"

    print("=" * 50)
    print("🚔 Cybercrime Portal Starting...")
    print("=" * 50)
    print(f"[AI]    Groq available : {AI_AVAILABLE}")
    print(f"[Mail]  Username set   : {bool(app.config['MAIL_USERNAME'])}")
    print(f"[Debug] Debug mode     : {debug_mode}")

    if not AI_AVAILABLE:
        print()
        print("[!] Groq AI not configured!")
        print("[!] Get free key: https://console.groq.com/keys")
        print("[!] Add to .env : GROQ_API_KEY=gsk_...")

    print("=" * 50)

    app.run(debug=debug_mode)