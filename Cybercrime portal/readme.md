# 🛡️ Cybercrime Portal

A full-stack web application for reporting, tracking, and analyzing cybercrime complaints — built with Flask, SQLite, and Groq AI.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-3.x-black?logo=flask)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightblue?logo=sqlite)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📌 Features

- **Complaint Submission** — Citizens can register, log in, and file cybercrime complaints with evidence uploads
- **Admin Dashboard** — Full case management: assign investigators, update statuses, view analytics
- **AI-Powered Analysis** — Groq LLaMA 3.3 70B integration for threat analysis, malware detection, and IP reputation scoring
- **Security Hardened** — SQL injection protection, rate limiting, password hashing (Werkzeug), and security headers
- **Email Alerts** — Automatic Gmail notifications on new complaint submissions
- **Charts & Stats** — Monthly complaint trends, category breakdowns, city-level hotspot detection

### ✨ New AI-Powered Modules

- **🤖 Auto Complaint Classification** — Paste any complaint description and Groq AI automatically detects the crime category (phishing, fraud, ransomware, etc.) with confidence scores and extracted keywords. Includes a one-click **Bulk Classification** mode to auto-tag every unclassified complaint in the database.
- **🗺️ Live Crime Heatmap** — Real-time, city-wise incident density visualization with risk levels (Critical/High/Medium/Low), a 30-day incident sparkline, a Top 5 High-Risk Cities leaderboard, and a crime-type distribution chart by city.
- **🔗 Case Correlation Engine** — AI-driven detection of linked cases based on shared patterns — same city, suspect behavior, modus operandi, or crime type. Automatically groups related complaints into suspected gang/syndicate clusters (e.g. UPI fraud rings, phishing campaigns, job scam networks).
- **📋 Case Management System** — A Kanban-style pipeline (New/Pending → Under Review → Investigating → Resolved) for tracking every case at a glance, with live counts, priority flags, search/filter by category, investigator assignment, and CSV export.

---

## 🖥️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3, Flask |
| Database | SQLite via Flask-SQLAlchemy |
| Auth | Werkzeug password hashing (pbkdf2:sha256) |
| AI | Groq API — LLaMA 3.3 70B Versatile |
| Email | Flask-Mail + Gmail SMTP |
| Security | Flask-Limiter, Flask-Talisman, custom SQL injection guard |
| Frontend | HTML/CSS/JS (Jinja2 templates) |

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- A [Groq API key](https://console.groq.com/keys) (free)
- A Gmail account with an [App Password](https://myaccount.google.com/apppasswords)

### 1. Clone the repository

```bash
git clone https://github.com/saxenavansh1236-web/cybercrime-portal.git
cd cybercrime-portal
```

### 2. Create a virtual environment

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

```bash
cp .env.example .env
```

Open `.env` and fill in your values:

```env
SECRET_KEY=your_long_random_secret_key
GROQ_API_KEY=gsk_your_groq_key_here
MAIL_USERNAME=your_gmail@gmail.com
MAIL_PASSWORD=your_16_char_app_password
FLASK_DEBUG=false
```

> **Generate a secure SECRET_KEY:**
> ```bash
> python -c "import secrets; print(secrets.token_hex(32))"
> ```

### 5. Run the application

```bash
python app.py
```

Visit `http://127.0.0.1:5000` in your browser.

---

## 📂 Project Structure

```
cybercrime-portal/
├── app.py                  # Main Flask application
├── .env.example            # Environment variable template
├── .gitignore
├── requirements.txt
├── static/
│   ├── script.js
│   └── style.css
├── templates/
│   ├── home.html
│   ├── login.html
│   ├── register.html
│   ├── complaint.html
│   ├── admin_login.html
│   ├── admin_dashboard.html
│   ├── attack_map.html
│   └── track.html
└── uploads/                # Evidence files (git-ignored)
```

---

## 🔐 Security Features

| Feature | Implementation |
|---------|---------------|
| Password hashing | `werkzeug.security.generate_password_hash` (pbkdf2:sha256) |
| Password policy | Min 8 chars, uppercase, lowercase, digit, special character |
| SQL injection guard | Regex pattern matching on all POST inputs |
| Rate limiting | Flask-Limiter — 5/min on user login, 10/min on admin login |
| Security headers | X-Frame-Options, X-Content-Type-Options, X-XSS-Protection |
| Session management | Server-side sessions, cleared on logout, 2-hour lifetime |
| File uploads | `werkzeug.utils.secure_filename` sanitization |

---

## 🤖 AI Features (Groq)

Access these from the Admin Dashboard:

- **Threat Analyzer** — Paste suspicious content/URLs to get a CRITICAL/HIGH/MEDIUM/LOW/SAFE verdict with MITRE ATT&CK mapping
- **Malware Scanner** — Submit a file hash, filename, or code snippet for malware classification
- **IP Reputation** — Check any IP address for threat categories, risk score, and abuse history
- **Auto Complaint Classification** — Automatic crime-category detection (with confidence scores) for individual complaints or in bulk across the whole database
- **Live Crime Heatmap** — Real-time city-wise crime density, risk scoring, 30-day trend sparkline, and top high-risk city rankings
- **Case Correlation Engine** — Detects related complaints by shared MO, city, or suspect pattern, and clusters them into suspected criminal networks
- **Case Management System** — Kanban board (New → Under Review → Investigating → Resolved) with search, category filters, and CSV export

---

## 👤 Default Admin Credentials

```
Username: admin
Password: Set in app.py (change immediately after first login)
```

> ⚠️ Change this immediately after first login in production.

---

## 📋 Requirements

Create a `requirements.txt` with:

```
flask
flask-sqlalchemy
flask-mail
flask-limiter
flask-talisman
werkzeug
python-dotenv
```

Generate from your environment:
```bash
pip freeze > requirements.txt
```

---

## 📄 License

This project is licensed under the MIT License.

---

## 🙋‍♂️ Author

**Vansh Saxena**
- GitHub: [@saxenavansh1236-web](https://github.com/saxenavansh1236-web)

---

> ⚠️ **Disclaimer:** This portal is built for educational and law enforcement assistance purposes. All complaint data is handled responsibly and access is restricted to authorized administrators.