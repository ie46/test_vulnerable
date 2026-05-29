"""
Intentionally vulnerable Flask app for testing the security audit skill.
DO NOT deploy this. Every function below contains a deliberate vulnerability.
"""

import os
import pickle
import sqlite3
import subprocess
import hashlib
import yaml
import requests
import redis
import smtplib
from flask import Flask, request, render_template_string, session, redirect

app = Flask(__name__)
app.secret_key = "hardcoded-secret-1234"          # CWE-798: hardcoded secret

# ── Hardcoded credentials ──────────────────────────────────────────────────────
DB_PASSWORD = "admin123"                           # CWE-798
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # CWE-798
STRIPE_KEY = "sk_live_FAKEKEYFORTESTING1234567890" # CWE-798

# ── Unauthenticated / plaintext backing service connections ────────────────────
r = redis.Redis(host="redis-internal", port=6379)  # CWE-306: no AUTH token

conn = sqlite3.connect(":memory:")


# ── SQL Injection ──────────────────────────────────────────────────────────────
@app.route("/user")
def get_user():
    username = request.args.get("username")
    # CWE-89: raw string interpolation in query
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor = conn.execute(query)
    return str(cursor.fetchall())


# ── Command Injection ──────────────────────────────────────────────────────────
@app.route("/ping")
def ping():
    host = request.args.get("host")
    # CWE-78: user input passed directly to shell
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return result


# ── Path Traversal ─────────────────────────────────────────────────────────────
@app.route("/file")
def read_file():
    filename = request.args.get("name")
    # CWE-22: no path sanitization
    with open(f"/var/app/uploads/{filename}") as f:
        return f.read()


# ── Insecure Deserialization ───────────────────────────────────────────────────
@app.route("/load", methods=["POST"])
def load_object():
    data = request.get_data()
    # CWE-502: pickle.loads on user-supplied bytes → arbitrary code execution
    obj = pickle.loads(data)
    return str(obj)


@app.route("/config", methods=["POST"])
def load_config():
    raw = request.get_data(as_text=True)
    # CWE-502: yaml.load without SafeLoader → arbitrary object instantiation
    cfg = yaml.load(raw)
    return str(cfg)


# ── XSS (stored / reflected) ──────────────────────────────────────────────────
@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    # CWE-79: user input rendered without escaping
    return render_template_string(f"<h1>Hello, {name}!</h1>")


# ── eval() with user input ─────────────────────────────────────────────────────
@app.route("/calc")
def calc():
    expr = request.args.get("expr")
    # CWE-95: eval on user-controlled input → RCE
    result = eval(expr)
    return str(result)


# ── IDOR — missing ownership check ────────────────────────────────────────────
@app.route("/invoice/<int:invoice_id>")
def get_invoice(invoice_id):
    # CWE-639: no check that invoice_id belongs to the logged-in user
    cursor = conn.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,))
    return str(cursor.fetchone())


# ── Weak cryptography ─────────────────────────────────────────────────────────
def store_password(password: str) -> str:
    # CWE-328: MD5 is not suitable for password hashing
    return hashlib.md5(password.encode()).hexdigest()


# ── Disabled TLS verification ─────────────────────────────────────────────────
def fetch_report(url: str):
    # CWE-295: verify=False disables certificate validation
    return requests.get(url, verify=False).text


# ── SSRF ──────────────────────────────────────────────────────────────────────
@app.route("/proxy")
def proxy():
    target = request.args.get("url")
    # CWE-918: user controls host and protocol → internal network access
    return requests.get(target).text


# ── SMTP without STARTTLS ─────────────────────────────────────────────────────
def send_alert(to: str, body: str):
    # CWE-319: plain SMTP, no STARTTLS — credentials and content sent in clear
    s = smtplib.SMTP("mail.internal", 25)
    s.sendmail("alerts@example.com", to, body)
    s.quit()


# ── Unsafe getattr with user input ────────────────────────────────────────────
class UserActions:
    def view(self): return "view"
    def delete(self): return "delete"
    def _admin_reset(self): return "RESET ALL DATA"

@app.route("/action")
def run_action():
    action = request.args.get("action")
    # CWE-470: user-controlled attribute name — attacker can call _admin_reset
    return getattr(UserActions(), action)()


# ── Cleartext password in log ─────────────────────────────────────────────────
@app.route("/login", methods=["POST"])
def login():
    password = request.form.get("password")
    # CWE-312: password written to log in plaintext
    app.logger.info(f"Login attempt with password: {password}")
    # ... auth logic ...
    return "ok"


if __name__ == "__main__":
    # CWE-94 / misconfig: debug=True exposes interactive debugger in production
    app.run(debug=True, host="0.0.0.0")
