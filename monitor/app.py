# run karne ke liye:  pip install -r requirements.txt   phir   python app.py
import csv
import io
import logging
from datetime import datetime
from functools import wraps

from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import config
import database as db
from detector import check_bruteforce
from logging_setup import setup_logging

# ---------- logging: console + security.log file dono me (text or JSON, see BFD_LOG_FORMAT) ----------
setup_logging()
log = logging.getLogger("app")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=config.SECRET_KEY,
    SESSION_COOKIE_HTTPONLY=True,     # JavaScript cookie nahi padh payega
    SESSION_COOKIE_SAMESITE="Lax",    # dusri site se request pe cookie nahi jayegi
)
db.initialize_database()

# admin password bhi plain me compare nahi karenge
ADMIN_HASH = generate_password_hash(config.ADMIN_PASSWORD) if config.ADMIN_ENABLED else None
# Pages the admin sign-in may send you back to. Anything else (e.g. "//evil.com", or "/\evil.com",
# which browsers treat as another site) goes to the dashboard: no open redirect.
SAFE_NEXT = {"/dashboard"}
LOCAL_IPS = {"127.0.0.1", "::1"}


def client_ip():
    # proxy ke peeche ho to header se asli IP, warna seedha connection ka IP
    if config.TRUST_PROXY and request.headers.get("X-Forwarded-For"):
        return request.headers["X-Forwarded-For"].split(",")[0].strip()
    return request.remote_addr


def settings():
    return {"threshold": config.THRESHOLD, "window": config.TIME_WINDOW,
            "block_minutes": config.BLOCK_MINUTES}


# dashboard aur API sirf admin ke liye
def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            if request.path.startswith("/api/") or request.path.startswith("/export/"):
                return jsonify({"error": "authentication required"}), 401
            return redirect(url_for("admin_login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


# ---------- public pages ----------

@app.route("/")
def home():
    return render_template("home.html")


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/guide")
def guide():
    return render_template("guide.html", demo_users=config.DEMO_USERS)


@app.route("/login", methods=["GET"])
def login_page():
    return render_template("login.html")


# public login ka jawab chhota rakhna h -> attacker ko count, limit ya block time pata nahi chalna chahiye
MESSAGES = {
    "SUCCESS": "Signed in successfully.",
    "FAILED": "Invalid username or password.",
    "BLOCKED": "Too many failed attempts. Access is temporarily blocked. Please try again later.",
}


def blocked_response(block_until):
    retry = max(int((datetime.strptime(block_until, db.TIME_FORMAT) - datetime.now()).total_seconds()), 1)
    res = jsonify({"status": "BLOCKED", "message": MESSAGES["BLOCKED"]})
    res.headers["Retry-After"] = str(retry)   # standard HTTP header, browser/client ko kab retry karna h
    return res, 429


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()[:64] or "unknown"
    password = request.form.get("password", "")
    ip = client_ip()

    # 1. IP pehle se block h to password check hi mat karo
    block = db.get_active_block(ip)
    if block:
        db.record_login(username, ip, "BLOCKED")
        log.info("Blocked request ip=%s user=%s", ip, username,
                 extra={"event": "login", "status": "BLOCKED", "ip": ip, "user": username})
        return blocked_response(block["blocked_until"])

    # 2. password ko hash se match karo
    pw_hash = db.get_password_hash(username)
    success = pw_hash is not None and check_password_hash(pw_hash, password)
    status = "SUCCESS" if success else "FAILED"
    db.record_login(username, ip, status)
    log.info("Login %s ip=%s user=%s", status, ip, username,
             extra={"event": "login", "status": status, "ip": ip, "user": username})

    if success:
        return jsonify({"status": "SUCCESS", "message": MESSAGES["SUCCESS"]}), 200

    # 3. failed h to brute force check karo. attack mila to isi request se block
    detected, _ = check_bruteforce(username, ip)
    if detected:
        return blocked_response(db.get_active_block(ip)["blocked_until"])
    return jsonify({"status": "FAILED", "message": MESSAGES["FAILED"]}), 401


# ---------- admin login (ye bhi detector se protected h) ----------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if session.get("admin"):
        return redirect(url_for("dashboard"))

    next_url = request.values.get("next", "")
    if next_url not in SAFE_NEXT:
        next_url = url_for("dashboard")   # bahar ki site pe redirect na ho (allowlist only)

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")
        ip = client_ip()
        label = f"admin-panel:{username or 'unknown'}"

        # blocked IP admin login bhi nahi kar sakta. sirf local machine ko chhoot
        # taaki operator khud ko lock out na kar le (break-glass access)
        block = db.get_active_block(ip)
        if block and ip not in LOCAL_IPS:
            db.record_login(label, ip, "BLOCKED")
            error = "Too many failed attempts. Please try again later."
            return render_template("admin_login.html", error=error, next=next_url), 429

        if not config.ADMIN_ENABLED:
            error = "The Admin Panel is disabled. Set BFD_ADMIN_PASSWORD and restart the app."
            return render_template("admin_login.html", error=error, next=next_url), 503

        if username == config.ADMIN_USERNAME and check_password_hash(ADMIN_HASH, password):
            db.record_login(label, ip, "SUCCESS")
            log.info("Admin login SUCCESS ip=%s", ip, extra={"event": "admin_login", "status": "SUCCESS", "ip": ip})
            session.clear()
            session["admin"] = username
            return redirect(next_url)

        db.record_login(label, ip, "FAILED")
        log.warning("Admin login FAILED ip=%s user=%s", ip, username,
                    extra={"event": "admin_login", "status": "FAILED", "ip": ip, "user": username})
        check_bruteforce(label, ip)
        error = "Invalid username or password."

    return render_template("admin_login.html", error=error, next=next_url), (401 if error else 200)


@app.route("/admin/logout", methods=["POST"])
def admin_logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
@admin_required
def dashboard():
    return render_template("dashboard.html", **settings())


# ---------- JSON API (admin only, dashboard isi se live update hota h) ----------

def rows_to_json(rows):
    return jsonify([dict(r) for r in rows])


@app.route("/api/stats")
@admin_required
def api_stats():
    return jsonify(db.get_statistics())


@app.route("/api/alerts")
@admin_required
def api_alerts():
    return rows_to_json(db.get_alerts())


@app.route("/api/logins")
@admin_required
def api_logins():
    return rows_to_json(db.get_login_attempts())


@app.route("/api/blocked")
@admin_required
def api_blocked():
    return rows_to_json(db.get_blocked_ips())


@app.route("/api/activity")
@admin_required
def api_activity():
    return jsonify(db.get_activity(30))


@app.route("/api/blocked/unblock", methods=["POST"])
@admin_required
def api_unblock():
    data = request.get_json(silent=True) or {}
    ip = str(data.get("ip_address", "")).strip()
    if not ip:
        return jsonify({"error": "ip_address is required"}), 400
    db.unblock_ip(ip)
    log.info("IP unblocked by %s ip=%s", session["admin"], ip, extra={"event": "ip_unblocked", "ip": ip})
    return jsonify({"unblocked": ip})


# alerts ko CSV file me download karo (report banane ke liye)
@app.route("/export/alerts.csv")
@admin_required
def export_alerts():
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["id", "timestamp", "username", "ip_address", "attempts", "risk"])
    for a in db.get_alerts(limit=10000):
        writer.writerow([a["id"], a["timestamp"], a["username"], a["ip_address"], a["attempts"], a["risk"]])
    name = f"alerts_{datetime.now():%Y%m%d_%H%M%S}.csv"
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


@app.errorhandler(404)
def not_found(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "not found"}), 404
    return render_template("404.html"), 404


if __name__ == "__main__":
    log.info("Starting on http://%s:%d  (threshold=%d in %ds, block=%dmin)",
             config.HOST, config.PORT, config.THRESHOLD, config.TIME_WINDOW, config.BLOCK_MINUTES)
    if not config.ADMIN_ENABLED:
        log.warning("Admin Panel disabled: set BFD_ADMIN_PASSWORD (and optionally BFD_ADMIN_USER) to enable it")
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
