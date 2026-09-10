from flask import (
    Flask,
    request,
    jsonify,
    render_template
)

from database import (
    initialize_database,
    record_login,
    get_alerts,
    get_login_attempts,
    get_statistics
)

from detector import check_bruteforce


app = Flask(__name__)


# --------------------------------
# Initialize database
# --------------------------------

initialize_database()


# --------------------------------
# Dashboard
# --------------------------------

@app.route("/")
def dashboard():

    alerts = get_alerts()
    attempts = get_login_attempts()
    statistics = get_statistics()

    return render_template(
        "dashboard.html",

        alerts=alerts,

        attempts=attempts,

        total_attacks=statistics["total_attacks"],

        high_risk=statistics["high_risk"],

        suspicious_ips=statistics["suspicious_ips"],

        total_logins=statistics["total_logins"]
    )


# --------------------------------
# Login page
# --------------------------------

@app.route("/login", methods=["GET"])
def login_page():

    return render_template("login.html")


# --------------------------------
# Process login attempt
# --------------------------------

@app.route("/login", methods=["POST"])
def login():

    username = request.form.get(
        "username",
        "unknown"
    ).strip()

    if not username:
        username = "unknown"


    # --------------------------------
    # Automatically get client IP
    # --------------------------------

    ip_address = request.remote_addr


    # --------------------------------
    # Educational simulation
    # --------------------------------

    status = "FAILED"


    # --------------------------------
    # Record event immediately
    # --------------------------------

    record_login(
        username,
        ip_address,
        status
    )


    # --------------------------------
    # Run detection immediately
    # --------------------------------

    detected, count = check_bruteforce(
        username,
        ip_address
    )


    # --------------------------------
    # Return result to browser
    # --------------------------------

    return jsonify({

        "username": username,

        "ip_address": ip_address,

        "status": status,

        "failed_attempts": count,

        "bruteforce_detected": detected

    })


# --------------------------------
# Show current client IP
# --------------------------------

@app.route("/ip")
def show_ip():

    return jsonify({

        "ip_address": request.remote_addr

    })


# --------------------------------
# API: Security alerts
# --------------------------------

@app.route("/api/alerts")
def api_alerts():

    alerts = get_alerts()

    return jsonify([
        dict(alert)
        for alert in alerts
    ])


# --------------------------------
# API: Login events
# --------------------------------

@app.route("/api/logins")
def api_logins():

    attempts = get_login_attempts()

    return jsonify([
        dict(attempt)
        for attempt in attempts
    ])


# --------------------------------
# Start server
# --------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )