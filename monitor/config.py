import os
import secrets

# saari settings ek jagah. code change kiye bina environment variable se bhi badal sakte h
# e.g.  set BFD_THRESHOLD=3   (Windows)   /   export BFD_THRESHOLD=3   (Linux/Mac)

THRESHOLD = int(os.getenv("BFD_THRESHOLD", 5))           # kitne failed login pe attack maana jaye
TIME_WINDOW = int(os.getenv("BFD_WINDOW", 60))            # kitne second ke andar
BLOCK_MINUTES = int(os.getenv("BFD_BLOCK_MINUTES", 5))    # attack ke baad IP kitni der block rahega

DATABASE = os.getenv("BFD_DATABASE", "security.db")
LOG_FILE = os.getenv("BFD_LOG_FILE", "security.log")

HOST = os.getenv("BFD_HOST", "127.0.0.1")   # sirf apne computer pe chalega, network pe nahi
PORT = int(os.getenv("BFD_PORT", 5000))
DEBUG = os.getenv("BFD_DEBUG", "0") == "1"

# agar app nginx jaise proxy ke peeche h to asli IP X-Forwarded-For header me aata h
TRUST_PROXY = os.getenv("BFD_TRUST_PROXY", "0") == "1"

# dashboard ka admin account (Login Lab wale demo users se alag)
ADMIN_USERNAME = os.getenv("BFD_ADMIN_USER", "admin-panel")
# No password is hard-coded: if BFD_ADMIN_PASSWORD is not set, a random one is generated
# on every start and printed once in the terminal (never shown on the website).
USING_DEFAULT_ADMIN = not os.getenv("BFD_ADMIN_PASSWORD")
ADMIN_PASSWORD = os.getenv("BFD_ADMIN_PASSWORD") or secrets.token_urlsafe(12)

# session cookie sign karne ke liye. set nahi kiya to har start pe naya random key
SECRET_KEY = os.getenv("BFD_SECRET_KEY") or secrets.token_hex(32)

# demo accounts (database me sirf inka hash save hota h, plain password nahi)
DEMO_USERS = {
    "admin": "Admin@123",
    "analyst": "Analyst@123",
}

# ---------- alert notifications ----------
# Any webhook that accepts a JSON POST: Slack/Discord incoming webhooks, ntfy, or your own endpoint.
WEBHOOK_URL = os.getenv("BFD_WEBHOOK_URL", "")
WEBHOOK_TIMEOUT = float(os.getenv("BFD_WEBHOOK_TIMEOUT", 5))

# ---------- structured logging ----------
LOG_FORMAT = os.getenv("BFD_LOG_FORMAT", "text").lower()   # "text" or "json" (one JSON object per line)
LOG_LEVEL = os.getenv("BFD_LOG_LEVEL", "INFO").upper()
