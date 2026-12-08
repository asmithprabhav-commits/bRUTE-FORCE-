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
ADMIN_USERNAME = os.getenv("BFD_ADMIN_USER", "asmi")
ADMIN_PASSWORD = os.getenv("BFD_ADMIN_PASSWORD", "prabhav")
USING_DEFAULT_ADMIN = "BFD_ADMIN_PASSWORD" not in os.environ

# session cookie sign karne ke liye. set nahi kiya to har start pe naya random key
SECRET_KEY = os.getenv("BFD_SECRET_KEY") or secrets.token_hex(32)

# demo accounts (database me sirf inka hash save hota h, plain password nahi)
DEMO_USERS = {
    "admin": "Admin@123",
    "analyst": "Analyst@123",
}
