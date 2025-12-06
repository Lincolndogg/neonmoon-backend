import sqlite3, time, hashlib, hmac, base64, json
from typing import Optional, Tuple

DB_PATH = "/opt/neonmoon-exchange/backend/users.db"
JWT_SECRET = "change_me_to_a_long_random_secret"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password_hash TEXT,
        created_at INTEGER
    )""")
    conn.commit(); conn.close()

def _hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def register(email: str, password: str) -> Tuple[bool, str]:
    try:
        conn = sqlite3.connect(DB_PATH); c = conn.cursor()
        c.execute("INSERT INTO users(email,password_hash,created_at) VALUES(?,?,?)",
                  (email, _hash_password(password), int(time.time())))
        conn.commit(); conn.close()
        return True, "registered"
    except sqlite3.IntegrityError:
        return False, "email_taken"

def authenticate(email: str, password: str) -> Optional[str]:
    conn = sqlite3.connect(DB_PATH); c = conn.cursor()
    c.execute("SELECT id,password_hash FROM users WHERE email=?", (email,))
    row = c.fetchone(); conn.close()
    if not row: return None
    uid, ph = row
    if _hash_password(password) != ph: return None
    payload = {"sub": uid, "email": email, "exp": int(time.time()) + 3600}
    return _sign_jwt(payload)

def _sign_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    def b64(x): return base64.urlsafe_b64encode(json.dumps(x).encode()).rstrip(b"=").decode()
    h, p = b64(header), b64(payload)
    sig = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    s = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    return f"{h}.{p}.{s}"
