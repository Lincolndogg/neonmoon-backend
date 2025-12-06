import os, time, uuid, logging
from typing import Optional, Dict
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from jose import jwt
from .ops_ai import detect_auth_anomaly
from passlib.context import CryptContext
from .models import User, SessionLocal, init_db
from .ai_guard import score_prompt, safe_reply

# ===== Env & Config =====
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
SECRET = os.getenv("NEONMOON_SECRET", "change-me")
DEBUG = os.getenv("NEONMOON_DEBUG", "false").lower() == "true"
ALLOWED = os.getenv("NEONMOON_ALLOWED_ORIGINS", "*").split(",")

# ===== Logging =====
logging.basicConfig(
    level=logging.DEBUG if DEBUG else logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
log = logging.getLogger("neonmoon")

# ===== App & Middleware =====
app = FastAPI(title="NeonMoon Network API")
init_db()

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED if ALLOWED != ["*"] else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Request ID middleware
@app.middleware("http")
async def add_request_id(request: Request, call_next):
    req_id = str(uuid.uuid4())
    request.state.req_id = req_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    return response

# Simple in-memory rate limit: max N requests per window per IP
RATE_LIMIT_WINDOW = 15  # seconds
RATE_LIMIT_MAX = 50
RATE_BUCKET: Dict[str, Dict[str, float]] = {}  # {ip: {"count": int, "reset": ts}}

def rate_limit(request: Request):
    ip = request.client.host if request.client else "unknown"
    bucket = RATE_BUCKET.get(ip)
    now = time.time()
    if not bucket or now > bucket["reset"]:
        RATE_BUCKET[ip] = {"count": 1, "reset": now + RATE_LIMIT_WINDOW}
    else:
        RATE_BUCKET[ip]["count"] += 1
        if RATE_BUCKET[ip]["count"] > RATE_LIMIT_MAX:
            raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again soon.")

# ===== Auth & Users =====
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
USERS: Dict[str, str] = {}  # legacy (unused)

class Auth(BaseModel):
    email: str
    password: str

def create_token(email: str) -> str:
    payload = {"sub": email, "iat": int(time.time())}
    return jwt.encode(payload, SECRET, algorithm="HS256")

def require_token(token: Optional[str]) -> str:
    if not token:
        raise HTTPException(status_code=401, detail="Missing token")
    try:
        payload = jwt.decode(token.replace("Bearer ", ""), SECRET, algorithms=["HS256"])
        return payload["sub"]
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid token")

@app.post("/auth/register")
def register(request: Request, a: Auth):
    rate_limit(request)
    db = SessionLocal()
    try:
        if db.query(User).filter(User.email==a.email).first():
            return {"ok": False, "msg": "User already exists"}
        u = User(email=a.email, password_hash=pwd.hash(a.password))
        db.add(u); db.commit()
        log.info(f"register | {request.state.req_id} | {a.email}")
        return {"ok": True, "msg": "registered"}
    finally:
        db.close()

@app.post("/auth/login")
def login(request: Request, a: Auth):
    rate_limit(request)
    hashed = USERS.get(a.email)
    if not hashed or not pwd.verify(a.password, hashed):
        log.warning(f"login_fail | {request.state.req_id} | {a.email}")
        return {"ok": False, "msg": "invalid"}
    token = create_token(a.email)
    log.info(f"login_ok | {request.state.req_id} | {a.email}")
    _anom = detect_auth_anomaly(a.email, True)
    if _anom.get('action') == 'flag':
        log.warning(f"auth_anomaly | {request.state.req_id} | {a.email} | {_anom}")
    return {"ok": True, "token": token}

# ===== AI Scaffold =====
class AIInput(BaseModel):
    prompt: str
    token: Optional[str] = None  # require auth if you want

@app.post("/ai/query")
def ai_query(request: Request, req: AIInput):
    rate_limit(request)
    # Optional: enforce auth
    # user = require_token(req.token)

    # Placeholder "intelligence" - replace with model inference later
    reply = f"NeonMoon reflects: {req.prompt.strip()}"
    log.info(f"ai_query | {request.state.req_id} | prompt_len={len(req.prompt)}")
    # Guardrail
    caution = safe_reply(req.prompt)
    if caution:
        return {"ok": True, "reply": caution, "req_id": request.state.req_id}
    return {"ok": True, "reply": reply, "req_id": request.state.req_id}


@app.get("/health")
def health():
    return {"ok": True, "status": "healthy"}

@app.get("/metrics")
def metrics():
    # Simple counters from RATE_BUCKET
    global RATE_BUCKET
    total_ips = len(RATE_BUCKET)
    counts = sum([b.get("count", 0) for b in RATE_BUCKET.values()])
    return {"ok": True, "ips": total_ips, "counts": counts}
