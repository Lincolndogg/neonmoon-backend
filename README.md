# NeonMoon Backend (FastAPI)

Features:
- JWT auth, bcrypt
- AI guardrails, anomaly detection
- SQLite persistence (SQLAlchemy)
- Health and Metrics endpoints
- CORS, rate limiting, request IDs
- Render-ready Procfile

Endpoints:
- POST /auth/register
- POST /auth/login
- POST /ai/query
- GET  /health
- GET  /metrics

Deploy on Render:
1. Create a new Web Service and connect this repo.
2. Start command:
   uvicorn app:app --host 0.0.0.0 --port 10000
3. Add env vars: NEONMOON_SECRET, NEONMOON_DEBUG=false
