# Ops AI hooks: anomaly detection stubs for auth and rate events
from typing import Dict

def detect_auth_anomaly(email: str, ok: bool) -> Dict[str, str]:
    # Simple heuristic; replace with ML later
    if not ok:
        return {"level": "info", "action": "none"}
    # Example: flag rapid new accounts from disposable domains
    if any(email.endswith(dom) for dom in ["@mailinator.com", "@tempmail.com"]):
        return {"level": "warn", "action": "flag"}
    return {"level": "ok", "action": "none"}
