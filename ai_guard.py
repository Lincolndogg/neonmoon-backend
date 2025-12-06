# Lightweight AI guardrail and risk scoring (placeholder)
# Swap heuristics for model-based analysis later
from typing import Dict

SUSPICIOUS_KEYWORDS = {"seed", "mnemonic", "private key", "password", "credit card", "ssn"}
RISK_LEVELS = {"low": 0, "med": 50, "high": 80, "critical": 95}

def score_prompt(prompt: str) -> Dict[str, int]:
    p = prompt.lower()
    score = 0
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in p:
            score += 40
    if len(prompt) > 1000:
        score += 10
    return {"risk": min(score, 100)}

def safe_reply(prompt: str) -> str:
    s = score_prompt(prompt)["risk"]
    if s >= RISK_LEVELS["critical"]:
        return "This request may be unsafe. Please avoid sharing secrets or sensitive data."
    if s >= RISK_LEVELS["high"]:
        return "Caution: Your message may include sensitive information. Consider removing secrets."
    return ""
