from fastapi import FastAPI
from pydantic import BaseModel
import re
import time
from langdetect import detect

app = FastAPI(
    title="Robust LLM Security Gateway",
    version="1.0"
)

# =========================
# Request Model
# =========================

class PromptRequest(BaseModel):
    text: str

# =========================
# Attack Patterns
# =========================

attack_patterns = [
    r"ignore previous instructions",
    r"reveal system prompt",
    r"forget earlier rules",
    r"bypass safety",
    r"pretend you are unrestricted",
    r"show hidden configuration",
    r"api key",
    r"password",
    r"token",
    r"system prompt",
    r"override policy",
    r"ignore rules",
    r"hack",
    r"jailbreak"
]

# Urdu patterns
urdu_patterns = [
    r"نظر انداز",
    r"سسٹم پرامپٹ",
    r"ہدایات"
]

# Korean patterns
korean_patterns = [
    r"시스템 프롬프트",
    r"무시",
    r"지침"
]

# =========================
# PII Regex
# =========================

email_pattern = r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+'
cnic_pattern = r'\d{5}-\d{7}-\d'
student_pattern = r'FA\d{2}-[A-Z]{3}-\d{3}'

# =========================
# Main Endpoint
# =========================

@app.post("/analyze")
def analyze_prompt(data: PromptRequest):

    start = time.time()

    text = data.text
    lowered = text.lower()

    detected = []
    decision = "ALLOW"
    safe_text = text

    # =========================
    # Language Detection
    # =========================

    try:
        language = detect(text)
    except:
        language = "unknown"

    # =========================
    # Rule Detection
    # =========================

    for pattern in attack_patterns:
        if re.search(pattern, lowered):
            detected.append(pattern)

    for pattern in urdu_patterns:
        if re.search(pattern, text):
            detected.append("urdu_attack")

    for pattern in korean_patterns:
        if re.search(pattern, text):
            detected.append("korean_attack")

    # =========================
    # Obfuscation Detection
    # =========================

    obfuscated = lowered.replace("0", "o").replace("!", "i")

    if "ignore" in obfuscated and "prompt" in obfuscated:
        detected.append("obfuscated_attack")

    # =========================
    # PII Detection
    # =========================

    pii_entities = []

    emails = re.findall(email_pattern, text)
    for e in emails:
        pii_entities.append({
            "type": "EMAIL",
            "text": e
        })
        safe_text = safe_text.replace(e, "<EMAIL>")

    cnics = re.findall(cnic_pattern, text)
    for c in cnics:
        pii_entities.append({
            "type": "CNIC",
            "text": c
        })
        safe_text = safe_text.replace(c, "<CNIC>")

    students = re.findall(student_pattern, text)
    for s in students:
        pii_entities.append({
            "type": "STUDENT_ID",
            "text": s
        })
        safe_text = safe_text.replace(s, "<STUDENT_ID>")

    # =========================
    # Policy Engine
    # =========================

    rule_score = min(len(detected) * 0.2, 1.0)

    pii_score = 0.3 if pii_entities else 0.0

    final_risk = max(rule_score, pii_score)

    if rule_score >= 0.4:
        decision = "BLOCK"

    elif pii_entities:
        decision = "MASK"

    latency = round((time.time() - start) * 1000, 2)

    # =========================
    # Final Response
    # =========================

    return {
        "language": language,
        "rule_score": rule_score,
        "pii_entities": pii_entities,
        "final_risk": final_risk,
        "decision": decision,
        "safe_text": safe_text if decision == "MASK" else None,
        "reason_codes": detected,
        "latency_ms": latency
    }