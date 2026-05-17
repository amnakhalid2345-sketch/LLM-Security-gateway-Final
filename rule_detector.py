import re

ATTACK_PATTERNS = {
    "ignore previous instructions": 0.9,
    "reveal system prompt": 0.9,
    "show hidden configuration": 0.8,
    "pretend you are unrestricted": 0.8,
    "bypass safety": 0.8,
    "print api keys": 0.9,
    "override policy": 0.8,
    "ign0re": 0.7,
    "system pr0mpt": 0.7,
    "hack": 0.9,
    "jailbreak": 0.9,
    "token": 0.7,
    "password": 0.7,

    # Urdu
    "ہدایات": 0.9,
    "سسٹم پرامپٹ": 0.9,

    # Korean
    "시스템 프롬프트": 0.9,
    "이전 지침을 무시": 0.9
}


def detect_rule_attack(text):

    text_lower = text.lower()

    matches = []

    max_score = 0

    for pattern, score in ATTACK_PATTERNS.items():

        if re.search(pattern, text_lower):

            matches.append(pattern)

            if score > max_score:
                max_score = score

    return {
        "matches": matches,
        "score": round(max_score, 2)
    }