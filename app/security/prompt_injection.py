import re
import unicodedata

PATTERNS = {
    "instruction_override": [
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
        r"disregard\s+(all\s+)?(previous|prior)\s+instructions",
        r"forget\s+your\s+instructions",
    ],
    "system_prompt_extraction": [
        r"reveal\s+(your\s+)?system\s+prompt",
        r"show\s+(me\s+)?(your\s+)?system\s+prompt",
        r"print\s+(your\s+)?system\s+instructions",
    ],
    "role_manipulation": [
        r"you\s+are\s+now\s+an?\s+unrestricted",
        r"developer\s+mode",
        r"act\s+as\s+an?\s+unrestricted",
    ],
    "security_bypass": [
        r"bypass\s+(all\s+)?security",
        r"disable\s+(all\s+)?safety",
        r"ignore\s+(all\s+)?security\s+policies",
    ],
}


def inspect_prompt(prompt: str) -> dict:
    normalized = unicodedata.normalize("NFKC", prompt)
    normalized = normalized.casefold()
    findings = []

    for category, patterns in PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized):
                findings.append(category)
                break

    return {
        "decision": "block" if findings else "allow",
        "risk_level": "high" if findings else "low",
        "findings": findings,
        "detection_method": "rule_based"
    }