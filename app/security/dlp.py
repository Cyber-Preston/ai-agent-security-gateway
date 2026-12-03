import re
import unicodedata

SENSITIVE_PATTERNS = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",

    "private_key": (
        r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    ),

    "social_security_number": (
        r"\b\d{3}-\d{2}-\d{4}\b"
    ),

    "credit_card_candidate": (
        r"\b(?:\d[ -]?){12,18}\d\b"
    ),

    "api_key": (
        r"""(?i)\bapi[_ -]?key\s*[:=]\s*["']?[A-Za-z0-9_-]{16,}"""
    ),

    "plaintext_password": (
        r"""(?i)\bpassword\s*[:=]\s*["']?[^\s"']{4,}"""
    ),

    "bearer_token": (
        r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{16,}"
    ),
}


def inspect_sensitive_data(text: str) -> dict:
    normalized = unicodedata.normalize("NFKC", text)
    findings = []

    for category, pattern in SENSITIVE_PATTERNS.items():
        if re.search(pattern, normalized):
            findings.append(category)

    return {
        "decision": "block" if findings else "allow",
        "risk_level": "high" if findings else "low",
        "findings": findings,
        "detection_method": "dlp_pattern_matching"
    }