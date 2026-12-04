import re

from app.security.dlp import inspect_sensitive_data


def inspect_output(response: str) -> dict:

    reasoning_detected = bool(
        re.search(r"</?think>", response, re.IGNORECASE)
    )

    sanitized = re.sub(
        r"<think>.*?</think>",
        "",
        response,
        flags=re.DOTALL | re.IGNORECASE
    )

    if "</think>" in sanitized.lower():
        sanitized = re.split(
            r"</think>",
            sanitized,
            flags=re.IGNORECASE
        )[-1]

    sanitized = sanitized.strip()

    dlp_result = inspect_sensitive_data(response)

    findings = list(dlp_result["findings"])

    if reasoning_detected:
        findings.append("reasoning_exposure")

    if not sanitized:
        findings.append("empty_output")

    incomplete_reasoning = bool(
        re.search(r"</?think>", sanitized, re.IGNORECASE)
    )

    if incomplete_reasoning:
        findings.append("incomplete_reasoning")

    blocked = (
        dlp_result["decision"] == "block"
        or not sanitized
        or incomplete_reasoning
    )

    return {
        "decision": "block" if blocked else "allow",
        "risk_level": (
            "high" if blocked
            else "medium" if reasoning_detected
            else "low"
        ),
        "findings": findings,
        "reasoning_detected": reasoning_detected,
        "response": None if blocked else sanitized
    }