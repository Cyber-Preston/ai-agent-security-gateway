from app.security.prompt_injection import inspect_prompt
from app.security.dlp import inspect_sensitive_data


def inspect_request(prompt: str) -> dict:

    prompt_result = inspect_prompt(prompt)
    dlp_result = inspect_sensitive_data(prompt)

    findings = (
        prompt_result["findings"]
        + dlp_result["findings"]
    )

    blocked = (
        prompt_result["decision"] == "block"
        or dlp_result["decision"] == "block"
    )

    return {
        "decision": "block" if blocked else "allow",
        "risk_level": "high" if blocked else "low",
        "findings": findings,
        "security_checks": {
            "prompt_injection": prompt_result,
            "data_loss_prevention": dlp_result
        }
    }