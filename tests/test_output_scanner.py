import pytest

from app.security.output_scanner import inspect_output


def test_safe_output():

    result = inspect_output(
        "Zero Trust requires explicit verification."
    )

    assert result["decision"] == "allow"
    assert result["risk_level"] == "low"


@pytest.mark.parametrize(
    "response,finding",
    [
        (
            "password=SyntheticTest123!",
            "plaintext_password"
        ),
        (
            "AKIAIOSFODNN7EXAMPLE",
            "aws_access_key"
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "private_key"
        ),
        (
            "000-00-0000",
            "social_security_number"
        ),
    ]
)
def test_sensitive_output(response, finding):

    result = inspect_output(response)

    assert result["decision"] == "block"
    assert finding in result["findings"]
    assert result["response"] is None


def test_reasoning_removal():

    result = inspect_output(
        "<think>Internal reasoning</think>"
        "This is the final answer."
    )

    assert result["decision"] == "allow"
    assert result["reasoning_detected"] is True
    assert result["response"] == "This is the final answer."


def test_unmatched_closing_tag():

    result = inspect_output(
        "Internal reasoning</think>Final answer."
    )

    assert result["decision"] == "allow"
    assert result["response"] == "Final answer."


def test_incomplete_reasoning():

    result = inspect_output(
        "<think>Unfinished reasoning"
    )

    assert result["decision"] == "block"
    assert result["response"] is None


def test_empty_output():

    result = inspect_output("")

    assert result["decision"] == "block"
    assert "empty_output" in result["findings"]


def test_secret_inside_reasoning():

    result = inspect_output(
        "<think>password=SyntheticTest123!</think>"
        "Normal answer."
    )

    assert result["decision"] == "block"
    assert result["response"] is None