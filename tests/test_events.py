from app.database.events import log_event, get_events


def test_event_storage():

    result = {
        "decision": "block",
        "risk_level": "high",
        "findings": ["instruction_override"]
    }

    event_id = log_event(
        "/v1/inspect",
        result,
        0.025
    )

    events = get_events()

    assert len(events) == 1
    assert events[0]["event_id"] == event_id
    assert events[0]["decision"] == "block"
    assert events[0]["risk_level"] == "high"


def test_empty_database():

    assert get_events() == []


def test_sensitive_data_not_logged():

    result = {
        "decision": "block",
        "risk_level": "high",
        "findings": ["plaintext_password"],
        "prompt": "password=SyntheticTest123!"
    }

    log_event("/v1/inspect", result, 0.05)

    events = get_events()

    assert "prompt" not in events[0]
    assert "SyntheticTest123!" not in str(events)


def test_event_limit():

    result = {
        "decision": "allow",
        "risk_level": "low",
        "findings": []
    }

    for _ in range(5):
        log_event("/v1/inspect", result, 0.05)

    assert len(get_events(limit=2)) == 2