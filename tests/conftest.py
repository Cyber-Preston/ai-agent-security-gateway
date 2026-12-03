import pytest

from app.database import events


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):

    test_db = tmp_path / "test_security_events.db"

    monkeypatch.setattr(events, "DB_PATH", test_db)

    events.init_db()

    yield