import pytest


@pytest.fixture(autouse=True)
def isolate_persistent_state(tmp_path, monkeypatch):
    """Give every test a fresh SQLite database instead of sharing nito.db."""
    from app.agents.registry import registry
    from app.core.database import database

    test_db_path = tmp_path / "nito-test.sqlite3"
    monkeypatch.setattr(registry, "db_path", test_db_path)
    monkeypatch.setattr(database, "db_path", test_db_path)

    registry._initialize_database()
    database.initialize()
