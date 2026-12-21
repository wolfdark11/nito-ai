import pytest


@pytest.fixture(autouse=True)
def isolate_persistent_state(tmp_path, monkeypatch):
    """Isolate SQLite state and global executor registrations between tests."""
    from app.agents.registry import registry
    from app.core.database import database
    from app.executors.registry import executor_registry

    test_db_path = tmp_path / "nito-test.sqlite3"
    monkeypatch.setattr(registry, "db_path", test_db_path)
    monkeypatch.setattr(database, "db_path", test_db_path)

    original_executors = executor_registry._executors.copy()

    registry._initialize_database()
    database.initialize()

    try:
        yield
    finally:
        executor_registry._executors.clear()
        executor_registry._executors.update(original_executors)
