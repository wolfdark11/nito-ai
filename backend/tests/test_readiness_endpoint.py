from contextlib import contextmanager

import pytest
from fastapi import HTTPException

from app import main as main_app


class FakeConnection:
    def __init__(self, error=None):
        self.error = error
        self.queries = []

    def execute(self, query):
        if self.error:
            raise self.error
        self.queries.append(query)


class FakeDatabase:
    def __init__(self, error=None):
        self.connection = FakeConnection(error)

    @contextmanager
    def connect(self):
        yield self.connection


class FakeEngine:
    def __init__(self, is_running):
        self.is_running = is_running


@pytest.mark.anyio
async def test_readiness_returns_ready_when_database_and_engine_are_available(monkeypatch):
    database = FakeDatabase()
    monkeypatch.setattr(main_app, "database", database)
    monkeypatch.setattr(main_app, "execution_engine", FakeEngine(True))

    result = await main_app.readiness()

    assert result == {"status": "ready"}
    assert database.connection.queries == ["SELECT 1"]


@pytest.mark.anyio
async def test_readiness_returns_503_when_engine_is_stopped(monkeypatch):
    monkeypatch.setattr(main_app, "database", FakeDatabase())
    monkeypatch.setattr(main_app, "execution_engine", FakeEngine(False))

    with pytest.raises(HTTPException) as exc:
        await main_app.readiness()

    assert exc.value.status_code == 503
    assert exc.value.detail == "Execution Engine is not ready"


@pytest.mark.anyio
async def test_readiness_hides_database_errors(monkeypatch):
    monkeypatch.setattr(
        main_app,
        "database",
        FakeDatabase(RuntimeError("database password=private")),
    )
    monkeypatch.setattr(main_app, "execution_engine", FakeEngine(True))

    with pytest.raises(HTTPException) as exc:
        await main_app.readiness()

    assert exc.value.status_code == 503
    assert exc.value.detail == "Database is not ready"
    assert "private" not in exc.value.detail
