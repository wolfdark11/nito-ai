from datetime import datetime, timezone
import sqlite3

import pytest
from pydantic import ValidationError

from app.agents.registry import Agent, AgentRegistry


def make_registry(tmp_path):
    instance = AgentRegistry.__new__(AgentRegistry)
    instance.db_path = tmp_path / "agents.db"
    instance._initialize_database()
    return instance


def test_agent_capabilities_persist_and_update(tmp_path):
    registry = make_registry(tmp_path)
    agent = Agent(
        id="agent-capabilities",
        name="Capability Agent",
        capabilities=[" web_audit ", "network_scan", "WEB_AUDIT"],
    )

    created = registry.register(agent)
    assert created.capabilities == ["web_audit", "network_scan"]
    assert registry.get(agent.id).capabilities == ["web_audit", "network_scan"]

    updated = registry.update_capabilities(
        agent.id,
        ["asset_inventory", " web_audit "],
    )

    assert updated.capabilities == ["asset_inventory", "web_audit"]
    assert registry.get(agent.id).capabilities == ["asset_inventory", "web_audit"]


def test_agent_capability_update_rejects_empty_values(tmp_path):
    registry = make_registry(tmp_path)
    registry.register(Agent(id="agent-validation", name="Validation"))

    with pytest.raises(ValueError, match="non-empty strings"):
        registry.update_capabilities("agent-validation", ["web_audit", "  "])

    assert registry.get("agent-validation").capabilities == []


def test_existing_agent_database_migrates_capabilities(tmp_path):
    db_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(db_path)
    connection.execute("""
        CREATE TABLE agents (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    connection.execute(
        "INSERT INTO agents (id, name, description, status, created_at) VALUES (?, ?, ?, ?, ?)",
        (
            "legacy-agent",
            "Legacy Agent",
            "",
            "idle",
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    connection.commit()
    connection.close()

    registry = AgentRegistry.__new__(AgentRegistry)
    registry.db_path = db_path
    registry._initialize_database()

    migrated = registry.get("legacy-agent")
    assert migrated is not None
    assert migrated.capabilities == []


def test_agent_capabilities_enforce_count_and_name_length_limits(tmp_path):
    registry = make_registry(tmp_path)

    with pytest.raises(ValueError, match="cannot exceed"):
        registry.register(
            Agent(
                id="too-many-capabilities",
                name="Too Many",
                capabilities=[f"capability-{index}" for index in range(33)],
            )
        )

    with pytest.raises(ValueError, match="cannot exceed"):
        registry.register(
            Agent(
                id="capability-name-too-long",
                name="Too Long",
                capabilities=["x" * 65],
            )
        )

    assert registry.list_all() == []



def test_agent_model_bounds_metadata_fields():
    with pytest.raises(ValidationError):
        Agent(id="", name="Valid Name")

    with pytest.raises(ValidationError):
        Agent(id="x" * 129, name="Valid Name")

    with pytest.raises(ValidationError):
        Agent(id="valid-id", name="")

    with pytest.raises(ValidationError):
        Agent(id="valid-id", name="x" * 121)

    with pytest.raises(ValidationError):
        Agent(id="valid-id", name="Valid Name", description="x" * 2001)
