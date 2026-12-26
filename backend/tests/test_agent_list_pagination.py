import pytest

from app.agents.registry import AgentRegistry


def test_agent_registry_rejects_invalid_page_limit():
    with pytest.raises(ValueError, match="between 1 and 100"):
        AgentRegistry().list_page(limit=101)


def test_agent_registry_rejects_invalid_page_offset():
    with pytest.raises(ValueError, match="between 0 and 10000"):
        AgentRegistry().list_page(offset=10001)
