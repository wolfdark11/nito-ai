import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


AgentStatus = Literal["idle", "running", "disabled"]
MAX_CAPABILITIES = 32
MAX_CAPABILITY_LENGTH = 64


class AgentAlreadyExistsError(ValueError):
    """Raised when an agent ID is already registered."""


class Agent(BaseModel):
    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)
    capabilities: list[str] = Field(default_factory=list, max_length=MAX_CAPABILITIES)
    status: AgentStatus = "idle"
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class AgentRegistry:

    def __init__(self):
        self.db_path = (
            Path(__file__).resolve().parents[2]
            / "data"
            / "nito.db"
        )

        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._initialize_database()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row

        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize_database(self):
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS agents (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    capabilities TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL
                        CHECK(status IN ('idle', 'running', 'disabled')),
                    created_at TEXT NOT NULL
                )
            """)

            columns = {
                row["name"] for row in conn.execute("PRAGMA table_info(agents)")
            }
            if "capabilities" not in columns:
                conn.execute("""
                    ALTER TABLE agents
                    ADD COLUMN capabilities TEXT NOT NULL DEFAULT '[]'
                """)

    def _row_to_agent(self, row):
        if row is None:
            return None

        capabilities = json.loads(row["capabilities"])
        return Agent(
            id=row["id"],
            name=row["name"],
            description=row["description"],
            capabilities=capabilities,
            status=row["status"],
            created_at=datetime.fromisoformat(row["created_at"])
        )

    @staticmethod
    def _normalize_capabilities(capabilities: list[str]) -> list[str]:
        if len(capabilities) > MAX_CAPABILITIES:
            raise ValueError(f"Capabilities cannot exceed {MAX_CAPABILITIES} entries")

        normalized = []
        seen = set()
        for capability in capabilities:
            if not isinstance(capability, str) or not capability.strip():
                raise ValueError("Capabilities must contain non-empty strings")
            value = capability.strip()
            if len(value) > MAX_CAPABILITY_LENGTH:
                raise ValueError(
                    f"Capability names cannot exceed {MAX_CAPABILITY_LENGTH} characters"
                )
            key = value.casefold()
            if key not in seen:
                normalized.append(value)
                seen.add(key)
        return normalized

    def register(self, agent: Agent) -> Agent:
        capabilities = self._normalize_capabilities(agent.capabilities)
        agent = agent.model_copy(update={"capabilities": capabilities})
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO agents
                    (id, name, description, capabilities, status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        agent.id,
                        agent.name,
                        agent.description,
                        json.dumps(agent.capabilities),
                        agent.status,
                        agent.created_at.isoformat()
                    )
                )

            return agent

        except sqlite3.IntegrityError:
            raise AgentAlreadyExistsError("Agent already exists")

    def get(self, agent_id: str) -> Agent | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM agents WHERE id = ?",
                (agent_id,)
            ).fetchone()

        return self._row_to_agent(row)

    def list_all(self) -> list[Agent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agents ORDER BY created_at"
            ).fetchall()

        return [self._row_to_agent(row) for row in rows]

    def count(self) -> int:
        with self._connect() as conn:
            return conn.execute(
                "SELECT COUNT(*) AS count FROM agents"
            ).fetchone()["count"]

    def list_page(self, *, limit: int = 50, offset: int = 0) -> list[Agent]:
        """Return a bounded page of agents without changing internal list_all behavior."""
        if isinstance(limit, bool) or not 1 <= limit <= 100:
            raise ValueError("Agent list limit must be between 1 and 100")
        if isinstance(offset, bool) or not 0 <= offset <= 10000:
            raise ValueError("Agent list offset must be between 0 and 10000")

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM agents
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [self._row_to_agent(row) for row in rows]

    def update_capabilities(
        self,
        agent_id: str,
        capabilities: list[str],
    ) -> Agent | None:
        normalized = self._normalize_capabilities(capabilities)
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE agents SET capabilities = ? WHERE id = ?",
                (json.dumps(normalized), agent_id)
            )
            if cursor.rowcount == 0:
                return None

        return self.get(agent_id)

    def update_status(
        self,
        agent_id: str,
        status: AgentStatus
    ) -> Agent | None:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE agents
                SET status = ?
                WHERE id = ?
                """,
                (status, agent_id)
            )

            if cursor.rowcount == 0:
                return None

        return self.get(agent_id)


registry = AgentRegistry()
