import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


AgentStatus = Literal["idle", "running", "disabled"]


class Agent(BaseModel):
    id: str
    name: str
    description: str = ""
    capabilities: list[str] = Field(default_factory=list)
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

        capabilities = (
            json.loads(row["capabilities"])
            if "capabilities" in row.keys()
            else []
        )
        return Agent(
            id=row["id"],
            name=row["name"],
            description=row["description"],
            capabilities=capabilities,
            status=row["status"],
            created_at=datetime.fromisoformat(row["created_at"])
        )

    def register(self, agent: Agent) -> Agent:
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
            raise ValueError("Agent already exists")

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
