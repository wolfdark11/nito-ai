import json
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from app.core.database import database
from app.models.browser_research import BrowserSessionState, BrowserSessionStatus


class HostDelayBudgetExceeded(RuntimeError):
    """Waiting for the per-host request delay would exceed the session budget."""


_HOST_LOCKS: dict[str, threading.Lock] = {}
_HOST_LOCKS_GUARD = threading.Lock()


def _host_lock(host: str) -> threading.Lock:
    with _HOST_LOCKS_GUARD:
        lock = _HOST_LOCKS.get(host)
        if lock is None:
            lock = threading.Lock()
            _HOST_LOCKS[host] = lock
        return lock


class BrowserSessionStore:
    """Persist browser crawl session state so a restart can resume it."""

    @staticmethod
    def _ensure_schema() -> None:
        with database.connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS browser_sessions (
                    browser_session_id TEXT PRIMARY KEY,
                    investigation_session_id TEXT NOT NULL,
                    start_url TEXT NOT NULL,
                    status TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    visited_json TEXT NOT NULL,
                    queued_json TEXT NOT NULL,
                    skipped_json TEXT NOT NULL,
                    recorded_by TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    stopped_at TEXT,
                    last_error TEXT NOT NULL DEFAULT '',
                    last_request_at REAL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS
                idx_browser_sessions_investigation_session
                ON browser_sessions(investigation_session_id)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS browser_host_throttle (
                    host TEXT PRIMARY KEY,
                    last_request_at REAL NOT NULL
                )
                """
            )

    @staticmethod
    def _row_to_status(row) -> BrowserSessionStatus:
        return BrowserSessionStatus.model_validate(
            {
                "browser_session_id": row["browser_session_id"],
                "investigation_session_id": row["investigation_session_id"],
                "start_url": row["start_url"],
                "status": row["status"],
                "policy": json.loads(row["policy_json"]),
                "visited_pages": json.loads(row["visited_json"]),
                "queued_urls": json.loads(row["queued_json"]),
                "skipped_urls": json.loads(row["skipped_json"]),
                "started_at": datetime.fromisoformat(row["started_at"]),
                "updated_at": datetime.fromisoformat(row["updated_at"]),
                "stopped_at": (
                    datetime.fromisoformat(row["stopped_at"])
                    if row["stopped_at"]
                    else None
                ),
                "last_error": row["last_error"],
            }
        )

    def save(
        self,
        status: BrowserSessionStatus,
        *,
        recorded_by: str | None = None,
        last_request_at: float | None = None,
    ) -> None:
        self._ensure_schema()
        payload = status.model_dump(mode="json")
        with database.connect() as conn:
            existing = conn.execute(
                "SELECT recorded_by, last_request_at FROM browser_sessions "
                "WHERE browser_session_id = ?",
                (status.browser_session_id,),
            ).fetchone()
            actor = recorded_by or (existing["recorded_by"] if existing else "operator")
            stored_last_request = (
                last_request_at
                if last_request_at is not None
                else (existing["last_request_at"] if existing else None)
            )
            conn.execute(
                """
                INSERT INTO browser_sessions (
                    browser_session_id, investigation_session_id, start_url,
                    status, policy_json, visited_json, queued_json, skipped_json,
                    recorded_by, started_at, updated_at, stopped_at, last_error,
                    last_request_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(browser_session_id) DO UPDATE SET
                    status = excluded.status,
                    visited_json = excluded.visited_json,
                    queued_json = excluded.queued_json,
                    skipped_json = excluded.skipped_json,
                    updated_at = excluded.updated_at,
                    stopped_at = excluded.stopped_at,
                    last_error = excluded.last_error,
                    last_request_at = excluded.last_request_at
                """,
                (
                    status.browser_session_id,
                    status.investigation_session_id,
                    status.start_url,
                    status.status,
                    json.dumps(payload["policy"], ensure_ascii=False),
                    json.dumps(payload["visited_pages"], ensure_ascii=False),
                    json.dumps(payload["queued_urls"], ensure_ascii=False),
                    json.dumps(payload["skipped_urls"], ensure_ascii=False),
                    actor,
                    status.started_at.isoformat(),
                    status.updated_at.isoformat(),
                    status.stopped_at.isoformat() if status.stopped_at else None,
                    status.last_error,
                    stored_last_request,
                ),
            )

    def get(self, browser_session_id: str) -> BrowserSessionStatus | None:
        self._ensure_schema()
        with database.connect() as conn:
            row = conn.execute(
                "SELECT * FROM browser_sessions WHERE browser_session_id = ?",
                (browser_session_id,),
            ).fetchone()
        return self._row_to_status(row) if row is not None else None

    def get_last_request_at(self, browser_session_id: str) -> float | None:
        self._ensure_schema()
        with database.connect() as conn:
            row = conn.execute(
                "SELECT last_request_at FROM browser_sessions WHERE browser_session_id = ?",
                (browser_session_id,),
            ).fetchone()
        return row["last_request_at"] if row is not None else None

    def set_status(
        self,
        browser_session_id: str,
        status: BrowserSessionState,
        *,
        stopped_at: datetime | None = None,
        last_error: str | None = None,
    ) -> BrowserSessionStatus | None:
        current = self.get(browser_session_id)
        if current is None:
            return None
        updated = current.model_copy(
            update={
                "status": status,
                "updated_at": datetime.now(timezone.utc),
                "stopped_at": stopped_at,
                "last_error": current.last_error if last_error is None else last_error,
            }
        )
        self.save(updated)
        return updated

    def get_host_last_request(self, host: str) -> float | None:
        self._ensure_schema()
        with database.connect() as conn:
            row = conn.execute(
                "SELECT last_request_at FROM browser_host_throttle WHERE host = ?",
                (host,),
            ).fetchone()
        return row["last_request_at"] if row is not None else None

    def set_host_last_request(self, host: str, at: float) -> None:
        self._ensure_schema()
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO browser_host_throttle (host, last_request_at)
                VALUES (?, ?)
                ON CONFLICT(host) DO UPDATE SET
                    last_request_at = excluded.last_request_at
                """,
                (host, at),
            )

    @contextmanager
    def host_request_guard(
        self,
        host: str,
        *,
        min_delay_s: float,
        clock: Any,
        sleep: Any,
        deadline: float | None = None,
    ):
        """Serialize requests to one host across sessions with a minimum delay.

        The per-host lock is held across the wait and the caller's request so
        concurrent sessions cannot burst the same domain. The last request time
        is shared through SQLite, so the limit also holds across processes.
        """
        with _host_lock(host):
            last = self.get_host_last_request(host)
            if last is not None and min_delay_s > 0:
                wait = min_delay_s - (clock() - last)
                if wait > 0:
                    if deadline is not None and clock() + wait > deadline:
                        raise HostDelayBudgetExceeded(
                            "Total time budget would be exceeded while waiting "
                            "for the minimum request delay."
                        )
                    sleep(wait)
            self.set_host_last_request(host, clock())
            yield


browser_session_store = BrowserSessionStore()
