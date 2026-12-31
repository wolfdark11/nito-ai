import json
from datetime import datetime
from typing import Any

from app.active_testing.models import (
    ActiveTest,
    ActiveTestApproval,
    ActiveTestAudit,
    ActiveTestRequestRecord,
    ActiveTestRun,
)
from app.core.database import database


class ActiveTestStore:
    """Persist active test definitions, approvals, runs, requests and audit events."""

    @staticmethod
    def _dt(value: str | None) -> datetime | None:
        return datetime.fromisoformat(value) if value else None

    def _row_to_test(self, row) -> ActiveTest:
        return ActiveTest(
            test_id=row["test_id"],
            session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"],
            category=row["category"],
            title=row["title"],
            purpose=row["purpose"],
            expected_impact=row["expected_impact"],
            target_url=row["target_url"],
            method=row["method"],
            parameter=row["parameter"],
            request_limit=row["request_limit"],
            timeout_seconds=row["timeout_seconds"],
            max_response_bytes=row["max_response_bytes"],
            status=row["status"],
            plan_digest=row["plan_digest"],
            definition_version=row["definition_version"],
            parent_test_id=row["parent_test_id"],
            created_by=row["created_by"],
            updated_by=row["updated_by"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            approved_by=row["approved_by"],
            approved_at=self._dt(row["approved_at"]),
            approval_expires_at=self._dt(row["approval_expires_at"]),
            rejected_by=row["rejected_by"],
            rejected_at=self._dt(row["rejected_at"]),
            cancelled_by=row["cancelled_by"],
            cancelled_at=self._dt(row["cancelled_at"]),
            stop_reason=row["stop_reason"],
            request_count=row["request_count"],
            last_error=row["last_error"],
        )

    def _row_to_run(self, row) -> ActiveTestRun:
        return ActiveTestRun(
            run_id=row["run_id"],
            test_id=row["test_id"],
            session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"],
            status=row["status"],
            started_at=datetime.fromisoformat(row["started_at"]),
            completed_at=self._dt(row["completed_at"]),
            stop_reason=row["stop_reason"],
            request_count=row["request_count"],
            created_by=row["created_by"],
        )

    def _row_to_request(self, row) -> ActiveTestRequestRecord:
        return ActiveTestRequestRecord(
            request_id=row["request_id"],
            run_id=row["run_id"],
            test_id=row["test_id"],
            target_url=row["target_url"],
            method=row["method"],
            category=row["category"],
            status_code=row["status_code"],
            response_headers=json.loads(row["response_headers_json"] or "{}"),
            response_sha256=row["response_sha256"],
            response_bytes=row["response_bytes"],
            response_excerpt=row["response_excerpt"] if "response_excerpt" in row.keys() else "",
            observation_id=row["observation_id"] if "observation_id" in row.keys() else None,
            detection_status=row["detection_status"] if "detection_status" in row.keys() else "not_evaluated",
            confidence=row["confidence"] if "confidence" in row.keys() else 0,
            verification_status=row["verification_status"] if "verification_status" in row.keys() else "not_evaluated",
            module_details=json.loads(row["module_details_json"] or "{}") if "module_details_json" in row.keys() else {},
            outcome=row["outcome"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def insert_test(self, test: ActiveTest) -> None:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_tests (
                    test_id, session_id, hypothesis_id, category, title, purpose,
                    expected_impact, target_url, method, parameter, request_limit,
                    timeout_seconds, max_response_bytes, status, plan_digest,
                    definition_version, parent_test_id, created_by, updated_by,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    test.test_id,
                    test.session_id,
                    test.hypothesis_id,
                    test.category,
                    test.title,
                    test.purpose,
                    test.expected_impact,
                    test.target_url,
                    test.method,
                    test.parameter,
                    test.request_limit,
                    test.timeout_seconds,
                    test.max_response_bytes,
                    test.status,
                    test.plan_digest,
                    test.definition_version,
                    test.parent_test_id,
                    test.created_by,
                    test.updated_by,
                    test.created_at.isoformat(),
                    test.updated_at.isoformat(),
                ),
            )

    def get_test(self, test_id: str) -> ActiveTest | None:
        with database.connect() as conn:
            row = conn.execute(
                "SELECT * FROM active_tests WHERE test_id = ?", (test_id,)
            ).fetchone()
        return self._row_to_test(row) if row is not None else None

    def list_tests(
        self,
        *,
        session_id: str | None = None,
        status: str | None = None,
        category: str | None = None,
        limit: int = 100,
    ) -> list[ActiveTest]:
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if category:
            clauses.append("category = ?")
            params.append(category)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with database.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM active_tests {where}
                ORDER BY created_at DESC, test_id DESC
                LIMIT ?
                """,
                (*params, limit),
            ).fetchall()
        return [self._row_to_test(row) for row in rows]

    def update_test(self, test_id: str, fields: dict[str, Any]) -> None:
        allowed = {
            "category",
            "title",
            "purpose",
            "expected_impact",
            "target_url",
            "method",
            "parameter",
            "request_limit",
            "timeout_seconds",
            "max_response_bytes",
            "plan_digest",
            "definition_version",
            "status",
            "updated_by",
            "updated_at",
            "approved_by",
            "approved_at",
            "approval_expires_at",
            "rejected_by",
            "rejected_at",
            "cancelled_by",
            "cancelled_at",
            "stop_reason",
            "request_count",
            "last_error",
        }
        assignments = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                raise ValueError(f"Unsupported active test field: {key}")
            assignments.append(f"{key} = ?")
            if isinstance(value, datetime):
                value = value.isoformat()
            params.append(value)
        if not assignments:
            return
        params.append(test_id)
        with database.connect() as conn:
            conn.execute(
                f"UPDATE active_tests SET {', '.join(assignments)} WHERE test_id = ?",
                tuple(params),
            )

    def add_approval(
        self,
        *,
        approval_id: str,
        test_id: str,
        plan_digest: str,
        principal: str,
        decision: str,
        note: str,
        created_at: datetime,
    ) -> None:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_test_approvals (
                    approval_id, test_id, plan_digest, principal, decision,
                    note, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    test_id,
                    plan_digest,
                    principal,
                    decision,
                    note,
                    created_at.isoformat(),
                ),
            )

    def latest_approval(self, test_id: str) -> ActiveTestApproval | None:
        with database.connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM active_test_approvals
                WHERE test_id = ?
                ORDER BY created_at DESC, approval_id DESC
                LIMIT 1
                """,
                (test_id,),
            ).fetchone()
        if row is None:
            return None
        return ActiveTestApproval(
            approval_id=row["approval_id"],
            test_id=row["test_id"],
            plan_digest=row["plan_digest"],
            principal=row["principal"],
            decision=row["decision"],
            note=row["note"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def add_audit(
        self,
        *,
        audit_id: str,
        test_id: str | None,
        action: str,
        principal: str,
        decision: str,
        detail: dict[str, Any],
        created_at: datetime,
    ) -> None:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_test_audit (
                    audit_id, test_id, action, principal, decision,
                    detail_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    test_id,
                    action,
                    principal,
                    decision,
                    json.dumps(detail, ensure_ascii=False, separators=(",", ":")),
                    created_at.isoformat(),
                ),
            )

    def list_audit(
        self, *, test_id: str | None = None, limit: int = 200
    ) -> list[ActiveTestAudit]:
        with database.connect() as conn:
            if test_id:
                rows = conn.execute(
                    """
                    SELECT * FROM active_test_audit WHERE test_id = ?
                    ORDER BY created_at ASC, audit_id ASC LIMIT ?
                    """,
                    (test_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM active_test_audit
                    ORDER BY created_at DESC, audit_id DESC LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [
            ActiveTestAudit(
                audit_id=row["audit_id"],
                test_id=row["test_id"],
                action=row["action"],
                principal=row["principal"],
                decision=row["decision"],
                detail=json.loads(row["detail_json"] or "{}"),
                created_at=datetime.fromisoformat(row["created_at"]),
            )
            for row in rows
        ]

    def create_run(
        self,
        *,
        run_id: str,
        test_id: str,
        session_id: str,
        hypothesis_id: str,
        status: str,
        started_at: datetime,
        created_by: str,
    ) -> ActiveTestRun:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_test_runs (
                    run_id, test_id, session_id, hypothesis_id, status,
                    started_at, request_count, created_by
                )
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    run_id,
                    test_id,
                    session_id,
                    hypothesis_id,
                    status,
                    started_at.isoformat(),
                    created_by,
                ),
            )
        return ActiveTestRun(
            run_id=run_id,
            test_id=test_id,
            session_id=session_id,
            hypothesis_id=hypothesis_id,
            status=status,
            started_at=started_at,
            request_count=0,
            created_by=created_by,
        )

    def claim_run(
        self,
        *,
        run_id: str,
        test_id: str,
        principal: str,
        max_concurrent: int,
        started_at: datetime,
    ) -> ActiveTestRun:
        """Atomically claim an approved test and create its only running run."""
        with database.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT session_id, hypothesis_id, status FROM active_tests WHERE test_id = ?",
                (test_id,),
            ).fetchone()
            if row is None:
                raise LookupError("Active test not found")
            if row["status"] != "approved":
                raise ValueError("explicit_approval_required")
            running = conn.execute(
                "SELECT COUNT(*) AS count FROM active_test_runs WHERE status = 'running'"
            ).fetchone()
            if int(running["count"]) >= max_concurrent:
                raise ValueError("concurrency_limit_reached")
            duplicate = conn.execute(
                "SELECT 1 FROM active_test_runs WHERE test_id = ? AND status = 'running'",
                (test_id,),
            ).fetchone()
            if duplicate is not None:
                raise ValueError("duplicate_execution")
            updated = conn.execute(
                """
                UPDATE active_tests
                SET status = 'running', updated_by = ?, updated_at = ?,
                    stop_reason = NULL, last_error = NULL, request_count = 0
                WHERE test_id = ? AND status = 'approved'
                """,
                (principal, started_at.isoformat(), test_id),
            )
            if updated.rowcount != 1:
                raise ValueError("explicit_approval_required")
            conn.execute(
                """
                INSERT INTO active_test_runs (
                    run_id, test_id, session_id, hypothesis_id, status,
                    started_at, request_count, created_by
                )
                VALUES (?, ?, ?, ?, 'running', ?, 0, ?)
                """,
                (
                    run_id,
                    test_id,
                    row["session_id"],
                    row["hypothesis_id"],
                    started_at.isoformat(),
                    principal,
                ),
            )
        return ActiveTestRun(
            run_id=run_id,
            test_id=test_id,
            session_id=row["session_id"],
            hypothesis_id=row["hypothesis_id"],
            status="running",
            started_at=started_at,
            request_count=0,
            created_by=principal,
        )

    def update_run(self, run_id: str, fields: dict[str, Any]) -> None:
        allowed = {
            "status",
            "completed_at",
            "stop_reason",
            "request_count",
        }
        assignments = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                raise ValueError(f"Unsupported active run field: {key}")
            assignments.append(f"{key} = ?")
            if isinstance(value, datetime):
                value = value.isoformat()
            params.append(value)
        if not assignments:
            return
        params.append(run_id)
        with database.connect() as conn:
            conn.execute(
                f"UPDATE active_test_runs SET {', '.join(assignments)} WHERE run_id = ?",
                tuple(params),
            )

    def get_run(self, run_id: str) -> ActiveTestRun | None:
        with database.connect() as conn:
            row = conn.execute(
                "SELECT * FROM active_test_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        return self._row_to_run(row) if row is not None else None

    def list_runs(self, test_id: str) -> list[ActiveTestRun]:
        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM active_test_runs WHERE test_id = ?
                ORDER BY started_at DESC, run_id DESC
                """,
                (test_id,),
            ).fetchall()
        return [self._row_to_run(row) for row in rows]

    def count_running_runs(self) -> int:
        with database.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS count FROM active_test_runs WHERE status = 'running'"
            ).fetchone()
        return int(row["count"]) if row is not None else 0

    def add_request(
        self,
        *,
        request_id: str,
        run_id: str,
        test_id: str,
        target_url: str,
        method: str,
        category: str,
        status_code: int | None,
        response_headers: dict[str, str],
        response_sha256: str | None,
        response_bytes: int,
        response_excerpt: str = "",
        observation_id: str | None = None,
        outcome: str,
        created_at: datetime,
    ) -> ActiveTestRequestRecord:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_test_requests (
                    request_id, run_id, test_id, target_url, method, category,
                    status_code, response_headers_json, response_sha256,
                    response_bytes, response_excerpt, observation_id,
                    outcome, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    run_id,
                    test_id,
                    target_url,
                    method,
                    category,
                    status_code,
                    json.dumps(response_headers, ensure_ascii=False, separators=(",", ":")),
                    response_sha256,
                    response_bytes,
                    response_excerpt,
                    observation_id,
                    outcome,
                    created_at.isoformat(),
                ),
            )
        return ActiveTestRequestRecord(
            request_id=request_id,
            run_id=run_id,
            test_id=test_id,
            target_url=target_url,
            method=method,
            category=category,
            status_code=status_code,
            response_headers=response_headers,
            response_sha256=response_sha256,
            response_bytes=response_bytes,
            response_excerpt=response_excerpt,
            observation_id=observation_id,
            outcome=outcome,
            created_at=created_at,
        )

    def update_request_result(
        self,
        request_id: str,
        *,
        detection_status: str,
        confidence: int,
        verification_status: str,
        module_details: dict[str, Any],
    ) -> None:
        with database.connect() as conn:
            conn.execute(
                """
                UPDATE active_test_requests
                SET detection_status = ?, confidence = ?, verification_status = ?,
                    module_details_json = ?
                WHERE request_id = ?
                """,
                (
                    detection_status,
                    confidence,
                    verification_status,
                    json.dumps(module_details, ensure_ascii=False, separators=(",", ":")),
                    request_id,
                ),
            )

    def list_requests(self, test_id: str) -> list[ActiveTestRequestRecord]:
        with database.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM active_test_requests WHERE test_id = ?
                ORDER BY created_at ASC, request_id ASC
                """,
                (test_id,),
            ).fetchall()
        return [self._row_to_request(row) for row in rows]

    def set_control(self, key: str, value: str, principal: str, updated_at: datetime) -> None:
        with database.connect() as conn:
            conn.execute(
                """
                INSERT INTO active_testing_controls (
                    control_key, control_value, updated_by, updated_at
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(control_key) DO UPDATE SET
                    control_value = excluded.control_value,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at
                """,
                (key, value, principal, updated_at.isoformat()),
            )

    def get_control(self, key: str) -> str | None:
        with database.connect() as conn:
            row = conn.execute(
                "SELECT control_value FROM active_testing_controls WHERE control_key = ?",
                (key,),
            ).fetchone()
        return row["control_value"] if row is not None else None

    def stats(self, session_id: str | None = None) -> dict[str, Any]:
        params: tuple[Any, ...] = (session_id,) if session_id else ()
        where = "WHERE session_id = ?" if session_id else ""
        with database.connect() as conn:
            status_rows = conn.execute(
                f"SELECT status, COUNT(*) AS count FROM active_tests {where} GROUP BY status",
                params,
            ).fetchall()
            run_rows = conn.execute(
                f"""
                SELECT status, COUNT(*) AS count FROM active_test_runs
                {'WHERE session_id = ?' if session_id else ''}
                GROUP BY status
                """,
                params,
            ).fetchall()
            request_row = conn.execute(
                f"""
                SELECT COUNT(*) AS count FROM active_test_requests r
                JOIN active_test_runs u ON u.run_id = r.run_id
                {'WHERE u.session_id = ?' if session_id else ''}
                """,
                params,
            ).fetchone()
            scope_alerts = conn.execute(
                f"""
                SELECT COUNT(*) AS count FROM active_test_audit
                {'WHERE action = ? AND' if session_id else 'WHERE'}
                action = 'scope_violation'
                """
                if not session_id
                else """
                SELECT COUNT(*) AS count FROM active_test_audit
                WHERE action = 'scope_violation'
                """,
                (),
            ).fetchone()
        return {
            "tests_by_status": {row["status"]: row["count"] for row in status_rows},
            "runs_by_status": {row["status"]: row["count"] for row in run_rows},
            "request_count": int(request_row["count"]) if request_row else 0,
            "scope_violations": int(scope_alerts["count"]) if scope_alerts else 0,
        }

    def overview_stats(self, session_id: str | None = None) -> dict[str, Any]:
        where_test = "WHERE session_id = ?" if session_id else ""
        params: tuple[Any, ...] = (session_id,) if session_id else ()
        with database.connect() as conn:
            test_rows = conn.execute(
                f"SELECT status, COUNT(*) AS count FROM active_tests {where_test} GROUP BY status",
                params,
            ).fetchall()
            run_rows = conn.execute(
                f"SELECT status, COUNT(*) AS count FROM active_test_runs {where_test} GROUP BY status",
                params,
            ).fetchall()
            request_row = conn.execute(
                f"""
                SELECT COUNT(*) AS count FROM active_test_requests r
                JOIN active_tests t ON t.test_id = r.test_id
                {'WHERE t.session_id = ?' if session_id else ''}
                """,
                params,
            ).fetchone()
            violation_row = conn.execute(
                f"""
                SELECT COUNT(*) AS count FROM active_test_audit a
                JOIN active_tests t ON t.test_id = a.test_id
                WHERE a.action = 'scope_violation'
                {'AND t.session_id = ?' if session_id else ''}
                """,
                params,
            ).fetchone()
        return {
            "tests_by_status": {row["status"]: row["count"] for row in test_rows},
            "runs_by_status": {row["status"]: row["count"] for row in run_rows},
            "total_tests": sum(row["count"] for row in test_rows),
            "total_runs": sum(row["count"] for row in run_rows),
            "request_count": int(request_row["count"]) if request_row else 0,
            "scope_violations": int(violation_row["count"]) if violation_row else 0,
        }

    def list_scope_violations(
        self, session_id: str | None = None, limit: int = 50
    ) -> list[ActiveTestAudit]:
        with database.connect() as conn:
            params: list[Any] = []
            session_clause = ""
            if session_id:
                session_clause = "AND t.session_id = ?"
                params.append(session_id)
            params.append(limit)
            rows = conn.execute(
                f"""
                SELECT a.* FROM active_test_audit a
                JOIN active_tests t ON t.test_id = a.test_id
                WHERE a.action = 'scope_violation' {session_clause}
                ORDER BY a.created_at DESC, a.audit_id DESC LIMIT ?
                """,
                tuple(params),
            ).fetchall()
        return [
            ActiveTestAudit(
                audit_id=row["audit_id"],
                test_id=row["test_id"],
                action=row["action"],
                principal=row["principal"],
                decision=row["decision"],
                detail=json.loads(row["detail_json"] or "{}"),
                created_at=datetime.fromisoformat(row["created_at"]),
            )
            for row in rows
        ]

    def recover_interrupted_runs(self) -> int:
        """Mark persisted running tests/runs as blocked after a restart."""
        from datetime import timezone

        now = datetime.now(timezone.utc).isoformat()
        with database.connect() as conn:
            rows = conn.execute(
                "SELECT run_id, test_id FROM active_test_runs WHERE status = 'running'"
            ).fetchall()
            for row in rows:
                conn.execute(
                    """
                    UPDATE active_test_runs
                    SET status = 'blocked', completed_at = ?,
                        stop_reason = 'recovered_interrupted_run'
                    WHERE run_id = ?
                    """,
                    (now, row["run_id"]),
                )
                conn.execute(
                    """
                    UPDATE active_tests
                    SET status = 'blocked', stop_reason = 'recovered_interrupted_run',
                        updated_at = ?
                    WHERE test_id = ? AND status = 'running'
                    """,
                    (now, row["test_id"]),
                )
        return len(rows)


active_test_store = ActiveTestStore()
