import sqlite3
from contextlib import contextmanager
from pathlib import Path


class Database:

    def __init__(self):
        self.db_path = (
            Path(__file__).resolve().parents[2]
            / "data"
            / "nito.db"
        )

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(
            self.db_path,
            timeout=10
        )

        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")

        try:
            yield conn
            conn.commit()

        except Exception:
            conn.rollback()
            raise

        finally:
            conn.close()

    def _migrate_investigation_tables(self) -> None:
        """Apply additive migrations for older investigation memory databases."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            observations = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' "
                "AND name = 'investigation_observations'"
            ).fetchone()
            if observations is not None and "'dns_asset'" not in (
                observations["sql"] or ""
            ):
                conn.execute("PRAGMA foreign_keys = OFF")
                conn.execute("BEGIN")
                conn.execute(
                    """
                    CREATE TABLE investigation_observations_new (
                        observation_id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        kind TEXT NOT NULL
                            CHECK(kind IN ('page', 'feature', 'form', 'dns_asset')),
                        target TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        data_json TEXT NOT NULL DEFAULT '{}',
                        recorded_by TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (session_id)
                            REFERENCES orchestration_sessions(session_id)
                            ON DELETE RESTRICT
                    )
                    """
                )
                conn.execute(
                    """
                    INSERT INTO investigation_observations_new (
                        observation_id, session_id, kind, target, summary,
                        data_json, recorded_by, created_at
                    )
                    SELECT observation_id, session_id, kind, target, summary,
                           data_json, recorded_by, created_at
                    FROM investigation_observations
                    """
                )
                conn.execute("DROP TABLE investigation_observations")
                conn.execute(
                    "ALTER TABLE investigation_observations_new "
                    "RENAME TO investigation_observations"
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS
                    idx_investigation_observations_session
                    ON investigation_observations(
                        session_id, created_at DESC, observation_id DESC
                    )
                    """
                )
                conn.commit()

            hypotheses = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name = 'investigation_hypotheses'"
            ).fetchone()
            if hypotheses is not None:
                columns = {
                    row["name"]
                    for row in conn.execute(
                        "PRAGMA table_info(investigation_hypotheses)"
                    ).fetchall()
                }
                for column, definition in (
                    ("rule_id", "TEXT NOT NULL DEFAULT ''"),
                    ("origin", "TEXT NOT NULL DEFAULT 'operator'"),
                    ("fingerprint", "TEXT"),
                ):
                    if column not in columns:
                        conn.execute(
                            f"ALTER TABLE investigation_hypotheses "
                            f"ADD COLUMN {column} {definition}"
                        )
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _migrate_active_testing_tables(self) -> None:
        """Apply additive migrations for older active testing tables."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            requests = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name = 'active_test_requests'"
            ).fetchone()
            if requests is not None:
                columns = {
                    row["name"]
                    for row in conn.execute(
                        "PRAGMA table_info(active_test_requests)"
                    ).fetchall()
                }
                if "observation_id" not in columns:
                    conn.execute(
                        "ALTER TABLE active_test_requests ADD COLUMN observation_id TEXT"
                    )
                if "response_excerpt" not in columns:
                    conn.execute(
                        "ALTER TABLE active_test_requests ADD COLUMN "
                        "response_excerpt TEXT NOT NULL DEFAULT ''"
                    )
                for column, definition in (
                    ("detection_status", "TEXT NOT NULL DEFAULT 'not_evaluated'"),
                    ("confidence", "INTEGER NOT NULL DEFAULT 0"),
                    ("verification_status", "TEXT NOT NULL DEFAULT 'not_evaluated'"),
                    ("module_details_json", "TEXT NOT NULL DEFAULT '{}'"),
                ):
                    if column not in columns:
                        conn.execute(
                            f"ALTER TABLE active_test_requests ADD COLUMN {column} {definition}"
                        )
                conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self):
        self._migrate_investigation_tables()
        self._migrate_active_testing_tables()
        with self.connect() as conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    agent_id TEXT,

                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK(status IN (
                            'pending',
                            'queued',
                            'running',
                            'completed',
                            'failed',
                            'cancelled'
                        )),

                    input TEXT NOT NULL DEFAULT '{}',
                    result TEXT,
                    error TEXT,

                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,

                    FOREIGN KEY (agent_id)
                        REFERENCES agents(id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_tasks_status
                ON tasks(status)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_tasks_agent_id
                ON tasks(agent_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_tasks_created_at_id
                ON tasks(created_at DESC, id DESC)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_tasks_status_created_at_id
                ON tasks(status, created_at DESC, id DESC)
            """)

            duplicate_active_agents = conn.execute(
                """
                SELECT agent_id, COUNT(*) AS active_count
                FROM tasks
                WHERE agent_id IS NOT NULL
                  AND status = 'running'
                GROUP BY agent_id
                HAVING COUNT(*) > 1
                """
            ).fetchall()
            if duplicate_active_agents:
                duplicate_ids = ", ".join(
                    row["agent_id"] for row in duplicate_active_agents
                )
                raise RuntimeError(
                    "Cannot enforce one running task per agent; resolve existing "
                    f"running task conflicts for: {duplicate_ids}"
                )

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                idx_tasks_one_running_task_per_agent
                ON tasks(agent_id)
                WHERE agent_id IS NOT NULL
                  AND status = 'running'
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS execution_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,

                    task_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,

                    status TEXT NOT NULL
                        CHECK(status IN (
                            'running',
                            'completed',
                            'failed',
                            'cancelled'
                        )),

                    started_at TEXT NOT NULL,
                    completed_at TEXT,

                    result TEXT,
                    error TEXT,

                    FOREIGN KEY (task_id)
                        REFERENCES tasks(id)
                        ON DELETE CASCADE,

                    FOREIGN KEY (agent_id)
                        REFERENCES agents(id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_execution_history_task_id
                ON execution_history(task_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_execution_history_agent_id
                ON execution_history(agent_id)
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS
                prevent_task_delete_with_execution_history
                BEFORE DELETE ON tasks
                WHEN EXISTS (
                    SELECT 1
                    FROM execution_history
                    WHERE task_id = OLD.id
                )
                BEGIN
                    SELECT RAISE(
                        ABORT,
                        'Cannot delete a task with execution history'
                    );
                END
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_plans (
                    plan_id TEXT PRIMARY KEY,
                    plan_json TEXT NOT NULL,
                    status TEXT NOT NULL
                        CHECK(status IN ('pending_approval')),
                    created_at TEXT NOT NULL
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_orchestration_plans_created_at
                ON orchestration_plans(created_at)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS plan_approvals (
                    plan_id TEXT PRIMARY KEY,
                    approved_by TEXT NOT NULL,
                    approval_note TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    FOREIGN KEY (plan_id)
                        REFERENCES orchestration_plans(plan_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS
                prevent_plan_approval_update
                BEFORE UPDATE ON plan_approvals
                BEGIN
                    SELECT RAISE(ABORT, 'Plan approval audit records are immutable');
                END
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS
                prevent_plan_approval_delete
                BEFORE DELETE ON plan_approvals
                BEGIN
                    SELECT RAISE(ABORT, 'Plan approval audit records are immutable');
                END
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_sessions (
                    session_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('prepared')),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (plan_id)
                        REFERENCES orchestration_plans(plan_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_orchestration_sessions_plan_id
                ON orchestration_sessions(plan_id)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_session_steps (
                    session_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    action TEXT NOT NULL,
                    depends_on_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('ready', 'blocked')),
                    PRIMARY KEY (session_id, step_id),
                    UNIQUE (session_id, position),
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_session_runs (
                    run_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    status TEXT NOT NULL
                        CHECK(status IN ('ready', 'running', 'completed', 'failed')),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_orchestration_session_runs_session_id
                ON orchestration_session_runs(session_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_orchestration_session_runs_created_at
                ON orchestration_session_runs(created_at DESC, run_id DESC)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_session_run_steps (
                    run_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    position INTEGER NOT NULL,
                    depends_on_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN (
                        'ready', 'blocked', 'running',
                        'completed', 'failed', 'skipped'
                    )),
                    error TEXT,
                    PRIMARY KEY (run_id, step_id),
                    UNIQUE (run_id, position),
                    FOREIGN KEY (run_id)
                        REFERENCES orchestration_session_runs(run_id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS orchestration_step_tasks (
                    run_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    task_id TEXT NOT NULL UNIQUE,
                    PRIMARY KEY (run_id, step_id),
                    FOREIGN KEY (run_id, step_id)
                        REFERENCES orchestration_session_run_steps(run_id, step_id)
                        ON DELETE CASCADE,
                    FOREIGN KEY (task_id)
                        REFERENCES tasks(id)
                        ON DELETE RESTRICT
                )
            """)









            conn.execute("""
                CREATE TABLE IF NOT EXISTS investigation_observations (
                    observation_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    kind TEXT NOT NULL
                        CHECK(kind IN ('page', 'feature', 'form', 'dns_asset')),
                    target TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    data_json TEXT NOT NULL DEFAULT '{}',
                    recorded_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_investigation_observations_session
                ON investigation_observations(
                    session_id, created_at DESC, observation_id DESC
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS investigation_hypotheses (
                    hypothesis_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    category TEXT NOT NULL
                        CHECK(category IN (
                            'authentication',
                            'authorization',
                            'input_validation',
                            'file_handling',
                            'business_logic',
                            'api_security',
                            'configuration',
                            'information_disclosure'
                        )),
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    rationale TEXT NOT NULL,
                    required_evidence TEXT NOT NULL DEFAULT '',
                    confidence INTEGER NOT NULL DEFAULT 0
                        CHECK(confidence BETWEEN 0 AND 100),
                    status TEXT NOT NULL DEFAULT 'discovered'
                        CHECK(status IN (
                            'discovered',
                            'under_review',
                            'needs_evidence',
                            'verified',
                            'rejected',
                            'inconclusive'
                        )),
                    rule_id TEXT NOT NULL DEFAULT '',
                    origin TEXT NOT NULL DEFAULT 'operator',
                    fingerprint TEXT,
                    created_by TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                idx_investigation_hypotheses_fingerprint
                ON investigation_hypotheses(session_id, fingerprint)
                WHERE fingerprint IS NOT NULL
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_investigation_hypotheses_session
                ON investigation_hypotheses(
                    session_id, created_at DESC, hypothesis_id DESC
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS investigation_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    observation_id TEXT,
                    kind TEXT NOT NULL
                        CHECK(kind IN (
                            'http_response',
                            'configuration_snapshot',
                            'source_review',
                            'imported_finding',
                            'operator_note'
                        )),
                    stance TEXT NOT NULL
                        CHECK(stance IN ('supports', 'contradicts', 'context')),
                    provenance TEXT NOT NULL
                        CHECK(provenance IN (
                            'observed',
                            'operator_supplied',
                            'inferred'
                        )),
                    summary TEXT NOT NULL,
                    content_json TEXT NOT NULL DEFAULT '{}',
                    recorded_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY (hypothesis_id)
                        REFERENCES investigation_hypotheses(hypothesis_id)
                        ON DELETE CASCADE,
                    FOREIGN KEY (observation_id)
                        REFERENCES investigation_observations(observation_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_investigation_evidence_hypothesis
                ON investigation_evidence(
                    hypothesis_id, created_at ASC, evidence_id ASC
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_investigation_evidence_session
                ON investigation_evidence(session_id)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS
                investigation_hypothesis_verifications (
                    verification_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    verifier TEXT NOT NULL,
                    verdict TEXT NOT NULL
                        CHECK(verdict IN ('passed', 'failed', 'inconclusive')),
                    method TEXT NOT NULL,
                    checked_observation_ids_json TEXT NOT NULL DEFAULT '[]',
                    evidence_digest TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY (hypothesis_id)
                        REFERENCES investigation_hypotheses(hypothesis_id)
                        ON DELETE CASCADE
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_investigation_verifications_hypothesis
                ON investigation_hypothesis_verifications(
                    hypothesis_id, created_at ASC, verification_id ASC
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_tests (
                    test_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    expected_impact TEXT NOT NULL DEFAULT '',
                    target_url TEXT NOT NULL,
                    method TEXT NOT NULL DEFAULT 'GET'
                        CHECK(method IN ('GET', 'HEAD')),
                    parameter TEXT,
                    request_limit INTEGER NOT NULL
                        CHECK(request_limit BETWEEN 1 AND 3),
                    timeout_seconds REAL NOT NULL
                        CHECK(timeout_seconds > 0 AND timeout_seconds <= 15),
                    max_response_bytes INTEGER NOT NULL
                        CHECK(max_response_bytes BETWEEN 1024 AND 65536),
                    status TEXT NOT NULL CHECK(status IN (
                        'draft', 'pending_approval', 'approved', 'running',
                        'completed', 'failed', 'cancelled', 'blocked'
                    )),
                    plan_digest TEXT NOT NULL,
                    definition_version INTEGER NOT NULL DEFAULT 1,
                    parent_test_id TEXT,
                    created_by TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    approved_by TEXT,
                    approved_at TEXT,
                    approval_expires_at TEXT,
                    rejected_by TEXT,
                    rejected_at TEXT,
                    cancelled_by TEXT,
                    cancelled_at TEXT,
                    stop_reason TEXT,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY (hypothesis_id)
                        REFERENCES investigation_hypotheses(hypothesis_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_active_tests_session
                ON active_tests(session_id, created_at DESC, test_id DESC)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_active_tests_status
                ON active_tests(status, created_at DESC)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_test_approvals (
                    approval_id TEXT PRIMARY KEY,
                    test_id TEXT NOT NULL,
                    plan_digest TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    decision TEXT NOT NULL
                        CHECK(decision IN ('approved', 'rejected')),
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (test_id)
                        REFERENCES active_tests(test_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_active_test_approval_update
                BEFORE UPDATE ON active_test_approvals
                BEGIN
                    SELECT RAISE(ABORT, 'Active test approval records are immutable');
                END
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_active_test_approval_delete
                BEFORE DELETE ON active_test_approvals
                BEGIN
                    SELECT RAISE(ABORT, 'Active test approval records are immutable');
                END
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_test_runs (
                    run_id TEXT PRIMARY KEY,
                    test_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    hypothesis_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN (
                        'running', 'completed', 'failed', 'cancelled', 'blocked'
                    )),
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    stop_reason TEXT,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL,
                    FOREIGN KEY (test_id)
                        REFERENCES active_tests(test_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY (session_id)
                        REFERENCES orchestration_sessions(session_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_active_test_runs_test
                ON active_test_runs(test_id, started_at DESC, run_id DESC)
            """)

            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                idx_active_test_runs_one_running_per_test
                ON active_test_runs(test_id) WHERE status = 'running'
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_test_requests (
                    request_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    test_id TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    method TEXT NOT NULL,
                    category TEXT NOT NULL,
                    status_code INTEGER,
                    response_headers_json TEXT NOT NULL DEFAULT '{}',
                    response_sha256 TEXT,
                    response_bytes INTEGER NOT NULL DEFAULT 0,
                    response_excerpt TEXT NOT NULL DEFAULT '',
                    observation_id TEXT,
                    detection_status TEXT NOT NULL DEFAULT 'not_evaluated',
                    confidence INTEGER NOT NULL DEFAULT 0,
                    verification_status TEXT NOT NULL DEFAULT 'not_evaluated',
                    module_details_json TEXT NOT NULL DEFAULT '{}',
                    outcome TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (run_id)
                        REFERENCES active_test_runs(run_id)
                        ON DELETE RESTRICT,
                    FOREIGN KEY (test_id)
                        REFERENCES active_tests(test_id)
                        ON DELETE RESTRICT
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_active_test_requests_test
                ON active_test_requests(test_id, created_at ASC, request_id ASC)
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_test_audit (
                    audit_id TEXT PRIMARY KEY,
                    test_id TEXT,
                    action TEXT NOT NULL,
                    principal TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_active_test_audit_test
                ON active_test_audit(test_id, created_at ASC, audit_id ASC)
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_active_test_audit_update
                BEFORE UPDATE ON active_test_audit
                BEGIN
                    SELECT RAISE(ABORT, 'Active test audit records are immutable');
                END
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS prevent_active_test_audit_delete
                BEFORE DELETE ON active_test_audit
                BEGIN
                    SELECT RAISE(ABORT, 'Active test audit records are immutable');
                END
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS active_testing_controls (
                    control_key TEXT PRIMARY KEY,
                    control_value TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)


database = Database()
