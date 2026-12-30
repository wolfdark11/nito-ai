import sqlite3

from app.core.database import database


def test_stage4_migration_preserves_rows_and_adds_schema(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE investigation_observations (
            observation_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('page', 'feature', 'form')),
            target TEXT NOT NULL,
            summary TEXT NOT NULL,
            data_json TEXT NOT NULL DEFAULT '{}',
            recorded_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO investigation_observations (
            observation_id, session_id, kind, target, summary, data_json,
            recorded_by, created_at
        )
        VALUES ('old-obs', 'old-session', 'page', 'app.example.test',
                'Old page', '{}', 'operator-1', '2026-12-24T00:00:00Z')
        """
    )
    conn.execute(
        """
        CREATE TABLE investigation_hypotheses (
            hypothesis_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            rationale TEXT NOT NULL,
            required_evidence TEXT NOT NULL DEFAULT '',
            confidence INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'discovered',
            created_by TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO investigation_hypotheses (
            hypothesis_id, session_id, category, title, description,
            rationale, required_evidence, confidence, status, created_by,
            updated_by, created_at, updated_at
        )
        VALUES ('old-hyp', 'old-session', 'configuration', 'Old hypothesis',
                '', 'Old rationale', '', 10, 'discovered', 'operator-1',
                'operator-1', '2026-12-24T00:00:00Z', '2026-12-24T00:00:00Z')
        """
    )
    conn.commit()
    conn.close()

    original_path = database.db_path
    try:
        database.db_path = db_path
        database.initialize()
        with database.connect() as check:
            obs_sql = check.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'table' "
                "AND name = 'investigation_observations'"
            ).fetchone()["sql"]
            assert "'dns_asset'" in obs_sql
            old_row = check.execute(
                "SELECT * FROM investigation_observations "
                "WHERE observation_id = 'old-obs'"
            ).fetchone()
            assert old_row is not None
            columns = {
                row["name"]
                for row in check.execute(
                    "PRAGMA table_info(investigation_hypotheses)"
                ).fetchall()
            }
            assert {"rule_id", "origin", "fingerprint"}.issubset(columns)
            old_hyp = check.execute(
                "SELECT rule_id, origin FROM investigation_hypotheses "
                "WHERE hypothesis_id = 'old-hyp'"
            ).fetchone()
            assert old_hyp["rule_id"] == ""
            assert old_hyp["origin"] == "operator"
            verification_table = check.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' "
                "AND name = 'investigation_hypothesis_verifications'"
            ).fetchone()
            assert verification_table is not None
            check.execute(
                "INSERT INTO orchestration_plans "
                "(plan_id, plan_json, status, created_at) "
                "VALUES ('old-plan', '{}', 'pending_approval', "
                "'2026-12-24T00:00:00Z')"
            )
            check.execute(
                "INSERT INTO orchestration_sessions "
                "(session_id, plan_id, status, created_at) "
                "VALUES ('old-session', 'old-plan', 'prepared', "
                "'2026-12-24T00:00:00Z')"
            )
            check.execute(
                """
                INSERT INTO investigation_observations (
                    observation_id, session_id, kind, target, summary,
                    data_json, recorded_by, created_at
                )
                VALUES ('new-dns', 'old-session', 'dns_asset',
                        'app.example.test', 'DNS asset', '{}',
                        'operator-1', '2026-12-30T00:00:00Z')
                """
            )
    finally:
        database.db_path = original_path
