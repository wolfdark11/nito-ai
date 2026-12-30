import json
from pathlib import Path

import pytest
from fastapi import HTTPException

from app.agents.asset_inventory import AGENT_ID as ASSET_INVENTORY_AGENT_ID
from app.agents.registry import Agent, registry
from app.api.passive_hypotheses import (
    import_asset_inventory_task,
    run_passive_analysis,
    verify_passive_hypothesis,
)
from app.core.database import database
from app.core.scope import SCOPE_ENV_VAR
from app.models.investigation import HypothesisCreate
from app.models.passive_analysis import AssetInventoryBridgeRequest
from app.models.plan import ExecutionPlan
from app.models.task import TaskCreate
from app.services.browser_fixture import FixtureDocumentFetcher
from app.services.browser_research import BrowserResearch
from app.services.investigation_memory import investigation_memory
from app.services.plan_session_store import plan_session_store
from app.services.plan_store import plan_store
from app.services.task_manager import task_manager


FIXTURE_DIR = Path(__file__).parent / "fixtures" / "passive"


@pytest.fixture
def allowed_scope(monkeypatch):
    monkeypatch.setenv(
        SCOPE_ENV_VAR,
        "app.example.test,www.app.example.test,cdn.app.example.test",
    )


@pytest.fixture
def session_id(allowed_scope):
    plan = ExecutionPlan.model_validate(
        {
            "plan_id": "passive-api-plan",
            "goal": "Review an authorized web application",
            "authorized_scope": "app.example.test only",
            "authorization_confirmed": True,
            "steps": [
                {
                    "id": "headers",
                    "title": "Review security headers",
                    "action": "web_security_headers",
                }
            ],
        }
    )
    plan_store.create(plan)
    plan_store.approve(
        plan.plan_id,
        approved_by="operator-1",
        approval_note="Reviewed ownership and authorized scope",
    )
    return plan_session_store.create(plan.plan_id).session_id


def _record_fixture(session_id: str, page: str) -> None:
    url = f"https://app.example.test/{page}"
    with FixtureDocumentFetcher(FIXTURE_DIR) as fetcher:
        result = fetcher.fetch(url)
    BrowserResearch().record_document(
        session_id,
        url=result.url,
        html=result.html,
        recorded_by="operator-1",
        headers=result.headers,
        request_origin=result.request_origin,
        tls=result.tls,
    )


def _create_asset_task(result: dict | None, status: str = "completed") -> str:
    if registry.get(ASSET_INVENTORY_AGENT_ID) is None:
        registry.register(
            Agent(id=ASSET_INVENTORY_AGENT_ID, name="NITO Asset Inventory")
        )
    task = task_manager.create_task(
        TaskCreate(
            title="Build passive asset inventory",
            agent_id=ASSET_INVENTORY_AGENT_ID,
            input={"parameters": {}},
        )
    )
    with database.connect() as conn:
        conn.execute(
            "UPDATE tasks SET status = ?, result = ? WHERE id = ?",
            (status, json.dumps(result) if result is not None else None, task.id),
        )
    return task.id


def _asset_result(records: list | None = None) -> dict:
    if records is None:
        records = json.loads(
            (FIXTURE_DIR / "dns_records.json").read_text(encoding="utf-8")
        )
    return {
        "success": True,
        "summary": "Inventory completed",
        "output": {
            "inventory_type": "combined_passive_asset_inventory",
            "target": "app.example.test",
            "collected_at": "2026-12-30T00:00:00Z",
            "addresses": ["203.0.113.10"],
            "subdomains": ["cdn.app.example.test"],
            "dns_records": records,
        },
    }


def test_passive_analysis_api_end_to_end(session_id):
    _record_fixture(session_id, "missing")
    result = run_passive_analysis(session_id, principal="operator-1")
    assert result.created
    assert result.verified_count == len(result.created)
    first = result.created[0]
    assert first.status == "verified"
    assert first.verdict == "passed"
    assert first.citations
    detail = investigation_memory.get_hypothesis(first.hypothesis_id)
    assert detail.origin == "passive-analysis"
    assert detail.rule_id == first.rule_id
    assert detail.verifications

    verification = verify_passive_hypothesis(
        first.hypothesis_id, principal="operator-2"
    )
    assert verification.verdict == "passed"
    assert verification.status == "verified"
    assert verification.verification_id


def test_passive_analysis_api_error_mapping(session_id):
    with pytest.raises(HTTPException) as exc:
        run_passive_analysis("unknown-session", principal="operator-1")
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        verify_passive_hypothesis("unknown-hypothesis", principal="operator-1")
    assert exc.value.status_code == 404

    hypothesis = investigation_memory.create_hypothesis(
        session_id,
        HypothesisCreate(
            category="configuration",
            title="Operator hypothesis",
            description="Manual",
            rationale="Manual rationale",
            required_evidence="Manual",
            confidence=5,
        ),
        created_by="operator-1",
    )
    with pytest.raises(HTTPException) as exc:
        verify_passive_hypothesis(
            hypothesis.hypothesis_id, principal="operator-1"
        )
    assert exc.value.status_code == 400


def test_asset_inventory_import_and_passive_analysis(session_id):
    task_id = _create_asset_task(_asset_result())
    imported = import_asset_inventory_task(
        session_id,
        AssetInventoryBridgeRequest(task_id=task_id),
        principal="operator-1",
    )
    assert imported.host_count == 2
    assert len(imported.created_observation_ids) == 2
    observations = investigation_memory.list_observations(
        session_id, limit=100, offset=0
    )
    dns_observations = [obs for obs in observations if obs.kind == "dns_asset"]
    assert len(dns_observations) == 2
    dangling = next(
        obs for obs in dns_observations if obs.target == "app.example.test"
    )
    assert dangling.data["cname_chain"][-1] == "old-site.github.io"
    assert dangling.data["resolution"]["status"] == "nxdomain"

    analysis = run_passive_analysis(session_id, principal="operator-1")
    assert [item.rule_id for item in analysis.created] == ["dns.dangling_cname"]
    assert analysis.created[0].verdict == "passed"
    assert analysis.created[0].citations[0].observation_id == dangling.observation_id


def test_asset_inventory_import_validation_and_scope(session_id, monkeypatch):
    with pytest.raises(HTTPException) as exc:
        import_asset_inventory_task(
            session_id,
            AssetInventoryBridgeRequest(task_id="missing-task"),
            principal="operator-1",
        )
    assert exc.value.status_code == 404

    pending_task = _create_asset_task(_asset_result(), status="pending")
    with pytest.raises(HTTPException) as exc:
        import_asset_inventory_task(
            session_id,
            AssetInventoryBridgeRequest(task_id=pending_task),
            principal="operator-1",
        )
    assert exc.value.status_code == 400

    empty_task = _create_asset_task(_asset_result(records=[]))
    with pytest.raises(HTTPException) as exc:
        import_asset_inventory_task(
            session_id,
            AssetInventoryBridgeRequest(task_id=empty_task),
            principal="operator-1",
        )
    assert exc.value.status_code == 400

    outside = _asset_result()
    outside["output"]["target"] = "outside.example.test"
    outside_task = _create_asset_task(outside)
    with pytest.raises(HTTPException) as exc:
        import_asset_inventory_task(
            session_id,
            AssetInventoryBridgeRequest(task_id=outside_task),
            principal="operator-1",
        )
    assert exc.value.status_code == 403

    other_records = _asset_result(
        records=[
            {
                "host": "outside.example.test",
                "cname_chain": ["old-site.github.io"],
                "resolution": {"status": "nxdomain", "addresses": []},
            }
        ]
    )
    other_task = _create_asset_task(other_records)
    with pytest.raises(HTTPException) as exc:
        import_asset_inventory_task(
            session_id,
            AssetInventoryBridgeRequest(task_id=other_task),
            principal="operator-1",
        )
    assert exc.value.status_code == 400
