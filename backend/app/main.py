from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException

# Load the backend-local .env before importing modules that read environment
# configuration. Existing process environment variables take precedence.
load_dotenv(dotenv_path=Path(__file__).resolve().parents[1] / ".env", override=False)

from app.agents.active_testing import register_active_testing
from app.agents.asset_inventory import register_asset_inventory
from app.agents.shodan_recon import register_shodan_recon
from app.agents.configuration_audit import register_configuration_audit
from app.agents.web_security_headers import register_web_security_headers
from app.agents.web_application_audit import register_web_application_audit
from app.agents.report_generation import register_report_generation
from app.agents.kali_evidence_import import register_kali_evidence_import
from app.agents.registry import registry

from app.api.active_testing import router as active_testing_router
from app.api.agents import router as agents_router
from app.api.ai import router as ai_router
from app.api.kali_integration import router as kali_integration_router
from app.core.approval_auth import operator_auth_is_configured
from app.core.cors import configure_dashboard_cors
from app.api.dashboard import router as dashboard_router
from app.api.investigations import router as investigations_router
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router
from app.core.database import database
from app.core.execution_engine import execution_engine
from app.executors.bootstrap import (
    register_configured_test_executors,
    unregister_configured_test_executors,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    test_executor_agent_ids = register_configured_test_executors()
    try:
        register_asset_inventory(registry, execution_engine)
        register_shodan_recon(registry, execution_engine)
        register_configuration_audit(registry, execution_engine)
        register_web_security_headers(registry, execution_engine)
        register_web_application_audit(registry, execution_engine)
        register_report_generation(registry, execution_engine)
        register_kali_evidence_import(registry, execution_engine)
        register_active_testing(registry, execution_engine)
        await execution_engine.start()
        yield
    finally:
        try:
            await execution_engine.stop()
        finally:
            unregister_configured_test_executors(test_executor_agent_ids)


app = FastAPI(
    title="NITO AI",
    description="AI-powered Security Platform",
    version="0.5.0",
    lifespan=lifespan
)

configure_dashboard_cors(app)


app.include_router(agents_router)
app.include_router(ai_router)
app.include_router(kali_integration_router)
app.include_router(tasks_router)
app.include_router(orchestrator_router)
app.include_router(dashboard_router)
app.include_router(investigations_router)
app.include_router(active_testing_router)


@app.get("/")
async def root():
    return {
        "project": "NITO AI",
        "status": "online",
        "version": "0.5.0"
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }



@app.get("/ready")
async def readiness():
    """Report whether the API dependencies and execution engine are ready."""
    try:
        with database.connect() as conn:
            conn.execute("SELECT 1")
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail="Database is not ready",
        ) from exc

    if not execution_engine.is_running:
        raise HTTPException(
            status_code=503,
            detail="Execution Engine is not ready",
        )

    if not operator_auth_is_configured():
        raise HTTPException(
            status_code=503,
            detail="Operator authentication is not ready",
        )

    return {"status": "ready"}
