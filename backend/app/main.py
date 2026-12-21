from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI

from app.api.agents import router as agents_router
from app.api.dashboard import router as dashboard_router
from app.api.orchestrator import router as orchestrator_router
from app.api.tasks import router as tasks_router
from app.core.execution_engine import execution_engine
from app.executors.bootstrap import (
    register_configured_test_executors,
    unregister_configured_test_executors,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    test_executor_agent_ids = register_configured_test_executors()
    try:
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
    version="0.3.0",
    lifespan=lifespan
)


app.include_router(agents_router)
app.include_router(tasks_router)
app.include_router(orchestrator_router)
app.include_router(dashboard_router)


@app.get("/")
async def root():
    return {
        "project": "NITO AI",
        "status": "online",
        "version": "0.3.0"
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
