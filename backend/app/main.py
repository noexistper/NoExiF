from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.routers.cases import router as cases_router
from app.routers.chat import router as chat_router
from app.routers.system_info import router as system_info_router
from app.routers.windows_event_logs import router as windows_event_logs_router
from app.routers.windows_event_analysis import router as windows_event_analysis_router
from app.routers.forensic_tests import router as forensic_tests_router
from app.routers.blockchain import router as blockchain_router
from app.routers.blockchain_history import router as blockchain_history_router
from app.routers import blockchain_history
from app.routers.trust_anchor import router as trust_anchor_router
from app.blockchain_audit_lifecycle import get_blockchain_audit_lifecycle_status


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Own background service lifecycle for the NoExiF API process."""
    # Audit trust verification is read-only and must never prevent forensic APIs
    # from starting. Invalid/unavailable trust state is exposed as BLOCKED and
    # blockchain registry writes remain protected by their existing fail-closed guard.
    app.state.blockchain_audit_status = get_blockchain_audit_lifecycle_status()
    await blockchain_history.start_blockchain_receipt_monitor()
    try:
        yield
    finally:
        await blockchain_history.stop_blockchain_receipt_monitor()


app = FastAPI(
    title="NoExiF",
    description="AI-Powered Digital Forensics Officer",
    version="0.2.0",
    lifespan=lifespan,
)


@app.get("/")
async def root():
    return {
        "system": "NoExiF",
        "description": "AI-Powered Digital Forensics Officer",
        "status": "operational",
        "version": "0.2.0",
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "NoExiF Backend"}


# Existing investigation, forensic, blockchain and trust-anchor APIs.
app.include_router(cases_router)
app.include_router(chat_router)
app.include_router(system_info_router)
app.include_router(windows_event_logs_router)
app.include_router(windows_event_analysis_router)
app.include_router(forensic_tests_router)
app.include_router(blockchain_router)
app.include_router(blockchain_history_router)
app.include_router(trust_anchor_router)
