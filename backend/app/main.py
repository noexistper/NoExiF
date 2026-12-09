
from fastapi import FastAPI

from backend.app.routers.cases import router as cases_router

app = FastAPI(
    title="NoExiF",
    description="AI-Powered Digital Forensics Officer",
    version="0.1.0"
)

@app.get("/")
async def root():
    return {
        "system": "NoExiF",
        "description": "AI-Powered Digital Forensics Officer",
        "status": "operational",
        "version": "0.1.0"
    }

@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "NoExiF Backend"
    }

# Investigation case management
app.include_router(cases_router)