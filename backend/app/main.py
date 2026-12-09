
from fastapi import FastAPI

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