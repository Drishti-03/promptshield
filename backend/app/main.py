"""
PromptShield Backend Service
FastAPI entrypoint with CORS, health checks, and lifecycle configuration.

Models are loaded once at startup via the lifespan context manager (spec rule 6).
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Load .env secrets before importing config/routes
from dotenv import load_dotenv
load_dotenv()

from backend.app.api.routes import router, engine
from backend.app.db.database import init_db
from backend.app.config import config


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup: initialise DB and warm up all ML models once."""
    # 1. Ensure SQLite schema exists
    init_db()

    # 2. Touch every sub-detector so their models are loaded eagerly.
    #    PolicyEngine already instantiates all detectors in __init__,
    #    so calling engine.evaluate on a trivial string warms them up.
    engine.evaluate("warmup")

    yield  # app is now serving requests

    # Shutdown: nothing to clean up for in-process models


app = FastAPI(
    title=config.app_name,
    version=config.app_version,
    description="Real-Time AI Data Protection & Prompt Confidentiality Firewall",
    lifespan=lifespan,
)

# Enable CORS for Streamlit frontend and local integration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routes
app.include_router(router)


@app.get("/")
def root():
    return {
        "service": config.app_name,
        "version": config.app_version,
        "status": "active",
        "docs_url": "/docs"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.app.main:app", host=config.api_host, port=config.api_port, reload=True)
