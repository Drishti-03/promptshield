"""
PromptShield Backend Service
FastAPI entrypoint with Lifespan model warming, CORS, secure headers,
X-API-Key auth, sliding-window rate limiting, and metadata-only audit logging.

Stack: FastAPI, Uvicorn, SQLite, spaCy, Python AST, Regex
Endpoints:
  - POST /analyze (returns detections, safe_prompt, risk_score, risk_level, decision, reason, detector_breakdown, processing_time_ms)
  - GET  /history (returns audit history, metadata only)
  - GET  /stats   (returns aggregate security metrics)
  - GET  /health  (public health check)
"""

import time
from contextlib import asynccontextmanager
from typing import Dict, Any, List, Optional
from fastapi import FastAPI, Depends, Request, Query
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

from backend.config import config
from backend.models import (
    AnalyzeRequest, AnalyzeResponse, DetectionItem,
    RestoreRequest, HistoryItem, StatsResponse
)
from backend.security import verify_api_key, configure_security
from backend.database import (
    init_db, log_audit_event, get_history, get_audit_stats, clear_audit_logs
)
from backend.detectors import detect_all, RegexDetector, SpacyNERDetector, CodeASTAnalyzer
from backend.risk import RiskScorer
from backend.redactor import Redactor
from backend.chat import chat_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager: initializes SQLite schema and warms all detection
    models once at app startup (Hard Rule 6).
    """
    # 1. Initialize SQLite schema
    init_db()

    # 2. Warm up detectors
    warmup_text = "PromptShield startup verification."
    detect_all(warmup_text)

    yield  # Serving requests


app = FastAPI(
    title=config.thresholds.__class__.__name__ or "PromptShield",
    version="1.0.0",
    description="Real-Time AI Data Protection & Prompt Confidentiality Firewall",
    lifespan=lifespan
)

# Attach CORS and Security Headers Middleware
configure_security(app)
app.include_router(chat_router)

_risk_scorer = RiskScorer()


# ── Public Endpoints (No X-API-Key required) ──────────────────────────────────

@app.get("/health", tags=["System"])
@app.get("/api/health", tags=["System"])
def health_check():
    """Health check endpoint (public, no authentication required)."""
    return {
        "status": "online",
        "service": "PromptShield Security Engine",
        "version": "1.0.0"
    }


@app.get("/", tags=["System"])
def root():
    return {
        "service": "PromptShield",
        "status": "active",
        "endpoints": {
            "health": "/health",
            "analyze": "POST /analyze",
            "history": "GET /history",
            "stats": "GET /stats",
            "docs": "/docs"
        }
    }


# ── Protected Endpoints (Require X-API-Key & Rate-Limited) ───────────────────

@app.post("/analyze", response_model=AnalyzeResponse, tags=["Inspection"], dependencies=[Depends(verify_api_key)])
@app.post("/api/analyze", response_model=AnalyzeResponse, tags=["Inspection"], dependencies=[Depends(verify_api_key)])
def analyze_prompt(payload: AnalyzeRequest):
    """
    Inspects user prompt for sensitive and confidential data.
    Returns:
        detections: List of detected entities
        safe_prompt: Sanitized text safe for LLMs
        risk_score: Composite threat score (0-100)
        risk_level: LOW / MEDIUM / HIGH
        decision: ALLOW / WARN / REDACT / BLOCK
        reason: Plain-English policy rationale
        detector_breakdown: Counts per detector engine
        processing_time_ms: Inspection latency
    """
    start_time = time.perf_counter()
    prompt = payload.prompt

    # 1. Run multi-layer detection core with overlap priority merging
    findings = detect_all(prompt)

    # 2. Calculate detector engine breakdown and entity type counts
    detector_breakdown: Dict[str, int] = {}
    entity_counts: Dict[str, int] = {}
    for f in findings:
        src = f.get("source", "detector")
        detector_breakdown[src] = detector_breakdown.get(src, 0) + 1
        etype = f.get("type", "UNKNOWN")
        entity_counts[etype] = entity_counts.get(etype, 0) + 1

    # 3. Calculate Risk Score (0-100), Level, Decision, and Reason
    risk_eval = _risk_scorer.evaluate_risk(findings)
    risk_score = risk_eval["score"]
    risk_level = risk_eval["level"]
    decision = risk_eval["action"]
    reason = risk_eval["reason"]

    # 4. Redact prompt with semantic placeholders
    safe_prompt, mapping_id, _ = Redactor.redact(prompt, findings)

    processing_time_ms = round((time.perf_counter() - start_time) * 1000, 2)

    # 5. Persist audit telemetry to SQLite (Hard Rule 1: Never store or log raw prompts)
    log_audit_event(
        prompt="",                     # Raw prompt is strictly omitted
        safe_prompt=safe_prompt,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        entity_counts=entity_counts,
        detector_breakdown=detector_breakdown,
        findings=findings,
        processing_time_ms=processing_time_ms
    )

    # 6. Format detection items
    detection_items = [
        DetectionItem(
            type=f["type"],
            text=f["text"],
            start=f["start"],
            end=f["end"],
            source=f["source"],
            confidence=f["confidence"],
            metadata=f.get("metadata", {})
        )
        for f in findings
    ]

    return AnalyzeResponse(
        detections=detection_items,
        safe_prompt=safe_prompt,
        risk_score=risk_score,
        risk_level=risk_level,
        decision=decision,
        reason=reason,
        detector_breakdown=detector_breakdown,
        processing_time_ms=processing_time_ms,
        mapping_id=mapping_id
    )


@app.get("/history", response_model=List[HistoryItem], tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
@app.get("/api/history", response_model=List[HistoryItem], tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
@app.get("/api/audit-logs", tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
def get_audit_history(limit: int = Query(default=50, ge=1, le=500), offset: int = Query(default=0, ge=0)):
    """Retrieves audit log history from SQLite (metadata only, no raw prompts)."""
    return get_history(limit=limit, offset=offset)


@app.get("/stats", response_model=StatsResponse, tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
@app.get("/api/stats", response_model=StatsResponse, tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
def get_stats():
    """Returns aggregated security telemetry metrics."""
    return get_audit_stats()


@app.post("/restore", tags=["Inspection"], dependencies=[Depends(verify_api_key)])
@app.post("/api/restore", tags=["Inspection"], dependencies=[Depends(verify_api_key)])
def restore_prompt(payload: RestoreRequest):
    """Restores placeholders in safe_text back to original sensitive values locally."""
    restored = Redactor.restore(payload.safe_text, payload.mapping_id)
    return {
        "restored_text": restored,
        "mapping_id": payload.mapping_id
    }


@app.post("/api/reset-logs", tags=["Telemetry"], dependencies=[Depends(verify_api_key)])
def reset_logs():
    """Clears SQLite audit logs (for testing or reset)."""
    clear_audit_logs()
    return {"message": "Audit logs cleared successfully."}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=True)
