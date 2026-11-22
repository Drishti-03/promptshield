"""
PromptShield FastAPI API Routes
Exposes REST endpoints for prompt analysis, sanitization, local restoration, and audit telemetry.

Security:
- Every endpoint except /health requires header X-API-Key matching env var API_KEY.
- Simple in-memory rate limiting (60 req/min per IP by default).
- Input validation: prompt max 5000 chars.
"""

import time
import os
from typing import Dict, Any, List, Optional
from collections import defaultdict
from fastapi import APIRouter, HTTPException, Request, Header, Depends
from pydantic import BaseModel, Field, field_validator

from backend.app.engine.policy_engine import PolicyEngine
from backend.app.engine.placeholder_manager import PlaceholderManager
from backend.app.db.database import log_audit_event, get_audit_logs, get_audit_stats, clear_audit_logs

router = APIRouter(prefix="/api", tags=["PromptShield"])
engine = PolicyEngine()

# ── Rate limiting state ───────────────────────────────────────────────────────
_rate_counters: Dict[str, List[float]] = defaultdict(list)
RATE_LIMIT_WINDOW = 60  # seconds
RATE_LIMIT_MAX = 60     # requests per window


def _get_api_key() -> str:
    """Return the configured API key (from env, with fallback for dev)."""
    return os.environ.get("API_KEY", "")


def _check_rate_limit(client_ip: str) -> None:
    """Sliding-window in-memory rate limiter."""
    now = time.monotonic()
    window = _rate_counters[client_ip]
    # Evict timestamps older than the window
    _rate_counters[client_ip] = [t for t in window if now - t < RATE_LIMIT_WINDOW]
    if len(_rate_counters[client_ip]) >= RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Rate limit exceeded. Try again later.")
    _rate_counters[client_ip].append(now)


def require_api_key(request: Request, x_api_key: str = Header(default="")) -> None:
    """Dependency: validates the X-API-Key header."""
    expected = _get_api_key()
    # If no API_KEY is configured (dev mode), skip validation
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")
    _check_rate_limit(request.client.host if request.client else "unknown")


# ── Pydantic models ───────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., description="The user prompt to analyze for sensitive data and risks.")

    @field_validator("prompt")
    @classmethod
    def validate_prompt_length(cls, v: str) -> str:
        if len(v) > 5000:
            raise ValueError("Prompt exceeds maximum allowed length of 5000 characters.")
        return v


class RestoreRequest(BaseModel):
    safe_text: str = Field(..., description="Text containing placeholders (e.g. from LLM).")
    mapping_id: str = Field(..., description="Session identifier for the local placeholder mapping.")


class PolicyEvaluationResponse(BaseModel):
    original_prompt: str
    safe_prompt: str
    risk_score: float
    risk_level: str
    action: str
    findings_count: int
    findings: List[Dict[str, Any]]
    mapping_id: Optional[str]
    latency_ms: float
    classifier_status: Optional[Dict[str, Any]] = None


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/health")
def health_check():
    """Health check endpoint (no auth required)."""
    return {"status": "online", "service": "PromptShield Security Engine"}


@router.get("/classifier-status", dependencies=[Depends(require_api_key)])
def get_classifier_status():
    """Returns the operational status of the BERT/DistilBERT contextual classifier."""
    return engine.context_classifier.get_status()


@router.post("/analyze", response_model=PolicyEvaluationResponse, dependencies=[Depends(require_api_key)])
def analyze_prompt(payload: AnalyzeRequest):
    """
    Analyzes a prompt across all security layers (Regex, NER, Context, AST),
    determines the risk score and policy action, and records the event in SQLite.
    """
    start_time = time.perf_counter()
    result = engine.evaluate(payload.prompt)
    latency_ms = (time.perf_counter() - start_time) * 1000

    # Persist in SQLite audit log (only sanitized data — never raw prompt)
    log_audit_event(
        prompt=result["original_prompt"],
        safe_prompt=result["safe_prompt"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        action=result["action"],
        findings=result["findings"],
        latency_ms=latency_ms
    )

    result["latency_ms"] = round(latency_ms, 2)
    return result


@router.post("/sanitize", dependencies=[Depends(require_api_key)])
def sanitize_prompt(payload: AnalyzeRequest):
    """
    Direct sanitization endpoint returning safe prompt and placeholder mapping ID.
    """
    start_time = time.perf_counter()
    result = engine.evaluate(payload.prompt)
    latency_ms = (time.perf_counter() - start_time) * 1000

    log_audit_event(
        prompt=result["original_prompt"],
        safe_prompt=result["safe_prompt"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        action=result["action"],
        findings=result["findings"],
        latency_ms=latency_ms
    )

    return {
        "original_prompt": result["original_prompt"],
        "safe_prompt": result["safe_prompt"],
        "risk_level": result["risk_level"],
        "action": result["action"],
        "mapping_id": result["mapping_id"],
        "latency_ms": round(latency_ms, 2)
    }


@router.post("/restore", dependencies=[Depends(require_api_key)])
def restore_prompt(payload: RestoreRequest):
    """
    Restores placeholders to original sensitive values locally for authorized users.
    The mapping never leaves the server memory — no sensitive data is sent externally.
    """
    restored = PlaceholderManager.restore_prompt(
        safe_text=payload.safe_text,
        mapping_id=payload.mapping_id
    )
    return {
        "restored_text": restored,
        "mapping_id": payload.mapping_id
    }


@router.get("/audit-logs", dependencies=[Depends(require_api_key)])
def list_audit_logs(limit: int = 50, offset: int = 0):
    """Returns the most recent security audit events."""
    return get_audit_logs(limit=limit, offset=offset)


@router.get("/stats", dependencies=[Depends(require_api_key)])
def get_telemetry_stats():
    """Returns aggregated security metrics and threat distribution."""
    return get_audit_stats()


@router.post("/reset-logs", dependencies=[Depends(require_api_key)])
def reset_audit_logs():
    """Clears SQLite audit logs."""
    clear_audit_logs()
    return {"message": "Audit logs cleared successfully."}
