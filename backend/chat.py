"""PromptShield Secure Chat.

Flow: detect -> score -> redact -> (BLOCK stops here) -> send ONLY the protected
prompt to the LLM -> optionally restore placeholders locally in the answer.

The original text and the placeholder mapping are never sent to the LLM and are
never stored in the database.

LLM provider is chosen with LLM_PROVIDER in .env:
    mock    (default) built-in demo answer, works offline
    ollama  local model, e.g. OLLAMA_MODEL=llama3.2:1b  (OLLAMA_HOST optional)
    gemini  Google Gemini API, needs GEMINI_API_KEY (GEMINI_MODEL optional)
If a real provider fails, the demo answer is used and a notice is returned.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.database import log_audit_event
from backend.detectors import detect_all
from backend.redactor import Redactor
from backend.risk import RiskScorer
from backend.security import verify_api_key

_scorer = RiskScorer()
chat_router = APIRouter(tags=["Secure Chat"])

_PLACEHOLDER_RE = re.compile(r"\[[A-Z_]+_\d+\]")


class ChatRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=5000)
    restore: bool = False


# ── LLM providers ────────────────────────────────────────────────────────────

def provider_name() -> str:
    return (os.getenv("LLM_PROVIDER", "mock") or "mock").strip().lower()


def _post_json(url: str, payload: Dict[str, Any], timeout: int = 60) -> Dict[str, Any]:
    if not url.startswith(("http://", "https://")):
        raise ValueError("unsupported URL scheme")
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 (scheme checked above)
        return json.loads(resp.read().decode("utf-8"))


def _mock_llm(safe_prompt: str) -> str:
    found: List[str] = []
    for ph in _PLACEHOLDER_RE.findall(safe_prompt):
        if ph not in found:
            found.append(ph)
    lines = [
        "*(Demo mode: no real AI model is connected.)*",
        "",
        "I received your protected prompt:",
        "",
        f"> {safe_prompt}",
        "",
    ]
    if found:
        lines.append("I can only see placeholders such as " + ", ".join(found) + ", never the real values.")
    else:
        lines.append("No sensitive data was found, so the prompt reached me unchanged.")
    return "\n".join(lines)


def _ollama(prompt: str) -> str:
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "llama3.2:1b")
    data = _post_json(f"{host}/api/generate", {"model": model, "prompt": prompt, "stream": False}, timeout=120)
    return str(data.get("response", "")).strip() or "(The model returned an empty answer.)"


def _gemini(prompt: str) -> str:
    key = os.getenv("GEMINI_API_KEY", "")
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set")
    model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    data = _post_json(url, {"contents": [{"parts": [{"text": prompt}]}]})
    cands = data.get("candidates") or []
    parts = (cands[0].get("content", {}).get("parts", []) if cands else [])
    text = "".join(p.get("text", "") for p in parts).strip()
    return text or "(The model returned an empty answer.)"


def call_llm(safe_prompt: str) -> Tuple[str, str, Optional[str]]:
    """Returns (answer, provider_used, notice). Never raises."""
    prov = provider_name()
    try:
        if prov == "ollama":
            return _ollama(safe_prompt), prov, None
        if prov == "gemini":
            return _gemini(safe_prompt), prov, None
        return _mock_llm(safe_prompt), "mock", None
    except Exception as exc:  # network down, bad key, model missing...
        notice = f"The '{prov}' model could not be reached ({type(exc).__name__}), so a demo answer is shown."
        return _mock_llm(safe_prompt), "mock", notice


# ── Core logic (used by the API and by the in-process fallback) ──────────────

def run_chat(prompt: str, restore: bool = False) -> Dict[str, Any]:
    start = time.perf_counter()

    findings = detect_all(prompt)
    detector_breakdown: Dict[str, int] = {}
    entity_counts: Dict[str, int] = {}
    for f in findings:
        src = f.get("source", "detector")
        detector_breakdown[src] = detector_breakdown.get(src, 0) + 1
        etype = f.get("type", "UNKNOWN")
        entity_counts[etype] = entity_counts.get(etype, 0) + 1

    risk = _scorer.evaluate_risk(findings)
    safe_prompt, mapping_id, _ = Redactor.redact(prompt, findings)

    blocked = risk["action"] == "BLOCK"
    provider: Optional[str] = None
    notice: Optional[str] = None
    if blocked:
        answer = "This message was blocked because it contains critical secrets. Nothing was sent to the AI model."
    else:
        answer, provider, notice = call_llm(safe_prompt)  # only the protected prompt goes out
        if restore and mapping_id:
            answer = Redactor.restore(answer, mapping_id)  # local, in-memory mapping

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

    log_audit_event(  # metadata only, the raw prompt is never stored
        prompt="",
        safe_prompt=safe_prompt,
        risk_score=risk["score"],
        risk_level=risk["level"],
        decision=risk["action"],
        entity_counts=entity_counts,
        detector_breakdown=detector_breakdown,
        findings=findings,
        processing_time_ms=elapsed_ms,
    )

    return {
        "decision": risk["action"],
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "reason": risk["reason"],
        "safe_prompt": safe_prompt,
        "answer": answer,
        "llm_called": not blocked,
        "provider": provider,
        "notice": notice,
        "entity_counts": entity_counts,
        "processing_time_ms": elapsed_ms,
    }


@chat_router.post("/chat", dependencies=[Depends(verify_api_key)])
@chat_router.post("/api/chat", dependencies=[Depends(verify_api_key)])
def chat(payload: ChatRequest) -> Dict[str, Any]:
    """Scan, protect, then (unless blocked) ask the LLM with the protected prompt only."""
    return run_chat(payload.prompt, payload.restore)
