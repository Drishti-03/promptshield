"""
PromptShield Frontend API Service Client
Interfaces between the Streamlit UI and the FastAPI backend.
Handles authentication, timeouts, and graceful in-process fallback when backend is down.
"""

import requests
import os
import time
from typing import Dict, Any, List, Optional
from dotenv import load_dotenv

load_dotenv()

API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "8000"))
API_BASE = f"http://{API_HOST}:{API_PORT}"
API_KEY = os.getenv("API_KEY", "")


def get_headers() -> Dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if API_KEY:
        headers["X-API-Key"] = API_KEY
    return headers


class ShieldAPIClient:
    """API client interfacing Streamlit with the PromptShield security engine."""

    @staticmethod
    def is_backend_online() -> bool:
        """Checks if the FastAPI backend service is reachable."""
        try:
            resp = requests.get(f"{API_BASE}/health", timeout=0.8)
            return resp.status_code == 200
        except Exception:
            return False

    @classmethod
    def analyze_prompt(cls, prompt: str) -> Dict[str, Any]:
        """Submits prompt to POST /analyze for threat inspection and redaction."""
        if cls.is_backend_online():
            try:
                resp = requests.post(
                    f"{API_BASE}/analyze",
                    json={"prompt": prompt},
                    headers=get_headers(),
                    timeout=30.0
                )
                if resp.status_code == 200:
                    return resp.json()
                elif resp.status_code == 429:
                    return {"error": "Rate limit exceeded (60 req/min). Please slow down."}
                elif resp.status_code == 401:
                    return {"error": "Authentication failed: Invalid or missing X-API-Key."}
                elif resp.status_code == 422:
                    return {"error": "Validation error: Prompt exceeds maximum length of 5000 characters."}
                else:
                    return {"error": f"Backend returned status {resp.status_code}: {resp.text}"}
            except Exception as e:
                # Fall through to in-process engine
                pass

        # ── Graceful In-Process Fallback Engine ────────────────────────────────
        try:
            from backend.detectors import detect_all
            from backend.risk import RiskScorer
            from backend.redactor import Redactor

            start_t = time.perf_counter()
            findings = detect_all(prompt)

            detector_breakdown: Dict[str, int] = {}
            for f in findings:
                src = f.get("source", "detector")
                detector_breakdown[src] = detector_breakdown.get(src, 0) + 1

            scorer = RiskScorer()
            risk_eval = scorer.evaluate_risk(findings)

            safe_prompt, mapping_id, _ = Redactor.redact(prompt, findings)
            elapsed_ms = round((time.perf_counter() - start_t) * 1000, 2)

            return {
                "detections": findings,
                "safe_prompt": safe_prompt,
                "risk_score": risk_eval["score"],
                "risk_level": risk_eval["level"],
                "decision": risk_eval["action"],
                "reason": risk_eval["reason"],
                "detector_breakdown": detector_breakdown,
                "processing_time_ms": elapsed_ms,
                "mapping_id": mapping_id,
                "fallback_mode": True
            }
        except Exception as e:
            return {"error": f"Security engine inspection failed: {str(e)}"}

    @classmethod
    def restore_prompt(cls, safe_text: str, mapping_id: str) -> str:
        """Restores placeholders locally using stored session mapping."""
        if cls.is_backend_online():
            try:
                resp = requests.post(
                    f"{API_BASE}/restore",
                    json={"safe_text": safe_text, "mapping_id": mapping_id},
                    headers=get_headers(),
                    timeout=3.0
                )
                if resp.status_code == 200:
                    return resp.json().get("restored_text", safe_text)
            except Exception:
                pass

        try:
            from backend.redactor import Redactor
            return Redactor.restore(safe_text, mapping_id)
        except Exception:
            return safe_text

    @classmethod
    def fetch_history(cls, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieves audit trail history records from backend or SQLite."""
        if cls.is_backend_online():
            try:
                resp = requests.get(
                    f"{API_BASE}/history?limit={limit}",
                    headers=get_headers(),
                    timeout=3.0
                )
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass

        try:
            from backend.database import get_history
            return get_history(limit=limit)
        except Exception:
            return []

    # Compatibility alias
    fetch_audit_logs = fetch_history

    @classmethod
    def fetch_stats(cls) -> Dict[str, Any]:
        """Retrieves aggregated telemetry metrics from backend or SQLite."""
        if cls.is_backend_online():
            try:
                resp = requests.get(
                    f"{API_BASE}/stats",
                    headers=get_headers(),
                    timeout=3.0
                )
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass

        try:
            from backend.database import get_audit_stats
            return get_audit_stats()
        except Exception:
            return {
                "total_prompts": 0,
                "risk_counts": {},
                "decision_counts": {},
                "avg_risk_score": 0.0,
                "avg_processing_time_ms": 0.0
            }

    @classmethod
    def clear_history(cls) -> bool:
        """Clears audit logs via backend endpoint or direct SQLite reset."""
        if cls.is_backend_online():
            try:
                resp = requests.post(
                    f"{API_BASE}/api/reset-logs",
                    headers=get_headers(),
                    timeout=3.0
                )
                if resp.status_code == 200:
                    return True
            except Exception:
                pass

        try:
            from backend.database import clear_audit_logs
            clear_audit_logs()
            return True
        except Exception:
            return False
