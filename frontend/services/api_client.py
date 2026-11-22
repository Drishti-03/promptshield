"""
PromptShield Frontend API Service Client
Communicates with FastAPI backend with graceful direct-engine fallback.
"""

import requests
import time
from typing import Dict, Any, List, Optional
from backend.app.config import config
from backend.app.engine.policy_engine import PolicyEngine
from backend.app.engine.placeholder_manager import PlaceholderManager
from backend.app.db.database import (
    log_audit_event, get_audit_logs, get_audit_stats, clear_audit_logs
)

API_BASE = f"http://{config.api_host}:{config.api_port}/api"
_direct_engine = PolicyEngine()


class ShieldAPIClient:
    """Client for interfacing between Streamlit and backend security services."""

    @staticmethod
    def is_backend_online() -> bool:
        """Checks if the FastAPI backend service is responding."""
        try:
            resp = requests.get(f"{API_BASE}/health", timeout=0.8)
            return resp.status_code == 200
        except Exception:
            return False

    @classmethod
    def analyze_prompt(cls, prompt: str) -> Dict[str, Any]:
        """Sends prompt for multi-layer threat analysis and policy evaluation."""
        if cls.is_backend_online():
            try:
                resp = requests.post(f"{API_BASE}/analyze", json={"prompt": prompt}, timeout=30.0)
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass

        # Fallback to direct Python engine execution
        start_time = time.perf_counter()
        result = _direct_engine.evaluate(prompt)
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
        result["latency_ms"] = round(latency_ms, 2)
        return result

    @classmethod
    def restore_prompt(cls, safe_text: str, mapping_id: str) -> str:
        """Restores placeholders locally using stored session mapping."""
        if cls.is_backend_online():
            try:
                resp = requests.post(
                    f"{API_BASE}/restore",
                    json={"safe_text": safe_text, "mapping_id": mapping_id},
                    timeout=3.0
                )
                if resp.status_code == 200:
                    return resp.json().get("restored_text", safe_text)
            except Exception:
                pass

        # Direct in-process fallback
        return PlaceholderManager.restore_prompt(safe_text, mapping_id)

    @classmethod
    def fetch_audit_logs(cls, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieves audit trail logs."""
        if cls.is_backend_online():
            try:
                resp = requests.get(f"{API_BASE}/audit-logs?limit={limit}", timeout=3.0)
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass

        return get_audit_logs(limit=limit)

    @classmethod
    def fetch_stats(cls) -> Dict[str, Any]:
        """Retrieves aggregated telemetry stats."""
        if cls.is_backend_online():
            try:
                resp = requests.get(f"{API_BASE}/stats", timeout=3.0)
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass

        return get_audit_stats()

    @classmethod
    def clear_logs(cls) -> bool:
        """Clears audit logs."""
        if cls.is_backend_online():
            try:
                requests.post(f"{API_BASE}/reset-logs", timeout=3.0)
                return True
            except Exception:
                pass

        clear_audit_logs()
        return True

    @classmethod
    def fetch_classifier_status(cls) -> Dict[str, Any]:
        """Retrieves transformer contextual classifier operational metadata."""
        if cls.is_backend_online():
            try:
                resp = requests.get(f"{API_BASE}/classifier-status", timeout=2.0)
                if resp.status_code == 200:
                    return resp.json()
            except Exception:
                pass
        return _direct_engine.context_classifier.get_status()
