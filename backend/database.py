"""
PromptShield Database & Audit Logging Module
Manages SQLite storage for telemetry, audit history, and security events.

Hard Rule 1: Never store or log raw prompts.
The DB stores only metadata (timestamp, risk level/score, decision, entity counts).
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
from dotenv import load_dotenv

load_dotenv()

DEFAULT_DB_PATH = "promptshield.db"


def get_db_path() -> str:
    return os.environ.get("PROMPTSHIELD_DB", DEFAULT_DB_PATH)


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path(), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initializes the database schema if not present."""
    conn = get_db_connection()
    with conn:
        # Primary metadata-only audit_log table (Hard Rule 1: metadata only)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                decision TEXT NOT NULL,
                entity_counts TEXT NOT NULL,
                detector_breakdown TEXT NOT NULL,
                processing_time_ms REAL NOT NULL
            );
            """
        )
        # Compatibility table for older test suites (metadata only, no raw prompt)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prompt_preview TEXT NOT NULL DEFAULT '',
                full_prompt TEXT NOT NULL DEFAULT '',
                safe_prompt TEXT NOT NULL DEFAULT '',
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                action TEXT NOT NULL,
                findings_summary TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                latency_ms REAL NOT NULL
            );
            """
        )
    conn.close()


def log_audit_event(
    prompt: str = "",
    safe_prompt: str = "",
    risk_score: float = 0.0,
    risk_level: str = "LOW",
    decision: str = "ALLOW",
    action: Optional[str] = None,
    entity_counts: Optional[Dict[str, int]] = None,
    detector_breakdown: Optional[Dict[str, int]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    processing_time_ms: float = 0.0,
    latency_ms: Optional[float] = None
) -> int:
    """
    Logs an inspection event to SQLite.

    PRIVACY GUARANTEE (Hard Rule 1):
    Never store or log raw prompts. The DB stores only metadata
    (timestamp, risk level/score, decision, entity counts, detector breakdown, latency).
    """
    init_db()
    conn = get_db_connection()

    dec = decision or action or "ALLOW"
    proc_time = processing_time_ms or latency_ms or 0.0
    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Build entity counts if not explicitly supplied
    if entity_counts is None and findings:
        entity_counts = {}
        for f in findings:
            cat = f.get("type") or f.get("entity_type") or "UNKNOWN"
            entity_counts[cat] = entity_counts.get(cat, 0) + 1
    entity_counts = entity_counts or {}

    # Build detector breakdown if not explicitly supplied
    if detector_breakdown is None and findings:
        detector_breakdown = {}
        for f in findings:
            src = f.get("source") or f.get("detector") or "unknown"
            detector_breakdown[src] = detector_breakdown.get(src, 0) + 1
    detector_breakdown = detector_breakdown or {}

    summary_str = ", ".join(f"{k} ({v})" for k, v in sorted(entity_counts.items())) if entity_counts else "Clean"

    with conn:
        # Insert strictly metadata into audit_log
        cursor = conn.execute(
            """
            INSERT INTO audit_log (
                timestamp, risk_score, risk_level, decision,
                entity_counts, detector_breakdown, processing_time_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (
                now_iso,
                round(float(risk_score), 2),
                risk_level,
                dec,
                json.dumps(entity_counts),
                json.dumps(detector_breakdown),
                round(float(proc_time), 2)
            )
        )
        event_id = cursor.lastrowid

        # Insert metadata-only into compatibility table (NEVER raw prompt or prompt content)
        clean_findings = [
            {"type": f.get("type") or f.get("entity_type"), "source": f.get("source") or f.get("detector")}
            for f in (findings or [])
        ]
        conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, prompt_preview, full_prompt, safe_prompt,
                risk_score, risk_level, action, findings_summary,
                findings_json, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                now_iso,
                f"[{summary_str}]",   # Metadata summary preview only
                "",                    # Raw prompt is NEVER stored
                f"[{summary_str}]",   # Metadata summary only
                round(float(risk_score), 2),
                risk_level,
                dec,
                summary_str,
                json.dumps(clean_findings),
                round(float(proc_time), 2)
            )
        )

    conn.close()
    return event_id


def get_history(limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
    """Retrieves recent audit log history from SQLite (metadata only)."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, timestamp, risk_score, risk_level, decision,
               entity_counts, detector_breakdown, processing_time_ms
        FROM audit_log
        ORDER BY id DESC
        LIMIT ? OFFSET ?;
        """,
        (limit, offset)
    )
    rows = cursor.fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["entity_counts"] = json.loads(d["entity_counts"])
        except Exception:
            d["entity_counts"] = {}
        try:
            d["detector_breakdown"] = json.loads(d["detector_breakdown"])
        except Exception:
            d["detector_breakdown"] = {}
        
        # Compatibility fields
        d["prompt_preview"] = f"[{d['decision']}]"
        d["safe_prompt"] = f"[{d['decision']}]"
        d["action"] = d["decision"]
        d["latency_ms"] = d["processing_time_ms"]
        d["findings"] = []
        result.append(d)

    conn.close()
    return result


# Compatibility alias
get_audit_logs = get_history


def get_audit_stats() -> Dict[str, Any]:
    """Calculates aggregate telemetry statistics from audit_log table."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM audit_log;")
    total_prompts = cursor.fetchone()[0]

    cursor.execute("SELECT risk_level, COUNT(*) FROM audit_log GROUP BY risk_level;")
    risk_counts = {r[0]: r[1] for r in cursor.fetchall()}

    cursor.execute("SELECT decision, COUNT(*) FROM audit_log GROUP BY decision;")
    decision_counts = {r[0]: r[1] for r in cursor.fetchall()}

    cursor.execute("SELECT AVG(risk_score), AVG(processing_time_ms) FROM audit_log;")
    avg_row = cursor.fetchone()
    avg_risk = round(avg_row[0] or 0.0, 2)
    avg_time = round(avg_row[1] or 0.0, 2)

    conn.close()
    return {
        "total_prompts": total_prompts,
        "risk_counts": risk_counts,
        "decision_counts": decision_counts,
        "action_counts": decision_counts,  # compatibility alias
        "avg_risk_score": avg_risk,
        "avg_risk": avg_risk,              # compatibility alias
        "avg_processing_time_ms": avg_time,
        "avg_latency_ms": avg_time         # compatibility alias
    }


def clear_audit_logs():
    """Clears all audit logs from SQLite (for testing or reset)."""
    init_db()
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM audit_log;")
        conn.execute("DELETE FROM audit_logs;")
    conn.close()
