"""
PromptShield Database & Audit Logging Module
Manages SQLite storage for telemetry, audit history, and security events.
"""

import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional

DB_FILE = os.environ.get("PROMPTSHIELD_DB", "promptshield.db")


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initializes the database schema if not present."""
    conn = get_db_connection()
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                prompt_preview TEXT NOT NULL,
                full_prompt TEXT NOT NULL,
                safe_prompt TEXT NOT NULL,
                risk_score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                action TEXT NOT NULL,
                findings_summary TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                latency_ms REAL NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS system_policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                name TEXT NOT NULL,
                rule_type TEXT NOT NULL,
                is_enabled INTEGER DEFAULT 1
            );
            """
        )
    conn.close()


def log_audit_event(
    prompt: str,
    safe_prompt: str,
    risk_score: float,
    risk_level: str,
    action: str,
    findings: List[Dict[str, Any]],
    latency_ms: float
) -> int:
    """Logs a completed prompt inspection event to SQLite."""
    init_db()
    conn = get_db_connection()
    
    # Extract unique categories found
    categories = sorted(list(set(f.get("entity_type", "UNKNOWN") for f in findings)))
    summary_str = ", ".join(categories) if categories else "Clean (No threats)"
    
    # Privacy Guarantee: Never store original sensitive prompts in audit logs.
    # We store the sanitized safe_prompt and derive the preview from safe_prompt.
    preview = safe_prompt[:120] + "..." if len(safe_prompt) > 120 else safe_prompt
    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    with conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, prompt_preview, full_prompt, safe_prompt,
                risk_score, risk_level, action, findings_summary,
                findings_json, latency_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                now_iso,
                preview,
                safe_prompt,  # Strictly sanitized: original unredacted sensitive prompt is never stored
                safe_prompt,
                round(risk_score, 3),
                risk_level,
                action,
                summary_str,
                json.dumps(findings),
                round(latency_ms, 2)
            )
        )
        event_id = cursor.lastrowid
    conn.close()
    return event_id


def get_audit_logs(limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
    """Retrieves recent audit logs ordered by timestamp descending."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT id, timestamp, prompt_preview, safe_prompt, risk_score,
               risk_level, action, findings_summary, latency_ms, findings_json
        FROM audit_logs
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
            d["findings"] = json.loads(d["findings_json"])
        except Exception:
            d["findings"] = []
        result.append(d)
    conn.close()
    return result


def get_audit_stats() -> Dict[str, Any]:
    """Calculates overall telemetry statistics for security insights."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM audit_logs;")
    total_prompts = cursor.fetchone()[0]
    
    cursor.execute("SELECT risk_level, COUNT(*) FROM audit_logs GROUP BY risk_level;")
    risk_counts = {r[0]: r[1] for r in cursor.fetchall()}
    
    cursor.execute("SELECT action, COUNT(*) FROM audit_logs GROUP BY action;")
    action_counts = {r[0]: r[1] for r in cursor.fetchall()}
    
    cursor.execute("SELECT AVG(risk_score), AVG(latency_ms) FROM audit_logs;")
    avg_row = cursor.fetchone()
    avg_risk = round(avg_row[0] or 0.0, 3)
    avg_latency = round(avg_row[1] or 0.0, 2)
    
    # Category frequency
    cursor.execute("SELECT findings_json FROM audit_logs;")
    category_counts: Dict[str, int] = {}
    for row in cursor.fetchall():
        try:
            findings = json.loads(row[0])
            for f in findings:
                cat = f.get("entity_type", "OTHER")
                category_counts[cat] = category_counts.get(cat, 0) + 1
        except Exception:
            pass

    conn.close()
    return {
        "total_prompts": total_prompts,
        "risk_counts": risk_counts,
        "action_counts": action_counts,
        "avg_risk": avg_risk,
        "avg_latency_ms": avg_latency,
        "category_counts": category_counts
    }


def clear_audit_logs():
    """Clears all audit logs for testing / reset."""
    init_db()
    conn = get_db_connection()
    with conn:
        conn.execute("DELETE FROM audit_logs;")
    conn.close()
