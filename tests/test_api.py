"""
PromptShield FastAPI TestClient Automated Test Suite
Verifies all REST API endpoints:
- GET  /health (public, no auth required)
- POST /analyze (auth, rate limiting, required fields, policy decision)
- GET  /history (metadata-only audit trail)
- GET  /stats (telemetry metrics)
- POST /restore (local de-anonymization)
- Input validation (max 5000 chars)
- Security headers (X-Frame-Options, X-Content-Type-Options)
- PRIVACY GUARANTEE: Raw prompt is NEVER in the database (verified at row and raw-byte levels)
"""

import os
import sys
import sqlite3
import pytest
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fastapi.testclient import TestClient

# Set test database path before imports
TEST_DB = "test_api_promptshield.db"
os.environ["PROMPTSHIELD_DB"] = TEST_DB
os.environ["API_KEY"] = "shield-test-api-key-999"

from backend.main import app
from backend.database import init_db, clear_audit_logs, get_db_path
from backend.security import clear_rate_limits

client = TestClient(app)
AUTH_HEADERS = {"X-API-Key": "shield-test-api-key-999"}


@pytest.fixture(autouse=True)
def setup_teardown_test():
    """Initializes clean database and rate limits for each test."""
    os.environ["PROMPTSHIELD_DB"] = TEST_DB
    os.environ["API_KEY"] = "shield-test-api-key-999"
    init_db()
    clear_audit_logs()
    clear_rate_limits()
    yield
    clear_audit_logs()
    clear_rate_limits()
    if os.path.exists(TEST_DB):
        try:
            os.remove(TEST_DB)
        except Exception:
            pass


# ================= 1. HEALTH ENDPOINT =================

def test_health_check_public_no_auth():
    """GET /health must return 200 without requiring any API key."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "online"
    assert "PromptShield" in data["service"]


# ================= 2. AUTHENTICATION & SECURITY HEADERS =================

def test_analyze_unauthorized_without_key():
    """POST /analyze must return 401 when X-API-Key is missing or invalid."""
    # Missing key
    resp1 = client.post("/analyze", json={"prompt": "Hello AI"})
    assert resp1.status_code == 401

    # Invalid key
    resp2 = client.post("/analyze", json={"prompt": "Hello AI"}, headers={"X-API-Key": "wrong-key"})
    assert resp2.status_code == 401


def test_security_headers_present():
    """All responses must include standard security hardening headers."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "Strict-Transport-Security" in resp.headers


# ================= 3. POST /analyze ENDPOINT =================

def test_analyze_endpoint_required_fields():
    """POST /analyze must return all fields specified in PROJECT_SPEC.md."""
    prompt = "Summarize Ravi's salary report and email it to ravi@company.com"
    resp = client.post("/analyze", json={"prompt": prompt}, headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.json()

    # Required fields per spec:
    # detections, safe_prompt, risk_score, risk_level, decision, reason, detector_breakdown, processing_time_ms
    assert "detections" in data
    assert "safe_prompt" in data
    assert "risk_score" in data
    assert "risk_level" in data
    assert "decision" in data
    assert "reason" in data
    assert "detector_breakdown" in data
    assert "processing_time_ms" in data

    # Verify types
    assert isinstance(data["detections"], list)
    assert isinstance(data["safe_prompt"], str)
    assert isinstance(data["risk_score"], (int, float))
    assert data["risk_level"] in ["LOW", "MEDIUM", "HIGH"]
    assert data["decision"] in ["ALLOW", "WARN", "REDACT", "BLOCK"]
    assert isinstance(data["reason"], str)
    assert isinstance(data["detector_breakdown"], dict)
    assert isinstance(data["processing_time_ms"], (int, float))

    # Verify detection item format: {type, text, start, end, source, confidence}
    assert len(data["detections"]) > 0
    item = data["detections"][0]
    for key in ["type", "text", "start", "end", "source", "confidence"]:
        assert key in item


def test_analyze_api_key_must_produce_block():
    """Hard Rule: An API key in the prompt MUST produce decision = BLOCK."""
    prompt = "Deploy using my OpenAI key sk-proj-1234567890abcdef1234567890 immediately"
    resp = client.post("/analyze", json={"prompt": prompt}, headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.json()

    assert data["decision"] == "BLOCK"
    assert data["risk_level"] == "HIGH"
    assert data["risk_score"] >= 70.0
    assert "block" in data["reason"].lower() or "critical" in data["reason"].lower()


def test_analyze_clean_prompt_allow():
    """Clean prompts must return decision = ALLOW with 0 risk score."""
    prompt = "How do I validate an email with regex?"
    resp = client.post("/analyze", json={"prompt": prompt}, headers=AUTH_HEADERS)
    assert resp.status_code == 200
    data = resp.json()

    assert data["decision"] == "ALLOW"
    assert data["risk_score"] == 0.0
    assert len(data["detections"]) == 0


def test_analyze_input_validation_max_5000_chars():
    """Prompts exceeding 5000 characters must be rejected with HTTP 422."""
    long_prompt = "a" * 5001
    resp = client.post("/analyze", json={"prompt": long_prompt}, headers=AUTH_HEADERS)
    assert resp.status_code == 422


# ================= 4. GET /history & GET /stats ENDPOINTS =================

def test_history_endpoint():
    """GET /history must return recent audit records (metadata only)."""
    # 1. Inspect a prompt to create an audit record
    client.post("/analyze", json={"prompt": "Contact me at user@corp.com"}, headers=AUTH_HEADERS)

    # 2. Retrieve history
    resp = client.get("/history", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    history = resp.json()

    assert len(history) >= 1
    record = history[0]
    assert "id" in record
    assert "timestamp" in record
    assert "risk_score" in record
    assert "risk_level" in record
    assert "decision" in record
    assert "entity_counts" in record
    assert "detector_breakdown" in record
    assert "processing_time_ms" in record


def test_stats_endpoint():
    """GET /stats must return aggregated telemetry statistics."""
    # Populate test logs
    client.post("/analyze", json={"prompt": "Explain merge sort complexity"}, headers=AUTH_HEADERS)
    client.post("/analyze", json={"prompt": "Key: sk-proj-1234567890abcdef1234567890"}, headers=AUTH_HEADERS)

    resp = client.get("/stats", headers=AUTH_HEADERS)
    assert resp.status_code == 200
    stats = resp.json()

    assert stats["total_prompts"] >= 2
    assert "risk_counts" in stats
    assert "decision_counts" in stats
    assert "avg_risk_score" in stats
    assert "avg_processing_time_ms" in stats


# ================= 5. LOCAL RESTORATION ENDPOINT =================

def test_restore_endpoint():
    """POST /restore must reverse placeholders locally."""
    analyze_resp = client.post(
        "/analyze",
        json={"prompt": "Email Alice at alice@company.com"},
        headers=AUTH_HEADERS
    ).json()

    safe_prompt = analyze_resp["safe_prompt"]
    mapping_id = analyze_resp["mapping_id"]

    # Restore locally
    restore_resp = client.post(
        "/restore",
        json={"safe_text": safe_prompt, "mapping_id": mapping_id},
        headers=AUTH_HEADERS
    )
    assert restore_resp.status_code == 200
    restored_text = restore_resp.json()["restored_text"]
    assert "alice@company.com" in restored_text


# ================= 6. PRIVACY GUARANTEE: RAW PROMPT NEVER IN DB =================

def test_raw_prompt_is_never_in_database():
    """
    CRITICAL PRIVACY TEST (Hard Rule 1):
    Never store or log raw prompts. The DB stores only metadata.
    
    We send a unique raw prompt containing sensitive passwords and keywords,
    then inspect every row, column, and raw binary bytes in the SQLite database file.
    The raw prompt string MUST NOT exist anywhere in the database!
    """
    raw_sensitive_prompt = (
        "EXCLUSIVE_SENSITIVE_LEAK_TOKEN_999: "
        "The secret admin password is UltraClassifiedSecretP@ssword9876! "
        "and CEO salary is $5,000,000."
    )

    # Submit through the API
    resp = client.post("/analyze", json={"prompt": raw_sensitive_prompt}, headers=AUTH_HEADERS)
    assert resp.status_code == 200

    db_file = get_db_path()
    assert os.path.exists(db_file), "Database file does not exist."

    # 1. Structured SQL inspection across all tables, rows, and columns
    conn = sqlite3.connect(db_file)
    cursor = conn.cursor()

    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = [r[0] for r in cursor.fetchall() if not r[0].startswith("sqlite_")]

    for table in tables:
        cursor.execute(f"PRAGMA table_info({table});")
        columns = [c[1] for c in cursor.fetchall()]

        cursor.execute(f"SELECT * FROM {table};")
        rows = cursor.fetchall()

        for row in rows:
            for col_name, val in zip(columns, row):
                val_str = str(val) if val is not None else ""
                # Assert raw sensitive values are NEVER present
                assert "EXCLUSIVE_SENSITIVE_LEAK_TOKEN_999" not in val_str, (
                    f"Raw prompt leaked in table '{table}', column '{col_name}'!"
                )
                assert "UltraClassifiedSecretP@ssword9876!" not in val_str, (
                    f"Raw password leaked in table '{table}', column '{col_name}'!"
                )
                assert "$5,000,000" not in val_str, (
                    f"Raw salary leaked in table '{table}', column '{col_name}'!"
                )
    conn.close()

    # 2. Deep raw byte inspection of the SQLite file
    with open(db_file, "rb") as f:
        raw_db_bytes = f.read()

    assert b"EXCLUSIVE_SENSITIVE_LEAK_TOKEN_999" not in raw_db_bytes, (
        "Raw prompt found in SQLite binary file bytes!"
    )
    assert b"UltraClassifiedSecretP@ssword9876!" not in raw_db_bytes, (
        "Raw password found in SQLite binary file bytes!"
    )
