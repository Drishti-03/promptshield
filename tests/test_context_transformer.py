"""
PromptShield Automated Test Suite: Transformer Contextual Sensitivity Detection Layer
Tests the BERT/DistilBERT classifier across:
1. Sensitive financial information
2. Confidential corporate strategy
3. HR and legal information
4. General public information
5. Ambiguous prompts
6. Model unavailable or loading failure handling
7. Integration with existing redaction and policy engine
8. Privacy verification (no sensitive prompt leakage in SQLite audit logs)
"""

import pytest
import os
import sys
from pathlib import Path

# Ensure project root is available to pytest
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from backend.app.core.context_classifier import ContextualClassifier
from backend.app.engine.policy_engine import PolicyEngine
from backend.app.engine.placeholder_manager import PlaceholderManager
from backend.app.db.database import (
    init_db, log_audit_event, get_audit_logs, clear_audit_logs
)


@pytest.fixture(scope="module")
def shared_classifier():
    """Initializes the contextual classifier once for test performance."""
    return ContextualClassifier()


# ================= TEST 1: SENSITIVE FINANCIAL INFORMATION =================
def test_sensitive_financial_information(shared_classifier):
    prompt = "Summarize the quarterly EBITDA, net profit margins, and executive compensation report."
    findings = shared_classifier.scan(prompt)
    
    assert len(findings) > 0
    categories = [f.entity_type for f in findings]
    assert any(c in ["CONFIDENTIAL_FINANCIAL", "CONFIDENTIAL_BUSINESS"] for c in categories)
    
    # If transformer is active, check metadata
    tf_findings = [f for f in findings if f.detector == "transformer_distilbert"]
    if tf_findings:
        assert tf_findings[0].metadata["confidence"] >= 0.50
        assert tf_findings[0].risk_score > 0.40


# ================= TEST 2: CONFIDENTIAL CORPORATE STRATEGY =================
def test_confidential_corporate_strategy(shared_classifier):
    prompt = "Prepare the executive memo for the confidential takeover acquisition of Project Titan before the board meeting."
    findings = shared_classifier.scan(prompt)
    
    assert len(findings) > 0
    categories = [f.entity_type for f in findings]
    assert any(c in ["CONFIDENTIAL_STRATEGY", "CONFIDENTIAL_BUSINESS"] for c in categories)


# ================= TEST 3: HR AND LEGAL INFORMATION =================
def test_hr_and_legal_information(shared_classifier):
    prompt = "Draft the employee termination notice and severance agreement under strict NDA compliance."
    findings = shared_classifier.scan(prompt)
    
    assert len(findings) > 0
    categories = [f.entity_type for f in findings]
    assert any(c in ["CONFIDENTIAL_HR_LEGAL", "CONFIDENTIAL_BUSINESS"] for c in categories)


# ================= TEST 4: GENERAL PUBLIC INFORMATION =================
def test_general_public_information(shared_classifier):
    prompt = "What is the capital city of Australia and how does photosynthesis work in plants?"
    findings = shared_classifier.scan(prompt)
    
    # General knowledge should not produce sensitive findings
    assert len(findings) == 0


# ================= TEST 5: AMBIGUOUS PROMPTS =================
def test_ambiguous_prompts(shared_classifier):
    prompt = "The meeting took place yesterday afternoon in the building."
    findings = shared_classifier.scan(prompt)
    
    # Neutral/ambiguous sentences must not trigger high-risk false positives
    high_risk_findings = [f for f in findings if f.risk_score >= 0.70]
    assert len(high_risk_findings) == 0


# ================= TEST 6: MODEL UNAVAILABLE OR LOADING FAILURE =================
def test_model_unavailable_or_loading_failure():
    # Instantiate with an invalid model identifier
    broken_classifier = ContextualClassifier(
        model_name="nonexistent/invalid-model-name-xyz12345",
        enabled=True
    )
    
    # Must handle failure gracefully without crashing
    assert broken_classifier.is_loaded is False
    assert broken_classifier.load_error is not None
    assert broken_classifier.active_model_source == "UNAVAILABLE"
    
    # Scanning should not raise an uncaught exception
    res = broken_classifier.scan("Test prompt with salary details")
    assert isinstance(res, list)


# ================= TEST 7: INTEGRATION WITH REDACTION & POLICY ENGINE =================
def test_integration_with_redaction_and_policy_engine():
    engine = PolicyEngine()
    prompt = "Summarize the confidential compensation report and email it to dev.lead@corp.internal"
    
    result = engine.evaluate(prompt)
    
    # Check policy enforcement
    assert result["risk_level"] in ["MEDIUM", "HIGH"]
    assert result["action"] == "REDACT"
    assert "dev.lead@corp.internal" not in result["safe_prompt"]
    assert "[EMAIL_1]" in result["safe_prompt"]
    
    # Verify local restoration works
    mapping_id = result["mapping_id"]
    restored = PlaceholderManager.restore_prompt(result["safe_prompt"], mapping_id)
    assert "dev.lead@corp.internal" in restored


# ================= TEST 8: PRIVACY VERIFICATION (NO SENSITIVE PROMPTS IN LOGS) =================
def test_privacy_guarantee_no_sensitive_prompts_in_logs():
    os.environ["PROMPTSHIELD_DB"] = "test_privacy_promptshield.db"
    init_db()
    clear_audit_logs()
    
    sensitive_raw = "My top secret password is SuperSecretPass2026! and my salary is $250,000"
    safe_sanitized = "My top secret password is [PASSWORD_1] and my salary is [FINANCIAL_DATA_1]"
    
    log_id = log_audit_event(
        prompt=sensitive_raw,
        safe_prompt=safe_sanitized,
        risk_score=0.90,
        risk_level="HIGH",
        action="BLOCK",
        findings=[{"entity_type": "PASSWORD", "risk_score": 0.95}],
        latency_ms=15.0
    )
    
    logs = get_audit_logs(limit=5)
    assert len(logs) == 1
    
    # Inspect stored content in SQLite database
    stored_preview = logs[0]["prompt_preview"]
    stored_safe = logs[0]["safe_prompt"]
    
    # Verify raw sensitive data is NEVER present in the database fields
    assert "SuperSecretPass2026!" not in stored_preview
    assert "$250,000" not in stored_preview
    assert "SuperSecretPass2026!" not in stored_safe
    
    clear_audit_logs()
    if os.path.exists("test_privacy_promptshield.db"):
        try:
            os.remove("test_privacy_promptshield.db")
        except Exception:
            pass
