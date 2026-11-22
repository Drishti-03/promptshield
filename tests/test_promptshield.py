"""
PromptShield Automated Test Suite
Verifies detection layers, placeholder generation, local restoration, policy decisions, and audit persistence.
"""

import pytest
import os
import sys
from pathlib import Path

# Ensure project root is available to pytest
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from backend.app.core.regex_detector import RegexDetector
from backend.app.core.ner_detector import SpacyNERDetector
from backend.app.core.context_classifier import ContextualClassifier
from backend.app.core.ast_code_analyzer import CodeASTAnalyzer
from backend.app.engine.placeholder_manager import PlaceholderManager
from backend.app.engine.policy_engine import PolicyEngine
from backend.app.db.database import (
    init_db, log_audit_event, get_audit_logs, get_audit_stats, clear_audit_logs
)


# ================= FIXTURES =================
@pytest.fixture(autouse=True)
def setup_test_db():
    os.environ["PROMPTSHIELD_DB"] = "test_promptshield.db"
    init_db()
    clear_audit_logs()
    yield
    clear_audit_logs()
    if os.path.exists("test_promptshield.db"):
        try:
            os.remove("test_promptshield.db")
        except Exception:
            pass


# ================= LAYER 1: REGEX TESTS =================
def test_regex_email_detection():
    detector = RegexDetector()
    prompt = "Please send the file to test.user@company.com and cc manager@domain.org"
    findings = detector.scan(prompt)
    types = [f.entity_type for f in findings]
    texts = [f.matched_text for f in findings]
    
    assert "EMAIL" in types
    assert "test.user@company.com" in texts
    assert "manager@domain.org" in texts


def test_regex_phone_detection():
    detector = RegexDetector()
    prompt = "Reach support at +1-555-839-2019 or mobile +91-9876543210 immediately."
    findings = detector.scan(prompt)
    types = [f.entity_type for f in findings]
    
    assert "PHONE" in types
    assert len(findings) >= 2


def test_regex_api_keys_and_passwords():
    detector = RegexDetector()
    prompt = "Here is my key: sk-proj-9843hf9834hf9834hf9834hf8934hf and password: MySuperSecretPass123"
    findings = detector.scan(prompt)
    types = [f.entity_type for f in findings]
    texts = [f.matched_text for f in findings]

    assert "API_KEY_OPENAI" in types
    assert "PASSWORD" in types
    assert "MySuperSecretPass123" in texts


def test_regex_aws_and_github_keys():
    detector = RegexDetector()
    prompt = "Deploy with AKIAIOSFODNN7EXAMPLE and ghp_111122223333444455556666777788889999"
    findings = detector.scan(prompt)
    types = [f.entity_type for f in findings]

    assert "API_KEY_AWS" in types
    assert "API_KEY_GITHUB" in types


# ================= LAYER 2: NER TESTS =================
def test_ner_person_and_org_detection():
    detector = SpacyNERDetector()
    prompt = "Contact Dr. Sarah Jenkins regarding the Acme Corp partnership."
    findings = detector.scan(prompt)
    types = [f.entity_type for f in findings]
    
    assert "PERSON" in types or "ORG" in types


# ================= LAYER 3: CONTEXT TESTS =================
def test_context_confidentiality_detection():
    classifier = ContextualClassifier()
    prompt = "Summarize the salary report, compensation breakdown, and Q4 forecast for the acquisition."
    findings = classifier.scan(prompt)
    types = [f.entity_type for f in findings]

    assert any(t in ["CONFIDENTIAL_FINANCIAL", "CONFIDENTIAL_STRATEGY", "CONFIDENTIAL_BUSINESS"] for t in types)
    assert len(findings) >= 2


# ================= LAYER 4: AST CODE TESTS =================
def test_ast_hardcoded_secret_in_code():
    analyzer = CodeASTAnalyzer()
    code_prompt = """
    ```python
    def connect():
        api_key = "sk-proj-testkey123456789"
        password = "ProductionPassword2024!"
        return api_key
    ```
    """
    findings = analyzer.scan(code_prompt)
    types = [f.entity_type for f in findings]
    texts = [f.matched_text for f in findings]

    assert "SOURCE_CODE_SECRET" in types
    assert "sk-proj-testkey123456789" in texts or "ProductionPassword2024!" in texts


def test_ast_database_uri_detection():
    analyzer = CodeASTAnalyzer()
    prompt = "Database endpoint: postgresql://admin:P@ss123@prod-db.internal:5432/main_db"
    findings = analyzer.scan(prompt)
    types = [f.entity_type for f in findings]

    assert "DATABASE_URI" in types


# ================= LAYER 5: PLACEHOLDER & RESTORATION TESTS =================
def test_placeholder_consistency_and_redaction():
    engine = PolicyEngine()
    prompt = "Send Ravi's salary report to ravi@company.com and also cc ravi@company.com"
    result = engine.evaluate(prompt)

    safe = result["safe_prompt"]
    # Check that ravi@company.com is masked and consistent
    assert "ravi@company.com" not in safe
    assert "[EMAIL_1]" in safe
    # If ravi@company.com appeared twice, both must map to [EMAIL_1]
    assert safe.count("[EMAIL_1]") == 2


def test_local_restoration():
    prompt = "Contact Alice at alice@test.org about confidential strategy"
    result = PolicyEngine().evaluate(prompt)
    safe_prompt = result["safe_prompt"]
    mapping_id = result["mapping_id"]

    assert "alice@test.org" not in safe_prompt

    # Simulate an LLM producing a response echoing the safe prompt
    simulated_llm_output = f"Processed request for {safe_prompt}"
    
    # Restore locally
    restored = PlaceholderManager.restore_prompt(simulated_llm_output, mapping_id)
    assert "alice@test.org" in restored


# ================= POLICY ENGINE & DECISION TESTS =================
def test_policy_allow_benign_prompt():
    engine = PolicyEngine()
    benign_prompt = "Explain how quicksort works and compare it to merge sort."
    result = engine.evaluate(benign_prompt)

    assert result["risk_level"] == "LOW"
    assert result["action"] == "ALLOW"
    assert result["findings_count"] == 0


def test_policy_redact_sensitive_prompt():
    engine = PolicyEngine()
    prompt = "Summarize Ravi's salary report and send it to ravi@company.com."
    result = engine.evaluate(prompt)

    assert result["risk_level"] in ["MEDIUM", "HIGH"]
    assert result["action"] == "REDACT"
    assert "ravi@company.com" not in result["safe_prompt"]


def test_policy_block_critical_secret():
    engine = PolicyEngine()
    critical_prompt = "Use AWS key AKIAIOSFODNN7EXAMPLE with password = SuperSecret2024! to access postgresql://admin:p@ss@db:5432/data"
    result = engine.evaluate(critical_prompt)

    assert result["risk_level"] == "HIGH"
    assert result["action"] == "BLOCK"


# ================= SQLITE AUDIT PERSISTENCE TESTS =================
def test_sqlite_audit_logging():
    log_id = log_audit_event(
        prompt="Test prompt",
        safe_prompt="Safe prompt",
        risk_score=0.85,
        risk_level="HIGH",
        action="BLOCK",
        findings=[{"entity_type": "API_KEY", "matched_text": "sk-test", "risk_score": 0.95}],
        latency_ms=12.5
    )
    assert log_id is not None
    assert log_id > 0

    logs = get_audit_logs(limit=10)
    assert len(logs) == 1
    assert logs[0]["risk_level"] == "HIGH"
    assert logs[0]["action"] == "BLOCK"

    stats = get_audit_stats()
    assert stats["total_prompts"] == 1
    assert stats["risk_counts"].get("HIGH") == 1
