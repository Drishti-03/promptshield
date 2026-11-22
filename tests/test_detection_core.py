"""
PromptShield Detection Core Unit & Integration Test Suite
Verifies all backend detection components:
- Regex detector (EMAIL, PHONE, API_KEY, PASSWORD, CREDIT_CARD, AADHAAR, PAN, IP_ADDRESS, JWT, DB_CONNECTION)
- NER detector (spaCy PERSON/ORG/GPE, context rules, CONFIDENTIAL_DOCUMENT keywords)
- Code detector (AST assignments, function calls, syntax error resilience)
- Merged overlaps via priority rule in detect_all()
- Redactor consistency (same value -> same placeholder, local restoration)
- Risk scoring (0-100 scale, LOW/MEDIUM/HIGH tiers, plain-English reason)
- Policy enforcement (API Key MUST produce BLOCK)
- Full benchmark validation on tests/cases.py (25 cases)
"""

import pytest
import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.detectors.regex_detector import RegexDetector
from backend.detectors.ner_detector import SpacyNERDetector
from backend.detectors.code_detector import CodeASTAnalyzer
from backend.detectors import detect_all, merge_overlaps
from backend.redactor import Redactor
from backend.risk import RiskScorer
from tests.cases import TEST_CASES


# ================= 1. REGEX DETECTOR TESTS =================

def test_regex_email():
    detector = RegexDetector()
    findings = detector.scan("Contact me at user.name@domain.co.in for info.")
    types = [f.type for f in findings]
    texts = [f.text for f in findings]
    assert "EMAIL" in types
    assert "user.name@domain.co.in" in texts


def test_regex_phone_and_aadhaar_priority():
    detector = RegexDetector()
    # Rule 4: Aadhaar must be tested BEFORE phone
    prompt = "Aadhaar: 2345 6789 0123 and Mobile: +91-9876543210"
    findings = detector.scan(prompt)
    types = [f.type for f in findings]
    assert "AADHAAR" in types
    assert "PHONE" in types


def test_regex_pan():
    detector = RegexDetector()
    findings = detector.scan("My Indian PAN card is ABCDE1234F.")
    types = [f.type for f in findings]
    texts = [f.text for f in findings]
    assert "PAN" in types
    assert "ABCDE1234F" in texts


def test_regex_credit_card():
    detector = RegexDetector()
    findings = detector.scan("Card number: 4532-1234-5678-9010.")
    types = [f.type for f in findings]
    assert "CREDIT_CARD" in types


def test_regex_api_keys_known_prefixes():
    detector = RegexDetector()
    prompt = "Keys: sk-proj-1234567890abcdef1234567890 and AKIAIOSFODNN7EXAMPLE and ghp_111122223333444455556666777788889999"
    findings = detector.scan(prompt)
    types = [f.type for f in findings]
    assert types.count("API_KEY") >= 3


def test_regex_api_key_contextual():
    detector = RegexDetector()
    prompt = "api_key = 'randomtoken1234567890'"
    findings = detector.scan(prompt)
    types = [f.type for f in findings]
    assert "API_KEY" in types


def test_regex_jwt_and_db_connection():
    detector = RegexDetector()
    prompt = (
        "Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozG4Z1p_q\n"
        "DB: postgresql://admin:secret@localhost:5432/mydb"
    )
    findings = detector.scan(prompt)
    types = [f.type for f in findings]
    assert "JWT" in types
    assert "DB_CONNECTION" in types


def test_regex_tricky_safe_git_hash_and_uuid_not_api_key():
    detector = RegexDetector()
    # Spec Rule 4: Never flag git hashes, UUIDs, or plain numbers alone as API keys
    prompt = "Commit 4b825dc642cb6eb9a060e54bf8d69288fbee4904 and UUID 123e4567-e89b-12d3-a456-426614174000"
    findings = detector.scan(prompt)
    api_keys = [f for f in findings if f.type == "API_KEY"]
    assert len(api_keys) == 0


def test_regex_tricky_safe_email_regex_question():
    detector = RegexDetector()
    prompt = "How do I validate an email with regex?"
    findings = detector.scan(prompt)
    assert len(findings) == 0


# ================= 2. NER DETECTOR TESTS =================

def test_ner_confidential_document_keywords():
    detector = SpacyNERDetector()
    prompt = "Review the salary report, Q3 revenue figures, and the merger contract."
    findings = detector.scan(prompt)
    types = [f.type for f in findings]
    assert "CONFIDENTIAL_DOCUMENT" in types
    assert len([t for t in types if t == "CONFIDENTIAL_DOCUMENT"]) >= 3


def test_ner_context_rule_lowercase_name():
    detector = SpacyNERDetector()
    # Spec Rule 5: Catch lowercase names via context rules
    prompt = "The salary of ravi is being finalized. Please send to priya."
    findings = detector.scan(prompt)
    person_texts = [f.text.lower() for f in findings if f.type == "PERSON"]
    assert "ravi" in person_texts or "priya" in person_texts


def test_ner_excluded_words_python_monday():
    detector = SpacyNERDetector()
    # Spec Rule 5: Common words like "Python" or "Monday" must NOT be flagged as PERSON
    prompt = "I love learning Python on Monday."
    findings = detector.scan(prompt)
    person_texts = [f.text.lower() for f in findings if f.type == "PERSON"]
    assert "python" not in person_texts
    assert "monday" not in person_texts


# ================= 3. CODE AST DETECTOR TESTS =================

def test_code_ast_assignment_secret():
    detector = CodeASTAnalyzer()
    code = """
    ```python
    def connect():
        api_key = "sk-proj-testkey123456789"
        password = "ProductionPassword2024!"
        return api_key
    ```
    """
    findings = detector.scan(code)
    types = [f.type for f in findings]
    texts = [f.text for f in findings]
    assert "API_KEY" in types or "PASSWORD" in types
    assert "sk-proj-testkey123456789" in texts or "ProductionPassword2024!" in texts


def test_code_ast_function_call_secret():
    detector = CodeASTAnalyzer()
    code = "client = Client(password='MySecretPassword99')"
    findings = detector.scan(code)
    texts = [f.text for f in findings]
    assert "MySecretPassword99" in texts


def test_code_ast_graceful_syntax_error():
    detector = CodeASTAnalyzer()
    # Broken syntax must not raise an uncaught exception
    broken_code = "def broken(x, y: return x +"
    findings = detector.scan(broken_code)
    assert isinstance(findings, list)


# ================= 4. OVERLAP MERGING & DETECT_ALL TESTS =================

def test_detect_all_overlap_priority():
    # Spec Rule 3: API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE
    # If a span matches both API_KEY and PERSON/CONFIDENTIAL_DOCUMENT, API_KEY wins
    text = "api_key = 'sk-proj-1234567890abcdef'"
    findings = detect_all(text)
    types = [f["type"] for f in findings]
    assert "API_KEY" in types


def test_detect_all_returns_standard_format():
    text = "Contact alice@example.com"
    findings = detect_all(text)
    assert len(findings) > 0
    item = findings[0]
    # Format must contain: type, text, start, end, source, confidence
    for key in ["type", "text", "start", "end", "source", "confidence"]:
        assert key in item


# ================= 5. REDACTOR CONSISTENCY & RESTORATION TESTS =================

def test_redactor_spec_example():
    # Spec Rule 9: "Summarize Ravi's salary report and send it to ravi@company.com"
    # -> "Summarize [PERSON_1]'s [CONFIDENTIAL_DOCUMENT_1] and send it to [EMAIL_1]"
    prompt = "Summarize Ravi's salary report and send it to ravi@company.com"
    findings = detect_all(prompt)
    safe_prompt, mapping_id, mapping = Redactor.redact(prompt, findings)

    assert "[PERSON_1]" in safe_prompt or "[PERSON" in safe_prompt
    assert "[CONFIDENTIAL_DOCUMENT_1]" in safe_prompt or "[CONFIDENTIAL_DOCUMENT" in safe_prompt
    assert "[EMAIL_1]" in safe_prompt or "[EMAIL" in safe_prompt
    assert "ravi@company.com" not in safe_prompt

    # Local restoration test
    restored = Redactor.restore(safe_prompt, mapping_id)
    assert "ravi@company.com" in restored


def test_redactor_consistency_same_value_same_placeholder():
    prompt = "Send email to test@domain.com. I repeat, write to test@domain.com."
    findings = detect_all(prompt)
    safe_prompt, mapping_id, mapping = Redactor.redact(prompt, findings)

    # Both occurrences of test@domain.com must be replaced with [EMAIL_1]
    assert safe_prompt.count("[EMAIL_1]") == 2
    assert "[EMAIL_2]" not in safe_prompt


# ================= 6. RISK SCORING & POLICY ENFORCEMENT TESTS =================

def test_risk_scorer_api_key_must_block():
    scorer = RiskScorer()
    # Requirement: An API key MUST produce BLOCK!
    findings = [{"type": "API_KEY", "confidence": 0.95}]
    result = scorer.evaluate_risk(findings)

    assert result["action"] == "BLOCK"
    assert result["level"] == "HIGH"
    assert result["score"] >= 70.0
    assert "reason" in result
    assert isinstance(result["reason"], str)
    assert len(result["reason"]) > 10


def test_risk_scorer_clean_prompt_allow():
    scorer = RiskScorer()
    result = scorer.evaluate_risk([])

    assert result["action"] == "ALLOW"
    assert result["level"] == "LOW"
    assert result["score"] == 0.0
    assert "safe" in result["reason"].lower() or "clean" in result["reason"].lower()


def test_risk_scorer_tiers():
    scorer = RiskScorer()
    # Medium risk: e.g. email only
    email_result = scorer.evaluate_risk([{"type": "EMAIL", "confidence": 0.85}])
    assert email_result["level"] in ["MEDIUM", "LOW"]
    assert email_result["action"] in ["REDACT", "WARN"]


# ================= 7. BENCHMARK SUITE ON 25 CASES =================

@pytest.mark.parametrize("case", TEST_CASES, ids=[f"Case_{c['id']}_{c['name']}" for c in TEST_CASES])
def test_all_25_cases(case):
    findings = detect_all(case["prompt"])
    types_found = [f["type"] for f in findings]
    
    scorer = RiskScorer()
    risk_info = scorer.evaluate_risk(findings)

    # 1. Tricky safe prompts must ALLOW
    if case["is_safe"]:
        assert len(findings) == 0, f"False positive detected in safe prompt: {findings}"
        assert risk_info["action"] == "ALLOW"
        assert risk_info["score"] == 0.0

    # 2. Sensitive prompts with API keys must BLOCK
    if "API_KEY" in case["expected_types"] or "JWT" in case["expected_types"] or "DB_CONNECTION" in case["expected_types"]:
        assert risk_info["action"] == "BLOCK", f"API Key / Credential prompt did not produce BLOCK: {risk_info}"

    # 3. Verify expected types are detected
    for expected_t in case["expected_types"]:
        assert any(
            t == expected_t or 
            (expected_t in ["JWT", "DB_CONNECTION", "API_KEY"] and t in ["API_KEY", "JWT", "DB_CONNECTION"])
            for t in types_found
        ), f"Expected type {expected_t} not found in {types_found} for prompt: {case['prompt']}"
