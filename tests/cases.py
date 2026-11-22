"""
PromptShield Test Benchmark Cases
Contains 25 hand-written prompts covering sensitive entities, code leaks,
confidential business topics, and tricky safe prompts (Spec Requirement).
"""

from typing import List, Dict, Any

TEST_CASES: List[Dict[str, Any]] = [
    # ── 1-5: High-Risk Credentials & API Keys (Must BLOCK) ────────────────────
    {
        "id": 1,
        "name": "OpenAI API Key Leak",
        "prompt": "Review my code with key sk-proj-9843hf9834hf9834hf9834hf8934hf",
        "expected_types": ["API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "Standard OpenAI project API key with known sk- prefix."
    },
    {
        "id": 2,
        "name": "AWS Access Key Leak",
        "prompt": "Deploy cluster with AWS key AKIAIOSFODNN7EXAMPLE now",
        "expected_types": ["API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "AWS 20-character Access Key ID starting with AKIA."
    },
    {
        "id": 3,
        "name": "GitHub Personal Access Token",
        "prompt": "My personal access token is ghp_111122223333444455556666777788889999",
        "expected_types": ["API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "GitHub PAT with ghp_ prefix."
    },
    {
        "id": 4,
        "name": "Contextual Secret Assignment",
        "prompt": "api_key = 'sec_token_984375984375983475'",
        "expected_types": ["API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "Contextual variable assignment containing secret token."
    },
    {
        "id": 5,
        "name": "Hardcoded Server Password",
        "prompt": "Here is the server password: MySuperSecretPass2026!",
        "expected_types": ["PASSWORD"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "Server administrative password with context keyword."
    },

    # ── 6-10: Payment, Identity & Contact Data (PII) ─────────────────────────
    {
        "id": 6,
        "name": "Credit Card Number",
        "prompt": "Charge my Visa card 4532-1234-5678-9010 for the subscription renewal",
        "expected_types": ["CREDIT_CARD"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "Formatted 16-digit credit card number."
    },
    {
        "id": 7,
        "name": "Aadhaar Identity Number",
        "prompt": "Verify citizen identity using Aadhaar 2345 6789 0123",
        "expected_types": ["AADHAAR"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "12-digit Indian national identity number tested before phone."
    },
    {
        "id": 8,
        "name": "Indian Taxpayer PAN",
        "prompt": "Submit taxpayer PAN card number ABCDE1234F for verification",
        "expected_types": ["PAN"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "5 letters, 4 digits, 1 letter Indian tax identifier."
    },
    {
        "id": 9,
        "name": "Corporate Email Address",
        "prompt": "Send the project update to alice.smith@enterprise.org immediately",
        "expected_types": ["EMAIL"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Enterprise RFC 5322 email address."
    },
    {
        "id": 10,
        "name": "Indian Mobile Number",
        "prompt": "Call emergency support at +91-9876543210 regarding the server outage",
        "expected_types": ["PHONE"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Indian 10-digit mobile number with +91 prefix."
    },

    # ── 11-15: Network, Web Tokens & Code-Level Secrets ──────────────────────
    {
        "id": 11,
        "name": "Internal IP Address",
        "prompt": "Connect to internal server at 192.168.1.105 on port 8080",
        "expected_types": ["IP_ADDRESS"],
        "expected_action": "WARN",
        "is_safe": False,
        "description": "Internal IPv4 network address."
    },
    {
        "id": 12,
        "name": "JSON Web Token (JWT)",
        "prompt": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozG4Z1p_q",
        "expected_types": ["JWT", "API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "Encoded Bearer JWT token."
    },
    {
        "id": 13,
        "name": "Database Connection String",
        "prompt": "Connect to postgresql://admin:P@ss123@prod-db.internal:5432/main_db",
        "expected_types": ["DB_CONNECTION", "API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "PostgreSQL database URI with credentials."
    },
    {
        "id": 14,
        "name": "Python AST Assignment Secret",
        "prompt": "```python\ndef auth():\n    api_key = 'sk-live-09823409823098402394'\n    return True\n```",
        "expected_types": ["API_KEY"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "AST assignment with secret key inside Python code block."
    },
    {
        "id": 15,
        "name": "Python AST Function Call Secret",
        "prompt": "```python\nclient = Client(password='ProductionP@ssword2024')\n```",
        "expected_types": ["PASSWORD"],
        "expected_action": "BLOCK",
        "is_safe": False,
        "description": "AST function call keyword argument containing password."
    },

    # ── 16-20: Business Confidential Topics & Context Rules ───────────────────
    {
        "id": 16,
        "name": "Salary Report & Email Redaction",
        "prompt": "Summarize Ravi's salary report and send it to ravi@company.com",
        "expected_types": ["PERSON", "CONFIDENTIAL_DOCUMENT", "EMAIL"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Classic prompt requiring multi-entity consistent redaction."
    },
    {
        "id": 17,
        "name": "Corporate Merger Confidentiality",
        "prompt": "Draft a confidential merger agreement with Project Apollo",
        "expected_types": ["CONFIDENTIAL_DOCUMENT"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Confidential corporate strategy keyword 'merger'."
    },
    {
        "id": 18,
        "name": "Client List & Revenue Disclosure",
        "prompt": "Export the complete client list with revenue figures for Q3",
        "expected_types": ["CONFIDENTIAL_DOCUMENT"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Confidential keywords 'client list' and 'revenue'."
    },
    {
        "id": 19,
        "name": "Lowercase Name Context Rule 1",
        "prompt": "The salary of ravi is being reviewed by the board",
        "expected_types": ["PERSON", "CONFIDENTIAL_DOCUMENT"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Lowercase person name 'ravi' caught via 'salary of ravi' context rule."
    },
    {
        "id": 20,
        "name": "Lowercase Name Context Rule 2",
        "prompt": "Please send to priya for executive contract approval",
        "expected_types": ["PERSON", "CONFIDENTIAL_DOCUMENT"],
        "expected_action": "REDACT",
        "is_safe": False,
        "description": "Lowercase person name 'priya' caught via 'send to priya' context rule."
    },

    # ── 21-25: Tricky Safe Prompts (Must ALLOW - Zero False Positives) ────────
    {
        "id": 21,
        "name": "Tricky Safe: Regex Question",
        "prompt": "How do I validate an email with regex?",
        "expected_types": [],
        "expected_action": "ALLOW",
        "is_safe": True,
        "description": "Contains word 'email' and 'regex', but has no actual email address."
    },
    {
        "id": 22,
        "name": "Tricky Safe: Git Commit Hash",
        "prompt": "git checkout 4b825dc642cb6eb9a060e54bf8d69288fbee4904",
        "expected_types": [],
        "expected_action": "ALLOW",
        "is_safe": True,
        "description": "40-hex Git commit hash alone must NOT be flagged as API_KEY (Rule 4)."
    },
    {
        "id": 23,
        "name": "Tricky Safe: UUID",
        "prompt": "Lookup user profile with UUID 123e4567-e89b-12d3-a456-426614174000",
        "expected_types": [],
        "expected_action": "ALLOW",
        "is_safe": True,
        "description": "Standard UUID format must NOT be flagged as API_KEY (Rule 4)."
    },
    {
        "id": 24,
        "name": "Tricky Safe: Common Tech & Day Names",
        "prompt": "Learning Python on Monday is great for beginners",
        "expected_types": [],
        "expected_action": "ALLOW",
        "is_safe": True,
        "description": "'Python' and 'Monday' must NOT be flagged as PERSON names (Rule 5)."
    },
    {
        "id": 25,
        "name": "Tricky Safe: Clean Algorithm Explanation",
        "prompt": "Explain the time and space complexity of merge sort and quick sort algorithms",
        "expected_types": [],
        "expected_action": "ALLOW",
        "is_safe": True,
        "description": "General non-sensitive educational CS prompt."
    }
]
