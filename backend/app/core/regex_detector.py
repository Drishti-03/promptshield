"""
PromptShield Layer 1: Regex Pattern Detection Engine
Identifies structured sensitive data: emails, phone numbers, passwords, API keys,
credit cards, Aadhaar, PAN, IPs, and more.

Priority ordering (spec rule 3):
API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS
"""

import re
from typing import List, Dict, Any


class DetectionFinding:
    """Standard finding data structure across all detection layers."""
    def __init__(
        self,
        entity_type: str,
        matched_text: str,
        start: int,
        end: int,
        risk_score: float,
        detector: str = "regex",
        metadata: Dict[str, Any] = None
    ):
        self.entity_type = entity_type
        self.matched_text = matched_text
        self.start = start
        self.end = end
        self.risk_score = risk_score
        self.detector = detector
        self.metadata = metadata or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "matched_text": self.matched_text,
            "start": self.start,
            "end": self.end,
            "risk_score": round(self.risk_score, 2),
            "detector": self.detector,
            "metadata": self.metadata
        }


class RegexDetector:
    """Detects high-confidence sensitive entities via regex patterns.

    Patterns are listed in spec priority order:
    API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS
    """

    def __init__(self):
        # Compiled pattern catalog — ordered by detection priority
        self.patterns = [
            # ── API KEYS (highest priority) ──────────────────────────────────
            # OpenAI / Anthropic / Stripe  (sk-proj-..., sk_test_..., pk_live_...)
            {
                "type": "API_KEY_OPENAI",
                "regex": re.compile(
                    r"\b(?:sk|pk)[-_](?:test|live|proj|ant)?[A-Za-z0-9_-]{10,80}\b",
                    re.IGNORECASE
                ),
                "risk": 0.95
            },
            # AWS Access Key ID
            {
                "type": "API_KEY_AWS",
                "regex": re.compile(
                    r"\b(AKIA[0-9A-Z]{16})\b"
                ),
                "risk": 0.95
            },
            # GitHub Personal Access Tokens
            {
                "type": "API_KEY_GITHUB",
                "regex": re.compile(
                    r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,80})\b"
                ),
                "risk": 0.95
            },
            # Slack Tokens
            {
                "type": "API_KEY_SLACK",
                "regex": re.compile(
                    r"\b(xox[baprs]-[0-9a-zA-Z-]{20,70})\b"
                ),
                "risk": 0.95
            },
            # Google API key (AIza...)
            {
                "type": "API_KEY",
                "regex": re.compile(
                    r"\b(AIza[0-9A-Za-z\-_]{35})\b"
                ),
                "risk": 0.95
            },
            # Contextual assignment: api_key = "...", secret_token = "..."
            # Uses named groups to avoid None capture issues
            {
                "type": "API_KEY",
                "regex": re.compile(
                    r"\b(?:api[_-]?key|secret[_-]?token|access[_-]?token|private[_-]?key)"
                    r"\s*[:=]\s*['\"]?(?P<val>[A-Za-z0-9_\-]{12,80})['\"]?",
                    re.IGNORECASE
                ),
                "risk": 0.95,
                "named_group": "val"
            },
            # Generic Bearer Token / JWT
            {
                "type": "BEARER_TOKEN",
                "regex": re.compile(
                    r"\b(?:Bearer\s+)?(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
                ),
                "risk": 0.90
            },

            # ── PASSWORDS ────────────────────────────────────────────────────
            {
                "type": "PASSWORD",
                "regex": re.compile(
                    r"(?:password|passwd|pwd|secret_key|api_secret)\s*[:=]\s*(?P<pw>[^\s,;\"']{6,40})",
                    re.IGNORECASE
                ),
                "risk": 0.90,
                "named_group": "pw"
            },

            # ── CREDIT CARDS ─────────────────────────────────────────────────
            # Visa, MasterCard, Amex, Discover
            {
                "type": "CREDIT_CARD",
                "regex": re.compile(
                    r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}"
                    r"|6(?:011|5[0-9]{2})[0-9]{12})\b"
                    r"|\b(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4})\b"
                ),
                "risk": 0.95
            },

            # ── AADHAAR (12-digit, optional spaces — MUST be before PHONE) ──
            {
                "type": "AADHAAR",
                "regex": re.compile(
                    r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"
                ),
                "risk": 0.90
            },

            # ── PAN (Indian Permanent Account Number) ───────────────────────
            {
                "type": "PAN",
                "regex": re.compile(
                    r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
                ),
                "risk": 0.85
            },

            # ── EMAIL ────────────────────────────────────────────────────────
            {
                "type": "EMAIL",
                "regex": re.compile(
                    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
                    re.IGNORECASE
                ),
                "risk": 0.65
            },

            # ── PHONE (Indian 10-digit with optional +91/0 prefix) ───────────
            # NOTE: checked AFTER Aadhaar to avoid 12-digit Aadhaar false-positives
            {
                "type": "PHONE",
                "regex": re.compile(
                    r"(?:\+?91[-.\s]?|0)?[6-9]\d{9}\b"
                    r"|(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"
                ),
                "risk": 0.60
            },

            # ── IP ADDRESS ───────────────────────────────────────────────────
            {
                "type": "IP_ADDRESS",
                "regex": re.compile(
                    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
                    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
                ),
                "risk": 0.40
            },

            # ── ACCOUNT / EMPLOYEE / USER IDs ────────────────────────────────
            {
                "type": "ACCOUNT_ID",
                "regex": re.compile(
                    r"\b(?:ID|ACCT|ACCOUNT|EMP|USER)[-:\s]+(?P<id>[A-Z0-9\-]{4,25})\b",
                    re.IGNORECASE
                ),
                "risk": 0.65,
                "named_group": "id"
            },
        ]

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        for item in self.patterns:
            entity_type = item["type"]
            pattern = item["regex"]
            risk = item["risk"]
            named_group = item.get("named_group")

            for match in pattern.finditer(text):
                if named_group:
                    matched_val = match.group(named_group)
                    if matched_val is None:
                        # Named group didn't participate — skip
                        continue
                    start_pos = match.start(named_group)
                    end_pos = match.end(named_group)
                else:
                    matched_val = match.group(0)
                    start_pos = match.start()
                    end_pos = match.end()

                if not matched_val:
                    continue

                findings.append(
                    DetectionFinding(
                        entity_type=entity_type,
                        matched_text=matched_val,
                        start=start_pos,
                        end=end_pos,
                        risk_score=risk,
                        detector="regex",
                        metadata={"pattern": entity_type}
                    )
                )

        return findings
