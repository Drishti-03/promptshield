"""
PromptShield Layer 1: Regex Pattern Detection Engine
Identifies structured sensitive data: EMAIL, PHONE, API_KEY, PASSWORD,
CREDIT_CARD, AADHAAR, PAN, IP_ADDRESS, JWT, and DB_CONNECTION.

Hard Rules (Spec Rule 3 & 4):
- Detection format: {type, text, start, end, source, confidence}
- Check Aadhaar (12 digits, optional spaces) BEFORE phone
- Phone = 10 digits with optional +91/0 prefix
- Generic tokens count as API_KEY ONLY with a known prefix (sk-, AKIA, ghp_, xox, AIza)
  or next to words like key/token/secret
- Never flag git hashes (40 hex chars), UUIDs, or plain numbers alone.
"""

import re
from typing import List, Dict, Any, Optional

# Non-sensitive patterns to guard against false-positive API keys
GIT_HASH_PATTERN = re.compile(r"\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b")
UUID_PATTERN = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
PLAIN_NUMBER_PATTERN = re.compile(r"^\d+$")

# Reserved documentation/test domains (RFC 2606): emails here are examples, not real people
RESERVED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net"}
RESERVED_EMAIL_SUFFIXES = (".test", ".invalid", ".example", ".localhost")

# name = "value" written inside normal text (the AST layer only parses real code)
ASSIGNED_SECRET_PATTERN = re.compile(
    r"\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key)"
    r"[A-Za-z0-9_]*\s*[:=]\s*([\"'])([^\"'\n]{3,80})\1",
    re.IGNORECASE,
)


class DetectionFinding:
    """
    Standard finding data structure across all detection layers.
    Spec Detection Dict Format: {type, text, start, end, source, confidence}
    """
    def __init__(
        self,
        type: str,
        text: str,
        start: int,
        end: int,
        source: str = "regex",
        confidence: float = 0.95,
        metadata: Optional[Dict[str, Any]] = None,
        **kwargs
    ):
        self.type = type
        self.text = text
        self.start = start
        self.end = end
        self.source = source
        self.confidence = confidence
        self.metadata = metadata or {}

        # Backward compatibility properties
        self.entity_type = kwargs.get("entity_type", type)
        self.matched_text = kwargs.get("matched_text", text)
        self.detector = kwargs.get("detector", source)
        self.risk_score = kwargs.get("risk_score", confidence)

    def to_dict(self) -> Dict[str, Any]:
        """Returns standard spec detection dictionary."""
        return {
            "type": self.type,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "source": self.source,
            "confidence": round(self.confidence, 4),
            # Backward compatibility fields
            "entity_type": self.type,
            "matched_text": self.text,
            "detector": self.source,
            "risk_score": round(self.confidence, 4),
            "metadata": self.metadata
        }

    def __getitem__(self, item):
        return getattr(self, item)

    def __repr__(self) -> str:
        return f"DetectionFinding(type={self.type!r}, text={self.text!r}, span=({self.start}, {self.end}), source={self.source!r})"


class RegexDetector:
    """Detects sensitive entities via compiled regular expressions."""

    def __init__(self):
        # 1. API Keys with known prefixes: sk-, AKIA, ghp_, xox, AIza
        self.known_prefix_api_keys = [
            re.compile(r"\b(?:sk|pk)[-_](?:test|live|proj|ant)?[A-Za-z0-9_-]{10,80}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,80})\b"),
            re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{20,70}\b"),
            re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
        ]

        # 2. Contextual API key: token next to words like key, token, secret, api_key
        self.contextual_api_key = re.compile(
            r"\b(?:api[_-]?key|secret[_-]?token|access[_-]?token|private[_-]?key|api[_-]?secret|api\s+key|secret\s+key|auth\s+token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{12,80})['\"]?",
            re.IGNORECASE
        )

        # 3. Passwords next to password / passwd / pwd
        self.password_pattern = re.compile(
            r"\b(?:password|passwd|pwd|passphrase)\s*[:=]\s*([^\s,;\"']{6,50})",
            re.IGNORECASE
        )

        # 4. Credit Cards (Visa, MasterCard, Amex, Discover)
        self.credit_card_pattern = re.compile(
            r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b|"
            r"\b(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{4})\b"
        )

        # 5. Aadhaar: 12 digits, optional single spaces between 4-digit groups (starts with 2-9)
        # Spec Rule 4: MUST be tested BEFORE phone.
        # Notice: (?<![0-9a-zA-Z\-]) ensures trailing/leading UUID segments are not falsely captured!
        self.aadhaar_pattern = re.compile(
            r"(?<![0-9a-zA-Z\-])(?:[2-9]\d{3}\s\d{4}\s\d{4}|[2-9]\d{11})(?![0-9a-zA-Z\-])"
        )

        # 6. PAN: Indian Permanent Account Number (5 letters, 4 digits, 1 letter)
        self.pan_pattern = re.compile(
            r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"
        )

        # 7. Email: RFC 5322 compliant pattern
        self.email_pattern = re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        )

        # 8. Phone: 10 digits with optional +91/0 prefix (or standard international)
        self.phone_pattern = re.compile(
            r"(?<![0-9a-zA-Z\-])(?:(?:\+91[-.\s]?|0)?[6-9]\d{9}|(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})(?![0-9a-zA-Z\-])"
        )

        # 9. IP Address (IPv4)
        self.ip_pattern = re.compile(
            r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        )

        # 10. JWT (JSON Web Token)
        self.jwt_pattern = re.compile(
            r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"
        )

        # 11. Database Connection Strings
        self.db_conn_pattern = re.compile(
            r"\b(?:postgresql|postgres|mysql|mariadb|mongodb|redis|sqlite|mssql|oracle):\/\/[^\s\"']+",
            re.IGNORECASE
        )

    def _is_git_hash_or_uuid(self, text: str) -> bool:
        """Returns True if the text is purely a git hash or UUID alone."""
        return bool(GIT_HASH_PATTERN.fullmatch(text) or UUID_PATTERN.fullmatch(text) or PLAIN_NUMBER_PATTERN.fullmatch(text))

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # 1. Database Connection Strings
        for match in self.db_conn_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="DB_CONNECTION",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.95
                )
            )

        # 2. JWTs
        for match in self.jwt_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="JWT",
                    text=match.group(1),
                    start=match.start(1),
                    end=match.end(1),
                    source="regex",
                    confidence=0.95
                )
            )

        # 3. API Keys with known prefixes (sk-, AKIA, ghp_, xox, AIza)
        for pattern in self.known_prefix_api_keys:
            for match in pattern.finditer(text):
                matched_val = match.group(0)
                if not self._is_git_hash_or_uuid(matched_val):
                    findings.append(
                        DetectionFinding(
                            type="API_KEY",
                            text=matched_val,
                            start=match.start(),
                            end=match.end(),
                            source="regex",
                            confidence=0.98
                        )
                    )

        # 4. Contextual API Keys (assigned or labeled)
        for match in self.contextual_api_key.finditer(text):
            token_val = match.group(1)
            # Never flag git hashes, UUIDs, or plain numbers alone per Rule 4
            if not self._is_git_hash_or_uuid(token_val) and len(token_val) >= 8:
                findings.append(
                    DetectionFinding(
                        type="API_KEY",
                        text=token_val,
                        start=match.start(1),
                        end=match.end(1),
                        source="regex",
                        confidence=0.95
                    )
                )

        # 5. Passwords
        for match in self.password_pattern.finditer(text):
            pw_val = match.group(1)
            if pw_val.endswith("(") or pw_val.lower() in ("input", "getpass"):
                continue  # password = input(...) is reading a password, not a hardcoded one
            findings.append(
                DetectionFinding(
                    type="PASSWORD",
                    text=pw_val,
                    start=match.start(1),
                    end=match.end(1),
                    source="regex",
                    confidence=0.95
                )
            )

        # 5b. Secrets assigned inside normal text, e.g. client_secret = "abc123"
        for match in ASSIGNED_SECRET_PATTERN.finditer(text):
            value = match.group(2)
            if self._is_git_hash_or_uuid(value):
                continue
            var_name = re.split(r"[:=]", match.group(0), maxsplit=1)[0].strip().lower()
            findings.append(
                DetectionFinding(
                    type="API_KEY" if ("key" in var_name or "token" in var_name) else "PASSWORD",
                    text=value,
                    start=match.start(2),
                    end=match.end(2),
                    source="regex",
                    confidence=0.90,
                    metadata={"variable": var_name},
                )
            )

        # 6. Credit Cards
        for match in self.credit_card_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="CREDIT_CARD",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.95
                )
            )

        # 7. Aadhaar (12 digits, optional spaces) - MUST be checked BEFORE phone
        aadhaar_spans = []
        for match in self.aadhaar_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="AADHAAR",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.90
                )
            )
            aadhaar_spans.append((match.start(), match.end()))

        # 8. PAN
        for match in self.pan_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="PAN",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.90
                )
            )

        # 9. Email (skip reserved example/test domains)
        for match in self.email_pattern.finditer(text):
            domain = match.group(0).rsplit("@", 1)[1].lower()
            if domain in RESERVED_EMAIL_DOMAINS or domain.endswith(RESERVED_EMAIL_SUFFIXES):
                continue
            findings.append(
                DetectionFinding(
                    type="EMAIL",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.90
                )
            )

        # 10. Phone (Ensure phone does not swallow an Aadhaar number)
        for match in self.phone_pattern.finditer(text):
            m_start, m_end = match.start(), match.end()
            if any(not (m_end <= a_start or m_start >= a_end) for a_start, a_end in aadhaar_spans):
                continue
            findings.append(
                DetectionFinding(
                    type="PHONE",
                    text=match.group(0),
                    start=m_start,
                    end=m_end,
                    source="regex",
                    confidence=0.85
                )
            )

        # 11. IP Address
        for match in self.ip_pattern.finditer(text):
            findings.append(
                DetectionFinding(
                    type="IP_ADDRESS",
                    text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    source="regex",
                    confidence=0.85
                )
            )

        return findings
