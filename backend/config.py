"""
PromptShield Configuration Module
Defines risk score weights (0-100), thresholds, entity priority rules,
and detection catalogs.
"""

from typing import Dict, List
from pydantic import BaseModel


class DetectionThresholds(BaseModel):
    # Risk score boundaries (0-100 scale per spec)
    # 0 - 34: LOW
    # 35 - 69: MEDIUM
    # 70 - 100: HIGH
    low_max: float = 34.0
    medium_max: float = 69.0
    high_min: float = 70.0

    # Policy decision thresholds
    auto_block_threshold: float = 70.0
    auto_redact_threshold: float = 35.0


class Config:
    """Central configuration for PromptShield detection core."""

    thresholds: DetectionThresholds = DetectionThresholds()

    # Priority rule for overlap resolution (Spec Rule 3):
    # API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE
    PRIORITY_ORDER: List[str] = [
        "API_KEY",
        "PASSWORD",
        "CREDIT_CARD",
        "AADHAAR",
        "PAN",
        "EMAIL",
        "PHONE",
        "IP_ADDRESS",
        "CONFIDENTIAL_DOCUMENT",
        "PERSON",
        "ORG",
        "GPE"
    ]

    # Secondary / alias priority mappings to primary priority types
    TYPE_ALIASES: Dict[str, str] = {
        "API_KEY_OPENAI": "API_KEY",
        "API_KEY_AWS": "API_KEY",
        "API_KEY_GITHUB": "API_KEY",
        "API_KEY_SLACK": "API_KEY",
        "JWT": "API_KEY",
        "BEARER_TOKEN": "API_KEY",
        "DB_CONNECTION": "API_KEY",
        "DATABASE_URI": "API_KEY",
        "SOURCE_CODE_SECRET": "API_KEY",
        "LOCATION": "GPE",
        "CONFIDENTIAL_FINANCIAL": "CONFIDENTIAL_DOCUMENT",
        "CONFIDENTIAL_STRATEGY": "CONFIDENTIAL_DOCUMENT",
        "CONFIDENTIAL_HR_LEGAL": "CONFIDENTIAL_DOCUMENT",
        "CONFIDENTIAL_BUSINESS": "CONFIDENTIAL_DOCUMENT",
        "SOURCE_CODE_LOGIC": "CONFIDENTIAL_DOCUMENT"
    }

    # Entity risk score weights (0-100 scale)
    ENTITY_WEIGHTS: Dict[str, float] = {
        "API_KEY": 95.0,
        "API_KEY_OPENAI": 95.0,
        "API_KEY_AWS": 95.0,
        "API_KEY_GITHUB": 95.0,
        "API_KEY_SLACK": 95.0,
        "JWT": 90.0,
        "BEARER_TOKEN": 90.0,
        "DB_CONNECTION": 90.0,
        "DATABASE_URI": 90.0,
        "SOURCE_CODE_SECRET": 95.0,
        "PASSWORD": 90.0,
        "CREDIT_CARD": 90.0,
        "AADHAAR": 85.0,
        "PAN": 80.0,
        "EMAIL": 45.0,
        "PHONE": 45.0,
        "IP_ADDRESS": 35.0,
        "CONFIDENTIAL_DOCUMENT": 60.0,
        "PERSON": 40.0,
        "ORG": 35.0,
        "GPE": 20.0,
        "SOURCE_CODE_LOGIC": 40.0,
    }

    # Keywords for CONFIDENTIAL_DOCUMENT detection
    CONFIDENTIAL_KEYWORDS: List[str] = [
        "salary",
        "payroll",
        "compensation",
        "bonus",
        "revenue",
        "net profit",
        "gross margin",
        "ebitda",
        "contract",
        "client list",
        "customer list",
        "merger",
        "acquisition",
        "takeover",
        "due diligence",
        "nda",
        "non-disclosure",
        "severance",
        "trade secret",
        "board minutes",
        "quarterly forecast",
        "unreleased product"
    ]

    # Disallowed words that must NEVER be flagged as PERSON/ORG/GPE names (Spec Rule 5)
    EXCLUDED_NAME_WORDS: set = {
        # Days
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
        # Months
        "january", "february", "march", "april", "may", "june", "july",
        "august", "september", "october", "november", "december",
        # Programming / Tech / Protocol terms
        "python", "javascript", "typescript", "java", "golang", "rust", "c++", "c#",
        "ruby", "php", "swift", "kotlin", "scala", "html", "css", "sql",
        "docker", "kubernetes", "linux", "windows", "macos", "git", "github",
        "fastapi", "streamlit", "regex", "json", "yaml", "xml", "api", "rest",
        "uuid", "guid", "hash", "sha", "md5", "id", "user",
        # Common English words
        "the", "this", "that", "these", "those", "our", "their", "your", "his", "her",
        "all", "any", "some", "none", "each", "every",
        "report", "document", "file", "data", "database", "table", "schema",
        "prompt", "model", "server", "client", "system", "service", "project",
        "email", "phone", "address", "account", "summary", "analysis", "review",
        "team", "department", "company", "corporation", "organization", "office",
        "help", "question", "example", "tutorial", "code", "function", "variable"
    }


config = Config()
