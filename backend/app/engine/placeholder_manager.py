"""
PromptShield Placeholder Management & Redaction Engine
Generates consistent, typed placeholders (e.g. [PERSON_1], [EMAIL_1], [CONFIDENTIAL_DOCUMENT_1]).
Preserves local mappings securely without ever sending sensitive data or token maps to external LLMs.
Enables local restoration (de-anonymization) of the response.
"""

import uuid
import re
from typing import List, Dict, Any, Tuple
from backend.app.core.regex_detector import DetectionFinding


# Mapping from detection entity types to human-readable placeholder prefix
# Priority ordering preserved via dict insertion order (spec rule 3).
ENTITY_TO_PLACEHOLDER_PREFIX = {
    "API_KEY_OPENAI": "API_KEY",
    "API_KEY_AWS": "API_KEY",
    "API_KEY_GITHUB": "API_KEY",
    "API_KEY_SLACK": "API_KEY",
    "API_KEY": "API_KEY",
    "BEARER_TOKEN": "TOKEN",
    "PASSWORD": "PASSWORD",
    "CREDIT_CARD": "CREDIT_CARD",
    "AADHAAR": "AADHAAR",
    "PAN": "PAN",
    "EMAIL": "EMAIL",
    "PHONE": "PHONE",
    "IP_ADDRESS": "IP_ADDRESS",
    "PERSON": "PERSON",
    "ORG": "ORGANIZATION",
    "LOCATION": "LOCATION",
    "GPE": "LOCATION",
    "ACCOUNT_ID": "ACCOUNT_ID",
    "CONFIDENTIAL_BUSINESS": "CONFIDENTIAL_DOCUMENT",
    "CONFIDENTIAL_FINANCIAL": "FINANCIAL_DATA",
    "CONFIDENTIAL_STRATEGY": "CORP_STRATEGY",
    "CONFIDENTIAL_HR_LEGAL": "HR_LEGAL_RECORD",
    "CONFIDENTIAL_PERSONAL": "PERSONAL_DATA",
    "DATABASE_URI": "DATABASE_URI",
    "SOURCE_CODE_SECRET": "CODE_SECRET",
    "SOURCE_CODE_LOGIC": "CODE_BLOCK",
}

# Global ephemeral session store for placeholder-to-original mappings
# Kept strictly in server memory, never serialized to external LLMs
_LOCAL_SESSION_MAPPINGS: Dict[str, Dict[str, str]] = {}


class PlaceholderManager:
    """Manages consistent entity masking, placeholder generation, and safe local restoration."""

    def __init__(self):
        pass

    @staticmethod
    def generate_safe_prompt(
        original_prompt: str,
        findings: List[DetectionFinding]
    ) -> Tuple[str, str, Dict[str, str]]:
        """
        Replaces sensitive entities with consistent placeholders in descending position order.
        Returns:
            (safe_prompt, mapping_id, placeholder_to_original_map)
        """
        if not original_prompt or not findings:
            mapping_id = str(uuid.uuid4())
            _LOCAL_SESSION_MAPPINGS[mapping_id] = {}
            return original_prompt, mapping_id, {}

        # 1. Track assigned placeholders to ensure consistent replacement
        # (e.g., if "ravi@company.com" appears 3 times, all use [EMAIL_1])
        value_to_placeholder: Dict[str, str] = {}
        type_counters: Dict[str, int] = {}

        # Sort findings by start position ascending first to assign sequential indices
        sorted_findings = sorted(findings, key=lambda f: f.start)

        for finding in sorted_findings:
            if finding.matched_text is None:
                continue
            raw_val = finding.matched_text.strip()
            if not raw_val:
                continue

            if raw_val not in value_to_placeholder:
                prefix = ENTITY_TO_PLACEHOLDER_PREFIX.get(finding.entity_type, "SENSITIVE_DATA")
                type_counters[prefix] = type_counters.get(prefix, 0) + 1
                placeholder = f"[{prefix}_{type_counters[prefix]}]"
                value_to_placeholder[raw_val] = placeholder

        # 2. Build reverse lookup map (placeholder -> original_value)
        placeholder_to_original = {v: k for k, v in value_to_placeholder.items()}

        # 3. Perform string replacements safely (longest matches first to avoid partial collision)
        safe_prompt = original_prompt
        # Sort items by length of original value descending
        for original_val, placeholder in sorted(value_to_placeholder.items(), key=lambda x: len(x[0]), reverse=True):
            # Escape regex special characters in original_val
            safe_prompt = re.sub(re.escape(original_val), placeholder, safe_prompt)

        # 4. Store mapping securely in local ephemeral memory
        mapping_id = str(uuid.uuid4())
        _LOCAL_SESSION_MAPPINGS[mapping_id] = placeholder_to_original

        return safe_prompt, mapping_id, placeholder_to_original

    @staticmethod
    def restore_prompt(safe_text: str, mapping_id: str) -> str:
        """
        Restores placeholders in LLM response or safe prompt back to original values locally.
        Guarantees that original data remains strictly on the client/local side.
        """
        if not safe_text or not mapping_id:
            return safe_text

        mapping = _LOCAL_SESSION_MAPPINGS.get(mapping_id, {})
        if not mapping:
            return safe_text

        restored_text = safe_text
        for placeholder, original_val in mapping.items():
            restored_text = restored_text.replace(placeholder, original_val)

        return restored_text

    @staticmethod
    def get_mapping(mapping_id: str) -> Dict[str, str]:
        """Retrieves the local session mapping."""
        return _LOCAL_SESSION_MAPPINGS.get(mapping_id, {})
