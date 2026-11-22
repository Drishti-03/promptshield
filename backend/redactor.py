"""
PromptShield Redaction & Placeholder Engine
Replaces sensitive entities with meaning-preserving placeholders (Spec Rule 9),
maintains single-use in-memory mappings (Spec Rule 2), and provides local restoration.

Example:
"Summarize Ravi's salary report and send it to ravi@company.com"
-> "Summarize [PERSON_1]'s [CONFIDENTIAL_DOCUMENT_1] and send it to [EMAIL_1]"
Same value -> same placeholder.
"""

import uuid
import re
from typing import List, Dict, Tuple, Any, Union
from backend.detectors.regex_detector import DetectionFinding
from backend.detectors import merge_overlaps

# Tag mapping for entity types
ENTITY_TO_TAG = {
    "API_KEY": "API_KEY",
    "API_KEY_OPENAI": "API_KEY",
    "API_KEY_AWS": "API_KEY",
    "API_KEY_GITHUB": "API_KEY",
    "API_KEY_SLACK": "API_KEY",
    "PASSWORD": "PASSWORD",
    "CREDIT_CARD": "CREDIT_CARD",
    "AADHAAR": "AADHAAR",
    "PAN": "PAN",
    "EMAIL": "EMAIL",
    "PHONE": "PHONE",
    "IP_ADDRESS": "IP_ADDRESS",
    "JWT": "API_KEY",
    "DB_CONNECTION": "DATABASE_URI",
    "CONFIDENTIAL_DOCUMENT": "CONFIDENTIAL_DOCUMENT",
    "PERSON": "PERSON",
    "ORG": "ORGANIZATION",
    "GPE": "LOCATION",
    "LOCATION": "LOCATION",
    "SOURCE_CODE_SECRET": "CODE_SECRET",
    "SOURCE_CODE_LOGIC": "CODE_BLOCK"
}

# In-memory single-use session mappings (Hard Rule 2: strictly local, never sent to LLM/DB/logs)
_SESSION_MAPPINGS: Dict[str, Dict[str, str]] = {}


class Redactor:
    """Manages consistent entity masking, placeholder generation, and safe local restoration."""

    @staticmethod
    def redact(
        prompt: str,
        findings: List[Union[DetectionFinding, Dict[str, Any]]]
    ) -> Tuple[str, str, Dict[str, str]]:
        """
        Redacts sensitive entities in prompt using consistent placeholders.
        Returns:
            safe_prompt: Sanitized text safe to send to LLM
            mapping_id: Single-use UUID for local session lookup
            placeholder_to_original_map: Dict mapping placeholder -> original value
        """
        if not prompt or not findings:
            mapping_id = str(uuid.uuid4())
            _SESSION_MAPPINGS[mapping_id] = {}
            return prompt, mapping_id, {}

        # Convert dict findings to DetectionFinding objects if necessary
        obj_findings = []
        for f in findings:
            if isinstance(f, dict):
                obj_findings.append(
                    DetectionFinding(
                        type=f.get("type", "SENSITIVE"),
                        text=f.get("text", ""),
                        start=f.get("start", 0),
                        end=f.get("end", 0),
                        source=f.get("source", "detector"),
                        confidence=f.get("confidence", 0.9)
                    )
                )
            else:
                obj_findings.append(f)

        # Merge overlapping findings by priority rule
        resolved = merge_overlaps(obj_findings)

        # 1. Consistent entity placeholder assignment (same value -> same placeholder)
        val_to_placeholder: Dict[str, str] = {}
        tag_counters: Dict[str, int] = {}

        for f in resolved:
            raw_val = f.text.strip() if f.text else ""
            if not raw_val:
                continue

            if raw_val not in val_to_placeholder:
                tag = ENTITY_TO_TAG.get(f.type, "SENSITIVE")
                tag_counters[tag] = tag_counters.get(tag, 0) + 1
                placeholder = f"[{tag}_{tag_counters[tag]}]"
                val_to_placeholder[raw_val] = placeholder

        # 2. Reverse lookup map: placeholder -> original value
        placeholder_to_original = {ph: val for val, ph in val_to_placeholder.items()}

        # 3. Perform string replacements safely (longest values replaced first to avoid substrings)
        safe_prompt = prompt
        for original_val, placeholder in sorted(val_to_placeholder.items(), key=lambda x: len(x[0]), reverse=True):
            safe_prompt = re.sub(re.escape(original_val), placeholder, safe_prompt)

        # 4. Store mapping securely in local ephemeral memory
        mapping_id = str(uuid.uuid4())
        _SESSION_MAPPINGS[mapping_id] = placeholder_to_original

        return safe_prompt, mapping_id, placeholder_to_original

    # Backward compatibility alias
    redact_prompt = redact

    @staticmethod
    def restore(safe_text: str, mapping_or_id: Union[str, Dict[str, str]]) -> str:
        """
        Restores placeholders in safe_text back to original sensitive values locally.
        Accepts either mapping_id string or a dictionary mapping.
        """
        if not safe_text:
            return safe_text

        if isinstance(mapping_or_id, dict):
            mapping = mapping_or_id
        else:
            mapping = _SESSION_MAPPINGS.get(mapping_or_id, {})

        if not mapping:
            return safe_text

        restored = safe_text
        for placeholder, original_val in mapping.items():
            restored = restored.replace(placeholder, original_val)

        return restored

    # Backward compatibility alias
    restore_prompt = restore

    @staticmethod
    def get_mapping(mapping_id: str) -> Dict[str, str]:
        """Retrieves session mapping dictionary."""
        return _SESSION_MAPPINGS.get(mapping_id, {})
