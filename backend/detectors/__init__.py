"""
PromptShield Detectors Package
Exposes detector classes and detect_all(text) that merges overlaps using the priority rule.
Priority Rule (Spec Rule 3):
API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE
"""

from typing import List, Dict, Any
from backend.detectors.regex_detector import RegexDetector, DetectionFinding
from backend.detectors.ner_detector import SpacyNERDetector
from backend.detectors.code_detector import CodeASTAnalyzer
from backend.config import config

# Priority map: lower number = higher priority
PRIORITY_MAP = {entity: idx for idx, entity in enumerate(config.PRIORITY_ORDER)}


def get_priority(entity_type: str) -> int:
    """Returns the priority index of an entity type. Lower is higher priority."""
    # Check direct match
    if entity_type in PRIORITY_MAP:
        return PRIORITY_MAP[entity_type]
    # Check alias match
    normalized = config.TYPE_ALIASES.get(entity_type, entity_type)
    return PRIORITY_MAP.get(normalized, 999)


def merge_overlaps(findings: List[DetectionFinding]) -> List[DetectionFinding]:
    """
    Merges overlapping findings based on Spec Rule 3 priority:
    API_KEY > PASSWORD > CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS > CONFIDENTIAL_DOCUMENT > PERSON > ORG > GPE
    """
    if not findings:
        return []

    # Sort primarily by start offset ascending, then by priority ascending (lower index = higher priority),
    # then by length descending
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f.start,
            get_priority(f.type),
            -(f.end - f.start)
        )
    )

    resolved: List[DetectionFinding] = []
    for current in sorted_findings:
        overlap = False
        for i, existing in enumerate(resolved):
            # Check overlap between current and existing
            if not (current.end <= existing.start or current.start >= existing.end):
                overlap = True
                curr_prio = get_priority(current.type)
                exist_prio = get_priority(existing.type)

                # Higher priority wins (lower number). If equal, longer span wins.
                if curr_prio < exist_prio:
                    resolved[i] = current
                elif curr_prio == exist_prio:
                    if (current.end - current.start) > (existing.end - existing.start):
                        resolved[i] = current
                break

        if not overlap:
            resolved.append(current)

    # Sort finally by start position ascending
    resolved.sort(key=lambda f: f.start)
    return resolved


# Instantiate detectors once
_regex_detector = RegexDetector()
_ner_detector = SpacyNERDetector()
_code_detector = CodeASTAnalyzer()


def detect_all(text: str) -> List[Dict[str, Any]]:
    """
    Runs all detectors on text and merges overlapping findings using the priority rule.
    Returns a list of dictionaries in format:
    {type, text, start, end, source, confidence}
    """
    raw_findings: List[DetectionFinding] = []
    raw_findings.extend(_regex_detector.scan(text))
    raw_findings.extend(_ner_detector.scan(text))
    raw_findings.extend(_code_detector.scan(text))

    # Merge overlaps based on priority rule
    merged = merge_overlaps(raw_findings)

    # Return standard detection dictionaries
    return [f.to_dict() for f in merged]


__all__ = [
    "RegexDetector",
    "SpacyNERDetector",
    "CodeASTAnalyzer",
    "DetectionFinding",
    "detect_all",
    "merge_overlaps"
]
