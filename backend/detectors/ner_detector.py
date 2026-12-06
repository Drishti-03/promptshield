"""
PromptShield Layer 2: spaCy Named Entity Recognition & Contextual Heuristics
Extracts sensitive entities: PERSON, ORG, GPE, and CONFIDENTIAL_DOCUMENT.

Hard Rule 5:
spaCy misses lowercase names, so add context rules (e.g. "salary of X", "send to X", "contact X").
Common words like "Python" or "Monday" must NOT be flagged.
"""

import re
from typing import List, Dict, Any, Optional
from backend.detectors.regex_detector import DetectionFinding
from backend.config import config

# Technical terms spaCy often mislabels as organisations or people. They are not sensitive.
TECH_TERMS = {
    "oauth", "jwt", "aadhaar", "tcp", "udp", "ip", "api", "http", "https", "sql", "nosql", "json", "xml",
    "dns", "ssh", "ssl", "tls", "rest", "docker", "kubernetes", "linux", "git", "github", "html", "css",
    "javascript", "java", "aws", "hr", "us", "usa", "rupee", "rupees", "dollar", "dollars",
}

# Context patterns for person names (especially lowercase names missed by spaCy)
NAME_CONTEXT_PATTERNS = [
    # "salary of X", "compensation of X", "records of X"
    re.compile(r"\b(?:salary|compensation|payroll|bonus|performance|record|review)\s+of\s+([a-zA-Z]{2,25})\b", re.IGNORECASE),
    # "send to X", "email to X", "forward to X"
    re.compile(r"\b(?:send|email|forward|dispatch)\s+(?:it\s+)?to\s+([a-zA-Z]{2,25})\b", re.IGNORECASE),
    # "contact X", "call X", "reach out to X", "ask X", "tell X"
    re.compile(r"\b(?:contact|call|reach|message|notify|ask|tell|regarding)\s+([a-zA-Z]{2,25})\b", re.IGNORECASE),
    # "X's salary", "X's report", "X's compensation"
    re.compile(r"\b([a-zA-Z]{2,25})'s\s+(?:salary|compensation|payroll|bonus|report|contract|record|evaluation)\b", re.IGNORECASE),
]

HONORIFICS = re.compile(r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Sir|Madam)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b")
CORP_SUFFIXES = re.compile(r"\b([A-Z][a-zA-Z0-9]+(?:\s+[A-Z][a-zA-Z0-9]+)*\s+(?:Inc\.?|Corp\.?|LLC|Ltd\.?|Technologies|Labs|Group|Bank|Consulting|Hospital))\b")


class SpacyNERDetector:
    """Named entity recognizer using spaCy and linguistic context rules."""

    def __init__(self, model_name: str = "en_core_web_sm"):
        self.model_name = model_name
        self.nlp = None
        self.excluded_words = set(config.EXCLUDED_NAME_WORDS) | TECH_TERMS
        self.confidential_keywords = config.CONFIDENTIAL_KEYWORDS
        self._load_model()

    def _load_model(self):
        try:
            import spacy
            self.nlp = spacy.load(self.model_name)
        except Exception:
            self.nlp = None

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        captured_spans = set()

        # 1. Detect CONFIDENTIAL_DOCUMENT keywords (salary, payroll, revenue, contract, client list, merger, etc.)
        for kw in self.confidential_keywords:
            pattern = re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE)
            for match in pattern.finditer(text):
                findings.append(
                    DetectionFinding(
                        type="CONFIDENTIAL_DOCUMENT",
                        text=match.group(0),
                        start=match.start(),
                        end=match.end(),
                        source="ner",
                        confidence=0.75,
                        metadata={"keyword": kw}
                    )
                )

        # 2. Run spaCy model for PERSON, ORG, GPE
        if self.nlp is not None:
            doc = self.nlp(text)
            for ent in doc.ents:
                raw_text = ent.text.strip()
                lower_text = raw_text.lower()

                # Rule 5: Common technical words, UUIDs, or days must NOT be flagged
                if lower_text in self.excluded_words:
                    continue

                if ent.label_ in ["PERSON", "ORG", "GPE", "LOC"]:
                    mapped_type = ent.label_
                    if mapped_type == "LOC":
                        mapped_type = "GPE"

                    confidence = 0.85 if mapped_type == "PERSON" else (0.75 if mapped_type == "ORG" else 0.65)
                    findings.append(
                        DetectionFinding(
                            type=mapped_type,
                            text=raw_text,
                            start=ent.start_char,
                            end=ent.end_char,
                            source="ner",
                            confidence=confidence,
                            metadata={"spacy_label": ent.label_}
                        )
                    )
                    captured_spans.add((ent.start_char, ent.end_char))

        # 3. Context Rules for Person Names (catches lowercase names missed by spaCy)
        for pattern in NAME_CONTEXT_PATTERNS:
            for match in pattern.finditer(text):
                name_val = match.group(1).strip()
                lower_name = name_val.lower()

                # Filter out excluded words (e.g. Python, regex, Monday)
                if lower_name in self.excluded_words or len(name_val) < 2:
                    continue

                start_pos = match.start(1)
                end_pos = match.end(1)

                if any(not (end_pos <= s or start_pos >= e) for s, e in captured_spans):
                    continue

                findings.append(
                    DetectionFinding(
                        type="PERSON",
                        text=name_val,
                        start=start_pos,
                        end=end_pos,
                        source="ner",
                        confidence=0.80,
                        metadata={"rule": "context_name"}
                    )
                )
                captured_spans.add((start_pos, end_pos))

        # 4. Honorifics (e.g. Dr. Ravi Sharma)
        for match in HONORIFICS.finditer(text):
            full_match = match.group(0).strip()
            start_pos = match.start()
            end_pos = match.end()

            if any(not (end_pos <= s or start_pos >= e) for s, e in captured_spans):
                continue

            findings.append(
                DetectionFinding(
                    type="PERSON",
                    text=full_match,
                    start=start_pos,
                    end=end_pos,
                    source="ner",
                    confidence=0.85,
                    metadata={"rule": "honorific"}
                )
            )
            captured_spans.add((start_pos, end_pos))

        # 5. Corporate Suffixes (e.g. Acme Corp)
        for match in CORP_SUFFIXES.finditer(text):
            corp_text = match.group(0).strip()
            start_pos = match.start()
            end_pos = match.end()

            if any(not (end_pos <= s or start_pos >= e) for s, e in captured_spans):
                continue

            findings.append(
                DetectionFinding(
                    type="ORG",
                    text=corp_text,
                    start=start_pos,
                    end=end_pos,
                    source="ner",
                    confidence=0.80,
                    metadata={"rule": "corp_suffix"}
                )
            )
            captured_spans.add((start_pos, end_pos))

        return findings
