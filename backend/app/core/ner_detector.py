"""
PromptShield Layer 2: spaCy Named Entity Recognition (NER)
Extracts sensitive entities: Person names (PERSON), Organizations (ORG), and Locations (GPE).
Includes robust linguistic fallback when spaCy language models are initializing or loading.
"""

import re
from typing import List, Dict, Any, Optional
from backend.app.core.regex_detector import DetectionFinding

# Common honorifics and corporate suffixes for heuristic fallback
HONORIFICS = r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.|Sir|Madam)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\b"
CORP_SUFFIXES = r"\b([A-Z][a-zA-Z0-9]+(?:\s+[A-Z][a-zA-Z0-9]+)*\s+(?:Inc\.?|Corp\.?|LLC|Ltd\.?|Technologies|Labs|Group|Bank|Consulting|Hospital))\b"


class SpacyNERDetector:
    """Named entity recognizer using spaCy with fallback heuristics."""

    def __init__(self, model_name: str = "en_core_web_sm"):
        self.model_name = model_name
        self.nlp = None
        self._load_model()

    def _load_model(self):
        try:
            import spacy
            self.nlp = spacy.load(self.model_name)
        except Exception:
            # spaCy or model not yet downloaded; will use rule-based linguistic fallback
            self.nlp = None

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        if self.nlp is not None:
            # Use real spaCy pipeline
            doc = self.nlp(text)
            for ent in doc.ents:
                if ent.label_ in ["PERSON", "ORG", "GPE", "LOC"]:
                    mapped_type = ent.label_
                    if mapped_type in ["GPE", "LOC"]:
                        mapped_type = "LOCATION"
                    
                    risk = 0.50 if mapped_type == "PERSON" else 0.40
                    findings.append(
                        DetectionFinding(
                            entity_type=mapped_type,
                            matched_text=ent.text,
                            start=ent.start_char,
                            end=ent.end_char,
                            risk_score=risk,
                            detector="spacy_ner",
                            metadata={"spacy_label": ent.label_}
                        )
                    )
            return findings

        # Linguistic & Rule-Based Fallback if spaCy model is not yet installed
        # 1. Honorific Person match (e.g. "Dr. Ravi Sharma")
        for match in re.finditer(HONORIFICS, text):
            findings.append(
                DetectionFinding(
                    entity_type="PERSON",
                    matched_text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    risk_score=0.50,
                    detector="rule_ner_fallback",
                    metadata={"fallback": True}
                )
            )

        # 2. Corporate Name match (e.g. "Acme Corp", "DeepMind Technologies")
        for match in re.finditer(CORP_SUFFIXES, text):
            findings.append(
                DetectionFinding(
                    entity_type="ORG",
                    matched_text=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    risk_score=0.45,
                    detector="rule_ner_fallback",
                    metadata={"fallback": True}
                )
            )

        # 3. Capitalized Name Heuristic near contextual verbs (e.g. "Send Ravi's salary", "Contact Alice")
        context_names = re.finditer(
            r"\b(?:send|contact|tell|email|message|call|ask|regarding|about|belonging to)\s+([A-Z][a-z]{2,15})(?:'s|\b)",
            text,
            re.IGNORECASE
        )
        for match in context_names:
            name_val = match.group(1)
            # Avoid matching stop words
            if name_val.lower() not in ["the", "this", "our", "all", "any", "some", "my", "your", "their"]:
                findings.append(
                    DetectionFinding(
                        entity_type="PERSON",
                        matched_text=name_val,
                        start=match.start(1),
                        end=match.end(1),
                        risk_score=0.50,
                        detector="rule_ner_fallback",
                        metadata={"fallback": True}
                    )
                )

        return findings
