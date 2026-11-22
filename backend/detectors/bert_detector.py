"""
PromptShield Layer 3: Contextual Sensitivity Detection Layer
Transformer-based contextual text classification engine (BERT/DistilBERT).
Classifies categories: FINANCIAL, CORP_STRATEGY, LEGAL_HR, BUSINESS_CONFIDENTIAL.
Loaded once at app startup (Lifespan, Spec Rule 6).
"""

import re
import logging
from typing import List, Dict, Any, Optional
from backend.detectors.regex_detector import DetectionFinding
from backend.config import config

logger = logging.getLogger(__name__)

LABEL_TO_ENTITY_TYPE = {
    "FINANCIAL": "CONFIDENTIAL_FINANCIAL",
    "CORPORATE_STRATEGY": "CONFIDENTIAL_STRATEGY",
    "HR_LEGAL": "CONFIDENTIAL_HR_LEGAL",
    "BUSINESS_CONFIDENTIAL": "CONFIDENTIAL_DOCUMENT",
    "PERSONAL": "CONFIDENTIAL_PERSONAL",
    "PUBLIC_GENERAL": "PUBLIC_GENERAL"
}

CATEGORY_RISK_MAP = {
    "CONFIDENTIAL_FINANCIAL": 0.75,
    "CONFIDENTIAL_STRATEGY": 0.80,
    "CONFIDENTIAL_HR_LEGAL": 0.75,
    "CONFIDENTIAL_DOCUMENT": 0.65,
    "CONFIDENTIAL_PERSONAL": 0.70,
}


class ContextualClassifier:
    """Hugging Face Transformer (DistilBERT) and Rule-based context analyzer."""

    def __init__(
        self,
        model_name: Optional[str] = None,
        enabled: Optional[bool] = None,
        device: Optional[str] = None
    ):
        self.model_name = model_name or config.transformer_model_name
        self.enabled = enabled if enabled is not None else config.transformer_enabled
        self.device = device or config.transformer_device
        self.confidence_threshold = config.transformer_confidence_threshold

        self.classifier = None
        self.is_loaded = False
        self.load_error: Optional[str] = None
        self.rules = config.confidentiality_rules

        # Compound regex patterns for high-precision business confidentiality
        self.compound_patterns = {
            "FINANCIAL": (
                re.compile(r"\b(?:salary\s+report|compensation\s+breakdown|payroll\s+records|bonus\s+allocation|stock\s+options\s+grant|ebitda\s+target|net\s+profit\s+margin)\b", re.IGNORECASE),
                0.75
            ),
            "CORP_STRATEGY": (
                re.compile(r"\b(?:takeover\s+acquisition|merger\s+agreement|due\s+diligence\s+report|unreleased\s+product\s+roadmap|board\s+meeting\s+minutes|q[1-4]\s+forecast)\b", re.IGNORECASE),
                0.80
            ),
            "LEGAL_HR": (
                re.compile(r"\b(?:severance\s+agreement|termination\s+notice|settlement\s+agreement|non-disclosure\s+agreement|disciplinary\s+action|confidential\s+nda)\b", re.IGNORECASE),
                0.75
            ),
        }

        if self.enabled:
            self._load_model()

    def _load_model(self):
        try:
            from transformers import pipeline
            self.classifier = pipeline(
                "zero-shot-classification",
                model=self.model_name,
                device=-1 if self.device == "cpu" else 0
            )
            self.is_loaded = True
        except Exception as e:
            self.load_error = str(e)
            self.is_loaded = False
            logger.warning(f"Could not load transformer model: {e}")

    def scan_transformer(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not self.is_loaded or not self.classifier:
            return findings

        # Split text into sentences for fine-grained classification
        sentences = [s.strip() for s in text.replace("\n", ". ").split(".") if len(s.strip()) > 10]
        if not sentences:
            sentences = [text]

        candidate_labels = [
            "confidential financial salary earnings report",
            "confidential corporate merger acquisition strategy",
            "confidential HR termination legal agreement",
            "public non-confidential general knowledge"
        ]

        label_map = {
            candidate_labels[0]: "CONFIDENTIAL_FINANCIAL",
            candidate_labels[1]: "CONFIDENTIAL_STRATEGY",
            candidate_labels[2]: "CONFIDENTIAL_HR_LEGAL",
            candidate_labels[3]: "PUBLIC_GENERAL",
        }

        for sentence in sentences:
            try:
                out = self.classifier(sentence, candidate_labels=candidate_labels)
                top_label = out["labels"][0]
                conf = float(out["scores"][0])
                entity_type = label_map.get(top_label, "CONFIDENTIAL_DOCUMENT")

                if entity_type != "PUBLIC_GENERAL" and conf >= self.confidence_threshold:
                    base_risk = CATEGORY_RISK_MAP.get(entity_type, 0.70)
                    start_pos = text.find(sentence)
                    end_pos = start_pos + len(sentence) if start_pos != -1 else len(text)

                    findings.append(
                        DetectionFinding(
                            type=entity_type,
                            text=sentence,
                            start=max(start_pos, 0),
                            end=end_pos,
                            confidence=round(base_risk * conf, 3),
                            source="bert",
                            metadata={"model": self.model_name, "raw_confidence": conf}
                        )
                    )
            except Exception as e:
                logger.error(f"Error during transformer scan: {e}")

        return findings

    def scan_rules(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # 1. Compound phrases
        for label, (pattern, risk) in self.compound_patterns.items():
            for match in pattern.finditer(text):
                matched_val = match.group(0)
                findings.append(
                    DetectionFinding(
                        type="CONFIDENTIAL_DOCUMENT",
                        text=matched_val,
                        start=match.start(),
                        end=match.end(),
                        confidence=risk,
                        source="bert",
                        metadata={"sub_category": label}
                    )
                )

        # 2. Categorized keyword lists
        for cat, keywords in self.rules.items():
            for kw in keywords:
                pattern = re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE)
                for match in pattern.finditer(text):
                    m_start, m_end = match.start(), match.end()
                    if not any(f.start <= m_start and f.end >= m_end for f in findings):
                        findings.append(
                            DetectionFinding(
                                type="CONFIDENTIAL_DOCUMENT",
                                text=match.group(0),
                                start=m_start,
                                end=m_end,
                                confidence=0.65,
                                source="bert",
                                metadata={"sub_category": cat}
                            )
                        )

        return findings

    def scan(self, text: str) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # Run transformer inference if loaded
        findings.extend(self.scan_transformer(text))

        # Run rule-based business phrase scan
        rule_findings = self.scan_rules(text)
        for rf in rule_findings:
            if not any(f.start == rf.start and f.end == rf.end for f in findings):
                findings.append(rf)

        return findings

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "is_loaded": self.is_loaded,
            "model_name": self.model_name,
            "load_error": self.load_error,
            "confidence_threshold": self.confidence_threshold,
        }
