"""
PromptShield Layer 3: Contextual Sensitivity Detection Layer
Integrates a genuine transformer-based contextual text classification engine (BERT/DistilBERT).
Supports classification of:
- FINANCIAL
- CORPORATE_STRATEGY
- HR_LEGAL
- BUSINESS_CONFIDENTIAL
- PERSONAL
- PUBLIC_GENERAL

Maintains complete transparency:
- Clearly distinguishes transformer-based detections from rule-based detections.
- Explicitly flags whether the active model is pretrained (zero-shot) or custom fine-tuned.
- Handles model loading errors, offline environments, and missing dependencies gracefully.
"""

import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple
from backend.app.core.regex_detector import DetectionFinding
from backend.app.config import config

logger = logging.getLogger("PromptShield.ContextClassifier")

# Standardized Candidate Labels for DistilBERT Contextual Inference
CANDIDATE_LABELS = [
    "financial compensation and salary data",
    "corporate strategy, merger, or acquisition",
    "human resources, employee termination, disciplinary action, or legal NDA",
    "confidential business document or proprietary trade secret",
    "personal private information",
    "general public information or technical programming question"
]

LABEL_TO_ENTITY_TYPE = {
    "financial compensation and salary data": "CONFIDENTIAL_FINANCIAL",
    "corporate strategy, merger, or acquisition": "CONFIDENTIAL_STRATEGY",
    "human resources, employee termination, disciplinary action, or legal NDA": "CONFIDENTIAL_HR_LEGAL",
    "confidential business document or proprietary trade secret": "CONFIDENTIAL_BUSINESS",
    "personal private information": "CONFIDENTIAL_PERSONAL",
    "general public information or technical programming question": "PUBLIC_GENERAL"
}

CATEGORY_RISK_MAP = {
    "CONFIDENTIAL_FINANCIAL": 0.75,
    "CONFIDENTIAL_STRATEGY": 0.80,
    "CONFIDENTIAL_HR_LEGAL": 0.75,
    "CONFIDENTIAL_BUSINESS": 0.75,
    "CONFIDENTIAL_PERSONAL": 0.70,
    "PUBLIC_GENERAL": 0.00
}


class ContextualClassifier:
    """
    Contextual classifier integrating pretrained or fine-tuned DistilBERT models.
    Performs sentence-level and document-level contextual sensitivity analysis.
    """

    def __init__(
        self,
        model_name: Optional[str] = None,
        confidence_threshold: Optional[float] = None,
        enabled: Optional[bool] = None
    ):
        self.model_name = model_name or config.transformer_model_name
        self.fine_tuned_dir = config.transformer_fine_tuned_dir
        self.confidence_threshold = (
            confidence_threshold if confidence_threshold is not None
            else config.transformer_confidence_threshold
        )
        self.enabled = enabled if enabled is not None else config.transformer_enabled

        self.pipeline = None
        self.is_loaded = False
        self.is_fine_tuned = False
        self.load_error: Optional[str] = None
        self.active_model_source: str = "NONE"

        # Rule-based fallback definitions (strictly labeled as 'context_rule')
        self.rules = config.confidentiality_rules
        self.compound_patterns = {
            "SALARY_DISCLOSURE": (
                re.compile(
                    r"\b(?:salary|ctc|compensation|payroll|stipend|bonus)\s*(?:report|details|sheet|breakup|structure|of|for)?\b",
                    re.IGNORECASE
                ),
                0.75
            ),
            "FINANCIAL_METRICS": (
                re.compile(
                    r"\b(?:ebitda|gross margin|net profit|quarterly revenue|budget allocation|balance sheet|valuation)\b",
                    re.IGNORECASE
                ),
                0.70
            ),
            "CONFIDENTIAL_DOC": (
                re.compile(
                    r"\b(?:confidential|internal only|strictly confidential|nda|non-disclosure agreement|trade secret|proprietary)\b",
                    re.IGNORECASE
                ),
                0.80
            ),
            "CORP_STRATEGY": (
                re.compile(
                    r"\b(?:merger|acquisition|takeover|due diligence|board meeting minutes|q[1-4] forecast|unreleased product)\b",
                    re.IGNORECASE
                ),
                0.75
            ),
            "HR_DISCIPLINARY": (
                re.compile(
                    r"\b(?:severance package|termination notice|disciplinary action|performance improvement plan|layoff list)\b",
                    re.IGNORECASE
                ),
                0.75
            )
        }

        if self.enabled:
            self._load_transformer()

    def _load_transformer(self):
        """Loads fine-tuned model checkpoint if present, otherwise pretrained zero-shot DistilBERT."""
        try:
            # Check for fine-tuned checkpoint first
            if os.path.exists(self.fine_tuned_dir) and os.path.exists(
                os.path.join(self.fine_tuned_dir, "model_metadata.json")
            ):
                from transformers import pipeline
                self.pipeline = pipeline(
                    "text-classification",
                    model=self.fine_tuned_dir,
                    tokenizer=self.fine_tuned_dir,
                    device=-1
                )
                self.is_loaded = True
                self.is_fine_tuned = True
                self.active_model_source = f"FINE_TUNED_CHECKPOINT ({self.fine_tuned_dir})"
                self.load_error = None
                return

            # Otherwise load pretrained zero-shot DistilBERT
            from transformers import pipeline
            self.pipeline = pipeline(
                "zero-shot-classification",
                model=self.model_name,
                device=-1
            )
            self.is_loaded = True
            self.is_fine_tuned = False  # Transparently declared as pretrained
            self.active_model_source = f"PRETRAINED_ZERO_SHOT ({self.model_name})"
            self.load_error = None

        except Exception as e:
            self.pipeline = None
            self.is_loaded = False
            self.is_fine_tuned = False
            self.load_error = str(e)
            self.active_model_source = "UNAVAILABLE"
            logger.warning(f"Failed to load transformer contextual classifier: {e}")

    def _split_sentences(self, text: str) -> List[Tuple[str, int, int]]:
        """
        Splits text into sentences while tracking exact character offsets.
        Avoids splitting on periods inside email addresses, domain names, or numbers.
        """
        if not text or not text.strip():
            return []

        # For single-sentence or concise prompts, evaluate as a single holistic unit
        if len(text.strip()) <= 200 or ("\n" not in text and not re.search(r"(?<=[.!?])\s+[A-Z]", text)):
            return [(text.strip(), 0, len(text))]

        # Split on sentence terminals followed by whitespace and an uppercase letter, or on newlines
        matches = list(re.finditer(r"(?:[^\n.!?]|(?<=\w\.)\w)+[.!?\n]*(?:\s+|$)", text))
        sentences = []
        for m in matches:
            s_text = m.group(0).strip()
            if len(s_text) >= 4:
                sentences.append((s_text, m.start(), m.end()))

        if not sentences:
            sentences.append((text.strip(), 0, len(text)))
        return sentences

    def scan_transformer(self, text: str) -> List[DetectionFinding]:
        """
        Executes genuine transformer classification on the input text.
        Returns DetectionFindings strictly attributed to 'transformer_distilbert'.
        """
        findings: List[DetectionFinding] = []
        if not text or not self.is_loaded or self.pipeline is None:
            return findings

        # Evaluate both individual sentences (for span precision) and full prompt (for holistic context)
        sentences = self._split_sentences(text)
        units_to_eval = [(text.strip(), 0, len(text))] if len(sentences) <= 1 else sentences

        for unit_text, start_pos, end_pos in units_to_eval:
            try:
                if self.is_fine_tuned:
                    # Fine-tuned classification output
                    raw_res = self.pipeline(unit_text, top_k=None)
                    if isinstance(raw_res, list) and raw_res:
                        pred_label = raw_res[0]["label"]
                        conf = raw_res[0]["score"]
                        all_scores = {r["label"]: round(r["score"], 4) for r in raw_res}
                    else:
                        continue
                    entity_type = pred_label
                else:
                    # Pretrained Zero-Shot classification output
                    res = self.pipeline(
                        unit_text,
                        candidate_labels=CANDIDATE_LABELS,
                        multi_label=False
                    )
                    top_label = res["labels"][0]
                    conf = res["scores"][0]
                    all_scores = {
                        LABEL_TO_ENTITY_TYPE.get(lbl, lbl): round(score, 4)
                        for lbl, score in zip(res["labels"], res["scores"])
                    }
                    entity_type = LABEL_TO_ENTITY_TYPE.get(top_label, "UNKNOWN")

                # If classification is sensitive and exceeds threshold
                if entity_type != "PUBLIC_GENERAL" and conf >= self.confidence_threshold:
                    base_risk = CATEGORY_RISK_MAP.get(entity_type, 0.70)
                    scaled_risk = round(base_risk * conf, 3)

                    findings.append(
                        DetectionFinding(
                            entity_type=entity_type,
                            matched_text=unit_text,
                            start=start_pos,
                            end=end_pos,
                            risk_score=scaled_risk,
                            detector="transformer_distilbert",
                            metadata={
                                "model_name": self.model_name,
                                "is_fine_tuned": self.is_fine_tuned,
                                "confidence": round(conf, 4),
                                "category": entity_type,
                                "all_scores": all_scores
                            }
                        )
                    )
            except Exception as e:
                logger.error(f"Error during transformer inference: {e}")

        return findings

    def scan_rules(self, text: str) -> List[DetectionFinding]:
        """
        Rule-based detection for business confidentiality.
        Strictly labeled as 'context_rule' to avoid misleading model attribution.
        """
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # 1. Match compound contextual patterns
        for label, (pattern, risk) in self.compound_patterns.items():
            for match in pattern.finditer(text):
                findings.append(
                    DetectionFinding(
                        entity_type="CONFIDENTIAL_BUSINESS",
                        matched_text=match.group(0),
                        start=match.start(),
                        end=match.end(),
                        risk_score=risk,
                        detector="context_rule",
                        metadata={"sub_category": label}
                    )
                )

        # 2. Match categorized keyword lists
        for category, keywords in self.rules.items():
            for kw in keywords:
                kw_pattern = re.compile(rf"\b{re.escape(kw)}\b", re.IGNORECASE)
                for match in kw_pattern.finditer(text):
                    start, end = match.start(), match.end()
                    already_captured = any(
                        f.start <= start and f.end >= end for f in findings
                    )
                    if not already_captured:
                        findings.append(
                            DetectionFinding(
                                entity_type="CONFIDENTIAL_BUSINESS",
                                matched_text=match.group(0),
                                start=start,
                                end=end,
                                risk_score=0.65,
                                detector="context_rule",
                                metadata={"sub_category": category}
                            )
                        )

        return findings

    def scan(self, text: str) -> List[DetectionFinding]:
        """
        Master contextual detection method combining transformer inference
        and rule-based checks while preserving clean attribution.
        """
        findings: List[DetectionFinding] = []
        if not text:
            return findings

        # 1. Run Transformer Contextual Classification
        transformer_findings = self.scan_transformer(text)
        findings.extend(transformer_findings)

        # 2. Run Complementary Rule-Based Scan (phrase-level signatures)
        rule_findings = self.scan_rules(text)
        
        # Include rule-based phrase findings unless exact identical span is already present
        for rf in rule_findings:
            exact_duplicate = any(
                tf.start == rf.start and tf.end == rf.end
                for tf in transformer_findings
            )
            if not exact_duplicate:
                findings.append(rf)

        return findings

    def get_status(self) -> Dict[str, Any]:
        """Returns the operational status of the contextual classifier."""
        return {
            "enabled": self.enabled,
            "is_loaded": self.is_loaded,
            "is_fine_tuned": self.is_fine_tuned,
            "model_name": self.model_name,
            "active_source": self.active_model_source,
            "load_error": self.load_error,
            "confidence_threshold": self.confidence_threshold
        }
