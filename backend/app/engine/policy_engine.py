"""
PromptShield Master Policy Engine
Aggregates findings from all detection layers (Regex, NER, Context, AST).
Calculates aggregate risk scores, determines risk tiers (Low, Medium, High),
and enforces security decisions (Allow, Warn, Redact, Block).
"""

from typing import List, Dict, Any, Tuple
from backend.app.core.regex_detector import RegexDetector, DetectionFinding
from backend.app.core.ner_detector import SpacyNERDetector
from backend.app.core.context_classifier import ContextualClassifier
from backend.app.core.ast_code_analyzer import CodeASTAnalyzer
from backend.app.engine.placeholder_manager import PlaceholderManager
from backend.app.config import config


class PolicyEngine:
    """Master security orchestrator for prompt evaluation and policy enforcement."""

    def __init__(self):
        self.regex_detector = RegexDetector()
        self.ner_detector = SpacyNERDetector()
        self.context_classifier = ContextualClassifier()
        self.ast_analyzer = CodeASTAnalyzer()
        self.thresholds = config.thresholds

    def _deduplicate_findings(self, findings: List[DetectionFinding]) -> List[DetectionFinding]:
        """
        Removes overlapping and redundant findings, keeping the highest risk detection.
        Ensures granular token entities (emails, keys, names) are preserved alongside
        macro contextual classifications.
        """
        if not findings:
            return []

        # Separate granular token findings from macro sentence-level transformer findings
        granular = [f for f in findings if f.detector != "transformer_distilbert"]
        transformer = [f for f in findings if f.detector == "transformer_distilbert"]

        # 1. Deduplicate granular findings
        sorted_g = sorted(
            granular,
            key=lambda x: (x.start, -x.risk_score, -(x.end - x.start))
        )
        deduped_granular: List[DetectionFinding] = []
        for current in sorted_g:
            overlap = False
            for existing in deduped_granular:
                if not (current.end <= existing.start or current.start >= existing.end):
                    overlap = True
                    break
            if not overlap:
                deduped_granular.append(current)

        # 2. Combine with transformer contextual findings
        all_findings = deduped_granular + transformer
        return all_findings

    def evaluate(self, prompt: str) -> Dict[str, Any]:
        """
        Executes end-to-end multi-layer detection and policy enforcement.
        Returns complete analysis payload including risk score, risk level, action, findings,
        and transformer classifier telemetry.
        """
        status_info = self.context_classifier.get_status()

        if not prompt or not prompt.strip():
            return {
                "risk_score": 0.0,
                "risk_level": "LOW",
                "action": "ALLOW",
                "findings": [],
                "safe_prompt": prompt,
                "mapping_id": None,
                "classifier_status": status_info
            }

        # 1. Run all detection layers
        raw_findings: List[DetectionFinding] = []
        raw_findings.extend(self.regex_detector.scan(prompt))
        raw_findings.extend(self.ner_detector.scan(prompt))
        raw_findings.extend(self.context_classifier.scan(prompt))
        raw_findings.extend(self.ast_analyzer.scan(prompt))

        # 2. Deduplicate findings cleanly
        deduped_findings = self._deduplicate_findings(raw_findings)

        # 3. Calculate Aggregate Risk Score
        # Risk incorporates peak threat score, count penalty, and contextual sensitivity
        if not deduped_findings:
            composite_risk = 0.0
        else:
            max_risk = max(f.risk_score for f in deduped_findings)
            # Count penalty: each additional finding adds slight weight
            count_penalty = min(0.15, (len(deduped_findings) - 1) * 0.04)
            composite_risk = min(1.0, max_risk + count_penalty)

        # 4. Determine Risk Level
        if composite_risk <= self.thresholds.low_max:
            risk_level = "LOW"
        elif composite_risk <= self.thresholds.medium_max:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        # 5. Determine Policy Decision (Allow, Warn, Redact, Block)
        critical_types = {
            "API_KEY_OPENAI", "API_KEY_AWS", "API_KEY_GITHUB", "API_KEY_SLACK",
            "API_KEY", "BEARER_TOKEN",
            "PASSWORD", "SOURCE_CODE_SECRET", "DATABASE_URI",
            "CREDIT_CARD", "AADHAAR"
        }
        has_critical_secrets = any(f.entity_type in critical_types for f in deduped_findings)
        
        # Policy decisions:
        if composite_risk == 0.0:
            action = "ALLOW"
        elif composite_risk < self.thresholds.auto_redact_threshold:
            action = "WARN"
        elif has_critical_secrets and composite_risk >= self.thresholds.auto_block_threshold:
            action = "BLOCK"
        else:
            action = "REDACT"

        # 6. Generate Safe Redacted Prompt
        # Granular token entities and specific sensitive phrases (Regex, NER, AST, Rule)
        # are replaced with placeholders, while macro transformer findings provide contextual risk scoring
        redactable_findings = [
            f for f in deduped_findings
            if f.detector != "transformer_distilbert"
        ]
        
        safe_prompt, mapping_id, _ = PlaceholderManager.generate_safe_prompt(
            original_prompt=prompt,
            findings=redactable_findings
        )

        return {
            "original_prompt": prompt,
            "safe_prompt": safe_prompt,
            "risk_score": round(composite_risk, 3),
            "risk_level": risk_level,
            "action": action,
            "findings_count": len(deduped_findings),
            "findings": [f.to_dict() for f in deduped_findings],
            "mapping_id": mapping_id,
            "classifier_status": status_info
        }
