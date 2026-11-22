"""
PromptShield Risk Scoring & Policy Decision Engine
Calculates risk scores (0-100 scale), risk tiers (LOW, MEDIUM, HIGH),
and policy decisions (ALLOW, WARN, REDACT, BLOCK) with plain-English reasons.

Hard Rule: An API key MUST produce BLOCK.
"""

from typing import List, Dict, Any, Tuple, Union
from backend.config import config
from backend.detectors.regex_detector import DetectionFinding

CRITICAL_BLOCK_TYPES = {
    "API_KEY", "API_KEY_OPENAI", "API_KEY_AWS", "API_KEY_GITHUB",
    "API_KEY_SLACK", "JWT", "DB_CONNECTION", "DATABASE_URI",
    "SOURCE_CODE_SECRET"
}


class RiskScorer:
    """Calculates risk scores (0-100) and policy decisions with plain-English rationales."""

    def __init__(self):
        self.thresholds = config.thresholds
        self.weights = config.ENTITY_WEIGHTS

    def evaluate_risk(
        self,
        findings: List[Union[DetectionFinding, Dict[str, Any]]]
    ) -> Dict[str, Any]:
        """
        Evaluates risk score (0-100), risk tier, policy action, and explanation.

        Returns:
            {
                "score": float (0.0 to 100.0),
                "level": "LOW" | "MEDIUM" | "HIGH",
                "action": "ALLOW" | "WARN" | "REDACT" | "BLOCK",
                "reason": str (plain-English justification)
            }
        """
        if not findings:
            return {
                "score": 0.0,
                "level": "LOW",
                "action": "ALLOW",
                "reason": "No sensitive or confidential information detected. Prompt is clean and safe to submit to LLM."
            }

        # Normalize finding types
        types_detected = []
        scores = []
        for f in findings:
            f_type = f["type"] if isinstance(f, dict) else f.type
            types_detected.append(f_type)
            # Look up weight or fallback
            weight = self.weights.get(f_type, 50.0)
            scores.append(weight)

        # 1. Base score is the maximum weight among detected entities
        base_score = max(scores)

        # 2. Count penalty: each additional finding adds 3 points (capped at 100.0)
        count_bonus = min(15.0, (len(findings) - 1) * 3.0)
        risk_score = min(100.0, round(base_score + count_bonus, 1))

        # 3. Determine Risk Tier (Spec: 0-34 LOW, 35-69 MEDIUM, 70-100 HIGH)
        if risk_score <= self.thresholds.low_max:
            risk_level = "LOW"
        elif risk_score <= self.thresholds.medium_max:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        # 4. Policy Decision (ALLOW / WARN / REDACT / BLOCK)
        # Requirement: An API key MUST produce BLOCK!
        has_api_key = any(t in CRITICAL_BLOCK_TYPES for t in types_detected)

        if has_api_key:
            action = "BLOCK"
            reason = (
                "Critical secret detected: High-risk API key / credential present in prompt. "
                "Transmission blocked to prevent unauthorized credential exposure."
            )
        elif risk_score >= self.thresholds.auto_block_threshold:
            action = "BLOCK"
            reason = (
                f"High-risk violation (score: {risk_score}/100): Critical credentials, payment, "
                "or identity data detected. Request blocked to prevent data loss."
            )
        elif risk_score >= self.thresholds.auto_redact_threshold:
            action = "REDACT"
            reason = (
                f"Confidential data detected (score: {risk_score}/100): Contains sensitive personal or business info. "
                "Entities have been replaced with safe placeholders before transmission."
            )
        elif risk_score > 0.0:
            action = "WARN"
            reason = (
                f"Low-risk entity detected (score: {risk_score}/100): Contains general entity references. "
                "Proceed with caution."
            )
        else:
            action = "ALLOW"
            reason = "No confidential data detected. Safe for LLM submission."

        return {
            "score": risk_score,
            "level": risk_level,
            "action": action,
            "reason": reason
        }

    # Backward compatibility method
    def calculate_risk(self, findings: List[Any]) -> Tuple[float, str, str]:
        res = self.evaluate_risk(findings)
        # Note: res["score"] is 0-100; if callers expect 0.0-1.0 or 0-100, we provide res["score"]
        return res["score"], res["level"], res["action"]
