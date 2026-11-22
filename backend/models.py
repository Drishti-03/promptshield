"""
PromptShield Pydantic Data Models
Defines request schemas, response models, detection items, and audit telemetry.
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, field_validator


class DetectionItem(BaseModel):
    """
    Standard detection finding data structure (Hard Rule 3).
    Format: {type, text, start, end, source, confidence}
    """
    type: str = Field(..., description="Entity type (e.g. API_KEY, PERSON, EMAIL)")
    text: str = Field(..., description="The matched sensitive text")
    start: int = Field(..., description="Start character offset")
    end: int = Field(..., description="End character offset")
    source: str = Field(..., description="Detector name (regex, ner, code)")
    confidence: float = Field(..., description="Confidence / risk score (0.0 to 1.0 or 0-100)")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)


class AnalyzeRequest(BaseModel):
    """Request payload for prompt inspection (max 5000 chars per Hard Rule 8)."""
    prompt: str = Field(..., description="The user prompt to analyze for sensitive data and risks.")

    @field_validator("prompt")
    @classmethod
    def validate_prompt_length(cls, v: str) -> str:
        if len(v) > 5000:
            raise ValueError("Prompt exceeds maximum allowed length of 5000 characters.")
        return v


class AnalyzeResponse(BaseModel):
    """
    Response schema for POST /analyze endpoint.
    Fields: detections, safe_prompt, risk_score, risk_level, decision, reason,
            detector_breakdown, processing_time_ms
    """
    detections: List[DetectionItem] = Field(default_factory=list)
    safe_prompt: str
    risk_score: float
    risk_level: str
    decision: str
    reason: str
    detector_breakdown: Dict[str, int] = Field(default_factory=dict)
    processing_time_ms: float
    mapping_id: Optional[str] = None

    # Backward compatibility aliases
    @property
    def action(self) -> str:
        return self.decision

    @property
    def findings(self) -> List[Dict[str, Any]]:
        return [d.model_dump() for d in self.detections]

    @property
    def latency_ms(self) -> float:
        return self.processing_time_ms


class RestoreRequest(BaseModel):
    """Request payload to restore placeholders locally."""
    safe_text: str = Field(..., description="Text containing placeholders.")
    mapping_id: str = Field(..., description="Session identifier for the local placeholder mapping.")


class HistoryItem(BaseModel):
    """Audit log history item containing metadata only (Hard Rule 1)."""
    id: int
    timestamp: str
    risk_score: float
    risk_level: str
    decision: str
    entity_counts: Dict[str, int] = Field(default_factory=dict)
    detector_breakdown: Dict[str, int] = Field(default_factory=dict)
    processing_time_ms: float
    safe_prompt: Optional[str] = ""
    prompt_preview: Optional[str] = ""


class StatsResponse(BaseModel):
    """Aggregated security metrics and telemetry."""
    total_prompts: int
    risk_counts: Dict[str, int] = Field(default_factory=dict)
    decision_counts: Dict[str, int] = Field(default_factory=dict)
    avg_risk_score: float
    avg_processing_time_ms: float
