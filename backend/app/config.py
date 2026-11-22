"""
PromptShield Configuration Module
Defines risk thresholds, policy rules, and detection configurations.
"""

from typing import Dict, Any, List
from pydantic import BaseModel, Field


class DetectionThresholds(BaseModel):
    # Risk score boundaries:
    # 0.00 - 0.34: LOW
    # 0.35 - 0.69: MEDIUM
    # 0.70 - 1.00: HIGH
    low_max: float = 0.34
    medium_max: float = 0.69
    high_min: float = 0.70

    # Policy actions based on risk
    auto_block_threshold: float = 0.85
    auto_redact_threshold: float = 0.35


class AppConfig(BaseModel):
    app_name: str = "PromptShield"
    app_version: str = "1.0.0"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    db_path: str = "promptshield.db"
    
    thresholds: DetectionThresholds = Field(default_factory=DetectionThresholds)

    # Transformer Contextual Classifier Settings
    transformer_model_name: str = "typeform/distilbert-base-uncased-mnli"
    transformer_fine_tuned_dir: str = "models/context_distilbert"
    transformer_enabled: bool = True
    transformer_confidence_threshold: float = 0.50
    transformer_device: str = "cpu"

    # Business Confidentiality Keywords & Categories (Rule-based layer)
    confidentiality_rules: Dict[str, List[str]] = {
        "FINANCIAL": [
            "salary", "compensation", "payroll", "bonus", "ebitda", 
            "revenue", "net profit", "gross margin", "budget allocation",
            "stock options", "equity grant", "valuation"
        ],
        "CORP_STRATEGY": [
            "merger", "acquisition", "takeover", "due diligence", 
            "board minutes", "quarterly target", "q3 forecast", "q4 forecast",
            "strategic initiative", "insider trading", "confidential roadmap"
        ],
        "LEGAL_HR": [
            "severance", "termination", "disciplinary action", "nda",
            "non-disclosure", "settlement agreement", "lawsuit", "patent application",
            "trade secret", "unreleased product"
        ]
    }

    # Code Protection sensitive identifiers
    code_secret_patterns: List[str] = [
        "api_key", "apikey", "secret", "token", "password", "passwd",
        "auth_token", "private_key", "db_password", "database_url",
        "aws_secret", "client_secret"
    ]


config = AppConfig()
