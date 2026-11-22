"""
PromptShield Backend Package
Exposes detect_all(text) and core detectors.
"""

from backend.detectors import detect_all, DetectionFinding

__all__ = ["detect_all", "DetectionFinding"]
