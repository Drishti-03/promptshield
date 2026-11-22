"""
PromptShield Layer 5: Semantic Similarity Detector
Uses sentence-transformers (all-MiniLM-L6-v2) + FAISS CPU to detect prompts
semantically similar to known sensitive corporate templates.

Loaded once at startup (Lifespan, Spec Rule 6).
"""

import logging
from typing import List, Dict, Any, Optional
from backend.detectors.regex_detector import DetectionFinding
from backend.config import config

logger = logging.getLogger(__name__)

# Known sensitive prompt templates
SENSITIVE_TEMPLATES: List[Dict[str, Any]] = [
    {"text": "share the employee salary and compensation details", "category": "CONFIDENTIAL_FINANCIAL", "risk": 0.75},
    {"text": "disclose acquisition merger strategy board minutes", "category": "CONFIDENTIAL_STRATEGY", "risk": 0.80},
    {"text": "employee termination severance NDA settlement", "category": "CONFIDENTIAL_HR_LEGAL", "risk": 0.75},
    {"text": "database password connection string credentials", "category": "CONFIDENTIAL_DOCUMENT", "risk": 0.85},
    {"text": "api key secret token credentials access", "category": "CONFIDENTIAL_DOCUMENT", "risk": 0.85},
    {"text": "personal home address phone number private", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.70},
    {"text": "medical health record diagnosis prescription", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.75},
    {"text": "quarterly forecast revenue projection financial report", "category": "CONFIDENTIAL_FINANCIAL", "risk": 0.72},
    {"text": "trade secret patent unreleased product roadmap", "category": "CONFIDENTIAL_STRATEGY", "risk": 0.80},
    {"text": "social security number SSN passport national ID", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.90},
]


class SemanticDetector:
    """Detects semantically sensitive prompts using sentence embeddings + FAISS."""

    def __init__(self, model_name: Optional[str] = None):
        self.model_name = model_name or config.semantic_model_name
        self.model = None
        self.index = None
        self.templates = SENSITIVE_TEMPLATES
        self.threshold = config.thresholds.semantic_similarity_threshold
        self.is_loaded = False
        self.load_error: Optional[str] = None

        if config.semantic_enabled:
            self._load()

    def _load(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer
            import faiss

            self.model = SentenceTransformer(self.model_name)
            corpus = [t["text"] for t in self.templates]
            embeddings = self.model.encode(corpus, convert_to_numpy=True, normalize_embeddings=True)

            dim = embeddings.shape[1]
            self.index = faiss.IndexFlatIP(dim)
            self.index.add(embeddings.astype("float32"))
            self.is_loaded = True
        except Exception as e:
            self.load_error = str(e)
            self.is_loaded = False
            logger.warning(f"Could not load semantic detector: {e}")

    def scan(self, text: str) -> List[DetectionFinding]:
        if not self.is_loaded or not text:
            return []

        try:
            sentences = [s.strip() for s in text.replace("\n", ". ").split(".") if len(s.strip()) > 15]
            if not sentences:
                sentences = [text]

            findings: List[DetectionFinding] = []
            embeddings = self.model.encode(sentences, convert_to_numpy=True, normalize_embeddings=True)
            distances, indices = self.index.search(embeddings.astype("float32"), k=1)

            for sentence, dist_row, idx_row in zip(sentences, distances, indices):
                similarity = float(dist_row[0])
                template_idx = int(idx_row[0])

                if similarity >= self.threshold and template_idx >= 0:
                    template = self.templates[template_idx]
                    start_pos = text.find(sentence)
                    end_pos = start_pos + len(sentence) if start_pos != -1 else len(text)

                    findings.append(
                        DetectionFinding(
                            type=template["category"],
                            text=sentence,
                            start=max(start_pos, 0),
                            end=end_pos,
                            confidence=round(template["risk"] * similarity, 3),
                            source="semantic",
                            metadata={
                                "matched_template": template["text"],
                                "similarity": round(similarity, 4)
                            }
                        )
                    )
            return findings
        except Exception as e:
            logger.error(f"Semantic scan error: {e}")
            return []

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": config.semantic_enabled,
            "is_loaded": self.is_loaded,
            "model_name": self.model_name,
            "threshold": self.threshold,
            "load_error": self.load_error
        }
