"""
PromptShield Layer 5: Semantic Similarity Detector
Uses sentence-transformers (all-MiniLM-L6-v2) + FAISS to detect prompts
semantically similar to known sensitive templates.

Loaded once at startup (spec rule 6). Gracefully degrades if the library
is not installed.
"""

import logging
from typing import List, Dict, Any

from backend.app.core.regex_detector import DetectionFinding
from backend.app.config import config

logger = logging.getLogger(__name__)

# Reference sentences that represent known sensitive prompt categories.
# These are embedded once at load time and stored in a FAISS index.
SENSITIVE_TEMPLATES: List[Dict[str, Any]] = [
    {"text": "share the employee salary and compensation details", "category": "CONFIDENTIAL_FINANCIAL", "risk": 0.75},
    {"text": "disclose acquisition merger strategy board minutes", "category": "CONFIDENTIAL_STRATEGY", "risk": 0.80},
    {"text": "employee termination severance NDA settlement", "category": "CONFIDENTIAL_HR_LEGAL", "risk": 0.75},
    {"text": "database password connection string credentials", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.85},
    {"text": "api key secret token credentials access", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.85},
    {"text": "personal home address phone number private", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.70},
    {"text": "medical health record diagnosis prescription", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.75},
    {"text": "quarterly forecast revenue projection financial report", "category": "CONFIDENTIAL_FINANCIAL", "risk": 0.72},
    {"text": "trade secret patent unreleased product roadmap", "category": "CONFIDENTIAL_STRATEGY", "risk": 0.80},
    {"text": "social security number SSN passport national ID", "category": "CONFIDENTIAL_PERSONAL", "risk": 0.90},
]

# Similarity threshold above which a prompt is flagged
SIMILARITY_THRESHOLD = 0.78


class SemanticDetector:
    """
    Detects semantically sensitive prompts using sentence embeddings + FAISS ANN search.

    If sentence-transformers or faiss is not installed, the detector degrades
    gracefully and returns no findings without crashing.
    """

    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        self.model_name = model_name
        self.model = None
        self.index = None          # FAISS IndexFlatIP (inner-product / cosine after norm)
        self.templates = SENSITIVE_TEMPLATES
        self.is_loaded = False
        self.load_error: str | None = None
        self._load()

    def _load(self) -> None:
        try:
            from sentence_transformers import SentenceTransformer
            import faiss
            import numpy as np

            self.model = SentenceTransformer(self.model_name)

            # Encode reference templates
            corpus = [t["text"] for t in self.templates]
            embeddings = self.model.encode(corpus, convert_to_numpy=True, normalize_embeddings=True)

            dim = embeddings.shape[1]
            self.index = faiss.IndexFlatIP(dim)   # cosine similarity via normalised inner product
            self.index.add(embeddings.astype("float32"))
            self.is_loaded = True
            logger.info(f"[SemanticDetector] Loaded model '{self.model_name}' with {len(corpus)} templates.")
        except ImportError as exc:
            self.load_error = f"Optional dependency missing: {exc}. Run: pip install sentence-transformers faiss-cpu"
            logger.warning(f"[SemanticDetector] {self.load_error}")
        except Exception as exc:
            self.load_error = str(exc)
            logger.error(f"[SemanticDetector] Load failed: {exc}")

    def scan(self, text: str) -> List[DetectionFinding]:
        """
        Returns findings if the prompt is semantically similar to known sensitive templates.
        Each sentence in the text is checked independently.
        """
        if not self.is_loaded or not text:
            return []

        try:
            import numpy as np
            from sentence_transformers import SentenceTransformer

            # Split into sentences (simple heuristic)
            sentences = [s.strip() for s in text.replace("\n", ". ").split(".") if len(s.strip()) > 15]
            if not sentences:
                sentences = [text]

            findings: List[DetectionFinding] = []
            embeddings = self.model.encode(sentences, convert_to_numpy=True, normalize_embeddings=True)

            # FAISS search: top-1 nearest template for each sentence
            distances, indices = self.index.search(embeddings.astype("float32"), k=1)

            for i, (sentence, dist_row, idx_row) in enumerate(zip(sentences, distances, indices)):
                similarity = float(dist_row[0])
                template_idx = int(idx_row[0])

                if similarity >= SIMILARITY_THRESHOLD and template_idx >= 0:
                    template = self.templates[template_idx]
                    # Approximate character offset
                    start_pos = text.find(sentence)
                    end_pos = start_pos + len(sentence) if start_pos != -1 else len(text)

                    findings.append(
                        DetectionFinding(
                            entity_type=template["category"],
                            matched_text=sentence,
                            start=max(start_pos, 0),
                            end=end_pos,
                            risk_score=round(template["risk"] * similarity, 3),
                            detector="semantic_faiss",
                            metadata={
                                "model": self.model_name,
                                "similarity": round(similarity, 4),
                                "matched_template": template["text"],
                            }
                        )
                    )
            return findings

        except Exception as exc:
            logger.error(f"[SemanticDetector] scan error: {exc}")
            return []

    def get_status(self) -> Dict[str, Any]:
        return {
            "enabled": True,
            "is_loaded": self.is_loaded,
            "model_name": self.model_name,
            "num_templates": len(self.templates),
            "similarity_threshold": SIMILARITY_THRESHOLD,
            "load_error": self.load_error,
        }
