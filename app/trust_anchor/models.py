"""Data models for the Trust Anchor verification module."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class ValidationDecision(str, Enum):
    """Final gate decision before any prompt may leave Privatar."""

    APPROVED = "APPROVED"
    BLOCKED = "BLOCKED"


@dataclass(frozen=True)
class VerificationCheck:
    """One individual policy check evaluated by the Trust Anchor."""

    name: str
    label: str
    passed: bool
    detail: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "label": self.label,
            "passed": self.passed,
            "detail": self.detail,
        }


@dataclass
class TrustAnchorResult:
    """Complete verification output returned by ``TrustAnchor.verify()``."""

    decision: ValidationDecision
    semantic_similarity: Optional[float]
    similarity_engine: str
    embedding_model: str
    leakage_score: float
    original_leak_count: int
    untracked_entity_count: int
    checks: List[VerificationCheck] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    min_similarity_threshold: float = 0.55
    max_leakage_threshold: float = 0.0
    leaked_categories: List[str] = field(default_factory=list)
    untracked_entities: List[Dict[str, object]] = field(default_factory=list)
    consent_required: bool = True

    @property
    def is_approved(self) -> bool:
        return self.decision == ValidationDecision.APPROVED

    def to_dict(self) -> Dict[str, object]:
        return {
            "decision": self.decision.value,
            "approved": self.is_approved,
            "semantic_similarity": (
                round(self.semantic_similarity, 4)
                if self.semantic_similarity is not None
                else None
            ),
            "similarity_engine": self.similarity_engine,
            "embedding_model": self.embedding_model,
            "leakage_score": round(self.leakage_score, 3),
            "original_leak_count": self.original_leak_count,
            "untracked_entity_count": self.untracked_entity_count,
            "leaked_categories": self.leaked_categories,
            "untracked_entities": self.untracked_entities,
            "min_similarity_threshold": self.min_similarity_threshold,
            "max_leakage_threshold": self.max_leakage_threshold,
            "checks": [check.to_dict() for check in self.checks],
            "reasons": self.reasons,
            "consent_required": self.consent_required,
        }
