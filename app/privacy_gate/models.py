"""Data models for the Privacy Gate module.

Using typed dataclasses makes the output easy to inspect, test, serialize to
JSON for Flask APIs, and pass cleanly to the Virtual Avatar (Phase 2) and
Trust Anchor (Phase 3) modules.
"""

from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class SensitivityLevel(str, Enum):
    """Risk tier assigned to each detected sensitive entity."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Numeric rank used for comparing sensitivity levels."""
        ranks = {
            SensitivityLevel.LOW: 1,
            SensitivityLevel.MEDIUM: 2,
            SensitivityLevel.HIGH: 3,
            SensitivityLevel.CRITICAL: 4,
        }
        return ranks[self]


@dataclass(frozen=True)
class DetectedEntity:
    """Represents a single sensitive entity span found in user text."""

    entity_type: str
    text: str
    start: int
    end: int
    score: float
    sensitivity: SensitivityLevel
    recognizer_name: str = "unknown"

    def to_dict(self, include_text: bool = True) -> Dict[str, object]:
        """Convert to a JSON-serializable dictionary.

        Set ``include_text=False`` when writing audit logs so raw PII is never
        stored in plaintext log files.
        """
        data: Dict[str, object] = {
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "score": round(self.score, 3),
            "sensitivity": self.sensitivity.value,
            "recognizer_name": self.recognizer_name,
        }
        if include_text:
            data["text"] = self.text
        return data


@dataclass
class PrivacyGateResult:
    """Structured output returned by ``PrivacyGate.analyze()``."""

    original_text: str
    entities: List[DetectedEntity] = field(default_factory=list)
    highest_sensitivity: Optional[SensitivityLevel] = None
    risk_score: float = 0.0

    @property
    def has_sensitive_data(self) -> bool:
        """True if at least one sensitive entity was detected."""
        return len(self.entities) > 0

    @property
    def entity_counts(self) -> Dict[str, int]:
        """Count of detected entities grouped by entity type."""
        return dict(Counter(entity.entity_type for entity in self.entities))

    def to_redacted_preview(self) -> str:
        """Return a simple placeholder-redacted preview for safe logging/UI.

        Note: Realistic synthetic replacements are handled by the Virtual Avatar
        module in Phase 2.
        """
        redacted = self.original_text
        # Replace from right to left so earlier character offsets remain valid.
        for entity in sorted(self.entities, key=lambda e: e.start, reverse=True):
            placeholder = f"[{entity.entity_type}]"
            redacted = redacted[: entity.start] + placeholder + redacted[entity.end :]
        return redacted

    def to_dict(self, include_raw_text: bool = False) -> Dict[str, object]:
        """Serialize analysis results to a JSON-ready dictionary.

        Raw prompt text and matched entity values are excluded by default to
        prevent accidental PII leakage into logs or external responses.
        """
        payload: Dict[str, object] = {
            "has_sensitive_data": self.has_sensitive_data,
            "entity_count": len(self.entities),
            "entity_counts": self.entity_counts,
            "highest_sensitivity": (
                self.highest_sensitivity.value if self.highest_sensitivity else None
            ),
            "risk_score": round(self.risk_score, 3),
            "entities": [
                entity.to_dict(include_text=include_raw_text)
                for entity in self.entities
            ],
            "redacted_preview": self.to_redacted_preview(),
        }
        if include_raw_text:
            payload["original_text"] = self.original_text
        return payload
