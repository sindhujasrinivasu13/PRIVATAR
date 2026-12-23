"""Public interface for the Privatar Privacy Gate module (Phase 1)."""

from .classifier import classify_entity, compute_risk_score, get_highest_sensitivity
from .gate import DEFAULT_ENTITIES, PrivacyGate
from .models import DetectedEntity, PrivacyGateResult, SensitivityLevel

__all__ = [
    "DEFAULT_ENTITIES",
    "DetectedEntity",
    "PrivacyGate",
    "PrivacyGateResult",
    "SensitivityLevel",
    "classify_entity",
    "compute_risk_score",
    "get_highest_sensitivity",
]
