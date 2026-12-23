"""Sensitivity classification and risk scoring for detected entities.

Each entity type is mapped to a clear risk tier (LOW, MEDIUM, HIGH, CRITICAL).
The overall prompt risk score uses a transparent, explainable formula suitable
for academic demonstration and evaluation.
"""

from typing import Dict, Optional, Sequence

from .models import DetectedEntity, SensitivityLevel

# Mapping from Presidio / custom entity types to sensitivity tiers.
ENTITY_SENSITIVITY_MAP: Dict[str, SensitivityLevel] = {
    # CRITICAL: Credentials, financial data, and government IDs
    "API_KEY": SensitivityLevel.CRITICAL,
    "CREDIT_CARD": SensitivityLevel.CRITICAL,
    "US_SSN": SensitivityLevel.CRITICAL,
    "AADHAAR_NUMBER": SensitivityLevel.CRITICAL,
    "PAN_NUMBER": SensitivityLevel.CRITICAL,
    "CRYPTO": SensitivityLevel.CRITICAL,
    "US_BANK_NUMBER": SensitivityLevel.CRITICAL,
    "IBAN_CODE": SensitivityLevel.CRITICAL,
    "MEDICAL_LICENSE": SensitivityLevel.CRITICAL,
    # HIGH: Direct contact & network identifiers
    "EMAIL_ADDRESS": SensitivityLevel.HIGH,
    "PHONE_NUMBER": SensitivityLevel.HIGH,
    "IP_ADDRESS": SensitivityLevel.HIGH,
    "US_PASSPORT": SensitivityLevel.HIGH,
    "US_DRIVER_LICENSE": SensitivityLevel.HIGH,
    # MEDIUM: Personal identity & location attributes
    "PERSON": SensitivityLevel.MEDIUM,
    "LOCATION": SensitivityLevel.MEDIUM,
    "US_ITIN": SensitivityLevel.MEDIUM,
    "NRP": SensitivityLevel.MEDIUM,
    # LOW: Contextual / indirect identifiers
    "ORGANIZATION": SensitivityLevel.LOW,
    "DATE_TIME": SensitivityLevel.LOW,
    "URL": SensitivityLevel.LOW,
}

# Base risk weight contributed by the single highest-sensitivity entity.
BASE_RISK_WEIGHTS: Dict[SensitivityLevel, float] = {
    SensitivityLevel.LOW: 0.20,
    SensitivityLevel.MEDIUM: 0.45,
    SensitivityLevel.HIGH: 0.70,
    SensitivityLevel.CRITICAL: 0.90,
}

# Small additive bonus per additional entity so prompts with multiple PII items
# score higher than prompts with only one (capped at 1.0).
ADDITIONAL_ENTITY_BONUS = 0.05


def classify_entity(entity_type: str) -> SensitivityLevel:
    """Return the sensitivity tier for a given entity type.

    Defaults to ``MEDIUM`` for unrecognized entity types so unknown sensitive
    items are never silently treated as safe.
    """
    return ENTITY_SENSITIVITY_MAP.get(entity_type.upper(), SensitivityLevel.MEDIUM)


def get_highest_sensitivity(
    entities: Sequence[DetectedEntity],
) -> Optional[SensitivityLevel]:
    """Return the highest ``SensitivityLevel`` among detected entities."""
    if not entities:
        return None
    return max((entity.sensitivity for entity in entities), key=lambda lvl: lvl.rank)


def compute_risk_score(entities: Sequence[DetectedEntity]) -> float:
    """Compute an overall prompt risk score between 0.0 and 1.0.

    Formula:
        risk = base_weight(highest_sensitivity) + 0.05 * (entity_count - 1)
        clamped to [0.0, 1.0]
    """
    highest = get_highest_sensitivity(entities)
    if highest is None:
        return 0.0

    base = BASE_RISK_WEIGHTS[highest]
    extra = ADDITIONAL_ENTITY_BONUS * max(0, len(entities) - 1)
    return round(min(1.0, base + extra), 3)
