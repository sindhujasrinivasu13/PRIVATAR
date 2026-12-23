"""Unit tests for the Privacy Gate module (Phase 1)."""

import pytest

from app.privacy_gate import (
    DetectedEntity,
    PrivacyGate,
    SensitivityLevel,
    classify_entity,
    compute_risk_score,
    get_highest_sensitivity,
)


@pytest.fixture(scope="module")
def gate() -> PrivacyGate:
    """Share one loaded spaCy/Presidio engine across all tests for speed."""
    return PrivacyGate(spacy_model="en_core_web_sm", score_threshold=0.4)


# ---------------------------------------------------------------------------
# Classifier unit tests (pure Python, instant)
# ---------------------------------------------------------------------------


def test_classify_entity_known_tiers() -> None:
    assert classify_entity("API_KEY") == SensitivityLevel.CRITICAL
    assert classify_entity("AADHAAR_NUMBER") == SensitivityLevel.CRITICAL
    assert classify_entity("PAN_NUMBER") == SensitivityLevel.CRITICAL
    assert classify_entity("EMAIL_ADDRESS") == SensitivityLevel.HIGH
    assert classify_entity("PHONE_NUMBER") == SensitivityLevel.HIGH
    assert classify_entity("PERSON") == SensitivityLevel.MEDIUM
    assert classify_entity("LOCATION") == SensitivityLevel.MEDIUM
    assert classify_entity("ORGANIZATION") == SensitivityLevel.LOW


def test_classify_entity_unknown_defaults_to_medium() -> None:
    assert classify_entity("CUSTOM_UNKNOWN_TYPE") == SensitivityLevel.MEDIUM


def test_risk_score_empty_is_zero() -> None:
    assert compute_risk_score([]) == 0.0
    assert get_highest_sensitivity([]) is None


def test_risk_score_scales_with_sensitivity_and_count() -> None:
    low = DetectedEntity("ORGANIZATION", "Acme", 0, 4, 0.8, SensitivityLevel.LOW)
    medium = DetectedEntity("PERSON", "Alice", 0, 5, 0.8, SensitivityLevel.MEDIUM)
    critical = DetectedEntity(
        "API_KEY", "sk-1234567890abcdef", 0, 19, 0.95, SensitivityLevel.CRITICAL
    )

    assert compute_risk_score([low]) < compute_risk_score([medium])
    assert compute_risk_score([medium]) < compute_risk_score([critical])
    assert compute_risk_score([critical, medium]) > compute_risk_score([critical])
    assert compute_risk_score([critical] * 10) <= 1.0


# ---------------------------------------------------------------------------
# End-to-end PrivacyGate NLP detection tests
# ---------------------------------------------------------------------------


def test_empty_and_whitespace_inputs(gate: PrivacyGate) -> None:
    for text in ("", "   \n\t  "):
        result = gate.analyze(text)
        assert result.has_sensitive_data is False
        assert result.entities == []
        assert result.highest_sensitivity is None
        assert result.risk_score == 0.0


def test_clean_prompt_has_no_sensitive_data(gate: PrivacyGate) -> None:
    prompt = "Explain the difference between a stack and a queue in computer science."
    result = gate.analyze(prompt)
    assert result.has_sensitive_data is False
    assert result.risk_score == 0.0


def test_detects_person_email_phone_location(gate: PrivacyGate) -> None:
    prompt = (
        "My name is John Smith. You can email me at john.smith@example.com "
        "or call my mobile +91 98765 43210. I currently live in London."
    )
    result = gate.analyze(prompt)
    detected_types = {entity.entity_type for entity in result.entities}

    assert "PERSON" in detected_types
    assert "EMAIL_ADDRESS" in detected_types
    assert "PHONE_NUMBER" in detected_types
    assert "LOCATION" in detected_types
    assert result.highest_sensitivity == SensitivityLevel.HIGH
    assert result.risk_score >= 0.7


def test_detects_api_key_as_critical(gate: PrivacyGate) -> None:
    fake_key = "sk-TestFakeKey1234567890abcdef"
    prompt = f"Use this OpenAI API key {fake_key} to debug the script."
    result = gate.analyze(prompt)

    api_keys = [e for e in result.entities if e.entity_type == "API_KEY"]
    assert len(api_keys) == 1
    assert api_keys[0].text == fake_key
    assert api_keys[0].sensitivity == SensitivityLevel.CRITICAL
    assert result.highest_sensitivity == SensitivityLevel.CRITICAL


def test_detects_indian_id_formats(gate: PrivacyGate) -> None:
    prompt = "My Aadhaar number is 2345 6789 0123 and my PAN is ABCDE1234F."
    result = gate.analyze(prompt)
    detected_types = {entity.entity_type for entity in result.entities}

    assert "AADHAAR_NUMBER" in detected_types
    assert "PAN_NUMBER" in detected_types
    assert result.highest_sensitivity == SensitivityLevel.CRITICAL


def test_no_overlapping_spans(gate: PrivacyGate) -> None:
    prompt = (
        "Contact Priya Sharma at +91 98765 43210, priya@example.org, "
        "Aadhaar 2345 6789 0123, living in Hyderabad."
    )
    result = gate.analyze(prompt)
    for prev, curr in zip(result.entities, result.entities[1:]):
        assert prev.end <= curr.start, f"Overlap found between {prev} and {curr}"


def test_redacted_preview_and_safe_serialization(gate: PrivacyGate) -> None:
    email = "secret.user@example.com"
    prompt = f"Please reply to {email}."
    result = gate.analyze(prompt)

    preview = result.to_redacted_preview()
    assert email not in preview
    assert "[EMAIL_ADDRESS]" in preview

    # Default serialization must NOT expose raw text or matched PII values.
    safe_dict = result.to_dict()
    assert "original_text" not in safe_dict
    assert email not in str(safe_dict)
    for entity in safe_dict["entities"]:
        assert "text" not in entity
