"""Tests verifying context-aware false-positive suppression in Privacy Gate."""

import pytest

from app.privacy_gate import PrivacyGate


@pytest.fixture(scope="module")
def gate() -> PrivacyGate:
    return PrivacyGate(spacy_model="en_core_web_sm", score_threshold=0.4)


def test_python_not_flagged_as_location_in_coding_question(gate: PrivacyGate) -> None:
    prompt = "Explain how decorators work in Python using Flask and Docker."
    result = gate.analyze(prompt)
    flagged = {e.text.lower() for e in result.entities}
    assert "python" not in flagged
    assert "flask" not in flagged
    assert "docker" not in flagged


def test_java_and_javascript_not_flagged_in_tech_context(gate: PrivacyGate) -> None:
    prompt = "Compare REST APIs built in Java, JavaScript, and Go on Linux."
    result = gate.analyze(prompt)
    flagged = {e.text.lower() for e in result.entities}
    assert "java" not in flagged
    assert "javascript" not in flagged
    assert "linux" not in flagged


def test_real_location_still_detected_alongside_python(gate: PrivacyGate) -> None:
    prompt = "My name is Priya Sharma and I code in Python while living in Bengaluru."
    result = gate.analyze(prompt)
    types_and_texts = {(e.entity_type, e.text.lower()) for e in result.entities}
    assert ("LOCATION", "bengaluru") in types_and_texts or any(
        e.entity_type == "LOCATION" and "bengaluru" in e.text.lower()
        for e in result.entities
    )
    assert all(e.text.lower() != "python" for e in result.entities)
