"""Unit tests for the Trust Anchor verification module."""

from pathlib import Path

import pytest

from app.database import EncryptedRepository
from app.privacy_gate import PrivacyGate
from app.trust_anchor import TrustAnchor, ValidationDecision
from app.virtual_avatar import VirtualAvatar


@pytest.fixture(scope="module")
def gate() -> PrivacyGate:
    return PrivacyGate(spacy_model="en_core_web_sm", score_threshold=0.4)


@pytest.fixture(scope="module")
def anchor(gate: PrivacyGate) -> TrustAnchor:
    ta = TrustAnchor(
        privacy_gate=gate,
        embedding_model="all-MiniLM-L6-v2",
        min_similarity_threshold=0.55,
        max_leakage_threshold=0.0,
    )
    assert ta.load_model() is True, f"Embedding model failed to load: {ta.model_error}"
    return ta


def test_approves_clean_virtual_avatar_prompt(
    gate: PrivacyGate, anchor: TrustAnchor, tmp_path: Path
) -> None:
    repo = EncryptedRepository(db_path=str(tmp_path / "ta.db"))
    avatar = VirtualAvatar(repository=repo, seed=7)

    prompt = (
        "My name is Priya Sharma and my email is priya.sharma@example.com. "
        "Please prepare a travel plan to Bengaluru."
    )
    gate_result = gate.analyze(prompt)
    avatar_result = avatar.transform(gate_result, conversation_id="conv-ta-ok")
    result = anchor.verify_avatar_result(gate_result.entities, avatar_result)

    assert result.semantic_similarity is not None
    assert result.similarity_engine == "sentence-transformers"
    assert result.semantic_similarity >= 0.55
    assert result.leakage_score == 0.0
    assert result.original_leak_count == 0
    assert result.untracked_entity_count == 0
    assert result.decision == ValidationDecision.APPROVED


def test_blocks_when_original_pii_leaks(
    gate: PrivacyGate, anchor: TrustAnchor
) -> None:
    prompt = "Email priya.sharma@example.com about the deployment."
    gate_result = gate.analyze(prompt)

    # Simulate a broken transformation that left the original email intact.
    result = anchor.verify(
        original_text=prompt,
        protected_text=prompt,
        original_entities=gate_result.entities,
        approved_fake_values=[],
    )

    assert result.decision == ValidationDecision.BLOCKED
    assert result.original_leak_count >= 1
    assert result.leakage_score >= 0.75


def test_blocks_when_untracked_residual_pii_present(
    gate: PrivacyGate, anchor: TrustAnchor
) -> None:
    original = "Contact Priya Sharma."
    gate_result = gate.analyze(original)

    # Simulate a leaked phone number appearing in protected text without tracking.
    result = anchor.verify(
        original_text=original,
        protected_text="Contact Alex Rivera at +91 98765 43210.",
        original_entities=gate_result.entities,
        approved_fake_values=["Alex Rivera"],
    )

    assert result.decision == ValidationDecision.BLOCKED
    assert result.untracked_entity_count >= 1
    assert result.leakage_score > 0.0


def test_blocks_when_semantic_meaning_destroyed(
    gate: PrivacyGate, anchor: TrustAnchor
) -> None:
    original = "Help me write a cover letter for a software engineering internship."
    gate_result = gate.analyze(original)

    result = anchor.verify(
        original_text=original,
        protected_text="Bananas swim quietly under purple calculators.",
        original_entities=gate_result.entities,
        approved_fake_values=[],
    )

    assert result.semantic_similarity is not None
    assert result.semantic_similarity < 0.55
    assert result.decision == ValidationDecision.BLOCKED
