"""Unit tests for encrypted SQLite repository and Virtual Avatar module."""

from pathlib import Path

import pytest

from app.database import EncryptedRepository
from app.privacy_gate import PrivacyGate
from app.virtual_avatar import VirtualAvatar


@pytest.fixture(scope="module")
def gate() -> PrivacyGate:
    return PrivacyGate(spacy_model="en_core_web_sm", score_threshold=0.4)


@pytest.fixture()
def repo(tmp_path: Path) -> EncryptedRepository:
    return EncryptedRepository(db_path=str(tmp_path / "test_privatar.db"))


@pytest.fixture()
def avatar(repo: EncryptedRepository) -> VirtualAvatar:
    return VirtualAvatar(repository=repo, seed=42)


def test_replaces_sensitive_entities_and_preserves_context(
    gate: PrivacyGate, avatar: VirtualAvatar
) -> None:
    prompt = (
        "My name is Priya Sharma, email priya.sharma@example.com, "
        "phone +91 98765 43210, living in Bengaluru."
    )
    gate_result = gate.analyze(prompt)
    avatar_result = avatar.transform(gate_result, conversation_id="conv-test-1")

    assert avatar_result.protected_text != prompt
    assert "Priya Sharma" not in avatar_result.protected_text
    assert "priya.sharma@example.com" not in avatar_result.protected_text
    assert "98765 43210" not in avatar_result.protected_text
    assert "Bengaluru" not in avatar_result.protected_text
    assert avatar_result.new_count >= 3
    assert avatar_result.reused_count == 0


def test_consistency_across_conversation_turns(
    gate: PrivacyGate, avatar: VirtualAvatar
) -> None:
    turn1 = "My name is John Smith and my email is john.smith@example.com."
    turn2 = "Please remind John Smith at john.smith@example.com tomorrow."

    res1 = avatar.transform(gate.analyze(turn1), conversation_id="conv-consistent")
    res2 = avatar.transform(gate.analyze(turn2), conversation_id="conv-consistent")

    map1 = {r.original_value.lower(): r.fake_value for r in res1.replacements}
    map2 = {r.original_value.lower(): r.fake_value for r in res2.replacements}

    shared_keys = set(map1) & set(map2)
    assert len(shared_keys) >= 1
    for key in shared_keys:
        assert map1[key] == map2[key]
    assert res2.reused_count >= 1


def test_mappings_are_encrypted_at_rest_in_sqlite(
    gate: PrivacyGate, avatar: VirtualAvatar, repo: EncryptedRepository
) -> None:
    secret_email = "topsecret.person@example.org"
    secret_key = "sk-VerySecretTestKey9876543210abcd"
    prompt = f"Email {secret_email} with key {secret_key}."

    avatar.transform(gate.analyze(prompt), conversation_id="conv-enc")

    raw_bytes = repo.db_path.read_bytes()
    assert secret_email.encode("utf-8") not in raw_bytes
    assert secret_key.encode("utf-8") not in raw_bytes


def test_rehydration_and_safe_serialization(
    gate: PrivacyGate, avatar: VirtualAvatar
) -> None:
    prompt = "Send an invite to Alice Johnson at alice@example.com."
    res = avatar.transform(gate.analyze(prompt), conversation_id="conv-rehydrate")

    safe_dict = res.to_dict(include_originals=False)
    assert "original_text" not in safe_dict
    assert "alice@example.com" not in str(safe_dict)
    for rep in safe_dict["replacements"]:
        assert "original_value" not in rep

    fake_email = next(
        r.fake_value for r in res.replacements if r.entity_type == "EMAIL_ADDRESS"
    )
    llm_reply = f"Draft sent successfully to {fake_email}."
    rehydrated = avatar.rehydrate("conv-rehydrate", llm_reply)
    assert "alice@example.com" in rehydrated


def test_conversation_deletion_cascades(
    gate: PrivacyGate, avatar: VirtualAvatar, repo: EncryptedRepository
) -> None:
    avatar.transform(
        gate.analyze("Call +91 98765 43210 now."), conversation_id="conv-erase"
    )
    assert repo.get_stats()["encrypted_mappings"] >= 1
    assert repo.delete_conversation("conv-erase") is True
    assert repo.get_stats()["encrypted_mappings"] == 0


def test_conversation_memory_catches_missed_followup_entity(
    gate: PrivacyGate, avatar: VirtualAvatar
) -> None:
    turn1 = (
        "My name is Priya Sharma and my email is priya.sharma@example.com. "
        "Please draft a trip itinerary to Bengaluru and call me on +91 98765 43210."
    )
    turn2 = (
        "Also remind Priya Sharma at priya.sharma@example.com before her "
        "Bengaluru flight, or reach her on +91 98765 43210."
    )
    res1 = avatar.transform(gate.analyze(turn1), conversation_id="conv-memory")
    res2 = avatar.transform(gate.analyze(turn2), conversation_id="conv-memory")

    assert "Bengaluru" not in res2.protected_text
    assert "Priya Sharma" not in res2.protected_text
    assert "priya.sharma@example.com" not in res2.protected_text
    assert "98765 43210" not in res2.protected_text
    assert res2.reused_count >= 4
    assert len(res1.replacements) >= 4
