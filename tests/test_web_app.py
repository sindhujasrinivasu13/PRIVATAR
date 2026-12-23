"""Integration tests for the Privatar Flask web application and API."""

from pathlib import Path

import pytest

from app.config import Settings
from app.database import EncryptedRepository
from app.llm import SafeLLMClient
from app.pipeline import PrivatarPipeline
from app.privacy_gate import PrivacyGate
from app.trust_anchor import TrustAnchor
from app.web import create_app


@pytest.fixture(scope="module")
def shared_gate() -> PrivacyGate:
    return PrivacyGate(spacy_model="en_core_web_sm", score_threshold=0.4)


@pytest.fixture(scope="module")
def shared_anchor(shared_gate: PrivacyGate) -> TrustAnchor:
    ta = TrustAnchor(
        privacy_gate=shared_gate,
        embedding_model="all-MiniLM-L6-v2",
        min_similarity_threshold=0.55,
        max_leakage_threshold=0.0,
    )
    assert ta.load_model() is True
    return ta


@pytest.fixture()
def client(tmp_path: Path, shared_gate: PrivacyGate, shared_anchor: TrustAnchor):
    repo = EncryptedRepository(db_path=str(tmp_path / "web_test.db"))
    pipeline = PrivatarPipeline(
        app_settings=Settings(),
        privacy_gate=shared_gate,
        repository=repo,
        trust_anchor=shared_anchor,
        llm_client=SafeLLMClient(provider="mock", api_key=""),
    )
    flask_app = create_app(pipeline=pipeline)
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as test_client:
        yield test_client


def test_index_and_security_headers(client) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"PRIVATAR" in resp.data
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"


def test_status_reports_real_local_state(client) -> None:
    resp = client.get("/api/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["llm"]["configured"] is False
    assert data["stats"]["total_analyses"] == 0
    assert data["modules"]["trust_anchor"]["model_loaded"] is True


def test_analyze_validates_empty_prompt(client) -> None:
    resp = client.post("/api/analyze", json={"prompt": "   "})
    assert resp.status_code == 400
    assert "error" in resp.get_json()


def test_full_end_to_end_pipeline_and_consent_gate(client) -> None:
    prompt = (
        "My name is Priya Sharma and my email is priya.sharma@example.com. "
        "Please write a short travel checklist for Bengaluru."
    )
    resp = client.post("/api/analyze", json={"prompt": prompt})
    assert resp.status_code == 200
    data = resp.get_json()

    assert data["privacy_gate"]["entity_count"] >= 2
    assert "Priya Sharma" not in data["virtual_avatar"]["protected_text"]
    assert "priya.sharma@example.com" not in data["virtual_avatar"]["protected_text"]
    assert data["trust_anchor"]["decision"] == "APPROVED"
    assert data["trust_anchor"]["similarity_engine"] == "sentence-transformers"
    assert data["trust_anchor"]["leakage_score"] == 0.0

    token = data["analysis_token"]

    # Without user consent -> rejected (400).
    no_consent = client.post(
        "/api/send-llm", json={"analysis_token": token, "user_consent": False}
    )
    assert no_consent.status_code == 400
    assert no_consent.get_json()["status"] == "CONSENT_REQUIRED"

    # With consent in unconfigured local mode -> honest LOCAL_MODE_ONLY response.
    with_consent = client.post(
        "/api/send-llm", json={"analysis_token": token, "user_consent": True}
    )
    assert with_consent.status_code == 200
    dispatch = with_consent.get_json()
    assert dispatch["sent"] is False
    assert dispatch["status"] == "LOCAL_MODE_ONLY"
    preview_str = str(dispatch["outbound_payload_preview"])
    assert "priya.sharma@example.com" not in preview_str

    # Audit log must exist and contain NO raw PII.
    logs_resp = client.get("/api/audit-logs")
    assert logs_resp.status_code == 200
    logs = logs_resp.get_json()["logs"]
    assert len(logs) == 1
    assert "priya.sharma@example.com" not in str(logs)
    assert "Priya Sharma" not in str(logs)
