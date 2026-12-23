"""End-to-end Privatar pipeline orchestrator.

Connects the three core modules cleanly:
    User Prompt -> Privacy Gate -> Virtual Avatar -> Trust Anchor -> Safe LLM
"""

import secrets
import threading
import time
from typing import Any, Dict, Optional
import uuid

from app.config import Settings, settings
from app.database import EncryptedRepository
from app.llm import SafeLLMClient
from app.privacy_gate import PrivacyGate
from app.trust_anchor import TrustAnchor
from app.virtual_avatar import VirtualAvatar


class PrivatarPipeline:
    """Coordinates Privacy Gate, Virtual Avatar, Trust Anchor, and LLM Gate."""

    def __init__(
        self,
        app_settings: Settings = settings,
        privacy_gate: Optional[PrivacyGate] = None,
        repository: Optional[EncryptedRepository] = None,
        virtual_avatar: Optional[VirtualAvatar] = None,
        trust_anchor: Optional[TrustAnchor] = None,
        llm_client: Optional[SafeLLMClient] = None,
    ) -> None:
        self.settings = app_settings
        self.repository = repository or EncryptedRepository(
            db_path=app_settings.database_path,
            encryption_key=app_settings.avatar_encryption_key,
            hmac_secret=app_settings.avatar_hmac_secret,
        )
        self.privacy_gate = privacy_gate or PrivacyGate(
            spacy_model=app_settings.spacy_model,
            score_threshold=app_settings.privacy_score_threshold,
        )
        self.virtual_avatar = virtual_avatar or VirtualAvatar(
            repository=self.repository
        )
        self.trust_anchor = trust_anchor or TrustAnchor(
            privacy_gate=self.privacy_gate,
            embedding_model=app_settings.embedding_model,
            min_similarity_threshold=app_settings.min_semantic_similarity,
            max_leakage_threshold=app_settings.max_leakage_score,
            eager_load=False,
        )
        self.llm_client = llm_client or SafeLLMClient(
            provider=app_settings.llm_provider,
            api_key=app_settings.llm_api_key,
            model=app_settings.llm_model,
            base_url=app_settings.llm_base_url,
        )

        # Server-side store of verified analyses so clients cannot spoof
        # Trust Anchor's APPROVED decision when calling /api/send-llm.
        self._verified_analyses: Dict[str, Dict[str, Any]] = {}
        self._analyses_lock = threading.Lock()
        self._max_cached_analyses = 100

    def analyze(self, prompt: str, conversation_id: Optional[str] = None) -> Dict[str, Any]:
        """Run all three privacy modules on ``prompt`` and return full results."""
        started = time.perf_counter()
        conv_id = conversation_id or f"conv-{uuid.uuid4().hex[:12]}"
        self.repository.ensure_conversation(conv_id)

        # Stage 1: Privacy Gate (Presidio + spaCy + custom recognizers + filters)
        gate_result = self.privacy_gate.analyze(prompt)

        # Stage 2: Virtual Avatar (Faker + encrypted SQLite consistency)
        avatar_result = self.virtual_avatar.transform(gate_result, conv_id)

        # Stage 3: Trust Anchor (residual leak scan + real Sentence Transformers)
        trust_result = self.trust_anchor.verify_avatar_result(
            original_entities=gate_result.entities,
            avatar_result=avatar_result,
        )

        processing_ms = int((time.perf_counter() - started) * 1000)

        # Record privacy-safe audit metadata (NEVER raw prompt or original PII).
        audit_id = self.repository.record_audit_log(
            conversation_id=conv_id,
            entity_count=len(gate_result.entities),
            new_replacements=avatar_result.new_count,
            reused_replacements=avatar_result.reused_count,
            highest_sensitivity=(
                gate_result.highest_sensitivity.value
                if gate_result.highest_sensitivity
                else None
            ),
            risk_score=gate_result.risk_score,
            semantic_similarity=trust_result.semantic_similarity,
            leakage_score=trust_result.leakage_score,
            gate_decision=trust_result.decision.value,
            sent_to_llm=False,
            processing_ms=processing_ms,
        )

        analysis_token = secrets.token_urlsafe(24)
        with self._analyses_lock:
            if len(self._verified_analyses) >= self._max_cached_analyses:
                oldest_key = next(iter(self._verified_analyses))
                self._verified_analyses.pop(oldest_key, None)
            self._verified_analyses[analysis_token] = {
                "audit_id": audit_id,
                "conversation_id": conv_id,
                "protected_text": avatar_result.protected_text,
                "decision": trust_result.decision.value,
                "sent": False,
            }

        llm_status = self.llm_client.get_status()
        return {
            "analysis_token": analysis_token,
            "audit_id": audit_id,
            "conversation_id": conv_id,
            "processing_ms": processing_ms,
            "workflow": {
                "user_prompt": "COMPLETE",
                "privacy_gate": "COMPLETE",
                "virtual_avatar": "COMPLETE",
                "trust_anchor": trust_result.decision.value,
                "external_llm": (
                    "READY"
                    if trust_result.is_approved and llm_status["configured"]
                    else ("LOCAL_ONLY" if trust_result.is_approved else "BLOCKED")
                ),
            },
            # Local workspace view (never sent externally).
            "privacy_gate": gate_result.to_dict(include_raw_text=True),
            "virtual_avatar": avatar_result.to_dict(include_originals=True),
            "trust_anchor": trust_result.to_dict(),
            "llm_status": llm_status,
        }

    def dispatch_to_llm(
        self, analysis_token: str, user_consent: bool
    ) -> Dict[str, Any]:
        """Dispatch a previously verified protected prompt if approved & consented."""
        with self._analyses_lock:
            record = self._verified_analyses.get(analysis_token)

        if record is None:
            return {
                "ok": False,
                "http_status": 404,
                "error": (
                    "Analysis session not found or expired. Please run Analyze "
                    "Privacy again before submitting."
                ),
            }

        result = self.llm_client.send_protected_prompt(
            protected_text=record["protected_text"],
            trust_decision=record["decision"],
            user_consent=user_consent,
        )

        rehydrated_response = None
        if result.sent and result.response_text:
            self.repository.mark_audit_sent_to_llm(record["audit_id"])
            with self._analyses_lock:
                record["sent"] = True
            rehydrated_response = self.virtual_avatar.rehydrate(
                record["conversation_id"], result.response_text
            )

        payload = result.to_dict()
        payload["rehydrated_response"] = rehydrated_response
        payload["conversation_id"] = record["conversation_id"]

        if result.status == "BLOCKED_BY_TRUST_ANCHOR":
            return {"ok": False, "http_status": 403, "result": payload}
        if result.status == "CONSENT_REQUIRED":
            return {"ok": False, "http_status": 400, "result": payload}
        return {"ok": True, "http_status": 200, "result": payload}

    def get_system_status(self) -> Dict[str, Any]:
        """Return strictly real runtime state — no fabricated statistics."""
        db_stats = self.repository.get_stats()
        return {
            "app_name": "PRIVATAR",
            "tagline": "Your Identity. Your Intelligence. Your Privacy.",
            "modules": {
                "privacy_gate": {
                    "ready": True,
                    "engine": "Microsoft Presidio + spaCy",
                    "model": self.privacy_gate.spacy_model,
                    "score_threshold": self.privacy_gate.score_threshold,
                    "entity_types": self.privacy_gate.entities,
                },
                "virtual_avatar": {
                    "ready": True,
                    "engine": "Faker + Encrypted SQLite (Fernet + HMAC-SHA256)",
                    "encrypted_mappings": db_stats["encrypted_mappings"],
                },
                "trust_anchor": {
                    "ready": True,
                    "engine": "Sentence Transformers + Residual PII Re-Scan",
                    "model": self.trust_anchor.embedding_model,
                    "model_loaded": self.trust_anchor.model_loaded,
                    "model_error": self.trust_anchor.model_error,
                    "min_similarity_threshold": self.trust_anchor.min_similarity_threshold,
                    "max_leakage_threshold": self.trust_anchor.max_leakage_threshold,
                },
            },
            "llm": self.llm_client.get_status(),
            "stats": db_stats,
        }
