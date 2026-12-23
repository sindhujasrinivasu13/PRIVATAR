"""Trust Anchor verification engine using Sentence Transformers & Privacy Gate.

Performs three real, non-fabricated checks before approving any protected prompt:
  1. Original Value Leakage Check: confirms none of the original sensitive
     entities remain in the protected prompt (including digits-only phone/ID
     variants).
  2. Untracked Residual PII Scan: re-scans the protected prompt with the real
     PrivacyGate engine to catch any sensitive entity that was not replaced by
     an approved Virtual Avatar token.
  3. Semantic Similarity Check: encodes both original and protected prompts with
     Sentence Transformers (``all-MiniLM-L6-v2``) and computes real cosine
     similarity. If the model cannot be loaded, Trust Anchor fails closed
     (``BLOCKED``) rather than fabricating a score.
"""

import re
import threading
from typing import Dict, List, Optional, Sequence, Set, Tuple

import numpy as np

from app.privacy_gate import DetectedEntity, PrivacyGate, SensitivityLevel
from app.virtual_avatar import VirtualAvatarResult

from .models import TrustAnchorResult, ValidationDecision, VerificationCheck

DIGIT_SENSITIVE_TYPES = frozenset(
    {"PHONE_NUMBER", "AADHAAR_NUMBER", "CREDIT_CARD", "US_SSN"}
)

# Additive penalty for each untracked entity found on re-scan.
LEAKAGE_PENALTIES: Dict[SensitivityLevel, float] = {
    SensitivityLevel.CRITICAL: 0.55,
    SensitivityLevel.HIGH: 0.40,
    SensitivityLevel.MEDIUM: 0.25,
    SensitivityLevel.LOW: 0.15,
}


class TrustAnchor:
    """Verifies semantic preservation and zero leakage before LLM submission."""

    def __init__(
        self,
        privacy_gate: PrivacyGate,
        embedding_model: str = "all-MiniLM-L6-v2",
        min_similarity_threshold: float = 0.55,
        max_leakage_threshold: float = 0.0,
        eager_load: bool = False,
    ) -> None:
        self.privacy_gate = privacy_gate
        self.embedding_model = embedding_model
        self.min_similarity_threshold = min_similarity_threshold
        self.max_leakage_threshold = max_leakage_threshold
        self._model = None
        self._model_error: Optional[str] = None
        self._lock = threading.Lock()

        if eager_load:
            self.load_model()

    @property
    def model_loaded(self) -> bool:
        return self._model is not None

    @property
    def model_error(self) -> Optional[str]:
        return self._model_error

    def load_model(self) -> bool:
        """Load the Sentence Transformers model once in a thread-safe way."""
        if self._model is not None:
            return True
        with self._lock:
            if self._model is not None:
                return True
            try:
                from sentence_transformers import SentenceTransformer

                self._model = SentenceTransformer(self.embedding_model)
                self._model_error = None
                return True
            except Exception as exc:
                self._model = None
                self._model_error = f"{type(exc).__name__}: {exc}"
                return False

    def compute_semantic_similarity(
        self, original_text: str, protected_text: str
    ) -> Tuple[Optional[float], str]:
        """Compute cosine similarity using Sentence Transformers.

        Returns ``(score, engine_label)``. Never fabricates a score if the
        embedding model is unavailable.
        """
        if original_text == protected_text:
            return 1.0, "exact-match"

        if not self.load_model() or self._model is None:
            return None, "unavailable"

        embeddings = self._model.encode(
            [original_text, protected_text],
            normalize_embeddings=True,
            show_progress_bar=False,
        )
        cosine = float(np.dot(embeddings[0], embeddings[1]))
        # Clamp tiny floating-point rounding drift to [0.0, 1.0].
        return max(0.0, min(1.0, cosine)), "sentence-transformers"

    @staticmethod
    def _find_original_leaks(
        original_entities: Sequence[DetectedEntity],
        protected_text: str,
        approved_fake_values: Set[str],
    ) -> List[str]:
        """Return categories of any original sensitive values still in protected_text."""
        protected_lower = protected_text.lower()
        protected_digits = re.sub(r"\D+", "", protected_text)
        leaked_categories: List[str] = []

        for entity in original_entities:
            orig_value = entity.text.strip()
            if not orig_value:
                continue
            orig_lower = orig_value.lower()
            # Skip only if the fake value itself somehow matched the original (shouldn't happen).
            if orig_lower in approved_fake_values:
                leaked_categories.append(entity.entity_type)
                continue

            if len(orig_lower) >= 3:
                # Use word boundaries for short alphabetic words to reduce false alarms.
                if orig_lower.isalpha() and len(orig_lower) <= 5:
                    if re.search(rf"\b{re.escape(orig_lower)}\b", protected_lower):
                        leaked_categories.append(entity.entity_type)
                        continue
                elif orig_lower in protected_lower:
                    leaked_categories.append(entity.entity_type)
                    continue

            if entity.entity_type in DIGIT_SENSITIVE_TYPES:
                orig_digits = re.sub(r"\D+", "", orig_value)
                if len(orig_digits) >= 7 and orig_digits in protected_digits:
                    leaked_categories.append(entity.entity_type)

        return leaked_categories

    @staticmethod
    def _is_within_approved_span(
        entity: DetectedEntity, approved_fake_lower: Sequence[str], protected_lower: str
    ) -> bool:
        """Check whether a re-scanned span comes strictly from an approved avatar token."""
        detected_lower = entity.text.strip().lower()
        if not detected_lower:
            return True
        if detected_lower in approved_fake_lower:
            return True

        # Handle partial sub-span matches inside an approved synthetic replacement
        # (e.g., spaCy matching just the first/last name of a fake PERSON name or
        # the city/digit portion inside a fake phone/address token).
        for fake in approved_fake_lower:
            if not fake:
                continue
            start_idx = protected_lower.find(fake)
            while start_idx != -1:
                end_idx = start_idx + len(fake)
                if entity.start >= start_idx and entity.end <= end_idx:
                    return True
                start_idx = protected_lower.find(fake, start_idx + 1)
        return False

    def verify(
        self,
        original_text: str,
        protected_text: str,
        original_entities: Sequence[DetectedEntity],
        approved_fake_values: Sequence[str],
    ) -> TrustAnchorResult:
        """Verify ``protected_text`` against privacy leakage and semantic loss."""
        approved_lower_list = [v.strip().lower() for v in approved_fake_values if v.strip()]
        approved_lower_set = set(approved_lower_list)
        protected_lower = protected_text.lower()

        # 1. Exact/normalized original value leakage scan.
        leaked_categories = self._find_original_leaks(
            original_entities, protected_text, approved_lower_set
        )

        # 2. Secondary PrivacyGate scan on protected_text for untracked residual PII.
        rescan_result = self.privacy_gate.analyze(protected_text)
        untracked: List[DetectedEntity] = [
            entity
            for entity in rescan_result.entities
            if not self._is_within_approved_span(
                entity, approved_lower_list, protected_lower
            )
        ]

        # 3. Compute transparent leakage score in [0.0, 1.0].
        leakage_score = 0.0
        if leaked_categories:
            total_orig = max(1, len(original_entities))
            leakage_score = max(0.75, min(1.0, 0.75 + 0.25 * (len(leaked_categories) / total_orig)))

        if untracked:
            penalty = sum(LEAKAGE_PENALTIES.get(e.sensitivity, 0.25) for e in untracked)
            leakage_score = min(1.0, leakage_score + penalty)

        # 4. Compute real semantic similarity.
        similarity, engine_label = self.compute_semantic_similarity(
            original_text, protected_text
        )

        # 5. Evaluate explicit policy checks.
        reasons: List[str] = []

        zero_orig_leak = len(leaked_categories) == 0
        if not zero_orig_leak:
            reasons.append(
                f"Detected {len(leaked_categories)} leaked original sensitive value(s): "
                + ", ".join(sorted(set(leaked_categories)))
            )

        no_untracked = len(untracked) == 0
        if not no_untracked:
            untracked_types = sorted({e.entity_type for e in untracked})
            reasons.append(
                f"Re-scan found {len(untracked)} untracked sensitive entity(ies): "
                + ", ".join(untracked_types)
            )

        leakage_within_limit = leakage_score <= self.max_leakage_threshold
        if not leakage_within_limit and zero_orig_leak and no_untracked:
            reasons.append(
                f"Leakage score {leakage_score:.3f} exceeds max allowed {self.max_leakage_threshold:.3f}."
            )

        if similarity is None:
            sim_passed = False
            sim_detail = (
                f"Embedding model '{self.embedding_model}' unavailable"
                + (f" ({self._model_error})" if self._model_error else "")
            )
            reasons.append(
                "Semantic similarity could not be computed; failing closed for safety."
            )
        else:
            sim_passed = similarity >= self.min_similarity_threshold
            sim_detail = (
                f"Cosine similarity {similarity:.4f} vs threshold "
                f"{self.min_similarity_threshold:.2f} ({engine_label})"
            )
            if not sim_passed:
                reasons.append(
                    f"Semantic similarity {similarity:.4f} is below required threshold "
                    f"{self.min_similarity_threshold:.2f}."
                )

        checks = [
            VerificationCheck(
                name="zero_original_leakage",
                label="No Original Sensitive Values Remaining",
                passed=zero_orig_leak,
                detail=(
                    "All original sensitive values were replaced."
                    if zero_orig_leak
                    else f"{len(leaked_categories)} original sensitive value(s) still present."
                ),
            ),
            VerificationCheck(
                name="no_untracked_pii",
                label="Secondary Privacy Gate Re-Scan",
                passed=no_untracked,
                detail=(
                    "Zero untracked sensitive entities detected in protected prompt."
                    if no_untracked
                    else f"{len(untracked)} untracked entity(ies) detected on re-scan."
                ),
            ),
            VerificationCheck(
                name="semantic_preservation",
                label="Semantic Similarity Threshold",
                passed=sim_passed,
                detail=sim_detail,
            ),
        ]

        all_passed = zero_orig_leak and no_untracked and leakage_within_limit and sim_passed
        decision = ValidationDecision.APPROVED if all_passed else ValidationDecision.BLOCKED

        if all_passed:
            reasons.append(
                "All privacy leakage and semantic preservation checks passed. "
                "Explicit user consent is required before external submission."
            )

        return TrustAnchorResult(
            decision=decision,
            semantic_similarity=similarity,
            similarity_engine=engine_label,
            embedding_model=self.embedding_model,
            leakage_score=round(leakage_score, 3),
            original_leak_count=len(leaked_categories),
            untracked_entity_count=len(untracked),
            checks=checks,
            reasons=reasons,
            min_similarity_threshold=self.min_similarity_threshold,
            max_leakage_threshold=self.max_leakage_threshold,
            leaked_categories=sorted(set(leaked_categories)),
            untracked_entities=[e.to_dict(include_text=False) for e in untracked],
            consent_required=True,
        )

    def verify_avatar_result(
        self,
        original_entities: Sequence[DetectedEntity],
        avatar_result: VirtualAvatarResult,
    ) -> TrustAnchorResult:
        """Convenience wrapper accepting a ``VirtualAvatarResult``."""
        return self.verify(
            original_text=avatar_result.original_text,
            protected_text=avatar_result.protected_text,
            original_entities=original_entities,
            approved_fake_values=avatar_result.approved_fake_values,
        )
