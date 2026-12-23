"""Virtual Avatar engine for consistent synthetic identity replacement.

Replaces sensitive entities detected by Privacy Gate with realistic,
context-preserving synthetic identities generated via Faker and persisted
securely in encrypted SQLite so replacements remain consistent across turns
within the same conversation.
"""

import random
import re
import secrets
from typing import Dict, List, Optional

from faker import Faker

from app.database import EncryptedRepository
from app.privacy_gate import DetectedEntity, PrivacyGateResult

from .models import AvatarReplacement, VirtualAvatarResult

# Entity types normalized by digits-only key so "+91 98765 43210" and
# "919876543210" resolve to the same mapping inside a conversation.
DIGIT_NORMALIZED_TYPES = frozenset(
    {"PHONE_NUMBER", "AADHAAR_NUMBER", "CREDIT_CARD", "US_SSN"}
)


class VirtualAvatar:
    """Generates and persists realistic, consistent synthetic replacements."""

    def __init__(
        self,
        repository: EncryptedRepository,
        locale: str = "en_US",
        seed: Optional[int] = None,
    ) -> None:
        self.repository = repository
        self.faker = Faker([locale, "en_IN"])
        if seed is not None:
            self.faker.seed_instance(seed)
            self._rng = random.Random(seed)
        else:
            self._rng = random.Random()

    @staticmethod
    def _normalize_original(entity_type: str, value: str) -> str:
        cleaned = value.strip()
        if entity_type in DIGIT_NORMALIZED_TYPES:
            digits = re.sub(r"\D+", "", cleaned)
            if digits:
                return f"{entity_type}:{digits}"
        return f"{entity_type}:{cleaned.lower()}"

    def _generate_fake_value(
        self,
        entity_type: str,
        original_value: str,
        context_fake_names: Dict[str, str],
    ) -> str:
        """Create a realistic, format-aware synthetic replacement."""
        if entity_type == "PERSON":
            return self.faker.name()

        if entity_type == "EMAIL_ADDRESS":
            # Derive a natural email from the synthetic persona when available.
            if context_fake_names:
                fake_person = next(iter(context_fake_names.values()))
                slug = re.sub(r"[^a-z0-9]+", ".", fake_person.lower()).strip(".")
                if slug:
                    return f"{slug}@example.org"
            return self.faker.safe_email()

        if entity_type == "PHONE_NUMBER":
            stripped = original_value.strip()
            if stripped.startswith("+91"):
                first = self._rng.choice(["6", "7", "8", "9"])
                part1 = f"{first}{self._rng.randint(1000, 9999)}"
                part2 = f"{self._rng.randint(10000, 99999)}"
                return f"+91 {part1} {part2}"
            if re.fullmatch(r"[6-9]\d{4}[\s-]?\d{5}", stripped):
                first = self._rng.choice(["6", "7", "8", "9"])
                part1 = f"{first}{self._rng.randint(1000, 9999)}"
                part2 = f"{self._rng.randint(10000, 99999)}"
                return f"{part1} {part2}"
            return f"+1-555-{self._rng.randint(200, 899)}-{self._rng.randint(1000, 9999)}"

        if entity_type == "LOCATION":
            return self.faker.city()

        if entity_type == "ORGANIZATION":
            return self.faker.company()

        if entity_type == "IP_ADDRESS":
            # Always use RFC 5737 / RFC 1918 private synthetic IPv4 address.
            return f"10.{self._rng.randint(10, 250)}.{self._rng.randint(1, 250)}.{self._rng.randint(1, 254)}"

        # For credentials and government/financial IDs, generate clearly
        # synthetic format-preserving placeholders so no valid secret/ID is created.
        if entity_type == "API_KEY":
            suffix = secrets.token_hex(3).upper()
            return f"DEMO_KEY_AVATAR_{suffix}"

        if entity_type == "AADHAAR_NUMBER":
            # Leading digit 0/1 intentionally avoids valid Aadhaar ranges while
            # preserving the 4-4-4 numeric rhythm for semantic similarity.
            return f"0000 {self._rng.randint(1000, 9999)} {self._rng.randint(1000, 9999)}"

        if entity_type == "PAN_NUMBER":
            letters_a = "".join(self._rng.choices("XYZQW", k=3))
            last = self._rng.choice("VWXYZ")
            return f"AVT{letters_a[0:2]}{self._rng.randint(1000, 9999)}{last}"

        if entity_type == "CREDIT_CARD":
            return f"XXXX-XXXX-XXXX-{self._rng.randint(1000, 9999)}"

        if entity_type == "US_SSN":
            return f"000-00-{self._rng.randint(1000, 9999)}"

        if entity_type == "DATE_TIME":
            return str(self.faker.date_this_decade())

        if entity_type == "URL":
            return f"https://example.org/resource-{self._rng.randint(10, 99)}"

        return f"AVATAR_{entity_type}_{self._rng.randint(100, 999)}"

    def _get_or_create_fake(
        self,
        conversation_id: str,
        entity: DetectedEntity,
        context_fake_names: Dict[str, str],
    ) -> tuple[str, bool]:
        normalized = self._normalize_original(entity.entity_type, entity.text)
        existing = self.repository.get_mapping_by_original(
            conversation_id, entity.entity_type, normalized
        )
        if existing is not None:
            if entity.entity_type == "PERSON":
                context_fake_names[normalized] = existing
            return existing, True

        # Ensure synthetic value does not collide with another entity in the same
        # conversation or equal the original sensitive text.
        fake_value = ""
        for _ in range(15):
            candidate = self._generate_fake_value(
                entity.entity_type, entity.text, context_fake_names
            )
            if candidate.strip().lower() == entity.text.strip().lower():
                continue
            if not self.repository.fake_value_exists(
                conversation_id, entity.entity_type, candidate
            ):
                fake_value = candidate
                break

        if not fake_value:
            fake_value = f"AVATAR_{entity.entity_type}_{secrets.token_hex(2).upper()}"

        self.repository.save_mapping(
            conversation_id=conversation_id,
            entity_type=entity.entity_type,
            original_value=entity.text,
            normalized_original=normalized,
            fake_value=fake_value,
            sensitivity_level=entity.sensitivity.value,
        )
        if entity.entity_type == "PERSON":
            context_fake_names[normalized] = fake_value
        return fake_value, False

    def _find_remembered_entities(
        self,
        conversation_id: str,
        text: str,
        covered_spans: List[tuple[int, int]],
    ) -> List[tuple[int, int, str, str, str]]:
        """Find previously mapped entities that NLP may have missed in a follow-up turn.

        Returns list of ``(start, end, original_value, fake_value, entity_type)``.
        """
        mappings = self.repository.get_conversation_mappings(conversation_id)
        if not mappings or not text:
            return []

        found: List[tuple[int, int, str, str, str]] = []
        # Match longest original strings first to avoid partial hits.
        for fake_value, original_value, entity_type in sorted(
            mappings, key=lambda item: len(item[1]), reverse=True
        ):
            orig = original_value.strip()
            if len(orig) < 3:
                continue
            if orig.isalpha():
                pattern = re.compile(rf"\b{re.escape(orig)}\b", re.IGNORECASE)
            else:
                pattern = re.compile(re.escape(orig), re.IGNORECASE)

            for match in pattern.finditer(text):
                m_start, m_end = match.start(), match.end()
                if any(not (m_end <= cs or m_start >= ce) for cs, ce in covered_spans):
                    continue
                found.append((m_start, m_end, match.group(0), fake_value, entity_type))
                covered_spans.append((m_start, m_end))
        return found

    def transform(
        self, gate_result: PrivacyGateResult, conversation_id: str
    ) -> VirtualAvatarResult:
        """Transform detected sensitive entities into consistent synthetic avatars."""
        self.repository.ensure_conversation(conversation_id)
        text = gate_result.original_text

        # Pre-pass: resolve PERSON entities first so emails can share the same
        # realistic synthetic persona when generated in the same prompt.
        context_fake_names: Dict[str, str] = {}
        resolved_items: List[tuple[int, int, str, str, str, str, bool]] = []
        covered_spans: List[tuple[int, int]] = []

        ordered_for_generation = sorted(
            gate_result.entities,
            key=lambda ent: (0 if ent.entity_type == "PERSON" else 1, ent.start),
        )
        for entity in ordered_for_generation:
            fake_value, reused = self._get_or_create_fake(
                conversation_id, entity, context_fake_names
            )
            resolved_items.append(
                (
                    entity.start,
                    entity.end,
                    entity.text,
                    fake_value,
                    entity.entity_type,
                    entity.sensitivity.value,
                    reused,
                )
            )
            covered_spans.append((entity.start, entity.end))

        # Conversation-memory consistency pass: also replace any entity already
        # protected in an earlier turn of this conversation even if spaCy missed
        # it in the current sentence structure.
        from app.privacy_gate.classifier import classify_entity

        for m_start, m_end, orig_text, fake_value, entity_type in self._find_remembered_entities(
            conversation_id, text, covered_spans
        ):
            resolved_items.append(
                (
                    m_start,
                    m_end,
                    orig_text,
                    fake_value,
                    entity_type,
                    classify_entity(entity_type).value,
                    True,
                )
            )

        if not resolved_items:
            return VirtualAvatarResult(
                conversation_id=conversation_id,
                original_text=text,
                protected_text=text,
                replacements=[],
            )

        # Build protected text from right to left so character offsets remain valid.
        protected_text = text
        for start, end, _orig, fake_value, _etype, _sens, _reused in sorted(
            resolved_items, key=lambda item: item[0], reverse=True
        ):
            protected_text = protected_text[:start] + fake_value + protected_text[end:]

        # Present replacements in left-to-right prompt order.
        replacements: List[AvatarReplacement] = [
            AvatarReplacement(
                entity_type=entity_type,
                original_value=orig_val,
                fake_value=fake_value,
                sensitivity=sensitivity,
                reused=reused,
                start=start,
                end=end,
            )
            for start, end, orig_val, fake_value, entity_type, sensitivity, reused in sorted(
                resolved_items, key=lambda item: item[0]
            )
        ]
        return VirtualAvatarResult(
            conversation_id=conversation_id,
            original_text=text,
            protected_text=protected_text,
            replacements=replacements,
        )

    def rehydrate(self, conversation_id: str, text: str) -> str:
        """Restore original values locally inside a response from an LLM agent."""
        if not text:
            return text
        mappings = self.repository.get_conversation_mappings(conversation_id)
        if not mappings:
            return text

        restored = text
        # Replace longest fake tokens first to prevent partial-substring collisions.
        for fake_value, original_value, _ in sorted(
            mappings, key=lambda item: len(item[0]), reverse=True
        ):
            pattern = re.compile(re.escape(fake_value), re.IGNORECASE)
            restored = pattern.sub(lambda _match, orig=original_value: orig, restored)
        return restored
