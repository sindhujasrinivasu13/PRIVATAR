"""Data models for the Virtual Avatar module."""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class AvatarReplacement:
    """One entity transformation produced by the Virtual Avatar."""

    entity_type: str
    original_value: str
    fake_value: str
    sensitivity: str
    reused: bool
    start: int
    end: int

    def to_dict(self, include_original: bool = False) -> Dict[str, object]:
        """Serialize replacement metadata.

        Original sensitive values are excluded by default so external payloads
        and logs never expose user PII.
        """
        data: Dict[str, object] = {
            "entity_type": self.entity_type,
            "fake_value": self.fake_value,
            "sensitivity": self.sensitivity,
            "reused": self.reused,
            "consistency_status": "REUSED" if self.reused else "NEW",
            "start": self.start,
            "end": self.end,
        }
        if include_original:
            data["original_value"] = self.original_value
        return data


@dataclass
class VirtualAvatarResult:
    """Structured result returned by ``VirtualAvatar.transform()``."""

    conversation_id: str
    original_text: str
    protected_text: str
    replacements: List[AvatarReplacement] = field(default_factory=list)

    @property
    def new_count(self) -> int:
        return sum(1 for item in self.replacements if not item.reused)

    @property
    def reused_count(self) -> int:
        return sum(1 for item in self.replacements if item.reused)

    @property
    def approved_fake_values(self) -> List[str]:
        """Synthetic strings introduced by Virtual Avatar (used by Trust Anchor)."""
        return [item.fake_value for item in self.replacements]

    def to_dict(self, include_originals: bool = False) -> Dict[str, object]:
        payload: Dict[str, object] = {
            "conversation_id": self.conversation_id,
            "protected_text": self.protected_text,
            "replacement_count": len(self.replacements),
            "new_count": self.new_count,
            "reused_count": self.reused_count,
            "replacements": [
                item.to_dict(include_original=include_originals)
                for item in self.replacements
            ],
        }
        if include_originals:
            payload["original_text"] = self.original_text
        return payload
