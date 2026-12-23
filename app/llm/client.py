"""Safe external LLM boundary adapter for Privatar.

Security design:
  - Accepts ONLY the Trust-Anchor-verified ``protected_text`` (never original PII).
  - Refuses to dispatch unless ``trust_decision == "APPROVED"`` AND
    ``user_consent is True``.
  - Honestly reports when no external LLM API key is configured, so the app
    runs cleanly in local privacy-verification mode without fabricating replies.
"""

from dataclasses import dataclass
import json
from typing import Dict, Optional
from urllib import error, request


@dataclass(frozen=True)
class LLMDispatchResult:
    """Outcome of attempting to dispatch a verified protected prompt."""

    sent: bool
    configured: bool
    provider: str
    status: str
    message: str
    response_text: Optional[str] = None
    outbound_payload_preview: Optional[Dict[str, object]] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "sent": self.sent,
            "configured": self.configured,
            "provider": self.provider,
            "status": self.status,
            "message": self.message,
            "response_text": self.response_text,
            "outbound_payload_preview": self.outbound_payload_preview,
        }


class SafeLLMClient:
    """Strict gateway that only sends APPROVED, consented, protected prompts."""

    def __init__(
        self,
        provider: str = "mock",
        api_key: str = "",
        model: str = "",
        base_url: str = "https://api.openai.com/v1/chat/completions",
        timeout_seconds: int = 25,
    ) -> None:
        self.provider = (provider or "mock").strip().lower()
        self.api_key = (api_key or "").strip()
        self.model = (model or "gpt-4o-mini").strip()
        self.base_url = base_url
        self.timeout_seconds = timeout_seconds

    @property
    def is_configured(self) -> bool:
        """True only when a supported external provider and API key are set."""
        return self.provider in {"openai", "openai_compatible"} and bool(self.api_key)

    def get_status(self) -> Dict[str, object]:
        return {
            "configured": self.is_configured,
            "provider": self.provider,
            "model": self.model if self.is_configured else None,
            "mode": "external-llm" if self.is_configured else "local-privacy-only",
        }

    def send_protected_prompt(
        self,
        protected_text: str,
        trust_decision: str,
        user_consent: bool,
    ) -> LLMDispatchResult:
        """Attempt to send ONLY ``protected_text`` to an external LLM service."""
        if trust_decision != "APPROVED":
            return LLMDispatchResult(
                sent=False,
                configured=self.is_configured,
                provider=self.provider,
                status="BLOCKED_BY_TRUST_ANCHOR",
                message=(
                    "External submission prevented because Trust Anchor validation "
                    "did not approve this prompt."
                ),
            )

        if not user_consent:
            return LLMDispatchResult(
                sent=False,
                configured=self.is_configured,
                provider=self.provider,
                status="CONSENT_REQUIRED",
                message=(
                    "Explicit user consent is required before sending the protected "
                    "prompt to an external LLM."
                ),
            )

        payload_preview: Dict[str, object] = {
            "model": self.model if self.is_configured else "(unconfigured)",
            "messages": [{"role": "user", "content": protected_text}],
            "contains_original_pii": False,
        }

        if not self.is_configured:
            return LLMDispatchResult(
                sent=False,
                configured=False,
                provider=self.provider,
                status="LOCAL_MODE_ONLY",
                message=(
                    "No external LLM API key is configured. Privatar completed full "
                    "local Privacy Gate, Virtual Avatar, and Trust Anchor verification "
                    "without sending any data externally."
                ),
                outbound_payload_preview=payload_preview,
            )

        body = json.dumps(
            {
                "model": self.model,
                "messages": [{"role": "user", "content": protected_text}],
            }
        ).encode("utf-8")

        req = request.Request(
            self.base_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                reply = data["choices"][0]["message"]["content"]
                return LLMDispatchResult(
                    sent=True,
                    configured=True,
                    provider=self.provider,
                    status="SENT",
                    message="Protected prompt processed by external LLM.",
                    response_text=reply,
                    outbound_payload_preview=payload_preview,
                )
        except (error.URLError, error.HTTPError, KeyError, IndexError, ValueError) as exc:
            return LLMDispatchResult(
                sent=False,
                configured=True,
                provider=self.provider,
                status="EXTERNAL_ERROR",
                message=f"External LLM request failed safely: {type(exc).__name__}",
                outbound_payload_preview=payload_preview,
            )
