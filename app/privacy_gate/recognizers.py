"""Custom Presidio pattern recognizers for Privatar.

Presidio includes strong built-in recognizers powered by spaCy and regexes.
These custom recognizers fill important real-world gaps for final-year project
demos:
  - Indian & international phone numbers (e.g., +91 98765 43210, 9876543210)
  - API keys / access tokens (e.g., sk-..., AIza..., ghp_..., AKIA...)
  - Indian Aadhaar numbers (12 digits, e.g., 2345 6789 0123)
  - Indian PAN numbers (e.g., ABCDE1234F)
"""

from typing import List

from presidio_analyzer import Pattern, PatternRecognizer


def build_phone_recognizer() -> PatternRecognizer:
    """Detect Indian and international phone number formats accurately."""
    patterns = [
        # International format with country code, e.g., +91 98765 43210 or +1-555-234-5678
        Pattern(
            name="international_phone",
            regex=r"(?<!\w)\+\d{1,3}[\s.-]?(?:\(?\d{2,5}\)?[\s.-]?)?\d{3,5}[\s.-]?\d{4,5}(?!\w)",
            score=0.80,
        ),
        # Indian 10-digit mobile number starting with 6-9 (optional space/hyphen split)
        Pattern(
            name="indian_mobile",
            regex=r"(?<!\d)[6-9]\d{4}[\s-]?\d{5}(?!\d)",
            score=0.65,
        ),
        # US/general 10-digit format: (555) 123-4567 or 555-123-4567
        Pattern(
            name="general_ten_digit_phone",
            regex=r"(?<!\w)(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)",
            score=0.70,
        ),
    ]
    return PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        name="PrivatarPhoneRecognizer",
        patterns=patterns,
        context=["phone", "mobile", "call", "contact", "tel", "number", "whatsapp"],
    )


def build_api_key_recognizer() -> PatternRecognizer:
    """Detect common developer API keys and cloud access tokens."""
    patterns = [
        # OpenAI / Anthropic-style keys (sk-...)
        Pattern(
            name="sk_api_key",
            regex=r"\bsk-[A-Za-z0-9_-]{16,}\b",
            score=0.95,
        ),
        # Google API keys (AIza...)
        Pattern(
            name="google_api_key",
            regex=r"\bAIza[0-9A-Za-z\-_]{20,}\b",
            score=0.95,
        ),
        # GitHub personal access tokens (ghp_...)
        Pattern(
            name="github_token",
            regex=r"\bghp_[A-Za-z0-9]{20,}\b",
            score=0.95,
        ),
        # AWS access key IDs (AKIA...)
        Pattern(
            name="aws_access_key",
            regex=r"\bAKIA[0-9A-Z]{16}\b",
            score=0.95,
        ),
    ]
    return PatternRecognizer(
        supported_entity="API_KEY",
        name="PrivatarApiKeyRecognizer",
        patterns=patterns,
        context=["api key", "token", "secret", "bearer", "password", "key"],
    )


def build_aadhaar_recognizer() -> PatternRecognizer:
    """Detect 12-digit Indian Aadhaar number patterns (starting with 2-9)."""
    patterns = [
        Pattern(
            name="aadhaar_grouped",
            regex=r"(?<!\d)[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?!\d)",
            score=0.75,
        ),
        Pattern(
            name="aadhaar_continuous",
            regex=r"(?<!\d)[2-9]\d{11}(?!\d)",
            score=0.45,
        ),
    ]
    return PatternRecognizer(
        supported_entity="AADHAAR_NUMBER",
        name="PrivatarAadhaarRecognizer",
        patterns=patterns,
        context=["aadhaar", "aadhar", "uid", "uidai", "identity"],
    )


def build_pan_recognizer() -> PatternRecognizer:
    """Detect Indian Permanent Account Number (PAN) format: ABCDE1234F."""
    patterns = [
        Pattern(
            name="indian_pan",
            regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            score=0.80,
        ),
    ]
    return PatternRecognizer(
        supported_entity="PAN_NUMBER",
        name="PrivatarPanRecognizer",
        patterns=patterns,
        context=["pan", "permanent account", "tax", "income tax"],
    )


def build_custom_recognizers() -> List[PatternRecognizer]:
    """Return all custom Privatar recognizers ready to register with Presidio."""
    return [
        build_phone_recognizer(),
        build_api_key_recognizer(),
        build_aadhaar_recognizer(),
        build_pan_recognizer(),
    ]
