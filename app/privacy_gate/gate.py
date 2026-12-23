"""Main Privacy Gate engine powered by spaCy and Microsoft Presidio.

Responsibilities:
  1. Load spaCy NLP pipeline through Presidio's AnalyzerEngine.
  2. Register custom Privatar pattern recognizers (phone, API key, Aadhaar, PAN).
  3. Analyze user prompts and resolve overlapping entity spans cleanly.
  4. Classify every entity by sensitivity tier and compute overall risk score.
"""

from typing import Dict, List, Optional, Sequence

from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .classifier import classify_entity, compute_risk_score, get_highest_sensitivity
from .filters import is_false_positive
from .models import DetectedEntity, PrivacyGateResult
from .recognizers import build_custom_recognizers

# Default entities scanned by the Privacy Gate.
DEFAULT_ENTITIES: List[str] = [
    "PERSON",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "LOCATION",
    "CREDIT_CARD",
    "US_SSN",
    "IP_ADDRESS",
    "API_KEY",
    "AADHAAR_NUMBER",
    "PAN_NUMBER",
]

# When two recognizers overlap the exact same text (e.g., an Aadhaar number
# matched both as AADHAAR_NUMBER and PHONE_NUMBER), prefer higher priority.
ENTITY_PRIORITY: Dict[str, int] = {
    "API_KEY": 100,
    "CREDIT_CARD": 95,
    "AADHAAR_NUMBER": 90,
    "PAN_NUMBER": 90,
    "US_SSN": 90,
    "EMAIL_ADDRESS": 85,
    "PHONE_NUMBER": 80,
    "IP_ADDRESS": 75,
    "PERSON": 70,
    "LOCATION": 65,
}


class PrivacyGate:
    """Detects and classifies sensitive information inside user prompts."""

    def __init__(
        self,
        spacy_model: str = "en_core_web_sm",
        score_threshold: float = 0.4,
        entities: Optional[Sequence[str]] = None,
        language: str = "en",
    ) -> None:
        self.spacy_model = spacy_model
        self.score_threshold = score_threshold
        self.entities = list(entities) if entities is not None else list(DEFAULT_ENTITIES)
        self.language = language
        self.analyzer = self._build_analyzer()

    def _build_analyzer(self) -> AnalyzerEngine:
        """Create a Presidio AnalyzerEngine backed by spaCy + custom recognizers."""
        nlp_configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": self.language, "model_name": self.spacy_model}],
        }
        nlp_engine = NlpEngineProvider(nlp_configuration=nlp_configuration).create_engine()

        analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=[self.language],
        )

        # Register custom recognizers for higher recall on real-world inputs.
        for recognizer in build_custom_recognizers():
            analyzer.registry.add_recognizer(recognizer)

        return analyzer

    @staticmethod
    def _spans_overlap(first: RecognizerResult, second: RecognizerResult) -> bool:
        """Return True if two character spans overlap."""
        return not (first.end <= second.start or second.end <= first.start)

    def _resolve_overlaps(
        self, results: Sequence[RecognizerResult]
    ) -> List[RecognizerResult]:
        """Keep the best non-overlapping spans sorted from left to right.

        Ranking criteria (highest wins):
          1. Sensitivity/entity priority (e.g., API_KEY beats generic patterns)
          2. Confidence score from Presidio
          3. Longer span length (avoids cutting off full phone numbers or names)
        """
        ranked = sorted(
            results,
            key=lambda r: (
                ENTITY_PRIORITY.get(r.entity_type, 50),
                r.score,
                r.end - r.start,
            ),
            reverse=True,
        )

        selected: List[RecognizerResult] = []
        for candidate in ranked:
            if any(self._spans_overlap(candidate, kept) for kept in selected):
                continue
            selected.append(candidate)

        return sorted(selected, key=lambda r: r.start)

    def analyze(self, text: str) -> PrivacyGateResult:
        """Scan ``text`` for sensitive entities and return a structured result."""
        if not text or not text.strip():
            return PrivacyGateResult(original_text=text or "")

        raw_results = self.analyzer.analyze(
            text=text,
            entities=self.entities,
            language=self.language,
            score_threshold=self.score_threshold,
        )

        resolved_results = self._resolve_overlaps(raw_results)

        detected_entities: List[DetectedEntity] = []
        for item in resolved_results:
            matched_text = text[item.start : item.end]
            if is_false_positive(
                item.entity_type,
                matched_text,
                text,
                item.start,
                item.end,
            ):
                continue

            recognizer_name = "unknown"
            if item.recognition_metadata:
                recognizer_name = str(
                    item.recognition_metadata.get("recognizer_name", "unknown")
                )

            detected_entities.append(
                DetectedEntity(
                    entity_type=item.entity_type,
                    text=matched_text,
                    start=item.start,
                    end=item.end,
                    score=float(item.score),
                    sensitivity=classify_entity(item.entity_type),
                    recognizer_name=recognizer_name,
                )
            )

        return PrivacyGateResult(
            original_text=text,
            entities=detected_entities,
            highest_sensitivity=get_highest_sensitivity(detected_entities),
            risk_score=compute_risk_score(detected_entities),
        )
