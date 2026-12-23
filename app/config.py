"""Centralized configuration loader for Privatar.

All sensitive settings (API keys, encryption keys, HMAC secrets) are loaded
from environment variables via an optional `.env` file. Nothing secret is
hardcoded in source files.
"""

from dataclasses import dataclass
import os

from dotenv import load_dotenv

# Load variables from .env if present (does not override existing env vars).
load_dotenv()


@dataclass(frozen=True)
class Settings:
    """Application settings with safe defaults for local development."""

    # Privacy Gate (Phase 1)
    spacy_model: str = os.getenv("SPACY_MODEL", "en_core_web_sm")
    privacy_score_threshold: float = float(
        os.getenv("PRIVACY_SCORE_THRESHOLD", "0.4")
    )

    # Virtual Avatar & SQLite (Phase 2)
    database_path: str = os.getenv("DATABASE_PATH", "data/privatar.db")
    avatar_encryption_key: str = os.getenv("AVATAR_ENCRYPTION_KEY", "")
    avatar_hmac_secret: str = os.getenv("AVATAR_HMAC_SECRET", "")

    # Trust Anchor (Module 3)
    # Empirically calibrated on all-MiniLM-L6-v2 (entity-substituted prompts
    # score ~0.57–0.74; unrelated prompts score ~0.00–0.20).
    embedding_model: str = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")
    min_semantic_similarity: float = float(
        os.getenv("MIN_SEMANTIC_SIMILARITY", "0.55")
    )
    max_leakage_score: float = float(os.getenv("MAX_LEAKAGE_SCORE", "0.0"))

    # LLM Connector (Phase 4)
    llm_provider: str = os.getenv("LLM_PROVIDER", "mock")
    llm_api_key: str = os.getenv("LLM_API_KEY", "")
    llm_model: str = os.getenv("LLM_MODEL", "")
    llm_base_url: str = os.getenv(
        "LLM_BASE_URL", "https://api.openai.com/v1/chat/completions"
    )
    flask_secret_key: str = os.getenv("SECRET_KEY", "")


settings = Settings()
