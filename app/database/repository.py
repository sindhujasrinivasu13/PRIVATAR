"""Encrypted SQLite repository for Privatar.

Security guarantees:
  - Original sensitive values and synthetic replacements are encrypted at rest
    using Fernet (AES-128-CBC + HMAC-SHA256 authenticated encryption).
  - Lookups for conversation consistency use HMAC-SHA256 digests keyed with a
    server secret, so plaintext PII is never indexed or stored in SQLite.
  - Audit logs store only anonymized metrics and verification outcomes.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Tuple

from cryptography.fernet import Fernet


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class EncryptedRepository:
    """Thread-safe SQLite storage with Fernet encryption for identity mappings."""

    def __init__(
        self,
        db_path: str = "data/privatar.db",
        encryption_key: str = "",
        hmac_secret: str = "",
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        resolved_fernet_key, resolved_hmac_secret = self._load_or_create_keys(
            encryption_key, hmac_secret
        )
        self._fernet = Fernet(resolved_fernet_key.encode("utf-8"))
        self._hmac_secret = resolved_hmac_secret.encode("utf-8")

        self._init_schema()

    def _load_or_create_keys(
        self, env_encryption_key: str, env_hmac_secret: str
    ) -> Tuple[str, str]:
        """Load keys from environment variables or a gitignored local key file."""
        if env_encryption_key and env_hmac_secret:
            return env_encryption_key, env_hmac_secret

        key_file = self.db_path.parent / ".privatar_keys.json"
        stored: Dict[str, str] = {}
        if key_file.exists():
            try:
                stored = json.loads(key_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                stored = {}

        fernet_key = env_encryption_key or stored.get("fernet_key", "")
        hmac_secret = env_hmac_secret or stored.get("hmac_secret", "")

        changed = False
        if not fernet_key:
            fernet_key = Fernet.generate_key().decode("utf-8")
            changed = True
        if not hmac_secret:
            hmac_secret = secrets.token_hex(32)
            changed = True

        if changed:
            payload = {"fernet_key": fernet_key, "hmac_secret": hmac_secret}
            key_file.write_text(json.dumps(payload), encoding="utf-8")
            try:
                os.chmod(key_file, 0o600)
            except OSError:
                # Windows / mounted NTFS may ignore POSIX chmod cleanly.
                pass

        return fernet_key, hmac_secret

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS entity_mappings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    entity_type TEXT NOT NULL,
                    original_hmac TEXT NOT NULL,
                    fake_hmac TEXT NOT NULL,
                    original_encrypted BLOB NOT NULL,
                    fake_encrypted BLOB NOT NULL,
                    sensitivity_level TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (conversation_id, entity_type, original_hmac),
                    FOREIGN KEY (conversation_id) REFERENCES conversations(id)
                        ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    entity_count INTEGER NOT NULL,
                    new_replacements INTEGER NOT NULL DEFAULT 0,
                    reused_replacements INTEGER NOT NULL DEFAULT 0,
                    highest_sensitivity TEXT,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    semantic_similarity REAL,
                    leakage_score REAL NOT NULL DEFAULT 0.0,
                    gate_decision TEXT NOT NULL,
                    sent_to_llm INTEGER NOT NULL DEFAULT 0,
                    processing_ms INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (conversation_id) REFERENCES conversations(id)
                        ON DELETE CASCADE
                );
                """
            )

    def compute_hmac(self, value: str) -> str:
        """Compute deterministic HMAC-SHA256 hex digest for secure lookups."""
        return hmac.new(
            self._hmac_secret, value.encode("utf-8"), hashlib.sha256
        ).hexdigest()

    def encrypt(self, value: str) -> bytes:
        return self._fernet.encrypt(value.encode("utf-8"))

    def decrypt(self, token: bytes) -> str:
        return self._fernet.decrypt(token).decode("utf-8")

    # ------------------------------------------------------------------
    # Conversation management
    # ------------------------------------------------------------------

    def ensure_conversation(
        self, conversation_id: str, title: Optional[str] = None
    ) -> None:
        safe_title = (title or f"Session {conversation_id[:8]}").strip()[:80]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO conversations (id, title, created_at)
                VALUES (?, ?, ?)
                """,
                (conversation_id, safe_title, _utc_now_iso()),
            )

    def list_conversations(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    c.id,
                    c.title,
                    c.created_at,
                    (SELECT COUNT(*) FROM entity_mappings m WHERE m.conversation_id = c.id) AS mapping_count,
                    (SELECT COUNT(*) FROM audit_logs a WHERE a.conversation_id = c.id) AS audit_count
                FROM conversations c
                ORDER BY c.created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def delete_conversation(self, conversation_id: str) -> bool:
        """Delete a conversation and cascade-erase all its encrypted mappings."""
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM conversations WHERE id = ?", (conversation_id,)
            )
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Encrypted entity mappings
    # ------------------------------------------------------------------

    def get_mapping_by_original(
        self, conversation_id: str, entity_type: str, normalized_original: str
    ) -> Optional[str]:
        """Return decrypted synthetic replacement if mapped in this conversation."""
        orig_hmac = self.compute_hmac(normalized_original)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT fake_encrypted
                FROM entity_mappings
                WHERE conversation_id = ? AND entity_type = ? AND original_hmac = ?
                """,
                (conversation_id, entity_type, orig_hmac),
            ).fetchone()
        if row is None:
            return None
        return self.decrypt(row["fake_encrypted"])

    def fake_value_exists(
        self, conversation_id: str, entity_type: str, fake_value: str
    ) -> bool:
        fake_hmac = self.compute_hmac(fake_value.strip().lower())
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT 1 FROM entity_mappings
                WHERE conversation_id = ? AND entity_type = ? AND fake_hmac = ?
                """,
                (conversation_id, entity_type, fake_hmac),
            ).fetchone()
        return row is not None

    def save_mapping(
        self,
        conversation_id: str,
        entity_type: str,
        original_value: str,
        normalized_original: str,
        fake_value: str,
        sensitivity_level: str,
    ) -> None:
        self.ensure_conversation(conversation_id)
        orig_hmac = self.compute_hmac(normalized_original)
        fake_hmac = self.compute_hmac(fake_value.strip().lower())
        orig_enc = self.encrypt(original_value)
        fake_enc = self.encrypt(fake_value)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO entity_mappings (
                    conversation_id, entity_type, original_hmac, fake_hmac,
                    original_encrypted, fake_encrypted, sensitivity_level, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    conversation_id,
                    entity_type,
                    orig_hmac,
                    fake_hmac,
                    orig_enc,
                    fake_enc,
                    sensitivity_level,
                    _utc_now_iso(),
                ),
            )

    def get_conversation_mappings(
        self, conversation_id: str
    ) -> List[Tuple[str, str, str]]:
        """Return decrypted ``(fake_value, original_value, entity_type)`` tuples."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT fake_encrypted, original_encrypted, entity_type
                FROM entity_mappings
                WHERE conversation_id = ?
                """,
                (conversation_id,),
            ).fetchall()
        return [
            (
                self.decrypt(row["fake_encrypted"]),
                self.decrypt(row["original_encrypted"]),
                row["entity_type"],
            )
            for row in rows
        ]

    # ------------------------------------------------------------------
    # Privacy-safe audit logs & live stats
    # ------------------------------------------------------------------

    def record_audit_log(
        self,
        conversation_id: str,
        entity_count: int,
        new_replacements: int,
        reused_replacements: int,
        highest_sensitivity: Optional[str],
        risk_score: float,
        semantic_similarity: Optional[float],
        leakage_score: float,
        gate_decision: str,
        sent_to_llm: bool = False,
        processing_ms: int = 0,
    ) -> int:
        self.ensure_conversation(conversation_id)
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    conversation_id, entity_count, new_replacements,
                    reused_replacements, highest_sensitivity, risk_score,
                    semantic_similarity, leakage_score, gate_decision,
                    sent_to_llm, processing_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    conversation_id,
                    entity_count,
                    new_replacements,
                    reused_replacements,
                    highest_sensitivity,
                    round(risk_score, 3),
                    round(semantic_similarity, 4)
                    if semantic_similarity is not None
                    else None,
                    round(leakage_score, 3),
                    gate_decision,
                    1 if sent_to_llm else 0,
                    processing_ms,
                    _utc_now_iso(),
                ),
            )
            return int(cursor.lastrowid)

    def mark_audit_sent_to_llm(self, audit_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE audit_logs SET sent_to_llm = 1 WHERE id = ?", (audit_id,)
            )

    def list_audit_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    id, conversation_id, entity_count, new_replacements,
                    reused_replacements, highest_sensitivity, risk_score,
                    semantic_similarity, leakage_score, gate_decision,
                    sent_to_llm, processing_ms, created_at
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["sent_to_llm"] = bool(item["sent_to_llm"])
            results.append(item)
        return results

    def get_stats(self) -> Dict[str, Any]:
        with self._connect() as conn:
            conversations = conn.execute(
                "SELECT COUNT(*) FROM conversations"
            ).fetchone()[0]
            mappings = conn.execute(
                "SELECT COUNT(*) FROM entity_mappings"
            ).fetchone()[0]
            audits = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            approved = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE gate_decision = 'APPROVED'"
            ).fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE gate_decision = 'BLOCKED'"
            ).fetchone()[0]
            entities_protected = conn.execute(
                "SELECT COALESCE(SUM(entity_count), 0) FROM audit_logs"
            ).fetchone()[0]

        return {
            "database_path": str(self.db_path),
            "conversations": int(conversations),
            "encrypted_mappings": int(mappings),
            "total_analyses": int(audits),
            "approved_count": int(approved),
            "blocked_count": int(blocked),
            "total_entities_protected": int(entities_protected),
        }
