"""Flask web application factory and API routes for Privatar."""

import re
import secrets
from typing import Optional
import uuid

from flask import Flask, jsonify, render_template, request

from app.config import settings
from app.pipeline import PrivatarPipeline

MAX_PROMPT_LENGTH = 8000
CONVERSATION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")


def create_app(pipeline: Optional[PrivatarPipeline] = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["SECRET_KEY"] = settings.flask_secret_key or secrets.token_hex(32)
    app.config["JSON_SORT_KEYS"] = False
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB safety limit

    # Store pipeline on app.extensions for clean access in routes & tests.
    active_pipeline = pipeline or PrivatarPipeline()
    app.extensions["privatar_pipeline"] = active_pipeline

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/status")
    def api_status():
        return jsonify(active_pipeline.get_system_status())

    @app.get("/api/conversations")
    def api_list_conversations():
        return jsonify(
            {"conversations": active_pipeline.repository.list_conversations(limit=50)}
        )

    @app.post("/api/conversations")
    def api_create_conversation():
        data = request.get_json(silent=True) or {}
        title = str(data.get("title", "")).strip()
        conv_id = f"conv-{uuid.uuid4().hex[:12]}"
        active_pipeline.repository.ensure_conversation(
            conv_id, title=title or None
        )
        return (
            jsonify(
                {
                    "conversation_id": conv_id,
                    "title": title or f"Session {conv_id[:8]}",
                }
            ),
            201,
        )

    @app.delete("/api/conversations/<conversation_id>")
    def api_delete_conversation(conversation_id: str):
        if not CONVERSATION_ID_RE.fullmatch(conversation_id):
            return jsonify({"error": "Invalid conversation ID format."}), 400
        deleted = active_pipeline.repository.delete_conversation(conversation_id)
        if not deleted:
            return jsonify({"error": "Conversation not found."}), 404
        return jsonify({"deleted": True, "conversation_id": conversation_id})

    @app.get("/api/audit-logs")
    def api_audit_logs():
        limit = request.args.get("limit", default=50, type=int) or 50
        limit = max(1, min(limit, 200))
        return jsonify(
            {"logs": active_pipeline.repository.list_audit_logs(limit=limit)}
        )

    @app.post("/api/analyze")
    def api_analyze():
        if not request.is_json:
            return jsonify({"error": "Request body must be valid JSON."}), 400

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON payload."}), 400

        raw_prompt = data.get("prompt")
        if not isinstance(raw_prompt, str) or not raw_prompt.strip():
            return jsonify({"error": "Please enter a non-empty prompt to analyze."}), 400

        if len(raw_prompt) > MAX_PROMPT_LENGTH:
            return (
                jsonify(
                    {
                        "error": (
                            f"Prompt exceeds maximum allowed length of "
                            f"{MAX_PROMPT_LENGTH} characters."
                        )
                    }
                ),
                400,
            )

        conv_id = data.get("conversation_id")
        if conv_id is not None and conv_id != "":
            if not isinstance(conv_id, str) or not CONVERSATION_ID_RE.fullmatch(conv_id):
                return jsonify({"error": "Invalid conversation_id format."}), 400
        else:
            conv_id = None

        result = active_pipeline.analyze(
            prompt=raw_prompt,
            conversation_id=conv_id,
        )
        return jsonify(result)

    @app.post("/api/send-llm")
    def api_send_llm():
        if not request.is_json:
            return jsonify({"error": "Request body must be valid JSON."}), 400

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON payload."}), 400

        token = data.get("analysis_token")
        user_consent = bool(data.get("user_consent", False))

        if not isinstance(token, str) or not token.strip():
            return jsonify({"error": "Missing analysis_token. Run Analyze Privacy first."}), 400

        outcome = active_pipeline.dispatch_to_llm(
            analysis_token=token.strip(),
            user_consent=user_consent,
        )
        if "error" in outcome:
            return jsonify({"error": outcome["error"]}), outcome["http_status"]
        return jsonify(outcome["result"]), outcome["http_status"]

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return render_template("index.html"), 404

    @app.errorhandler(413)
    def handle_413(_err):
        return jsonify({"error": "Payload too large."}), 413

    @app.errorhandler(500)
    def handle_500(_err):
        return jsonify({"error": "An internal server error occurred."}), 500

    return app
