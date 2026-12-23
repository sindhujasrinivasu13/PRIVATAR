"""Interactive CLI demo for Phase 1: Privacy Gate.

Run:
    python demo_privacy_gate.py
"""

from app.config import settings
from app.privacy_gate import PrivacyGate


SAMPLE_PROMPTS = [
    (
        "My name is Priya Sharma and my email is priya.sharma@example.com. "
        "Please book a cab to Bengaluru and call me on +91 98765 43210."
    ),
    (
        "Can you summarize this? John Doe lives in Austin and uses API key "
        "sk-DemoTestKey1234567890abcdef for testing."
    ),
    (
        "Explain how binary search works in Python with time complexity."
    ),
]


def print_result(prompt: str, gate: PrivacyGate) -> None:
    """Analyze one prompt and display a clean, viva-ready summary."""
    result = gate.analyze(prompt)

    print("=" * 72)
    print(f"INPUT PROMPT : {prompt}")
    print(f"SENSITIVE?   : {result.has_sensitive_data}")
    print(
        f"HIGHEST RISK : "
        f"{result.highest_sensitivity.value if result.highest_sensitivity else 'NONE'}"
    )
    print(f"RISK SCORE   : {result.risk_score:.3f} / 1.000")
    print(f"PREVIEW      : {result.to_redacted_preview()}")

    if result.entities:
        print("\nDETECTED ENTITIES:")
        for idx, entity in enumerate(result.entities, start=1):
            print(
                f"  {idx}. [{entity.sensitivity.value:<8}] {entity.entity_type:<15} "
                f"-> {entity.text!r} (score={entity.score:.2f}, "
                f"span={entity.start}:{entity.end}, "
                f"source={entity.recognizer_name})"
            )
    else:
        print("\nDETECTED ENTITIES: None (prompt appears safe)")
    print()


def main() -> None:
    print("Initializing Privatar Privacy Gate (spaCy + Presidio)...")
    gate = PrivacyGate(
        spacy_model=settings.spacy_model,
        score_threshold=settings.privacy_score_threshold,
    )
    print("Ready!\n")

    for prompt in SAMPLE_PROMPTS:
        print_result(prompt, gate)

    print("Try your own prompt (press Enter on a blank line to exit):")
    while True:
        try:
            user_text = input("\nPrompt > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting demo.")
            break
        if not user_text:
            break
        print_result(user_text, gate)


if __name__ == "__main__":
    main()
