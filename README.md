# PRIVATAR — A Privacy-Preserving Framework for LLM Agents

> **Your Identity. Your Intelligence. Your Privacy.**

Final-year CSE Major Project implementing a three-layer, local-first privacy firewall between users and external Large Language Models:

```text
USER PROMPT  →  PRIVACY GATE  →  VIRTUAL AVATAR  →  TRUST ANCHOR  →  EXTERNAL LLM
```

---

## Core Modules

1. **Privacy Gate (`app/privacy_gate/`)**
   - Detects names, email addresses, phone numbers, locations, API keys, Aadhaar, PAN, credit cards, SSNs, and IP addresses using **Microsoft Presidio**, **spaCy (`en_core_web_sm`)**, and custom regex recognizers.
   - Applies context-aware false-positive suppression (`filters.py`) so programming terms like `"Python"`, `"Flask"`, and `"Docker"` are not mistakenly flagged as locations or people.
   - Classifies every entity (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and calculates an explainable risk score (`0.000`–`1.000`).

2. **Virtual Avatar (`app/virtual_avatar/` + `app/database/`)**
   - Replaces detected sensitive entities with realistic synthetic identities generated via **Faker** while keeping sentence structure and meaning intact.
   - Maintains 1-to-1 consistency across turns inside the same conversation.
   - Persists mappings locally in **SQLite** encrypted at rest with **Fernet** (`cryptography`) and indexed via **HMAC-SHA256** (zero plaintext PII stored in the database).
   - Supports local rehydration of LLM responses back to original values.

3. **Trust Anchor (`app/trust_anchor/`)**
   - Calculates real **semantic similarity** between original and protected prompts using **Sentence Transformers (`all-MiniLM-L6-v2`)**.
   - Performs dual-layer leakage verification: (a) checks for leaked original sensitive values and digits-only variants, and (b) runs a secondary **Privacy Gate** re-scan for untracked residual PII.
   - Fails closed (`BLOCKED`) if leakage occurs, similarity drops below threshold, or the embedding model is unavailable.
   - Default `MIN_SEMANTIC_SIMILARITY=0.55` is empirically calibrated from real `all-MiniLM-L6-v2` measurements:
     - Clean technical prompt (unchanged): `1.0000`
     - Multi-entity synthetic substitution (4–5 proper nouns/IDs swapped): `0.57–0.73`
     - Unrelated / meaning-destroyed prompt: `0.0028`
   - Enforces explicit user consent before external submission via server-side `analysis_token` authorization.

4. **Web Interface (`app/web.py`, `app/templates/`, `app/static/`)**
   - Modern midnight-navy cybersecurity UI served via **Flask** at `http://127.0.0.1:5000`.
   - Includes **Overview Dashboard**, **Prompt Protection Workspace**, **Live 5-Stage Workflow Tracker**, **Privacy-Safe Audit Log**, and multi-turn session management.

---

## Project Structure

```text
Major Project/
├── app/
│   ├── config.py                     # Env-based configuration
│   ├── pipeline.py                   # Orchestrates all 3 modules + server-side auth tokens
│   ├── web.py                        # Flask routes, validation, and security headers
│   ├── privacy_gate/                 # Module 1: Presidio + spaCy + custom recognizers + filters
│   ├── virtual_avatar/               # Module 2: Faker + consistent replacements + rehydration
│   ├── trust_anchor/                 # Module 3: Sentence Transformers + residual leak scoring
│   ├── database/                     # Encrypted SQLite repository (Fernet + HMAC-SHA256)
│   ├── llm/                          # Safe outbound LLM boundary (local-mode safe by default)
│   ├── templates/index.html          # Single-page responsive frontend
│   └── static/                       # CSS design system & vanilla JS API client
├── tests/
│   ├── test_privacy_gate.py          # Original 11 Privacy Gate tests (preserved)
│   ├── test_privacy_gate_false_positives.py
│   ├── test_virtual_avatar.py
│   ├── test_trust_anchor.py
│   └── test_web_app.py
├── demo_privacy_gate.py              # CLI demo for Module 1
├── run.py                            # Flask server entry point (http://127.0.0.1:5000)
├── requirements.txt
└── .env.example
```

---

## How to Run Locally (WSL2 / Linux Python 3.12)

### 1. Activate your virtual environment

```bash
cd "/mnt/c/Users/sindh/OneDrive/Desktop/Major Project"
source ~/.venvs/privatar/bin/activate
```

### 2. Install dependencies (if not already installed)

```bash
pip install -r requirements.txt
python -m spacy download en_core_web_sm
```

*(Using `uv`: `uv pip install -r requirements.txt`)*

### 3. Run the automated test suite

```bash
python -m pytest -v
```

### 4. Start the PRIVATAR web application

```bash
python run.py
```

Open your browser to:

**http://127.0.0.1:5000**

---

## Optional: External LLM Configuration

By default, Privatar runs in **local privacy-verification mode** (`LLM_PROVIDER=mock`) with **no external API calls**.

To connect an OpenAI-compatible LLM provider, copy `.env.example` to `.env` and set:

```env
LLM_PROVIDER=openai_compatible
LLM_API_KEY=your-api-key
LLM_MODEL=gpt-4o-mini
LLM_BASE_URL=https://api.openai.com/v1/chat/completions
```

Only Trust-Anchor-**APPROVED**, explicitly **user-consented**, **protected** prompts are ever transmitted.
