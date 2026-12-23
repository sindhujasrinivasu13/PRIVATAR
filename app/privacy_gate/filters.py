"""Context-aware false-positive filters for the Privacy Gate module.

Small NER models such as ``en_core_web_sm`` occasionally misclassify technical
terms (for example, the programming language ``Python``) as ``LOCATION`` or
``PERSON``. These filters suppress clear technical false positives while never
suppressing high-precision secret/contact recognizers (API keys, emails, phones,
Aadhaar, PAN, credit cards, SSNs, or IP addresses).
"""

import re
from typing import FrozenSet

# Only NLP-guessed entity types are eligible for false-positive filtering.
FILTERABLE_ENTITY_TYPES: FrozenSet[str] = frozenset(
    {"LOCATION", "PERSON", "ORGANIZATION"}
)

# Unambiguous programming / software engineering terms that should not be
# treated as locations, people, or organizations in normal technical prompts.
UNAMBIGUOUS_TECH_TERMS: FrozenSet[str] = frozenset(
    {
        "python",
        "python3",
        "python2",
        "javascript",
        "typescript",
        "html",
        "html5",
        "css",
        "css3",
        "sql",
        "mysql",
        "postgresql",
        "postgres",
        "sqlite",
        "mongodb",
        "redis",
        "flask",
        "django",
        "fastapi",
        "pytorch",
        "tensorflow",
        "keras",
        "scikit-learn",
        "sklearn",
        "numpy",
        "pandas",
        "matplotlib",
        "spacy",
        "presidio",
        "faker",
        "pytest",
        "jupyter",
        "vscode",
        "docker",
        "kubernetes",
        "linux",
        "ubuntu",
        "debian",
        "windows",
        "macos",
        "bash",
        "powershell",
        "git",
        "github",
        "gitlab",
        "json",
        "yaml",
        "xml",
        "csv",
        "rest",
        "restful",
        "graphql",
        "http",
        "https",
        "tcp",
        "udp",
        "ssl",
        "tls",
        "ssh",
        "dns",
        "api",
        "apis",
        "sdk",
        "cli",
        "ide",
        "orm",
        "jwt",
        "oauth",
        "nextjs",
        "nodejs",
        "node.js",
        "react",
        "reactjs",
        "angular",
        "vue",
        "vuejs",
        "svelte",
        "express",
        "spring boot",
        "tailwind",
        "bootstrap",
        "latex",
        "markdown",
        "regex",
        "numpy_ops",
        "c++",
        "c#",
        "golang",
        "nlp",
        "llm",
        "llms",
        "rag",
        "bert",
        "gpt",
        "oop",
        "dsa",
    }
)

# Terms that can legitimately be a place/person name OR a tech term.
# Suppressed ONLY when surrounded by programming/computing context words.
CONTEXT_DEPENDENT_TECH_TERMS: FrozenSet[str] = frozenset(
    {
        "java",
        "ruby",
        "swift",
        "rust",
        "go",
        "scala",
        "perl",
        "php",
        "kotlin",
        "dart",
        "julia",
        "r",
        "c",
        "excel",
        "word",
        "spring",
        "spark",
        "hive",
        "airflow",
        "hadoop",
        "jenkins",
        "ansible",
        "terraform",
        "postman",
        "chrome",
        "edge",
        "safari",
        "oracle",
        "azure",
        "aws",
        "gcp",
    }
)

# Strong cues immediately preceding a real personal name or location.
PERSONAL_IDENTITY_CUES = re.compile(
    r"\b(?:my\s+name\s+is|i\s+am|call\s+me|named|meet|live\s+in|lives\s+in|"
    r"living\s+in|moved\s+to|born\s+in|located\s+in|visiting|travel\s+to|"
    r"travelling\s+to|trip\s+to|flight\s+to)\s+$",
    re.IGNORECASE,
)

# Words indicating software / programming context within the prompt.
TECH_CONTEXT_PATTERN = re.compile(
    r"\b(?:code|coding|program|programming|script|language|developer|engineer|"
    r"framework|library|package|module|function|method|class|object|decorator|"
    r"variable|loop|list|dict|tuple|array|algorithm|binary\s+search|sort|"
    r"complexity|debug|error|exception|bug|compile|compiler|runtime|install|"
    r"pip|venv|server|backend|frontend|fullstack|database|query|schema|api|"
    r"rest|endpoint|flask|django|fastapi|docker|linux|git|github|app|web|"
    r"tutorial|learn|learning|example|syntax|version|machine\s+learning|"
    r"deep\s+learning|neural|model|nlp|ai|data\s+science|project|projects|"
    r"build|building|write|writing|implement|optimize|refactor)\b",
    re.IGNORECASE,
)


def is_false_positive(
    entity_type: str,
    span_text: str,
    full_text: str,
    start: int,
    end: int,
) -> bool:
    """Return True when a detected NLP span is a likely technical false positive."""
    if entity_type not in FILTERABLE_ENTITY_TYPES:
        return False

    normalized = span_text.strip().lower().strip(".,;:!?()[]{}\"'")
    if not normalized:
        return True

    # Never suppress if preceded by an explicit personal-name/location cue.
    prefix_window = full_text[max(0, start - 32) : start]
    if PERSONAL_IDENTITY_CUES.search(prefix_window):
        return False

    if normalized in UNAMBIGUOUS_TECH_TERMS:
        return True

    if normalized in CONTEXT_DEPENDENT_TECH_TERMS:
        context_window = full_text[max(0, start - 80) : min(len(full_text), end + 80)]
        if TECH_CONTEXT_PATTERN.search(context_window):
            return True

    return False
