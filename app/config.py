"""Central config. Loads .env, exposes keys and constants. Never print secrets."""
from __future__ import annotations

import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except ModuleNotFoundError:
    # python-dotenv not installed yet; fall back to the real environment.
    pass

# --- Secrets (read from environment / .env) ---
MONGODB_URI = os.environ.get("MONGODB_URI", "")
MONGODB_DB = os.environ.get("MONGODB_DB", "cve_triage")
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
VOYAGE_API_KEY = os.environ.get("VOYAGE_API_KEY", "")
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")

# --- Collections ---
DOCS_COLLECTION = "docs"
SYNC_STATE_COLLECTION = "sync_state"

# --- Search indexes (free tier allows 3 total; we use 2) ---
VECTOR_INDEX = "vector_index"
TEXT_INDEX = "text_index"

# --- Embedding ---
EMBED_MODEL = "voyage-4"
EMBED_DIMENSIONS = 1024
EMBED_TEXT_VERSION = 1  # bump when an embed_text template changes -> re-embeds everything
EMBED_BATCH_SIZE = 128

# --- Rerank ---
RERANK_MODEL = "rerank-2.5"
RERANK_CANDIDATES = 40
RERANK_TOP_K = 5
# Below this rerank relevance score, answer "no matching CVE found" instead of guessing.
RERANK_NO_MATCH_THRESHOLD = 0.3

# --- LLM ---
LLM_MODEL = "claude-haiku-5-5"

# --- NVD ---
NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_MAX_WINDOW_DAYS = 120
NVD_PAGE_SIZE = 2000
NVD_MIN_INTERVAL_SEC = 0.6  # with an API key


def require(name: str) -> str:
    """Return a required secret or raise a clear error (without revealing the value)."""
    value = getattr_from_env(name)
    if not value:
        raise RuntimeError(f"{name} is not set. Add it to your .env file.")
    return value


def getattr_from_env(name: str) -> str:
    return os.environ.get(name, "")
