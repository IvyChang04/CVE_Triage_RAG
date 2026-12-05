"""Deterministic hashing for change detection. Re-embed only when the hash changes."""
from __future__ import annotations

import hashlib

from app.config import EMBED_MODEL, EMBED_TEXT_VERSION


def compute_hash(text: str) -> str:
    """sha256 over model | template_version | embed_text.

    Including the model and template version means switching models or editing a
    template changes every hash, so the normal sync re-embeds everything with no
    migration script.
    """
    key = f"{EMBED_MODEL}|v{EMBED_TEXT_VERSION}|{text}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
