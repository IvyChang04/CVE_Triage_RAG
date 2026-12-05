"""Write a grounded triage summary with citations. Phase 4.

Defensive scope only: output triage and mitigation steps. Never generate exploit
code or exploitation steps. Cite retrieved doc IDs. If the shortlist is below the
no-match threshold, say no matching CVE was found.
"""
from __future__ import annotations

from app.retrieval.types import RetrievedDoc

SYSTEM_PROMPT = """You are a defensive security triage assistant.
Given a user's alert/log/CVE query and a set of retrieved CVE and ATT&CK technique
documents, write a concise triage summary: what the issue is, severity/impact, and
concrete mitigation and remediation steps. Cite sources by their ID (e.g. CVE-2021-44228,
T1190). Use only the provided context; if nothing relevant was retrieved, say so.
Never produce exploit code or step-by-step exploitation instructions.
"""


def build_prompt(query: str, docs: list[RetrievedDoc]) -> str:
    raise NotImplementedError("Phase 4: build the context-grounded prompt")


def generate_triage(query: str, docs: list[RetrievedDoc]) -> dict:
    """Return {'answer': str, 'citations': [ids], 'no_match': bool}."""
    raise NotImplementedError("Phase 4: call the LLM and return a cited answer")
