"""Write a grounded triage summary with citations. Phase 4.

Defensive scope only: output triage and mitigation steps. Never generate exploit
code or exploitation steps. Cite retrieved doc IDs. If the shortlist is below the
no-match threshold, say no matching CVE was found (and skip the LLM call).
"""
from __future__ import annotations

from typing import Optional

import anthropic

from app import config
from app.retrieval.types import RetrievedDoc

SYSTEM_PROMPT = """You are a defensive security triage assistant.

You are given a user's alert, log snippet, or CVE/technique query and a set of
retrieved CVE and MITRE ATT&CK technique documents. Write a concise triage summary:
1. What the issue is and which products/versions are affected.
2. Severity and impact (use the provided CVSS/severity; note known ransomware use).
3. Concrete mitigation and remediation steps (patching, config, detection).
4. Relevant ATT&CK techniques for detection/response, if any were retrieved.

Rules:
- Use ONLY the provided context. If nothing relevant was retrieved, say so plainly.
- Cite sources inline by their ID, e.g. (CVE-2021-44228), (T1190).
- Defensive only. NEVER produce exploit code, proof-of-concept, or step-by-step
  exploitation instructions. If asked for those, refuse and give mitigation instead.
- Be concise and factual. Do not invent CVEs, versions, or scores not in the context.
"""

_NO_MATCH = "No matching CVE or ATT&CK technique was found with sufficient confidence for this input."


def _field(src: dict, key: str, default: str = "") -> str:
    val = src.get(key)
    return str(val) if val not in (None, "") else default


def _format_doc(doc: RetrievedDoc) -> str:
    src = doc.source or {}
    if doc.doc_type == "cve":
        cwes = sorted(set((src.get("cwe") or []) + (src.get("nvd_cwe") or [])))
        lines = [
            f"[{_field(src, 'cve_id', doc.id)}] {_field(src, 'vulnerability_name')}",
            f"Vendor/Product: {_field(src, 'vendor')} {_field(src, 'product')}".strip(),
            f"Severity: {_field(src, 'severity', '?')} (CVSS {_field(src, 'cvss_score', '?')})",
            f"CWEs: {', '.join(cwes)}" if cwes else "",
            f"Known ransomware use: {_field(src, 'known_ransomware')}",
            f"Description: {_field(src, 'description')}",
            f"Required action: {_field(src, 'required_action')}",
        ]
    else:
        lines = [
            f"[{_field(src, 'technique_id', doc.id)}] {_field(src, 'name')} (ATT&CK technique)",
            f"Tactics: {', '.join(src.get('tactics') or [])}",
            f"Platforms: {', '.join(src.get('platforms') or [])}",
            f"Description: {_field(src, 'description')}",
        ]
    return "\n".join(line for line in lines if line.strip())


def build_prompt(query: str, docs: list[RetrievedDoc]) -> str:
    context = "\n\n".join(_format_doc(d) for d in docs)
    return (
        f"User input:\n{query}\n\n"
        f"Retrieved context ({len(docs)} documents, most relevant first):\n{context}\n\n"
        "Write the triage summary, citing document IDs inline."
    )


def _doc_id(doc: RetrievedDoc) -> str:
    src = doc.source or {}
    return src.get("cve_id") or src.get("technique_id") or doc.id


_client: Optional[anthropic.Anthropic] = None


def _anthropic() -> anthropic.Anthropic:
    global _client
    if _client is None:
        _client = anthropic.Anthropic(api_key=config.ANTHROPIC_API_KEY or None)
    return _client


def generate_triage(query: str, docs: list[RetrievedDoc]) -> dict:
    """Call the LLM over the shortlist. Returns {answer, citations, no_match}.

    With no docs, returns a no-match result without calling the LLM.
    """
    if not docs:
        return {"answer": _NO_MATCH, "citations": [], "no_match": True}

    resp = _anthropic().messages.create(
        model=config.LLM_MODEL,
        max_tokens=2500,  # a full triage (versions, severity, mitigation, detection) can run long
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": build_prompt(query, docs)}],
    )
    if resp.stop_reason == "refusal":
        return {"answer": "This request was declined by the safety system.",
                "citations": [], "no_match": False, "refusal": True}

    answer = "".join(b.text for b in resp.content if b.type == "text").strip()
    return {"answer": answer, "citations": [_doc_id(d) for d in docs], "no_match": False}


def triage(
    query: str,
    *,
    k: int = config.RERANK_TOP_K,
    candidates: int = config.RERANK_CANDIDATES,
    doc_type: Optional[str] = None,
) -> dict:
    """End-to-end: retrieve -> rerank -> no-match gate -> cited triage summary.

    If the top rerank score is below RERANK_NO_MATCH_THRESHOLD, answers no-match
    without spending an LLM call.
    """
    from app.retrieval.rerank import search_and_rerank

    hits = search_and_rerank(query, k=k, candidates=candidates, doc_type=doc_type)
    top = hits[0].rerank_score if hits else None
    if not hits or (top is not None and top < config.RERANK_NO_MATCH_THRESHOLD):
        return {"answer": _NO_MATCH, "citations": [], "no_match": True,
                "top_score": top, "sources": []}

    return {**generate_triage(query, hits), "top_score": top, "sources": _sources(hits)}


def _sources(hits: list[RetrievedDoc]) -> list[dict]:
    """Lightweight per-hit detail for the UI/citations panel."""
    out = []
    for h in hits:
        src = h.source or {}
        out.append({
            "id": _doc_id(h),
            "doc_type": h.doc_type,
            "name": src.get("vulnerability_name") or src.get("name"),
            "severity": src.get("severity"),
            "cvss_score": src.get("cvss_score"),
            "rerank_score": h.rerank_score,
        })
    return out
