"""Test the reranker's document-text builder (no network)."""
from app.retrieval.rerank import RERANK_DOC_CHARS, _rerank_text
from app.retrieval.types import RetrievedDoc


def test_rerank_text_prepends_cve_id():
    doc = RetrievedDoc(
        id="CVE-2021-44228", doc_type="cve", score=1.0,
        embed_text="Apache Log4j2\nRemote code execution via JNDI",
        source={"cve_id": "CVE-2021-44228"},
    )
    text = _rerank_text(doc)
    assert text.startswith("CVE-2021-44228\n")  # id present for exact-match queries
    assert "Log4j2" in text


def test_rerank_text_uses_technique_id():
    doc = RetrievedDoc(
        id="T1059.001", doc_type="technique", score=1.0,
        embed_text="PowerShell\nTactics: execution",
        source={"technique_id": "T1059.001"},
    )
    assert _rerank_text(doc).startswith("T1059.001\n")


def test_rerank_text_truncates_long_docs():
    doc = RetrievedDoc(id="X", doc_type="cve", score=1.0, embed_text="y" * 5000, source={})
    text = _rerank_text(doc)
    # id line + newline + at most RERANK_DOC_CHARS of body
    assert len(text) <= len("X") + 1 + RERANK_DOC_CHARS
