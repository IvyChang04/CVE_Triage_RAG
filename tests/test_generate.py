"""Tests for prompt building and the no-match path (no LLM calls)."""
from app.generate.answer import _format_doc, build_prompt, generate_triage
from app.retrieval.types import RetrievedDoc


def _cve_doc():
    return RetrievedDoc(
        id="CVE-2021-44228", doc_type="cve", score=1.0, embed_text="",
        source={
            "cve_id": "CVE-2021-44228", "vulnerability_name": "Apache Log4j2 RCE",
            "vendor": "Apache", "product": "Log4j2", "severity": "CRITICAL",
            "cvss_score": 10.0, "cwe": ["CWE-502"], "nvd_cwe": ["CWE-20"],
            "known_ransomware": "Known", "description": "JNDI lookup RCE.",
            "required_action": "Apply updates.",
        },
    )


def test_format_cve_doc_includes_key_fields():
    text = _format_doc(_cve_doc())
    assert "CVE-2021-44228" in text
    assert "CRITICAL" in text and "CVSS 10.0" in text
    assert "CWE-20" in text and "CWE-502" in text
    assert "Known" in text


def test_format_technique_doc():
    doc = RetrievedDoc(
        id="T1059.001", doc_type="technique", score=1.0, embed_text="",
        source={"technique_id": "T1059.001", "name": "PowerShell",
                "tactics": ["execution"], "platforms": ["Windows"], "description": "..."},
    )
    text = _format_doc(doc)
    assert "T1059.001" in text and "PowerShell" in text
    assert "ATT&CK technique" in text


def test_build_prompt_contains_query_and_context():
    prompt = build_prompt("Log4Shell?", [_cve_doc()])
    assert "Log4Shell?" in prompt
    assert "CVE-2021-44228" in prompt
    assert "1 documents" in prompt


def test_generate_triage_no_docs_short_circuits_without_llm():
    result = generate_triage("anything", [])
    assert result["no_match"] is True
    assert result["citations"] == []
    # If this tried to call the LLM it would need network/keys; it must not.
