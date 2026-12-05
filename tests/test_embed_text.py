"""Tests for deterministic embed_text + hashing (Phase 2 foundations)."""
from app.embed.hashing import compute_hash
from app.embed.text import build_cve_embed_text, build_technique_embed_text, clean


def test_clean_collapses_whitespace():
    assert clean("  a\n\t b   c ") == "a b c"
    assert clean(None) == ""


def test_cve_embed_text_fixed_order_and_weakness():
    text = build_cve_embed_text(
        vendor="Apache",
        product="Log4j2",
        vulnerability_name="Apache Log4j2 Remote Code Execution Vulnerability",
        description="Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP.",
        cwe_names=["CWE-502 Deserialization of Untrusted Data"],
    )
    lines = text.split("\n")
    assert lines[0] == "Apache Log4j2"
    assert lines[1] == "Apache Log4j2 Remote Code Execution Vulnerability"
    assert lines[2].startswith("Weakness: CWE-502")
    assert "JNDI" in lines[3]


def test_cve_embed_text_is_deterministic_regardless_of_cwe_order():
    a = build_cve_embed_text(
        vendor="V", product="P", vulnerability_name="N", description="D",
        cwe_names=["CWE-79 XSS", "CWE-89 SQLi"],
    )
    b = build_cve_embed_text(
        vendor="V", product="P", vulnerability_name="N", description="D",
        cwe_names=["CWE-89 SQLi", "CWE-79 XSS"],
    )
    assert a == b  # lists are sorted


def test_technique_embed_text_strips_citations_and_sorts():
    text = build_technique_embed_text(
        name="Exploit Public-Facing Application",
        tactics=["initial-access"],
        platforms=["Windows", "Linux", "Network"],
        description="Adversaries may exploit a weakness. (Citation: Some Source 2020)",
    )
    assert "(Citation:" not in text
    assert "Platforms: Linux, Network, Windows" in text  # sorted
    assert "Tactics: initial-access" in text


def test_hash_changes_with_text_and_is_stable():
    h1 = compute_hash("same text")
    h2 = compute_hash("same text")
    h3 = compute_hash("different text")
    assert h1 == h2
    assert h1 != h3
    assert len(h1) == 64  # sha256 hex
