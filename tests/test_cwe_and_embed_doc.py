"""Tests for CWE CSV parsing and the doc -> embed_text bridge (no network)."""
import io
import zipfile

import pytest

from app.embed.text import build_embed_text_from_doc
from app.ingest.cwe import parse_cwe_csv


def _make_cwe_zip() -> bytes:
    csv_text = (
        "CWE-ID,Name,Weakness Abstraction\r\n"
        "502,Deserialization of Untrusted Data,Base\r\n"
        "20,Improper Input Validation,Class\r\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("2000.csv", csv_text)
    return buf.getvalue()


def test_parse_cwe_csv():
    names = parse_cwe_csv(_make_cwe_zip())
    assert names["CWE-502"] == "Deserialization of Untrusted Data"
    assert names["CWE-20"] == "Improper Input Validation"


def test_embed_text_from_cve_doc_unions_and_resolves_cwes():
    doc = {
        "doc_type": "cve",
        "vendor": "Apache",
        "product": "Log4j2",
        "vulnerability_name": "Apache Log4j2 RCE",
        "description": "JNDI features do not protect against attacker-controlled LDAP.",
        "cwe": ["CWE-502"],          # KEV
        "nvd_cwe": ["CWE-20"],        # NVD -- union, deduped
    }
    cwe_names = {"CWE-502": "Deserialization of Untrusted Data", "CWE-20": "Improper Input Validation"}
    text = build_embed_text_from_doc(doc, cwe_names)
    assert "Apache Log4j2" in text
    assert "CWE-502 Deserialization of Untrusted Data" in text
    assert "CWE-20 Improper Input Validation" in text
    # deterministic: same output regardless of list order / rebuild
    assert build_embed_text_from_doc(doc, cwe_names) == text


def test_embed_text_from_cve_doc_unknown_cwe_falls_back_to_id():
    doc = {"doc_type": "cve", "vendor": "V", "product": "P",
           "vulnerability_name": "N", "description": "D", "cwe": ["CWE-99999"]}
    text = build_embed_text_from_doc(doc, {})
    assert "CWE-99999" in text  # bare id, no name


def test_embed_text_unknown_doc_type_raises():
    with pytest.raises(ValueError):
        build_embed_text_from_doc({"doc_type": "widget"})
