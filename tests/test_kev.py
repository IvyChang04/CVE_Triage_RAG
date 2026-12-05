"""Tests for KEV entry -> CVE document mapping (no network)."""
from app.ingest.kev import kev_entry_to_doc

SAMPLE = {
    "cveID": "CVE-2021-44228",
    "vendorProject": "Apache",
    "product": "Log4j2",
    "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
    "dateAdded": "2021-12-10",
    "shortDescription": "Apache Log4j2 contains a JNDI injection vulnerability.",
    "requiredAction": "Apply updates per vendor instructions.",
    "dueDate": "2021-12-24",
    "knownRansomwareCampaignUse": "Known",
    "notes": "https://example/advisory",
    "cwes": ["CWE-502", "CWE-20"],
}


def test_core_field_mapping():
    doc = kev_entry_to_doc(SAMPLE)
    assert doc["_id"] == "CVE-2021-44228"
    assert doc["cve_id"] == "CVE-2021-44228"
    assert doc["doc_type"] == "cve"
    assert doc["active"] is True
    assert doc["vendor"] == "Apache"
    assert doc["product"] == "Log4j2"
    assert doc["vulnerability_name"].startswith("Apache Log4j2 Remote")
    assert doc["kev_date_added"] == "2021-12-10"
    assert doc["kev_due_date"] == "2021-12-24"
    assert doc["required_action"] == "Apply updates per vendor instructions."
    assert doc["known_ransomware"] == "Known"
    assert doc["source"] == "kev"


def test_cwes_sorted_and_deduped():
    doc = kev_entry_to_doc({**SAMPLE, "cwes": ["CWE-502", "CWE-20", "CWE-502", " "]})
    assert doc["cwe"] == ["CWE-20", "CWE-502"]  # sorted, deduped, blanks dropped


def test_description_mirrors_short_description_as_placeholder():
    doc = kev_entry_to_doc(SAMPLE)
    assert doc["description"] == doc["kev_short_description"] == SAMPLE["shortDescription"]


def test_missing_optional_fields_are_safe():
    doc = kev_entry_to_doc({"cveID": "CVE-2000-0001"})
    assert doc["_id"] == "CVE-2000-0001"
    assert doc["vendor"] == ""
    assert doc["cwe"] == []
    assert doc["kev_date_added"] is None
    assert doc["known_ransomware"] == ""
