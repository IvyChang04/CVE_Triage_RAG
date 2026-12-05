"""Tests for NVD record parsing (no network)."""
from app.ingest.nvd import _cvss, _cwes, _english_description, nvd_to_fields

CVE_V31 = {
    "id": "CVE-2021-44228",
    "vulnStatus": "Analyzed",
    "published": "2021-12-10T10:15:09.143",
    "lastModified": "2023-11-07T03:39:43.447",
    "descriptions": [
        {"lang": "es", "value": "descripcion"},
        {"lang": "en", "value": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP."},
    ],
    "metrics": {
        "cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}],
        "cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 9.3}}],
    },
    "weaknesses": [
        {"description": [{"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "CWE-20"}]},
        {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
    ],
}


def test_english_description_preferred():
    assert _english_description(CVE_V31).startswith("Apache Log4j2 JNDI")


def test_cvss_prefers_v31():
    score, severity = _cvss(CVE_V31)
    assert score == 10.0
    assert severity == "CRITICAL"


def test_cvss_v2_severity_from_metric_level():
    cve = {"metrics": {"cvssMetricV2": [{"baseSeverity": "high", "cvssData": {"baseScore": 7.5}}]}}
    score, severity = _cvss(cve)
    assert score == 7.5
    assert severity == "HIGH"  # uppercased, read off the metric (not cvssData) for v2


def test_cvss_absent():
    assert _cvss({"metrics": {}}) == (None, None)


def test_cwes_filtered_and_sorted():
    assert _cwes(CVE_V31) == ["CWE-20", "CWE-502"]  # NVD-CWE-noinfo dropped


def test_nvd_to_fields_sets_enriched_flag():
    f = nvd_to_fields(CVE_V31)
    assert f["nvd_enriched"] is True
    assert f["vuln_status"] == "Analyzed"
    assert f["cvss_score"] == 10.0
    assert f["severity"] == "CRITICAL"
    assert f["nvd_cwe"] == ["CWE-20", "CWE-502"]
