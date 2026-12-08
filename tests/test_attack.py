"""Tests for ATT&CK STIX attack-pattern -> technique mapping (no network)."""
from app.ingest.attack import attack_pattern_to_doc

PATTERN = {
    "type": "attack-pattern",
    "name": "Exploit Public-Facing Application",
    "description": "Adversaries may attempt to exploit a weakness. (Citation: Foo 2020)",
    "external_references": [
        {"source_name": "mitre-attack", "external_id": "T1190", "url": "https://..."},
        {"source_name": "capec", "external_id": "CAPEC-123"},
    ],
    "kill_chain_phases": [
        {"kill_chain_name": "mitre-attack", "phase_name": "initial-access"},
        {"kill_chain_name": "other", "phase_name": "ignore-me"},
    ],
    "x_mitre_platforms": ["Windows", "Linux", "Network"],
    "x_mitre_is_subtechnique": False,
}


def test_maps_core_fields():
    doc = attack_pattern_to_doc(PATTERN)
    assert doc["_id"] == "T1190"
    assert doc["technique_id"] == "T1190"
    assert doc["doc_type"] == "technique"
    assert doc["active"] is True
    assert doc["name"] == "Exploit Public-Facing Application"
    assert doc["tactics"] == ["initial-access"]  # only mitre-attack phases
    assert doc["platforms"] == ["Linux", "Network", "Windows"]  # sorted
    assert doc["source"] == "attack"


def test_skips_revoked_and_deprecated():
    assert attack_pattern_to_doc({**PATTERN, "revoked": True}) is None
    assert attack_pattern_to_doc({**PATTERN, "x_mitre_deprecated": True}) is None


def test_skips_without_mitre_id():
    obj = {**PATTERN, "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}]}
    assert attack_pattern_to_doc(obj) is None


def test_skips_non_attack_pattern():
    assert attack_pattern_to_doc({"type": "intrusion-set", "name": "APT"}) is None
