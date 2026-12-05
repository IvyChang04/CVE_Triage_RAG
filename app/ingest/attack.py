"""MITRE ATT&CK (enterprise-attack STIX) -> doc_type='technique' documents.

Phase 3. Keep type == 'attack-pattern'; skip revoked or deprecated.
"""
from __future__ import annotations


def load_attack_stix(path: str) -> list[dict]:
    """Parse enterprise-attack.json and return technique documents."""
    raise NotImplementedError("Phase 3: parse ATT&CK STIX")


def attack_pattern_to_doc(obj: dict) -> dict:
    """Map one STIX attack-pattern to a technique document (fixed schema)."""
    raise NotImplementedError("Phase 3: map attack-pattern -> technique document")
