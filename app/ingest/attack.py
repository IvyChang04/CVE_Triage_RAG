"""MITRE ATT&CK (enterprise-attack STIX) -> doc_type='technique' documents.

Phase 3. Keep type == 'attack-pattern'; skip revoked or deprecated. The STIX
bundle is downloaded once and cached under data/. embed_text / embed_hash /
embedding are added later by the embed pipeline (it strips (Citation: ...) noise).
"""
from __future__ import annotations

import json
import os
from typing import Optional

from pymongo import UpdateOne

from app import db
from app.http import get_with_retry

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
_CACHE_PATH = os.path.join("data", "enterprise-attack.json")


def fetch_attack_stix(*, cache_path: str = _CACHE_PATH, refresh: bool = False) -> dict:
    """Download the enterprise-attack STIX bundle, caching to data/."""
    if not refresh and os.path.exists(cache_path):
        with open(cache_path, encoding="utf-8") as fh:
            return json.load(fh)

    resp = get_with_retry(ATTACK_URL, timeout=120)
    data = resp.json()
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    with open(cache_path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return data


def _clean(s: object) -> str:
    return s.strip() if isinstance(s, str) else ""


def _technique_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"].strip()
    return ""


def _tactics(obj: dict) -> list[str]:
    return sorted(
        {
            p["phase_name"].strip()
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
        }
    )


def attack_pattern_to_doc(obj: dict) -> Optional[dict]:
    """Map one STIX attack-pattern to a technique document, or None to skip.

    Skips revoked/deprecated objects and anything without a mitre-attack T-ID.
    """
    if obj.get("type") != "attack-pattern":
        return None
    if obj.get("revoked") or obj.get("x_mitre_deprecated"):
        return None

    tid = _technique_id(obj)
    if not tid:
        return None

    return {
        "_id": tid,
        "doc_type": "technique",
        "active": True,
        "technique_id": tid,
        "name": _clean(obj.get("name")),
        "tactics": _tactics(obj),
        "platforms": sorted({p.strip() for p in obj.get("x_mitre_platforms", []) if p}),
        "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
        "description": _clean(obj.get("description")),
        "source": "attack",
    }


# Embedding-owned fields are never set here, so a re-run won't clobber them.
def load_attack(*, refresh: bool = False) -> dict:
    """Fetch ATT&CK STIX and upsert technique documents. Returns a summary dict."""
    bundle = fetch_attack_stix(refresh=refresh)
    objects = bundle.get("objects", [])

    ops: list[UpdateOne] = []
    skipped = 0
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        doc = attack_pattern_to_doc(obj)
        if doc is None:
            skipped += 1
            continue
        ops.append(UpdateOne({"_id": doc["_id"]}, {"$set": doc}, upsert=True))

    if not ops:
        return {"total": 0, "upserted": 0, "matched": 0, "skipped": skipped}

    result = db.docs().bulk_write(ops, ordered=False)
    return {
        "total": len(ops),
        "upserted": result.upserted_count,
        "matched": result.matched_count,
        "skipped": skipped,
    }
