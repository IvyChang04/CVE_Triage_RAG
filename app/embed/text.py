"""Deterministic embed_text builders.

Rules (from the design guide):
- Include meaning only: vendor/product, vulnerability name, CWE name, description
  (for techniques: name, tactics, platforms, description).
- Leave out metrics (CVSS, dates, EPSS, links) and IDs -- those are filter/text-index fields.
- Deterministic: collapse whitespace, sort lists, fixed field order. Otherwise hashes
  change when nothing really changed.
- Strip noise, e.g. ATT&CK "(Citation: ...)" markers.

Bump EMBED_TEXT_VERSION in config whenever a template here changes.
"""
from __future__ import annotations

import re
from typing import Iterable, Optional

_WS = re.compile(r"\s+")
_CITATION = re.compile(r"\(Citation:.*?\)")


def clean(s: Optional[str]) -> str:
    """Collapse all whitespace to single spaces and strip."""
    return _WS.sub(" ", (s or "")).strip()


def _strip_citations(s: Optional[str]) -> str:
    return clean(_CITATION.sub("", s or ""))


def _sorted_unique(items: Optional[Iterable[str]]) -> list[str]:
    return sorted({clean(x) for x in (items or []) if clean(x)})


def build_cve_embed_text(
    *,
    vendor: Optional[str],
    product: Optional[str],
    vulnerability_name: Optional[str],
    description: Optional[str],
    cwe_names: Optional[Iterable[str]] = None,
) -> str:
    """Build a CVE's embed_text with a fixed field order.

    cwe_names: human-readable weakness labels, e.g. "CWE-502 Deserialization of
    Untrusted Data" (resolved via the CWE lookup table).
    """
    lines = [
        clean(f"{clean(vendor)} {clean(product)}"),
        clean(vulnerability_name),
    ]
    weaknesses = _sorted_unique(cwe_names)
    if weaknesses:
        lines.append("Weakness: " + "; ".join(weaknesses))
    lines.append(clean(description))
    return "\n".join(line for line in lines if line)


def build_technique_embed_text(
    *,
    name: Optional[str],
    tactics: Optional[Iterable[str]],
    platforms: Optional[Iterable[str]],
    description: Optional[str],
) -> str:
    """Build an ATT&CK technique's embed_text with a fixed field order."""
    lines = [clean(name)]
    tac = _sorted_unique(tactics)
    if tac:
        lines.append("Tactics: " + ", ".join(tac))
    plat = _sorted_unique(platforms)
    if plat:
        lines.append("Platforms: " + ", ".join(plat))
    lines.append(_strip_citations(description))
    return "\n".join(line for line in lines if line)
