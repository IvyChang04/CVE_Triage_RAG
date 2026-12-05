"""Tests for retrieval query builders (no network)."""
from app.retrieval.keyword import SEARCH_PATHS, _filter, search_stage


def test_filter_defaults_to_active_only():
    assert _filter(None) == {"active": True}


def test_filter_adds_doc_type_and_extra():
    f = _filter("cve", {"severity": "CRITICAL"})
    assert f == {"active": True, "doc_type": "cve", "severity": "CRITICAL"}


def test_search_stage_compound_with_boosted_id_phrase():
    stage = search_stage("CVE-2021-44228")["$search"]
    clauses = stage["compound"]["should"]
    text = next(c for c in clauses if "text" in c)["text"]
    phrase = next(c for c in clauses if "phrase" in c)["phrase"]
    assert text["path"] == SEARCH_PATHS
    assert phrase["path"] == "cve_id"
    assert phrase["score"]["boost"]["value"] == 10
