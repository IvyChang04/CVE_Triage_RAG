"""API endpoint wiring tests (run_triage mocked -> no network/LLM)."""
from fastapi.testclient import TestClient

from app import api

client = TestClient(api.app)


def test_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_empty_query_rejected():
    r = client.post("/triage", json={"query": ""})
    assert r.status_code == 422  # pydantic min_length=1


def test_bad_doc_type_rejected():
    r = client.post("/triage", json={"query": "log4j", "doc_type": "widget"})
    assert r.status_code == 422


def test_triage_happy_path(monkeypatch):
    def fake(query, *, doc_type=None, **kw):
        return {
            "answer": "Patch Log4j (CVE-2021-44228).",
            "no_match": False,
            "top_score": 0.88,
            "citations": ["CVE-2021-44228"],
            "sources": [{"id": "CVE-2021-44228", "doc_type": "cve",
                         "name": "Apache Log4j2 RCE", "severity": "CRITICAL",
                         "cvss_score": 10.0, "rerank_score": 0.88}],
        }

    monkeypatch.setattr(api, "run_triage", fake)
    r = client.post("/triage", json={"query": "  log4j jndi  "})
    assert r.status_code == 200
    body = r.json()
    assert body["query"] == "log4j jndi"  # trimmed
    assert body["citations"] == ["CVE-2021-44228"]
    assert body["sources"][0]["severity"] == "CRITICAL"
    assert body["attribution"].startswith("This product uses data from the NVD")


def test_triage_error_is_502_without_leaking(monkeypatch):
    api._hits.clear()

    def boom(*a, **k):
        raise RuntimeError("mongodb connection string secret-xyz")

    monkeypatch.setattr(api, "run_triage", boom)
    r = client.post("/triage", json={"query": "anything"})
    assert r.status_code == 502
    assert "secret-xyz" not in r.text  # internals/secrets must not leak


def test_rate_limit_returns_429(monkeypatch):
    api._hits.clear()
    monkeypatch.setattr(api, "run_triage", lambda q, **k: {
        "answer": "ok", "no_match": False, "top_score": 0.9, "citations": [], "sources": []})
    codes = [client.post("/triage", json={"query": "x"}).status_code
             for _ in range(api.RATE_LIMIT + 1)]
    assert codes[:api.RATE_LIMIT] == [200] * api.RATE_LIMIT
    assert codes[-1] == 429
    api._hits.clear()
