"""FastAPI backend. Phase 6.

Run: uvicorn app.api:app --reload
CORS: allow only the GitHub Pages origin. Add per-IP rate limiting before deploy.
"""
from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="CVE Triage RAG")

ALLOWED_ORIGINS = ["https://ivychang04.github.io"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


class TriageRequest(BaseModel):
    query: str


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/triage")
def triage(req: TriageRequest) -> dict:
    """Retrieve -> rerank -> cited triage answer. Phase 4/6."""
    raise NotImplementedError("Phase 4/6: wire search_and_rerank + generate_triage")
