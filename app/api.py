"""FastAPI backend. Phase 6.

Run: uvicorn app.api:app --reload
CORS: allow only the GitHub Pages origin. Per-IP rate limiting is added before deploy.
"""
from __future__ import annotations

import logging
import time
from collections import defaultdict, deque
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from app.generate.answer import triage as run_triage

logger = logging.getLogger("cve_triage.api")

app = FastAPI(title="CVE Triage RAG", version="0.1.0")

ALLOWED_ORIGINS = ["https://ivychang04.github.io"]

# Per-IP rate limit on /triage (protects the LLM budget). In-memory, so it is
# per-instance -- fine for a scale-to-zero demo; pair with a hard LLM spend cap.
RATE_LIMIT = 10        # requests
RATE_WINDOW = 60.0     # seconds
_hits: dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    # Cloud Run sets X-Forwarded-For: "<client>, <proxies...>".
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path == "/triage":
        ip = _client_ip(request)
        now = time.monotonic()
        dq = _hits[ip]
        while dq and dq[0] < now - RATE_WINDOW:
            dq.popleft()
        if len(dq) >= RATE_LIMIT:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again shortly."})
        dq.append(now)
    return await call_next(request)

# Shown in the UI per NVD terms: this product uses NVD data but is not endorsed by NVD.
NVD_ATTRIBUTION = (
    "This product uses data from the NVD API but is not endorsed or certified by the NVD."
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


class TriageRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=4000)
    doc_type: Optional[str] = Field(None, pattern="^(cve|technique)$")


class Source(BaseModel):
    id: str
    doc_type: str
    name: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    rerank_score: Optional[float] = None


class TriageResponse(BaseModel):
    query: str
    answer: str
    no_match: bool
    top_score: Optional[float] = None
    citations: list[str] = []
    sources: list[Source] = []
    attribution: str = NVD_ATTRIBUTION


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/triage", response_model=TriageResponse)
def triage(req: TriageRequest) -> dict:
    """Retrieve -> rerank -> no-match gate -> cited triage answer."""
    query = req.query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="query must not be empty")

    try:
        result = run_triage(query, doc_type=req.doc_type)
    except Exception:  # noqa: BLE001 - don't leak internals/secrets to clients
        logger.exception("triage failed for query of length %d", len(query))
        raise HTTPException(status_code=502, detail="Triage failed. Please try again.")

    return {"query": query, **result}
