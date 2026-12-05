# CVE Triage RAG

Defensive security triage tool. A user pastes an alert, log snippet, or CVE ID. The app retrieves related CVEs (CISA KEV + NVD) and MITRE ATT&CK techniques from MongoDB Atlas with hybrid search and reranking, then an LLM writes a cited triage summary.

## Stack
- Python 3.12, FastAPI, pymongo, voyageai
- MongoDB Atlas M0 (free tier): one collection `docs`, one `sync_state`
- Embeddings: Voyage `voyage-4`, called directly (NOT MongoDB Automated Embedding)
- Rerank: Voyage `rerank-2.5`
- No LangChain. Write aggregation pipelines by hand.

## Commands
- Install: `pip install -r requirements.txt`
- Tests: `pytest -q`
- Ingest KEV + NVD: `python -m app.ingest.run --source kev`
- Ingest ATT&CK: `python -m app.ingest.run --source attack`
- Daily sync: `python -m app.sync`
- Retrieval eval: `python -m app.eval.run --setup all`
- API: `uvicorn app.api:app --reload`

## Layout
- `app/ingest/`: source fetchers (kev.py, nvd.py, attack.py, cwe.py)
- `app/embed/`: embed_text builders, hashing, Voyage batching
- `app/retrieval/`: vector, keyword, hybrid ($rankFusion), rerank
- `app/generate/`: LLM prompt and answer with citations
- `app/eval/`: eval set (`eval_set.jsonl`) and runner
- `docs/`: design notes, eval results

## Data model (one collection)
- `doc_type`: `"cve"` or `"technique"`. Always filter searches on `active: true`.
- `embed_text` -> `embedding` (voyage-4 vector). `embed_hash` = sha256 of model|template_version|embed_text.
- Free tier allows only 3 search indexes total. We use 2: `vector_index`, `text_index`. Do not add indexes without asking.

## Rules
- Re-embed only when `embed_hash` changes. Never re-embed on metadata-only updates (CVSS, dates, links, EPSS).
- `embed_text` must be deterministic: collapse whitespace, sort lists, fixed field order. Bump `EMBED_TEXT_VERSION` when a template changes.
- Voyage `input_type`: `"document"` for records, `"query"` for user questions.
- Keep retrieval functions standalone with typed inputs and outputs (`search_cves`, `search_techniques`). They become agent tools later.
- Return IDs and scores from retrieval, not just text.
- Upserts must be idempotent. Advance the sync watermark only after a run fully succeeds.
- NVD: API key in the `apiKey` header, max 120-day date windows, retry 403/429/5xx with backoff.
- Defensive scope only. Output triage and mitigation steps. Never generate exploit code or exploitation steps.
- Secrets come from `.env` (gitignored). Never print or commit keys.

## Before finishing a change
- Run `pytest -q`.
- If retrieval code changed, run the eval and report recall@5, recall@40, and MRR against `docs/eval_results.md`.
