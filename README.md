# CVE Triage RAG

A defensive security triage tool. Paste an alert, a log snippet, or a CVE ID and it
retrieves related CVEs (CISA KEV + NVD) and MITRE ATT&CK techniques from MongoDB Atlas
using **hybrid search and cross-encoder reranking**, then an LLM writes a **grounded,
cited triage summary** with mitigation steps. Defensive scope only — it never produces
exploit code.

The project is built to **measure that each retrieval layer helps**: a 40-question eval
set reports recall@5, recall@40, and MRR for vector-only, keyword-only, hybrid, and
hybrid+rerank.

**Live API:** `https://cve-triage-api-rpwuzx5hka-uc.a.run.app` (FastAPI on Cloud Run,
scales to zero) — e.g. `GET /health`, or `POST /triage` with `{"query": "..."}`.

> This product uses data from the NVD API but is not endorsed or certified by the NVD.
> ATT&CK® and CWE™ are trademarks of The MITRE Corporation.

---

## Headline result

Measured on 40 questions spanning exact-ID, fuzzy, mixed, cross-type, and
negation/constraint queries (full breakdown in [`docs/eval_results.md`](docs/eval_results.md)):

| Setup | Recall@5 | Recall@40 | MRR |
| --- | --- | --- | --- |
| Vector only | 0.825 | 0.925 | 0.662 |
| Keyword only | 0.850 | 0.975 | 0.713 |
| Hybrid (RRF) | 0.825 | **1.000** | 0.696 |
| **Hybrid + rerank** | **1.000** | **1.000** | **0.835** |

**Hybrid search gets the right document into the top 40 (recall@40 → 1.0); reranking
moves it into the top 5 the LLM sees (recall@5 0.83 → 1.0, MRR 0.70 → 0.84).** By
question type, the layers show their strengths: keyword search dominates exact CVE IDs
(1.0 vs vector's 0.20), vector search wins fuzzy/paraphrase queries, and reranking lifts
*every* question type to recall@5 = 1.0.

---

## How it works

```mermaid
flowchart LR
  subgraph ingest["Ingest &middot; daily via GitHub Actions"]
    KEV["CISA KEV"] --> DB[("MongoDB Atlas M0<br/>one 'docs' collection")]
    NVD["NVD API 2.0<br/>(enrichment)"] --> DB
    ATK["MITRE ATT&amp;CK<br/>(STIX)"] --> DB
  end

  DB -->|changed docs only| EMB["Voyage voyage-4<br/>embeddings"]
  EMB --> DB

  Q["Alert / log / CVE ID"] --> API["FastAPI /triage"]
  API --> HY["Hybrid search<br/>$rankFusion (RRF)"]
  DB -. vector_index + text_index .-> HY
  HY --> RR["Voyage rerank-2.5<br/>(cross-encoder)"]
  RR --> GATE{"rerank score<br/>&ge; threshold?"}
  GATE -->|no| NM["'No match' response"]
  GATE -->|yes| GEN["Claude Haiku<br/>cited triage summary"]
  GEN --> OUT["Triage + mitigation<br/>with citations"]
```

**Retrieval (`app/retrieval/`)** — standalone, typed functions that return IDs and
scores (so they can later become agent tools):
- **Vector** (`$vectorSearch`) over `voyage-4` embeddings — meaning and paraphrases.
- **Keyword** (`$search`, BM25) with a boosted exact-ID phrase clause — CVE IDs, products, rare terms.
- **Hybrid** (`$rankFusion`, Reciprocal Rank Fusion) — merges the two lists by rank; a
  doc found by both wins. Written by hand (no LangChain).
- **Rerank** (`rerank-2.5`) — a cross-encoder reads `[query] [doc]` together, reordering
  the top 40 into a precise top 5. Also yields a confidence score used as a **no-match gate**.

**Generation (`app/generate/`)** — Claude Haiku writes the triage from the reranked
shortlist, citing document IDs inline. Defensive-only system prompt; the no-match gate
skips the LLM call entirely when nothing relevant was retrieved (saving cost).

**Embedding (`app/embed/`)** — deterministic `embed_text` (collapsed whitespace, sorted
lists, fixed field order; CWE IDs resolved to names), with a `sha256(model | template
version | text)` hash. The pipeline **re-embeds only when the hash changes**, so daily
metadata updates (CVSS, dates) cost nothing.

---

## Data model

One MongoDB collection, `docs`, holds both document types, told apart by `doc_type`
(`"cve"` or `"technique"`). This keeps the free tier's 3-search-index budget to **2**:

| Index | Type | Covers |
| --- | --- | --- |
| `vector_index` | Vector | `embedding` (1024-d, cosine) + `doc_type`, `active` filters |
| `text_index` | Search (BM25) | `cve_id`, `vendor`, `product`, `vulnerability_name`, `description`, `name` |

A small `sync_state` collection holds the daily-sync watermarks. All searches filter on
`active: true`.

---

## Tech stack

Python 3.12 · FastAPI · pymongo · MongoDB Atlas M0 · Voyage AI (`voyage-4` embeddings,
`rerank-2.5`) · Anthropic Claude Haiku (`claude-haiku-5-5`). **No LangChain** —
aggregation pipelines are written by hand.

---

## Project layout

```
app/
  ingest/    source fetchers: kev.py, nvd.py, attack.py, cwe.py, run.py
  embed/     deterministic embed_text, hashing, Voyage batching (voyage.py, text.py)
  retrieval/ vector.py, keyword.py, hybrid.py ($rankFusion), rerank.py
  generate/  answer.py — LLM prompt + cited triage, no-match gate
  eval/      eval_set.jsonl (40 Qs) + run.py (recall@k, MRR)
  sync.py    daily watermark sync (KEV + NVD)
  api.py     FastAPI /triage + /health
docs/        eval_results.md
tests/       47 tests (pytest)
.github/workflows/daily-sync.yml
```

---

## Setup

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env     # fill in MONGODB_URI, NVD_API_KEY, VOYAGE_API_KEY, ANTHROPIC_API_KEY
```

Create the two Atlas search indexes on `cve_triage.docs` (JSON editor):

<details>
<summary><code>vector_index</code> (Atlas Vector Search)</summary>

```json
{
  "fields": [
    { "type": "vector", "path": "embedding", "numDimensions": 1024, "similarity": "cosine" },
    { "type": "filter", "path": "doc_type" },
    { "type": "filter", "path": "active" }
  ]
}
```
</details>

<details>
<summary><code>text_index</code> (Atlas Search / BM25)</summary>

```json
{
  "mappings": {
    "dynamic": false,
    "fields": {
      "cve_id": { "type": "string" }, "vendor": { "type": "string" },
      "product": { "type": "string" }, "vulnerability_name": { "type": "string" },
      "description": { "type": "string" }, "name": { "type": "string" }
    }
  }
}
```
</details>

## Commands

```bash
pytest -q                                   # tests
python -m app.ingest.run --source kev       # load KEV + enrich via NVD
python -m app.ingest.run --source attack    # load MITRE ATT&CK techniques
python -m app.embed.run --throttle          # build embeddings (--throttle for the free Voyage tier)
python -m app.eval.run --setup all          # retrieval eval -> docs/eval_results.md
python -m app.sync                           # one daily-sync pass
uvicorn app.api:app --reload                 # API: POST /triage {"query": "..."}
python -m app.cli "<query>"                   # query from the terminal (see below)
```

> **Free Voyage tier note:** without a payment method, Voyage is capped at ~3 requests/min
> and 10K tokens/min, so bulk embedding and the eval are slow (use `--throttle`). Adding a
> card lifts the throttle while keeping embeddings within the free 200M-token allowance.

## Querying from the terminal

Activate the venv first (`source .venv/bin/activate`).

**CLI** — `python -m app.cli`:

```bash
python -m app.cli "web logs show JNDI lookups to external LDAP via Log4j"  # full cited triage (LLM)
python -m app.cli -r "OpenSSL bug that leaks server memory"                # retrieve only (no LLM)
python -m app.cli -r --method keyword "CVE-2021-44228"                     # one layer: vector|keyword|hybrid|rerank
python -m app.cli -t technique -r "powershell spawned by office"           # -t doc_type, -k top-k, -c candidates
```

**Raw Python** — the retrieval functions return typed results:

```bash
python -c "from app.generate.answer import triage; print(triage('zerologon')['answer'])"
```

**curl the live API** (no venv needed):

```bash
curl -s -X POST https://cve-triage-api-rpwuzx5hka-uc.a.run.app/triage \
  -H 'Content-Type: application/json' \
  -d '{"query":"Citrix NetScaler session token leak"}' | python3 -m json.tool
```

The CLI and raw Python run the pipeline locally; curl runs it on Cloud Run. Use
`--method keyword` or `-r` to stay fast and free while exploring — any layer that embeds
the query (`vector`/`hybrid`/`rerank`) is throttled on the unpaid Voyage tier.

### Reading the sources

Each triage answer lists the documents it was grounded in. A line looks like:

```
CVE-2021-44228     CRITICAL  rerank=0.912  Apache Log4j2 RCE
└─ doc id          severity  relevance     name / title
```

- **doc id** — `cve_id` for CVEs, `Txxxx` for ATT&CK techniques. These are what the LLM
  cites inline in the summary.
- **severity** — CVSS severity for CVEs (`CRITICAL`/`HIGH`/…); `technique` for ATT&CK docs.
- **`rerank=`** — the **cross-encoder relevance score (0–1)** from `rerank-2.5` for *this
  query*, not an intrinsic property of the doc. Higher = more relevant; the list is sorted
  by it. The same score drives the **no-match gate**: if the top document scores below
  `0.30` ([`RERANK_NO_MATCH_THRESHOLD`](app/config.py)), the pipeline returns "no match"
  and skips the LLM entirely.

| `rerank=` | Meaning |
| --- | --- |
| ≥ 0.85 | Strong, confident match |
| 0.40 – 0.60 | Plausible / related, looser fit |
| 0.30 – 0.35 | Just cleared the no-match gate — weak |
| < 0.30 (top doc) | No answer shown; `no_match` triggers, LLM is skipped |

> In `--retrieve-only` mode the leading number is the raw retrieval score instead
> (vector similarity, BM25, or RRF depending on `--method`) — a different scale, not
> comparable to the rerank score.

---

## Operations

- **Daily sync** (`.github/workflows/daily-sync.yml`) runs on a cron. It reads a
  watermark, fetches only what changed (KEV `catalogVersion` check; NVD `lastModStartDate`
  windows ≤ 120 days), upserts idempotently, deactivates dropped/Rejected CVEs, re-embeds
  only changed docs, and advances the watermark **only after a full success** (crash-safe).
  Add `MONGODB_URI`, `MONGODB_DB`, `NVD_API_KEY`, `VOYAGE_API_KEY` as repository secrets.
- **Deploy** (planned): FastAPI on Cloud Run (scales to zero; secrets as Cloud Run env),
  a static UI on GitHub Pages with a precomputed sample-query JSON fallback, CORS locked to
  the Pages origin, and per-IP rate limiting + a hard LLM spend cap.

---

## Design decisions

- **Call the Voyage API directly, not MongoDB Automated Embedding** — for learning value
  and explicit control over the embedding pipeline and change detection.
- **One collection, `doc_type` field** — the M0 free tier allows only 3 search indexes;
  this design uses 2.
- **No LangChain** — the `$rankFusion` / `$vectorSearch` / `$search` pipelines are written
  by hand to understand hybrid retrieval end to end.
- **Defensive scope only** — output is triage and mitigation; the prompt refuses exploit code.
- **Incremental embedding** — a model/template-aware hash means re-embedding happens only
  when meaning changes, never on metadata-only updates.

---

## Credits & attribution

- **CISA** Known Exploited Vulnerabilities catalog.
- **NVD** (National Vulnerability Database) — *this product uses the NVD API but is not
  endorsed or certified by the NVD.*
- **MITRE** — ATT&CK® and CWE™ are trademarks of The MITRE Corporation.
