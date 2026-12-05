# CVE Triage RAG: Project Kickoff Guide

Dec 5, 2026 · @Ivy

## Project overview

Build a CVE and security alert triage tool in one week. It uses RAG on MongoDB Atlas with hybrid search and reranking, and a measured evaluation. A user pastes an alert, a log snippet, or a CVE ID. The tool retrieves related CVEs and MITRE ATT&CK techniques, then writes a grounded triage summary with citations.

**Goals**

- Learn hybrid search (`$rankFusion`) and reranking hands-on.
- Prove each retrieval layer helps, with recall@5 numbers from an eval set.
- Ship a resume project: a live or recorded demo plus a README with architecture and eval results.
- Stay under $10 total.

**Key decisions already made**

- Embeddings: call the Voyage AI API directly, not MongoDB Automated Embedding. This is for learning and interview value.
- Data: CISA KEV as the core set, enriched with NVD. ATT&CK techniques are a second document type.
- Storage: one MongoDB collection with a `doc_type` field, because the free tier allows only 3 search indexes.
- Framework: no LangChain. Write the aggregation pipelines by hand.
- Scope: defensive only. Output triage and mitigation steps, never exploit details.

**Resume angle.** The strongest bullet is a measured result, such as "Improved recall@5 from X to Y with hybrid search and reranking." An incremental embedding pipeline with change detection also reads as data engineering.

**Follow-up project.** Extend it into an agent later: multi-step lookups, live NVD and EPSS tools, and structured triage reports. To make that easy, keep retrieval in standalone functions like `search_cves(query, filters)` and `search_techniques(query)`, and return IDs and scores, not just text.

## Data sources

KEV is the core list, NVD adds detail to each KEV CVE, and ATT&CK covers attacker behavior. Get KEV working end to end first. KEV plus NVD alone is still a complete project.

| Source | What it gives you | Format and access | Becomes | Embedded? |
| --- | --- | --- | --- | --- |
| CISA KEV | ~1,500 CVEs confirmed exploited in the wild. Fields: `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `shortDescription`, `requiredAction`, `dateAdded`, `knownRansomwareCampaignUse`, `cwes` | One JSON file, one request, no key. Top-level `catalogVersion` | `doc_type: "cve"` documents | Yes |
| NVD API 2.0 | Full description, CVSS score and severity, CWE IDs, affected versions (CPE), reference links | REST JSON. Free API key, sent in the `apiKey` header. 5 requests per 30 s without a key, 50 with one | Merged into the CVE documents | Yes (description) |
| MITRE ATT&CK | Attacker techniques, e.g. T1190, T1059.001 | STIX JSON, `enterprise-attack.json` in the `mitre-attack/attack-stix-data` repo. Keep `type: "attack-pattern"`, skip revoked or deprecated | `doc_type: "technique"` documents | Yes |
| MITRE CWE list | Names for IDs, e.g. CWE-89 = SQL Injection | CSV, download once | A lookup table only | No |
| EPSS (optional) | Daily probability a CVE is exploited in the next 30 days | FIRST.org API | A filter or sort field on CVE docs | No |

**Notes**

- CVE = one specific bug in one product. CWE = the type of mistake behind it. Many CVEs share one CWE.
- `cvelistV5` on GitHub is a bulk alternative to NVD with no rate limits, but it has less enrichment.
- CVE-to-ATT&CK links are not in the data. MITRE's Center for Threat-Informed Defense publishes mappings for some CVEs (search "Mappings Explorer"). Treat this as a stretch goal or an agent feature.

**Attribution**

- Show NVD's notice that the product uses NVD data but is not endorsed by NVD, in the README and the UI.
- Credit MITRE for ATT&CK and CWE in a README credits section.

## MongoDB design

Use one collection holding both CVE and ATT&CK documents, told apart by `doc_type`. This needs only 2 of the free tier's 3 search indexes.

**Free tier (M0) limits that matter**

- 3 search indexes total, counting both vector and text indexes. This limits how many index definitions you can create, not how many searches you can run.
- About 100 database operations per second. You won't come close.
- Native Reranking needs MongoDB 8.3+. Check your cluster version. If it's lower, call the Voyage rerank API directly (the plan uses this anyway).

**Indexes**

| Index | Type | Covers |
| --- | --- | --- |
| `vector_index` | Vector | `embedding` (vector), plus filter fields `doc_type`, `active`, `severity` |
| `text_index` | Search (BM25) | `cve_id`, `product`, `description`, `name` |
| (spare) |  |  |

Atlas keeps both indexes in sync automatically on insert, update, and delete. New documents become searchable a few seconds after the write. Rebuilds happen only when you change an index definition, such as a new dimension count or filter field.

Vector index definition (set `numDimensions` to your model's output size; voyage-4 defaults to 1024):

```json
{
  "fields": [
    { "type": "vector", "path": "embedding", "numDimensions": 1024, "similarity": "cosine" },
    { "type": "filter", "path": "doc_type" },
    { "type": "filter", "path": "active" }
  ]
}
```

**CVE document**

```json
{
  "_id": "CVE-2021-44228",
  "doc_type": "cve",
  "active": true,
  "cve_id": "CVE-2021-44228",
  "vendor": "Apache",
  "product": "Log4j2",
  "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability",
  "description": "Apache Log4j2 JNDI features ...",
  "cwe": ["CWE-502"],
  "cvss_score": 10.0,
  "severity": "CRITICAL",
  "kev_date_added": "2021-12-10",
  "required_action": "Apply updates per vendor instructions.",
  "embed_text": "Apache Log4j2\nApache Log4j2 Remote Code Execution Vulnerability\nWeakness: CWE-502 Deserialization of Untrusted Data\nApache Log4j2 JNDI features ...",
  "embed_hash": "9f2c...e81a",
  "embedding": [0.0123, -0.0456]
}
```

**ATT&CK technique document**

```json
{
  "_id": "T1190",
  "doc_type": "technique",
  "active": true,
  "technique_id": "T1190",
  "name": "Exploit Public-Facing Application",
  "tactics": ["initial-access"],
  "platforms": ["Linux", "Windows", "Network"],
  "description": "Adversaries may attempt to exploit a weakness ...",
  "embed_text": "Exploit Public-Facing Application\nTactics: initial-access\n...",
  "embed_hash": "...",
  "embedding": [-0.0871, 0.0332]
}
```

- Documents in one collection don't need matching fields. They only need to share the fields the indexes use.
- Each document has its own embedding, built from its own `embed_text`. Nothing is combined across documents.
- Also keep a small `sync_state` collection for watermarks, e.g. `{ "_id": "nvd", "last_synced_at": "..." }`.

## Embedding pipeline

Embed `embed_text` with voyage-4. Store the vector in `embedding` and `sha256(embed_text)` in `embed_hash`. Re-embed only when the hash changes.

**Rules for building `embed_text`**

- Include meaning: vendor and product, vulnerability name, CWE name, description. For techniques: name, tactics, platforms, description.
- Leave out metrics (CVSS, dates, EPSS, links) and IDs. Those are filter fields, and the text index handles exact IDs.
- Make it deterministic: collapse whitespace, sort lists, use a fixed field order. Otherwise hashes change when nothing really changed.
- Strip noise, e.g. `(Citation: ...)` markers in ATT&CK descriptions.
- CVE descriptions are short, so one CVE = one document = one vector. Chunking is not needed.

**Hash**

Put the model name and a template version into the hash. Switching models or editing a template then changes every hash, and your normal sync re-embeds everything with no migration script.

```python
import hashlib, re

EMBED_MODEL = "voyage-4"
EMBED_TEXT_VERSION = 1  # bump when you change a template

def clean(s): return re.sub(r"\s+", " ", s or "").strip()

def compute_hash(text: str) -> str:
    key = f"{EMBED_MODEL}|v{EMBED_TEXT_VERSION}|{text}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()
```

**When to call Voyage**

| What changed | Re-embed? |
| --- | --- |
| New record | Yes |
| Description or CWE changed | Yes, it's part of `embed_text` |
| CVSS, links, dates, EPSS | No, update metadata only |
| Embedding model or `embed_text` template | Yes, everything (handled by the hash) |

**Compare, embed, write**

1. Build `embed_text` and `embed_hash` for every incoming doc.
2. Fetch stored hashes in one `$in` query.
3. Collect docs whose hash differs or is missing.
4. Embed those in batches (e.g. 128 texts per call) with `input_type="document"`.
5. `bulk_write` upserts with `$set`. Docs that weren't re-embedded don't carry an `embedding` key, so their stored vector stays.
6. Return counts, e.g. `{"total": 40, "re_embedded": 3}`.

**Details that matter**

- `input_type`: `"document"` for records, `"query"` for user questions. Mixing them up quietly lowers retrieval quality.
- Queries must use the same model as the documents. Vectors from different models can't be compared.
- If `re_embedded` equals `total` on a normal day, your text building isn't deterministic.
- Free Voyage accounts without a card have low rate limits. Batch texts, and add a card if throttled. Free tokens still apply.

## Daily sync job

Run once a day. Fetch only what changed since the last successful run, and upsert it so a rerun does no harm.

**Watermark pattern**

1. Read `last_synced_at` from `sync_state`.
2. Fetch records modified between that time (minus a 1 hour overlap) and now.
3. Upsert them. The hash check decides what gets re-embedded.
4. Only after everything succeeds, set `last_synced_at` to the run's start time. A crash leaves the watermark in place, so the next run retries.

**Per source**

| Source | Strategy |
| --- | --- |
| NVD | Query with `lastModStartDate` and `lastModEndDate`: a window on the date NVD last changed each record. Both are required, max 120 days per request. Paginate with `startIndex` and `resultsPerPage` (max 2,000). Keep only CVEs in your KEV set. |
| KEV | No "changed since" query, but the file is small, so download it all. Stop early if `catalogVersion` is unchanged. New `cveID`: insert and fetch NVD details by `cveId`. Changed: update. Missing: set `active: false`. |
| ATT&CK | About two releases a year. Rerun the ingest script by hand when a new version ships. |

**Edge cases**

- NVD `vulnStatus: "Rejected"`: set `active: false`. Always filter searches on `active: true`.
- Rate limits: with a key, wait about 0.6 s between NVD calls. Retry 403, 429, and 5xx with exponential backoff.
- Use UTC ISO 8601 timestamps everywhere.
- Gaps over 120 days: split into 120-day windows.

**Sketch**

```python
def sync():
    run_started = utcnow()

    kev = fetch_kev_json()
    if kev["catalogVersion"] != get_state("kev")["version"]:
        new_ids = upsert_kev_entries(kev["vulnerabilities"])
        mark_missing_inactive(kev["vulnerabilities"])
        for cve_id in new_ids:
            upsert_cve(fetch_nvd_by_id(cve_id))
        set_state("kev", version=kev["catalogVersion"])

    since = get_state("nvd")["last_synced_at"] - timedelta(hours=1)
    tracked = tracked_cve_ids()
    for window in split_into_120_day_windows(since, run_started):
        for cve in fetch_nvd_modified(window):  # paginated
            if cve["id"] in tracked:
                upsert_cve(cve)

    set_state("nvd", last_synced_at=run_started)
```

**Running it.** A GitHub Actions workflow with a daily `schedule` cron, free on a public repo. Store the NVD, Voyage, and MongoDB keys as repository secrets. Log a one-line summary per run, e.g. "12 updated, 2 re-embedded, 1 new".

## Retrieval: hybrid search and reranking

Hybrid search gets the right document into the top 40 (recall). The reranker moves it into the top 5 the LLM sees (precision).

### Why hybrid

| Method | Good at | Bad at |
| --- | --- | --- |
| Vector search (`$vectorSearch`) | Meaning and paraphrases ("OpenSSL bug that leaks memory" finds Heartbleed) | Exact strings: CVE IDs, version numbers |
| Keyword search (`$search`, BM25) | Exact IDs, product names, rare terms like `JNDI` | Synonyms ("RCE" vs "remote code execution") |

**BM25** scores keyword matches using three factors: rare words count more (IDF), repeats help with diminishing returns (`k1` ≈ 1.2), and matches in short documents count more (`b` ≈ 0.75).

**`$rankFusion`** merges the two lists by rank, not score, using Reciprocal Rank Fusion. A document found by both lists beats one that is first in only one.

```latex
\text{score}(d) = \sum_{\text{lists}} w \cdot \frac{1}{60 + \text{rank}(d)}
```

```python
pipeline = [
  {"$rankFusion": {
    "input": {"pipelines": {
      "vector": [
        {"$vectorSearch": {
          "index": "vector_index", "path": "embedding",
          "queryVector": query_vec, "numCandidates": 200, "limit": 40,
          "filter": {"active": True}
        }}
      ],
      "text": [
        {"$search": {
          "index": "text_index",
          "text": {"query": query, "path": ["cve_id", "product", "description"]}
        }},
        {"$match": {"active": True}},
        {"$limit": 40}
      ]
    }},
    "combination": {"weights": {"vector": 1, "text": 1}},
    "scoreDetails": True
  }},
  {"$limit": 40}
]
```

Turn on `scoreDetails` while learning. It shows how much each side contributed.

### Why rerank

Embedding search is a bi-encoder: the query and each document are turned into vectors separately, then compared by distance. A reranker is a cross-encoder: it reads `[query] [SEP] [document]` together through a transformer and outputs one relevance score. Attention lets every query word affect how every document word is read. It catches negation ("not remote"), constraints ("exploited by ransomware"), and what a document is actually about. It can't precompute anything, so it only runs on a shortlist.

### How to rerank

```python
import voyageai
vo = voyageai.Client()  # reads VOYAGE_API_KEY

def search_and_rerank(query: str, k: int = 5, candidates: int = 40):
    docs = hybrid_search(query, limit=candidates)
    texts = [d["embed_text"] for d in docs]
    result = vo.rerank(query, texts, model="rerank-2.5", top_k=k)
    return [{**docs[r.index], "rerank_score": r.relevance_score} for r in result.results]
```

### How reranking affects the system

- **Recall@5 goes up, up to a ceiling.** The reranker only reorders. If the right doc isn't in the top 40, it can't help. Measure recall@40 too.
- **Better LLM context.** Fewer loosely related CVEs in the prompt means fewer confident wrong answers.
- **A "no match" signal.** Rerank scores are usable as relevance. Below a threshold, answer "no matching CVE found" instead of guessing.
- **Cost and latency.** It adds roughly a few hundred ms per query, and tokens bill as (query tokens × candidates) + document tokens. Try 20, 40, and 80 candidates and compare recall against latency.

## Evaluation

Write 30 to 50 test questions with known answers on Day 1 or 2, before tuning anything. The comparison table they produce is the core of the README and the resume bullet.

**Metrics**

- **Recall@k:** the share of questions whose correct document appears in the top k. Recall@5 = what the LLM sees. Recall@40 = what reaches the reranker, which is the reranker's ceiling.
- **MRR (mean reciprocal rank):** the average of 1/rank of the correct doc. It rewards getting it to rank 1.
- High recall@40 with low recall@5 means reranking should help. Low recall@40 means fix retrieval first.

**Eval entry format**

```json
{ "question": "Log4j JNDI lookup remote code execution", "expected_ids": ["CVE-2021-44228"], "type": "fuzzy" }
```

**Question types to include**

| Type | Example | Expected | Should favor |
| --- | --- | --- | --- |
| Exact | "CVE-2021-44228" | CVE-2021-44228 | Keyword |
| Fuzzy | "SMB vulnerability used by WannaCry" | CVE-2017-0144 | Vector |
| Fuzzy | "OpenSSL bug that leaks server memory" | CVE-2014-0160 | Vector |
| Mixed | "Citrix NetScaler session token leak" | CVE-2023-4966 | Hybrid |
| Cross-type | "Suspicious PowerShell spawned by Office" | T1059.001 | Vector + ATT&CK docs |
| Negation or constraint | "Linux kernel privilege escalation, not remote" | IDs you pick from your data | Reranker |

Add 5 to 10 negation or constraint questions on purpose. Without them, reranking may show little gain. Check every expected ID exists in the subset you ingested.

**Comparison table to fill**

| Setup | Recall@5 | Recall@40 | MRR | p50 latency |
| --- | --- | --- | --- | --- |
| Vector only |  |  |  |  |
| Keyword only |  |  |  |  |
| Hybrid (RRF) |  |  |  |  |
| Hybrid + rerank (40 candidates) |  |  |  |  |

Also break results down by question type. Retrieval evals need no LLM calls, so you can run them as often as you like for free.

## Budget and account setup

Expected total: about $1 to $5, all of it for the LLM that writes answers. Everything else fits in free tiers.

| Part | Expected cost |
| --- | --- |
| MongoDB Atlas M0 | Free |
| Voyage embeddings and reranking (voyage-4, rerank-2.5) | Free: 200M free tokens per model. This project uses well under 10M |
| NVD, KEV, ATT&CK, CWE data | Free |
| Daily sync on GitHub Actions (public repo) | Free |
| Hosting: GitHub Pages (frontend) and Cloud Run (API) free tiers | Free |
| LLM for answers (a small model such as Claude Haiku) | About $1 to $5 |

After the free tokens, Voyage costs $0.06 per 1M tokens for voyage-4, $0.02 for voyage-4-lite, and $0.05 for rerank-2.5.

**Protect the budget**

- Set a hard spending limit in your LLM provider's console, e.g. $5.
- Cache LLM responses during development.
- Protect a public demo with per-IP rate limits or an access code, or show a recorded video instead.
- Skip a custom domain. It costs about $10+ a year.

**Setup checklist**

- [ ] Create an Atlas M0 cluster and check its MongoDB version
- [ ] Request an NVD API key (it arrives by email; activate it within 7 days)
- [ ] Get a Voyage AI API key
- [ ] Get an LLM API key and set a spending limit
- [ ] Download the KEV JSON, `enterprise-attack.json`, and the CWE CSV
- [ ] Create the GitHub repo and add the keys as repository secrets
- [ ] Put keys in a local `.env` and add `.env` to `.gitignore`

## Demo and deployment

Serve a static frontend on GitHub Pages that calls a FastAPI backend on Cloud Run. A sample-query mode serves precomputed JSON, so the demo works even when the backend is down or rate limited.

| Part | Where | Holds secrets? |
| --- | --- | --- |
| Frontend (HTML/JS or a static Next.js export) | GitHub Pages, deployed by GitHub Actions | No |
| Sample-query results (10 to 20 queries, precomputed JSON) | GitHub Pages, next to the frontend | No |
| API: retrieval, rerank, LLM answer (FastAPI) | Cloud Run, scales to zero when idle | Yes: MongoDB, Voyage, LLM keys as Cloud Run secrets |
| Data | MongoDB Atlas M0 | n/a |
| Daily sync | GitHub Actions cron | Yes: repository secrets |

**Why not GitHub Pages alone.** Pages serves only static files that run in the visitor's browser. Any API key in them can be read in dev tools. Querying MongoDB, Voyage, and the LLM has to happen on a server.

**Setup notes**

- **CORS:** allow only `https://ivychang04.github.io` in FastAPI's CORS settings.
- **Atlas network access:** Cloud Run has no fixed outgoing IP, so M0 needs `0.0.0.0/0`. Use a dedicated read-only database user for the API.
- **Abuse protection:** per-IP rate limiting on the API and a hard LLM spending cap.
- **Cold starts:** the first request after idle can take a few seconds. Show a loading state.
- **Fallback:** if the API errors or times out, switch the UI to sample-query mode.
- **Video:** record a 2-minute demo for the README. Many recruiters won't click a live link.

## 7-day plan

Each day ends with something that runs. If you fall behind, cut ATT&CK and reranking first. KEV + NVD with hybrid search and an eval is still complete.

1. **Day 1: Ingest and schema.** Accounts and keys. Load KEV into MongoDB with the document schema. Draft 30 to 50 eval questions.
2. **Day 2: Embeddings and vector search.** Build `embed_text` and hashing. Batch embed with Voyage. Create the vector index and run `$vectorSearch` with filters. Add NVD enrichment.
3. **Day 3: Hybrid search.** Create the text index. Write the `$rankFusion` pipeline. Add ATT&CK technique documents.
4. **Day 4: Reranking and generation.** Add Voyage rerank. Write the LLM prompt with citations and a "no match" threshold.
5. **Day 5: Evaluation.** Finish the eval set. Run all four setups and fill the comparison table, by question type too.
6. **Day 6: UI, sync, deploy.** Static UI on GitHub Pages, FastAPI backend on Cloud Run, sample-query JSON fallback. Daily sync job on GitHub Actions. Deploy with spending limits in place.
7. **Day 7: Polish.** README with an architecture diagram, the eval table, design decisions, and credits. Record a demo video.
