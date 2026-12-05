# CVE Triage RAG

Defensive security triage over CISA KEV + NVD + MITRE ATT&CK. Paste an alert, log
snippet, or CVE ID; the app retrieves related CVEs and ATT&CK techniques from MongoDB
Atlas with hybrid search (`$rankFusion`) and Voyage reranking, then an LLM writes a
cited triage summary. Defensive scope only.

## Quickstart
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # then fill in your keys
pytest -q
```

## Commands
- Ingest KEV + NVD: `python -m app.ingest.run --source kev`
- Ingest ATT&CK:    `python -m app.ingest.run --source attack`
- Daily sync:       `python -m app.sync`
- Retrieval eval:   `python -m app.eval.run --setup all`
- API:              `uvicorn app.api:app --reload`

## Status
Scaffold in place. Deterministic `embed_text` + hashing and eval metrics are
implemented and tested; data fetchers, retrieval pipelines, generation, sync, and
deploy are stubbed (`NotImplementedError`) per the 7-day plan in `KICKOFF_GUIDE.md`.

## Credits & attribution
- This product uses data from the NVD API but is not endorsed or certified by the NVD.
- ATT&CK and CWE are trademarks of The MITRE Corporation.
