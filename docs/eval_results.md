# Retrieval Eval Results

Eval set: 40 questions. `python -m app.eval.run --setup all`.

## Overall

| Setup | Recall@5 | Recall@40 | MRR | p50 latency (s) |
| --- | --- | --- | --- | --- |
| Vector only | 0.825 | 0.925 | 0.662 | 0.58 |
| Keyword only | 0.850 | 0.975 | 0.713 | 0.18 |
| Hybrid (RRF) | 0.825 | 1.000 | 0.696 | 0.19 |
| Hybrid + rerank (40 cand.) | 1.000 | 1.000 | 0.835 | 31.12 |

## Recall@5 by question type

| Type | n | Vector only | Keyword only | Hybrid (RRF) | Hybrid + rerank (40 cand.) |
| --- | --- | --- | --- | --- | --- |
| cross-type | 5 | 0.800 | 0.800 | 0.800 | 1.000 |
| exact | 5 | 0.200 | 1.000 | 0.400 | 1.000 |
| fuzzy | 15 | 0.933 | 0.867 | 0.933 | 1.000 |
| mixed | 8 | 1.000 | 0.750 | 0.875 | 1.000 |
| negation | 7 | 0.857 | 0.857 | 0.857 | 1.000 |

## Notes

- All setups search across both CVE and ATT&CK technique documents (no `doc_type` filter) -- the realistic triage setting.
- Hybrid + rerank reranks all 40 hybrid candidates, so its recall@40 equals hybrid's; the gains are in recall@5 and MRR (ordering within the shortlist).
- **Latency caveat:** p50 latency reflects the free Voyage tier's ~3 req/min throttle, not production speed. The rerank setup's large median is almost entirely rate-limit backoff; the actual rerank call adds a few hundred ms. With a paid Voyage key every setup is sub-second.
- recall@k = share of questions whose correct doc is in the top k; MRR = mean of 1/rank of the first correct doc.

