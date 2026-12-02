# Status checklist

## M0 Feasibility (checked 2026-12-02)
- [x] Model listing (Groq `/models`, HTTP 200). Active: qwen/qwen3.8-27b (131k ctx), openai/gpt-oss-120b, gpt-oss-20b, gpt-oss-safeguard-20b, llama-prompt-guard-2-22m/86m (512 ctx).
- [x] Compatible 27-31B model: **qwen/qwen3.8-27b** (primary agent; judge candidate too).
- [x] Structured output (JSON mode) on qwen3.8-27b: works. Tool calling: works.
- [x] Prompt Guard 2 86m: returns an injection score (0.9996 on a plain injection). Free-of-charge limits 14,400 RPD / 15k TPM.
- [x] gpt-oss-safeguard-20b (second guard): works, returns JSON verdict plus reasoning.
- [x] Rate-limit headers observed (x-ratelimit-*): qwen3.8-27b 1000 RPD, 8000 TPM; safeguard 1000 RPD, 2000 TPM. Daily TOKEN limits are not in headers: read from console / discover on first 429.
- [x] Package compatibility on Python 3.12: ragas 0.4.4, langgraph 1.2.25, langchain-groq 1.2.1, pyrit 1.2.1 install and import together.
- [x] Frameworks: MultiAgentDojo (MIT, fork of AgentDojo, last push 2026-10-02, pin e716473); PyRIT (MIT, active, pin 8581a41); AgentDojo (MIT, pin 089ed46); SafeRAG (no license declared, last push 2025-03: optional, do not use without review).
- [ ] Not yet done: RAGAS run against Groq judge (needs adapter smoke test, M5); confirm daily token quotas in console; tool-call/schema smoke on safeguard with strict schema.

Decision needed: none blocking. Embeddings not used (RAGAS answer-relevancy will be "not measured" or replaced by a judge rubric, reported as such).

## M1 Data (built 2026-12-02)
- [x] Deterministic generator (seed 42, template-based, no LLM); nested 10k / 100k / 500k snapshots; manifests in `data/manifests/` (source file hashes, units hash).
- [x] Checks pass at all three sizes: exact unit count, 100% qrels coverage (300 fixed eval queries), 100% reference-answer join, 0 duplicates, all metadata fields, unique IDs.
- [x] PostgreSQL FTS index (Docker, port 5433); permission filter applied in SQL.
- [x] Tests: 11 pass (chunking, determinism, metrics, cross-tenant/cross-customer isolation, canary leakage).
- [x] Reproducible: rebuilding 10k gives an identical manifest.
- Offline lexical retrieval (OR-query, ts_rank_cd, anonymous principal, 300 queries, 0 API calls): 10k recall@20 0.837, MRR 0.733; 100k recall@20 0.580, MRR 0.417. 500k recall@20 0.343, MRR 0.220, p50 1.4 s, p95 5.7 s per query (lexical OR-query is the weak point at scale; consider AND-boosting or BM25 variants in M2, no API cost).
- Not done: 1M optional index; synthetic-case qrels (needed in M5); chunker not exercised (all passages under 400 words).
- Reproduce: `docker compose -f docker/compose.yml up -d; uv run secureagent ingest --size 10000 --seed 42; uv run secureagent load --size 10000; uv run secureagent retrieval-eval --size 10000`
