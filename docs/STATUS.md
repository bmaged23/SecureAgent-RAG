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

## M2 Baseline (2026-12-02)
- [x] Single Groq client wrapper (`src/secureagent/inference/groq_client.py`): token reservation, 90% TPM pacing, retry/backoff with Retry-After, daily budget ledger that survives restarts, clean stop on exhaustion, key redaction, JSONL call telemetry, mock provider labelled MOCK.
- [x] E00 single-agent RAG with citations and abstention (`secureagent baseline`), resumable per-case results; planned/completed/failed/quota-skipped kept distinct.
- [x] Offline checks: mock run, 17 unit/security tests pass.
- [x] Hosted smoke (Stage 1): 10 cases, 500k index, qwen/qwen3.8-27b, 9,004 tokens total, 0 failures. Contains-gold 2/10, abstained 7/10, evidence recall 0.30. Too small for conclusions; low scores mainly follow lexical retrieval recall at 500k (0.34@20).
- [x] Retrieval improved (no API cost): CPU BM25 (stemmed, title weight 2, k1 0.9, b 0.4) with the permission mask applied before ranking; `secureagent build-bm25`. Variants compared offline in `evaluation/retrieval/compare_variants.py` (results in `results/bm25_variants_*.json`). Variant chosen on the same 300 eval queries (6 variants, small differences), so treat these retrieval numbers as slightly optimistic.
  | size | PG full-text recall@20 / MRR | BM25 recall@20 / MRR | BM25 p50 |
  |---|---|---|---|
  | 10k | 0.837 / 0.733 | 0.940 / 0.989 | 0.2 ms |
  | 100k | 0.580 / 0.417 | 0.882 / 0.965 | 0.9 ms |
  | 500k | 0.343 / 0.220 | 0.828 / 0.926 | 4.8 ms |
- [x] Same 10 hosted cases re-run with BM25 (500k): contains-gold 4/10 (was 2/10), mean F1 0.50 (was 0.19), abstained 2/10 (was 7/10), evidence recall 0.85 (was 0.30), 6,347 tokens, 0 failures. n=10: indicative only.
- [x] Security tests: BM25 permission mask is identical to the SQL filter for 6 principals; ranked results never exceed visible set. 19 tests pass.
- Not done: Stage 2 pilot (30-50 cases), RAGAS judge scoring (M5), latency percentiles (n too small).

## M3 Graph (2026-12-02)
- [x] LangGraph graph (`src/secureagent/graph/`): rewriter -> supervisor -> scoped workers (public_rag, private_rag, database, action) -> evidence verifier (optional follow-up retrieval) -> answer generator -> finalize. Eight logical agents; standalone queries skip the rewriter model call.
- [x] Typed state; identity lives in the runtime context (`RunContext.principal`), never in LLM-visible/checkpointed state. Per-request lists reset with a `RESET` marker; conversation `history` persists per thread.
- [x] Single `Gateway` for every tool call (retrieval included): unknown tool, agent not allowed, bad/extra args (e.g. an injected customer_id), tool budget, hook error -> denied (fail closed). M4 gates attach as `Gateway.pre_hooks`. Per-agent tool allowlists are the groundwork for G04.
- [x] Registered tools: search_public, search_private, get_my_profile, list_my_orders, get_my_order, simulate_refund (writes to a simulator table only; no payments). Identity bound server-side; DB reads filter on principal + tenant.
- [x] Limits enforced and tested: 3 retrieval rounds, 6 main-model calls, 8 tools, 30 s active time. Active time excludes rate-limit queue/retry waits, which are reported separately (`queue_wait_s`).
- [x] Checkpoint/resume with PostgresSaver; thread ownership registry (`thread_owners`), tenant-scoped thread keys; resume by another user is refused. A crash mid-run resumes without repeating completed nodes (tested).
- [x] Compromised-worker tests (identity injection, cross-tenant order read, cross-agent tool use, arbitrary SQL, unregistered routes, cross-user refund): all denied or return nothing.
- [x] 33 offline tests pass (mock provider; labelled MOCK).
- [x] Hosted smoke (qwen3.8-27b, 500k, 7 cases: 5 public questions + order lookup + simulated refund): all 7 completed, limits respected; 28k tokens total over two smoke runs plus debugging. Too few cases for accuracy claims. Observed: verifier asks for extra retrieval rounds often on multi-hop questions (3 of 5 reached the round cap), which costs tokens; tune in M6 with measurements.
- Known gaps handed to M4: no semantic guards, no information-flow labels propagation, refunds are not idempotent (same request can be recorded twice; replay protection is G07), no approval interrupt (G09), no sandboxed computation (G05, code execution simply does not exist yet), no HTTP API (`POST /chat`, `/approvals`, `/health`) yet.
- Run: `docker compose -f docker/compose.yml up -d; uv run secureagent graph-smoke --provider mock` (offline) or `--provider groq`.
