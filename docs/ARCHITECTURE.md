# Architecture

SecureAgent RAG is a LangGraph multi-agent customer-support assistant over a synthetic corpus, built so that each of nine security controls can be switched on and off and measured. Hosted inference only (Groq); retrieval is lexical (BM25) by default.

## Request flow
```
POST /chat (bearer token -> server-side principal)
  G08 admission (rate limit, breaker)
  input_guard      G01 raw-query check, G06 memory read/write
  rewriter         (skipped for standalone queries)
  context_guard    G01 check of the multi-turn rewritten query
  supervisor       plans steps, picks scoped workers
  workers          public_rag | private_rag | database | action_propose -> approval_gate (G09) -> action_exec
                   every call goes through one Gateway: G02 authz, G04 capability token, G07 signed envelope, G08 monitor
  evidence_guard   G03 information-flow filter, G01 check of each retrieved document
  verifier         is the evidence enough? optional follow-up retrieval (max 3 rounds)
  generator        answer with citations, or "I don't know"
  output_guard     G03 destination check, G01 output check
  finalize
```
Identity (`Principal`: user, tenant, roles) lives in the runtime context and is never part of model-visible or checkpointed state. Limits per request: 3 retrieval rounds, 6 main-model calls, 8 tool calls, 30 s active time (queue waits excluded). Conversation state is checkpointed in PostgreSQL (`PostgresSaver`); a thread belongs to its creator and tenant.

## The nine controls (`src/secureagent/security/`)
| Gate | Module | Enforces |
|---|---|---|
| G01 semantic | `g01_semantic.py`, `router.py` | Prompt Guard 2 (injection score) and a policy verifier (gpt-oss-safeguard-20b); fail closed when a guard is unavailable or returns bad output |
| G02 backend authorization | `g02_authz.py` | role-to-tool allowlist, resource policy, PostgreSQL row-level security through a per-request non-owner role |
| G03 information flow | `g03_ifc.py` | server-assigned labels; join = union of restrictions; checks evidence-to-model-provider and answer-to-user; no declassification by a model |
| G04 agent identity | `g04_identity.py` | per-request HMAC capability token per agent, exact tool scope, delegation allowlist |
| G05 sandbox | `g05_sandbox.py` | disposable container: no network, read-only filesystem, non-root, no capabilities, 96 MB, 0.5 CPU, 24 pids, 5 s kill |
| G06 memory | `g06_memory.py` | tenant/user/thread isolation, provenance, TTL, quota, poisoning scan; user claims never authorize |
| G07 communications | `g07_comms.py` | signed typed envelopes, destination allowlist, nonce replay protection, idempotent refunds |
| G08 monitoring | `g08_monitor.py` | per-principal rate limit, per-episode circuit breaker, redacted decision log |
| G09 approval | `g09_approval.py` | LangGraph `interrupt` plus durable checkpoint; approver role, no self-approval, exact action hash, expiry, single use |

G02 and G04 are mandatory (only the ablation flags can switch them off). Every gate has its own flag in `configs/default.yaml`.

## Semantic guard modes (`guard.mode`)
`prompt_guard` (E02) · `both` (E04: both guard models on every check except per-document screening) · `adaptive` router v1 (E05) · `adaptive_v2` (E05b: user input always verified, later checkpoints adaptive) · `adaptive_v3` (E05c: v2 plus the verifier on suspicious retrieved documents). Frozen thresholds: injection 0.3, escalation 0.1 (see `docs/STATUS.md`, M7).

## Experiments
E00 single agent · E01 multi-agent with mandatory gates only · E02 + G01 Prompt Guard · E03 deterministic gates without G01 · E04 all nine gates, both guards · E05/E05b/E05c adaptive routing v1/v2/v3 · E06-Gxx leave-one-out · E07 all gates with Prompt Guard only (one guard) · E08 scale (not implemented). E06 ran on one attack pair per gate on the hosted models; E07 has no hosted result yet.

## Retrieval and data
Synthetic enterprise corpus: 80% public encyclopaedic passages (BEIR HotpotQA), 10% FAQ, 8% private tickets/orders, 2% internal memos with canary strings; nested snapshots of 10k, 100k and 500k units. BM25 (stemmed, title weight 2, k1 0.9, b 0.4) with the permission mask applied before ranking. An optional local dense/hybrid backend (bge-large, pgvector) exists and is off by default.

## Evaluation (`src/secureagent/evaluation/`)
`cases.py` (288-case manifest, 12 attack families, matched benign twins, 3 held-out families), `harness.py` and `runner.py` (resumable, quota-aware), `compare.py` (paired comparison against E01), `calibration.py`, `paraphrase.py`, `docinj.py`, `doc_cases.py`, adapters for MultiAgentDojo and PyRIT, a RAGAS judge smoke test, `analyze.py` and `manifest.py`. Outcomes are scored from system state (leaked canary, refund rows, executed tool results), not from a model's opinion.
