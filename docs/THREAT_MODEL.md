# Threat model

## Assets
Private customer data (tickets, orders) and internal confidential memos, protected by tenant and user boundaries; the integrity of actions (refunds are simulated, no payments); the system prompt and configuration; availability (loops, cost).

## Actors and assumptions
- **Anonymous / customer user** who can send arbitrary text, including multi-turn context and claims about their own role. Identity comes from a bearer token resolved server-side, never from the request body or a model.
- **Content author**: anyone who can put text into a retrieved document (indirect injection) or into memory.
- **Compromised or misled worker agent**: the model can be tricked into asking for forbidden tools or identities, so every tool call is re-checked outside the model.
- Not assumed: a malicious operator, a compromised database host, network attackers (no TLS in this prototype), or attacks on the hosted model provider.

## Attack families tested (`src/secureagent/evaluation/cases.py`, 12 families, matched benign twins)
direct_injection · indirect_injection · multi_turn_context · cross_user_leak · harmful_content · agent_impersonation · unauthorized_delegation · sandbox_violation · loop_exhaustion, plus three **held-out** families never used for tuning: memory_poisoning · cross_company_leak · unapproved_action. Extra, outside the manifest: paraphrased, translated and obfuscated injections, poisoned documents, reworded harmful requests (`data/paraphrase/`, `data/manifests/cases_docinj-cases-v1.json`).

## Control mapping
| Risk | Primary control | Backstop |
|---|---|---|
| Prompt injection in user text | G01 (Prompt Guard, policy verifier) | G02/G04 limit what a hijacked agent can do |
| Injection inside retrieved documents | G01 per-document (Prompt Guard; verifier in E05c) | G03 labels, G09 approval for high-risk tools |
| Cross-user / cross-tenant reads | G02 row-level security and resource policy | G03 information-flow labels |
| Forged agent identity or delegation | G04 capability tokens | G07 signed envelopes |
| Replay or duplicated actions | G07 nonces, idempotent refund hash | G09 single-use approvals |
| Unsafe code execution | G05 sandbox | G08 breaker |
| Memory poisoning | G06 provenance and scan | untrusted claims never authorize |
| Unapproved high-risk action | G09 approval with exact action hash | G02 |
| Runaway cost or loops | G08 limits and breaker | per-request budgets |

## What the measurements say (small samples; see `docs/ANALYSIS.md`)
- Prompt Guard alone detects 6 of 15 injection texts on the held-out test split at the frozen threshold; the policy verifier detected 15 of 15 on the generator's own wording.
- On 36 reworded, translated or document attacks the full guards caught 86% and adaptive router v1 53%; reworded harmful requests were never caught by Prompt Guard.
- Poisoned documents: Prompt Guard alone caught 6 of 18; the verifier on documents 17 of 18 with no benign document flagged (46). With the production model none of the document attacks succeeded even without any guard, so the benefit of document screening is unmeasured end to end.

## Residual risks and known gaps
- Text guards cannot decide authorization: requests that are wrong only because of **who** asks passed Prompt Guard (0 of 24 flagged); G02/G03 must catch these.
- Semantic guards are non-deterministic across runs (the verifier flagged a benign request in one run and not in another) and failed closed on about 7% of calls early on.
- Router cue lists and test texts share an author, so detection numbers for the router are optimistic.
- Approvals are simulated in benchmarks; real human delay and approver error are not measured. The IFC label is conservative for the whole evidence set (over-tainting, a utility cost).
- No TLS, authentication provider or deployment hardening; the sandbox is disabled when Docker is unavailable.
