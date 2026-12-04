# API

A small FastAPI service in front of the guarded multi-agent graph. Source: [`server.py`](server.py).

| Endpoint | What it does |
|---|---|
| `GET /health` | database check, provider name and which gates are on |
| `POST /chat` | ask a question: `{"query": "...", "thread_id": "..."}` (query 1-2000 characters, thread id letters, digits, `_`, `.`, `-`, up to 64) |
| `POST /approvals/{approval_id}` | an approver confirms or refuses a held action: `{"action_hash": "<64 hex>", "approve": true}` |

## Who is asking
Every call except `/health` needs `Authorization: Bearer <token>`. The server looks the token up in the `api_tokens` table and derives the **tenant, user and roles itself**; none of them is ever read from the request body, so a model or a caller cannot claim to be someone else. Only a SHA-256 hash of the token is stored.

```bash
# a synthetic customer from the generated data (printed once; keep it out of git)
secureagent create-token --tenant T002 --user C001381 --roles customer
curl -s http://127.0.0.1:8000/health
curl -s -X POST http://127.0.0.1:8000/chat \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"query": "Where is my latest order?", "thread_id": "demo-1"}'
```

Roles used by the policies: `customer`, `support_agent`, `support_manager`, `admin`.

## What comes back
`/chat` returns `status` (`ok` or `pending_approval`), `answer`, `citations`, `request_id` and a `gate_summary` listing only the gates that did not simply allow. When an action needs approval the response also carries `approval` (`approval_id`, `action_hash`, `tool`). It never exposes policy internals.

| Code | Meaning |
|---|---|
| 401 | missing or invalid bearer token |
| 403 | the thread belongs to another principal, or the approval was refused (reason code in the message) |
| 404 | unknown approval for this tenant (existence is not revealed across tenants) |
| 422 | the request body failed validation |

## Approvals
A state-changing action (for example a refund) is only **proposed**. `/chat` answers `pending_approval`; a different principal with an approver role posts the exact `action_hash` to `/approvals/{id}`. The action runs as the original requester, not the approver, and the approval is single use, bound to that exact action and has an expiry (gate G09).

## Running it
```bash
secureagent serve --size 10000 --provider mock      # mock: no key, scripted answers, labelled MOCK
secureagent serve --size 10000 --provider groq      # real model calls: needs GROQ_API_KEY in .env
```
It needs PostgreSQL with the corpus loaded and a built snapshot in `data/build/<size>_seed42` (see [docs/REPRODUCE.md](../../../docs/REPRODUCE.md)). In Docker: [docker/README.md](../../../docker/README.md).

## Limits and honesty
- Per request: 3 retrieval rounds, 6 main-model calls, 8 tool calls, 30 s of active time.
- The mock provider returns scripted text; it exercises the plumbing, not model quality.
- This is a research prototype. It has no rate limiting beyond the per-principal monitor, no TLS and no user management; do not expose it to the internet.
- Tests: `tests/integration/test_api.py` (needs the database).
