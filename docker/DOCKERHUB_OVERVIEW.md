**Source code, documentation and results: https://github.com/bmaged23/SecureAgent-RAG**

# SecureAgent RAG

A multi-agent customer-support RAG API (LangGraph) built to **measure** what nine security controls buy, and what they cost, in attack success, false refusals, tokens and latency. The repository holds the evaluation, the charts and an interactive request-flow page; this image runs the API.

> **Research prototype.** All data is synthetic. Every published result comes from small samples (the largest security comparison has 9 attacks per configuration), so read them as pilots, not as real-world rates. Not for production or for the open internet.

## Quick start
```bash
git clone https://github.com/bmaged23/SecureAgent-RAG && cd SecureAgent-RAG
# build a corpus snapshot once (see docs/REPRODUCE.md), then:
docker compose -f docker/compose.app.yml up -d postgres
docker compose -f docker/compose.app.yml run --rm api load --size 10000
docker compose -f docker/compose.app.yml up -d api
curl http://127.0.0.1:8000/health
```
Or run the image alone against your own PostgreSQL:
```bash
docker run --rm -p 127.0.0.1:8000:8000 \
  -e SECUREAGENT_DSN=postgresql://USER:PASS@HOST:5432/secureagent \
  -e SECUREAGENT_RT_DSN=postgresql://app_runtime:PASS@HOST:5432/secureagent \
  -v "$PWD/data/build:/app/data/build:ro" bmaged23/secureagent-rag:0.1.0
```

## What it does
`POST /chat` answers questions over a synthetic knowledge base with citations; every request passes nine controls: semantic guards, backend authorization with row-level security, information-flow labels, per-agent identity, a code sandbox, memory isolation, signed messages, monitoring and human approval for actions. `POST /approvals/{id}` lets an approver confirm a held action. `GET /health` reports status.

## What is in the image
The application only. **Not included:** the corpus and its index (the passages are CC BY-SA licensed and about 1 GB raw), a database, model weights and API keys. You mount a built snapshot and provide PostgreSQL (pgvector image recommended).

## Tags
| Tag | Meaning |
|---|---|
| `0.1.0` | first release |
| `latest` | the most recent release |

## Configuration
| Variable | Default | Meaning |
|---|---|---|
| `SECUREAGENT_DSN` / `SECUREAGENT_RT_DSN` | none | PostgreSQL connections (owner role / per-request runtime role) |
| `--provider` | `mock` | `mock` = scripted answers, no key, nothing leaves the container; `groq` = real model calls with `GROQ_API_KEY` |
| `--size` | `10000` | which snapshot to serve |

Port `8000`. Runs as a non-root user. Health check on `/health`.

## Security notes
Use the `mock` provider unless you accept sending prompts to Groq. The code sandbox needs host Docker access and is **disabled in this image** (the other eight controls still apply). Compose files use development passwords; change them.

## Links
- Documentation: https://github.com/bmaged23/SecureAgent-RAG#readme
- API guide: https://github.com/bmaged23/SecureAgent-RAG/blob/main/src/secureagent/api/README.md
- Evaluation and results: https://github.com/bmaged23/SecureAgent-RAG/blob/main/src/secureagent/evaluation/README.md
- Threat model: https://github.com/bmaged23/SecureAgent-RAG/blob/main/docs/THREAT_MODEL.md
- Issues and security reports: https://github.com/bmaged23/SecureAgent-RAG/issues

MIT licence. Third-party terms: https://github.com/bmaged23/SecureAgent-RAG/blob/main/docs/LICENSES.md
