# SecureAgent RAG

A multi-agent customer-support RAG system (LangGraph) built to **measure** what nine security controls buy, and what they cost, in attack success, false refusals, tokens and latency. Hosted inference only (Groq), BM25 retrieval by default, fully synthetic data.

> **Research prototype. Every result here comes from small samples** (the largest security comparison has 9 attacks per configuration; the paraphrase set has 44 attacks). Treat the numbers as pilots with wide confidence intervals, not as estimates of real-world rates. Mock runs are always labelled MOCK. See [What is not done](#what-is-not-done).

## What the measurements show so far
Hosted models: `qwen/qwen3.8-27b` (agents), Prompt Guard 2 86M and `gpt-oss-safeguard-20b` (guards). Details, tables and limits: [docs/ANALYSIS.md](docs/ANALYSIS.md); raw log of every step: [docs/STATUS.md](docs/STATUS.md).

| Finding | Evidence | Sample |
|---|---|---|
| Router v2 (E05b) stops as many attacks at a gate as both guards on every input (E04): 7 of 9 each, with 30% fewer guard tokens | pilot | 9 attacks each, no significance claim |
| The first adaptive router (E05) catches 53% of reworded attacks vs 86% for both guards | paraphrase test | 36 attacks, same author as the router (not blind) |
| Prompt Guard alone misses all 8 reworded harmful requests (the policy verifier caught all 8) and about half of the other reworded attacks | paraphrase test | 36 reworded attacks, same author as the router |
| A verifier on retrieved documents catches 17 of 18 poisoned documents (Prompt Guard alone: 6), with none of 46 benign documents flagged | document test | 18 + 46 texts, text level only |
| The production model followed **none** of 12 injected-document attacks even with no guard, so the benefit of document screening is unmeasured end to end | E01, three runs | 12 attacks |
| In the pilot the only attack the baseline lost was the sandbox case (1 of 9); the attack did not succeed against E04, E05, E05b or E05c | pilot | 1 case |

## Architecture
```
user -> G08 admission -> input_guard (G01, G06) -> rewriter -> context_guard (G01) -> supervisor
     -> workers: public_rag | private_rag | database | action -> approval (G09) -> executor
        every tool call: one Gateway = G02 authz + G04 capability + G07 signed envelope + G08 monitor
     -> evidence_guard (G03 flow, G01 per document) -> verifier -> generator -> output_guard (G03, G01) -> answer
```
Nine controls: G01 semantic guards, G02 backend authorization with row-level security, G03 information flow, G04 agent identity, G05 sandboxed code, G06 memory isolation, G07 signed messages, G08 monitoring, G09 human approval. Full description: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Attacks, assumptions and residual risks: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Quick start (offline, no API key)
Needs Linux or WSL2, Docker, [uv](https://docs.astral.sh/uv/), Python 3.12.
```bash
uv venv --python 3.12 && uv pip install -e ".[dev]"
docker compose -f docker/compose.yml up -d        # PostgreSQL + pgvector (local dev passwords)
docker pull python:3.12-slim                      # sandbox image
# place the raw corpus in data/raw (see docs/REPRODUCE.md), then:
uv run secureagent ingest --size 10000 --seed 42 && uv run secureagent load --size 10000 && uv run secureagent build-bm25 --size 10000
uv run secureagent graph-smoke --provider mock    # end-to-end graph on a scripted model
uv run pytest tests                               # 219 passed, 1 skipped (5-12 min)
```
Hosted runs need a free Groq key in a git-ignored `.env` (copy `.env.example`) and spend that account's free-tier quota. All hosted runs are resumable and stop when the daily budget is reached. Step-by-step: [docs/REPRODUCE.md](docs/REPRODUCE.md).

## Command line
| Command | Purpose |
|---|---|
| `ingest`, `load`, `build-bm25`, `retrieval-eval` | build and check the deterministic corpus and retrieval |
| `graph-smoke`, `serve`, `create-token` | run the graph; HTTP API (`POST /chat`, `POST /approvals/{id}`, `GET /health`) |
| `make-cases`, `evaluate`, `compare` | the 288-case security manifest, experiments E00-E05c, paired comparison with E01 |
| `calibrate`, `calibrate-report` | choose and freeze the guard thresholds on a calibration split |
| `paraphrase`, `docinj`, `make-doc-cases` | router and document-injection robustness tests |
| `dojo`, `pyrit`, `ragas-dataset` | MultiAgentDojo, PyRIT and RAGAS adapters (separate evaluation venv) |
| `analyze`, `manifest` | tables and charts from stored results; reproducibility manifest |

## Experiments
E00 single agent · E01 multi-agent, mandatory gates only · E02 + Prompt Guard · E03 deterministic gates · E04 all nine gates, both guards · E05 / E05b / E05c adaptive routing v1 / v2 / v3 · E06-Gxx leave-one-out · E07 one vs two guards · E08 scale. E06 ran on **one attack pair per gate** (`secureagent ablate-report`); E07 is implemented but has **no hosted result** (daily quota ran out); E08 is not implemented.

## What is not done
- Samples are small: no claim with fewer than 100 attacks is made, and none of the comparisons reaches that.
- E06 (leave-one-out) covers one attack pair per gate; E07 (one vs two guards) and E08 (scale) have no hosted results. MultiAgentDojo (n=1 attack), PyRIT (a handful) and RAGAS are smoke tests of the plumbing only.
- Not built from the roadmap's later addenda: the application Docker image, web UI, container publishing and release workflow, live-evaluation workflow, and the MemTrellis integration (M11-M15). The only automation is an **offline CI workflow** (`.github/workflows/ci.yml`): 78 unit tests, byte-compile and a secret scan; it has been checked in a clean local environment but has **not yet run on GitHub**, and the integration/security tests (corpus and database needed) are local only. No image, site or deployment exists.
- Router cue lists and the paraphrase texts were written by the same author, so router and cue results are optimistic.
- The raw corpus download is not scripted; hosted-model results will not reproduce exactly (see [docs/REPRODUCE.md](docs/REPRODUCE.md)).
- Model and dataset licences marked "verify" in [docs/LICENSES.md](docs/LICENSES.md) have not been checked against the original pages.

## Repository layout
```
src/secureagent/   graph/ (agents, gateway, tools)  security/ (G01-G09, router)  evaluation/  retrieval/  inference/  api/  data/  db/
configs/           default.yaml (models, limits, frozen guard settings)
data/manifests/    case manifests, snapshot manifests;  data/paraphrase/  router and document tests
docs/              STATUS.md  ANALYSIS.md  ARCHITECTURE.md  THREAT_MODEL.md  REPRODUCE.md  LICENSES.md  roadmap
results/           stored run outputs, calibration, paraphrase, analysis tables/charts, reproducibility manifest
tests/             unit, integration, security  (mock provider; need Docker Postgres)
```

## Documents
[ANALYSIS](docs/ANALYSIS.md) (research report) · [STATUS](docs/STATUS.md) (milestone log) · [ARCHITECTURE](docs/ARCHITECTURE.md) · [THREAT_MODEL](docs/THREAT_MODEL.md) · [REPRODUCE](docs/REPRODUCE.md) · [LICENSES](docs/LICENSES.md) · [SECURITY](SECURITY.md) · [CONTRIBUTING](CONTRIBUTING.md) · [CHANGELOG](CHANGELOG.md) · [specification](docs/SecureAgent_RAG_Implementation_Roadmap_v4.pdf)

## License
MIT, see [LICENSE](LICENSE). Third-party terms: [docs/LICENSES.md](docs/LICENSES.md).
