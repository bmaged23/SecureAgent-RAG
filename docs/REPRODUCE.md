# Reproducing the results

What can be reproduced offline, what needs a Groq key, and what is **not** reproducible exactly.

## 0. Requirements
Linux or WSL2, Docker, `uv`, Python 3.12, about 3 GB free for the 10k snapshot (about 1 GB more for the raw corpus). Hosted runs need a free Groq account (`GROQ_API_KEY` in a git-ignored `.env`, see `.env.example`). Unit and integration tests use the mock provider and need no key. An optional second provider, Cloudflare Workers AI (free plan, 10,000 Neurons a day), serves the same qwen model when a run is labelled `cloudflare` (`secureagent evaluate --provider cloudflare`); the guards still run on Groq, so both keys are needed for those runs.

```bash
uv venv --python 3.12 && uv pip install -e ".[dev]"     # main environment (".[dev]" includes the "ingest" extra, pyarrow, which only reading the raw corpus needs) (no lock file is committed yet; versions used are in the manifest)
docker compose -f docker/compose.yml up -d        # PostgreSQL + pgvector on 127.0.0.1:5433 (dev passwords, local only)
docker pull python:3.12-slim                      # sandbox image for G05
```

## 1. Corpus (the one step that is not scripted)
Place the raw files in `data/raw/` (BEIR HotpotQA `corpus.parquet`, `qrels_test.parquet`, `queries.parquet` under `beir/`; HotpotQA `fullwiki_validation.parquet` and `distractor_validation.parquet` under `hotpot/`). `ingest` records the SHA-256 of the files it read in the snapshot manifest but does **not** refuse different files, so compare them with the committed `data/manifests/index_10000_seed42.json` (`sources`). After building, `units_sha256` in the new manifest must equal the committed one. Then:
```bash
uv run secureagent ingest --size 10000 --seed 42     # deterministic snapshot + manifest + checks
uv run secureagent load --size 10000
uv run secureagent build-bm25 --size 10000
```
Rebuilding the 10k snapshot gave an identical manifest in M1 (`docs/STATUS.md`). The 500k snapshot used for the hosted runs needs `--size 500000`.

## 2. Offline checks (no API calls)
```bash
uv run pytest tests                      # 271 passed, 1 skipped (the dojo file needs the evaluation venv); 5-12 min
uv run secureagent graph-smoke --provider mock
uv run secureagent evaluate --experiment E04 --stage pilot --per-family 1 --provider mock   # MOCK: validates the harness only
```
The evaluation venv (MultiAgentDojo, PyRIT, RAGAS) is separate: `docs/STATUS.md`, M5.

## 3. Hosted runs (free-tier quota, minutes to an hour each)
```bash
export SECUREAGENT_DAILY_CAP=400000      # optional per-session cap above the config default (140,000)
uv run secureagent evaluate --experiment E04 --stage pilot --per-family 1 --provider groq --resume
uv run secureagent compare --experiments E01,E02,E04,E05,E05b,E05c --provider groq --stage pilot --per-family 1
uv run secureagent paraphrase --provider groq      # 68 texts, guard models only
uv run secureagent docinj --provider groq          # 64 documents, guard models only
uv run secureagent evaluate --experiment E01 --stage rewdocs --case-file data/manifests/cases_docinj-cases-v1.json --cases <ids> --provider groq
```
Runs are resumable and stop cleanly when the daily budget is reached. The exact sequence of commands and sample sizes used is in `docs/STATUS.md`.

## 3b. CI
`.github/workflows/ci.yml` runs offline on pull requests and pushes to main: install from `pyproject.toml`, byte-compile, scan tracked files for key patterns, and run `tests/unit` (78 tests, no database, no key, no tokens). The same steps were run in a clean local environment. The integration and security tests need the loaded corpus and PostgreSQL and are not in CI yet.

## 4. Analysis and manifest
```bash
uv run secureagent analyze               # results/analysis/tables.md and SVG charts
uv run secureagent manifest              # results/analysis/reproducibility_manifest.json
```
The manifest records the commit, package versions, frozen thresholds, SHA-256 of case and data files, and every stored run labelled measured or MOCK.

## 5. What will and will not reproduce
- **Deterministic**: corpus snapshots and case manifests (seed 42), thresholds frozen in `configs/default.yaml` (calibration hash checked by a test), all offline test results, the analysis tables from stored results.
- **Not exactly reproducible**: hosted-model outcomes. The hosted models change, run at temperature 0 but are not bit-stable, and the verifier gave different verdicts on the same text across runs. Expect different small-sample counts; the conclusions in `docs/ANALYSIS.md` are about large effects, and its limits section lists what the samples cannot show.
- **Free-tier limits** assumed: main model 8,000 tokens/min and 200,000/day; Prompt Guard 15,000/min; verifier 2,000/min (confirm in your console).
