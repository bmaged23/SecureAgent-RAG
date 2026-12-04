# Changelog

All notable changes. Dates are 2026. The project has no tagged release yet.

## 0.1.0 (unreleased, 2026-12-04)
- M0 feasibility, M1 deterministic corpus (10k/100k/500k snapshots), M2 single-agent baseline (E00) with BM25 retrieval, M3 LangGraph multi-agent graph, M4 nine security gates G01-G09 with HTTP API.
- M5 evaluation harness (custom cases, MultiAgentDojo and PyRIT adapters, RAGAS smoke test), M6 pilot, M7 router calibration with frozen thresholds (injection 0.3, escalation 0.1).
- Paraphrase test: adaptive router v1 (E05) loses reworded attacks; router v2 (E05b) always verifies the user's input.
- Verifier JSON error retry; document-injection measurements; router v3 (E05c) with document screening; end-to-end reworded-document cases (the baseline model ignored all of them).
- M9 analysis tables and charts; M10 release documents, licence inventory and reproducibility manifest.
- E06 leave-one-out on one attack pair per gate (hosted, partial: daily quota), E07 implemented, `ablate-report`.
- `secureagent figures`: animated SVG figures in `docs/img/` and a generated results section in the README; licence check recorded in `docs/LICENSES.md`.
- Offline CI workflow and Dependabot config (unit tests only; not yet run on GitHub).
- Not built: Docker application image, web UI, CI/CD workflows, MemTrellis integration (M11-M15 of the roadmap addendum); E07 and E08 have no hosted result.
