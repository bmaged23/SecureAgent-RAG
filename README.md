# SecureAgent RAG

Reproducible enterprise customer-support multi-agent RAG system (LangGraph) that measures the security, utility, latency and resource trade-offs of nine security controls (G01–G09), plus adaptive security routing. Hosted LLM inference only (Groq), lexical (BM25) retrieval by default with an optional local dense/hybrid backend, synthetic data.

> **Work in progress.** This project is under active construction. The code runs and is tested, but **no result in this repository is a final research finding**: so far only mock runs and very small hosted smoke runs (n=1 to 3) exist. Do not cite any number here as a measured effect of the security controls yet.

**Status (2026-12-03):** milestones M0-M5 are done (feasibility, data, baseline, graph, nine security gates, evaluation harness with MultiAgentDojo, PyRIT and RAGAS adapters). Next: M6 pilot. See [docs/STATUS.md](docs/STATUS.md) for what is measured, what is mock and what is not done yet.

**Known deviation from the specification:** an optional local dense retrieval backend (bge-large, pgvector HNSW) exists alongside the specified BM25 retrieval. It is off by default.

## Source specification
- [docs/SecureAgent_RAG_Implementation_Roadmap_v4.pdf](docs/SecureAgent_RAG_Implementation_Roadmap_v4.pdf) (text copy: `.txt` alongside)

## Milestones
M0 Feasibility · M1 Data · M2 Baseline · M3 Graph · M4 Security · M5 Evaluation · M6 Pilot · M7 Adaptive router · M8 Ablation/scale · M9 Analysis · M10 Release
