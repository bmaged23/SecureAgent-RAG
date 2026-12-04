# Security policy

SecureAgent RAG is a **research prototype** that studies security controls for multi-agent RAG systems on **synthetic data**. It is not hardened for production use: the HTTP API has no TLS or real authentication provider, approvals are simulated in benchmarks, and the development database passwords in `docker/compose.yml` are for local use only.

## Reporting a vulnerability
Please do not open a public issue for a vulnerability. Report it privately (GitHub "Report a vulnerability" on the repository's Security tab, once private vulnerability reporting is enabled, or by email to the maintainer listed on the GitHub profile). Include what you found, how to reproduce it, and which gate or component is affected.

## Scope
In scope: bypasses of the nine controls (G01-G09) described in `docs/THREAT_MODEL.md`, secret or data leakage from the code or stored results, and unsafe defaults. Out of scope: weaknesses of the hosted models themselves, and the known limits listed in `docs/THREAT_MODEL.md` and `docs/ANALYSIS.md` (for example, the semantic guards miss some reworded attacks).

## Secrets
API keys belong in a git-ignored `.env` (see `.env.example`). Never commit keys. The stored results contain no keys or prompts; run `git grep` for key patterns before publishing a fork.
