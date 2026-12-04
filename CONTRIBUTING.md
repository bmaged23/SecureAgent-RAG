# Contributing

Thanks for your interest. This is a research repository: **every number in the docs must trace to a stored result, and mock results must stay labelled MOCK.**

- Set up: see `README.md` (Docker Postgres, `uv`, Python 3.12).
- Run the offline tests before sending a change: `pytest tests` (needs the Docker Postgres and the `python:3.12-slim` image for the sandbox tests). A full run takes 5-12 minutes.
- Do not weaken a security gate to make a test pass; add a test for the case instead. Mandatory gates (G02, G04) cannot be switched off outside the ablation flags.
- Do not commit keys, `.env`, or the downloaded corpus (`data/raw`, `data/build`).
- Report incomplete experiments honestly, with sample sizes and confidence intervals. No claim from fewer than 100 attacks.
- Hosted runs spend free-tier quota of a third-party provider; do not add runs that execute automatically.
