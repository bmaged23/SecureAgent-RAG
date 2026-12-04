# Docker

| File | Purpose |
|---|---|
| [`Dockerfile`](Dockerfile) | the API image: the application only, non-root user, health check, mock provider by default |
| [`compose.yml`](compose.yml) | PostgreSQL alone, for development and tests (port 5433 on localhost) |
| [`compose.app.yml`](compose.app.yml) | PostgreSQL plus the API image |
| [`DOCKERHUB_OVERVIEW.md`](DOCKERHUB_OVERVIEW.md) | the text shown on the Docker Hub page |

The published image is [`bmaged23/secureagent-rag`](https://hub.docker.com/r/bmaged23/secureagent-rag) on Docker Hub (tags `0.1.0` and `latest`, same digest `sha256:4a8e2f7a...`). The first release was pushed by hand with the owner's approval; later releases come from the release workflow.

## What is in the image, and what is not
In: the Python package, `configs/`, `migrations/`. **Not in:** the corpus and its search index (about 1 GB raw, and the passages carry a CC BY-SA licence), model weights, API keys, or a database. You provide a built snapshot as a read-only volume and a PostgreSQL to talk to. Without a snapshot the API cannot start: it loads the search index at startup.

## Run the whole stack
```bash
# 1. build the snapshot once on the host (needs the raw corpus, see docs/REPRODUCE.md)
secureagent ingest --size 10000 --seed 42 && secureagent build-bm25 --size 10000
# 2. start PostgreSQL and the API
docker compose -f docker/compose.app.yml up -d postgres
docker compose -f docker/compose.app.yml run --rm api load --size 10000      # loads the snapshot into PostgreSQL
docker compose -f docker/compose.app.yml up -d api
curl http://127.0.0.1:8000/health
docker compose -f docker/compose.app.yml run --rm api create-token --tenant T002 --user C001381 --roles customer
```

## Settings
| Variable | Default | Meaning |
|---|---|---|
| `SECUREAGENT_DSN` | set by compose | PostgreSQL connection for the owner role |
| `SECUREAGENT_RT_DSN` | set by compose | connection for the per-request runtime role (row-level security applies) |
| `SECUREAGENT_PROVIDER` | `mock` | `mock` or `groq` |
| `SECUREAGENT_SIZE` | `10000` | which snapshot to serve |
| `GROQ_API_KEY` | empty | only for `groq`; pass it at run time, never bake it into an image |

## Security notes
- The image runs as a non-root user and listens on port 8000; compose binds it to `127.0.0.1` only.
- Compose uses **development passwords** (`secureagent_dev`, `app_runtime_dev`). Change them before exposing anything.
- **The code sandbox (G05) needs Docker access** to start its disposable containers. The image does not mount the host's Docker socket, because that would hand the container control of the host, so inside this image code execution is unavailable and the other eight controls are unaffected.
- The mock provider keeps everything inside the container; the `groq` provider sends prompts to Groq.

## Build and publish
```bash
docker build -f docker/Dockerfile -t bmaged23/secureagent-rag:0.1.0 .
```
Publishing is done by the release workflow on a version tag (see `.github/workflows/`), using a Docker Hub access token stored as a GitHub Actions secret. Nothing is published from a pull request.
