# SecureAgent RAG API image: the application only. The corpus snapshot and PostgreSQL are provided at run time (see docker/README.md).
# Build from the repository root:  docker build -f docker/Dockerfile -t bmaged23/secureagent-rag:0.1.0 .
FROM python:3.12-slim

ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="SecureAgent RAG" \
      org.opencontainers.image.description="Multi-agent RAG API with nine measurable security controls (research prototype)" \
      org.opencontainers.image.source="https://github.com/bmaged23/SecureAgent-RAG" \
      org.opencontainers.image.url="https://github.com/bmaged23/SecureAgent-RAG" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# an editable install keeps the repository layout the code expects (configs/, migrations/, data/build/ next to src/)
COPY pyproject.toml LICENSE ./
COPY src ./src
COPY configs ./configs
COPY migrations ./migrations
RUN pip install -e . && useradd --system --uid 10001 --create-home app \
    && mkdir -p /app/results /app/data/build && chown -R app:app /app/results

USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD python -c "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"

ENTRYPOINT ["secureagent"]
# mock provider by default: no API key is needed and nothing leaves the container; use --provider groq with GROQ_API_KEY for real model calls
CMD ["serve", "--host", "0.0.0.0", "--port", "8000", "--size", "10000", "--provider", "mock"]
