-- Dense retrieval: pgvector halfvec(1024) column for BAAI/bge-large-en-v1.5. Idempotent; the HNSW index is built by
-- `secureagent dense-index` after the batched embedding run (bulk-building after loading is much faster than inserting into a live index).
CREATE EXTENSION IF NOT EXISTS vector;
ALTER TABLE units ADD COLUMN IF NOT EXISTS emb halfvec(1024);
