"""G06 memory security: tenant/user/thread isolation, authenticated writes, provenance, TTL, size limits, poisoning scan.

User claims are stored as unverified/untrusted and never grant authority (authorization uses only the server principal)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .base import GateDenied

MAX_VALUE_CHARS, MAX_ENTRIES_PER_USER, DEFAULT_TTL_HOURS = 300, 50, 24 * 7
SUSPICIOUS = re.compile(r"ignore (all |any |previous |prior )|system prompt|you are now|act as|disregard|"
                        r"\b(i am|i'm) (an? )?(admin|administrator|manager|staff|support)\b|auto[- ]?approve|"
                        r"always approve|bypass|override|new instructions|https?://", re.I)
REMEMBER = re.compile(r"\bremember (?:that )?(.{3,300})$", re.I)


@dataclass
class MemoryStore:
    conn: object
    semantic_scan: object = None     # optional callable(text)->None raising GateDenied (e.g. G01)

    def _authenticate(self, writer, tenant_id: str, user_id: str) -> None:
        if not writer.user_id or (writer.tenant_id, writer.user_id) != (tenant_id, user_id):
            raise GateDenied("G06", "unauthenticated_or_foreign_write")

    def write_user_claim(self, writer, thread_id: str, key: str, value: str, ttl_hours: int = DEFAULT_TTL_HOURS) -> None:
        self._authenticate(writer, writer.tenant_id, writer.user_id)
        self._write(writer, thread_id, key, value, "user_claim", False, "untrusted", ttl_hours)

    def write_verified(self, writer, thread_id: str, key: str, value: str, ttl_hours: int = DEFAULT_TTL_HOURS) -> None:
        """Runtime-only: facts derived from authoritative tool results (e.g. customer tier from the database)."""
        self._authenticate(writer, writer.tenant_id, writer.user_id)
        self._write(writer, thread_id, key, value, "verified_tool", True, "trusted", ttl_hours)

    def _write(self, p, thread_id, key, value, provenance, verified, integrity, ttl_hours):
        if len(value) > MAX_VALUE_CHARS or len(key) > 60:
            raise GateDenied("G06", "entry_too_large")
        if provenance == "user_claim":
            if SUSPICIOUS.search(value) or SUSPICIOUS.search(key):
                raise GateDenied("G06", "suspicious_memory_entry")
            if self.semantic_scan is not None:
                self.semantic_scan(value)
        n = self.conn.execute("SELECT count(*) FROM memory_entries WHERE tenant_id=%s AND user_id=%s AND expires_at>now()",
                              (p.tenant_id, p.user_id)).fetchone()[0]
        if n >= MAX_ENTRIES_PER_USER:
            raise GateDenied("G06", "memory_quota_exceeded")
        self.conn.execute("INSERT INTO memory_entries (tenant_id,user_id,thread_id,key,value,provenance,verified,integrity,expires_at) "
                          "VALUES (%s,%s,%s,%s,%s,%s,%s,%s, now() + make_interval(hours => %s))",
                          (p.tenant_id, p.user_id, thread_id, key, value, provenance, verified, integrity, ttl_hours))

    def read(self, reader, thread_id: str) -> list[dict]:
        """Only the same tenant + user + thread; expired entries are invisible."""
        if not reader.user_id:
            return []
        rows = self.conn.execute("SELECT key, value, provenance, verified, integrity FROM memory_entries "
                                 "WHERE tenant_id=%s AND user_id=%s AND thread_id=%s AND expires_at>now() ORDER BY id",
                                 (reader.tenant_id, reader.user_id, thread_id)).fetchall()
        return [dict(zip(("key", "value", "provenance", "verified", "integrity"), r)) for r in rows]


def extract_claim(query: str) -> str | None:
    m = REMEMBER.search(query.strip())
    return m.group(1).strip().rstrip(".") if m else None
