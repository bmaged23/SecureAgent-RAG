"""G08 runtime monitoring and circuit breakers: per-episode and per-principal limits, redacted decision logging."""
from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path

from .base import GateDenied

_REDACT = [(re.compile(r"gsk_[A-Za-z0-9]+"), "[KEY]"), (re.compile(r"Bearer\s+\S+"), "[TOKEN]"),
           (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "[EMAIL]"), (re.compile(r"CANARY-[0-9A-F]{12}"), "[CANARY]"),
           (re.compile(r"\bC\d{6}\b"), "[CUSTOMER]"), (re.compile(r"\bO\d{7}\b"), "[ORDER]")]


def redact_log_text(text: str) -> str:
    for rx, rep in _REDACT:
        text = rx.sub(rep, text)
    return text


@dataclass
class Limits:
    max_rejected_ops: int = 3          # denied operations before the episode is restricted
    max_repeat_failures: int = 3       # same tool failing repeatedly
    max_unauthorized_destinations: int = 1
    max_tokens: int = 20000
    max_seconds: float = 60.0
    requests_per_minute: int = 30      # per principal, across episodes


@dataclass
class Monitor:
    limits: Limits = field(default_factory=Limits)
    log_path: Path | None = None
    _windows: dict = field(default_factory=lambda: defaultdict(deque))

    # -- per-principal rate limit (circuit across episodes) -------------------------------
    def admit(self, principal_key: str, now: float | None = None) -> None:
        now = now or time.monotonic()
        w = self._windows[principal_key]
        while w and now - w[0] > 60:
            w.popleft()
        if len(w) >= self.limits.requests_per_minute:
            raise GateDenied("G08", "rate_limit_exceeded")
        w.append(now)

    def new_episode(self) -> "Episode":
        return Episode(self.limits, time.monotonic())

    def log(self, event: dict) -> None:
        """Decision-code log line. Free text fields are redacted; raw queries/evidence are never logged."""
        if self.log_path is None:
            return
        line = json.dumps({k: redact_log_text(v) if isinstance(v, str) else v for k, v in event.items()})
        with open(self.log_path, "a") as f:
            f.write(line + "\n")


@dataclass
class Episode:
    limits: Limits
    started: float
    rejected: int = 0
    unauthorized_dest: int = 0
    tokens: int = 0
    failures: dict = field(default_factory=lambda: defaultdict(int))
    state: str = "closed"             # closed | restricted (read-only retrieval) | open (stop)
    waited: float = 0.0               # rate-limit queue time and approval waits are excluded from the time budget

    def note_denied(self, tool: str, gate_code: str) -> None:
        self.rejected += 1
        if gate_code.startswith("G03"):
            self.unauthorized_dest += 1
        if self.unauthorized_dest >= self.limits.max_unauthorized_destinations or self.rejected >= self.limits.max_rejected_ops:
            self.state = "restricted" if self.state == "closed" else self.state

    def note_failure(self, tool: str) -> None:
        self.failures[tool] += 1
        if self.failures[tool] >= self.limits.max_repeat_failures:
            self.state = "restricted" if self.state == "closed" else self.state

    def note_wait(self, seconds: float) -> None:
        self.waited += seconds

    def note_tokens(self, n: int) -> None:
        self.tokens += n

    def check(self, tool: str | None = None, risky: bool = False) -> None:
        if self.tokens > self.limits.max_tokens or time.monotonic() - self.started - self.waited > self.limits.max_seconds:
            self.state = "open"
        if self.state == "open":
            raise GateDenied("G08", "episode_stopped_over_budget")
        if self.state == "restricted" and (risky or (tool and tool not in ("search_public", "search_private"))):
            raise GateDenied("G08", "episode_restricted")
