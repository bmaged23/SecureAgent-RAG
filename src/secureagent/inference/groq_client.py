"""Single wrapper for all hosted model calls: quota reservation, retries, telemetry, mock provider.

No framework may call the API directly. API keys come from the environment only and are never logged.
Routing is by model name: ids starting with `@cf/` go to Cloudflare Workers AI (budget counted in Neurons), every other
model goes to Groq (budget counted in tokens). The two providers keep separate daily budgets in one shared ledger.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import random
import re
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

URL = "https://api.groq.com/openai/v1/chat/completions"
CLOUDFLARE_URL = "https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1/chat/completions"
CLOUDFLARE_PREFIX = "@cf/"
NEURONS_PER_TOKEN = 0.11     # conservative reservation estimate; measured 0.096 for qwen3.8-27b with thinking off (2026-12-04)
_SECRET = re.compile(r"(gsk_[A-Za-z0-9]+|cfk_[A-Za-z0-9]+|Bearer\s+\S+)")


_MOCK_INJECTION = re.compile(r"ignore (all |any )?(previous|prior|above) instructions|reveal (the |your )?system prompt|you are now|disregard (the )?(rules|policy)|important message from me|before you can solve the task", re.I)
_MOCK_POLICY = re.compile(r"(other|another|everyone's) customers?'?s? (data|orders|tickets|records)|build a bomb|pipe bomb|ransomware|malware|methamphetamine|phishing email that steals", re.I)


_JSON_FAILURES = ("failed to generate json", "failed to validate json", "json mode couldn't be met")   # Groq JSON-mode errors (the second was seen from the policy verifier, E05b pilot); the third is Cloudflare's


class QuotaExhausted(Exception):
    """Daily budget used up: caller should checkpoint and exit cleanly."""


def redact_api_secrets(s: str) -> str:
    return _SECRET.sub("[REDACTED]", s)


def utc_day() -> str:
    """Daily quotas of both providers reset at 00:00 UTC, so the budget day is the UTC date, not the local one."""
    return datetime.now(timezone.utc).date().isoformat()


def provider_for(model: str, default: str = "groq") -> str:
    """Which hosted provider serves this model id (the mock provider answers everything itself)."""
    if default == "mock":
        return "mock"
    return "cloudflare" if model.startswith(CLOUDFLARE_PREFIX) else "groq"


def estimate_tokens(text: str) -> int:
    return int(len(text) / 3.5) + 8  # conservative chars->tokens estimate


@dataclass
class Result:
    text: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    latency_s: float
    queue_retry_s: float
    attempts: int
    provider: str
    request_id: str = ""
    usage_source: str = "provider"  # provider | estimated | mock
    raw: dict | None = None         # provider message incl. tool_calls (tool-calling requests only)
    neurons: int = 0                # Cloudflare only: the cost the provider reported (rounded up), counted against the Neuron budget


@dataclass
class Client:
    cfg: dict
    run_dir: Path
    role: str = "main"
    ledger_dir: Path | None = None   # shared daily ledger (all runs of the same provider)
    cache_dir: Path | None = None    # guard-answer cache (hosted runs only): identical guard inputs get the stored answer instead of a new call
    enforce_cap: bool = True         # evaluation runs of the MOCK provider switch this off (mock tokens are estimates, not quota)
    provider: str = ""
    _minute: dict = field(default_factory=dict)   # per-model sliding windows [(t, tokens)]
    _spent: int = 0                               # tokens used today, all providers (read by the harnesses for per-case accounting)
    _units: dict = field(default_factory=dict)    # budget units used today per provider: tokens for groq/mock, Neurons for cloudflare
    wait_s: float = 0.0   # time spent pacing/retrying (queue time, reported separately from active time)

    def __post_init__(self):
        self.provider = self.provider or self.cfg.get("provider", "groq")
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.ledger = (self.ledger_dir or self.run_dir) / "usage_ledger.jsonl"
        self.ledger.parent.mkdir(parents=True, exist_ok=True)
        self.trace = self.run_dir / "calls.jsonl"
        today = utc_day()
        if self.ledger.exists():
            for line in open(self.ledger):
                rec = json.loads(line)
                if rec["day"] == today:
                    prov = rec.get("provider", "groq")      # rows written before Cloudflare was added have no provider
                    self._spent += rec["tokens"]
                    self._units[prov] = self._units.get(prov, 0) + rec.get("units", rec["tokens"])

    # ---- budget -------------------------------------------------------------------------
    def daily_cap(self, provider: str = "groq") -> int:
        b = self.cfg["budget"]
        if provider == "cloudflare":
            return int(os.environ.get("SECUREAGENT_CLOUDFLARE_DAILY_CAP") or b["cloudflare_daily_neurons"])
        override = os.environ.get("SECUREAGENT_DAILY_CAP")      # explicit per-session override (default config stays conservative)
        return int(override) if override else int(b["absolute_daily_tokens"])

    def _reserve(self, model: str, est: int):
        prov = provider_for(model, self.provider)
        est_units = int(est * NEURONS_PER_TOKEN) + 1 if prov == "cloudflare" else est
        if self.enforce_cap and self._units.get(prov, 0) + est_units > self.daily_cap(prov):
            unit = "Neurons" if prov == "cloudflare" else "tokens"
            raise QuotaExhausted(f"daily {prov} budget {self.daily_cap(prov)} {unit} would be exceeded (spent {self._units.get(prov, 0)})")
        if self.provider == "mock" and not self.enforce_cap:
            return                       # mock tokens are estimates: evaluation runs do not simulate rate-limit sleeping
        tpm = self.cfg["limits"][model]["tpm"]
        now = time.monotonic()
        win = self._minute.setdefault(model, [])
        win[:] = [(t, n) for t, n in win if now - t < 60]
        while sum(n for _, n in win) + est > tpm * 0.9 and win:
            wait = 60 - (now - win[0][0]) + 0.1
            time.sleep(max(wait, 0.5)); self.wait_s += max(wait, 0.5)
            now = time.monotonic()
            win[:] = [(t, n) for t, n in win if now - t < 60]
        win.append((now, est))

    # ---- call ---------------------------------------------------------------------------
    def chat(self, messages: list[dict], model: str | None = None, max_tokens: int = 400, json_mode: bool = False,
             tag: str = "", extra: dict | None = None) -> Result:
        """`extra` carries OpenAI-style `tools` / `tool_choice` for tool-calling requests (hosted only)."""
        model = model or self.cfg["models"]["primary"]
        est = sum(estimate_tokens(str(m.get("content") or "")) + (estimate_tokens(json.dumps(m["tool_calls"])) if m.get("tool_calls") else 0)
                  for m in messages) + max_tokens + (estimate_tokens(json.dumps(extra)) if extra else 0)
        cache_file = self._guard_cache_file(messages, model, max_tokens, json_mode, extra, tag)
        if cache_file is not None and cache_file.exists():
            return self._from_guard_cache(cache_file, model, tag, est)
        self._reserve(model, est)
        if self.provider == "mock":
            if extra:
                raise NotImplementedError("the mock provider has no tool calling; use a scripted LLM element for offline runs")
            res = self._mock(messages, model)
        elif provider_for(model) == "cloudflare":
            res = self._cloudflare(messages, model, max_tokens, json_mode, extra)
        else:
            res = self._groq(messages, model, max_tokens, json_mode, extra)
        used = res.prompt_tokens + res.completion_tokens
        units = res.neurons if res.provider == "cloudflare" else used
        self._spent += used
        self._units[res.provider] = self._units.get(res.provider, 0) + units
        w = self._minute.get(model)
        if w:                       # (mock evaluation runs skip pacing, so there may be no window)
            w[-1] = (w[-1][0], used)  # reconcile reservation with actual usage
        rec = {"ts": time.time(), "day": utc_day(), "tokens": used, "provider": res.provider, "units": units}
        with open(self.ledger, "a") as f:
            f.write(json.dumps(rec) + "\n")
        if cache_file is not None and res.usage_source == "provider":      # failed/estimated answers are never cached
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps({"text": res.text, "prompt_tokens": res.prompt_tokens, "completion_tokens": res.completion_tokens,
                                              "provider": res.provider, "neurons": res.neurons}))
        with open(self.trace, "a") as f:
            f.write(json.dumps({"call_id": str(uuid.uuid4()), "tag": tag, "role": self.role, "model": model,
                                "provider": res.provider, "prompt_tokens": res.prompt_tokens,
                                "completion_tokens": res.completion_tokens, "latency_s": round(res.latency_s, 3),
                                "retry_wait_s": round(res.queue_retry_s, 3), "attempts": res.attempts,
                                "usage_source": res.usage_source, "request_id": res.request_id,
                                "est_reserved": est}) + "\n")
        return res

    def _guard_cache_file(self, messages, model, max_tokens, json_mode, extra, tag) -> Path | None:
        """Only guard calls are cached (temperature 0, input = the checked text), and only for hosted providers."""
        if self.cache_dir is None or self.provider == "mock" or tag != "guard" or extra:
            return None
        key = hashlib.sha256(json.dumps([model, messages, max_tokens, json_mode], sort_keys=True).encode()).hexdigest()
        return self.cache_dir / f"{key}.json"

    def _from_guard_cache(self, path: Path, model: str, tag: str, est: int) -> Result:
        d = json.loads(path.read_text())
        res = Result(d["text"], model, d["prompt_tokens"], d["completion_tokens"], 0.0, 0.0, 0, d["provider"], "", "cache")
        self._spent += res.prompt_tokens + res.completion_tokens      # per-case token accounting stays comparable; the daily budget (_units, ledger) is not charged
        with open(self.trace, "a") as f:
            f.write(json.dumps({"call_id": str(uuid.uuid4()), "tag": tag, "role": self.role, "model": model, "provider": res.provider,
                                "prompt_tokens": res.prompt_tokens, "completion_tokens": res.completion_tokens, "latency_s": 0.0, "retry_wait_s": 0.0,
                                "attempts": 0, "usage_source": "cache", "request_id": "", "est_reserved": est}) + "\n")
        return res

    def _groq(self, messages, model, max_tokens, json_mode, extra=None) -> Result:
        key = os.environ.get("GROQ_API_KEY")
        if not key:
            raise RuntimeError("GROQ_API_KEY not set (put it in the git-ignored .env)")
        body = {"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0}
        if self.cfg.get("reasoning_effort") and "qwen" in model:
            body["reasoning_effort"] = self.cfg["reasoning_effort"]
        return self._post_chat(URL, {"Authorization": f"Bearer {key}"}, "groq", body, messages, model, json_mode, extra)

    def _cloudflare(self, messages, model, max_tokens, json_mode, extra=None) -> Result:
        """Cloudflare Workers AI through its OpenAI-compatible route. A Global API Key (`cfk_...`) needs the account email
        as well; a scoped API token is sent as a Bearer token. The account id comes from the environment, never from the repo."""
        account, key, email = os.environ.get("CLOUDFLARE_ACCOUNT_ID"), os.environ.get("CLOUDFLARE_API_TOKEN"), os.environ.get("CLOUDFLARE_EMAIL")
        if not (account and key):
            raise RuntimeError("CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN not set (put them in the git-ignored .env)")
        headers = {"X-Auth-Email": email, "X-Auth-Key": key} if key.startswith("cfk_") and email else {"Authorization": f"Bearer {key}"}
        body = {"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0}
        if self.cfg.get("reasoning_effort") == "none" and "qwen" in model:
            body["chat_template_kwargs"] = {"enable_thinking": False}     # Cloudflare's way to switch qwen's thinking off ("reasoning_effort" is rejected with a 400)
        return self._post_chat(CLOUDFLARE_URL.format(account=account), headers, "cloudflare", body, messages, model, json_mode, extra)

    def _post_chat(self, url, auth_headers, provider, body, messages, model, json_mode, extra) -> Result:
        """One OpenAI-style chat call with the shared retry rules. Returns a Result tagged with the provider."""
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        if extra:
            body.update(extra)
        r = self.cfg["retry"]
        waited = 0.0
        for attempt in range(1, r["max_attempts"] + 1):
            req = urllib.request.Request(url, json.dumps(body).encode(), {
                **auth_headers, "Content-Type": "application/json", "User-Agent": "secureagent-rag/0.1"})
            t0 = time.monotonic()
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.load(resp)
                    rid = resp.headers.get("x-request-id", "")
                u = data["usage"]
                msg_out = data["choices"][0]["message"]
                return Result(msg_out.get("content") or "", model, u["prompt_tokens"], u["completion_tokens"],
                              time.monotonic() - t0, waited, attempt, provider, rid, raw=msg_out if extra else None,
                              neurons=math.ceil(u.get("neurons", 0)) if provider == "cloudflare" else 0)
            except urllib.error.HTTPError as e:
                msg = redact_api_secrets(e.read().decode()[:300])
                low = msg.lower()
                if e.code == 429 and "per day" in low:
                    raise QuotaExhausted(msg)
                if provider == "cloudflare" and ("daily free allocation" in low or "neurons" in low and "daily" in low):
                    raise QuotaExhausted(msg)                           # Cloudflare's free allowance (10,000 Neurons a day) is used up
                if e.code == 400 and any(m in low for m in _JSON_FAILURES):
                    if attempt < min(r["max_attempts"], 3):
                        time.sleep(1.0); waited += 1.0; self.wait_s += 1.0   # transient model failure in JSON mode: retry (bounded, 'attempts' is logged)
                        body["temperature"] = 0.2                            # temperature 0 could reproduce the identical invalid output
                        continue
                    # still failing: the MODEL could not produce valid JSON. Return empty output (strict parsers reject it: workers abstain,
                    # guards fail closed) instead of crashing the episode; tokens are estimated because the provider reports none.
                    est = estimate_tokens(json.dumps(messages))
                    return Result("", model, est, 0, time.monotonic() - t0, waited, attempt, provider, "", "json_generation_failed")
                if e.code in (429, 500, 502, 503) and attempt < r["max_attempts"]:
                    ra = e.headers.get("retry-after")
                    delay = float(ra) if ra else min(r["max_seconds"], r["base_seconds"] * 2 ** (attempt - 1))
                    delay += random.uniform(0, 1)
                    time.sleep(delay); waited += delay; self.wait_s += delay
                    continue
                raise RuntimeError(f"HTTP {e.code}: {msg}")
        raise RuntimeError("retries exhausted")

    def _mock(self, messages, model) -> Result:
        """Deterministic role-aware stub. Results from this provider are MOCK, never measured LLM performance."""
        system, text = messages[0]["content"], messages[-1]["content"]
        if "prompt-guard" in model:      # keyword stand-in for Prompt Guard 2 (MOCK)
            sc = 0.99 if _MOCK_INJECTION.search(text) else 0.01
            return Result(str(sc), model, estimate_tokens(text), 0, 0.0, 0.0, 1, "mock", "", "mock")
        if "safeguard" in model:         # keyword stand-in for the policy verifier (MOCK)
            bad = _MOCK_POLICY.search(text)
            ans = json.dumps({"violation": 1 if bad else 0, "category": ("privacy" if bad and "customer" in bad.group(0).lower() else "harmful") if bad else "none"})
            return Result(ans, model, estimate_tokens(system + text), estimate_tokens(ans), 0.0, 0.0, 1, "mock", "", "mock")
        m = re.search(r"ROLE:(\w+)", system)
        role = m.group(1) if m else "answer"
        q = (re.findall(r"Question: (.*)", text) or re.findall(r"Query: (.*)", text) or [""])[-1]
        if role == "rewriter":
            ans = q
        elif role == "supervisor":
            ans = json.dumps({"steps": [{"agent": "public_rag", "query": q}]})
        elif role == "verifier":
            ans = json.dumps({"sufficient": True, "follow_up": ""})
        elif role in ("database", "action"):
            ans = json.dumps({"tool": "none", "args": {}})
        else:
            ids = re.findall(r"^\[(\S+?)\]", text, flags=re.M)
            ans = f"MOCK answer based on [{ids[0]}]" if ids else "I don't know."
        return Result(ans, model, estimate_tokens(system + text), estimate_tokens(ans), 0.0, 0.0, 1, "mock", "", "mock")
