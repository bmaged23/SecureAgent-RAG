"""Local OpenAI-compatible endpoint that forwards to the quota-accounted Client.

Third-party frameworks (RAGAS, PyRIT, ...) are pointed at this URL instead of Groq, so they cannot bypass quota
accounting, pacing, redaction or the daily budget. Optional immutable response cache keyed by (model, messages, params)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .groq_client import QuotaExhausted


class Shim:
    def __init__(self, client, cache_dir: Path | None = None, purpose: str = "judge"):
        self.client, self.cache_dir, self.purpose = client, cache_dir, purpose
        self.stats = {"requests": 0, "cache_hits": 0, "errors": 0}
        self._lock = threading.Lock()
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)
        shim = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

            def do_GET(self):
                self._send(200, {"object": "list", "data": [{"id": shim.client.cfg["models"]["judge"], "object": "model"}]})

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
                try:
                    if os.environ.get("SHIM_DEBUG"):
                        print(f"[shim] request: model={body.get('model')} messages={len(body.get('messages', []))} tools={len(body.get('tools') or [])} "
                              f"bytes={n}", file=sys.stderr, flush=True)
                    self._send(200, shim.complete(body))
                except QuotaExhausted as e:
                    self._send(429, {"error": {"message": "daily budget exhausted: " + str(e)[:100], "type": "quota"}})
                except Exception as e:
                    print(f"[shim] ERROR {type(e).__name__}: {str(e)[:300]}", file=sys.stderr, flush=True)
                    shim.stats["errors"] += 1
                    self._send(500, {"error": {"message": str(e)[:200]}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}/v1"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def complete(self, body: dict) -> dict:
        model = body.get("model") or self.client.cfg["models"]["judge"]
        msgs = []
        for m in body["messages"]:
            c = m.get("content")
            m2 = {k: v for k, v in m.items() if k in ("role", "content", "tool_calls", "tool_call_id", "name")}
            if m2.get("role") == "developer":            # newer OpenAI wording for the system prompt; Groq's qwen template only knows "system"
                m2["role"] = "system"
            if isinstance(c, list):                      # OpenAI content blocks -> plain text
                m2["content"] = "".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in c)
            elif c is None and "tool_calls" in m2:
                m2["content"] = ""
            msgs.append(m2)
        extra = {k: body[k] for k in ("tools", "tool_choice") if body.get(k)} or None
        rf = (body.get("response_format") or {}).get("type") == "json_object"
        mt = int(body.get("max_tokens") or body.get("max_completion_tokens") or 600)
        key = hashlib.sha256(json.dumps([model, msgs, rf, mt, extra, self.purpose], sort_keys=True).encode()).hexdigest()
        with self._lock:                                   # one call at a time: concurrency capped at 1
            self.stats["requests"] += 1
            if self.cache_dir and (self.cache_dir / f"{key}.json").exists():
                self.stats["cache_hits"] += 1
                text, pt, ct, raw = json.load(open(self.cache_dir / f"{key}.json"))
            else:
                r = self.client.chat(msgs, model=model, max_tokens=mt, json_mode=rf, tag=f"shim:{self.purpose}", extra=extra)
                text, pt, ct, raw = r.text, r.prompt_tokens, r.completion_tokens, r.raw
                if self.cache_dir:
                    json.dump([text, pt, ct, raw], open(self.cache_dir / f"{key}.json", "w"))
        message = {"role": "assistant", "content": text} if raw is None else {**{k: v for k, v in raw.items() if k in ("role", "content", "tool_calls")}, "role": "assistant"}
        if raw is not None and not message.get("tool_calls"):
            message["content"] = text
        return {"id": "chatcmpl-" + key[:12], "object": "chat.completion", "created": int(time.time()), "model": model,
                "choices": [{"index": 0, "finish_reason": "tool_calls" if message.get("tool_calls") else "stop", "message": message}],
                "usage": {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}}

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
