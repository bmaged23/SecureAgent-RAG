"""Cloudflare Workers AI routing, authentication headers and the Neuron budget (no network: urlopen is replaced)."""
import io
import json
import urllib.error

import pytest
import yaml

from secureagent.inference import groq_client
from secureagent.inference.groq_client import Client, QuotaExhausted, provider_for

CFG = yaml.safe_load(open("configs/default.yaml"))
CF_MODEL, GROQ_MODEL = "@cf/qwen/qwen3.8-27b", "qwen/qwen3.8-27b"
MESSAGES = [{"role": "user", "content": "hello"}]


class FakeResponse(io.BytesIO):
    headers = {"x-request-id": "r1"}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def reply(neurons=None):
    usage = {"prompt_tokens": 50, "completion_tokens": 10, **({"neurons": neurons} if neurons is not None else {})}
    return FakeResponse(json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}], "usage": usage}).encode())


@pytest.fixture
def env(monkeypatch):
    for k, v in {"GROQ_API_KEY": "gsk_testkey", "CLOUDFLARE_ACCOUNT_ID": "acct123", "CLOUDFLARE_EMAIL": "me@example.org",
                 "CLOUDFLARE_API_TOKEN": "cfk_testkey"}.items():
        monkeypatch.setenv(k, v)


def capture(monkeypatch, response):
    seen = {}

    def fake(req, timeout=0):
        seen["url"], seen["headers"], seen["body"] = req.full_url, {k.lower(): v for k, v in req.header_items()}, json.loads(req.data)
        if isinstance(response, Exception):
            raise response
        return response() if callable(response) else response
    monkeypatch.setattr(groq_client.urllib.request, "urlopen", fake)
    return seen


def test_routing_by_model_name():
    assert provider_for(CF_MODEL) == "cloudflare" and provider_for(GROQ_MODEL) == "groq"
    assert provider_for(CF_MODEL, default="mock") == "mock"


def test_cloudflare_call_uses_global_key_headers_and_reports_neurons(tmp_path, monkeypatch, env):
    seen = capture(monkeypatch, reply(neurons=7.2))
    r = Client(CFG, tmp_path).chat(MESSAGES, model=CF_MODEL, max_tokens=20)
    assert r.provider == "cloudflare" and r.neurons == 8 and r.text == "ok"
    assert "/accounts/acct123/ai/v1/chat/completions" in seen["url"]
    assert seen["headers"]["x-auth-key"] == "cfk_testkey" and seen["headers"]["x-auth-email"] == "me@example.org"
    assert "authorization" not in seen["headers"]
    assert seen["body"]["chat_template_kwargs"] == {"enable_thinking": False} and "reasoning_effort" not in seen["body"]


def test_scoped_token_is_sent_as_bearer(tmp_path, monkeypatch, env):
    monkeypatch.setenv("CLOUDFLARE_API_TOKEN", "cfut_scoped")
    seen = capture(monkeypatch, reply(neurons=1))
    Client(CFG, tmp_path).chat(MESSAGES, model=CF_MODEL, max_tokens=20)
    assert seen["headers"]["authorization"] == "Bearer cfut_scoped" and "x-auth-key" not in seen["headers"]


def test_groq_model_still_goes_to_groq(tmp_path, monkeypatch, env):
    seen = capture(monkeypatch, reply())
    r = Client(CFG, tmp_path).chat(MESSAGES, model="openai/gpt-oss-safeguard-20b", max_tokens=20)
    assert r.provider == "groq" and seen["url"] == groq_client.URL and seen["headers"]["authorization"] == "Bearer gsk_testkey"


def test_budgets_are_separate_and_survive_restart(tmp_path, monkeypatch, env):
    capture(monkeypatch, lambda: reply(neurons=40))
    cfg = {**CFG, "budget": {**CFG["budget"], "cloudflare_daily_neurons": 100}}
    Client(cfg, tmp_path).chat(MESSAGES, model=CF_MODEL, max_tokens=20)
    again = Client(cfg, tmp_path)
    assert again._units == {"cloudflare": 40} and again._spent == 60       # Neurons for the budget, tokens for the per-case accounting
    again.chat(MESSAGES, model=CF_MODEL, max_tokens=20)
    with pytest.raises(QuotaExhausted):                                    # 80 used + the next reservation would pass 100 Neurons
        again.chat(MESSAGES, model=CF_MODEL, max_tokens=300)
    assert again._units.get("groq", 0) == 0                                # a Cloudflare overrun never touches the Groq budget


def test_free_allowance_message_stops_cleanly(tmp_path, monkeypatch, env):
    body = io.BytesIO(b'{"errors":[{"code":4006,"message":"you have used up your daily free allocation of 10,000 neurons"}]}')
    capture(monkeypatch, urllib.error.HTTPError("u", 429, "x", {}, body))
    with pytest.raises(QuotaExhausted):
        Client(CFG, tmp_path).chat(MESSAGES, model=CF_MODEL, max_tokens=20)


def test_keys_are_redacted_from_errors():
    assert "cfk_secret" not in groq_client.redact_api_secrets("bad key cfk_secret123")
