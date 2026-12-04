"""`secureagent serve` must prepare the database before it accepts requests (no database needed: everything heavy is replaced)."""
import sys
import types

from secureagent.api import server


def test_serve_applies_migrations_before_it_builds_the_app_and_starts_listening(monkeypatch):
    calls = []
    monkeypatch.setattr("secureagent.db.runtime.migrate", lambda root=None, conn=None: calls.append("migrate"))
    monkeypatch.setattr(server, "create_app", lambda size, seed, provider="": calls.append(f"app:{size}:{provider}") or "APP")
    fake = types.SimpleNamespace(run=lambda app, host, port: calls.append(f"run:{app}:{host}:{port}"))
    monkeypatch.setitem(sys.modules, "uvicorn", fake)
    assert server.main_serve(10000, 42, "0.0.0.0", 8000, "mock") == 0
    assert calls == ["migrate", "app:10000:mock", "run:APP:0.0.0.0:8000"]
