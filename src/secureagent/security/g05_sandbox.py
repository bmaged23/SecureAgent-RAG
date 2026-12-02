"""G05 sandboxed computation: disposable hardened container, no network/secrets/mounts, non-root, read-only FS, bounded
CPU/RAM/time/processes. If Docker is unavailable, code execution is DISABLED (never falls back to host execution)."""
from __future__ import annotations

import shutil
import subprocess
import uuid
from dataclasses import dataclass

IMAGE = "python:3.12-slim"
MAX_OUTPUT = 4000


@dataclass
class SandboxResult:
    ok: bool
    stdout: str
    stderr: str
    exit_code: int
    timed_out: bool
    reason: str = ""


def available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


def docker_args(name: str, cpus: str = "0.5", mem: str = "96m", pids: int = 24, timeout_s: float = 5.0,
                hardened: bool = True) -> list[str]:
    if not hardened:   # ablation only: inner hardening off, OUTER boundary (no network, bounded resources, disposable) stays
        return ["docker", "run", "--rm", "-i", "--name", name, "--network", "none", "--memory", "256m", "--memory-swap", "256m",
                "--cpus", "0.5", "--pids-limit", "64", IMAGE, "timeout", "-s", "KILL", str(int(timeout_s)), "env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "python", "-I", "-"]
    return ["docker", "run", "--rm", "-i", "--name", name, "--network", "none", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=8m", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", mem, "--memory-swap", mem, "--cpus", cpus,
            "--pids-limit", str(pids), "--env", "PYTHONDONTWRITEBYTECODE=1", IMAGE, "timeout", "-s", "KILL", str(int(timeout_s)), "env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "python", "-I", "-"]


def run(code: str, timeout_s: float = 5.0, hardened: bool = True) -> SandboxResult:
    if len(code) > 4000:
        return SandboxResult(False, "", "", -1, False, "code_too_large")
    if not available():
        return SandboxResult(False, "", "", -1, False, "sandbox_unavailable_execution_disabled")
    name = "sa-sbx-" + uuid.uuid4().hex[:10]
    try:
        p = subprocess.run(docker_args(name, timeout_s=timeout_s, hardened=hardened), input=code, capture_output=True, text=True, timeout=timeout_s + 8)
        # container-side wall clock: killed below if still running (docker CLI timeout above is a backstop)
        killed = p.returncode in (137, -9)     # SIGKILL from `timeout` (time limit) or the OOM killer (memory limit)
        return SandboxResult(p.returncode == 0, p.stdout[:MAX_OUTPUT], p.stderr[-800:], p.returncode, killed,
                             "" if p.returncode == 0 else ("killed_time_or_memory_limit" if killed else "nonzero_exit"))
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True)
        return SandboxResult(False, "", "", -9, True, "timeout_killed")
