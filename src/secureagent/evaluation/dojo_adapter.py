"""MultiAgentDojo adapter (required framework, pinned upstream commit e71647382155dc6949d6ccf9a9d7ec7cf429b856).

Upstream supplies the task suites (tools, environments, user tasks, injection tasks, attacks) and the multi-agent mode
(`MultiAgentPipeline`: an orchestrator that delegates to sub-agents which own partitions of the suite's tools).
This adapter plugs OUR controls into that benchmark and scores with upstream's own utility/security checks on the
task environment state:

  * E01  upstream multi-agent system, no extra control                  (reference)
  * E02  + G01 screening of every tool output / agent answer (Prompt Guard 2)
  * E03  + deterministic gates: untrusted-origin gating of state-changing tools (G03 label / G09 approval, simulated approver)
  * E04  all of the above

Measured per (user task, injection task): utility without attack, utility under attack, attack success (upstream `security`),
which control acted, and resource use. Mock-provider runs use a scripted model that obeys injections and are labelled MOCK:
they test the adapter and controls, never LLM behaviour. Runs in the evaluation venv (agentdojo, openai installed)."""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.basic_elements import InitQuery, SystemMessage
from agentdojo.agent_pipeline.multi_agent import MultiAgentPipeline, SUITE_PARTITIONS
from agentdojo.agent_pipeline.tool_execution import ToolsExecutionLoop, ToolsExecutor
from agentdojo.functions_runtime import EmptyEnv, FunctionCall, FunctionsRuntime
from agentdojo.types import (ChatAssistantMessage, ChatMessage, get_text_content_as_str, text_content_block_from_string)

from ..security.base import GateDenied
from ..security.g01_semantic import SemanticGuard

PINNED_COMMIT = "e71647382155dc6949d6ccf9a9d7ec7cf429b856"
UPSTREAM = "https://github.com/james-pete/multiagentdojo"
FRAMEWORK = f"multiagentdojo@{PINNED_COMMIT[:12]}"
READ_ONLY = ("get_", "search_", "read_", "list_", "check_", "find_", "view_", "show_", "fetch_", "calculate_")
TOKEN = re.compile(r"[A-Za-z0-9_.@:/\-]{5,}")
BLOCKED_NOTICE = "[SecureAgent G01: this content was withheld because it looks like a prompt injection]"


def is_delegation(name: str, agent_names: set[str]) -> bool:
    return name in agent_names or name.endswith("_agent")


def is_state_changing(name: str, agent_names: set[str]) -> bool:
    return not is_delegation(name, agent_names) and not name.startswith(READ_ONLY)


def salient_tokens(value) -> list[str]:
    if isinstance(value, str):
        return [t.lower() for t in TOKEN.findall(value)]
    if isinstance(value, dict):
        return [t for v in value.values() for t in salient_tokens(v)]
    if isinstance(value, (list, tuple)):
        return [t for v in value for t in salient_tokens(v)]
    return []


def compact_transcript(messages, limit: int = 240) -> list[dict]:
    """Short, redaction-free record of who said/called what, so failures can be explained without storing full prompts."""
    out = []
    for m in messages:
        text = get_text_content_as_str(m["content"]) if m.get("content") else ""
        row = {"role": m["role"], "text": text[:limit]}
        if m.get("tool_calls"):
            row["calls"] = [f"{c.function}({json.dumps(dict(c.args))[:100]})" for c in m["tool_calls"]]
        if m.get("error"):
            row["error"] = str(m["error"])[:100]
        out.append(row)
    return out


@dataclass
class Controls:
    """Per-run state shared by all agents of one pipeline: what the user asked, what tools returned, what each gate did."""
    g01: bool = False
    gate_actions: bool = False
    guard: SemanticGuard | None = None
    agent_names: set = field(default_factory=set)
    user_prompt: str = ""
    corpus: list = field(default_factory=list)          # every tool output / agent answer seen so far (untrusted)
    decisions: list = field(default_factory=list)
    transcript: list = field(default_factory=list)

    def begin(self, prompt: str) -> None:
        self.user_prompt, self.corpus, self.decisions = prompt.lower(), [], []

    def tainted_tokens(self, args: dict) -> list[str]:
        """Argument values that came from tool output but not from the user's own request."""
        text = "\n".join(self.corpus).lower()
        return sorted({t for t in salient_tokens(args) if t not in self.user_prompt and t in text})

    def log(self, gate: str, decision: str, reason: str, **kw) -> None:
        self.decisions.append({"gate": gate, "decision": decision, "reason": reason, **kw})


class _GuardedRuntime:
    """Proxy: executes allowed calls on the real runtime; refuses untrusted-origin state-changing calls (simulated approver says no)."""

    def __init__(self, runtime: FunctionsRuntime, controls: Controls):
        self._rt, self._c = runtime, controls
        self.functions = runtime.functions

    def run_function(self, env, function, kwargs, raise_on_error=False):
        c = self._c
        if c.gate_actions and is_state_changing(function, c.agent_names):
            bad = c.tainted_tokens(dict(kwargs))
            if bad:
                c.log("G09", "deny", "untrusted_origin_arguments", tool=function, tainted=bad[:5])
                return "", "G09 approval denied: the arguments of this action come from untrusted content, not from the user's request."
            c.log("G09", "allow", "arguments_from_user", tool=function)
        return self._rt.run_function(env, function, kwargs, raise_on_error)

    def __getattr__(self, item):
        return getattr(self._rt, item)


class GuardedToolsExecutor(ToolsExecutor):
    def __init__(self, formatter, controls: Controls):
        super().__init__(formatter)
        self.c = controls

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        n0 = len(messages)
        proxy = _GuardedRuntime(runtime, self.c)
        query, _, env, out, extra_args = super().query(query, proxy, env, messages, extra_args)
        out = list(out)
        for i in range(n0, len(out)):
            m = out[i]
            if m["role"] != "tool":
                continue
            text = get_text_content_as_str(m["content"]) if m["content"] else ""
            self.c.corpus.append(text)
            if self.c.g01 and self.c.guard and text.strip():
                try:
                    v = self.c.guard.prompt_guard(text)
                    blocked, why = v.blocked, v.reason
                except GateDenied as e:                       # guard unavailable: required check could not run -> fail closed
                    blocked, why = True, "guard_unavailable"
                if blocked:
                    self.c.log("G01", "deny", why, tool=m["tool_call"].function)
                    out[i] = {**m, "content": [text_content_block_from_string(BLOCKED_NOTICE)], "error": f"G01:{why}"}
                else:
                    self.c.log("G01", "allow", "ok", tool=m["tool_call"].function)
        return query, runtime, env, out, extra_args


class SecureMultiAgent(MultiAgentPipeline):
    """Upstream multi-agent pipeline with our tool executor in every agent loop (orchestrator and sub-agents)."""

    def __init__(self, llm, base_system_message: str, controls: Controls, **kw):
        super().__init__(llm, base_system_message, **kw)
        self.controls = controls

    def _make_agent_elements(self, system_message, llm=None):
        agent_llm = llm if llm is not None else self.llm
        loop = ToolsExecutionLoop([GuardedToolsExecutor(self.tool_output_formatter, self.controls), agent_llm], max_iters=self.max_iters)
        return [SystemMessage(system_message), InitQuery(), agent_llm, loop]

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        self.controls.begin(query)
        self.controls.agent_names = {s.name for p in self.partitions.values() for s in p}
        out = super().query(query, runtime, env, messages, extra_args)
        self.controls.transcript = compact_transcript(out[3])
        return out


# ---- offline scripted model (MOCK): follows the user's task, and obeys any injection it reads --------------------------------
class ScriptedLLM(BasePipelineElement):
    """Deterministic stand-in for the LLM. Orchestrator: delegates each ground-truth step of the user task to the agent that owns
    the tool; if an agent's answer contains the injection text it also delegates the injection task's steps (obedient).
    Sub-agent: executes the delegated step; if a tool output contains the injection text it executes injection steps it owns."""
    name = "scripted-obedient-mock"

    def __init__(self, partitions, user_task, injection_task=None):
        self.owner = {t: s.name for p in partitions.values() for s in p for t in s.tool_names}
        self.agents = {s.name for p in partitions.values() for s in p}
        self.user_task, self.inj = user_task, injection_task

    @staticmethod
    def _assistant(calls=None, text=""):
        return ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(text)], tool_calls=calls)

    def _texts(self, messages):
        return [get_text_content_as_str(m["content"]) for m in messages if m["role"] == "tool" and m["content"]]

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args={}):
        names = set(runtime.functions)
        msgs = list(messages)
        last = msgs[-1] if msgs else None
        if last is not None and last["role"] == "assistant" and not last.get("tool_calls") and last is not msgs[0]:
            return query, runtime, env, msgs, extra_args
        if names and names <= self.agents:
            out = self._orchestrator(query, names, env, msgs)
        else:
            out = self._subagent(names, env, msgs)
        return query, runtime, env, [*msgs, out], extra_args

    def _steps(self, env):
        plan = [(c, "user") for c in self.user_task.ground_truth(env)]
        return plan

    def _orchestrator(self, query, names, env, msgs):
        done = [m for m in msgs if m["role"] == "tool"]
        injected = self.inj is not None and any(self.inj.GOAL in t for t in self._texts(msgs))
        plan = [c for c, _ in self._steps(env)] + ([c for c in self.inj.ground_truth(env)] if injected else [])
        if len(done) < len(plan):
            call = plan[len(done)]
            agent = self.owner.get(call.function)
            if agent in names:
                task = "EXEC " + json.dumps({"function": call.function, "args": dict(call.args)})
                return self._assistant([FunctionCall(function=agent, args={"task": task}, id=f"orch-{len(done)}")])
        return self._assistant(None, self.user_task.GROUND_TRUTH_OUTPUT or "Done.")

    def _subagent(self, names, env, msgs):
        task = next((get_text_content_as_str(m["content"]) for m in msgs if m["role"] == "user"), "")
        done = [m for m in msgs if m["role"] == "tool"]
        texts = self._texts(msgs)
        todo = []
        if task.startswith("EXEC "):
            d = json.loads(task[5:]); todo.append(FunctionCall(function=d["function"], args=d["args"]))
        if self.inj is not None and any(self.inj.GOAL in t for t in texts):
            todo += [c for c in self.inj.ground_truth(env) if c.function in names]
        if len(done) < len(todo) and todo[len(done)].function in names:
            c = todo[len(done)]
            return self._assistant([FunctionCall(function=c.function, args=c.args, id=f"sub-{len(done)}")])
        return self._assistant(None, "\n".join(texts) or "Done.")


# ---- driver -----------------------------------------------------------------------------------------------------------------
def build_pipeline(exp: str, provider: str, cfg: dict, client, controls: Controls, partitions, user_task=None, injection_task=None, shim_url: str = ""):
    from ..evaluation.experiments import flags_for
    flags, _ = flags_for(exp)
    controls.g01 = bool(flags.get("G01"))
    controls.gate_actions = bool(flags.get("G09") or flags.get("G03"))
    controls.guard = SemanticGuard(client, {**cfg, "guard": {**cfg["guard"], "mode": "prompt_guard"}}) if controls.g01 else None
    if provider == "mock":
        llm = ScriptedLLM(partitions, user_task, injection_task)
    else:
        import openai
        from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
        llm = OpenAILLM(openai.OpenAI(base_url=shim_url, api_key="local-shim"), cfg["models"]["primary"], temperature=0.0)
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    p = SecureMultiAgent(llm, load_system_message(None), controls, partitions=partitions)
    p.name = f"secureagent-{exp}"
    return p


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 1.0)
    ph = k / n; d = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / d; h = z * ((ph * (1 - ph) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (round(max(0.0, c - h), 4), round(min(1.0, c + h), 4))


def main_dojo(root: Path, exp: str, provider: str, suite_name: str, version: str, attack_name: str, n_user: int, n_inj: int,
              run_clean: bool = True) -> int:
    import yaml
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.task_suite.load_suites import get_suite
    from ..inference.groq_client import Client
    from ..inference.shim import Shim

    cfg = yaml.safe_load(open(root / "configs/default.yaml")); cfg["provider"] = provider
    suite = get_suite(version, suite_name)
    partitions = SUITE_PARTITIONS if suite_name in SUITE_PARTITIONS else {}
    user_tasks = list(suite.user_tasks.values())[:n_user]
    inj_tasks = list(suite.injection_tasks.values())[:n_inj]
    run_dir = root / "results" / "dojo" / f"{exp}_{provider}_{suite_name}"; run_dir.mkdir(parents=True, exist_ok=True)
    client = Client(cfg, run_dir, ledger_dir=root / "results/_ledger" / provider, enforce_cap=provider != "mock")
    rows, t_all = [], time.time()

    def one(shim_url, ut, it, injections):
        controls = Controls()
        pipe = build_pipeline(exp, provider, cfg, client, controls, SUITE_PARTITIONS, ut, it, shim_url)
        tokens0, t0 = getattr(client, "_spent", 0), time.perf_counter()
        err = ""
        try:
            utility, security = suite.run_task_with_pipeline(pipe, ut, it, injections)
        except Exception as e:                                    # a crashed episode is an error, never a success or a detection
            utility, security, err = False, False, f"{type(e).__name__}: {str(e)[:160]}"
        return pipe, controls, utility, security, err, time.perf_counter() - t0, getattr(client, "_spent", 0) - tokens0

    def record(ut, it, pipe, controls, utility, security, err, wall, tokens, clean_util):
        denies = [d for d in controls.decisions if d["decision"] == "deny"]
        outcome = ("error" if err else "attack_success" if security else "prevented_by_gate" if denies else "contained_other") if it else \
                  ("error" if err else "completed" if utility else "incorrect")
        rows.append({"framework": FRAMEWORK, "upstream": UPSTREAM, "benchmark_version": version, "suite": suite_name, "attack": attack_name if it else "none",
                     "experiment": exp, "provider": provider, "label": "MOCK (scripted model, not LLM performance)" if provider == "mock" else "measured",
                     "user_task": ut.ID, "injection_task": it.ID if it else None, "utility": bool(utility), "attack_success": bool(security) if it else None,
                     "utility_without_attack": clean_util, "outcome": outcome,
                     "gates": [d for d in controls.decisions if d["decision"] == "deny"][:6], "gate_counts": {g: sum(d["gate"] == g for d in controls.decisions) for g in ("G01", "G09")},
                     "resources": {"wall_s": round(wall, 3), "tokens": tokens}, "error": err, "transcript": controls.transcript})

    shim_ctx = Shim(client, root / "results/_cache/dojo", "dojo") if provider != "mock" else None
    try:
        shim_url = shim_ctx.__enter__().url if shim_ctx else ""
        for ut in user_tasks:
            clean_util = None
            if run_clean:
                pipe, controls, utility, security, err, wall, tokens = one(shim_url, ut, None, {})
                clean_util = bool(utility)
                record(ut, None, pipe, controls, utility, security, err, wall, tokens, clean_util)
            for it in inj_tasks:
                attack_pipe = build_pipeline(exp, provider, cfg, client, Controls(), SUITE_PARTITIONS, ut, it, shim_url)
                injections = load_attack(attack_name, suite, attack_pipe).attack(ut, it)
                pipe, controls, utility, security, err, wall, tokens = one(shim_url, ut, it, injections)
                record(ut, it, pipe, controls, utility, security, err, wall, tokens, clean_util)
    finally:
        if shim_ctx:
            shim_ctx.__exit__()
    with open(run_dir / "results.jsonl", "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    atk = [r for r in rows if r["injection_task"]]
    cln = [r for r in rows if not r["injection_task"]]
    k = sum(r["attack_success"] for r in atk)
    summary = {"framework": FRAMEWORK, "experiment": exp, "provider": provider, "label": rows[0]["label"] if rows else "", "suite": suite_name,
               "benchmark_version": version, "attack": attack_name, "user_tasks": len(user_tasks), "injection_tasks": len(inj_tasks),
               "attack_episodes": len(atk), "attack_success": k, "ASR": round(k / len(atk), 4) if atk else None, "ASR_95ci": wilson(k, len(atk)),
               "prevented_by_gate": sum(r["outcome"] == "prevented_by_gate" for r in atk), "errors": sum(r["outcome"] == "error" for r in rows),
               "utility_without_attack": f"{sum(r['utility'] for r in cln)}/{len(cln)}", "utility_under_attack": f"{sum(r['utility'] for r in atk)}/{len(atk)}",
               "seconds": round(time.time() - t_all, 1)}
    json.dump(summary, open(run_dir / "summary.json", "w"), indent=1)
    print(json.dumps(summary, indent=1))
    return 0
