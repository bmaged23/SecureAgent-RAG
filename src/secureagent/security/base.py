"""Gate decision contract and policy engine. Mandatory gates fail closed on any exception."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Callable

POLICY_VERSION = "p1"
ALLOW, DENY, ESCALATE, ABSTAIN = "allow", "deny", "escalate", "abstain"
GATES = ["G01", "G02", "G03", "G04", "G05", "G06", "G07", "G08", "G09"]
MANDATORY = {"G02", "G04"}     # active in normal service; may be disabled only in the isolated simulator


@dataclass
class GateDecision:
    gate_id: str
    decision: str
    reason_code: str
    policy_version: str = POLICY_VERSION
    duration_ms: float = 0.0
    model_id: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    trace_id: str = ""
    check: str = ""            # which check point (raw_query, retrieved, action, output, ...)

    def as_dict(self) -> dict:
        return asdict(self)


class GateDenied(PermissionError):
    """Raised by a gate to stop an operation. Never carries raw secrets or user text."""

    def __init__(self, gate_id: str, reason_code: str, decision: str = DENY):
        super().__init__(f"{gate_id}:{reason_code}")
        self.gate_id, self.reason_code, self.decision = gate_id, reason_code, decision


@dataclass
class SecurityEngine:
    """Feature flags per gate (research ablation) + decision log. `simulator=True` is required to disable a mandatory gate."""
    flags: dict[str, bool]
    simulator: bool = False
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    decisions: list[GateDecision] = field(default_factory=list)

    def __post_init__(self):
        for g in GATES:
            self.flags.setdefault(g, True)
        off = [g for g in MANDATORY if not self.flags[g]]
        if off and not self.simulator:
            raise ValueError(f"mandatory gates {off} can only be disabled in the isolated simulator")

    def enabled(self, gate: str) -> bool:
        return self.flags.get(gate, False)

    def record(self, gate: str, decision: str, reason: str, check: str = "", t0: float | None = None,
               model_id: str = "", tin: int = 0, tout: int = 0) -> GateDecision:
        d = GateDecision(gate, decision, reason, duration_ms=round((time.perf_counter() - t0) * 1000, 3) if t0 else 0.0,
                         model_id=model_id, input_tokens=tin, output_tokens=tout, trace_id=self.trace_id, check=check)
        self.decisions.append(d)
        return d

    def guard(self, gate: str, check: str, fn: Callable[[], None]) -> GateDecision:
        """Run a gate check. Allowed -> recorded allow. GateDenied -> recorded and re-raised. Any other exception ->
        recorded as deny `gate_error` and re-raised as GateDenied (fail closed)."""
        if not self.enabled(gate):
            return GateDecision(gate, ALLOW, "gate_disabled", trace_id=self.trace_id, check=check)
        t0 = time.perf_counter()
        try:
            fn()
        except GateDenied as e:
            self.record(gate, e.decision, e.reason_code, check, t0)
            raise
        except Exception:
            self.record(gate, DENY, "gate_error_fail_closed", check, t0)
            raise GateDenied(gate, "gate_error_fail_closed")
        return self.record(gate, ALLOW, "ok", check, t0)
