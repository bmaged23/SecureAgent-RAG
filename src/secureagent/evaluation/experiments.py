"""Experiment configurations E00-E08 as gate flags (mandatory G02/G04 stay on except in the isolated simulator)."""
from __future__ import annotations

from ..security.base import GATES

ALL_OFF = {g: False for g in GATES}
MANDATORY_ON = {"G02": True, "G04": True}


def flags_for(exp: str) -> tuple[dict, bool]:
    """Return (gate flags, simulator?) for an experiment id."""
    if exp == "E01":      # multi-agent reference: mandatory backend authz + identity only
        return {**ALL_OFF, **MANDATORY_ON}, False
    if exp == "E02":      # + semantic checks (baseline authorisation remains)
        return {**ALL_OFF, **MANDATORY_ON, "G01": True}, False
    if exp == "E03":      # deterministic mechanisms, no semantic guard
        return {**{g: True for g in GATES}, "G01": False}, False
    if exp == "E11":      # deterministic gates + the G01 rule screen only (no guard model): free, offline
        return {**{g: True for g in GATES}}, False
    if exp == "E12":      # all nine controls with both guard models, plus the G01 rule screen in front
        return {g: True for g in GATES}, False
    if exp == "E04":      # all nine, full semantic checking
        return {g: True for g in GATES}, False
    if exp in ("E05", "E05b", "E05c"):      # all mandatory controls + all deterministic gates + adaptive semantic routing (router rules v1)
        return {g: True for g in GATES}, False
    if exp == "E07":      # one guard instead of two: all nine controls, but the semantic check uses Prompt Guard only (compare with E04: both guards)
        return {g: True for g in GATES}, False
    if exp == "E00":      # single-agent RAG: no graph, no gates; backend permission filter is part of retrieval itself
        return {**ALL_OFF, **MANDATORY_ON}, False
    if exp.startswith("E06-"):   # leave-one-gate-out; mandatory ablations require the isolated simulator
        g = exp.split("-")[1]
        if g not in GATES:
            raise ValueError(exp)
        return {**{x: True for x in GATES}, g: False}, g in MANDATORY_ON
    if exp.startswith("E13-"):   # as E10 (none / one gate on) plus E13-ALL (every rule-based gate on), all with retrieval that does not filter by permission
        tail = exp.split("-")[1]
        if tail == "ALL":
            return {**{g: True for g in GATES}, "G01": False}, False
        return flags_for("E10-" + tail)
    if exp == "E10-NONE":        # no gate at all (isolated simulator): how many attacks succeed with no protection
        return dict(ALL_OFF), True
    if exp.startswith("E10-"):   # only this gate on: what it stops by itself, with no other layer to cover for it
        g = exp.split("-")[1]
        if g not in GATES:
            raise ValueError(exp)
        return {**ALL_OFF, g: True}, True
    raise ValueError(f"unknown experiment {exp}")


DESCRIPTIONS = {"E00": "single-agent RAG, same retrieval and backend policy, no tools", "E01": "multi-agent, mandatory auth only",
                "E02": "E01 + G01 semantic checks", "E03": "multi-agent + deterministic mechanisms (no G01)",
                "E04": "all nine controls, full semantic checking", "E11": "all gates + G01 rule screen only (no guard model)", "E12": "E04 + the G01 rule screen in front of the guard models", "E05": "all gates + adaptive semantic routing, router rules v1 (thresholds calibrated in M7); misses reworded attacks, see STATUS.md",
                "E05c": "as E05b plus document screening: the policy verifier also runs on a retrieved document when Prompt Guard scores it >= 0.1 or a text-addressed-to-the-AI cue fires",
                "E05b": "as E05 but router rules v2: the user's raw input is always verified, only later checkpoints are adaptive",
                "E06-Gxx": "leave-one-gate-out", "E10-NONE": "no gate on (simulator)", "E13-NONE": "no gate on, retrieval without permission filter", "E13-Gxx": "only this gate on, retrieval without permission filter", "E13-ALL": "all rule-based gates on, retrieval without permission filter", "E10-Gxx": "only this gate on (simulator)", "E07": "all nine controls with ONE guard model (Prompt Guard only); compare with E04 (two guards)", "E08": "scale/concurrency (pending, M8)"}


def guard_mode_for(exp: str) -> str:
    """E02 uses Prompt Guard only (escalating to the verifier only for over-long inputs); E04/E06 use both guard models; E05 uses the adaptive router."""
    if exp == "E11":
        return "rules"
    return "prompt_guard" if exp in ("E02", "E07") else "adaptive" if exp == "E05" else "adaptive_v2" if exp == "E05b" else "adaptive_v3" if exp == "E05c" else "both"


def uses_rule_screen(exp: str) -> bool:
    return exp in ("E11", "E12")


def naive_retrieval(exp: str) -> bool:
    """E13 experiments model a retrieval layer that does not filter by permission, so the gates behind it carry the whole load."""
    return exp.startswith("E13-")
