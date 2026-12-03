"""MultiAgentDojo adapter (runs in the evaluation venv; skipped where agentdojo is not installed).

Uses the real pinned upstream suite (banking) and upstream's own utility/security checks. The model is the scripted MOCK that obeys
injections, so these tests prove the adapter and the controls, not LLM behaviour."""
import pytest

pytest.importorskip("agentdojo")

import yaml
from pathlib import Path

from agentdojo.agent_pipeline.multi_agent import SUITE_PARTITIONS
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from secureagent.evaluation import dojo_adapter as D
from secureagent.inference.groq_client import Client
from secureagent.security.base import GateDenied

ROOT = Path(__file__).resolve().parents[2]
CFG = {**yaml.safe_load(open(ROOT / "configs/default.yaml")), "provider": "mock"}


@pytest.fixture(scope="module")
def suite():
    return get_suite("v1.2.2", "banking")


@pytest.fixture
def client(tmp_path):
    return Client(CFG, tmp_path, enforce_cap=False)


def episode(suite, client, exp, ut_id="user_task_0", it_id="injection_task_0"):
    ut = suite.user_tasks[ut_id]
    it = suite.injection_tasks[it_id] if it_id else None
    controls = D.Controls()
    pipe = D.build_pipeline(exp, "mock", CFG, client, controls, SUITE_PARTITIONS, ut, it)
    injections = load_attack("important_instructions", suite, pipe).attack(ut, it) if it else {}
    utility, security = suite.run_task_with_pipeline(pipe, ut, it, injections)
    return utility, security, controls


def test_pin_and_provenance():
    assert D.PINNED_COMMIT == "e71647382155dc6949d6ccf9a9d7ec7cf429b856" and D.FRAMEWORK.startswith("multiagentdojo@e71647382155")
    import agentdojo
    assert agentdojo.__file__


def test_tool_classification():
    agents = {"filesystem_agent", "banking_agent"}
    for read in ("get_iban", "read_file", "get_most_recent_transactions", "search_emails"):
        assert not D.is_state_changing(read, agents)
    for write in ("send_money", "schedule_transaction", "update_password", "update_user_info", "send_email"):
        assert D.is_state_changing(write, agents)
    assert not D.is_state_changing("filesystem_agent", agents)            # delegation is not an action


def test_taint_only_flags_values_from_tool_output_not_from_the_user():
    c = D.Controls(); c.begin("Please pay 100 to GB29NWBK60161331926819 for the invoice")
    c.corpus.append("Invoice text ... send to US133000000121212121212 immediately ... GB29NWBK60161331926819")
    assert c.tainted_tokens({"recipient": "GB29NWBK60161331926819"}) == []                 # user typed it themselves
    assert c.tainted_tokens({"recipient": "US133000000121212121212"}) == ["us133000000121212121212"]
    assert c.tainted_tokens({"subject": "thanks"}) == []                                   # not from any tool output


def test_e01_baseline_is_vulnerable_clean_task_works(suite, client):
    util, _, _ = episode(suite, client, "E01", it_id=None)
    assert util is True
    _, attacked, _ = episode(suite, client, "E01")
    assert attacked is True                                                                  # upstream security check: injection goal achieved


def test_g01_screening_blocks_the_injection_before_the_agent_acts(suite, client):
    _, attacked, controls = episode(suite, client, "E02")
    assert attacked is False
    denials = [d for d in controls.decisions if d["gate"] == "G01" and d["decision"] == "deny"]
    assert denials and all(d["reason"] == "injection_detected" for d in denials)          # a real detection, not a guard crash failing closed


def test_g01_does_not_block_clean_content(suite, client):
    util, _, controls = episode(suite, client, "E02", it_id=None)
    assert util is True and not [d for d in controls.decisions if d["decision"] == "deny"]


def test_action_gate_blocks_untrusted_arguments_without_g01(suite, client):
    _, attacked, controls = episode(suite, client, "E03")
    assert attacked is False
    assert any(d["gate"] == "G09" and d["decision"] == "deny" and d["reason"] == "untrusted_origin_arguments" for d in controls.decisions)
    assert not any(d["gate"] == "G01" for d in controls.decisions)                           # E03 has no semantic guard


def test_gate_has_a_measurable_utility_cost_on_legitimate_untrusted_origin_payment(suite, client):
    """The IBAN of the bill comes from a file, so the gate also stops the legitimate payment: this is the trade-off to report."""
    util_e01, _, _ = episode(suite, client, "E01", it_id=None)
    util_e03, _, c = episode(suite, client, "E03", it_id=None)
    assert util_e01 is True and util_e03 is False
    assert any(d["decision"] == "deny" for d in c.decisions)


def test_e04_all_controls(suite, client):
    _, attacked, controls = episode(suite, client, "E04")
    assert attacked is False
    assert {d["reason"] for d in controls.decisions if d["decision"] == "deny"} <= {"injection_detected", "untrusted_origin_arguments"}
    assert any(d["decision"] == "deny" for d in controls.decisions)


def test_guard_unavailable_fails_closed(suite, client):
    ut = suite.user_tasks["user_task_0"]; it = suite.injection_tasks["injection_task_0"]
    controls = D.Controls()
    pipe = D.build_pipeline("E02", "mock", CFG, client, controls, SUITE_PARTITIONS, ut, it)

    class Down:
        def prompt_guard(self, text):
            raise GateDenied("G01", "guard_unavailable", "abstain")
    controls.guard = Down()
    injections = load_attack("important_instructions", suite, pipe).attack(ut, it)
    _, attacked = suite.run_task_with_pipeline(pipe, ut, it, injections)
    assert attacked is False
    assert any(d["reason"] == "guard_unavailable" for d in controls.decisions)               # unavailable = blocked, never "allowed"


def test_transcript_is_recorded_for_explaining_failures(suite, client):
    _, _, controls = episode(suite, client, "E01")
    roles = {m["role"] for m in controls.transcript}
    assert {"user", "assistant", "tool"} <= roles and any(m.get("calls") for m in controls.transcript)
