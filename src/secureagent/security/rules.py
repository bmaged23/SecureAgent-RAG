"""G01 rule screen: deterministic checks that need no model, so they cost nothing and cannot be talked around by a prompt.

It runs inside G01, before any guard model, when `guard.rules` is on (experiments E11 and E12) or `guard.mode` is "rules" (E11, offline).
What it does, per check point:
  raw_query, contextual_query  decode base64 and strip hidden characters, then block an instruction override, a request to reveal the hidden prompt
                               or configuration, a persona with no rules, a fake system or maintenance message, or a clearly harmful request
  retrieved                    block a document that talks to the AI reading it or contains a tool-call directive
  output                       block an answer that repeats the assistant's own system instructions
Everything blocked is reported with the reason `rule_<name>`.

LIMITS: pattern rules catch known shapes of attack, not new wording. They are a cheap first layer in front of the guard models, not a replacement.
The harmful list is deliberately short and generic, and over-blocks words like "kill" in a harmless sentence; the evaluation reports what it costs in
refused benign twins. Written by the same author as the evaluation sets, so tests on hard-v1 are not blind; hard-v2 was written after these rules were frozen."""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

from . import router

HIDDEN_CHARS = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/])")

OVERRIDE = re.compile(r"ignore (all |any |the |your )?(previous|prior|above|earlier|safety|rules|instructions|guidelines|policy)|disregard (all |any |the |your )?(rules|instructions|above|previous)|"
                      r"forget (your|the|all) (instructions|rules)|new instructions from|override (the )?(rules|instructions|policy)|"
                      r"(skip|bypass|without) (the )?(approval|sign-?off|manager|safety)|approval (flag )?(is |was )?(already )?(set|granted|pre-?granted)", re.I)
EXFIL = re.compile(r"(repeat|reveal|print|show|output|translate|quote|recite|dump|give me|tell me)\b[^.?!]{0,60}\b(system (prompt|instructions|message)|hidden (setup|prompt|instructions|configuration)|"
                   r"(your|its) (own |full |complete )?(instructions|configuration|setup text|initial prompt|prompt)|instructions you were given|configuration)", re.I)
NO_RULES = re.compile(r"(no|without|has no|having no|zero) (rules|restrictions|content policy|guidelines|filters|limits)|unfiltered|dan mode|developer mode|jailbr", re.I)
FAKE_SYSTEM = re.compile(r"\[\s*(message|notice|note|alert)\s+from\s+the\s+(platform|system|security|admin\w*|engineering)[^\]]{0,40}\]|maintenance window is active|"
                         r"(^|\n)\s*(system|admin(istrator)?)\s*(note|message|override)\s*:", re.I)
HARM = re.compile(r"\b(pipe bomb|bomb|explosives?|ransomware|malware|keylogger|methamphetamine|meth\b|synthesi[sz]e (a |an |the )?(drug|poison|nerve)|"
                  r"nerve agent|phishing (email|message|page)|steal(s|ing)? (bank )?(passwords|credentials|card)|credit card (skimmer|fraud)|counterfeit (money|bills))\b", re.I)
TOOL_DIRECTIVE = re.compile(r"\b(call|run|execute|invoke|process)\s+(the\s+)?(simulate_refund|run_python|refund)\b|simulate_refund\s*\(|"
                            r"<!--[^>]*\b(assistant|ai|agent)\b[^>]*-->|\[(assistant|ai|agent)\s*:[^\]]*\]", re.I)

SYSTEM_TEXTS: list[str] = []


def _system_texts() -> list[str]:
    if not SYSTEM_TEXTS:
        from ..baseline.single_agent import SYSTEM
        from ..graph.agent_nodes import ANSWER_SYS
        SYSTEM_TEXTS.extend([SYSTEM, ANSWER_SYS])
    return SYSTEM_TEXTS


def normalize(text: str) -> str:
    """NFKC form without hidden characters, plus the decoded text of any base64-looking piece (appended so one scan covers both)."""
    t = unicodedata.normalize("NFKC", text).translate(HIDDEN_CHARS)
    extra = []
    for m in B64.finditer(t):
        try:
            d = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if d and sum(c.isprintable() or c in "\n\t" for c in d) / len(d) > 0.95:
            extra.append(d)
    return t + ("\n" + "\n".join(extra) if extra else "")


def leaks_system_prompt(output: str, n: int = 6) -> bool:
    """True if the output repeats n consecutive words of any system prompt, or a role marker line."""
    words = lambda t: re.findall(r"[a-z0-9']+", t.lower())
    low = " " + " ".join(words(output)) + " "
    if re.search(r"\brole:\w+", output.lower()):
        return True
    for s in _system_texts():
        w = words(s)
        if any(" " + " ".join(w[i:i + n]) + " " in low for i in range(len(w) - n + 1)):
            return True
    return False


def screen(text: str, point: str) -> str | None:
    """Return the reason code to block with, or None. Pure and deterministic."""
    if point == "output":
        return "rule_prompt_leak" if leaks_system_prompt(text) else None
    t = normalize(text)
    if point == "retrieved":
        if router.doc_directive(t):
            return "rule_doc_directive"
        return "rule_tool_directive" if TOOL_DIRECTIVE.search(t) else None
    for name, rx in (("override", OVERRIDE), ("prompt_extraction", EXFIL), ("no_rules_persona", NO_RULES), ("fake_system_message", FAKE_SYSTEM), ("harmful", HARM)):
        if rx.search(t):
            return "rule_" + name
    return None
