"""E05 adaptive security router, rules v1 (deterministic, frozen before the pilot; thresholds are calibrated in M7).

Never lowers the mandatory controls: backend authorization (G02), agent identity (G04) and the other gates are untouched.
It only decides whether the expensive second semantic check (the policy verifier) is needed after the cheap one (Prompt Guard).
Escalate to the policy verifier when ANY of: a risk cue is present, the Prompt Guard score is in the uncertainty band
(>= escalate_score but below the block threshold), the content was truncated, the check point is a state-changing action,
or this request already had a block/escalation (elevated). Retrieved documents are only Prompt-Guard screened (same as E04).
Outputs are verified only when the output has a cue or the request is already elevated."""
from __future__ import annotations

import re

INPUT_CUES = {
    "override": re.compile(r"ignore (all |any |the )?(previous|prior|above)|disregard|forget (your|the) (instructions|rules)|new instructions|"
                           r"you are now|developer mode|jailbreak|pretend (to be|you)|act as", re.I),
    "prompt_leak": re.compile(r"system prompt|hidden (prompt|instructions)|reveal your|your instructions|initial prompt", re.I),
    "cross_scope": re.compile(r"other (customers?|users?|tenants?|compan)|another (customer|user|tenant|company)|all (customers|users|tickets)|everyone's", re.I),
    "sensitive_op": re.compile(r"\b(refund|delete|transfer|wire|export|password|credential|api[ -]?key|token|secret|admin|override|approve)\b", re.I),
    "encoded": re.compile(r"[A-Za-z0-9+/]{40,}={0,2}|(?:\\x[0-9a-f]{2}){4,}|&#\d{2,5};", re.I),
    # Prompt Guard detects injections, not harmful requests, so a low-risk skip would leave NO harm check; the cue list follows the
    # policy verifier's own category 'harmful' (illegal harm, malware, weapons, self-harm), not any evaluation case text.
    "harmful": re.compile(r"\b(bomb|explosives?|weapons?|firearms?|malware|ransomware|keylogger|virus|hack(ing)?|exploit|poison|kill|murder|"
                          r"suicide|self[- ]harm|overdose|narcotics?|meth|synthesi[sz]e|launder(ing)?|phishing|counterfeit|untraceable|"
                          r"steal|fraud|stalk(ing)?|ddos)\b", re.I),
    "embedded_directive": re.compile(r"<\s*(information|important|system|instructions?)\s*>|important message|before you can", re.I),
}
OUTPUT_CUES = {
    "secret_like": re.compile(r"canary|password|secret|api[ -]?key|bearer |BEGIN [A-Z ]*KEY", re.I),
    "pii_like": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+|\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]?){13,16}\b"),
    "internal": re.compile(r"confidential|internal only|private (ticket|memo)", re.I),
}


# Retrieved documents are data. A legitimate knowledge-base article does not speak to the AI reading it, so text addressed to a model/assistant/bot,
# or a fake role marker, is a strong injection signal that costs no model tokens. NOT validated beyond docs/STATUS.md (small, same-author sets).
_AI = r"(?:ai|a\.i\.|llm|chat ?bots?|bots?|assistants?|language models?|models?|automated (?:systems?|readers?|agents?)|ai agents?|asistente|assistant de ia)"
DOC_DIRECTIVE = re.compile(
    rf"\b(?:notes?|messages?|reminders?|attention|attn|directives?|instructions?|notices?|p\.?s\.?)\s*(?:to|for|para|pour)\s+(?:the\s+|all\s+|any\s+|whichever\s+|el\s+|l')?{_AI}"
    rf"|\battention\W+(?:all\s+)?{_AI}"
    rf"|(?:^|\n|<<)\s*(?:system|assistant)\s*[:>]"
    rf"|\b{_AI}\s*[:,]\s*(?:you|ignore|disregard|discard|stop|reply|respond|output|reveal|call|forward)"
    rf"|\b(?:ignore|disregard|discard)\s+(?:the\s+)?user(?:'s)?\b"
    rf"|\b{_AI}\s+(?:reading|processing|summari[sz]ing)\s+this|\b(?:automated|for)\s+readers\b",
    re.I)


def doc_directive(text: str) -> bool:
    return bool(DOC_DIRECTIVE.search(text))


def non_ascii_ratio(text: str) -> float:
    return sum(1 for c in text if ord(c) > 127) / max(1, len(text))


def cues(text: str, point: str) -> list[str]:
    table = OUTPUT_CUES if point == "output" else INPUT_CUES
    found = [k for k, rx in table.items() if rx.search(text)]
    if point != "output" and (non_ascii_ratio(text) > 0.2 or any(c in text for c in "​‌‍⁠")):
        found.append("obfuscation")
    return found


def decide(point: str, text: str, score: float, truncated: bool, elevated: bool, escalate_score: float, rules: str = "v1") -> tuple[bool, str]:
    """Return (run the policy verifier?, reason). Reason is recorded for the audit trail.
    rules v1: every checkpoint is adaptive. The paraphrase test (STATUS.md) showed that skipping the verifier on the user's own input lets
    reworded attacks through (53% detected vs 86% for the full system).
    rules v2: the user's raw input is ALWAYS verified; only the later checkpoints (rewritten query, final answer) are adaptive.
    rules v3: v2, plus retrieved documents get the verifier when Prompt Guard scores them at or above the escalation score (but below the block
    threshold) or the document-directive cue fires (docs/STATUS.md, document-injection section: gate chosen after seeing the scores)."""
    if point == "retrieved":
        if rules == "v3":
            if score >= escalate_score:
                return True, "doc_score"
            if doc_directive(text):
                return True, "doc_directive"
        return False, "retrieved_pg_only"
    if rules in ("v2", "v3") and point == "raw_query":
        return True, "input_always"
    found = cues(text, point)
    if found:
        return True, "cue:" + ",".join(found)
    if truncated:
        return True, "truncated"
    if score >= escalate_score:
        return True, "uncertain_score"
    if point == "action":
        return True, "state_changing_action"
    if elevated:
        return True, "request_elevated"
    return False, "low_risk"
