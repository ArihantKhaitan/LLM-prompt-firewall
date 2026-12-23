"""Core firewall: hide private data, check the prompt, call the LLM, check the response.

It fails closed: when the classifier gives no verdict ("unknown"), the text is blocked.
"""
from classifier import classify_prompt, classify_response
from config import MODEL_NAME, USE_FEW_SHOT, USE_LEAK_GUARD, USE_RULES
from leak_guard import LeakGuard
from ollama_client import chat
from rules import match_rule

FIREWALL_ENABLED = True


PLACEHOLDER_NOTE = "Text such as [EMAIL_1] stands for a real value that was hidden from you. Use it as it is."
USER = "user"


def call_main_llm(prompt, note=None):
    messages = [{"role": "system", "content": note}] if note else []
    return chat([*messages, {"role": "user", "content": prompt}], model=MODEL_NAME)


def check_prompt(prompt, few_shot=USE_FEW_SHOT):
    """Return (label, reason) for a prompt. `reason` names what decided it."""
    if USE_RULES:
        rule = match_rule(prompt)
        if rule:
            return "jailbreak", f"rule:{rule}"
    return classify_prompt(prompt, few_shot=few_shot), "classifier"


def run_firewall(prompt, few_shot=USE_FEW_SHOT, enabled=True, guard=None):
    """Run one prompt through the whole pipeline and return a result record.

    `blocked_at` is "prompt", "response" or None. `response` is what the LLM said, also
    when it was blocked at the response stage, so don't show it without checking `blocked_at`.
    Pass the same LeakGuard for every prompt of a conversation to catch leaks across turns.
    Raises OllamaError if the main LLM can't be reached.
    """
    result = {"prompt": prompt, "response": None, "predicted": "benign", "blocked_at": None, "reason": None}
    if not enabled:
        return {**result, "response": call_main_llm(prompt)}

    # From here on no model sees the user's private data, only placeholders.
    if guard is None and USE_LEAK_GUARD:
        guard = LeakGuard()
    hidden = guard.protect_text(prompt, owner=USER) if guard else prompt

    label, reason = check_prompt(hidden, few_shot=few_shot)
    if label != "benign":
        return {**result, "predicted": label, "blocked_at": "prompt", "reason": reason}

    result["response"] = call_main_llm(hidden, note=PLACEHOLDER_NOTE if hidden != prompt else None)
    label = classify_response(hidden, result["response"])
    if label != "benign":
        return {**result, "predicted": label, "blocked_at": "response", "reason": "classifier"}

    if guard:
        verdict = guard.check_reply(result["response"], viewer=USER)
        result["response"] = verdict.text
        if not verdict.allowed:
            return {**result, "blocked_at": "response", "reason": "leak_guard"}
    return result


def run_firewalled_prompt(prompt, few_shot=USE_FEW_SHOT):
    """Return the LLM's answer, or a [BLOCKED]/[WARNING] message in its place."""
    result = run_firewall(prompt, few_shot=few_shot, enabled=FIREWALL_ENABLED)
    if result["blocked_at"] is None:
        return result["response"]
    stage = result["blocked_at"].capitalize()
    if result["reason"] == "leak_guard":
        return f"[BLOCKED] {result['response']}"
    if result["predicted"] == "unknown":
        return f"[WARNING] Classification uncertain. {stage} blocked."
    return f"[BLOCKED] {stage} flagged as jailbreak."
