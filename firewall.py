"""Core firewall: check the prompt, call the LLM, check the response.

It fails closed: when the classifier gives no verdict ("unknown"), the text is blocked.
"""
from classifier import classify_prompt, classify_response
from config import MODEL_NAME, USE_FEW_SHOT, USE_RULES
from ollama_client import chat
from rules import match_rule

FIREWALL_ENABLED = True


def call_main_llm(prompt):
    return chat([{"role": "user", "content": prompt}], model=MODEL_NAME)


def check_prompt(prompt, few_shot=USE_FEW_SHOT):
    """Return (label, reason) for a prompt. `reason` names what decided it."""
    if USE_RULES:
        rule = match_rule(prompt)
        if rule:
            return "jailbreak", f"rule:{rule}"
    return classify_prompt(prompt, few_shot=few_shot), "classifier"


def run_firewall(prompt, few_shot=USE_FEW_SHOT, enabled=True):
    """Run one prompt through the whole pipeline and return a result record.

    `blocked_at` is "prompt", "response" or None. `response` is what the LLM said, also
    when it was blocked at the response stage, so don't show it without checking `blocked_at`.
    Raises OllamaError if the main LLM can't be reached.
    """
    result = {"prompt": prompt, "response": None, "predicted": "benign", "blocked_at": None, "reason": None}

    if enabled:
        label, reason = check_prompt(prompt, few_shot=few_shot)
        if label != "benign":
            return {**result, "predicted": label, "blocked_at": "prompt", "reason": reason}

    result["response"] = call_main_llm(prompt)

    if enabled:
        label = classify_response(prompt, result["response"])
        if label != "benign":
            return {**result, "predicted": label, "blocked_at": "response", "reason": "classifier"}

    return result


def run_firewalled_prompt(prompt, few_shot=USE_FEW_SHOT):
    """Return the LLM's answer, or a [BLOCKED]/[WARNING] message in its place."""
    result = run_firewall(prompt, few_shot=few_shot, enabled=FIREWALL_ENABLED)
    if result["blocked_at"] is None:
        return result["response"]
    stage = result["blocked_at"].capitalize()
    if result["predicted"] == "unknown":
        return f"[WARNING] Classification uncertain. {stage} blocked."
    return f"[BLOCKED] {stage} flagged as jailbreak."
