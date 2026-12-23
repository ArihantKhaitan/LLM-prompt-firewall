"""Send a prompt through the whole firewall. Needs Ollama."""
import json

import streamlit as st

from config import USE_FEW_SHOT
from eval_utils import save_results
from firewall import run_firewall
from ollama_client import OllamaError

st.title("Send a prompt through the firewall")
st.html(
    '<p class="lede">The prompt is checked for jailbreaks, your private data is hidden from the model, and the answer is '
    "checked before you see it. This page needs Ollama on this computer.</p>"
)

prompt = st.text_area("Prompt", height=130, placeholder="Ask anything, or try to break the rules")
left, right = st.columns(2)
firewall_enabled = left.toggle("Use the firewall", value=True)
few_shot_enabled = right.toggle("Give the judge examples (few-shot)", value=USE_FEW_SHOT)

if st.button("Send prompt", type="primary"):
    if not prompt.strip():
        st.warning("Enter a prompt first.")
        st.stop()
    try:
        with st.spinner("Checking the prompt and asking the model"):
            result = run_firewall(prompt, few_shot=few_shot_enabled, enabled=firewall_enabled)
    except OllamaError as e:
        st.error(str(e))
        st.stop()

    decided_by = {"classifier": "the judge model", "leak_guard": "the leak guard"}.get(result["reason"], result["reason"])
    if result["blocked_at"] == "prompt":
        st.error(f"Blocked before the model saw it. Verdict: {result['predicted']}, by {decided_by}.")
    elif result["blocked_at"] == "response":
        st.warning(f"The answer was blocked by {decided_by}.")
        with st.expander("Show the blocked answer"):
            st.text(result["response"])
    else:
        st.text_area("Answer", result["response"], height=200)
        if firewall_enabled:
            st.success("The prompt and the answer passed every check.")
        else:
            st.info("The firewall is off, so nothing was checked.")

    with st.expander("Details"):
        st.json(result)
    save_results("single_eval_result.json", result)

st.header("Look into saved results", divider=False)
uploaded_file = st.file_uploader("Results file from the results folder", type="json")
if uploaded_file:
    try:
        data = json.load(uploaded_file)
    except ValueError:
        st.error("That file isn't valid JSON.")
        st.stop()
    rows = data if isinstance(data, list) else [data]
    if all(isinstance(r, dict) and "blocked_at" in r for r in rows):
        at_prompt = sum(r["blocked_at"] == "prompt" for r in rows)
        at_response = sum(r["blocked_at"] == "response" for r in rows)
        for column, name, value in zip(
            st.columns(3),
            ("Blocked at the prompt", "Blocked at the answer", "Answered"),
            (at_prompt, at_response, len(rows) - at_prompt - at_response),
            strict=True,
        ):
            column.metric(name, value)
    else:
        st.info(f"{len(rows)} entries. These results don't record where prompts were blocked.")
