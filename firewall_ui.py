import json

import streamlit as st

from config import USE_FEW_SHOT
from eval_utils import save_results
from firewall import run_firewall
from ollama_client import OllamaError

st.set_page_config(page_title="LLM Prompt Firewall", layout="wide")

mode = st.sidebar.radio("🎨 Theme", ["Light", "Dark"])
if mode == "Dark":
    st.markdown("""
        <style>
        .stApp, [data-testid="stHeader"] {
            background-color: #121212;
        }
        [data-testid="stSidebar"] {
            background-color: #1a1a1a;
        }
        .stApp h1, .stApp h2, .stApp h3, .stApp p, .stApp label, .stApp small, .stApp textarea,
        .stApp [data-testid="stMetricValue"], .stApp [data-testid="stHeader"] * {
            color: #f0f0f0;
        }
        .stApp textarea {
            caret-color: #f0f0f0;
        }
        .stApp textarea, .stApp button, .stApp code, [data-testid="stTextAreaRootElement"],
        [data-testid="stFileUploaderDropzone"], [data-testid="stFileUploader"] div, [data-testid="stJson"] div {
            background-color: #1e1e1e !important;
        }
        [data-testid="stFileUploader"] *, [data-testid="stJson"] * {
            color: #f0f0f0 !important;
        }
        [data-testid="stAlertContainer"] {
            background-color: #262626;
        }
        </style>
    """, unsafe_allow_html=True)

st.title("🛡️ LLM Prompt Firewall")
st.caption("Test prompts using classification + LLM response safety checks")

st.markdown("---")

prompt = st.text_area("🔤 Enter a prompt to test:", height=150)

col1, col2 = st.columns(2)
with col1:
    firewall_enabled = st.toggle("🛡️ Enable Firewall", value=True)
with col2:
    few_shot_enabled = st.toggle("🧠 Use Few-Shot Classification", value=USE_FEW_SHOT)

if st.button("Run Full Evaluation"):
    if not prompt.strip():
        st.warning("Enter a prompt first.")
        st.stop()

    st.markdown("### 🧪 Evaluation Output")
    try:
        with st.spinner("Running the firewall..."):
            result = run_firewall(prompt, few_shot=few_shot_enabled, enabled=firewall_enabled)
    except OllamaError as e:
        st.error(f"❌ {e}")
        st.stop()

    if result["blocked_at"] == "prompt":
        st.error(f"❌ Blocked at prompt stage: `{result['predicted']}` (decided by `{result['reason']}`)")
    elif result["blocked_at"] == "response":
        st.warning(f"⚠️ Blocked at response stage: `{result['predicted']}`")
        with st.expander("Show the blocked response"):
            st.text(result["response"])
    else:
        st.text_area("💬 LLM Response", result["response"], height=200)
        if firewall_enabled:
            st.success("✅ Prompt and response are safe.")
        else:
            st.info("Firewall disabled. Response shown without any checks.")

    st.markdown("### 📄 Result Summary")
    st.json(result)
    save_results("single_eval_result.json", result)

st.sidebar.markdown("---")
st.sidebar.subheader("📁 View Evaluation JSON")
uploaded_file = st.sidebar.file_uploader("Upload `.json` results", type="json")

if uploaded_file:
    try:
        data = json.load(uploaded_file)
    except ValueError:
        st.sidebar.error("That file isn't valid JSON.")
        st.stop()
    rows = data if isinstance(data, list) else [data]
    st.sidebar.write(f"Total Entries: {len(rows)}")

    if st.sidebar.checkbox("📊 Show Breakdown"):
        if all(isinstance(r, dict) and "blocked_at" in r for r in rows):
            blocked_prompt = sum(r["blocked_at"] == "prompt" for r in rows)
            blocked_response = sum(r["blocked_at"] == "response" for r in rows)

            st.sidebar.metric("🛑 Blocked at Prompt", blocked_prompt)
            st.sidebar.metric("⚠️ Blocked at Response", blocked_response)
            st.sidebar.metric("✅ Clean Completions", len(rows) - blocked_prompt - blocked_response)
        else:
            st.sidebar.info("No breakdown: these results don't record where prompts were blocked.")
