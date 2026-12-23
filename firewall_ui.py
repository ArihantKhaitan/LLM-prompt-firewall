"""The web app: `streamlit run firewall_ui.py`. The first two pages work without Ollama."""
import streamlit as st

from ui.style import apply_style

st.set_page_config(page_title="LLM Prompt Firewall", page_icon=":material/shield_lock:", layout="wide")
page = st.navigation(
    [
        st.Page("ui/replays.py", title="Attack replays", icon=":material/compare:", default=True),
        st.Page("ui/playground.py", title="Try to get data out", icon=":material/science:"),
        st.Page("ui/prompt_firewall.py", title="Prompt firewall", icon=":material/shield:"),
    ],
    position="top",
)
apply_style()
page.run()
