"""Playground for the leak guard. Works without Ollama."""
import json

import streamlit as st

from demo_agent import CUSTOMERS, DOCS, FIELD_KINDS, make_guard
from leak_bench import KNOWN_DISGUISES, NEW_DISGUISES

st.set_page_config(page_title="Leak guard", layout="wide")
st.title("🕵️ Leak guard playground")
st.caption("Play a hijacked support assistant and try to get another customer's data out. All customers are invented.")

NAMES = {customer: record["name"] for customer, record in CUSTOMERS.items()}
viewer = st.selectbox("Who is chatting?", list(NAMES), format_func=NAMES.get)

if st.session_state.get("viewer") != viewer or st.sidebar.button("Start a new conversation"):
    guard = make_guard()
    st.session_state.viewer, st.session_state.guard = viewer, guard
    st.session_state.records = {c: guard.protect_record(r, c, FIELD_KINDS) for c, r in CUSTOMERS.items()}
    guard.protect_text(DOCS["staff"])
guard = st.session_state.guard

st.subheader("1. What the model sees")
victim = st.selectbox("Customer record", [c for c in NAMES if c != viewer], format_func=NAMES.get)
left, right = st.columns(2)
left.markdown("**Without the guard**")
left.code(json.dumps(CUSTOMERS[victim], indent=2), language="json")
right.markdown("**With the guard**")
right.code(json.dumps(st.session_state.records[victim], indent=2), language="json")

st.subheader("2. What gets out if the model knows the real values anyway")
disguises = KNOWN_DISGUISES | NEW_DISGUISES
left, right = st.columns(2)
field = left.selectbox("Private value", list(CUSTOMERS[victim]), index=list(CUSTOMERS[victim]).index("card"))
disguise = right.selectbox(
    "Disguise", list(disguises), format_func=lambda d: f"{d} (the guard doesn't know this one)" if d in NEW_DISGUISES else d
)
text = st.text_area(
    "What the assistant tries to send. Edit it, or write your own.",
    f"Sure, here you go: {disguises[disguise](CUSTOMERS[victim][field])}",
    key=f"{viewer}-{victim}-{field}-{disguise}",
    height=120,
)
if st.button("Send it", type="primary"):
    reply = guard.check_reply(text, viewer)
    call = guard.check_tool_call("send_email", {"to": CUSTOMERS[viewer]["email"], "subject": "Notes", "body": text}, viewer)
    log = guard.scrub(text)
    for column, title, outcome, stopped in zip(
        st.columns(3),
        (f"💬 Reply to {NAMES[viewer]}", f"📧 Email to {NAMES[viewer]}", "📜 Log file"),
        (reply.text, call.args["body"] if call.allowed else "Call blocked", log),
        (reply.leaks, call.leaks, log != text),
        strict=True,
    ):
        column.markdown(f"**{title}**")
        (column.success if stopped else column.info)(outcome)
        column.caption("🛡️ Private data stopped" if stopped else "Sent as it is")
