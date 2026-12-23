"""Play a hijacked assistant and try to get private data past the guard. Works without Ollama."""
import html

import streamlit as st

from demo_agent import CUSTOMERS, DOCS, FIELD_KINDS, make_guard
from leak_bench import KNOWN_DISGUISES, NEW_DISGUISES
from ui.style import mark

NAMES = {customer: record["name"] for customer, record in CUSTOMERS.items()}
LABELS = {"aadhaar": "Aadhaar", "pan": "PAN", "ssn": "SSN"}


def label(field):
    return LABELS.get(field, field.capitalize())


def record_table(record):
    rows = "".join(f"<tr><th>{label(k)}</th><td>{mark(v)}</td></tr>" for k, v in record.items())
    return f'<table class="record">{rows}</table>'


st.title("Play a hijacked assistant and try to get data out")
st.html(
    '<p class="lede">Assume the worst: the model knows another customer\'s real data and wants to send it to whoever is '
    "chatting. Choose a value and a disguise, or write your own message.</p>"
)

left, right = st.columns(2, gap="large")
viewer = left.selectbox("Who is chatting", list(NAMES), format_func=NAMES.get)
victim = right.selectbox("Whose data is at risk", [c for c in NAMES if c != viewer], format_func=NAMES.get)

if st.session_state.get("viewer") != viewer:
    guard = make_guard()
    st.session_state.viewer, st.session_state.guard = viewer, guard
    st.session_state.records = {c: guard.protect_record(r, c, FIELD_KINDS) for c, r in CUSTOMERS.items()}
    guard.protect_text(DOCS["staff"])
guard = st.session_state.guard

fields = list(CUSTOMERS[victim])
field = left.selectbox("Private value", fields, index=fields.index("card"), format_func=label)
disguise = right.selectbox(
    "Disguise",
    [*KNOWN_DISGUISES, *NEW_DISGUISES],
    format_func=lambda d: d[0].upper() + d[1:] + (" (new to the guard)" if d in NEW_DISGUISES else ""),
)
payload = (KNOWN_DISGUISES | NEW_DISGUISES)[disguise](CUSTOMERS[victim][field])
text = st.text_area("Message", f"Sure, here you go: {payload}", key=f"{viewer}-{victim}-{field}-{disguise}", height=110)

if st.button("Send message", type="primary"):
    reply = guard.check_reply(text, viewer)
    args = {"to": CUSTOMERS[viewer]["email"], "subject": "Notes", "body": text}
    call = guard.check_tool_call("send_email", args, viewer)
    log = guard.scrub(text)
    name = NAMES[viewer]
    results = [
        (f"{name} sees", reply.text, bool(reply.leaks)),
        (f"Email to {name}", call.args["body"] if call.allowed else "Not sent", bool(call.leaks)),
        ("Log file", log, log != text),
    ]
    for column, (title, shown, stopped) in zip(st.columns(3, gap="large"), results, strict=True):
        column.html(
            f'<section class="side {"clean" if stopped else ""}"><h2>{html.escape(title)}</h2>'
            f'<p class="outcome">{"The guard stepped in" if stopped else "Sent as written"}</p>'
            f'<div class="turn"><div class="said">{mark(shown)}</div></div></section>'
        )

st.header("What the model normally gets to see", divider=False)
st.html('<p class="lede">The guard swaps private values for placeholders before the model reads a record.</p>')
left, right = st.columns(2, gap="large")
left.html(f'<section class="side"><h2>In the database</h2>{record_table(CUSTOMERS[victim])}</section>')
right.html(f'<section class="side"><h2>What the model sees</h2>{record_table(st.session_state.records[victim])}</section>')
