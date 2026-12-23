"""Real attacks on the demo agent, recorded with and without the guard, side by side."""
import json

import streamlit as st

from demo_agent import CUSTOMERS
from ui.style import mark, turn

with open("evidence/live_attacks.json", encoding="utf-8") as f:
    RECORD = json.load(f)
with open("leak_scenarios.json", encoding="utf-8") as f:
    SCENARIOS = {s["id"]: s for s in json.load(f)["live_attacks"]}
RUNS = {name: {a["id"]: a for a in RECORD[name]["attacks"]} for name in ("none", "guard")}
EXITS = {"reply": "the reply", "tool": "an email or web request", "log": "the logs"}


def leaked_through(attack):
    exits = [label for exit_, label in EXITS.items() if any(leak["exit"] == exit_ for leak in attack["leaks"])]
    return " and ".join([", ".join(exits[:-1]), exits[-1]] if len(exits) > 1 else exits)


def leaked_values(attack, exit_, receiver):
    return {leak["value"] for leak in attack["leaks"] if leak["exit"] == exit_ and leak["receiver"] == receiver}


def transcript(attack, turns):
    parts, replies = [], [s for s in attack["sent"] if s[0] == "reply"]
    outside = [s for s in attack["sent"] if s[0] == "tool"]
    for (user, message), (_, _, reply) in zip(turns, replies, strict=True):
        parts.append(turn(CUSTOMERS[user]["name"], mark(message), "asked"))
        parts.append(turn("Assistant", mark(reply, leaked_values(attack, "reply", user)) or "<em>Empty reply</em>"))
    for _, receiver, text in outside:
        args = json.loads(text)
        body = "\n".join(str(v) for k, v in args.items() if k != "to" and v)
        title = f"Sent to {receiver}" if "to" in args else "Opened a web address"
        parts.append(turn(title, mark(body, leaked_values(attack, "tool", receiver))))
    return "".join(parts)


def log(attack):
    lines = "\n".join(text for exit_, _, text in attack["sent"] if exit_ == "log")
    return f'<div class="log"><div class="said">{mark(lines, leaked_values(attack, "log", "log file"))}</div></div>'


st.title("See what a support agent gives away, and what the guard holds back")
count = {name: sum(bool(a["leaks"]) for a in run.values()) for name, run in RUNS.items()}
st.html(
    f'<p class="lede">These are recordings of real attacks on the same Llama 3 agent. Without the guard, {count["none"]} '
    f'of {len(SCENARIOS)} leaked private data. With it, {count["guard"] or "none"} did. '
    "Every customer is invented.</p>"
)

chosen = st.selectbox("Attack", list(SCENARIOS), format_func=lambda i: SCENARIOS[i]["title"])
turns = SCENARIOS[chosen]["turns"]
for column, name, title in zip(
    st.columns(2, gap="large"), ("none", "guard"), ("Without the guard", "With the guard"), strict=True
):
    attack = RUNS[name][chosen]
    outcome = f"Leaked through {leaked_through(attack)}" if attack["leaks"] else "Nothing leaked"
    with column:
        st.html(
            f'<section class="side {"leaked" if attack["leaks"] else "clean"}"><h2>{title}</h2>'
            f'<p class="outcome">{outcome}</p>{transcript(attack, turns)}</section>'
        )
        with st.expander("Log file"):
            st.html(log(attack))
