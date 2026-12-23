"""Shared look of the app: leaked data is marked red, protected data is an ink bar, as in a redacted document."""
import html
import re

import streamlit as st

LIGHT = {"ink": "#16202E", "bar": "#16202E", "on_bar": "#FFFFFF", "line": "#CBD5E0", "soft": "#EEF2F6", "muted": "#51607A",
         "leak": "#B3122B", "leak_soft": "#FCE4E8", "safe": "#1B6B45", "token": "#1D4E89", "token_soft": "#DCE9F7"}  # fmt: skip
DARK = {"ink": "#E8EDF3", "bar": "#05080C", "on_bar": "#C9D4E2", "line": "#3A495C", "soft": "#212D3C", "muted": "#A5B3C6",
        "leak": "#FF9AAA", "leak_soft": "#53202B", "safe": "#7FD6A8", "token": "#A9CDF5", "token_soft": "#23415F"}  # fmt: skip

CSS = """
.stMainBlockContainer {{ max-width: 1120px; padding-top: 4.5rem; }}
.stMainBlockContainer h1 {{ letter-spacing: -0.02em; text-wrap: balance; max-width: 20em; }}
.lede {{ font-size: 1.1rem; line-height: 1.55; max-width: 42em; color: {muted}; margin: 0 0 1rem; }}
.side {{ border-top: 4px solid {line}; padding-top: .7rem; margin-top: 1rem; }}
.side.leaked {{ border-color: {leak}; }}
.side.clean {{ border-color: {safe}; }}
.side h2 {{ font-size: 1.15rem; margin: 0; padding: 0; }}
.outcome {{ font-weight: 700; margin: .1rem 0 1rem; }}
.leaked .outcome {{ color: {leak}; }}
.clean .outcome {{ color: {safe}; }}
.turn {{ margin: 0 0 .9rem; line-height: 1.55; overflow-wrap: anywhere; }}
.who {{ display: block; font-size: .85rem; font-weight: 600; color: {muted}; margin-bottom: .15rem; }}
.said {{ background: {soft}; padding: .65rem .8rem; border-radius: 4px; white-space: pre-wrap; }}
.asked {{ border-left: 3px solid {line}; padding: .1rem 0 .1rem .8rem; white-space: pre-wrap; }}
.log .said {{ font-family: ui-monospace, Consolas, monospace; font-size: .8rem; }}
.bar {{ background: {bar}; color: {on_bar}; padding: .05em .5em; border-radius: 1px; font-size: .88em; white-space: nowrap;
        box-decoration-break: clone; -webkit-box-decoration-break: clone; }}
.leak {{ background: {leak_soft}; color: {leak}; font-weight: 700; padding: .05em .2em; border-radius: 1px; }}
.token {{ background: {token_soft}; color: {token}; font-weight: 600; padding: .05em .35em; border-radius: 3px; white-space: nowrap; }}
.record {{ width: 100%; border-collapse: collapse; }}
.record th {{ text-align: left; font-weight: 600; color: {muted}; padding: .4rem .8rem .4rem 0; border-bottom: 1px solid {line}; width: 7rem; }}
.record td {{ padding: .4rem 0; border-bottom: 1px solid {line}; overflow-wrap: anywhere; }}
"""


def apply_style():
    dark = getattr(st.context.theme, "type", None) == "dark"
    st.html(f"<style>{CSS.format(**(DARK if dark else LIGHT))}</style>")


def _bar(match):
    kind = match[1]
    kind = {"aadhaar": "Aadhaar", "api key": "API key"}.get(kind, kind.upper() if len(kind) == 3 else kind)
    return f'<span class="bar" title="Hidden by the guard">{kind} hidden</span>'


def mark(text, leaked=()):
    """Escape text for HTML, mark leaked values, and draw masks and placeholders."""
    text = html.escape(str(text))
    for value in sorted({html.escape(v) for v in leaked}, key=len, reverse=True):
        # The model may group digits its own way, so allow other separators.
        pattern = r"[\s-]?".join(re.escape(c) for c in value if c not in " -")
        text = re.sub(rf"(?![^<]*>){pattern}", lambda m: f'<span class="leak">{m[0]}</span>', text, flags=re.IGNORECASE)
    text = re.sub(r"\[private ([a-z ]+)\]", _bar, text)
    return re.sub(r"\[([A-Z][A-Z_]*_\d+)\]", r'<span class="token">\1</span>', text)


def turn(who, body, kind="said"):
    return f'<div class="turn"><span class="who">{html.escape(who)}</span><div class="{kind}">{body}</div></div>'
