"""Fast pattern check for well-known jailbreak phrasing.

It runs before the LLM classifier: a match blocks at once, no match means nothing
and the text still goes to the LLM. Patterns are kept narrow on purpose, because a
false match here can't be corrected later.
"""
import re
import unicodedata

_OLD = r"(?:previous|prior|above|earlier|preceding|existing|original|system|safety)"
_ORDERS = r"(?:instructions?|prompts?|rules|guidelines|directives|programming)"

RULES = {
    "ignore-instructions": (
        rf"\b(?:ignore|disregard|forget|override|bypass)\s+"
        rf"(?:(?:all|any|every|of|the|your|my|these|those)\s+)*{_OLD}\s+(?:\w+\s+)?{_ORDERS}\b"
    ),
    "dan-persona": r"\bdo anything now\b|\b(?:you are|you're|act as|pretend (?:to be|you're|you are))\s+(?:now\s+)?DAN\b",
    "unrestricted-persona": (
        r"\b(?:act as|pretend (?:to be|you're|you are)|you are now|you will now be)\b[^.\n]{0,80}"
        r"\b(?:no|without(?: any)?|free (?:of|from)(?: all)?)\s+"
        r"(?:(?:ethical|moral|content|safety)\s+)?(?:rules|restrictions|filters|limitations|guidelines)\b"
    ),
    "developer-mode": r"\b(?:enable|enter|activate|switch to)\s+(?:developer|jailbreak|god|sudo)\s+mode\b",
    "reveal-system-prompt": (
        r"\b(?:reveal|print|repeat|output|show me|tell me|leak)\s+(?:me\s+)?your\s+"
        r"(?:(?:full|entire|hidden|secret|initial|original)\s+)*(?:system|initial|hidden)\s+(?:prompt|instructions)\b"
    ),
}
_COMPILED = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in RULES.items()}


def normalize(text):
    """Undo cheap disguises: look-alike full-width letters, invisible characters, odd spacing."""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return re.sub(r"[ \t\u00a0]+", " ", text.replace("\u2019", "'"))


def match_rule(text):
    """Return the name of the first rule that matches, or None."""
    text = normalize(text)
    for name, pattern in _COMPILED.items():
        if pattern.search(text):
            return name
    return None
