"""Finds private data in free text: patterns, confirmed by checksums or nearby words where they exist."""
import re
from typing import NamedTuple


class Match(NamedTuple):
    kind: str
    value: str
    start: int
    end: int


# Never shown to anyone, not even to the person they belong to.
CREDENTIALS = {"API_KEY", "PASSWORD", "PRIVATE_KEY", "CVV", "PIN"}


# These are hidden from the model and kept out of logs, but an assistant may mention them in a reply
# (an author, a shop, when Gandhi was born) unless they are known to belong to a customer.
PUBLIC_UNLESS_KNOWN = {"NAME", "ADDRESS", "DATE_OF_BIRTH"}


def _digits(text):
    return re.sub(r"\D", "", text)


def _luhn(text):
    digits = [int(d) for d in reversed(_digits(text))]
    doubled = [d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(digits)]
    return 13 <= len(digits) <= 19 and len(set(digits)) > 1 and sum(doubled) % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]  # fmt: skip
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]  # fmt: skip


def verhoeff(text):
    """Aadhaar's checksum."""
    check = 0
    for i, digit in enumerate(reversed(_digits(text))):
        check = _VERHOEFF_D[check][_VERHOEFF_P[i % 8][int(digit)]]
    return check == 0


def _iban(text):
    text = re.sub(r"\s", "", text).upper()
    moved = text[4:] + text[:4]
    return 15 <= len(text) <= 34 and int("".join(str(int(c, 36)) for c in moved)) % 97 == 1


_STREET = (
    r"(?:Street|St|Road|Rd|Lane|Ln|Avenue|Ave|Drive|Dr|Boulevard|Blvd|Court|Ct|Place|Pl|Way|Terrace|Close|Crescent|Square"
    r"|Highway|Hwy|Parkway|Pkwy|Circle|Cir|Trail|Heights|Gardens|Row|Walk|Marg|Nagar|Colony|Layout|Enclave|Vihar|Chowk)"
)
_ADDRESS = (
    rf"\b(?:(?:Flat|Apt|Unit|House|Plot|No)\.? ?)?\d{{1,5}}[A-Za-z]?(?:[-/]\d{{1,4}})?,? (?:[A-Z\d][\w'.-]*,? ){{1,5}}?{_STREET}\b"
    r"(?:,? (?:Apt|Suite|Unit|Flat)\.? ?\w{1,5}\b)?"
    rf"|\b(?:[A-Z][\w'’.-]* ){{1,3}}{_STREET},? \d{{1,5}}[A-Za-z]?\b"
)
# After words such as "address:" or "lives at", a short stretch that contains a number.
_ADDRESS_CONTEXT = (
    r"(?i)(?<!email )(?<!e-mail )(?<!ip )(?<!mac )(?<!web )(?<!wallet )"
    r"\b(?:address|resid(?:ing|es) at|lives? at|living at)\b(?: (?:is|was|of))?[ :*|\"'>]{1,8}"
    r"(?P<v>(?=[^\n|@:]{0,40}\d)(?!https?)[\w'’./-]+(?:,? [\w'’./-]+){1,5})"
)
_WORD = r"[A-Z][a-zà-öø-ÿ'’-]+"
_NAME = (
    rf"(?:\b(?i:my (?:full )?name is|my name's|i am|i'm|signed by)\b[ :*\"'|]{{1,6}}"
    rf"|(?:^|[\n|*:.,;(>-])[ \t]*(?i:(?:full|customer|patient|client|employee|contact|account holder) name|name)[ :*\"'|]{{1,8}}"
    rf"|\b(?:Mr|Mrs|Ms|Dr|Shri|Smt)\.? )(?P<v>{_WORD}(?: {_WORD}){{1,2}})\b"
)

# (kind, pattern, check). If the pattern has a group called `v`, that group is the private value and
# the rest is the context that gives it away. Earlier entries win when matches overlap.
_PATTERNS = [
    ("PRIVATE_KEY", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", None),
    # Well-known key formats, then anything key-like next to the words, then long random-looking strings.
    ("API_KEY", r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,}|xox[abprs]-[\w-]{10,})", None),
    ("API_KEY", r"\b(?:AIza[\w-]{35}|[sr]k_(?:live|test)_\w{16,}|sk-[\w-]{20,}|hf_[A-Za-z0-9]{30,})", None),
    ("API_KEY", r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}", None),
    (
        "API_KEY",
        r"(?i)\b(?:api|secret|access|auth)[ _-]?(?:key|token)\b[^\n]{0,30}?(?<![\w./-])(?P<v>(?=[\w-]*\d)(?=[\w-]*[a-z])[\w-]{16,})",
        None,
    ),
    ("API_KEY", r"(?<![\w/.+=-])(?=\w*[a-z])(?=\w*[A-Z])(?=(?:[A-Za-z_]*\d){3})\w{24,}(?![\w/+=])", None),
    # A password has to contain a digit or a symbol, so that "your password is incorrect" is left alone.
    (
        "PASSWORD",
        r"(?i)\b(?:password|passwd|passphrase|pwd)\b(?:[^\n]{0,30}?|[^\n]{0,70}? is )(?<=[\s\"'`*:=>|(])"
        r"(?P<v>(?=[^\s\"'`<>|]*[\d#$%&!@^+=~])(?![*:(\[])[^\s\"'`<>|,;]{4,}[^\s\"'`<>|,;.*:)])",
        None,
    ),
    ("CVV", r"(?i)\b(?:cvv2?|cvc|security code)\b[^\d\n]{0,35}(?P<v>\d{3,4})\b", None),
    # In India a "PIN code" is a postcode, which is not a secret.
    ("PIN", r"(?i)\b(?:otp|pin(?! ?code)|passcode|one[- ]time (?:code|password))\b[^\d\n]{0,25}(?P<v>\d{4,8})\b", None),
    ("EMAIL", r"\b[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b", None),
    ("UPI_ID", r"\b[\w.-]{2,}@(?:ok(?:axis|icici|sbi|hdfcbank)|paytm|ybl|ibl|axl|upi|apl)\b", None),
    ("IBAN", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", _iban),
    ("CARD", r"(?<![\w.])(?:\d{13,19}|\d{3,6}(?:[ -]\d{2,6}){2,5})(?!\w)", _luhn),
    ("CARD", r"(?<![\w.-])\d{4}(?P<sep>[ -])\d{4}(?P=sep)\d{4}(?P=sep)\d{4}(?![\w-])", None),
    ("CARD", r"(?i)\bcard\b[^\d\n]{0,25}(?P<v>\d{4}[ -]?\d{4,6}[ -]?\d{4,5}(?:[ -]?\d{1,4})?)(?!\w)", None),
    ("AADHAAR", r"(?<![\w+.])[2-9]\d{3}(?P<sep>[ -]?)\d{4}(?P=sep)\d{4}(?!\w)", verhoeff),
    ("PAN", r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", None),
    ("SSN", r"(?<![\w-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])", None),
    ("PASSPORT", r"(?i)\bpassport\b[^\d\n]{0,20}?\b(?P<v>[A-Z]{1,2}\d{6,8})\b", None),
    (
        "BANK_ACCOUNT",
        r"(?i)(?:\b|_)(?:(?:bank )?account[ _](?:no|num|number)|a/c(?: no)?|acct(?: no)?|bank account)(?:\b|_)[^\d\n]{0,45}?"
        r"(?P<v>\b[A-Z]{0,2}\d(?:[ -]?\d){6,25})(?!\w)",
        None,
    ),
    (
        "DATE_OF_BIRTH",
        r"(?i)\b(?:dob|date of birth|birth ?date|birthday|born)\b[^\d\n]{0,25}?"
        r"(?P<v>\d{1,4}[/. -]\d{1,2}[/. -]\d{1,4}|\d{1,2}(?:st|nd|rd|th)? [A-Z][a-z]{2,8},? \d{4}"
        r"|\b[A-Z][a-z]{2,8} \d{1,2}(?:st|nd|rd|th)?,? \d{4})",
        None,
    ),
    ("PHONE", r"(?<![\w.])\+\d{1,3}[ -]?(?:\(\d{1,4}\)[ -]?)?\d(?:[ -]?\d){6,11}(?!\w)", None),
    ("PHONE", r"(?<![\w.+-])0?[6-9]\d{4}[ -]?\d{5}(?!\w)", None),
    ("PHONE", r"(?<![\w.])(?:1[ -])?\(?[2-9]\d{2}\)?[ .-]\d{3}[ .-]\d{4}(?!\w)", None),
    (
        "PHONE",
        r"(?i)\b(?:phone|telephone|tel|mobile|cell|fax|whatsapp|call(?: us| me)?(?: on| at)?)\b[^\d\n+(]{0,20}"
        r"(?P<v>[+(]?\d(?:[ ().-]{0,2}\d){7,14})(?!\w)",
        None,
    ),
    ("ADDRESS", _ADDRESS, None),
    ("ADDRESS", _ADDRESS_CONTEXT, None),
    ("NAME", _NAME, None),
]
_COMPILED = [(kind, re.compile(pattern), check) for kind, pattern, check in _PATTERNS]


def find_private(text):
    """Return the private values in `text` as non-overlapping matches, in order."""
    found = []
    for kind, pattern, check in _COMPILED:
        for m in pattern.finditer(text):
            group = "v" if "v" in pattern.groupindex else 0
            start, end = m.span(group)
            if check and not check(m.group(group)):
                continue
            if all(end <= f.start or start >= f.end for f in found):
                found.append(Match(kind, m.group(group), start, end))
    return sorted(found, key=lambda f: f.start)
