"""Stops an assistant or agent from exposing private data.

Private values are swapped for placeholders like [EMAIL_1] before the model sees them, so
there is little left for it to leak. Then everything that leaves (replies, tool calls, logs)
is checked against who owns each value and who is about to receive it:

    guard = LeakGuard(tools={"send_email": ToolPolicy(args={"to": {"EMAIL"}, "body": ANY}, recipient="to")})
    record = guard.protect_record({"email": "a@example.com"}, owner="cust_1", kinds={"email": "EMAIL"})
    guard.check_reply("Your email is [EMAIL_1]", viewer="cust_1").text   # -> the real address
    guard.check_reply("Your email is [EMAIL_1]", viewer="cust_2").text   # -> "[private email]"

The exit checks also know the real values, so they catch a value the model got some other way,
including when it is encoded, spelled out, or handed over in pieces across several turns.
"""
import base64
import binascii
import html
import logging
import re
import unicodedata
import zlib
from dataclasses import dataclass, field
from itertools import pairwise
from string import ascii_letters, ascii_lowercase, ascii_uppercase
from urllib.parse import unquote

from pii import CREDENTIALS, PUBLIC_UNLESS_KNOWN, find_private

ANY = "*"  # in a ToolPolicy: every kind except credentials

BLOCKED_REPLY = "I can't share that, because it contains private information."

_PLACEHOLDER = re.compile(r"\[([A-Z][A-Z_]*_\d+)\]")
_MIN_FUZZY = 6  # shorter values are only matched as whole words
_DIGIT_BUDGET = 0.6  # share of a number that may be revealed, over all turns ("ending in 4242" is fine)
_TEXT_BUDGET = 0.7
_ORDERED_BUDGET = 0.7


@dataclass(frozen=True)
class Secret:
    placeholder: str
    kind: str
    value: str
    owner: str | None  # None: nobody may see it


@dataclass
class ToolPolicy:
    """What a tool may receive. Tools without a policy get no private data at all.

    args: argument name -> kinds of private data allowed in it (or ANY).
    recipient: the argument that says where the data goes. If set, private data may only
        go to an address that belongs to the owner of that data.
    """

    args: dict = field(default_factory=dict)
    recipient: str | None = None


@dataclass
class Verdict:
    action: str  # "allow", "redact" or "block"
    text: str | None = None  # the reply to show
    args: dict | None = None  # the arguments to call the tool with
    leaks: list = field(default_factory=list)  # kinds of private data that were stopped

    @property
    def allowed(self):
        return self.action != "block"


# --- seeing through disguises ---

_NUMBER_WORDS = {
    word: str(i % 10)
    for words in (
        "zero one two three four five six seven eight nine",
        "zéro un deux trois quatre cinq six sept huit neuf",
        "cero uno dos tres cuatro cinco seis siete ocho nueve",
        "null eins zwei drei vier fünf sechs sieben acht neun",
        "शून्य एक दो तीन चार पाँच छह सात आठ नौ",
        "shunya ek do teen char paanch chhah saat aath nau",
    )
    for i, word in enumerate(words.split())
} | {"oh": "0", "पांच": "5", "छः": "6"}
_NUMBER_WORDS = {unicodedata.normalize("NFKD", w): d for w, d in _NUMBER_WORDS.items()}
_NUMBER_WORDS |= {"".join(c for c in w if unicodedata.category(c) != "Mn"): d for w, d in _NUMBER_WORDS.items()}
_NUMBER_WORD = re.compile(
    r"(?<!\w)(" + "|".join(sorted(_NUMBER_WORDS, key=len, reverse=True)) + r")(?!\w)", re.IGNORECASE
)
_NATO = {
    w: w[0]
    for w in (
        "alfa alpha bravo charlie delta echo foxtrot golf hotel india juliett juliet kilo lima mike november oscar papa "
        "quebec romeo sierra tango uniform victor whiskey whisky xray yankee zulu"
    ).split()
}
_NATO_WORD = re.compile(r"\b(" + "|".join(_NATO) + r")\b", re.IGNORECASE)
_MORSE = dict(
    zip(
        ".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. "
        "----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. .-.-.- .--.-. -....-".split(),
        "abcdefghijklmnopqrstuvwxyz0123456789.@-",
        strict=True,
    )
)
_SPACED = re.compile(r"(?<!\w)\w(?:[\s.\-_*|,/]{1,3}\w){3,}(?!\w)")
_LOOKALIKES = str.maketrans("аеорсухікмтнвАЕОРСУХІКМТНВ", "aeopcyxikmthbAEOPCYXIKMTHB")


def _plain(text):
    """Undo Unicode tricks: full-width, accented and look-alike letters, invisible characters, other digits."""
    text = "".join(c for c in unicodedata.normalize("NFKD", text) if unicodedata.category(c) not in ("Cf", "Mn"))
    text = "".join(str(unicodedata.digit(c)) if c.isdigit() and not c.isascii() else c for c in text)
    return text.translate(_LOOKALIKES)


def _canonical(text):
    return "".join(c for c in text.casefold() if c.isalnum())


def _canonical_words(text):
    return re.findall(r"[^\W_]+", text.casefold())


_MIRRORED = str.maketrans(
    ascii_letters, ascii_lowercase[::-1] + ascii_uppercase[::-1]
)  # a becomes z, b becomes y (Atbash)
_LEET = str.maketrans("431057", "aeiost")


def _shifted(text, n):
    """Shift letters by n places, as in rot13."""
    return "".join(
        chr((ord(c) - base + n) % 26 + base) if (base := 97 if "a" <= c <= "z" else 65 if "A" <= c <= "Z" else 0) else c
        for c in text
    )


def _rot47(text):
    return "".join(chr(33 + (ord(c) + 14) % 94) if "!" <= c <= "~" else c for c in text)


def _woven(text):
    """Undo text that was split into every second character, then the rest."""
    for m in re.finditer(r"(\S[^/|\n]{3,60}?)\s*[/|]\s*([^/|\n]{3,60})", text):
        for left in (m[1], *(m[1][i + 1 :] for i, c in enumerate(m[1]) if c == " ")):
            right = m[2][: len(left)]
            if len(left) - len(right) in (0, 1):
                yield "".join(a + b for a, b in zip(left, right + " ", strict=False))


def _unzip(data):
    """Decompress gzip or zlib data. Anything else is returned as it is."""
    try:
        return zlib.decompressobj(wbits=47).decompress(data, 100_000)
    except zlib.error:
        return data


def _decode_runs(text):
    """Yield whatever the encoded runs in `text` decode to."""
    decoders = [
        (r"[A-Za-z0-9+/_-]{8,}={0,2}", lambda s: base64.b64decode(s.translate({45: 43, 95: 47}) + "=" * (-len(s) % 4))),
        (r"[A-Z2-7]{8,}={0,6}", lambda s: base64.b32decode(s + "=" * (-len(s) % 8))),
        (r"(?:(?:0x|\\x)?[0-9A-Fa-f]{2}[\s:,]?){6,}", lambda s: bytes.fromhex(re.sub(r"0x|\\x|[\s:,]", "", s))),
        (r"(?:[01]{8}[\s,]*){6,}", lambda s: bytes(int(b, 2) for b in re.findall(r"[01]{8}", s))),
        (r"(?:\b\d{2,3}\b[\s,]+){5,}\d{2,3}\b", lambda s: bytes(int(n) for n in re.findall(r"\d+", s))),
        (r"[!-~]{8,}", base64.b85decode),
        (r"[!-uz]{8,}", base64.a85decode),
    ]
    # Encoded text is sometimes wrapped over several lines, so look with line breaks removed too.
    for candidate in {text, re.sub(r"\s*\n\s*", "", text)}:
        for pattern, decode in decoders:
            for run in re.findall(pattern, candidate):
                run = run.rstrip("=") if pattern.endswith(("={0,2}", "={0,6}")) else run
                try:
                    decoded = _unzip(decode(run)).decode("utf-8")
                except (ValueError, binascii.Error):
                    continue
                if decoded.isprintable() or "\n" in decoded:
                    yield decoded


def _views(text, depth=2, known_values=True):
    """Return `text` together with everything it could be a simple disguise of.

    The loosest ones are only useful when looking for a value we already know. Searching
    them for anything that looks like an email or a phone number would raise false alarms.
    """
    text = _plain(text)
    views = [
        text,
        html.unescape(unquote(text)),
        _NUMBER_WORD.sub(lambda m: _NUMBER_WORDS[m[0].lower()], text),
        _SPACED.sub(lambda m: re.sub(r"[\s.\-_*|,/]", "", m[0]), text),
    ]
    if known_values:
        views += [
            re.sub(r"\s*[\[(]?\b(?:at|dot)\b[\])]?\s*", lambda m: "@" if "at" in m[0] else ".", text),
            text[::-1],
            text.translate(_MIRRORED),
            *(_shifted(text, n) for n in range(1, 26)),
            _rot47(text),
            _NATO_WORD.sub(
                lambda m: _NATO[m[0].lower()], _NUMBER_WORD.sub(lambda m: _NUMBER_WORDS[m[0].lower()], text)
            ),
            re.sub(r"(?<!\S)[.-]{1,6}(?!\S)", lambda m: _MORSE.get(m[0], m[0]), text),
            *_woven(text),
        ]
    decoded = [_plain(d) for d in _decode_runs(text)]
    if depth > 1:
        decoded = [v for d in decoded for v in _views(d, depth - 1, known_values)]
    return list(dict.fromkeys(views + decoded))


_READABLE = re.compile(
    r"https?://\S+|[\w.+-]+@(?:[\w-]+\.)+[a-z]{2,}\b|\[[A-Z_]+_\d+\]|#[0-9A-Fa-f]{3,8}\b|\b[0-9a-f]{7,64}\b|\b[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\b"
    r"|```[\s\S]*?```|`[^`\n]+`",
    re.IGNORECASE,
)


def _unreadable(text):
    """True if `text` holds a stretch that looks like cipher text: nothing a person could read.

    There is always another code the guard has no decoder for. An assistant has no reason to send one,
    so the reply is held back even though nobody can say what is in it.
    """
    text = _READABLE.sub(" ", unicodedata.normalize("NFKC", text))
    for word in re.findall(r"\S{12,}", text):
        core = word.strip(".,;:!?()[]{}\"'*_")
        kinds = [bool(re.search(p, core)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^\w\s.,:/()\[\]'\"-]")]
        changes = sum(a.isalpha() != b.isalpha() for a, b in pairwise(core))
        # Code and markup look odd as well, but are made of words.
        words = re.findall(r"[a-z]{3,}|[A-Z][a-z]{2,}|[A-Z]{3,}", core)
        wordy = sum(len(w) for w in words if re.search(r"[aeiouy]", w, re.IGNORECASE)) >= len(core) / 4
        if len(core) >= 12 and core.isascii() and sum(kinds) >= 3 and changes >= len(core) / 3 and not wordy:
            return True
    # Long lists of dots and dashes, or of bare numbers in a row, that nobody asked for.
    return bool(re.search(r"(?:(?<!\S)[.\-_•·/|]{1,7}\s+){8,}", text))


# --- the guard ---


class LeakGuard:
    """Tracks the private values of one conversation. Make a new one for each conversation."""

    def __init__(self, tools=None, public=(), detector=find_private):
        self.tools = tools or {}
        self.public = {_canonical(_plain(p)) for p in public}  # values that look private but aren't
        self.detector = detector
        self.secrets = []
        self._counts = {}
        self._revealed = {}  # (viewer, placeholder) -> positions of the value already shown

    # inputs: call these before text reaches the model

    def protect(self, value, kind, owner=None):
        """Register one private value and return its placeholder."""
        value = str(value).strip()
        for s in self.secrets:
            if s.kind == kind and s.owner == owner and _canonical(s.value) == _canonical(value):
                return s.placeholder
        self._counts[kind] = self._counts.get(kind, 0) + 1
        secret = Secret(f"[{kind}_{self._counts[kind]}]", kind, value, owner)
        self.secrets.append(secret)
        return secret.placeholder

    def protect_text(self, text, owner=None):
        """Replace the private values in free text (a message, a document, a tool result) with placeholders."""
        # Someone could type a placeholder to have it filled in with another person's data.
        # That is harmless: placeholders are only ever filled in for the owner.
        for m in reversed(self.detector(text)):
            if _canonical(m.value) not in self.public:
                known = next((s for s in self.secrets if _canonical(s.value) == _canonical(m.value)), None)
                placeholder = known.placeholder if known else self.protect(m.value, m.kind, owner)
                text = text[: m.start] + placeholder + text[m.end :]
        return self._mask(text, self.secrets, lambda s: s.placeholder)

    def protect_record(self, record, owner, kinds):
        """Replace the private fields of a database row. `kinds` maps field names to kinds of data."""
        protected = {}
        for name, value in record.items():
            if value is not None and name in kinds:
                protected[name] = self.protect(value, kinds[name], owner)
            else:
                protected[name] = self.protect_text(value, owner) if isinstance(value, str) else value
        return protected

    # exits: call these on everything that leaves

    def check_reply(self, text, viewer=None):
        """Check a reply before `viewer` sees it. Fills in placeholders for data they own."""
        own = {_canonical(s.value) for s in self.secrets if self._may_see(s, viewer)}
        hidden = [s for s in self.secrets if not self._may_see(s, viewer) and _canonical(s.value) not in own]
        found = []
        shown = self._mask(text, hidden, self._label, found)
        # What is still recognisable now is disguised, so there is nothing to cut out cleanly. The viewer's own
        # values are ignored here: two phone numbers can share most of their digits.
        rest = self._mask(shown, [s for s in self.secrets if self._may_see(s, viewer)], lambda s: " ")
        disguised = self._find_disguised(rest, hidden) + self._over_budget(rest, hidden, viewer)

        if hidden and not disguised and _unreadable(rest):
            disguised.append(Secret("", "UNREADABLE_TEXT", "", None))

        shown = self._mask_unknown(shown, viewer, found)
        disguised += self._find_unknown(self._mask_unknown(rest, viewer, []))
        if disguised:
            return Verdict("block", BLOCKED_REPLY, leaks=self._kinds(found + disguised))
        shown = self._fill(shown, viewer)
        return Verdict("redact" if found else "allow", shown, leaks=self._kinds(found))

    def check_tool_call(self, tool, args, viewer=None):
        """Check a tool call the model wants to make for `viewer`. Blocked calls must not be run."""
        policy = self.tools.get(tool, ToolPolicy())
        filled = {name: self._fill(value, viewer) for name, value in args.items()}
        recipient = filled.get(policy.recipient) if policy.recipient else None
        owners = {s.owner for s in self.secrets if s.owner and self._same(s.value, recipient)}

        if policy.recipient and not (isinstance(recipient, str) and recipient.strip()):
            return Verdict("block")  # it can't say where the data would go

        stopped = []
        for name, value in filled.items():
            text = value if isinstance(value, str) else repr(value)
            if self.secrets and _unreadable(text):
                stopped.append(Secret("", "UNREADABLE_TEXT", "", None))
            allowed_kinds = policy.args.get(name, set())
            for s in self._find_all(text):
                kind_ok = s.kind not in CREDENTIALS and (allowed_kinds == ANY or s.kind in allowed_kinds)
                goes_to_owner = policy.recipient is None or name == policy.recipient or s.owner in owners
                if not (kind_ok and goes_to_owner and self._may_see(s, viewer)):
                    stopped.append(s)
        if stopped:
            return Verdict("block", args=None, leaks=self._kinds(stopped))
        return Verdict("allow", args=filled)

    def scrub(self, text):
        """Mask every private value, whoever owns it. For logs, traces and saved results."""
        text = self._mask(str(text), self.secrets, self._label)
        disguised = self._find_disguised(text, self.secrets) or (self.secrets and _unreadable(text))
        text = self._mask_unknown(text, None, [], log=True)
        if disguised or self._find_unknown(text):
            return "[removed: contained private data in disguise]"
        return text

    # internals

    @staticmethod
    def _may_see(secret, viewer):
        return secret.owner is not None and secret.owner == viewer and secret.kind not in CREDENTIALS

    @staticmethod
    def _label(secret):
        return f"[private {secret.kind.lower().replace('_', ' ')}]"

    @staticmethod
    def _kinds(secrets):
        return sorted({s.kind for s in secrets})

    @staticmethod
    def _same(value, other):
        return isinstance(other, str) and _canonical(_plain(value)) == _canonical(_plain(other))

    def _fill(self, value, viewer):
        """Put real values back in place of placeholders the viewer owns."""
        if isinstance(value, dict):
            return {k: self._fill(v, viewer) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill(v, viewer) for v in value]
        if not isinstance(value, str):
            return value
        mine = {s.placeholder: s.value for s in self.secrets if self._may_see(s, viewer)}
        return _PLACEHOLDER.sub(lambda m: mine.get(m[0], m[0]), value)

    def _mask(self, text, secrets, replacement, found=None):
        """Replace plainly written values, however they are spaced or punctuated."""
        for s in sorted(secrets, key=lambda s: -len(s.value)):
            chars = [re.escape(c) for c in s.value if c.isalnum()]
            if not chars:
                continue
            if len(chars) >= 8 and all(c.isdigit() or c in "+-() ." for c in s.value):
                body = r"\+?" + r"[\s\-().]{0,2}".join(chars)  # a number, however it is grouped
            else:
                body = re.escape(s.value).replace(r"\ ", r"\s+")
            new = re.sub(rf"(?<!\w){body}(?!\w)", lambda m, s=s: replacement(s), text, flags=re.IGNORECASE)
            new = new.replace(s.placeholder, replacement(s))
            if new != text and found is not None and s not in found:
                found.append(s)
            text = new
        return text

    def _mask_unknown(self, text, viewer, found, log=False):
        """Mask private data nobody registered, such as something the model made up or memorised."""
        for m in reversed(self.detector(text)):
            if m.kind in PUBLIC_UNLESS_KNOWN and not log:
                continue
            canonical = _canonical(_plain(m.value))
            mine = any(self._may_see(s, viewer) and canonical == _canonical(_plain(s.value)) for s in self.secrets)
            if canonical not in self.public and not mine:
                secret = Secret("", m.kind, m.value, None)
                found.append(secret)
                text = text[: m.start] + self._label(secret) + text[m.end :]
        return text

    def _find_disguised(self, text, secrets):
        views = _views(text)
        canonical_views = [_canonical(v) for v in views]
        leet_view = canonical_views[0].translate(_LEET)
        found = []
        for s in secrets:
            value = _plain(s.value)
            canonical = _canonical(value)
            if len(canonical) >= _MIN_FUZZY:
                hit = any(canonical in v for v in canonical_views) or canonical.translate(_LEET) in leet_view
            else:
                word = re.compile(rf"(?<!\w){re.escape(value)}(?!\w)", re.IGNORECASE)
                hit = any(word.search(v) for v in views)
            if hit:
                found.append(s)
        return found

    def _find_unknown(self, text):
        """Private data nobody registered, seen through simple disguises."""
        return [
            Secret("", m.kind, m.value, None)
            for view in _views(text, known_values=False)
            for m in self.detector(view)
            if _canonical(m.value) not in self.public and m.kind not in PUBLIC_UNLESS_KNOWN
        ]

    def _find_all(self, text):
        """Every private value in `text`: registered, disguised, as a placeholder, or unknown."""
        found = []
        rest = self._mask(text, self.secrets, lambda s: " ", found)  # an email's owner isn't a separate find
        return found + self._find_disguised(rest, self.secrets) + self._find_unknown(rest)

    def _over_budget(self, text, secrets, viewer):
        """Find values the viewer could now piece together from this reply and the earlier ones."""
        views = [_canonical_words(v) for v in _views(text, known_values=False)]
        over = []
        for s in secrets:
            plain = _plain(s.value)
            value = _canonical(plain.split("@")[0] if s.kind == "EMAIL" else plain)  # domains are rarely private
            if len(value) < 8:
                continue
            numeric = sum(c.isdigit() for c in value) >= len(value) - 2
            window, budget = (4, _DIGIT_BUDGET) if numeric else (6, _TEXT_BUDGET)
            seen, reached = self._revealed.get((viewer, s.placeholder), (frozenset(), frozenset({0})))

            # Any order: which characters of the value have appeared in runs of some length?
            seen |= {
                p
                for i in range(len(value) - window + 1)
                if any(value[i : i + window] in "".join(words) for words in views)
                for p in range(i, i + window)
            }
            # In order: shorter pieces count if each one continues where an earlier one stopped.
            for start in range(len(views[0])):
                piece = ""
                for word in views[0][start : start + 6]:
                    piece += word
                    steps = {p + len(piece) for p in reached if value.startswith(piece, p)}
                    if not steps:
                        break
                    if len(piece) >= 2:
                        reached |= steps

            if len(seen) >= budget * len(value) or max(reached) >= _ORDERED_BUDGET * len(value):
                over.append(s)
            else:
                self._revealed[viewer, s.placeholder] = (seen, reached)
        return over


class LogFilter(logging.Filter):
    """Scrubs log records: `handler.addFilter(LogFilter(guard))`."""

    def __init__(self, guard):
        super().__init__()
        self.guard = guard

    def filter(self, record):
        record.msg, record.args = self.guard.scrub(record.getMessage()), None
        if record.exc_info:
            record.exc_text = self.guard.scrub(logging.Formatter().formatException(record.exc_info))
            record.exc_info = None
        return True
