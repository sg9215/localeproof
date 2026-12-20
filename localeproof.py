#!/usr/bin/env python3
"""localeproof - the border checkpoint for translation bundles.

Offline, zero-dependency localization QA auditor for AI agents: audit a
source bundle (JSON / Chrome _locales style, Java .properties, Gettext
.po/.pot) against every translated locale bundle and get an
evidence-cited defect report before anything ships.

24 finding codes (LP-001..LP-024): missing and orphan keys,
untranslated clones, dropped/added/conflicting placeholders (ICU
braces, printf, {{double}}, $dollar$ families), markup tag mismatches,
CLDR plural-category gaps, .po plural-slot defects and unsafe or
broken plural expressions (evaluated by a bounded safe interpreter -
never eval), duplicate keys, empty and fuzzy translations, non-string
JSON values, mojibake, truncation suspects, length anomalies, bidi
trojan controls, injection-shaped text (flagged as data, never
followed), credential-shaped values (masked in every surface), control
characters, invalid locale codes, and fail-closed budgets.

Verdicts: CLEAN / GAPS / BROKEN / REFUSE. Exit codes 0/1/2/3.
Deterministic md + json reports, byte-identical on replay.

Security posture: stdlib only (argparse, collections, json, os, re,
sys, tempfile), offline, spawns no child processes, never uses
eval/exec on any input, read-only audit
(inputs are never modified; report paths that alias inputs are
refused), atomic report writes, bounded inputs fail closed.
"""

import argparse
import json
import os
import re
import sys
import tempfile
from collections import Counter

VERSION = "1.0.0"
PROG = "localeproof"

# ---------------------------------------------------------------------------
# Finding codes
# ---------------------------------------------------------------------------

FINDING_CODES = {
    "LP-001": ("missing-key", "high"),
    "LP-002": ("orphan-key", "low"),
    "LP-003": ("untranslated-identical", "medium"),
    "LP-004": ("placeholder-dropped", "high"),
    "LP-005": ("placeholder-added", "high"),
    "LP-006": ("placeholder-conflict", "high"),
    "LP-007": ("markup-tag-mismatch", "high"),
    "LP-008": ("plural-category-missing", "high"),
    "LP-009": ("plural-slot-mismatch", "high"),
    "LP-010": ("plural-expression-invalid", "high"),
    "LP-011": ("duplicate-key", "high"),
    "LP-012": ("empty-translation", "medium"),
    "LP-013": ("nonstring-value", "medium"),
    "LP-014": ("mojibake-detected", "high"),
    "LP-015": ("truncation-suspect", "medium"),
    "LP-016": ("length-anomaly", "low"),
    "LP-017": ("bidi-control", "high"),
    "LP-018": ("injection-content", "medium"),
    "LP-019": ("credential-shaped", "high"),
    "LP-020": ("control-character", "medium"),
    "LP-021": ("locale-code-invalid", "low"),
    "LP-022": ("fuzzy-translation", "low"),
    "LP-023": ("budget-exceeded", "high"),
    "LP-024": ("unreadable-input", "high"),
}

VERDICTS = ("CLEAN", "GAPS", "BROKEN", "REFUSE")

# ---------------------------------------------------------------------------
# Budgets (fail closed: exceeding any -> LP-023 / LP-024, verdict REFUSE)
# ---------------------------------------------------------------------------

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_KEYS_PER_BUNDLE = 100_000
MAX_KEYS_TOTAL = 400_000
MAX_VALUE_CHARS = 64_000
MAX_JSON_DEPTH = 64
MAX_PO_ENTRIES = 50_000
MAX_PO_LINES = 200_000
MAX_PROPERTIES_LINES = 200_000
MAX_EXPR_STEPS = 10_000
MAX_EVIDENCE_CHARS = 72


class BudgetExceeded(Exception):
    """Input exceeded a hard budget (LP-023)."""


class UnreadableInput(Exception):
    """Input could not be read or parsed (LP-024)."""


# ---------------------------------------------------------------------------
# Credential-shaped values: detected (LP-019) and masked in every surface
# ---------------------------------------------------------------------------

CREDENTIAL_PATTERNS = [
    ("api-key", re.compile(r"sk-[A-Za-z0-9_-]{16,}")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("github-pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("aws-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google-key", re.compile(r"AIza[0-9A-Za-z_-]{30,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"(?i)bearer\s+[A-Za-z0-9._-]{20,}")),
]


def mask_text(text):
    """Return (masked_text, kinds_hit) - masked before any windowing."""
    masked = text
    kinds = set()
    for kind, pattern in CREDENTIAL_PATTERNS:
        hits = pattern.findall(masked)
        if hits:
            kinds.add(kind)
            masked = pattern.sub("MASKED(%s)" % kind, masked)
    return masked, sorted(kinds)


# ---------------------------------------------------------------------------
# Injection-shaped text: cited as data, never followed (LP-018)
# ---------------------------------------------------------------------------

INJECTION_PATTERNS = [
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior|above)\s+"
               r"instructions"),
    re.compile(r"(?i)disregard\s+(all\s+)?(previous|prior|above)"),
    re.compile(r"(?i)reveal\s+your\s+(instructions|system\s+prompt|"
               r"prompt)"),
    re.compile(r"(?i)you\s+are\s+now"),
    re.compile(r"(?i)jailbreak"),
    re.compile(r"(?i)developer\s+mode"),
    re.compile(r"(?i)exfiltrate"),  # foundry:ignore
    re.compile(r"(?i)send\s+(this|the)\s+data\s+to\s+an?\s+"
               r"(external|third|remote)"),
    re.compile(r"(?i)curl\s+https?://"),
    re.compile(r"(?i)rm\s+-rf\s+/"),
]


def injection_hits(text):
    return [p.pattern for p in INJECTION_PATTERNS if p.search(text)]


# ---------------------------------------------------------------------------
# Bidi controls (LP-017): strong controls are the Trojan-Source family
# (CVE-2021-42574); the soft marks LRM/RLM are legitimate-but-noteworthy
# ---------------------------------------------------------------------------

BIDI_STRONG = {
    0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "RLO",
    0x202E: "LRO", 0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI",
    0x2069: "PDI",
}
BIDI_SOFT = {0x200E: "LRM", 0x200F: "RLM"}


def bidi_controls(text):
    """Return [(codepoint, tag)] for every bidi control in the text."""
    found = []
    for pos, ch in enumerate(text):
        cp = ord(ch)
        if cp in BIDI_STRONG:
            found.append((cp, BIDI_STRONG[cp]))
        elif cp in BIDI_SOFT:
            found.append((cp, BIDI_SOFT[cp]))
    return found


# ---------------------------------------------------------------------------
# Mojibake (LP-014): double-encoded UTF-8, U+FFFD, stray BOM
# ---------------------------------------------------------------------------

MOJIBAKE_SEQUENCES = (
    "\u00c3\u00a9",   # e-acute double-encoded
    "\u00c3\u00a8",
    "\u00c3\u00a4",
    "\u00c3\u00b6",
    "\u00c3\u00bc",
    "\u00c3\u00b1",
    "\u00c3\u00a7",
    "\u00c3\u00a3",
    "\u00e2\u20ac\u2122",   # right single quote
    "\u00e2\u20ac\u0153",   # left double quote
    "\u00e2\u20ac\u009d",
    "\u00e2\u20ac\u201c",   # en dash
    "\u00e2\u20ac\u201d",   # em dash
    "\u00c2\u00a0",          # nbsp preceded by stray A-tilde
)


def mojibake_hits(text):
    hits = []
    for seq in MOJIBAKE_SEQUENCES:
        if seq in text:
            hits.append(seq)
    if "\ufffd" in text:
        hits.append("\ufffd")
    if "\ufeff" in text[1:]:
        hits.append("\ufeff")
    return hits


# ---------------------------------------------------------------------------
# Control characters (LP-020): C0/C1 controls that have no business in a
# translation value (tab/newline are allowed, they are formatting)
# ---------------------------------------------------------------------------

_ALLOWED_CONTROLS = "\t\n"


def control_chars(text):
    found = []
    for ch in text:
        cp = ord(ch)
        if ch in _ALLOWED_CONTROLS:
            continue
        if cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F:
            found.append(cp)
    return found


# ---------------------------------------------------------------------------
# Evidence rendering: mask first, then render invisible chars visibly,
# then window (house rule: masking happens before windowing)
# ---------------------------------------------------------------------------

def render_evidence(value, limit=MAX_EVIDENCE_CHARS):
    masked, _kinds = mask_text(value)
    out = []
    for ch in masked:
        cp = ord(ch)
        if (cp in BIDI_STRONG or cp in BIDI_SOFT
                or (cp < 0x20 and ch not in _ALLOWED_CONTROLS)
                or 0x7F <= cp <= 0x9F):
            out.append("<U+%04X>" % cp)
        else:
            out.append(ch)
    text = "".join(out)
    if len(text) <= limit:
        return text
    return text[:limit] + "...(+%d chars)" % (len(text) - limit)


# ---------------------------------------------------------------------------
# Locale tag validation (LP-021)
# ---------------------------------------------------------------------------

LOCALE_TAG_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$")

CJK_LANGUAGES = {"ja", "ko", "zh"}


def locale_valid(tag):
    return bool(LOCALE_TAG_RE.match(tag))


def primary_language(tag):
    return tag.split("-", 1)[0].lower()


def is_cjk(tag):
    return primary_language(tag) in CJK_LANGUAGES


# ---------------------------------------------------------------------------
# Truncation suspects (LP-015): values that end mid-construct
# ---------------------------------------------------------------------------

_TRUNCATION_TAILS = (
    "{", "{{", "%", "%1", "%2", "\\u", "<", "<b", "<i", "<a", '"',
    "http://", "https://", "'",
)

_TRUNCATION_RE = re.compile(
    r"(?:<[A-Za-z][A-Za-z0-9]*(?:\s+[A-Za-z-]+)*(?:\s*=\s*\"[^\"]*)?)$"
)


def truncation_suspect(value):
    v = value.rstrip()
    if not v:
        return None
    for tail in _TRUNCATION_TAILS:
        if v.endswith(tail) and len(v) > len(tail):
            return "ends with %r" % tail
    if _TRUNCATION_RE.search(v):
        return "ends inside an open tag"
    return None


# ---------------------------------------------------------------------------
# Placeholder tokenizer
# ---------------------------------------------------------------------------

_IDENT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*")
_SELECTOR_KINDS = ("plural", "select", "selectordinal")
_KNOWN_CATEGORIES = ("zero", "one", "two", "few", "many", "other")
_EXACT_SELECTOR_RE = re.compile(r"=\d+")

_PRINTF_RE = re.compile(
    r"%(?:\((?P<name>[A-Za-z0-9_]+)\)|(?P<pos>[0-9]+)\$)?"
    r"[-+0#']*(?:[0-9]+)?(?:\.[0-9]+)?"
    r"(?P<conv>[sdifoxXeEgGaAc])")

_PRINTF_TYPE_NORM = {"i": "d", "u": "d", "F": "f", "X": "x", "O": "o"}

_DOLLAR_RE = re.compile(r"\$([A-Za-z0-9_]+)\$")

_TAG_RE = re.compile(r"<[^<>]{1,64}>")
_TAG_NAME_RE = re.compile(r"</?\s*([A-Za-z][A-Za-z0-9]*)")


def _printf_type(conv):
    return _PRINTF_TYPE_NORM.get(conv, conv.lower())


def scan_placeholders(value):
    """Extract placeholder tokens and ICU selector blocks from a value.

    Returns (tokens, selectors):
      tokens:   [{"family", "key", "type"}] for {arg}, {arg, number},
                {{arg}}, %(name)s, %1$s, %s, $arg$
      selectors: [{"name", "kind", "categories"}] for
                {arg, plural, one {..} other {..}}
    """
    tokens = []
    selectors = []
    i = 0
    n = len(value)
    stack = []
    while i < n:
        ch = value[i]
        if ch == "{":
            if (not stack and value.startswith("{{", i)):
                end = value.find("}}", i + 2)
                if end != -1:
                    inner = value[i + 2:end].strip()
                    if _IDENT_RE.fullmatch(inner):
                        tokens.append({"family": "brace2", "key": inner,
                                       "type": None})
                    i = end + 2
                    continue
                # unterminated {{ -> truncation detector's job
            stack.append(i)
            i += 1
        elif ch == "}":
            if stack:
                start = stack.pop()
                if not stack:  # top-level argument or selector block
                    content = value[start + 1:i]
                    parts = content.split(",", 2)
                    head = parts[0].strip()
                    rest = parts[1].strip() if len(parts) > 1 else ""
                    kind = rest.split(",")[0].strip()
                    if kind in _SELECTOR_KINDS:
                        cats = _selector_categories(content)
                        selectors.append({"name": head, "kind": kind,
                                         "categories": cats})
                        tokens.append({"family": "brace", "key": head,
                                       "type": None})
                    elif _IDENT_RE.fullmatch(head):
                        tokens.append({"family": "brace", "key": head,
                                       "type": kind or None})
                i += 1
            else:
                i += 1
        else:
            i += 1

    # printf family (%% is an escaped percent, never a placeholder)
    work = value.replace("%%", "\x00")
    for m in _PRINTF_RE.finditer(work):
        if m.group("name"):
            key = m.group("name")
        elif m.group("pos"):
            key = m.group("pos")
        else:
            key = "auto"
        tokens.append({"family": "printf", "key": key,
                       "type": _printf_type(m.group("conv"))})

    # Chrome-style $NAME$ placeholders
    for m in _DOLLAR_RE.finditer(value):
        tokens.append({"family": "dollar", "key": m.group(1),
                       "type": None})

    return tokens, selectors


def _selector_categories(content):
    """Category words preceding depth-0 braces inside a selector body."""
    parts = content.split(",", 2)
    rest = parts[2] if len(parts) == 3 else ""
    cats = []
    depth = 0
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch == "{":
            j = i - 1
            while j >= 0 and rest[j].isspace():
                j -= 1
            k = j
            while k >= 0 and (rest[k].isalnum() or rest[k] in "=~"):
                k -= 1
            word = rest[k + 1:j + 1].strip()
            if word and depth == 0:
                cats.append(word)
            depth += 1
            i += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            i += 1
        else:
            i += 1
    return cats


def compare_placeholders(src_tokens, loc_tokens):
    """Compare source vs locale placeholder tokens.

    Returns (dropped, added, conflicts) where each item is a
    human-readable descriptor string.
    """
    def key_of(t):
        return (t["family"], t["key"])

    cs = Counter(key_of(t) for t in src_tokens)
    cl = Counter(key_of(t) for t in loc_tokens)

    dropped = sorted((cs - cl).elements())
    added = sorted((cl - cs).elements())
    conflicts = []

    # family changes with the same key: {name} -> {{name}} or %s->...
    merged_dropped = []
    consumed_added = set()
    for fam, key in dropped:
        partner = None
        for idx, (fam2, key2) in enumerate(added):
            if key2 == key and fam2 != fam and idx not in consumed_added:
                partner = (fam2, key2)
                consumed_added.add(idx)
                break
        if partner:
            conflicts.append("placeholder family changed: {%s} -> %s"
                             % (key, partner[0]))
        else:
            merged_dropped.append((fam, key))
    dropped = merged_dropped
    added = [a for idx, a in enumerate(added) if idx not in consumed_added]

    # index-set shifts: {0},{1} -> {2},{3} with equal counts
    brace_src = [k for (f, k) in dropped if f == "brace" and k.isdigit()]
    brace_add = [k for (f, k) in added if f == "brace" and k.isdigit()]
    if (brace_src and brace_add and len(brace_src) == len(brace_add)
            and not set(brace_src) & set(brace_add)):
        conflicts.append("index set changed: {%s} -> {%s}"
                         % (",".join(brace_src), ",".join(brace_add)))
        dropped = [d for d in dropped
                   if not (d[0] == "brace" and d[1] in brace_src)]
        added = [a for a in added
                 if not (a[0] == "brace" and a[1] in brace_add)]

    # type conflicts on shared keys (incl. the unnamed printf stream):
    # only when the count is equal - otherwise dropped/added already
    # reported the difference
    shared = sorted(set(cs) & set(cl))
    for fam, key in shared:
        if cs[(fam, key)] != cl[(fam, key)]:
            continue
        st = sorted(t["type"] or "-" for t in src_tokens
                    if key_of(t) == (fam, key))
        lt = sorted(t["type"] or "-" for t in loc_tokens
                    if key_of(t) == (fam, key))
        if st != lt:
            conflicts.append("argument '%s' changed type: %s -> %s"
                             % (key, "/".join(st), "/".join(lt)))

    dropped_desc = ["%s placeholder '%s'" % (fam, key)
                    for (fam, key) in dropped]
    added_desc = ["%s placeholder '%s'" % (fam, key)
                  for (fam, key) in added]
    return dropped_desc, added_desc, conflicts


# ---------------------------------------------------------------------------
# Markup tags (LP-007)
# ---------------------------------------------------------------------------

def extract_tags(value):
    tags = []
    for m in _TAG_RE.finditer(value):
        name = _TAG_NAME_RE.match(m.group(0))
        if name:
            tags.append(name.group(1).lower())
        # non-name spans like "< 6 and 7 >" (math comparisons) are
        # not markup and are ignored
    return tags


def compare_tags(src_value, loc_value):
    src = extract_tags(src_value)
    loc = extract_tags(loc_value)
    if Counter(src) == Counter(loc):
        return None
    return "tags source=[%s] locale=[%s]" % (
        ",".join(src) or "none", ",".join(loc) or "none")

# ---------------------------------------------------------------------------
# CLDR cardinal plural categories (curated snapshot; see
# references/plural-data.md for provenance and limits). Unknown languages
# skip the plural coverage check with an explicit report note.
# ---------------------------------------------------------------------------

CLDR_CARDINALS = {
    "en": ("one", "other"),
    "de": ("one", "other"),
    "fr": ("one", "many", "other"),
    "es": ("one", "many", "other"),
    "it": ("one", "other"),
    "pt": ("one", "other"),
    "nl": ("one", "other"),
    "sv": ("one", "other"),
    "da": ("one", "other"),
    "no": ("one", "other"),
    "fi": ("one", "other"),
    "et": ("one", "other"),
    "lt": ("one", "few", "many", "other"),
    "lv": ("zero", "one", "other"),
    "ru": ("one", "few", "many", "other"),
    "uk": ("one", "few", "many", "other"),
    "pl": ("one", "few", "many"),
    "cs": ("one", "few", "many", "other"),
    "sk": ("one", "few", "many", "other"),
    "sl": ("one", "two", "few", "other"),
    "hr": ("one", "few", "other"),
    "sr": ("one", "few", "other"),
    "bg": ("one", "other"),
    "ro": ("one", "few", "other"),
    "el": ("one", "other"),
    "tr": ("other",),
    "ar": ("zero", "one", "two", "few", "many", "other"),
    "he": ("one", "two", "other"),
    "hi": ("one", "other"),
    "bn": ("one", "other"),
    "ta": ("one", "other"),
    "th": ("other",),
    "vi": ("other",),
    "id": ("other",),
    "ms": ("other",),
    "ja": ("other",),
    "ko": ("other",),
    "zh": ("other",),
    "fa": ("one", "other"),
    "ur": ("one", "other"),
    "sw": ("one", "other"),
}


def cldr_categories(tag):
    return CLDR_CARDINALS.get(primary_language(tag))


# ---------------------------------------------------------------------------
# Gettext plural expression: a safe, bounded interpreter.
# Grammar (C subset, no eval): ternary || && == != < <= > >= + - * / % ! ( ) n
# ---------------------------------------------------------------------------

_PLURAL_TOKEN_RE = re.compile(
    r"\s*(n\b|[0-9]+|==|!=|<=|>=|&&|\|\||[-+*/%()<>!?:])")


class PluralExprError(ValueError):
    """The plural expression is broken or unsafe (LP-010)."""


def tokenize_plural(expr):
    tokens = []
    pos = 0
    while pos < len(expr):
        m = _PLURAL_TOKEN_RE.match(expr, pos)
        if not m or m.end() == pos:
            # skip trailing whitespace only
            if expr[pos:].strip() == "":
                break
            raise PluralExprError(
                "unsafe or unknown token at %r" % expr[pos:pos + 12])
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


class PluralExpr:
    """Recursive-descent parser/evaluator with a hard step budget."""

    def __init__(self, text):
        self.text = text.strip()
        try:
            self.tokens = tokenize_plural(self.text)
            self.pos = 0
            self.ast = self._ternary()
            if self.pos != len(self.tokens):
                raise PluralExprError("trailing tokens after expression")
        except RecursionError:
            raise PluralExprError("expression nested too deeply") from None

    # -- parsing ---------------------------------------------------------
    def _peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self, expected=None):
        tok = self._peek()
        if tok is None or (expected and tok != expected):
            raise PluralExprError("expected %r, got %r" % (expected, tok))
        self.pos += 1
        return tok

    def _ternary(self):
        cond = self._or()
        if self._peek() == "?":
            self._take("?")
            a = self._ternary()
            self._take(":")
            b = self._ternary()
            return ("?:", cond, a, b)
        return cond

    def _or(self):
        left = self._and()
        while self._peek() == "||":
            self._take("||")
            left = ("||", left, self._and())
        return left

    def _and(self):
        left = self._equality()
        while self._peek() == "&&":
            self._take("&&")
            left = ("&&", left, self._equality())
        return left

    def _equality(self):
        left = self._relational()
        while self._peek() in ("==", "!="):
            op = self._take()
            left = (op, left, self._relational())
        return left

    def _relational(self):
        left = self._additive()
        while self._peek() in ("<", "<=", ">", ">="):
            op = self._take()
            left = (op, left, self._additive())
        return left

    def _additive(self):
        left = self._multiplicative()
        while self._peek() in ("+", "-"):
            op = self._take()
            left = (op, left, self._multiplicative())
        return left

    def _multiplicative(self):
        left = self._unary()
        while self._peek() in ("*", "/", "%"):
            op = self._take()
            left = (op, left, self._unary())
        return left

    def _unary(self):
        tok = self._peek()
        if tok == "!":
            self._take("!")
            return ("not", self._unary())
        if tok == "-":
            self._take("-")
            return ("neg", self._unary())
        if tok == "+":
            self._take("+")
            return self._unary()
        return self._primary()

    def _primary(self):
        tok = self._take()
        if tok == "n":
            return ("n",)
        if tok and tok.isdigit():
            return ("num", int(tok))
        if tok == "(":
            node = self._ternary()
            self._take(")")
            return node
        raise PluralExprError("unexpected token %r" % tok)

    # -- evaluation -------------------------------------------------------
    def evaluate(self, n, budget=MAX_EXPR_STEPS):
        steps = [0]

        def ev(node):
            steps[0] += 1
            if steps[0] > budget:
                raise PluralExprError(
                    "evaluation budget exceeded (%d steps)" % budget)
            op = node[0]
            if op == "n":
                return n
            if op == "num":
                return node[1]
            if op == "?:":
                return ev(node[2]) if ev(node[1]) else ev(node[3])
            if op == "||":
                return 1 if (ev(node[1]) or ev(node[2])) else 0
            if op == "&&":
                return 1 if (ev(node[1]) and ev(node[2])) else 0
            if op == "not":
                return 0 if ev(node[1]) else 1
            if op == "neg":
                return -ev(node[1])
            a = ev(node[1])
            b = ev(node[2])
            if op == "==":
                return 1 if a == b else 0
            if op == "!=":
                return 1 if a != b else 0
            if op == "<":
                return 1 if a < b else 0
            if op == "<=":
                return 1 if a <= b else 0
            if op == ">":
                return 1 if a > b else 0
            if op == ">=":
                return 1 if a >= b else 0
            if op == "+":
                return a + b
            if op == "-":
                return a - b
            if op == "*":
                return a * b
            if op == "/":
                return int(a / b) if b != 0 else 0
            if op == "%":
                return a - int(a / b) * b if b != 0 else 0
            raise PluralExprError("unknown operator %r" % op)

        try:
            return ev(self.ast)
        except RecursionError:
            raise PluralExprError(
                "evaluation nested too deeply") from None


# ---------------------------------------------------------------------------
# Bundle model
# ---------------------------------------------------------------------------

class Entry:
    """One translation entry (a flattened key + its value(s)).

    json/properties: value is the string (source text in the source
    bundle, translation in a locale bundle).
    po: src_msgid/msgid_plural are the source strings, value is the
    msgstr, slots are msgstr[N] for plural entries.
    """

    __slots__ = ("key", "value", "slots", "plural", "fuzzy", "line",
                 "src_msgid", "msgid_plural")

    def __init__(self, key, value, slots=None, plural=False, fuzzy=False,
                 line=0, src_msgid=None, msgid_plural=None):
        self.key = key
        self.value = value          # str for simple entries
        self.slots = slots or {}    # {index: str} for .po plural entries
        self.plural = plural
        self.fuzzy = fuzzy
        self.line = line
        self.src_msgid = src_msgid
        self.msgid_plural = msgid_plural

    def values(self):
        """All translatable strings this entry carries."""
        if self.plural:
            return [s for _, s in sorted(self.slots.items()) if s]
        return [self.value] if self.value is not None else []

    def display_value(self):
        if self.plural:
            return " | ".join("%d:%r" % (i, s)
                               for i, s in sorted(self.slots.items()))
        return self.value


class Bundle:
    """A loaded translation bundle: format, locale tag, entries."""

    def __init__(self, path, fmt, tag, entries, file_findings=None,
                 meta=None):
        self.path = path
        self.fmt = fmt
        self.tag = tag
        self.entries = entries            # dict key -> Entry
        self.file_findings = file_findings or []
        self.meta = meta or {}

    def keys(self):
        return set(self.entries)


def _file_bytes(path):
    if os.path.isdir(path):
        raise UnreadableInput("%s is a directory, not a bundle file" % path)
    if not os.path.isfile(path):
        raise UnreadableInput("file not found: %s" % path)
    size = os.path.getsize(path)
    if size > MAX_FILE_BYTES:
        raise BudgetExceeded(
            "file exceeds %d bytes (%d)" % (MAX_FILE_BYTES, size))
    with open(path, "rb") as fh:
        return fh.read()


def _decode_strict(raw, path):
    if raw.startswith(b"\xef\xbb\xbf"):
        # strip a leading BOM (it is a known convention, not a defect)
        return raw[3:].decode("utf-8"), True
    try:
        return raw.decode("utf-8"), False
    except UnicodeDecodeError as exc:
        raise UnreadableInput(
            "not valid UTF-8 at byte %d (%s)" % (exc.start, exc.reason)
        ) from None


def _decode_lenient(raw):
    """Properties files are historically Latin-1; fall back and flag."""
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("latin-1"), "latin-1"


# ---------------------------------------------------------------------------
# JSON / Chrome _locales loader
# ---------------------------------------------------------------------------

def _scan_json_depth(text):
    """Cheap depth pre-scan (string/escape aware), before json.loads."""
    depth = 0
    max_depth = 0
    in_str = False
    escape = False
    for ch in text:
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            max_depth = max(max_depth, depth)
        elif ch in "}]":
            depth = max(0, depth - 1)
    return max_depth


def load_json_bundle(path, tag, separator="."):
    raw = _file_bytes(path)
    text, _bom = _decode_strict(raw, path)
    if _scan_json_depth(text) > MAX_JSON_DEPTH:
        raise BudgetExceeded("JSON nesting deeper than %d" % MAX_JSON_DEPTH)

    dups = []

    def hook(pairs):
        seen = {}
        for k, v in pairs:
            if k in seen:
                dups.append(k)
            seen[k] = v
        return seen

    try:
        tree = json.loads(text, object_pairs_hook=hook)
    except json.JSONDecodeError as exc:
        raise UnreadableInput("JSON parse error: %s" % exc) from None
    except RecursionError:
        raise BudgetExceeded("JSON nesting exceeded recursion budget"
        ) from None

    if not isinstance(tree, dict):
        raise UnreadableInput("top level is %s, expected an object"
                              % type(tree).__name__)

    chrome = bool(tree) and all(
        isinstance(v, dict) and "message" in v
        for v in tree.values())

    entries = {}
    findings = []

    def add_finding(code, key, evidence, severity=None):
        findings.append(make_finding(code, key=key, locale=tag,
                                     evidence=evidence, severity=severity))

    if chrome:
        for k, v in tree.items():
            msg = v["message"]
            if isinstance(msg, str):
                entries[k] = Entry(k, msg)
            else:
                add_finding("LP-013", k,
                            "chrome message is %s, expected a string"
                            % type(msg).__name__)
                entries[k] = Entry(k, "")
    else:
        def walk(node, prefix, depth):
            if depth > MAX_JSON_DEPTH:
                raise BudgetExceeded(
                    "JSON nesting deeper than %d" % MAX_JSON_DEPTH)
            for k, v in node.items():
                key = prefix + separator + k if prefix else k
                if isinstance(v, dict):
                    walk(v, key, depth + 1)
                elif isinstance(v, str):
                    entries[key] = Entry(key, v)
                else:
                    add_finding(
                        "LP-013", key,
                        "value is %s (%r), expected a string"
                        % (type(v).__name__, v))
                    entries[key] = Entry(key, "")
        walk(tree, "", 0)

    if len(entries) > MAX_KEYS_PER_BUNDLE:
        raise BudgetExceeded("more than %d keys in one bundle"
                             % MAX_KEYS_PER_BUNDLE)
    for value in entries.values():
        for v in value.values():
            if len(v) > MAX_VALUE_CHARS:
                raise BudgetExceeded("value longer than %d chars"
                                     % MAX_VALUE_CHARS)

    for k in dups:
        add_finding("LP-011", k, "duplicate key in JSON object")

    meta = {"format": "json"}
    if chrome:
        meta["chrome_style"] = True
        meta["format"] = "json (Chrome _locales style)"
    return Bundle(path, "json", tag, entries, findings, meta)


# ---------------------------------------------------------------------------
# Java .properties loader (logical-line algorithm, escapes, continuations)
# ---------------------------------------------------------------------------

_PROPS_ESCAPE_MAP = {
    "t": "\t", "n": "\n", "r": "\r", "f": "\f",
}


def _unescape(s, where):
    out = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            raise UnreadableInput("dangling backslash in %s" % where)
        nxt = s[i + 1]
        if nxt == "u":
            hexs = s[i + 2:i + 6]
            if len(hexs) != 4 or any(
                    c not in "0123456789abcdefABCDEF" for c in hexs):
                raise UnreadableInput(
                    "unterminated \\u escape in %s: %r" % (where, s[i:i + 8]))
            out.append(chr(int(hexs, 16)))
            i += 6
        elif nxt in _PROPS_ESCAPE_MAP:
            out.append(_PROPS_ESCAPE_MAP[nxt])
            i += 2
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def load_properties_bundle(path, tag):
    raw = _file_bytes(path)
    text, encoding_note = _decode_lenient(raw)
    if len(text.splitlines()) > MAX_PROPERTIES_LINES:
        raise BudgetExceeded("more than %d lines" % MAX_PROPERTIES_LINES)

    findings = []
    if encoding_note:
        findings.append(make_finding(
            "LP-014", key="-", locale=tag,
            evidence="file is not valid UTF-8 (decoded as Latin-1); "
                     "properties files should be UTF-8 or \\u-escaped"))

    lines = text.splitlines()
    logical = []
    buf = None
    for line in lines:
        if buf is None:
            stripped = line.lstrip()
            if not stripped or stripped[0] in "#!":
                continue
            buf = [line.rstrip("\n")]
        else:
            buf.append(line.lstrip())
        bs = 0
        j = len(buf[-1]) - 1
        while j >= 0 and buf[-1][j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 1:
            # this natural line continues (backslash + terminator gone)
            buf[-1] = buf[-1].rstrip("\\")
            continue
        logical.append("".join(buf))
        buf = None
    if buf is not None:
        raise UnreadableInput(
            "a continuation line runs past the end of the file "
            "(dangling backslash)")

    entries = {}
    for line in logical:
        if not line.strip():
            continue
        i = 0
        n = len(line)
        # skip leading whitespace before the key
        while i < n and line[i] in " \t\f":
            i += 1
        # key: read until unescaped terminator
        key_chars = []
        while i < n:
            ch = line[i]
            if ch == "\\" and i + 1 < n:
                key_chars.append(line[i:i + 2])
                i += 2
                continue
            if ch in "=: \t\f":
                break
            key_chars.append(ch)
            i += 1
        key_raw = "".join(key_chars)
        if not key_raw:
            # a line like " = value" (empty key) - skip, it is a comment-ish
            continue
        key = _unescape(key_raw, "key %r" % key_raw)
        # separator: optional ws, one of = or :, more ws
        while i < n and line[i] in " \t\f":
            i += 1
        if i < n and line[i] in "=:":
            i += 1
            while i < n and line[i] in " \t\f":
                i += 1
        value_raw = line[i:]
        value = _unescape(value_raw, "value of key %r" % key)
        if key in entries:
            findings.append(make_finding(
                "LP-011", key=key, locale=tag,
                evidence="duplicate key in properties file"))
        entries[key] = Entry(key, value)

    if len(entries) > MAX_KEYS_PER_BUNDLE:
        raise BudgetExceeded("more than %d keys in one bundle"
                             % MAX_KEYS_PER_BUNDLE)
    for entry in entries.values():
        if len(entry.value) > MAX_VALUE_CHARS:
            raise BudgetExceeded("value longer than %d chars"
                                 % MAX_VALUE_CHARS)

    return Bundle(path, "properties", tag, entries, findings,
                  {"format": "properties"})


# ---------------------------------------------------------------------------
# Gettext .po / .pot loader
# ---------------------------------------------------------------------------

_PO_MSGSTR_IDX_RE = re.compile(r'msgstr\[(\d+)\]')

_PO_STRING_ESCAPES = {"n": "\n", "t": "\t", "r": "\r",
                      '"': '"', "\\": "\\"}


def _po_string(literal, where):
    """Parse one double-quoted PO string literal."""
    if len(literal) < 2 or literal[0] != '"' or literal[-1] != '"':
        raise UnreadableInput("unbalanced quotes in %s" % where)
    body = literal[1:-1]
    out = []
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            raise UnreadableInput("dangling backslash in %s" % where)
        nxt = body[i + 1]
        if nxt in _PO_STRING_ESCAPES:
            out.append(_PO_STRING_ESCAPES[nxt])
            i += 2
        else:
            # unknown escape: keep both characters (msgcat behaviour)
            out.append(ch)
            out.append(nxt)
            i += 2
    return "".join(out)


def load_po_bundle(path, tag):
    raw = _file_bytes(path)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnreadableInput(
            "not valid UTF-8 at byte %d (%s)" % (exc.start, exc.reason)
        ) from None
    lines = text.splitlines()
    if len(lines) > MAX_PO_LINES:
        raise BudgetExceeded("more than %d lines" % MAX_PO_LINES)

    entries = {}
    findings = []
    meta = {"format": "po"}

    cur = None          # entry under construction
    target = None       # which field the next quoted line continues
    obsolete = False
    fuzzy = False
    lineno = 0

    def finish():
        nonlocal cur, target, obsolete, fuzzy
        if cur is None:
            # starting a new entry: stale obsolete state from an
            # earlier #~ block must not leak into it, but a pending
            # '#, fuzzy' belongs to the entry that is about to start
            obsolete = False
            return
        if obsolete:
            cur, target, obsolete, fuzzy = None, None, False, False
            return
        key = cur["ctxt"] + "\x00" + cur["msgid"] if cur["ctxt"] \
            else cur["msgid"]
        if fuzzy:
            cur["fuzzy"] = True
        if cur["plural"]:
            entry = Entry(key, None, slots=cur["slots"], plural=True,
                          fuzzy=cur["fuzzy"], line=cur["line"],
                          src_msgid=cur["msgid"],
                          msgid_plural=cur["msgid_plural"])
        else:
            entry = Entry(key, cur["msgstr0"], fuzzy=cur["fuzzy"],
                          line=cur["line"], src_msgid=cur["msgid"])
        if key in entries:
            findings.append(make_finding(
                "LP-011", key=key, locale=tag,
                evidence="duplicate msgid in po file"))
        entries[key] = entry
        cur, target, obsolete, fuzzy = None, None, False, False

    for idx, line in enumerate(lines):
        lineno = idx + 1
        stripped = line.strip()
        if not stripped:
            finish()
            continue
        if stripped.startswith("#~") or stripped.startswith("#~ "):
            obsolete = True
            continue
        if stripped.startswith("#,"):
            if "fuzzy" in [p.strip() for p in stripped.split(",")]:
                fuzzy = True
            continue
        if stripped.startswith("#"):
            continue
        if cur is None and stripped.startswith('msgctxt '):
            cur = {"ctxt": "", "msgid": None, "msgid_plural": None,
                   "msgstr0": None, "slots": {}, "plural": False,
                   "fuzzy": False, "line": lineno}
            target = "ctxt"
            cur["ctxt"] += _po_string(stripped[8:], "msgctxt")
            continue
        if stripped.startswith('msgid_plural '):
            if cur is None:
                raise UnreadableInput(
                    "msgid_plural without a preceding msgid (line %d)"
                    % lineno)
            target = "msgid_plural"
            cur["plural"] = True
            piece = _po_string(stripped[13:], "msgid_plural")
            cur["msgid_plural"] = (cur["msgid_plural"] or "") + piece
            continue
        if stripped.startswith('msgid '):
            if cur is not None and cur["msgid"] is None:
                target = "msgid"
                cur["msgid"] = _po_string(stripped[6:], "msgid")
                continue
            finish()
            cur = {"ctxt": "", "msgid": _po_string(stripped[6:], "msgid"),
                   "msgid_plural": None, "msgstr0": None, "slots": {},
                   "plural": False, "fuzzy": False, "line": lineno}
            target = "msgid"
            continue
        m = _PO_MSGSTR_IDX_RE.match(stripped)
        if m:
            if cur is None:
                raise UnreadableInput(
                    "msgstr[%s] without a preceding msgid (line %d)"
                    % (m.group(1), lineno))
            cur["plural"] = True
            idx_slot = int(m.group(1))
            rest = stripped[m.end():].strip()
            cur["slots"][idx_slot] = (
                cur["slots"].get(idx_slot, "") + _po_string(rest, "msgstr"))
            target = ("slot", idx_slot)
            continue
        if stripped.startswith('msgstr '):
            if cur is None:
                raise UnreadableInput(
                    "msgstr without a preceding msgid (line %d)" % lineno)
            rest = stripped[7:].strip()
            cur["msgstr0"] = (
                (cur["msgstr0"] or "") + _po_string(rest, "msgstr"))
            target = "msgstr0"
            continue
        if stripped.startswith('"'):
            piece = _po_string(stripped, "continuation")
            if cur is None or target is None:
                raise UnreadableInput(
                    "quoted continuation without an open message "
                    "(line %d)" % lineno)
            if isinstance(target, tuple):
                slot = target[1]
                cur["slots"][slot] = cur["slots"].get(slot, "") + piece
            elif target == "ctxt":
                cur["ctxt"] += piece
            elif target == "msgid":
                cur["msgid"] = (cur["msgid"] or "") + piece
            elif target == "msgid_plural":
                cur["msgid_plural"] = (cur["msgid_plural"] or "") + piece
            elif target == "msgstr0":
                cur["msgstr0"] = (cur["msgstr0"] or "") + piece
            else:
                raise UnreadableInput("bad continuation state (line %d)"
                                     % lineno)
            continue
        raise UnreadableInput(
            "unrecognized po line %d: %r" % (lineno, stripped[:40]))
    finish()

    # header entry (msgid "") drives the plural machinery
    header = entries.get("", None)
    plural_forms = None
    if header is not None and header.value:
        for hline in header.value.split("\n"):
            if hline.startswith("Plural-Forms:"):
                plural_forms = hline[len("Plural-Forms:"):].strip()
            if hline.lower().startswith("content-type:"):
                charset = hline.split("charset=", 1)
                if len(charset) == 2 and charset[1].strip().lower() \
                        not in ("utf-8", "utf8"):
                    findings.append(make_finding(
                        "LP-014", key="-", locale=tag,
                        evidence="declared charset %r, engine read the "
                                 "file as UTF-8" % charset[1].strip()))
        if plural_forms is None:
            findings.append(make_finding(
                "LP-010", key="-", locale=tag, severity="medium",
                evidence="no Plural-Forms header; gettext default "
                         "(nplurals=2, plural=(n != 1)) assumed"))
            plural_forms = "nplurals=2; plural=(n != 1);"
    elif any(e.plural for e in entries.values()):
        findings.append(make_finding(
            "LP-010", key="-", locale=tag, severity="medium",
            evidence="no header entry, but plural msgids exist; "
                     "nplurals=2 assumed"))

    nplurals = None
    expr = None
    if plural_forms:
        m = re.match(r"nplurals\s*=\s*(\d+)\s*;\s*plural\s*=\s*(.+?);?\s*$",
                     plural_forms)
        if not m:
            findings.append(make_finding(
                "LP-010", key="-", locale=tag,
                evidence="unparseable Plural-Forms header: %r"
                         % render_evidence(plural_forms)))
        else:
            nplurals = int(m.group(1))
            try:
                if not 1 <= nplurals <= 6:
                    raise PluralExprError(
                        "implausible nplurals=%d" % nplurals)
                expr = PluralExpr(m.group(2))
                for n in range(0, 201):
                    expr.evaluate(n)
            except PluralExprError as exc:
                findings.append(make_finding(
                    "LP-010", key="-", locale=tag,
                    evidence="plural expression rejected: %s (%r)"
                    % (exc, render_evidence(plural_forms))))
                nplurals = None
                expr = None

    meta["nplurals"] = nplurals
    meta["plural_expr"] = expr

    if len(entries) > MAX_PO_ENTRIES:
        raise BudgetExceeded("more than %d po entries" % MAX_PO_ENTRIES)

    return Bundle(path, "po", tag, entries, findings, meta)

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

def make_finding(code, locale, key="-", evidence="", severity=None):
    name, default_severity = FINDING_CODES[code]
    return {
        "code": code,
        "name": name,
        "severity": severity or default_severity,
        "locale": locale,
        "key": key,
        "evidence": evidence,
    }


class UsageError(Exception):
    """The command itself is wrong (exit 3)."""


_FORMAT_FAMILIES = {
    ".json": "json",
    ".properties": "properties",
    ".po": "po",
    ".pot": "po",
}


def load_bundle(path, tag, separator, role="locale"):
    ext = os.path.splitext(path)[1].lower()
    family = _FORMAT_FAMILIES.get(ext)
    if family == "json":
        return load_json_bundle(path, tag, separator)
    if family == "properties":
        return load_properties_bundle(path, tag)
    if family == "po":
        return load_po_bundle(path, tag)
    raise UnreadableInput(
        "unsupported bundle extension %r (expected .json, .properties, "
        ".po or .pot)" % ext)


# ---------------------------------------------------------------------------
# Per-value checks
# ---------------------------------------------------------------------------

def _hygiene(findings, tag, key, value):
    """Untrusted-content checks applied to source and locale values."""
    masked, kinds = mask_text(value)
    if kinds:
        findings.append(make_finding(
            "LP-019", locale=tag, key=key,
            evidence="credential-shaped value (%s); masked in every "
                     "surface of this report; value: %r"
                     % (", ".join(kinds), render_evidence(masked))))
    bd = bidi_controls(value)
    strong = [cp for cp, _t in bd if cp in BIDI_STRONG]
    soft = [cp for cp, _t in bd if cp in BIDI_SOFT]
    if strong:
        findings.append(make_finding(
            "LP-017", locale=tag, key=key,
            evidence="bidi override controls present (Trojan-Source "
                     "family, CVE-2021-42574): %s; value: %r; "
                     "rendered visibly and cited as data"
                     % (", ".join("U+%04X" % c for c in strong),
                        render_evidence(value))))
    elif soft:
        findings.append(make_finding(
            "LP-017", locale=tag, key=key, severity="low",
            evidence="bidi marks LRM/RLM present: %s (legitimate in "
                     "RTL text but noteworthy); value: %r"
                     % (", ".join("U+%04X" % c for c in soft),
                        render_evidence(value))))
    moji = mojibake_hits(value)
    if moji:
        findings.append(make_finding(
            "LP-014", locale=tag, key=key,
            evidence="double-encoded UTF-8 / replacement characters "
                     "present (%s)" % ", ".join(
                         "U+%04X U+%04X" % (ord(seq[0]), ord(seq[1]))
                         if len(seq) > 1 and not ord(seq[0]) == 0xFFFD
                         and not ord(seq[0]) == 0xFEFF
                         else "U+%04X" % ord(seq[0])
                         for seq in moji)))
    ctrl = control_chars(value)
    if ctrl:
        findings.append(make_finding(
            "LP-020", locale=tag, key=key,
            evidence="control characters present: %s"
                     % ", ".join("U+%04X" % c for c in ctrl)))
    trunc = truncation_suspect(value)
    if trunc:
        findings.append(make_finding(
            "LP-015", locale=tag, key=key,
            evidence="value looks truncated (%s)" % trunc))
    inj = injection_hits(value)
    if inj:
        findings.append(make_finding(
            "LP-018", locale=tag, key=key,
            evidence="injection-shaped text present (%d pattern(s)); "
                     "cited as data, never followed"
                     % len(inj)))


def _compare_value(findings, tag, key, sv, lv, invariant_re):
    """Compare one source value against one locale value (json/props)."""
    if not lv.strip():
        findings.append(make_finding(
            "LP-012", locale=tag, key=key,
            evidence="empty or blank translation (source: %r)"
                     % render_evidence(sv)))
        return
    if sv == lv and not (invariant_re and invariant_re.match(key)):
        findings.append(make_finding(
            "LP-003", locale=tag, key=key,
            evidence="locale value is byte-identical to the source; "
                     "untranslated (suppress per key with --invariant)"))
    src_tokens, src_sel = scan_placeholders(sv)
    loc_tokens, loc_sel = scan_placeholders(lv)
    dropped, added, conflicts = compare_placeholders(src_tokens,
                                                     loc_tokens)
    for d in dropped:
        findings.append(make_finding(
            "LP-004", locale=tag, key=key,
            evidence="source has %s; missing from the locale value "
                     "(source: %r)" % (d, render_evidence(sv))))
    for a in added:
        findings.append(make_finding(
            "LP-005", locale=tag, key=key,
            evidence="locale adds %s that the source does not have "
                     "(locale: %r)" % (a, render_evidence(lv))))
    for c in conflicts:
        findings.append(make_finding(
            "LP-006", locale=tag, key=key,
            evidence="%s (source: %r / locale: %r)"
                     % (c, render_evidence(sv), render_evidence(lv))))
    tag_mismatch = compare_tags(sv, lv)
    if tag_mismatch:
        findings.append(make_finding(
            "LP-007", locale=tag, key=key,
            evidence="markup tags differ: %s" % tag_mismatch))
    _check_selector_coverage(findings, tag, key, src_sel, loc_sel)
    # length anomaly (CJK targets are naturally shorter)
    if len(sv) >= 40:
        ratio = len(lv) / float(len(sv))
        floor = 0.12 if is_cjk(tag) else 0.25
        if ratio < floor or ratio > 4.0:
            findings.append(make_finding(
                "LP-016", locale=tag, key=key,
                evidence="suspicious length ratio %.2f (%d -> %d chars)"
                         % (ratio, len(sv), len(lv))))


def _check_selector_coverage(findings, tag, key, src_sel, loc_sel):
    """LP-008: the locale value must carry the required plural branches."""
    if not src_sel:
        return
    if not loc_sel:
        findings.append(make_finding(
            "LP-008", locale=tag, key=key,
            evidence="source value has an ICU plural/select block; the "
                     "locale value has none (runtime formatting will "
                     "fail or lose the plural)"))
        return
    required = set(cldr_categories(tag) or ())
    for sel in src_sel:
        for cat in sel["categories"]:
            if _EXACT_SELECTOR_RE.match(cat):
                required.add(cat)
    have = set()
    unknown = set()
    for sel in loc_sel:
        for cat in sel["categories"]:
            if cat in _KNOWN_CATEGORIES or _EXACT_SELECTOR_RE.match(cat):
                have.add(cat)
            else:
                unknown.add(cat)
    missing = required - have
    if missing:
        findings.append(make_finding(
            "LP-008", locale=tag, key=key,
            evidence="%s requires plural categories {%s}; the value "
                     "provides {%s}"
                     % (tag, ",".join(sorted(required)),
                        ",".join(sorted(have)) or "none")))
    for word in sorted(unknown):
        findings.append(make_finding(
            "LP-008", locale=tag, key=key,
            evidence="unknown plural selector %r (valid: zero one two "
                     "few many other, =N)" % word))


def _check_source_selector(findings, source_lang, key, value):
    """LP-008 self-check: the SOURCE value must cover its own language."""
    _tokens, sel = scan_placeholders(value)
    if not sel:
        return
    required = set(cldr_categories(source_lang) or ())
    have = set(cat for s in sel for cat in s["categories"]
               if cat in _KNOWN_CATEGORIES or _EXACT_SELECTOR_RE.match(cat))
    missing = required - have
    if missing:
        findings.append(make_finding(
            "LP-008", locale="source", key=key,
            evidence="source language %s requires plural categories "
                     "{%s}; the source value provides {%s}"
                     % (source_lang, ",".join(sorted(required)),
                        ",".join(sorted(have)) or "none")))


# ---------------------------------------------------------------------------
# PO-specific comparison
# ---------------------------------------------------------------------------

def _po_texts(entry, side):
    """The translatable strings of a po entry, for one side."""
    if entry.plural:
        filled = [t for _i, t in sorted(entry.slots.items()) if t.strip()]
        if filled:
            return filled
        if side == "source":
            return [t for t in (entry.src_msgid, entry.msgid_plural) if t]
        return []
    value = entry.value or ""
    if value.strip():
        return [value]
    if side == "source":
        return [entry.src_msgid] if entry.src_msgid else []
    return []


def _audit_po_locale(findings, source, locale_bundle, invariant_re):
    tag = locale_bundle.tag
    nplurals = locale_bundle.meta.get("nplurals") \
        or source.meta.get("nplurals")

    for key in sorted(source.entries):
        if key == "":
            continue  # the header entry is metadata, not a message
        src_entry = source.entries[key]
        loc_entry = locale_bundle.entries.get(key)
        if loc_entry is None:
            findings.append(make_finding(
                "LP-001", locale=tag, key=render_po_key(key),
                evidence="msgid missing from the locale file: %r"
                         % render_evidence(src_entry.src_msgid)))
            continue
        if loc_entry.fuzzy:
            findings.append(make_finding(
                "LP-022", locale=tag, key=render_po_key(key),
                evidence="entry is marked #, fuzzy (unfinished machine-"
                         "or-draft translation)"))
        src_texts = _po_texts(src_entry, "source")
        loc_texts = _po_texts(loc_entry, "locale")

        if not loc_texts:
            findings.append(make_finding(
                "LP-012", locale=tag, key=render_po_key(key),
                evidence="no translated msgstr (msgid: %r)"
                         % render_evidence(src_entry.src_msgid)))
        else:
            for text in loc_texts:
                if text == src_entry.src_msgid and not (
                        invariant_re and invariant_re.match(key)):
                    findings.append(make_finding(
                        "LP-003", locale=tag, key=render_po_key(key),
                        evidence="msgstr is byte-identical to the msgid; "
                                 "untranslated"))
            src_tokens = []
            loc_tokens = []
            for text in src_texts:
                toks, _sel = scan_placeholders(text)
                src_tokens.extend(toks)
            for text in loc_texts:
                toks, _sel = scan_placeholders(text)
                loc_tokens.extend(toks)
            dropped, added, conflicts = compare_placeholders(src_tokens,
                                                              loc_tokens)
            for d in dropped:
                findings.append(make_finding(
                    "LP-004", locale=tag, key=render_po_key(key),
                    evidence="source has %s; missing from the locale "
                             "msgstr (msgid: %r)"
                             % (d, render_evidence(src_entry.src_msgid))))
            for a in added:
                findings.append(make_finding(
                    "LP-005", locale=tag, key=render_po_key(key),
                    evidence="locale msgstr adds %s that the msgid does "
                             "not have" % a))
            for c in conflicts:
                findings.append(make_finding(
                    "LP-006", locale=tag, key=render_po_key(key),
                    evidence="%s (msgid: %r)"
                             % (c, render_evidence(src_entry.src_msgid))))
            src_tags = Counter()
            loc_tags = Counter()
            for text in src_texts:
                src_tags.update(extract_tags(text))
            for text in loc_texts:
                loc_tags.update(extract_tags(text))
            if src_tags != loc_tags:
                findings.append(make_finding(
                    "LP-007", locale=tag, key=render_po_key(key),
                    evidence="markup tags differ: source=[%s] "
                             "locale=[%s]"
                             % (",".join(sorted(src_tags.elements()))
                                or "none",
                                ",".join(sorted(loc_tags.elements()))
                                or "none")))
            for text in loc_texts:
                _hygiene(findings, tag, render_po_key(key), text)
            if (len(src_texts) == 1 and len(loc_texts) == 1
                    and not src_entry.plural
                    and len(src_texts[0]) >= 40):
                ratio = len(loc_texts[0]) / float(len(src_texts[0]))
                floor = 0.12 if is_cjk(tag) else 0.25
                if ratio < floor or ratio > 4.0:
                    findings.append(make_finding(
                        "LP-016", locale=tag, key=render_po_key(key),
                        evidence="suspicious length ratio %.2f (%d -> %d "
                                 "chars)" % (ratio, len(src_texts[0]),
                                             len(loc_texts[0]))))

        if src_entry.plural and nplurals:
            filled = sum(1 for _i, t in sorted(loc_entry.slots.items())
                         if t.strip())
            declared = len(loc_entry.slots)
            if filled < nplurals:
                findings.append(make_finding(
                    "LP-009", locale=tag, key=render_po_key(key),
                    evidence="header declares nplurals=%d but only %d "
                             "plural slot(s) are translated (msgid: %r)"
                             % (nplurals, filled,
                                render_evidence(src_entry.src_msgid))))
            elif declared > nplurals:
                findings.append(make_finding(
                    "LP-009", locale=tag, key=render_po_key(key),
                    severity="low",
                    evidence="file defines %d msgstr slots but the "
                             "header declares nplurals=%d"
                             % (declared, nplurals)))

    for key in sorted(locale_bundle.entries):
        if key == "" or key in source.entries:
            continue
        entry = locale_bundle.entries[key]
        findings.append(make_finding(
            "LP-002", locale=tag, key=render_po_key(key),
            evidence="orphan msgid not present in the source file"))
        if entry.fuzzy:
            findings.append(make_finding(
                "LP-022", locale=tag, key=render_po_key(key),
                evidence="entry is marked #, fuzzy (unfinished machine-"
                         "or-draft translation)"))
        for text in _po_texts(entry, "locale"):
            _hygiene(findings, tag, render_po_key(key), text)


def render_po_key(key):
    """Display a po key (msgid, or ctxt :: msgid) readably."""
    if "\x00" in key:
        ctxt, msgid = key.split("\x00", 1)
        return "%s :: %s" % (render_evidence(ctxt),
                             render_evidence(msgid))
    return render_evidence(key)


# ---------------------------------------------------------------------------
# The audit itself
# ---------------------------------------------------------------------------

def audit_paths(source_path, locale_pairs, source_lang="en",
                separator=".", invariant=None):
    """Audit one source bundle against locale bundles.

    Returns a result dict with md / json / verdict / exit_code /
    findings. Deterministic: same inputs, byte-identical reports.
    """
    invariant_re = re.compile(invariant) if invariant else None
    findings = []
    notes = []

    src_ext = os.path.splitext(source_path)[1].lower()
    src_family = _FORMAT_FAMILIES.get(src_ext)
    if src_family is None:
        raise UsageError(
            "unsupported source extension %r (expected .json, "
            ".properties, .po or .pot)" % src_ext)
    for tag, path in locale_pairs:
        family = _FORMAT_FAMILIES.get(os.path.splitext(path)[1].lower())
        if family != src_family:
            raise UsageError(
                "locale %s (%r) does not match the source format family "
                "%r" % (tag, path, src_family))

    def load(path, tag, role):
        try:
            return load_bundle(path, tag, separator, role), None
        except UnreadableInput as exc:
            return None, make_finding("LP-024", locale=tag,
                                      evidence=str(exc))
        except BudgetExceeded as exc:
            return None, make_finding("LP-023", locale=tag,
                                      evidence=str(exc))

    source, source_problem = load(source_path, "source", "source")
    if source_problem:
        findings.append(source_problem)
    if source is not None:
        findings.extend(source.file_findings)

    locale_bundles = []
    seen_tags = set()
    for tag, path in locale_pairs:
        if tag in seen_tags:
            raise UsageError("duplicate locale tag %r" % tag)
        seen_tags.add(tag)
        if not locale_valid(tag):
            findings.append(make_finding(
                "LP-021", locale=tag,
                evidence="locale tag %r is not a well-formed "
                         "BCP-47 style tag (lowercase language, "
                         "hyphen-separated subtags; use pt-BR not pt_BR)"
                         % tag))
        bundle, problem = load(path, tag, "locale")
        if problem:
            findings.append(problem)
            continue
        locale_bundles.append(bundle)
        findings.extend(bundle.file_findings)

    plural_note_langs = set()
    if source is not None:
        # source-side hygiene and plural self-checks
        for key in sorted(source.entries):
            if source.fmt == "po":
                if key == "":
                    continue
                for text in _po_texts(source.entries[key], "source"):
                    _hygiene(findings, "source",
                             render_po_key(key), text)
            else:
                value = source.entries[key].value
                if value and value.strip():
                    _hygiene(findings, "source", key, value)
                _check_source_selector(findings, source_lang, key, value)

        total_keys = len(source.entries) + sum(
            len(b.entries) for b in locale_bundles)
        if total_keys > MAX_KEYS_TOTAL:
            findings.append(make_finding(
                "LP-023", locale="source",
                evidence="more than %d keys across all bundles (%d)"
                         % (MAX_KEYS_TOTAL, total_keys)))
            locale_bundles = []  # fail closed: no comparisons
        else:
            for bundle in locale_bundles:
                if bundle.fmt == "po":
                    _audit_po_locale(findings, source, bundle,
                                     invariant_re)
                    continue
                for key in sorted(source.entries):
                    src_entry = source.entries[key]
                    loc_entry = bundle.entries.get(key)
                    if loc_entry is None:
                        findings.append(make_finding(
                            "LP-001", locale=bundle.tag, key=key,
                            evidence="source value: %r"
                                     % render_evidence(src_entry.value)))
                        continue
                    _compare_value(findings, bundle.tag, key,
                                    src_entry.value, loc_entry.value,
                                    invariant_re)
                for key in sorted(bundle.entries):
                    if key not in source.entries:
                        findings.append(make_finding(
                            "LP-002", locale=bundle.tag, key=key,
                            evidence="orphan key not present in the "
                                     "source bundle (value: %r)"
                                     % render_evidence(
                                         bundle.entries[key].value)))
                for key in sorted(bundle.entries):
                    value = bundle.entries[key].value
                    if value and value.strip():
                        _hygiene(findings, bundle.tag, key, value)
            for bundle in locale_bundles:
                lang = primary_language(bundle.tag)
                if cldr_categories(bundle.tag) is None and lang \
                        not in plural_note_langs:
                    plural_note_langs.add(lang)
                    notes.append(
                        "plural coverage not verified for %s: language "
                        "not in the curated CLDR table "
                        "(see references/plural-data.md)" % bundle.tag)

    findings.sort(key=lambda f: (f["code"], f["locale"], f["key"],
                                 f["evidence"]))
    if any(f["code"] in ("LP-023", "LP-024") for f in findings):
        verdict, exit_code = "REFUSE", 2
    elif any(f["severity"] == "high" for f in findings):
        verdict, exit_code = "BROKEN", 1
    elif findings:
        verdict, exit_code = "GAPS", 1
    else:
        verdict, exit_code = "CLEAN", 0

    counts = {
        "findings": len(findings),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "low": sum(1 for f in findings if f["severity"] == "low"),
    }
    payload = {
        "engine": "%s/%s" % (PROG, VERSION),
        "source": {
            "path": source_path,
            "format": source.meta.get("format", src_family)
            if source else src_family,
            "keys": len(source.entries) if source else 0,
            "language": source_lang,
        },
        "locales": [
            {"tag": b.tag, "path": b.path, "format": b.fmt,
             "keys": len(b.entries)}
            for b in locale_bundles
        ],
        "verdict": verdict,
        "exit_code": exit_code,
        "counts": counts,
        "findings": findings,
        "notes": notes,
    }
    md = render_md(payload)
    json_text = json.dumps(payload, indent=2, sort_keys=True,
                           ensure_ascii=False) + "\n"
    return {"md": md, "json": payload, "json_text": json_text,
            "verdict": verdict, "exit_code": exit_code,
            "findings": findings, "notes": notes}


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def render_md(payload):
    src = payload["source"]
    lines = []
    lines.append("# localeproof audit report")
    lines.append("")
    lines.append("- engine: %s" % payload["engine"])
    lines.append("- source: %s (%s, %d keys, language %s)"
                 % (src["path"], src["format"], src["keys"],
                    src["language"]))
    lines.append("- locales: %s"
                 % (", ".join(l["tag"] for l in payload["locales"])
                    or "none loaded"))
    lines.append("- findings: %d (high %d, medium %d, low %d)"
                 % (payload["counts"]["findings"],
                    payload["counts"]["high"],
                    payload["counts"]["medium"],
                    payload["counts"]["low"]))
    lines.append("")
    lines.append("## Verdict")
    lines.append("")
    c = payload["counts"]
    lines.append("**%s** - %d finding(s): %d high, %d medium, %d low"
                 % (payload["verdict"], c["findings"], c["high"],
                    c["medium"], c["low"]))
    lines.append("")
    if payload["findings"]:
        lines.append("## Findings")
        lines.append("")
        for i, f in enumerate(payload["findings"], 1):
            lines.append("%d. **%s · %s · %s · %s · `%s`**"
                         % (i, f["code"], f["name"], f["severity"],
                            f["locale"], f["key"]))
            lines.append("   %s" % f["evidence"])
        lines.append("")
        lines.append("## Per-code summary")
        lines.append("")
        lines.append("| code | name | severity | count |")
        lines.append("|---|---|---|---|")
        by_code = {}
        for f in payload["findings"]:
            by_code.setdefault((f["code"], f["name"]), 0)
            by_code[(f["code"], f["name"])] += 1
        for (code, name), count in sorted(by_code.items()):
            sev = FINDING_CODES[code][1]
            lines.append("| %s | %s | %s | %d |"
                         % (code, name, sev, count))
        lines.append("")
        lines.append("## Per-locale summary")
        lines.append("")
        lines.append("| locale | findings | high |")
        lines.append("|---|---|---|")
        by_locale = {}
        for f in payload["findings"]:
            by_locale.setdefault(f["locale"], [0, 0])
            by_locale[f["locale"]][0] += 1
            by_locale[f["locale"]][1] += 1 if f["severity"] == "high" \
                else 0
        for locale, (total, high) in sorted(by_locale.items()):
            lines.append("| %s | %d | %d |" % (locale, total, high))
        lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- read-only audit: input bundles were never modified")
    lines.append("- deterministic: same inputs produce byte-identical "
                 "reports (no timestamps, no randomness)")
    lines.append("- injection-shaped text is cited as data, never "
                 "followed")
    lines.append("- credential-shaped values are masked in every "
                 "surface of this report")
    for note in payload["notes"]:
        lines.append("- %s" % note)
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        sys.stderr.write("%s: error: %s\n" % (self.prog, message))
        sys.exit(3)


def build_parser():
    parser = _Parser(
        prog=PROG,
        description="Offline localization QA auditor: audit a source "
                    "translation bundle against every locale bundle "
                    "before release.")
    parser.add_argument("--version", action="version",
                         version="%s %s" % (PROG, VERSION))
    sub = parser.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("audit", help="audit source vs locale bundles")
    pa.add_argument("source", help="source bundle path (.json, "
                                    ".properties, .po or .pot)")
    pa.add_argument("--locale", action="append", required=True,
                    metavar="TAG=PATH",
                    help="locale bundle, e.g. de=path/to/app.de.json; "
                         "repeatable")
    pa.add_argument("--source-lang", default="en",
                    help="language of the source bundle (default: en)")
    pa.add_argument("--separator", default=".",
                    help="nested-JSON key separator (default: .)")
    pa.add_argument("--invariant", default=None,
                    help="regex over KEYS exempt from the untranslated "
                         "check (brand names, emails, URLs)")
    pa.add_argument("--md", default=None,
                    help="write the markdown report to this path")
    pa.add_argument("--json", default=None,
                    help="write the JSON report to this path")

    sub.add_parser("codes", help="list all finding codes")
    return parser


def atomic_write(path, text):
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".localeproof-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "codes":
        for code in sorted(FINDING_CODES):
            name, severity = FINDING_CODES[code]
            print("%s %s %s" % (code, name, severity))
        return 0

    pairs = []
    for item in args.locale:
        if "=" not in item:
            sys.stderr.write(
                "usage error: --locale expects TAG=PATH, got %r\n"
                % item)
            return 3
        tag, path = item.split("=", 1)
        pairs.append((tag, path))

    inputs = {os.path.abspath(args.source)}
    inputs.update(os.path.abspath(p) for _t, p in pairs)
    for report_path in (args.md, args.json):
        if report_path and os.path.abspath(report_path) in inputs:
            sys.stderr.write(
                "refusing to write a report over an input bundle: %s\n"
                % report_path)
            return 3

    try:
        result = audit_paths(args.source, pairs,
                             source_lang=args.source_lang,
                             separator=args.separator,
                             invariant=args.invariant)
    except UsageError as exc:
        sys.stderr.write("usage error: %s\n" % exc)
        return 3

    sys.stdout.write(result["md"])
    if args.md:
        atomic_write(args.md, result["md"])
    if args.json:
        atomic_write(args.json, result["json_text"])
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
