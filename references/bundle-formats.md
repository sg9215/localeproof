# Bundle formats localeproof reads

## 1. JSON (flat, nested, and Chrome `_locales` style)

- Decoded as strict UTF-8 (a leading BOM is stripped silently).
- Duplicate keys are detected via `object_pairs_hook` (LP-011);
  the later value wins, deterministically.
- Nested objects are flattened with `--separator` (default `.`):
  `{"a": {"b": "x"}}` -> `a.b`.
- Non-string leaves (numbers, booleans, arrays) fire LP-013 and
  are audited as empty values.
- **Chrome `_locales` auto-detection**: when every top-level value
  is a dict containing a `message` key, the engine reads
  `value.message` (and reports the mode in the source metadata).
  Chrome `$NAME$` placeholders are extracted via the dollar family.
- A JSON array at the top level or any parse error is LP-024
  (unreadable) -> REFUSE.

## 2. Java `.properties`

- The full logical-line algorithm from `java.util.Properties`:
  comments (`#`, `!`), `=`, `:` and whitespace separators,
  backslash continuations (odd trailing backslashes), and escapes
  `\t \n \r \f \\ \: \= \` and `\uXXXX`.
- Leading whitespace before the key is skipped (regression-pinned).
- An unterminated `\u` escape or a continuation running past EOF
  is LP-024 -> REFUSE.
- Encoding: UTF-8 first; a file that is not valid UTF-8 falls back
  to Latin-1 AND fires a file-level LP-014 mojibake finding
  (properties files should be UTF-8 or `\u`-escaped). This is the
  one format with a legacy-encoding fallback, and it is always
  announced in the report.

## 3. Gettext `.po` / `.pot`

- Entry state machine: `msgctxt`, `msgid`, `msgid_plural`,
  `msgstr`, `msgstr[N]`, quoted continuation lines, `#,` flag
  lines (fuzzy -> LP-022), `#~` obsolete entries (skipped), other
  `#` comments.
- Keys are msgids; `msgctxt` prefixes the key with `ctxt\0msgid`
  (displayed as `ctxt :: msgid`).
- The msgid "" header drives the machinery: `Plural-Forms` is
  parsed and the expression is validated by the safe bounded
  interpreter (LP-010 on failure); a declared non-UTF-8 charset
  fires LP-014; a missing header with plural msgids is LP-010
  (medium) with nplurals=2 assumed.
- Source-side texts: filled msgstr slots if present, else msgid
  and msgid_plural (so `.pot` templates audit correctly).
- Locale-side texts: the filled `msgstr[N]` slots; all-empty is
  LP-012; fewer filled slots than nplurals is LP-009.
- Unbalanced quotes, orphan continuations, msgstr without msgid,
  or unrecognized lines are LP-024 -> REFUSE.

## What localeproof deliberately does NOT do

- No writes to any input file, ever (read-only audit).
- No machine translation or "repair" output.
- No network, no extraction of archives, no execution of
  anything found inside the files.
