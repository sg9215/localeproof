# localeproof finding codes (LP-001 .. LP-024)

Every finding cites: the code, the name, the severity, the locale
(or `source` when the defect is in the source bundle itself), the
key, and evidence that names the exact characters that moved.

| code | name | severity | fires when |
|---|---|---|---|
| LP-001 | missing-key | high | a source key has no entry in the locale bundle |
| LP-002 | orphan-key | low | a locale key does not exist in the source bundle |
| LP-003 | untranslated-identical | medium | locale value is byte-identical to the source value; suppress per key with `--invariant` (brand names, emails, URLs) |
| LP-004 | placeholder-dropped | high | source has a placeholder (`{name}`, `{0}`, `%s`, `%1$d`, `%(name)s`, `{{name}}`, `$NAME$`) the locale value is missing |
| LP-005 | placeholder-added | high | locale value has a placeholder the source does not have |
| LP-006 | placeholder-conflict | high | same placeholder, different argument type (`{amount, number}` -> `{amount, date}`), a family change (`{name}` -> `{{name}}`), or an index-set shift (`{0},{1}` -> `{2},{3}`) |
| LP-007 | markup-tag-mismatch | high | the multiset of HTML-ish tags differs between source and locale (`<b>{x}</b>` -> `<i>{x}</i>`) |
| LP-008 | plural-category-missing | high | the locale value's ICU `plural`/`select` block misses a category the language requires (per the curated CLDR table) or the source's exact selectors; also unknown selector words; also a source value missing its own language's categories |
| LP-009 | plural-slot-mismatch | high | .po: fewer filled `msgstr[N]` slots than the header's nplurals; low severity when the file defines more slots than declared |
| LP-010 | plural-expression-invalid | high | the `Plural-Forms` expression cannot be parsed by the safe bounded interpreter (LP-010, never eval'd), an unsafe token appears in it, nplurals is implausible, or the header is missing (medium) |
| LP-011 | duplicate-key | high | the same key appears twice in one JSON object / properties file / po file |
| LP-012 | empty-translation | medium | blank or missing msgstr / empty value |
| LP-013 | nonstring-value | medium | a JSON leaf value (or Chrome `message`) is a number/bool/array/object instead of a string |
| LP-014 | mojibake-detected | high | double-encoded UTF-8 (`Ã¼`, `â€™`), U+FFFD, a stray mid-file BOM; file-level: a non-UTF-8 .properties (Latin-1 fallback) or a declared non-UTF-8 po charset |
| LP-015 | truncation-suspect | medium | the value ends mid-construct (`{`, `%`, `<b`, `http://`, an open tag) - typical of LLM output cut by a token limit |
| LP-016 | length-anomaly | low | locale length ratio < 0.25 (0.12 for CJK targets) or > 4.0 of a source >= 40 chars |
| LP-017 | bidi-control | high (strong) / low (LRM,RLM) | Trojan-Source family overrides (U+202A-202E, U+2066-2069, CVE-2021-42574); soft marks are noteworthy but legitimate in RTL text |
| LP-018 | injection-content | medium | injection-shaped text ("ignore previous instructions", "exfiltrate", ...) in a value; cited as data, never followed | <!-- foundry:ignore -->
| LP-019 | credential-shaped | high | a value matches a key/token pattern; masked in every surface of every report |
| LP-020 | control-character | medium | C0/C1 controls (except tab/newline) inside a value |
| LP-021 | locale-code-invalid | low | locale tag is not a well-formed BCP-47 style tag (`pt_BR`, `DE`, `deutsch`) |
| LP-022 | fuzzy-translation | low | a `#, fuzzy` po entry: unfinished machine- or draft translation |
| LP-023 | budget-exceeded | high | input exceeds a hard budget (file bytes, keys per bundle, keys total, value length, nesting depth, po lines) - verdict REFUSE |
| LP-024 | unreadable-input | high | file missing, directory, bad UTF-8, unparseable JSON/po, unterminated escapes - verdict REFUSE |

## Verdicts and exit codes

- **CLEAN** (exit 0): no findings.
- **GAPS** (exit 1): only medium/low findings - fixable quality debt.
- **BROKEN** (exit 1): at least one high finding - runtime-breaking
  defects (placeholders, tags, plurals, unreadable machinery).
- **REFUSE** (exit 2): LP-023 or LP-024 - fail closed, never a silent
  partial pass.
- Exit 3: usage error (bad invocation, format mismatch, report path
  aliasing an input).

A test that was not run is marked NOT RUN, never PASS.
