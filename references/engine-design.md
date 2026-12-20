# localeproof engine design

Single file, stdlib only (`argparse`, `collections`, `json`, `os`,
`re`, `sys`, `tempfile`), Python >= 3.10, no network, no child
processes, never `eval`/`exec`.

## Pipeline

```
bundle files --load--> Entry maps --audit--> findings --render--> md + json
                 (per format)          (sorted, dedup-free)     (deterministic)
```

1. **Load** each bundle (source first, then each locale). Loaders:
   `load_json_bundle` (flat or nested, duplicate-key detection via
   `object_pairs_hook`, Chrome `_locales` auto-detection), 
   `load_properties_bundle` (logical-line algorithm), 
   `load_po_bundle` (entry state machine + header machinery).
   Loading failures raise `UnreadableInput` (LP-024) or
   `BudgetExceeded` (LP-023); both fail the whole audit closed.
2. **Audit** the source against each locale:
   - source-side hygiene and plural self-check (the source is
     audited too - it is data like everything else);
   - per-key comparison (placeholders, tags, identicals, ICU
     selector coverage, length ratio);
   - orphan sweep; locale-side hygiene;
   - po-specific machinery (plural slots vs nplurals, fuzzy).
3. **Render** deterministically: findings sorted by
   `(code, locale, key, evidence)`; JSON dumped with
   `sort_keys=True, ensure_ascii=False`; no timestamps, no absolute
   normalization beyond what the caller passed (reports committed
   from the repo root byte-replay in CI).

## Placeholder model

`scan_placeholders(value)` walks the value once with a brace stack:

- `{arg}` -> (brace, arg); `{arg, number}` -> (brace, arg, number)
- `{arg, plural, ...}` / `select` / `selectordinal` -> selector
  block: token (brace, arg) plus the block's category words
  (`one`, `few`, `=0`, ...) extracted at depth 0 of the block body;
  nested branches never become placeholder tokens
- `{{arg}}` -> (brace2, arg) - only recognized at top level, so
  `{{...}}` inside an ICU block cannot swallow the block's closing
  brace
- printf family (after replacing `%%` with a sentinel so escaped
  percents never match): `%(name)s`, `%1$s`, `%s`, `%.2f`, `%5d`
  -> (printf, name|pos|auto, conv) with `i->d`, `u->d` type
  normalization; flags exclude bare spaces so "50% off" is text,
  not a placeholder
- `$NAME$` -> (dollar, NAME) for Chrome i18n placeholders

`compare_placeholders` then diffs the multisets: dropped
(LP-004), added (LP-005); same-key family changes and equal-count
index-set shifts merge into conflicts (LP-006); type conflicts
fire only when the count for that key is equal (a differing count
is already reported by dropped/added - no double-counting noise).

## ICU selector coverage (LP-008)

For a key whose source value contains a selector block:

- if the locale value has none: "plural selector dropped" (high).
- else required = CLDR cardinal categories for the locale's
  language **union** the source's exact selectors (`=0`, `=1`);
  the locale value's categories must cover them.
- unknown selector words (e.g. `ones`) fire separately.
- The source value itself must cover its own language's categories.

## Gettext plural machinery

The `Plural-Forms:` header is parsed with a strict regex and the
expression is compiled by `PluralExpr`: a tokenizer that rejects
every token outside the C-subset grammar (`n`, ints, `== != < <= >
>= && || ! ? : + - * / % ( )`), a recursive-descent parser, and an
interpreter with a hard step budget (10k). `__import__`, function
calls, identifiers, or any other token -> `PluralExprError` ->
LP-010. Deep nesting raises `RecursionError`, caught and reported
as invalid. Division and modulo follow C truncation semantics;
division by zero evaluates to 0 rather than crashing (an invalid
expression is a data defect, not an engine crash).

Each po header is additionally evaluated for n=0..200 at load
time: an expression that only misbehaves for some n (budget) is
caught before the audit runs.

## Budgets (fail closed -> LP-023, verdict REFUSE)

| budget | limit |
|---|---|
| file size | 16 MiB |
| keys per bundle | 100,000 |
| keys across all bundles | 400,000 |
| value length | 64,000 chars |
| JSON nesting depth | 64 (pre-scan before `json.loads`; `RecursionError` also caught) |
| .po entries | 50,000 |
| .po / .properties lines | 200,000 |
| plural-expression eval steps | 10,000 |

## Report format

Markdown (stdout and optional `--md`) and JSON (`--json`): header
block (engine, source, locales, counts), verdict line, numbered
findings with evidence, per-code and per-locale tables, notes (the
fixed integrity notes plus per-language plural-table coverage
notes). Evidence always masks credential-shaped values FIRST, then
renders invisible characters visibly (`<U+202D>`), then windows to
72 characters.

## Exit-code contract

| code | meaning |
|---|---|
| 0 | CLEAN |
| 1 | findings (GAPS or BROKEN) |
| 2 | REFUSE (LP-023/LP-024) |
| 3 | usage error (bad arguments, format mismatch, report path aliases an input) |

`argparse` errors exit 3 via a custom parser `error()` override.
