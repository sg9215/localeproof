# Changelog

## [1.0.0] - 2026-12-21

Initial release.

- Audit command: cross-examines a source translation bundle
  (JSON incl. Chrome `_locales` auto-detection, Java
  `.properties`, Gettext `.po`/`.pot`) against every locale
  bundle across 24 finding codes LP-001..LP-024: missing and
  orphan keys, untranslated clones with `--invariant` escapes,
  dropped/added/conflicting placeholders in four families (ICU
  braces, printf incl. positional/named, `{{double}}`, Chrome
  `$dollar$`), markup tag mismatches, CLDR plural-category gaps,
  `.po` plural-slot defects, unsafe or broken plural expressions,
  duplicate keys, empty/fuzzy translations, non-string JSON
  values, mojibake (double-encoded UTF-8, U+FFFD, stray BOM,
  Latin-1 properties fallback, non-UTF-8 po charset
  declarations), truncation suspects, CJK-aware length
  anomalies, bidi override controls (Trojan-Source,
  CVE-2021-42574), injection-shaped text cited as data,
  credential-shaped values masked in every surface, control
  characters, invalid locale tags, fail-closed budgets and
  unreadable inputs.
- Gettext `Plural-Forms` headers are validated by a safe bounded
  interpreter (token whitelist, recursive-descent parser, 10k-step
  evaluation budget) — never `eval`; real-world expressions
  (en/ru/pl/ar/…) are boundary-tested for n=0..200.
- The ICU selector scanner keeps `{count, plural, ...}` blocks
  intact: category words extracted at depth 0, nested branches
  never become placeholder tokens; `{{…}}` recognized at top level
  only.
- The source bundle is audited too (own plural coverage, hygiene),
  not just the locales.
- Deterministic md+json reports (no timestamps, no randomness),
  stable verdicts CLEAN/GAPS/BROKEN/REFUSE and exit codes 0/1/2/3.
- Read-only audit with hash-proven inputs; report paths aliasing
  inputs refused; atomic report writes.
- Fail-closed budgets: 16 MiB/file, 100k keys/bundle, 400k keys
  total, 64k chars/value, 64 JSON depth, 50k po entries, 200k
  lines, 10k expression steps.
- 206 tests: both directions per finding code, format parsers,
  the plural interpreter, placeholder grammar edges, masking and
  injection-inertness proofs, determinism, read-only proofs, budget
  bombs, CLI exit-code contract, and one regression test per
  defect found while building.
- CI: Python 3.10–3.13 matrix, byte-replay of committed example
  reports, determinism diff, taxonomy pin, read-only, clean
  control, masking and injection-as-data proofs, bomb fail-closed
  proofs, safe-evaluator proof.
- Curated CLDR snapshot for 39 languages with explicit
  "not verified" notes for the rest.
