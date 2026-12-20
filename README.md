<p align="center"><img src="assets/banner.png" alt="localeproof" width="880"></p>

# localeproof — what your translations actually say, proven with evidence

[![CI](https://github.com/sg9215/localeproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/localeproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-success)](#)
[![Finding codes](https://img.shields.io/badge/finding%20codes-24-informational)](references/finding-codes.md)
[![Tests](https://img.shields.io/badge/tests-206-success)](tests/)

Offline, zero-dependency localization QA auditor for AI agents:
audit a source translation bundle — JSON (including Chrome
`_locales`), Java `.properties`, Gettext `.po`/`.pot` — against every
translated locale file and get an evidence-cited defect report before
anything ships. Verdicts CLEAN / GAPS / BROKEN / REFUSE; exit codes
0/1/2/3; deterministic md+json reports that CI can byte-replay.

## The problem

Placeholder errors are the most common source of localization-related
production incidents ([Ollang](https://ollang.com/partners/mastering-json-xliff-and-icu-for-safe-scalable-localization)),
and a placeholder mismatch does not fail at build time — it crashes
on the specific screen, for the specific locale, the moment a user
opens it ([GetTranslated.AI](https://www.gettranslated.ai/blog/build-time-locale-validation-8-checks-your-ci-pipeline-should-run-before-every-release)).
Missing plural forms for the target language are the same class of bug
([Better I18N](https://better-i18n.com/en/blog/pluralization-rules-across-languages)):
English has two cardinal categories, Arabic six, Japanese one
([CLDR / UTS #35](https://unicode.org/reports/tr35/tr35-numbers.html#Language_Plural_Rules)).
And translations are untrusted content: bidi override controls are the
Trojan-Source attack surface ([CVE-2021-42574](https://dawid.dev/sec/unicode/trojan-source-attack)),
and instruction-shaped text in a string can target the agent that reads
it. Existing checkers live inside specific toolchains (i18next
parsers, Phrase, translate-toolkit) and are not a portable,
evidence-citing gate an agent can run on any bundle set.

## What it does

```bash
python3 localeproof.py audit src/messages.json \
  --locale de=locales/de/messages.json \
  --locale ru=locales/ru/messages.json \
  --md report.md --json report.json
```

24 finding codes (`references/finding-codes.md`):

- **Coverage** — missing keys (LP-001), orphans (LP-002),
  untranslated clones with a per-key `--invariant` escape (LP-003),
  empty (LP-012) and fuzzy `.po` translations (LP-022)
- **Runtime breakers** — dropped/added placeholders across four
  families: ICU `{name}`, printf `%s %1$d %(name)s`, `{{double}}`,
  Chrome `$NAME$` (LP-004/005/006); markup tag mismatches (LP-007);
  non-string JSON values (LP-013)
- **Plural machinery** — CLDR category gaps in ICU blocks (LP-008,
  curated 39-language table), `.po` plural slots vs `nplurals`
  (LP-009), and `Plural-Forms` expressions validated by a **safe
  bounded interpreter** — never `eval` (LP-010)
- **Content integrity** — mojibake and double-encoded UTF-8
  (LP-014), truncation suspects like values ending in `{` or `<b`
  (LP-015), CJK-aware length anomalies (LP-016), control
  characters (LP-020), invalid locale tags (LP-021)
- **Security** — bidi override controls rendered visibly and cited
  as data (LP-017), injection-shaped text flagged and never
  followed (LP-018), credential-shaped values masked in every
  surface (LP-019)
- **Fail-closed budgets** (LP-023) and unreadable input (LP-024)
  → verdict REFUSE, exit 2

Every finding cites the key, both values, and the exact characters
that moved. The committed showcase: a SaaS app bundle audited into
four locales returns 19 findings while the Japanese control is
byte-replayable CLEAN.

## What makes it different

- **Auditor, not a toolchain** — one stdlib-only file that reads the
  three bundle families that actually ship (JSON/Chrome,
  `.properties`, gettext) and compares them as a contract
- **A safe plural-expression interpreter** — the gettext header is
  executed by a hand-written bounded evaluator (token whitelist +
  step budget), so a hostile `.po` header can neither crash nor
  execute; every real-world expression (en/ru/pl/ar/...) is
  boundary-tested in the suite
- **Evidence-first** — like a pentest report, not a lint wall: each
  finding names both sides' content; invisible characters render
  visibly (`<U+202D>`); credentials mask before windowing
- **Deterministic by construction** — no timestamps, no
  randomness; committed example reports byte-replay in CI, and a
  second run must be identical (pinned in tests and CI)
- **Read-only** — inputs are hash-proven unmodified; report paths
  that alias inputs are refused; no repair step, no machine
  translation, no network

Related but different: `i18next`/`Phrase`/translate-toolkit check
inside their toolchains; `errata` cross-examines docs vs code;
`json-medic`/`csv-rewind`/`yamlproof`/`tagmend` repair broken
files — `localeproof` audits the *cross-locale contract*.

## Architecture

Single-file engine (`localeproof.py`, stdlib only): format loaders
(JSON with duplicate-key detection and Chrome auto-detect;
`.properties` logical-line algorithm; `.po` entry state machine) →
placeholder/tag/selector scanners (brace-stack walker that keeps
ICU selector blocks intact) → per-key cross-examination → sorted
findings → deterministic md+json renderers. See
`references/engine-design.md`, `references/bundle-formats.md`,
`references/plural-data.md`, `references/threat-model.md`.

## Installation & usage

Python 3.10+, no dependencies:

```bash
git clone https://github.com/sg9215/localeproof
python3 localeproof.py audit your/messages.json --locale de=de.json --md r.md
```

Exit codes: `0` CLEAN · `1` findings (GAPS/BROKEN) · `2` REFUSE
(fail-closed) · `3` usage error. Verdict logic in
`references/finding-codes.md`.

## Testing

```bash
cd tests && python3 -m unittest discover -v
```

206 tests: every finding code in both directions, all three format
parsers, the plural interpreter (real gettext expressions at their
category boundaries, hostile expressions rejected), placeholder
grammar edge cases, masking-before-windowing proofs, injection
inertness, read-only hash proofs, determinism, budget bombs, the
CLI exit-code contract, and one regression test per defect found
while building.

CI: Python 3.10–3.13 matrix + byte-replay of the committed example
reports + determinism diff + taxonomy pin + read-only proof + clean
control + masking/injection-as-data proofs + bomb fail-closed
proofs + the safe-evaluator proof.

## Security model

Zero dependencies, offline, spawns no child processes, never uses
eval/exec on any input. Translation values are data: injection is
flagged and provably inert (test-pinned), credentials are masked in
every surface, bidi trojans render visibly. Inputs are read-only
(hash-proven); report paths aliasing inputs are refused. Budgets
fail closed (REFUSE). Honest limits in
`references/threat-model.md` — detection is pattern-based and errs
on flagging; the CLDR table is a curated 39-language snapshot.

## Known limitations

- Pattern-based detection: novel injection/credential shapes are not
  caught; LP-018 is a tripwire, not a firewall
- The CLDR table covers 39 languages; others are reported as
  "not verified", never guessed
- ICU approximations: unbalanced `{{` inside selector blocks and
  `'{'` quoting are not specially modeled
- Length-anomaly (LP-016) is a heuristic; idiomatic short
  translations can fire it
- No repair: the engine never edits translations (by design)

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues per
[SECURITY.md](SECURITY.md).
