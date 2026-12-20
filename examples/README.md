# localeproof examples

Committed artifacts from real runs of the engine — regenerated
byte-for-byte by `bash examples/make-examples.sh` from the repo root
(CI replays them on every push).

## Fixtures

| file | role |
|---|---|
| `fixtures/app.json` | English source bundle (SaaS UI strings: ICU plural, tags, typed placeholders) |
| `fixtures/app.de.json` | German with seeded defects: missing key, untranslated clone, renamed placeholder, mojibake (`SchlÃ¼ssel`), orphan key |
| `fixtures/app.ru.json` | Russian with seeded defects: missing plural category, tag swap `<b>`→`<i>`, truncation (`{` tail), bidi trojan (U+202D/U+202C), injection payload, credential-shaped token |
| `fixtures/app.ar.json` | Arabic with seeded defects: brace→printf family change, `{amount, number}`→`{amount, date}` conflict, non-string JSON value (`5`), trailing control char; complete 6-category plural (the engine knows ar needs all six) |
| `fixtures/app.ja.json` | Japanese CLEAN control: correct translations, CJK-aware lengths, `other`-only plural |
| `fixtures/errors.pot` / `errors.de.po` | Gettext showcase: missing plural slot, untranslated identical, empty msgstr, fuzzy flag |
| `fixtures/app.properties` / `app_de.properties` | Properties showcase: duplicate key, Latin-1 bytes (mojibake), printf family change, renamed placeholder |

## Reports

| report | content |
|---|---|
| `reports/showcase-json.report.md` / `.json` | 19 findings across 16 codes (verdict BROKEN, exit 1) |
| `reports/clean-jp.report.md` / `.json` | the ja control: CLEAN, 0 findings (exit 0) |
| `reports/showcase-po.report.md` / `.json` | 6 findings (verdict BROKEN) |
| `reports/showcase-properties.report.md` / `.json` | 8 findings (verdict BROKEN) |

## Replaying

```bash
bash examples/make-examples.sh
git diff --exit-code examples/reports   # byte-identical
```

The generator returns non-zero (1) for the showcases on purpose —
they are defect reports; the script asserts the exact exit code.
