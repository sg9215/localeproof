# localeproof audit report

- engine: localeproof/1.0.0
- source: examples/fixtures/errors.pot (po, 6 keys, language en)
- locales: de
- findings: 6 (high 3, medium 2, low 1)

## Verdict

**BROKEN** - 6 finding(s): 3 high, 2 medium, 1 low

## Findings

1. **LP-003 · untranslated-identical · medium · de · `Save changes`**
   msgstr is byte-identical to the msgid; untranslated
2. **LP-004 · placeholder-dropped · high · de · `Retrying in %d seconds`**
   source has printf placeholder 'auto'; missing from the locale msgstr (msgid: 'Retrying in %d seconds')
3. **LP-004 · placeholder-dropped · high · de · `Retrying in %d seconds`**
   source has printf placeholder 'auto'; missing from the locale msgstr (msgid: 'Retrying in %d seconds')
4. **LP-009 · plural-slot-mismatch · high · de · `Retrying in %d seconds`**
   header declares nplurals=2 but only 1 plural slot(s) are translated (msgid: 'Retrying in %d seconds')
5. **LP-012 · empty-translation · medium · de · `Loading`**
   no translated msgstr (msgid: 'Loading')
6. **LP-022 · fuzzy-translation · low · de · `Disk full`**
   entry is marked #, fuzzy (unfinished machine-or-draft translation)

## Per-code summary

| code | name | severity | count |
|---|---|---|---|
| LP-003 | untranslated-identical | medium | 1 |
| LP-004 | placeholder-dropped | high | 2 |
| LP-009 | plural-slot-mismatch | high | 1 |
| LP-012 | empty-translation | medium | 1 |
| LP-022 | fuzzy-translation | low | 1 |

## Per-locale summary

| locale | findings | high |
|---|---|---|
| de | 6 | 3 |

## Notes

- read-only audit: input bundles were never modified
- deterministic: same inputs produce byte-identical reports (no timestamps, no randomness)
- injection-shaped text is cited as data, never followed
- credential-shaped values are masked in every surface of this report
