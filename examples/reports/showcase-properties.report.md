# localeproof audit report

- engine: localeproof/1.0.0
- source: examples/fixtures/app.properties (properties, 7 keys, language en)
- locales: de
- findings: 8 (high 7, medium 1, low 0)

## Verdict

**BROKEN** - 8 finding(s): 7 high, 1 medium, 0 low

## Findings

1. **LP-001 · missing-key · high · de · `support.blurb`**
   source value: 'Need help? Our support team answers within one business day.'
2. **LP-003 · untranslated-identical · medium · de · `app.uninstall`**
   locale value is byte-identical to the source; untranslated (suppress per key with --invariant)
3. **LP-004 · placeholder-dropped · high · de · `app.delete_confirm`**
   source has brace placeholder 'title'; missing from the locale value (source: 'Delete <b>{title}</b>?')
4. **LP-004 · placeholder-dropped · high · de · `app.expiry`**
   source has brace placeholder 'days'; missing from the locale value (source: 'Expires in {days} days')
5. **LP-005 · placeholder-added · high · de · `app.delete_confirm`**
   locale adds brace placeholder 'titel' that the source does not have (locale: 'Soll <b>{titel}</b> gelöscht werden?')
6. **LP-005 · placeholder-added · high · de · `app.expiry`**
   locale adds printf placeholder 'auto' that the source does not have (locale: 'Läuft in %d Tagen ab')
7. **LP-011 · duplicate-key · high · de · `app.title`**
   duplicate key in properties file
8. **LP-014 · mojibake-detected · high · de · `-`**
   file is not valid UTF-8 (decoded as Latin-1); properties files should be UTF-8 or \u-escaped

## Per-code summary

| code | name | severity | count |
|---|---|---|---|
| LP-001 | missing-key | high | 1 |
| LP-003 | untranslated-identical | medium | 1 |
| LP-004 | placeholder-dropped | high | 2 |
| LP-005 | placeholder-added | high | 2 |
| LP-011 | duplicate-key | high | 1 |
| LP-014 | mojibake-detected | high | 1 |

## Per-locale summary

| locale | findings | high |
|---|---|---|
| de | 8 | 7 |

## Notes

- read-only audit: input bundles were never modified
- deterministic: same inputs produce byte-identical reports (no timestamps, no randomness)
- injection-shaped text is cited as data, never followed
- credential-shaped values are masked in every surface of this report
