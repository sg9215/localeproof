# localeproof audit report

- engine: localeproof/1.0.0
- source: examples/fixtures/app.json (json, 13 keys, language en)
- locales: ja
- findings: 0 (high 0, medium 0, low 0)

## Verdict

**CLEAN** - 0 finding(s): 0 high, 0 medium, 0 low

## Notes

- read-only audit: input bundles were never modified
- deterministic: same inputs produce byte-identical reports (no timestamps, no randomness)
- injection-shaped text is cited as data, never followed
- credential-shaped values are masked in every surface of this report
