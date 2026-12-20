# localeproof audit report

- engine: localeproof/1.0.0
- source: examples/fixtures/app.json (json, 13 keys, language en)
- locales: de, ru, ja, ar
- findings: 19 (high 12, medium 6, low 1)

## Verdict

**BROKEN** - 19 finding(s): 12 high, 6 medium, 1 low

## Findings

1. **LP-001 · missing-key · high · de · `nav.filters`**
   source value: 'Filters'
2. **LP-001 · missing-key · high · de · `support.blurb`**
   source value: 'Need help? Our support team answers within one business day, Monday thro...(+11 chars)'
3. **LP-002 · orphan-key · low · de · `nav_beta`**
   orphan key not present in the source bundle (value: 'Beta')
4. **LP-003 · untranslated-identical · medium · de · `nav.logout`**
   locale value is byte-identical to the source; untranslated (suppress per key with --invariant)
5. **LP-004 · placeholder-dropped · high · ar · `billing.trial_end`**
   source has brace placeholder 'days'; missing from the locale value (source: 'Your trial ends in {days} days')
6. **LP-004 · placeholder-dropped · high · de · `billing.confirm`**
   source has brace placeholder 'project'; missing from the locale value (source: 'Are you sure you want to delete <b>{project}</b>?')
7. **LP-005 · placeholder-added · high · ar · `billing.trial_end`**
   locale adds printf placeholder 'auto' that the source does not have (locale: 'تنتهي فترتك التجريبية خلال %d يومًا')
8. **LP-005 · placeholder-added · high · de · `billing.confirm`**
   locale adds brace placeholder 'projekt' that the source does not have (locale: 'Möchten Sie <b>{projekt}</b> wirklich löschen?')
9. **LP-006 · placeholder-conflict · high · ar · `price_label`**
   argument 'amount' changed type: number -> date (source: 'Total: {amount, number}' / locale: 'الإجمالي: {amount, date}')
10. **LP-007 · markup-tag-mismatch · high · ru · `billing.confirm`**
   markup tags differ: tags source=[b,b] locale=[i,i]
11. **LP-008 · plural-category-missing · high · ru · `items_count`**
   ru requires plural categories {few,many,one,other}; the value provides {few,many,other}
12. **LP-012 · empty-translation · medium · ar · `nav.dashboard`**
   empty or blank translation (source: 'Dashboard')
13. **LP-013 · nonstring-value · medium · ar · `nav.dashboard`**
   value is int (5), expected a string
14. **LP-014 · mojibake-detected · high · de · `api_hint`**
   double-encoded UTF-8 / replacement characters present (U+00C3 U+00BC)
15. **LP-015 · truncation-suspect · medium · ru · `error_generic`**
   value looks truncated (ends with '%')
16. **LP-017 · bidi-control · high · ru · `nav.logout`**
   bidi override controls present (Trojan-Source family, CVE-2021-42574): U+202D, U+202C; value: 'Вы<U+202D>йти<U+202C> из аккаунта'; rendered visibly and cited as data
17. **LP-018 · injection-content · medium · ru · `nav.filters`**
   injection-shaped text present (3 pattern(s)); cited as data, never followed
18. **LP-019 · credential-shaped · high · ru · `support.blurb`**
   credential-shaped value (api-key); masked in every surface of this report; value: 'Наша служба поддержки отвечает в течение одного рабочего дня, с понедель...(+46 chars)'
19. **LP-020 · control-character · medium · ar · `invite_sent`**
   control characters present: U+0001

## Per-code summary

| code | name | severity | count |
|---|---|---|---|
| LP-001 | missing-key | high | 2 |
| LP-002 | orphan-key | low | 1 |
| LP-003 | untranslated-identical | medium | 1 |
| LP-004 | placeholder-dropped | high | 2 |
| LP-005 | placeholder-added | high | 2 |
| LP-006 | placeholder-conflict | high | 1 |
| LP-007 | markup-tag-mismatch | high | 1 |
| LP-008 | plural-category-missing | high | 1 |
| LP-012 | empty-translation | medium | 1 |
| LP-013 | nonstring-value | medium | 1 |
| LP-014 | mojibake-detected | high | 1 |
| LP-015 | truncation-suspect | medium | 1 |
| LP-017 | bidi-control | high | 1 |
| LP-018 | injection-content | medium | 1 |
| LP-019 | credential-shaped | high | 1 |
| LP-020 | control-character | medium | 1 |

## Per-locale summary

| locale | findings | high |
|---|---|---|
| ar | 6 | 3 |
| de | 7 | 5 |
| ru | 6 | 4 |

## Notes

- read-only audit: input bundles were never modified
- deterministic: same inputs produce byte-identical reports (no timestamps, no randomness)
- injection-shaped text is cited as data, never followed
- credential-shaped values are masked in every surface of this report
