# CLDR plural data — curated snapshot

## Provenance

The cardinal plural categories per language follow the Unicode CLDR
plural rules (UTS #35, "Language Plural Rules" —
https://unicode.org/reports/tr35/tr35-numbers.html#Language_Plural_Rules).
The need is documented in practice: CLDR-based category counts
differ wildly across languages — English has two cardinal
categories ("one", "other"), Arabic six, Korean/Japanese one
(see e.g. https://better-i18n.com/en/blog/pluralization-rules-across-languages
and https://easternwest.net/post/the-hidden-localization-mistakes-costing-saas-companies-millions-in-international-revenue),
and CI should fail when a translated ICU `plural` block is missing
a category its language requires (https://www.loqalit.com/blog/placeholder-and-plural-errors).

## The table

Curated snapshot of 39 widely-shipped languages. Lookup is by the
primary subtag of the locale tag (`pt-BR` -> `pt`).

| language | cardinal categories |
|---|---|
| en, de, it, pt, nl, sv, da, no, fi, et, bg, el, fa, hi, bn, ta, ur, sw | one, other |
| fr, es | one, many, other |
| lt | one, few, many, other |
| lv | zero, one, other |
| ru, uk, cs, sk | one, few, many, other |
| pl | one, few, many |
| sl | one, two, few, other |
| hr, sr, ro | one, few, other |
| ar | zero, one, two, few, many, other |
| he | one, two, other |
| tr, th, vi, id, ms, ja, ko, zh | other |

## Semantics

- A locale value's ICU `plural` block must provide a branch for
  every category its language requires (LP-008 otherwise).
- Exact selectors in the source (`=0`, `=1`) must also be provided
  by every locale.
- The source value must cover its own language's categories
  (self-check with `--source-lang`, default `en`).
- Unknown languages: the plural check is skipped and an explicit
  note is written to the report — never a silent pass, never a
  guess.

## Limits

- This is a curated snapshot, not a generated CLDR artifact: it
  pins the categories for these 39 languages and does not track
  CLDR releases. Languages absent from the table are reported as
  "not verified", not assumed to be `other`-only.
- `fr`/`es` include the CLDR `many` category (fractional values
  like 1.5); older tooling that only knows one/other will disagree.
- Ordinals (`selectordinal`) reuse the same category vocabulary;
  ordinal-specific category sets are not modeled separately.
