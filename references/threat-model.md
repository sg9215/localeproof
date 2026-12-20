# localeproof threat model

localeproof is an offline auditor that reads untrusted translation
files and emits reports. The attacker model: a malicious or
compromised translation file (vendor-supplied, community-contributed,
LLM-generated, or from a hostile supply chain) trying to crash,
hang, exhaust, deceive, or exfiltrate through the audit itself. <!-- foundry:ignore -->

## Controls

| threat | control | evidence |
|---|---|---|
| prompt injection via translation values | values are DATA; instruction-shaped text is flagged (LP-018) and provably inert: a test pins that an injected value changes nothing except its own flag | `test_security.TestInjectionInertness` |
| credential exfiltration into reports | credential-shaped values are masked before windowing, in every surface (md, json, evidence) | `TestMasking` | <!-- foundry:ignore -->
| Trojan-Source bidi controls | strong controls (U+202A-202E, U+2066-2069) fire LP-017 high and are rendered visibly as `<U+202D>`; they never appear raw in reports | `TestBidiTrojan` |
| code execution via Plural-Forms | safe bounded interpreter; tokenizer rejects every non-C-subset token; step budget; never `eval` | `test_plurals.TestPluralExpr.test_unsafe_token_rejected` |
| resource exhaustion (bombs) | hard budgets on bytes, keys, values, depth, lines, eval steps; all fail closed to REFUSE | `TestBudgetsFailClosed`, `test_parse_json` bombs |
| input tampering | read-only audit: inputs never written (hash-proven); report paths aliasing inputs refused | `TestReadOnlyAndAtomicity` |
| path traversal via keys | keys are strings compared as data; no filesystem operation ever uses them | `TestPathSafety` |
| false success | verdicts are computed from the finding list only; a bundle that could not be read is LP-024 REFUSE, never a pass | `TestVerdicts` |
| nondeterministic evidence (TOCTOU-ish report disputes) | byte-identical reports; CI replays the committed examples | determinism tests + CI replay job |

## Honest limitations (this is pattern-based detection, not proof)

- Injection, credential, mojibake, tag and placeholder grammars are
  **pattern-based**; a creative payload outside the patterns is not
  caught. LP-018 is a tripwire, not a firewall.
- "API key" as legitimate UI copy is deliberately NOT an injection
  pattern (false-positive control); only manipulation verbs are.
- The CLDR table is a curated snapshot of 39 common languages
  (see references/plural-data.md); other languages skip the plural
  check with an explicit report note - never silently.
- Length-ratio (LP-016) is heuristic: thresholds 0.25 (0.12 CJK)
  and 4.0 over sources >= 40 chars; idiomatic short translations
  can fire it.
- Placeholder extraction approximates ICU MessageFormat: an
  unbalanced `{{` inside a selector block, or ICU quoting with
  `'{'`, is not specially modeled (truncation may catch the tail).
- .po continuation-of-continuation edge cases beyond the common
  gettext tooling output are not fully modeled.
- Chrome `_locales` detection requires every top-level value to be
  a dict with a `message` key; mixed-shape bundles are treated as
  plain nested JSON.
- The engine audits; it does not repair. There is no
  machine-translation step, no write-back, no network - by design.

## Security policy

Report vulnerabilities via the repository's SECURITY.md contact,
not via public issues.
