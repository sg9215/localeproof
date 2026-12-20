# Security Policy

## Supported versions

Only the latest release line is supported.

## Reporting a vulnerability

Report privately to the maintainer contact in the repository owner
profile. Please include a minimal reproducer. Do **not** open a
public issue for a suspected vulnerability.

## Design posture (summary)

- The engine is read-only on inputs; outputs are new paths, written
  atomically, and output paths that alias inputs are refused (exit 3).
- No network, no child processes, no eval/exec on any input; the
  gettext plural expression is evaluated by a hand-written bounded
  interpreter with a token whitelist and a step budget, never
  `eval`. The import set is whitelisted and pinned by tests.
- Translation values are untrusted data: instruction-shaped text is
  flagged (LP-018) and provably inert (test-pinned); credential-
  shaped values are masked in every surface (LP-019), before
  windowing; bidi override controls render visibly as `<U+202D>`
  and are cited as data (LP-017).
- Inputs are bounded and fail closed (LP-023); unreadable bundles
  REFUSE (LP-024) rather than producing a partial pass.
- Deterministic reports: no timestamps, no randomness; CI
  byte-replays committed examples.

Details and honest limitations live in `references/threat-model.md`.
