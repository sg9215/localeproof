# Contributing

Thanks for considering a contribution. This project is deliberately
small: one file of engine, one of comparison discipline, and a hard
security contract.

## Ground rules

1. **Zero dependencies.** Stdlib only, Python >= 3.10. Any PR adding
   an import outside the whitelisted set will be declined unless the
   whitelist and its pinning test are updated with a very good reason.
2. **Determinism is a contract.** Same input, byte-identical
   reports. No timestamps, no randomness, no absolute paths in
   report content.
3. **Read-only is a contract.** The audit never writes an input; the
   refusal of report paths that alias inputs must keep working.
4. **Fail closed.** New detection code must define its budget and its
   unreadable path before its happy path.
5. **Both directions.** Every finding code needs a test that fires
   it and a clean control that does not.

## Checklist for changes

- [ ] `python3 -m unittest discover` green inside `tests/`
- [ ] `bash examples/make-examples.sh` leaves
      `git diff --exit-code examples/reports` clean (or the committed
      reports were deliberately regenerated)
- [ ] New finding codes update `references/finding-codes.md`, the
      `codes` command, and the taxonomy pin in CI
- [ ] No new imports beyond argparse, collections, json, os, re,
      sys, tempfile
- [ ] SECURITY.md and references/threat-model.md updated if the
      security posture changed

## Adding a format or a language

- A new bundle format needs: a loader with budgets and an
  unreadable path, parse tests, a comparison fixture, a showcase
  example, and documentation in `references/bundle-formats.md`.
- A new CLDR entry needs the category list from the CLDR spec
  (cite the rules section) and one plural-coverage test in both
  directions.
