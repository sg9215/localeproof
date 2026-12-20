#!/usr/bin/env bash
# Regenerate every committed example report from the committed
# fixtures. Run from the repository root. Byte-identical on every
# replay: the engine writes no timestamps and no randomness.
set -euo pipefail
cd "$(dirname "$0")/.."

# 1. The JSON showcase: one source, four locales, seeded defects.
#    Exit code is 1 (findings); the report lands in examples/reports.
python3 localeproof.py audit examples/fixtures/app.json \
  --locale de=examples/fixtures/app.de.json \
  --locale ru=examples/fixtures/app.ru.json \
  --locale ja=examples/fixtures/app.ja.json \
  --locale ar=examples/fixtures/app.ar.json \
  --md examples/reports/showcase-json.report.md \
  --json examples/reports/showcase-json.report.json > /dev/null || test $? -eq 1

# 2. The clean control: the source audited against ja alone must be
#    CLEAN with exit code 0.
python3 localeproof.py audit examples/fixtures/app.json \
  --locale ja=examples/fixtures/app.ja.json \
  --md examples/reports/clean-jp.report.md \
  --json examples/reports/clean-jp.report.json > /dev/null

# 3. The gettext showcase: plural slots, fuzzy, untranslated, empty.
python3 localeproof.py audit examples/fixtures/errors.pot \
  --locale de=examples/fixtures/errors.de.po \
  --md examples/reports/showcase-po.report.md \
  --json examples/reports/showcase-po.report.json > /dev/null || test $? -eq 1

# 4. The properties showcase: duplicate keys, a Latin-1 file, printf
#    family changes, a renamed placeholder.
python3 localeproof.py audit examples/fixtures/app.properties \
  --locale de=examples/fixtures/app_de.properties \
  --md examples/reports/showcase-properties.report.md \
  --json examples/reports/showcase-properties.report.json > /dev/null || test $? -eq 1

echo "regenerated: showcase-json, clean-jp, showcase-po, showcase-properties"
