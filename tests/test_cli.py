"""CLI contract: subcommands, exit codes 0/1/2/3, reports, codes list."""

import json
import os

import util
from util import engine


class TestCliContract(util.LocaleProofCase):

    def build_pair(self, source, locale, tag="de"):
        src = self.write(json.dumps(source, ensure_ascii=False), "s.json")
        loc = self.write(json.dumps(locale, ensure_ascii=False),
                         "l-%s.json" % tag)
        return src, loc

    def test_version(self):
        code, out, _err = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("localeproof", out)

    def test_codes_lists_24_codes(self):
        code, out, _err = self.cli("codes")
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 24)
        self.assertIn("LP-001 missing-key high", out)
        self.assertIn("LP-024 unreadable-input high", out)

    def test_clean_audit_exit_zero(self):
        src, loc = self.build_pair({"k": "a"}, {"k": "b"})
        code, out, _err = self.cli("audit", src, "--locale", "de=" + loc)
        self.assertEqual(code, 0)
        self.assertIn("**CLEAN**", out)

    def test_findings_exit_one(self):
        src, loc = self.build_pair({"k": "a"}, {"other": "b"})
        code, out, _err = self.cli("audit", src, "--locale", "de=" + loc)
        self.assertEqual(code, 1)
        self.assertIn("**BROKEN**", out)

    def test_refuse_exit_two(self):
        src, loc = self.build_pair({"k": "a"}, {"k": "b"})
        missing = os.path.join(self.tmp, "nope.json")
        code, out, _err = self.cli("audit", src, "--locale",
                                   "de=" + missing)
        self.assertEqual(code, 2)
        self.assertIn("**REFUSE**", out)

    def test_usage_error_exit_three(self):
        src, loc = self.build_pair({"k": "a"}, {"k": "b"})
        code, _out, err = self.cli("audit", src)
        self.assertEqual(code, 3)
        self.assertTrue(err)

    def test_bad_locale_spec_exit_three(self):
        src, loc = self.build_pair({"k": "a"}, {"k": "b"})
        code, _out, _err = self.cli("audit", src, "--locale", "de")
        self.assertEqual(code, 3)

    def test_no_subcommand_exit_three(self):
        code, _out, _err = self.cli()
        self.assertEqual(code, 3)

    def test_unknown_subcommand_exit_three(self):
        code, _out, _err = self.cli("explode")
        self.assertEqual(code, 3)

    def test_format_mismatch_exit_three(self):
        src = self.write('{"k": "v"}', "s.json")
        loc = self.write("k = v\n", "l.properties")
        code, _out, err = self.cli("audit", src, "--locale",
                                   "de=" + loc)
        self.assertEqual(code, 3)
        self.assertIn("format family", err)

    def test_unsupported_source_extension_exit_three(self):
        src = self.write("hello", "s.txt")
        loc = self.write("hello", "l.txt")
        code, _out, _err = self.cli("audit", src, "--locale",
                                    "de=" + loc)
        self.assertEqual(code, 3)

    def test_duplicate_locale_tag_exit_three(self):
        src, loc = self.build_pair({"k": "a"}, {"k": "b"})
        code, _out, err = self.cli("audit", src, "--locale",
                                   "de=" + loc, "--locale", "de=" + loc)
        self.assertEqual(code, 3)
        self.assertIn("duplicate locale tag", err)

    def test_md_and_json_reports_written(self):
        src, loc = self.build_pair({"k": "a"}, {"other": "b"})
        md = os.path.join(self.tmp, "r.md")
        jsn = os.path.join(self.tmp, "r.json")
        code, _out, _err = self.cli("audit", src, "--locale",
                                   "de=" + loc, "--md", md,
                                   "--json", jsn)
        self.assertEqual(code, 1)
        with open(md, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("# localeproof audit report", text)
        with open(jsn, encoding="utf-8") as fh:
            payload = json.load(fh)
        self.assertEqual(payload["verdict"], "BROKEN")
        self.assertEqual(payload["exit_code"], 1)
        self.assertTrue(payload["findings"])

    def test_report_json_round_trips_and_is_sorted(self):
        src, loc = self.build_pair({"k": "a"}, {"other": "b"})
        jsn = os.path.join(self.tmp, "r.json")
        self.cli("audit", src, "--locale", "de=" + loc, "--json", jsn)
        with open(jsn, encoding="utf-8") as fh:
            raw = fh.read()
        payload = json.loads(raw)
        self.assertEqual(json.dumps(payload, indent=2, sort_keys=True,
                                    ensure_ascii=False) + "\n", raw)

    def test_multiple_locales_on_cli(self):
        src = self.write('{"k": "a"}', "s.json")
        de = self.write('{"k": "b"}', "l1.json")
        ru = self.write('{"k": "c"}', "l2.json")
        code, out, _err = self.cli("audit", src, "--locale", "de=" + de,
                                   "--locale", "ru=" + ru)
        self.assertEqual(code, 0)
        self.assertIn("de, ru", out)

    def test_stdout_is_the_markdown_report(self):
        src, loc = self.build_pair({"k": "a"}, {"other": "b"})
        code, out, _err = self.cli("audit", src, "--locale", "de=" + loc)
        self.assertTrue(out.startswith("# localeproof audit report"))
        self.assertIn("## Per-code summary", out)
        self.assertIn("## Per-locale summary", out)
        self.assertIn("## Notes", out)

    def test_stdout_not_polluted_by_reports(self):
        # writing files must not corrupt stdout content
        src, loc = self.build_pair({"k": "a"}, {"other": "b"})
        md = os.path.join(self.tmp, "r.md")
        _code, out, _err = self.cli("audit", src, "--locale",
                                    "de=" + loc, "--md", md)
        with open(md, encoding="utf-8") as fh:
            self.assertEqual(out, fh.read())

    def test_invariant_option_accepted(self):
        src, loc = self.build_pair({"brand": "Acme"}, {"brand": "Acme"})
        code, out, _err = self.cli("audit", src, "--locale",
                                   "de=" + loc, "--invariant", "brand")
        self.assertEqual(code, 0)
        self.assertIn("**CLEAN**", out)

    def test_source_lang_option(self):
        src, loc = self.build_pair({"items": "{count, plural, "
                                             "one {# item}}"},
                                   {"items": "{count, plural, "
                                             "one {# предмет}"})
        code, _out, _err = self.cli("audit", src, "--locale", "ru=" + loc,
                                    "--source-lang", "en")
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
