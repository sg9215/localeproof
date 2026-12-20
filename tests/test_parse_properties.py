"""Java .properties loader tests: logical lines, escapes, continuations."""

import util
from util import engine


class TestPropertiesLoading(util.LocaleProofCase):

    def load(self, text):
        path = self.write(text, "b.properties")
        return engine.load_properties_bundle(path, "de")

    def test_equals_colon_and_space_separators(self):
        bundle = self.load(
            "a = one\nb : two\nc   three\n")
        self.assertEqual(bundle.entries["a"].value, "one")
        self.assertEqual(bundle.entries["b"].value, "two")
        self.assertEqual(bundle.entries["c"].value, "three")

    def test_whitespace_around_key_and_value_trimmed(self):
        bundle = self.load("   key   =   value with spaces   \n")
        # Java skips leading key ws, one separator, and the first
        # whitespace after it; the value keeps internal spacing
        self.assertEqual(bundle.entries["key"].value.strip(),
                         "value with spaces")

    def test_escapes_decode(self):
        bundle = self.load(
            "tab=a\\tb\nnl=a\\nb\nquote=a\\=b\ncolon=a\\:b\n"
            "uni=caf\\u00e9\n")
        self.assertEqual(bundle.entries["tab"].value, "a\tb")
        self.assertEqual(bundle.entries["nl"].value, "a\nb")
        self.assertEqual(bundle.entries["quote"].value, "a=b")
        self.assertEqual(bundle.entries["colon"].value, "a:b")
        self.assertEqual(bundle.entries["uni"].value, "café")

    def test_escaped_key_separators_stay_in_key(self):
        bundle = self.load("a\\=b = value\n")
        self.assertIn("a=b", bundle.entries)
        self.assertEqual(bundle.entries["a=b"].value, "value")

    def test_line_continuation(self):
        bundle = self.load("long = one two \\\n  three\nnext = ok\n")
        self.assertEqual(bundle.entries["long"].value,
                         "one two three")
        self.assertIn("next", bundle.entries)

    def test_double_backslash_does_not_continue(self):
        bundle = self.load("key = a\\\\\nnext = b\n")
        self.assertIn("key", bundle.entries)

    def test_comments_skipped(self):
        bundle = self.load("# comment\n! bang\nkey = value\n")
        self.assertEqual(set(bundle.entries), {"key"})

    def test_duplicate_key_detected(self):
        bundle = self.load("k = one\nk = two\n")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-011", codes)
        self.assertEqual(bundle.entries["k"].value, "two")

    def test_latin1_fallback_flagged_as_mojibake(self):
        path = self.write("k = Schl\xfcssel\n".encode("latin-1"),
                          "b.properties")
        bundle = engine.load_properties_bundle(path, "de")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-014", codes)
        self.assertEqual(bundle.entries["k"].value, "Schlüssel")

    def test_utf8_properties_no_encoding_finding(self):
        bundle = self.load("k = Schlüssel\n")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertNotIn("LP-014", codes)

    def test_unterminated_unicode_escape_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load("k = caf\\u00\n")

    def test_dangling_backslash_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load("k = value\\")

    def test_unicode_escape_uppercase_hex(self):
        bundle = self.load("k = \\u00C9\n")
        self.assertEqual(bundle.entries["k"].value, "É")

    def test_empty_value_allowed(self):
        bundle = self.load("k =\n")
        self.assertIn("k", bundle.entries)
        self.assertEqual(bundle.entries["k"].value, "")

    def test_placeholder_preserved_through_escapes(self):
        bundle = self.load("k = Hallo, {name}! {count} Artikel\n")
        toks, _sel = engine.scan_placeholders(
            bundle.entries["k"].value)
        self.assertEqual(sorted(t["key"] for t in toks),
                         ["count", "name"])


if __name__ == "__main__":
    unittest.main()
