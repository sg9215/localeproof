"""Gettext .po / .pot loader tests."""

import util
from util import engine

HEADER = (
    'msgid ""\n'
    'msgstr ""\n'
    '"Content-Type: text/plain; charset=UTF-8\\n"\n'
    '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n')


class TestPoLoading(util.LocaleProofCase):

    def load(self, text):
        path = self.write(text, "b.po")
        return engine.load_po_bundle(path, "de")

    def test_simple_entry(self):
        b = self.load(HEADER + 'msgid "Save"\nmsgstr "Speichern"\n')
        self.assertEqual(b.entries["Save"].value, "Speichern")
        self.assertEqual(b.entries["Save"].src_msgid, "Save")

    def test_multiline_msgid_and_msgstr(self):
        b = self.load(HEADER +
                      'msgid "one two "\n"three"\n'
                      'msgstr "eins zwei "\n"drei"\n')
        self.assertEqual(b.entries["one two three"].value,
                         "eins zwei drei")

    def test_plural_entry_with_slots(self):
        b = self.load(HEADER +
                      'msgid "%d file"\n'
                      'msgid_plural "%d files"\n'
                      'msgstr[0] "%d Datei"\n'
                      'msgstr[1] "%d Dateien"\n')
        e = b.entries["%d file"]
        self.assertTrue(e.plural)
        self.assertEqual(e.slots, {0: "%d Datei", 1: "%d Dateien"})
        self.assertEqual(e.src_msgid, "%d file")
        self.assertEqual(e.msgid_plural, "%d files")

    def test_msgctxt_prefixes_key(self):
        b = self.load(HEADER +
                      'msgctxt "menu"\nmsgid "Open"\n'
                      'msgstr "Öffnen"\n')
        self.assertIn("menu\x00Open", b.entries)

    def test_fuzzy_flag_recorded(self):
        b = self.load(HEADER +
                      '#, fuzzy\nmsgid "Disk full"\n'
                      'msgstr "Festplatte voll"\n')
        self.assertTrue(b.entries["Disk full"].fuzzy)

    def test_obsolete_entries_skipped(self):
        b = self.load(HEADER +
                      '#~ msgid "Old string"\n'
                      '#~ msgstr "Alter String"\n'
                      'msgid "New"\nmsgstr "Neu"\n')
        self.assertEqual(set(b.entries), {"", "New"})

    def test_header_parsed_for_plural_forms(self):
        b = self.load(HEADER + 'msgid "x"\nmsgstr "y"\n')
        self.assertEqual(b.meta["nplurals"], 2)
        self.assertIsNotNone(b.meta["plural_expr"])

    def test_missing_plural_forms_header_flagged_medium(self):
        header = ('msgid ""\nmsgstr ""\n'
                  '"Content-Type: text/plain; charset=UTF-8\\n"\n\n')
        b = self.load(header + 'msgid "%d f"\nmsgid_plural "%d fs"\n'
                      'msgstr[0] "a"\nmsgstr[1] "b"\n')
        codes = [f["code"] for f in b.file_findings]
        self.assertIn("LP-010", codes)
        self.assertIn("medium",
                      [f["severity"] for f in b.file_findings
                       if f["code"] == "LP-010"])

    def test_invalid_plural_expression_rejected(self):
        header = ('msgid ""\nmsgstr ""\n'
                  '"Content-Type: text/plain; charset=UTF-8\\n"\n'
                  '"Plural-Forms: nplurals=2; plural=(n != 1) || '
                  '__import__(\'os\');\\n"\n\n')
        b = self.load(header + 'msgid "x"\nmsgstr "y"\n')
        codes = [f["code"] for f in b.file_findings]
        self.assertIn("LP-010", codes)
        self.assertIsNone(b.meta.get("nplurals"))

    def test_implausible_nplurals_rejected(self):
        header = ('msgid ""\nmsgstr ""\n'
                  '"Content-Type: text/plain; charset=UTF-8\\n"\n'
                  '"Plural-Forms: nplurals=9; plural=0;\\n"\n\n')
        b = self.load(header + 'msgid "x"\nmsgstr "y"\n')
        codes = [f["code"] for f in b.file_findings]
        self.assertIn("LP-010", codes)

    def test_declared_non_utf8_charset_flagged(self):
        header = ('msgid ""\nmsgstr ""\n'
                  '"Content-Type: text/plain; charset=ISO-8859-1\\n"\n'
                  '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n')
        b = self.load(header + 'msgid "x"\nmsgstr "y"\n')
        codes = [f["code"] for f in b.file_findings]
        self.assertIn("LP-014", codes)

    def test_unbalanced_quotes_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load(HEADER + 'msgid "Save\nmsgstr "x"\n')

    def test_continuation_without_open_message_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load(HEADER + '"orphan continuation"\n')

    def test_msgstr_without_msgid_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load(HEADER + 'msgstr "lonely"\n')

    def test_unrecognized_line_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            self.load(HEADER + 'garbage line here\n')

    def test_known_escapes_decode(self):
        b = self.load(HEADER +
                      'msgid "line"\nmsgstr "a\\nb\\tb\\\\"c"\n')
        self.assertEqual(b.entries["line"].value, 'a\nb\tb\\"c')

    def test_bad_utf8_unreadable(self):
        path = self.write(b'msgid "x"\nmsgstr "\xff"\n', "b.po")
        with self.assertRaises(engine.UnreadableInput):
            engine.load_po_bundle(path, "de")

    def test_duplicate_msgid_flagged(self):
        b = self.load(HEADER +
                      'msgid "Save"\nmsgstr "a"\n\n'
                      'msgid "Save"\nmsgstr "b"\n')
        codes = [f["code"] for f in b.file_findings]
        self.assertIn("LP-011", codes)

    def test_entry_without_trailing_blank_line_finalized(self):
        b = self.load(HEADER + 'msgid "Save"\nmsgstr "Speichern"')
        self.assertIn("Save", b.entries)


class TestPoTextSides(util.LocaleProofCase):

    def test_pot_source_texts_fall_back_to_msgid(self):
        entry = engine.Entry(
            "%d file", "", plural=True,
            slots={}, src_msgid="%d file", msgid_plural="%d files")
        self.assertEqual(engine._po_texts(entry, "source"),
                         ["%d file", "%d files"])
        self.assertEqual(engine._po_texts(entry, "locale"), [])

    def test_locale_plural_texts_are_filled_slots(self):
        entry = engine.Entry(
            "%d file", None, plural=True, slots={0: "a", 1: ""},
            src_msgid="%d file", msgid_plural="%d files")
        self.assertEqual(engine._po_texts(entry, "locale"), ["a"])


if __name__ == "__main__":
    unittest.main()
