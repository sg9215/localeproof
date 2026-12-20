"""One regression test per defect found while building the engine."""

import util
from util import engine


class TestRegressions(util.LocaleProofCase):

    def test_percent_before_word_no_false_positive(self):
        # "50% off" once produced a printf token because the flag
        # class accepted a bare space
        tokens, _sel = engine.scan_placeholders("50% off now")
        self.assertEqual(tokens, [])
        tokens2, _s = engine.scan_placeholders("Скидка 25% сегодня")
        self.assertEqual(tokens2, [])

    def test_count_difference_emits_no_type_conflict(self):
        # %d %d %d vs %d once ALSO emitted a bogus type conflict on
        # the shared 'auto' key
        dropped, added, conflicts = engine.compare_placeholders(
            engine.scan_placeholders("%d %d %d")[0],
            engine.scan_placeholders("%d")[0])
        self.assertEqual(len(dropped), 2)
        self.assertEqual(conflicts, [])

    def test_po_plural_source_texts_use_msgid_and_plural(self):
        # a source .pot plural entry must expose msgid and
        # msgid_plural as its source texts (msgstr slots are empty)
        header = ('msgid ""\n'
                  'msgstr ""\n'
                  '"Content-Type: text/plain; charset=UTF-8\\n"\n'
                  '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n')
        src = self.write(header +
                        'msgid "%d file"\n'
                        'msgid_plural "%d files"\n'
                        'msgstr[0] ""\n'
                        'msgstr[1] ""\n', "s.pot")
        loc = self.write(header +
                        'msgid "%d file"\n'
                        'msgid_plural "%d files"\n'
                        'msgstr[0] "%d Datei"\n'
                        'msgstr[1] "%d Dateien"\n', "l.po")
        result = engine.audit_paths(src, [("de", loc)])
        self.assert_clean(result)

    def test_orphan_po_entries_get_hygiene_and_fuzzy(self):
        # orphan msgids once skipped hygiene entirely
        header = ('msgid ""\n'
                  'msgstr ""\n'
                  '"Content-Type: text/plain; charset=UTF-8\\n"\n'
                  '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n')
        src = self.write(header + 'msgid "x"\nmsgstr ""\n', "s.pot")
        loc = self.write(
            header +
            'msgid "x"\nmsgstr "y"\n\n'
            '#, fuzzy\n'
            'msgid "Orphan"\nmsgstr "Waise"\n', "l.po")
        result = engine.audit_paths(src, [("de", loc)])
        self.assert_code(result, "LP-002")
        self.assert_code(result, "LP-022")

    def test_dangling_backslash_in_properties_is_unreadable(self):
        # a value ending in a single backslash must fail closed, not
        # silently lose the backslash
        path = self.write("k = value\\", "b.properties")
        with self.assertRaises(engine.UnreadableInput):
            engine.load_properties_bundle(path, "de")

    def test_properties_continuation_keeps_separator_format(self):
        # continuation lines must not swallow the next key
        path = self.write("long = one \\\n  two\nnext = ok\n",
                          "b.properties")
        bundle = engine.load_properties_bundle(path, "de")
        self.assertIn("next", bundle.entries)


if __name__ == "__main__":
    unittest.main()
