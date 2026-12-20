"""Every finding code, in both directions: fired and not fired."""

import os

import util
from util import engine


class TestKeyFindings(util.LocaleProofCase):

    def test_missing_key_fires_and_clean_control_does_not(self):
        result = self.audit_json({"a": "x", "b": "y"}, {"a": "z"})
        self.assert_code(result, "LP-001")
        clean = self.audit_json({"a": "x"}, {"a": "z"})
        self.assert_code(clean, "LP-001", present=False)
        self.assert_clean(clean)

    def test_orphan_key(self):
        result = self.audit_json({"a": "x"}, {"a": "z", "extra": "q"})
        self.assert_code(result, "LP-002")

    def test_untranslated_identical(self):
        result = self.audit_json({"a": "Task Manager"},
                                 {"a": "Task Manager"})
        self.assert_code(result, "LP-003")
        self.assertEqual(result["verdict"], "GAPS")

    def test_untranslated_suppressed_by_invariant_regex(self):
        result = self.audit_json({"brand_name": "Acme"},
                                 {"brand_name": "Acme"},
                                 invariant="brand_.*")
        self.assert_code(result, "LP-003", present=False)

    def test_translated_same_meaning_not_identical(self):
        result = self.audit_json({"a": "Task Manager"},
                                 {"a": "Aufgabenmanager"})
        self.assert_code(result, "LP-003", present=False)

    def test_empty_translation(self):
        result = self.audit_json({"a": "x"}, {"a": "   "})
        self.assert_code(result, "LP-012")

    def test_nonstring_value_both_directions(self):
        result = self.audit_json({"n": 5, "s": "x"}, {"s": "y"})
        # the source itself is audited
        self.assert_code(result, "LP-013")

    def test_duplicate_key_in_locale(self):
        text = '{"k": "a", "k": "b"}'
        result = self.audit_texts(
            '{"k": "a"}', [("de", text)])
        self.assert_code(result, "LP-011")

    def test_locale_code_invalid(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de_XX", '{"k": "b"}')])
        self.assert_code(result, "LP-021")
        valid = self.audit_texts(
            '{"k": "a"}', [("de-DE", '{"k": "b"}')])
        self.assert_code(valid, "LP-021", present=False)

    def test_valid_lowercase_tag(self):
        result = self.audit_texts(
            '{"k": "a"}', [("pt-br", '{"k": "b"}')])
        self.assert_code(result, "LP-021", present=False)


class TestPlaceholderFindings(util.LocaleProofCase):

    def test_dropped_and_added(self):
        result = self.audit_json(
            {"greet": "Hello, {first} {last}!"},
            {"greet": "Hallo, {first}!"})
        self.assert_code(result, "LP-004")
        added = self.audit_json(
            {"greet": "Hello, {first}!"},
            {"greet": "Hallo, {first} {nachname}!"})
        self.assert_code(added, "LP-005")

    def test_placeholder_conflict_type(self):
        result = self.audit_json(
            {"total": "Total: {amount, number}"},
            {"total": "Gesamt: {amount, date}"})
        self.assert_code(result, "LP-006")

    def test_placeholder_conflict_index_shift(self):
        result = self.audit_json(
            {"k": "{0} vs {1}"}, {"k": "{2} vs {3}"})
        self.assert_code(result, "LP-006")

    def test_matching_placeholders_clean(self):
        result = self.audit_json(
            {"greet": "Hello, {name}! {count} left"},
            {"greet": "Hallo, {name}! Noch {count}"})
        self.assert_code(result, "LP-004", present=False)
        self.assert_code(result, "LP-005", present=False)
        self.assert_code(result, "LP-006", present=False)

    def test_printf_dropped(self):
        result = self.audit_json(
            {"retry": "Retrying in %d seconds"},
            {"retry": "Wiederholung in Sekunden"})
        self.assert_code(result, "LP-004")


class TestMarkupAndPluralFindings(util.LocaleProofCase):

    def test_tag_mismatch(self):
        result = self.audit_json(
            {"confirm": "Delete <b>{project}</b>?"},
            {"confirm": "Lösche <i>{project}</i>?"})
        self.assert_code(result, "LP-007")

    def test_tags_matching_clean(self):
        result = self.audit_json(
            {"confirm": "Delete <b>{project}</b>?"},
            {"confirm": "Lösche <b>{project}</b>?"})
        self.assert_code(result, "LP-007", present=False)

    def test_plural_category_missing_russian(self):
        result = self.audit_json(
            {"items": "{count, plural, one {# item} "
                      "other {# items}}"},
            {"items": "{count, plural, few {# предмета} "
                      "many {# предметов} other {# предметов}}"},
            tag="ru")
        self.assert_code(result, "LP-008")

    def test_plural_category_complete_russian_clean(self):
        result = self.audit_json(
            {"items": "{count, plural, one {# item} "
                      "other {# items}}"},
            {"items": "{count, plural, one {# предмет} "
                      "few {# предмета} many {# предметов} "
                      "other {# предметов}}"},
            tag="ru")
        self.assert_code(result, "LP-008", present=False)
        self.assert_clean(result)

    def test_plural_selector_dropped_from_locale(self):
        result = self.audit_json(
            {"items": "{count, plural, one {# item} "
                      "other {# items}}"},
            {"items": "Alle Artikel"})
        self.assert_code(result, "LP-008")

    def test_unknown_plural_selector_word(self):
        result = self.audit_json(
            {"items": "{count, plural, one {# item} "
                      "other {# items}}"},
            {"items": "{count, plural, one {# Artikel} "
                      "others {# Artikel}}"},
            tag="de")
        self.assert_code(result, "LP-008")

    def test_japanese_single_category_clean(self):
        result = self.audit_json(
            {"items": "{count, plural, one {# item} "
                      "other {# items}}"},
            {"items": "{count, plural, other {#件}}"},
            tag="ja")
        self.assert_code(result, "LP-008", present=False)
        self.assert_clean(result)

    def test_source_missing_own_plural_category(self):
        # source (en) with only "one" - "other" missing for English
        result = self.audit_json(
            {"items": "{count, plural, one {# item}}"},
            {"items": "{count, plural, one {# Artikel} "
                      "other {# Artikel}}"})
        self.assert_code(result, "LP-008")
        fired = self.findings_with(result, "LP-008")
        self.assertEqual(fired[0]["locale"], "source")

    def test_exact_selector_in_source_required_in_locale(self):
        result = self.audit_json(
            {"items": "{count, plural, =0 {none} one {# item} "
                      "other {# items}}"},
            {"items": "{count, plural, one {# Artikel} "
                      "other {# Artikel}}"},
            tag="de")
        self.assert_code(result, "LP-008")


class TestPoFindings(util.LocaleProofCase):

    PO_SOURCE = (
        'msgid ""\n'
        'msgstr ""\n'
        '"Content-Type: text/plain; charset=UTF-8\\n"\n'
        '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
        'msgid "An error occurred."\n'
        'msgstr ""\n\n'
        'msgid "Retrying in %d seconds"\n'
        'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
        'msgstr[0] ""\n'
        'msgstr[1] ""\n\n'
        'msgid "Disk full"\n'
        'msgstr ""\n')

    def po_result(self, locale_text):
        return self.audit_texts(
            self.PO_SOURCE, [("de", locale_text)], ext=".po")

    def test_po_clean_control(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "Ein Fehler ist aufgetreten."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "Wiederholung in %d Sekunden"\n'
            'msgstr[1] "Wiederholung in %d Sekunden (%d Versuche)"\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n')
        result = self.po_result(locale)
        self.assert_clean(result)

    def test_po_empty_translation(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr ""\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "a"\n'
            'msgstr[1] "b"\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-012")

    def test_po_untranslated_identical(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "An error occurred."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "a"\n'
            'msgstr[1] "b"\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-003")

    def test_po_fuzzy_flag(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "Ein Fehler ist aufgetreten."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "a"\n'
            'msgstr[1] "b"\n\n'
            '#, fuzzy\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte voll"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-022")

    def test_po_plural_slot_missing(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "Ein Fehler ist aufgetreten."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "Wiederholung in %d Sekunden"\n'
            'msgstr[1] ""\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-009")

    def test_po_orphan_msgid(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "Ein Fehler ist aufgetreten."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "a"\n'
            'msgstr[1] "b"\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n\n'
            'msgid "Orphan"\n'
            'msgstr "Waise"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-002")

    def test_po_placeholder_dropped(self):
        locale = (
            'msgid ""\n'
            'msgstr ""\n'
            '"Content-Type: text/plain; charset=UTF-8\\n"\n'
            '"Plural-Forms: nplurals=2; plural=(n != 1);\\n"\n\n'
            'msgid "An error occurred."\n'
            'msgstr "Ein Fehler ist aufgetreten."\n\n'
            'msgid "Retrying in %d seconds"\n'
            'msgid_plural "Retrying in %d seconds (%d attempts)"\n'
            'msgstr[0] "Wiederholung"\n'
            'msgstr[1] "Wiederholung"\n\n'
            'msgid "Disk full"\n'
            'msgstr "Festplatte ist voll"\n')
        result = self.po_result(locale)
        self.assert_code(result, "LP-004")


class TestValueHygieneFindings(util.LocaleProofCase):

    def test_mojibake_detected(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Schl\\u00c3\\u00bcssel"}')])
        self.assert_code(result, "LP-014")

    def test_replacement_char_detected(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Bad \\ufffd char"}')])
        self.assert_code(result, "LP-014")

    def test_clean_utf8_no_mojibake(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Schl\\u00fcssel"}')])
        self.assert_code(result, "LP-014", present=False)

    def test_truncation_suspect_open_brace(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Wiederholung in {%"}')])
        self.assert_code(result, "LP-015")

    def test_truncation_suspect_open_tag(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Fehler <b"}')])
        self.assert_code(result, "LP-015")

    def test_complete_value_no_truncation(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "Alles gut {x}"}')])
        self.assert_code(result, "LP-015", present=False)

    def test_length_anomaly_short(self):
        source = {"long": "Need help? Our support team answers "
                          "within one business day."}
        result = self.audit_json(source, {"long": " Hilfe"})
        self.assert_code(result, "LP-016")

    def test_length_anomaly_cjk_relaxed(self):
        source = {"long": "Need help? Our support team answers "
                          "within one business day."}
        # 16 CJK chars is ratio ~0.19: fine under the CJK floor
        result = self.audit_json(
            source, {"long": "サポートが必要ですか。担当が返信します。"},
            tag="ja")
        self.assert_code(result, "LP-016", present=False)

    def test_length_anomaly_long(self):
        source = {"k": "a source string that is long enough to matter "
                       "for this ratio check, ok"}
        result = self.audit_json(
            source, {"k": "x" * 400}, tag="de")
        self.assert_code(result, "LP-016")

    def test_reasonable_length_no_finding(self):
        result = self.audit_json(
            {"k": "a reasonably long enough source string"},
            {"k": "eine ausreichend lange uebersetzung hier"})
        self.assert_code(result, "LP-016", present=False)

    def test_control_character(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "x\\u0001y"}')])
        self.assert_code(result, "LP-020")

    def test_tab_in_value_allowed(self):
        result = self.audit_texts(
            '{"k": "a"}', [("de", '{"k": "a\\tb"}')])
        self.assert_code(result, "LP-020", present=False)


class TestVerdicts(util.LocaleProofCase):

    def test_clean_exit_zero(self):
        result = self.audit_json({"a": "x"}, {"a": "y"})
        self.assertEqual(result["verdict"], "CLEAN")
        self.assertEqual(result["exit_code"], 0)

    def test_gaps_for_medium_low_only(self):
        result = self.audit_json(
            {"a": "x", "b": "y"}, {"a": "x", "b": "z"})
        # LP-003 identical is medium -> GAPS
        self.assertEqual(result["verdict"], "GAPS")
        self.assertEqual(result["exit_code"], 1)

    def test_broken_for_any_high(self):
        result = self.audit_json({"a": "x"}, {"b": "y"})
        self.assertEqual(result["verdict"], "BROKEN")
        self.assertEqual(result["exit_code"], 1)

    def test_refuse_for_unreadable(self):
        src = self.write('{"k": "v"}', "s.json")
        missing = os.path.join(self.tmp, "nope.json")
        result = engine.audit_paths(src, [("de", missing)])
        self.assertEqual(result["verdict"], "REFUSE")
        self.assertEqual(result["exit_code"], 2)
        self.assert_code(result, "LP-024")

    def test_refuse_for_budget(self):
        deep = '{"x": 1}'
        for _i in range(500):
            deep = '{"n": %s}' % deep
        src = self.write(deep, "bomb.json")
        result = engine.audit_paths(src, [("de", src)])
        self.assertEqual(result["verdict"], "REFUSE")
        self.assertEqual(result["exit_code"], 2)
        self.assert_code(result, "LP-023")

    def test_multiple_locales_all_audited(self):
        result = self.audit_pair(
            {"a": "x"},
            [("de", {"a": "y"}), ("ru", {"a": "z"}), ("ja", {"a": "q"})])
        self.assert_clean(result)
        self.assertEqual(len(result["json"]["locales"]), 3)


if __name__ == "__main__":
    unittest.main()
