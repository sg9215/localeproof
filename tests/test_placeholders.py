"""Placeholder tokenizer and comparison tests."""

import util
from util import engine

scan = engine.scan_placeholders
compare = engine.compare_placeholders


def toks(value):
    return scan(value)[0]


class TestExtraction(util.LocaleProofCase):

    def test_brace_named_and_indexed(self):
        t = toks("{name} is {0} of {1}")
        self.assertEqual(sorted((x["family"], x["key"]) for x in t),
                         [("brace", "0"), ("brace", "1"),
                          ("brace", "name")])

    def test_icu_typed_argument_records_type(self):
        t = toks("Total: {amount, number}")
        self.assertEqual(t[0]["type"], "number")

    def test_icu_selector_block_yields_name_and_categories(self):
        tokens, selectors = scan("{count, plural, one {# item} "
                                 "other {# items}}")
        self.assertEqual((tokens[0]["family"], tokens[0]["key"]),
                         ("brace", "count"))
        self.assertEqual(selectors[0]["categories"], ["one", "other"])
        # the inner # and branch braces are NOT placeholders
        self.assertEqual(len(tokens), 1)

    def test_icu_exact_selectors_extracted(self):
        _tokens, selectors = scan(
            "{n, plural, =0 {none} one {# thing} other {# things}}")
        self.assertEqual(selectors[0]["categories"],
                         ["=0", "one", "other"])

    def test_icu_select_and_selectordinal_kinds(self):
        _t, sel = scan("{g, select, male {he} female {she}}")
        self.assertEqual(sel[0]["kind"], "select")
        _t, sel2 = scan("{n, selectordinal, one {#st} "
                        "other {#th}}")
        self.assertEqual(sel2[0]["kind"], "selectordinal")

    def test_nested_selector_inner_not_dropped(self):
        tokens, selectors = scan(
            "{count, plural, other {{count, number} items}}")
        self.assertEqual(len(tokens), 1)
        self.assertEqual(selectors[0]["categories"], ["other"])

    def test_double_brace_family(self):
        t = toks("Hello {{name}} and {{nick}}")
        self.assertEqual(sorted(x["key"] for x in t), ["name", "nick"])
        self.assertEqual({x["family"] for x in t}, {"brace2"})

    def test_printf_unnamed_positional_named(self):
        t = toks("%s %2$d %(name)s %.2f %5d")
        keys = sorted((x["family"], x["key"], x["type"]) for x in t)
        self.assertIn(("printf", "2", "d"), keys)
        self.assertIn(("printf", "auto", "s"), keys)
        self.assertIn(("printf", "auto", "f"), keys)
        self.assertIn(("printf", "name", "s"), keys)
        self.assertIn(("printf", "auto", "d"), keys)

    def test_escaped_percent_is_not_a_placeholder(self):
        self.assertEqual(toks("100%% done"), [])
        self.assertEqual(toks("100%% of it"), [])

    def test_percent_before_word_not_false_positive(self):
        # "50% off" must not produce a printf token
        self.assertEqual(toks("50% off now"), [])
        self.assertEqual(toks("Discount: 25% скидка"), [])

    def test_dollar_family(self):
        t = toks("Hello $USER$, bye $1$")
        self.assertEqual(sorted(x["key"] for x in t), ["1", "USER"])
        self.assertEqual({x["family"] for x in t}, {"dollar"})

    def test_type_normalization_i_to_d(self):
        t = toks("%i items")
        self.assertEqual(t[0]["type"], "d")

    def test_unterminated_brace_is_not_a_token(self):
        # truncation is the truncation detector's job, not the
        # placeholder tokenizer's
        self.assertEqual(toks("Oops {"), [])


class TestComparison(util.LocaleProofCase):

    def compare(self, source, locale):
        return compare(toks(source), toks(locale))

    def test_identical_sets_are_clean(self):
        self.assertEqual(self.compare("{a} {b}", "{b} {a}"),
                         ([], [], []))

    def test_printf_order_swap_is_clean(self):
        self.assertEqual(self.compare("%s %d", "%d %s"), ([], [], []))

    def test_dropped_and_added(self):
        dropped, added, conflicts = self.compare(
            "Hello {name}, {count} items", "Hallo {name}")
        self.assertEqual(len(dropped), 1)
        self.assertEqual(len(added), 0)
        self.assertEqual(conflicts, [])

    def test_added(self):
        dropped, added, _c = self.compare("{a}", "{a} {b}")
        self.assertEqual(added, ["brace placeholder 'b'"])

    def test_type_conflict_same_count(self):
        dropped, added, conflicts = self.compare(
            "{amount, number}", "{amount, date}")
        self.assertEqual((dropped, added), ([], []))
        self.assertEqual(len(conflicts), 1)
        self.assertIn("changed type", conflicts[0])

    def test_printf_type_conflict_named(self):
        _d, _a, conflicts = self.compare(
            "%(count)d items", "%(count)s items")
        self.assertEqual(len(conflicts), 1)

    def test_count_difference_no_type_noise(self):
        # regression: differing counts must not ALSO emit a type
        # conflict on the shared 'auto' key
        dropped, added, conflicts = self.compare("%d %d %d", "%d")
        self.assertEqual(len(dropped), 2)
        self.assertEqual(conflicts, [])

    def test_family_change_is_a_conflict(self):
        dropped, added, conflicts = self.compare(
            "{name}", "{{name}}")
        self.assertEqual((dropped, added), ([], []))
        self.assertEqual(len(conflicts), 1)
        self.assertIn("family changed", conflicts[0])

    def test_brace_to_printf_family_change(self):
        dropped, added, conflicts = self.compare(
            "{days} left", "%d Tage")
        # 'days' vs 'auto' - different keys, no merge: both directions
        self.assertEqual(len(dropped), 1)
        self.assertEqual(len(added), 1)

    def test_index_set_shift_is_one_conflict(self):
        dropped, added, conflicts = self.compare(
            "{0} {1}", "{2} {3}")
        self.assertEqual((dropped, added), ([], []))
        self.assertEqual(conflicts,
                         ["index set changed: {0,1} -> {2,3}"])

    def test_brace_named_renamed_is_dropped_and_added(self):
        dropped, added, _c = self.compare("{title}", "{titel}")
        self.assertEqual(len(dropped), 1)
        self.assertEqual(len(added), 1)

    def test_dollar_placeholders_compared(self):
        dropped, _added, _c = self.compare(
            "Hello $USER$", "Hallo $BENUTZER$")
        self.assertEqual(len(dropped), 1)


class TestTags(util.LocaleProofCase):

    def test_extract_normalized_tag_names(self):
        self.assertEqual(engine.extract_tags(
            "Delete <b>it</b>? <a href=\"x\">link</a>"),
            ["b", "b", "a", "a"])

    def test_same_tags_different_case_ok(self):
        self.assertIsNone(engine.compare_tags(
            "<B>bold</B>", "<b>bold</b>"))

    def test_tag_swap_detected(self):
        self.assertIsNotNone(engine.compare_tags(
            "<b>{x}</b>", "<i>{x}</i>"))

    def test_missing_closing_tag_detected(self):
        self.assertIsNotNone(engine.compare_tags(
            "<b>bold</b>", "<b>bold"))

    def test_plain_text_no_tags(self):
        self.assertEqual(engine.extract_tags("5 < 6 and 7 > 3"), [])


if __name__ == "__main__":
    unittest.main()
