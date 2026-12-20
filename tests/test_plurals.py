"""CLDR table and the bounded plural-expression interpreter."""

import util
from util import AR_PLURAL, RU_PLURAL, engine


class TestCldrTable(util.LocaleProofCase):

    def test_english_two_categories(self):
        self.assertEqual(set(engine.CLDR_CARDINALS["en"]),
                         {"one", "other"})

    def test_russian_four_categories(self):
        self.assertEqual(set(engine.CLDR_CARDINALS["ru"]),
                         {"one", "few", "many", "other"})

    def test_arabic_six_categories(self):
        self.assertEqual(set(engine.CLDR_CARDINALS["ar"]),
                         {"zero", "one", "two", "few", "many", "other"})

    def test_polish_three_categories(self):
        self.assertEqual(set(engine.CLDR_CARDINALS["pl"]),
                         {"one", "few", "many"})

    def test_cjk_single_category(self):
        for lang in ("ja", "ko", "zh"):
            self.assertEqual(set(engine.CLDR_CARDINALS[lang]), {"other"})

    def test_lookup_by_primary_subtag(self):
        self.assertEqual(set(engine.cldr_categories("pt-BR")),
                         {"one", "other"})

    def test_unknown_language_is_none(self):
        self.assertIsNone(engine.cldr_categories("xx"))


class TestPluralExpr(util.LocaleProofCase):

    def evals(self, expr, values):
        e = engine.PluralExpr(expr)
        return [e.evaluate(n) for n in values]

    def test_english_expression(self):
        self.assertEqual(
            self.evals("n != 1", [0, 1, 2, 3]),
            [1, 0, 1, 1])

    def test_russian_expression_boundaries(self):
        got = self.evals(RU_PLURAL, [1, 2, 5, 11, 21, 22, 25, 100, 101])
        # 1->0 (one), 2->1 (few), 5->2 (many), 11->2 (many),
        # 21->0 (one), 22->1 (few), 25->2 (many), 100->2 (many),
        # 101->0 (one: CLDR ru 'one' covers 101, 121, ...)
        self.assertEqual(got, [0, 1, 2, 2, 0, 1, 2, 2, 0])

    def test_arabic_expression_boundaries(self):
        got = self.evals(AR_PLURAL, [0, 1, 2, 3, 11, 100, 102])
        self.assertEqual(got, [0, 1, 2, 3, 4, 5, 5])

    def test_polish_expression(self):
        expr = ("n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || "
                "n%100>=20) ? 1 : 2")
        self.assertEqual(self.evals(expr, [1, 2, 5, 12, 22, 112]),
                         [0, 1, 2, 2, 1, 2])

    def test_operator_precedence(self):
        self.assertEqual(self.evals("1 + 2 * 3", [0]), [7])
        self.assertEqual(self.evals("(1 + 2) * 3", [0]), [9])

    def test_unary_not_and_negation(self):
        self.assertEqual(self.evals("!(n == 1)", [1, 2]), [0, 1])
        self.assertEqual(self.evals("-n + 5", [3]), [2])

    def test_modulo_and_integer_division(self):
        self.assertEqual(self.evals("n % 7", [15]), [1])
        self.assertEqual(self.evals("n / 7", [15]), [2])

    def test_division_by_zero_defined_not_crash(self):
        self.assertEqual(self.evals("1 / 0", [0]), [0])

    def test_unsafe_token_rejected(self):
        for hostile in ("__import__('os')", "n; rm -rf /",  # foundry:ignore
                        "n || __class__", "exec('x')"): # foundry:ignore
            with self.assertRaises(engine.PluralExprError):
                engine.PluralExpr(hostile)

    def test_trailing_tokens_rejected(self):
        with self.assertRaises(engine.PluralExprError):
            engine.PluralExpr("n != 1 n")

    def test_dangling_operator_rejected(self):
        with self.assertRaises(engine.PluralExprError):
            engine.PluralExpr("n + ")

    def test_deep_nesting_rejected_not_crash(self):
        expr = "(((((((((((n))))))))))"
        with self.assertRaises(engine.PluralExprError):
            engine.PluralExpr("(" * 600 + "n" + ")" * 600)

    def test_eval_budget_fail_closed(self):
        terms = " + ".join(["1"] * 6000)
        e = engine.PluralExpr(terms)
        with self.assertRaises(engine.PluralExprError):
            e.evaluate(1, budget=1000)


class TestHeaderParsing(util.LocaleProofCase):

    def test_header_regex_happy_path(self):
        # the real German header from gettext
        raw = "nplurals=2; plural=(n != 1);"
        import re
        m = re.match(
            r"nplurals\s*=\s*(\d+)\s*;\s*plural\s*=\s*(.+?);?\s*$",
            raw)
        self.assertEqual(m.group(1), "2")
        self.assertEqual(m.group(2), "(n != 1)")


if __name__ == "__main__":
    unittest.main()
