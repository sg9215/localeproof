"""JSON and Chrome _locales bundle loader tests."""

import json
import os

import util
from util import engine


class TestJsonLoading(util.LocaleProofCase):

    def test_flat_and_nested_flatten_with_separator(self):
        path = self.write(json.dumps({
            "a": "one", "b": {"c": "two", "d": {"e": "three"}}}),
            "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        self.assertEqual(set(bundle.entries),
                         {"a", "b.c", "b.d.e"})
        self.assertEqual(bundle.entries["b.d.e"].value, "three")

    def test_custom_separator(self):
        path = self.write(json.dumps({"a": {"b": "x"}}), "b.json")
        bundle = engine.load_json_bundle(path, "de", "/")
        self.assertEqual(set(bundle.entries), {"a/b"})

    def test_chrome_locales_style_detected(self):
        path = self.write(json.dumps({
            "greet": {"message": "Hi", "description": "d"},
            "bye": {"message": "Bye"}}), "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        self.assertTrue(bundle.meta.get("chrome_style"))
        self.assertEqual(bundle.entries["greet"].value, "Hi")
        self.assertEqual(len(bundle.entries), 2)

    def test_plain_nested_is_not_chrome_style(self):
        path = self.write(json.dumps({"a": {"b": "x"}}), "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        self.assertFalse(bundle.meta.get("chrome_style"))
        self.assertEqual(set(bundle.entries), {"a.b"})

    def test_duplicate_key_detected(self):
        text = '{"k": "a", "k": "b"}'
        path = self.write(text, "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-011", codes)
        # later value wins, deterministic
        self.assertEqual(bundle.entries["k"].value, "b")

    def test_nonstring_leaf_flagged_not_fatal(self):
        path = self.write(json.dumps({"n": 5, "s": "ok"}), "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-013", codes)
        self.assertEqual(bundle.entries["s"].value, "ok")

    def test_array_leaf_flagged(self):
        path = self.write(json.dumps({"list": ["a", "b"]}), "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-013", codes)

    def test_chrome_message_nonstring_flagged(self):
        path = self.write(json.dumps({"m": {"message": 7}}), "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        codes = [f["code"] for f in bundle.file_findings]
        self.assertIn("LP-013", codes)

    def test_malformed_json_is_unreadable(self):
        path = self.write('{"k": "v"', "b.json")
        with self.assertRaises(engine.UnreadableInput):
            engine.load_json_bundle(path, "de", ".")

    def test_top_level_array_is_unreadable(self):
        path = self.write('[1, 2]', "b.json")
        with self.assertRaises(engine.UnreadableInput):
            engine.load_json_bundle(path, "de", ".")

    def test_missing_file_is_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            engine.load_json_bundle(
                os.path.join(self.tmp, "nope.json"), "de", ".")

    def test_directory_is_unreadable(self):
        with self.assertRaises(engine.UnreadableInput):
            engine.load_json_bundle(self.tmp, "de", ".")

    def test_depth_bomb_fails_closed(self):
        deep = '{"x": 1}'
        for _i in range(500):
            deep = '{"n": %s}' % deep
        path = self.write(deep, "bomb.json")
        with self.assertRaises(engine.BudgetExceeded):
            engine.load_json_bundle(path, "de", ".")

    def test_value_length_bomb_fails_closed(self):
        path = self.write(json.dumps({"k": "x" * 70000}), "b.json")
        with self.assertRaises(engine.BudgetExceeded):
            engine.load_json_bundle(path, "de", ".")

    def test_key_count_bomb_fails_closed(self):
        doc = {("k%d" % i): "v" for i in range(100_001)}
        path = self.write(json.dumps(doc), "b.json")
        with self.assertRaises(engine.BudgetExceeded):
            engine.load_json_bundle(path, "de", ".")

    def test_byte_bomb_fails_closed(self):
        path = self.write(b" " * (16 * 1024 * 1024 + 10), "b.json")
        with self.assertRaises(engine.BudgetExceeded):
            engine.load_json_bundle(path, "de", ".")

    def test_bom_stripped_silently(self):
        raw = b"\xef\xbb\xbf" + json.dumps({"k": "v"}).encode("utf-8")
        path = self.write(raw, "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        self.assertEqual(bundle.entries["k"].value, "v")

    def test_bad_utf8_is_unreadable(self):
        path = self.write(b'{"k": "\xff\xfe"}', "b.json")
        with self.assertRaises(engine.UnreadableInput):
            engine.load_json_bundle(path, "de", ".")

    def test_empty_object_is_a_valid_empty_bundle(self):
        path = self.write('{}', "b.json")
        bundle = engine.load_json_bundle(path, "de", ".")
        self.assertEqual(len(bundle.entries), 0)
        self.assertFalse(bundle.file_findings)


class TestJsonScanDepth(util.LocaleProofCase):

    def test_depth_scan_ignores_braces_in_strings(self):
        text = '{"k": "{{{{[[[[(((( -- all inside a string"}'
        self.assertEqual(engine._scan_json_depth(text), 1)

    def test_depth_scan_counts_real_nesting(self):
        text = '{"a": {"b": {"c": 1}}}'
        self.assertEqual(engine._scan_json_depth(text), 3)


if __name__ == "__main__":
    unittest.main()
