"""Shared helpers for the localeproof test suite. Builds throwaway
bundles in self.tmp; nothing here touches the network or anything
outside self.tmp."""

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))))

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

import localeproof as engine

ENGINE = _os.path.join(_os.path.dirname(_os.path.dirname(
    _os.path.abspath(__file__))), "localeproof.py")

RU_PLURAL = ("n%10==1 && n%100!=11 ? 0 : "
             "n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2")
AR_PLURAL = ("n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : "
             "n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5")


class LocaleProofCase(unittest.TestCase):
    """Test case with a temp directory and bundle builders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="lp-test-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    # -- builders ---------------------------------------------------------
    def write(self, text, name):
        path = os.path.join(self.tmp, name)
        if isinstance(text, bytes):
            with open(path, "wb") as fh:
                fh.write(text)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        return path

    def json_pair(self, source, locale, tag="de",
                  source_name="src.json", locale_name=None):
        src = self.write(json.dumps(source, ensure_ascii=False,
                                    indent=2), source_name)
        name = locale_name or ("loc.%s.json" % tag)
        loc = self.write(json.dumps(locale, ensure_ascii=False,
                                     indent=2), name)
        return src, loc

    def audit_json(self, source, locale, tag="de", invariant=None,
                   source_lang="en"):
        src, loc = self.json_pair(source, locale, tag)
        return engine.audit_paths(src, [(tag, loc)],
                                  source_lang=source_lang,
                                  invariant=invariant)

    def audit_pair(self, source, locales, invariant=None,
                   source_lang="en"):
        """locales: list of (tag, dict)."""
        src = self.write(json.dumps(source, ensure_ascii=False,
                                    indent=2), "src.json")
        pairs = []
        for tag, doc in locales:
            path = self.write(json.dumps(doc, ensure_ascii=False,
                                         indent=2),
                               "loc-%s.json" % tag)
            pairs.append((tag, path))
        return engine.audit_paths(src, pairs, source_lang=source_lang,
                                  invariant=invariant)

    def audit_texts(self, source_text, locale_texts, ext=".json",
                    tag="de", source_lang="en"):
        """locale_texts: list of (tag, file text)."""
        src = self.write(source_text, "src" + ext)
        pairs = []
        for locale_tag, text in locale_texts:
            path = self.write(text, "loc-%s%s" % (locale_tag, ext))
            pairs.append((locale_tag, path))
        return engine.audit_paths(src, pairs, source_lang=source_lang)

    # -- assertions -------------------------------------------------------
    def codes(self, result):
        return [f["code"] for f in result["findings"]]

    def findings_with(self, result, code):
        return [f for f in result["findings"] if f["code"] == code]

    def assert_code(self, result, code, present=True):
        found = [f for f in result["findings"] if f["code"] == code]
        if present:
            self.assertTrue(
                found,
                "%s expected; got %s" %
                (code, [(f["code"], f["key"]) for f in
                        result["findings"]]))
        else:
            self.assertFalse(
                found,
                "%s must NOT fire; got %s" %
                (code, [(f["code"], f["key"]) for f in
                        result["findings"]]))

    def assert_clean(self, result):
        self.assertEqual(result["verdict"], "CLEAN")
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["findings"], [])

    # -- CLI --------------------------------------------------------------
    def cli(self, *argv):
        proc = subprocess.run(
            [sys.executable, ENGINE] + [str(a) for a in argv],
            capture_output=True, text=True, timeout=120, cwd=self.tmp)
        return proc.returncode, proc.stdout, proc.stderr
