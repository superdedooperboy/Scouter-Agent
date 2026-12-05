#!/usr/bin/env python3
"""The read-only CLA check (.github/scripts/cla_check.py).

A contributor signs by adding one line for themselves to CLA-SIGNATURES.txt. The check must pass an
author who has signed (before or in this PR), and fail an unsigned author, a malformed line, a line for
someone else, and any edit or removal of an existing signature. The end-to-end test builds a real git
merge commit, the shape GitHub checks out for a pull request, and runs the script as CI does.

Pure stdlib. Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "cla_check.py")
_spec = importlib.util.spec_from_file_location("cla_check", SCRIPT)
cla = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cla)

HEADER = "# signatures\n#\n"
P = cla.PHRASE


def sig(login, name="Ada Lovelace", date="2026-12-05", phrase=P):
    return "%s | %s | %s | %s\n" % (login, name, date, phrase)


class Check(unittest.TestCase):
    def test_unsigned_author_fails_with_instructions(self):
        ok, msg = cla.check("newbie", HEADER, HEADER)
        self.assertFalse(ok)
        self.assertIn("hasn't signed", msg)
        self.assertIn("newbie | Your Full Name | YYYY-MM-DD | " + P, msg)

    def test_signing_in_this_pr_passes(self):
        ok, msg = cla.check("newbie", HEADER, HEADER + sig("newbie"))
        self.assertTrue(ok, msg)

    def test_already_signed_author_passes(self):
        base = HEADER + sig("ada")
        self.assertTrue(cla.check("ada", base, base)[0])

    def test_login_match_is_case_insensitive_and_allows_at(self):
        self.assertTrue(cla.check("Newbie", HEADER, HEADER + sig("@newbie"))[0])

    def test_cannot_sign_for_someone_else(self):
        ok, msg = cla.check("mallory", HEADER, HEADER + sig("ada"))
        self.assertFalse(ok)
        self.assertIn("only sign for yourself", msg)

    def test_cannot_add_a_second_line_for_someone_else_alongside_your_own(self):
        ok, _ = cla.check("mallory", HEADER, HEADER + sig("mallory") + sig("ada"))
        self.assertFalse(ok)

    def test_existing_signatures_cannot_be_removed_or_edited(self):
        base = HEADER + sig("ada")
        self.assertFalse(cla.check("mallory", base, HEADER + sig("mallory"))[0])            # removed
        self.assertFalse(cla.check("ada", base, HEADER + sig("ada", name="Someone Else"))[0])  # edited

    def test_malformed_lines_fail_with_the_reason(self):
        for bad, why in ((sig("newbie", phrase="I agree"), "exactly"),
                         (sig("newbie", date="5 Dec 2026"), "YYYY-MM-DD"),
                         (sig("newbie", name=""), "full name"),
                         ("newbie | Ada | 2026-12-05\n", "4 fields"),
                         (sig("not a user"), "GitHub username")):
            ok, msg = cla.check("newbie", HEADER, HEADER + bad)
            self.assertFalse(ok, bad)
            self.assertIn(why, msg)

    def test_comment_and_blank_lines_are_free_to_change(self):
        base = HEADER + sig("ada")
        self.assertTrue(cla.check("ada", base, "# reworded header\n\n" + sig("ada"))[0])

    def test_exempt_accounts_pass(self):
        for who in ("superdedooperboy", "dependabot[bot]", "github-actions[bot]"):
            self.assertTrue(cla.check(who, HEADER, HEADER)[0], who)

    def test_missing_author_fails(self):
        self.assertFalse(cla.check("", HEADER, HEADER)[0])

    def test_the_shipped_file_is_valid_and_its_example_does_not_count_as_a_signature(self):
        with open(os.path.join(ROOT, cla.SIGNATURES), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(cla.signed_logins(text), set())
        self.assertIn(P, text)


class EndToEnd(unittest.TestCase):
    """Runs the script the way CI does: on a PR merge commit whose first parent is the base branch."""

    def _git(self, d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "-c", "commit.gpgsign=false"] + list(args), check=True, capture_output=True)

    def _run(self, base_text, pr_text, author):
        with tempfile.TemporaryDirectory() as d:
            self._git(d, "init", "-q", "-b", "main")
            with open(os.path.join(d, cla.SIGNATURES), "w") as f:
                f.write(base_text)
            self._git(d, "add", ".")
            self._git(d, "commit", "-q", "-m", "base")
            self._git(d, "checkout", "-q", "-b", "pr")
            with open(os.path.join(d, cla.SIGNATURES), "w") as f:
                f.write(pr_text)
            self._git(d, "commit", "-q", "-am", "sign")
            self._git(d, "checkout", "-q", "main")
            self._git(d, "merge", "-q", "--no-ff", "-m", "merge", "pr")     # HEAD^1 = base, like refs/pull/N/merge
            env = dict(os.environ, PR_AUTHOR=author)
            env.pop("GITHUB_STEP_SUMMARY", None)
            return subprocess.run([sys.executable, SCRIPT], cwd=d, env=env, capture_output=True, text=True)

    def test_new_signer_passes_and_impostor_fails(self):
        r = self._run(HEADER, HEADER + sig("newbie"), "newbie")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self._run(HEADER, HEADER + sig("newbie"), "mallory")
        self.assertEqual(r.returncode, 1)
        self.assertIn("::error title=CLA not signed::", r.stdout)

    def test_removing_a_signature_fails(self):
        r = self._run(HEADER + sig("ada"), HEADER, "ada")
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
