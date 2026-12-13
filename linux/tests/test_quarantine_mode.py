#!/usr/bin/env python3
"""Undoing a file quarantine puts the file's own permissions back (1.18).

The same file lives in both agents' test folders. Scratch files only. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import os
import shutil
import stat
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


def write(path, text, mode):
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


class QuarantineMode(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.r = agent.Responder(enabled=True) if "enabled" in agent.Responder.__init__.__code__.co_varnames \
            else agent.Responder()
        self.r.quarantine_dir = self.tmp + "/q"
        self.ledger = []
        for name, fn in (("_ledger_add", lambda a, s, target, *_x: self.ledger.append(target) or "tok"),
                         ("_ledger_remove_match", lambda *_a: None), ("_audit", lambda *_a: None),
                         ("status", lambda: {})):
            setattr(self.r, name, fn)
        self.r.PROTECTED_PATH_PREFIXES = ("/nowhere/",)

    def act(self, action, target):
        return self.r._act_file(action, {}, target)

    def test_undo_puts_the_files_own_mode_back(self):
        for mode in (0o600, 0o755, 0o640):
            path = write(self.tmp + "/f", "x", mode)
            self.assertTrue(self.act("quarantine", {"path": path})["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(self.ledger[-1]["qpath"]).st_mode), 0)
            self.assertTrue(self.act("restore", self.ledger[-1])["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode)

    def test_a_record_from_before_1_18_gives_the_file_to_its_owner_alone(self):
        path = write(self.tmp + "/f", "x", 0o600)
        self.act("quarantine", {"path": path})
        self.ledger[-1].pop("mode")
        self.act("restore", self.ledger[-1])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_a_link_is_refused_and_its_target_untouched(self):
        target = write(self.tmp + "/real", "x", 0o644)
        os.symlink(target, self.tmp + "/link")
        res = self.act("quarantine", {"path": self.tmp + "/link"})
        self.assertFalse(res["ok"])
        self.assertIn(target, res["error"])
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o644)
        self.assertTrue(os.path.islink(self.tmp + "/link"))


if __name__ == "__main__":
    unittest.main()
