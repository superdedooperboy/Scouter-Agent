#!/usr/bin/env python3
"""Undoing a file quarantine: The file gets its own permissions back, a failed undo leaves the stored copy locked
and can be repeated, and a file that took its place is never overwritten (1.18).

The same file lives in both agents' test folders. Scratch files only. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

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
        self.r.state_file = self.tmp + "/state.json"
        self.r.ledger.clear()
        self.r._audit = lambda *_a: None
        self.r.status = lambda: {}
        self.r.PROTECTED_PATH_PREFIXES = ("/nowhere/",)

    def act(self, action, target):
        return self.r._act_file(action, {"label": "x", "kind": "file", "undo": "restore"}, target)

    @property
    def ledger(self):
        return [e["target"] for e in self.r.ledger.values()]

    def taken(self, text="old", mode=0o755, folder="/d"):
        os.makedirs(self.tmp + folder, exist_ok=True)
        path = write(self.tmp + folder + "/f", text, mode)
        self.assertTrue(self.act("quarantine", {"path": path})["ok"])
        return path, self.ledger[-1]

    def still_locked(self, target):
        self.assertEqual(stat.S_IMODE(os.lstat(target["qpath"]).st_mode), 0)
        self.assertIn(target, self.ledger)

    def restored(self, path, target, text="old", mode=0o755):
        self.assertTrue(self.act("restore", target)["ok"])
        with open(path) as f:
            self.assertEqual(f.read(), text)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode)
        self.assertFalse(os.path.lexists(target["qpath"]))
        self.assertNotIn(target, self.ledger)

    def test_undo_puts_the_files_own_mode_back(self):
        for mode in (0o600, 0o755, 0o640):
            path = write(self.tmp + "/f", "x", mode)
            self.assertTrue(self.act("quarantine", {"path": path})["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(self.ledger[-1]["qpath"]).st_mode), 0)
            self.restored(path, self.ledger[-1], "x", mode)

    def test_a_record_from_before_1_18_gives_the_file_to_its_owner_alone(self):
        path = write(self.tmp + "/f", "x", 0o600)
        self.act("quarantine", {"path": path})
        for key in ("mode", "dir"):
            self.ledger[-1].pop(key)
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

    def test_the_folder_is_gone(self):
        path, target = self.taken()
        os.rmdir(self.tmp + "/d")
        self.assertFalse(self.act("restore", target)["ok"])
        self.still_locked(target)
        os.mkdir(self.tmp + "/d")
        self.restored(path, target)

    def test_a_step_fails(self):
        path, target = self.taken()
        real = os.chmod

        def no_chmod(p, mode, **k):
            if mode:
                raise PermissionError("no")
            return real(p, mode, **k)

        def no_remove(_p):
            raise PermissionError("no")
        for name, fn in (("chmod", no_chmod), ("remove", no_remove)):
            with mock.patch.object(agent.os, name, fn):
                self.assertFalse(self.act("restore", target)["ok"])
            self.still_locked(target)
            self.assertFalse(os.path.lexists(path))
        self.restored(path, target)

    def test_an_undo_that_was_cut_off_can_be_finished(self):
        path, target = self.taken()
        os.link(target["qpath"], path)
        self.restored(path, target)

    def test_a_file_that_took_its_place_is_kept(self):
        path, target = self.taken()
        write(path, "new", 0o644)
        res = self.act("restore", target)
        self.assertFalse(res["ok"])
        self.assertIn("another file", res["error"])
        with open(path) as f:
            self.assertEqual(f.read(), "new")
        self.still_locked(target)
        os.symlink("/nowhere", path + ".l")
        os.replace(path + ".l", path)                                        # a dangling link is in the way too
        self.assertFalse(self.act("restore", target)["ok"])
        os.remove(path)
        self.restored(path, target)

    def test_deleting_or_quarantining_the_new_file_keeps_the_first_ones_record(self):
        path, first = self.taken()
        write(path, "new", 0o644)
        self.assertTrue(self.act("delete_file", {"path": path})["ok"])
        self.still_locked(first)
        _, second = self.taken("second", 0o600)
        self.restored(path, second, "second", 0o600)
        self.still_locked(first)
        os.remove(path)
        self.restored(path, first)

    def test_a_link_where_the_folder_was_is_not_followed(self):
        _, target = self.taken()
        os.mkdir(self.tmp + "/system")
        os.rmdir(self.tmp + "/d")
        os.symlink(self.tmp + "/system", self.tmp + "/d")
        self.assertFalse(self.act("restore", target)["ok"])
        self.assertEqual(os.listdir(self.tmp + "/system"), [])
        self.still_locked(target)

    def test_a_quarantine_that_cant_lock_the_file_puts_it_back(self):
        path = write(self.tmp + "/f", "x", 0o640)
        with mock.patch.object(agent.os, "chmod", side_effect=PermissionError("no")):
            self.assertFalse(self.act("quarantine", {"path": path})["ok"])
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(self.ledger, [])


if __name__ == "__main__":
    unittest.main()
