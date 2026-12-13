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
        self.r._ledger_disk, self.r._ledger_warned = set(), set()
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

    def cant_lock(self, then=lambda: None):
        """No stored copy can be given other permissions; `then` runs at the first try."""
        real, calls = os.chmod, []

        def chmod(p, mode, **k):
            if not str(p).startswith(self.r.quarantine_dir + "/"):
                return real(p, mode, **k)
            if not calls:
                then()
            calls.append(p)
            raise PermissionError("no chmod")
        return mock.patch.object(agent.os, "chmod", chmod)

    def test_a_quarantine_that_cant_lock_the_file_puts_it_back(self):
        path = write(self.tmp + "/f", "x", 0o640)
        with self.cant_lock():
            self.assertFalse(self.act("quarantine", {"path": path})["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        self.assertEqual(self.ledger, [])
        self.assertEqual(os.listdir(self.r.quarantine_dir), [])

    def test_it_never_overwrites_what_a_program_wrote_meanwhile(self):
        path = write(self.tmp + "/f", "old", 0o640)
        with self.cant_lock(lambda: write(path, "new", 0o644)):
            res = self.act("quarantine", {"path": path})
        self.assertFalse(res["ok"])
        self.assertIn("another file", res["error"])
        self.assertIn("0640", res["error"])                                  # what it really has
        with open(path) as f:
            self.assertEqual(f.read(), "new")
        self.reload()
        self.assertEqual([e["token"] for e in self.active()], [res["undo_token"]])
        self.assertFalse(self.r.undo(res["undo_token"])["ok"])
        os.remove(path)
        self.assertTrue(self.r.undo(res["undo_token"])["ok"])
        with open(path) as f:
            self.assertEqual(f.read(), "old")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
        self.assertEqual(self.ledger, [])

    def test_something_else_moved_in_the_files_place_goes_back_without_overwriting(self):
        def link(p):
            os.symlink("/nowhere", p)

        def folder(p):
            os.mkdir(p)
            write(p + "/inside", "x", 0o644)
        for make, kind in ((link, os.path.islink), (folder, os.path.isdir)):
            for taken in (False, True):
                path = write(self.tmp + "/f", "old", 0o644)
                real = os.replace

                def swapped(a, b, make=make, taken=taken, path=path):
                    if a != path:
                        return real(a, b)
                    os.remove(path)
                    make(path)
                    real(a, b)
                    if taken:
                        write(path, "new", 0o644)
                with mock.patch.object(agent.os, "replace", swapped):
                    res = self.act("quarantine", {"path": path})
                self.assertFalse(res["ok"])
                if taken:
                    with open(path) as f:
                        self.assertEqual(f.read(), "new")
                    os.remove(path)
                    self.assertTrue(self.r.undo(res["undo_token"])["ok"])
                self.assertTrue(kind(path))
                self.assertEqual(self.ledger, [])
                (shutil.rmtree if kind is os.path.isdir else os.remove)(path)

    def reload(self):
        """The agent starts again."""
        old, self.r = self.r, agent.Responder.__new__(agent.Responder)
        self.r.__dict__.update(old.__dict__)
        self.r.ledger = self.r._load_ledger()
        self.r._ledger_disk, self.r._ledger_warned, self.r._ledger_retrying = set(self.r.ledger), set(), False
        self.r._file_settle_ledger()

    def active(self):
        return [e for e in self.r.ledger.values() if not e.get("pending")]

    def stop_at(self, name):
        class Stop(BaseException):
            pass

        def stop(*_a, **_k):
            raise Stop
        return mock.patch.object(self.r, name, stop), Stop

    def test_stopped_before_or_after_the_file_was_moved(self):
        for name, moved in (("_ledger_commit", True), ("_folder_path", False)):
            path = write(self.tmp + "/f", "old", 0o755)
            patch, stop = self.stop_at(name)
            with patch, self.assertRaises(stop):
                self.act("quarantine", {"path": path})
            self.reload()
            self.assertEqual(len(self.active()), moved)
            self.assertEqual(os.path.exists(path), not moved)
            if moved:
                self.restored(path, self.ledger[-1])
        with mock.patch.object(agent.os, "replace", side_effect=OSError("no")):
            self.assertFalse(self.act("quarantine", {"path": path})["ok"])
        self.assertEqual(self.ledger, [])
        self.r.ledger["t"] = {"kind": "file", "pending": True, "target": {"orig": path, "qpath": self.tmp + "/q/no"}}
        self.r._save_ledger()
        self.reload()
        self.assertEqual((self.ledger, os.path.exists(path)), ([], True))

    def stopped_undo(self):
        """The file is back and the stored copy gone, but the record is still there. Read again from disk."""
        path, _ = self.taken()
        token = next(iter(self.r.ledger))
        patch, stop = self.stop_at("_ledger_remove_match")
        with patch, self.assertRaises(stop):
            self.r.undo(token)
        self.reload()
        self.assertIn(token, self.r.ledger)
        return path, token

    def test_an_undo_stopped_before_its_record_was_removed(self):
        path, token = self.stopped_undo()
        self.assertTrue(self.r.undo(token)["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o755)
        self.reload()
        self.assertEqual(self.ledger, [])

    def test_the_file_changed_after_such_an_undo(self):
        for change in (lambda p: write(p, "edited", 0o755), lambda p: os.chmod(p, 0o700), os.remove,
                       lambda p: (write(p + ".n", "old", 0o755), os.replace(p + ".n", p))):
            path, token = self.stopped_undo()
            change(path)
            before = os.path.exists(path) and (os.stat(path).st_mode, os.stat(path).st_ino)
            res = self.r.undo(token)
            self.assertFalse(res["ok"])
            self.assertIn("has changed", res["error"])
            self.assertEqual(os.path.exists(path) and (os.stat(path).st_mode, os.stat(path).st_ino), before)
            self.reload()
            self.assertEqual(self.ledger, [])                                # nothing is in quarantine any more
            if os.path.exists(path):
                os.remove(path)

    def test_such_an_undo_without_checksums_is_not_called_a_success(self):
        real = self.r._sha256
        for saved, fresh in ((False, False), (False, True), (True, False), (True, True)):
            for edited in (False, True):
                path, _ = self.taken()
                token = next(iter(self.r.ledger))
                patch, stop = self.stop_at("_ledger_remove_match")
                with patch, mock.patch.object(self.r, "_sha256", real if saved else lambda _p: None), \
                        self.assertRaises(stop):
                    self.r.undo(token)
                self.reload()
                if edited:
                    with open(path, "r+") as f:                              # same inode, size and mode
                        f.write("EDT")
                logged = []
                with mock.patch.object(self.r, "_sha256", real if fresh else lambda _p: None), \
                        mock.patch.object(self.r, "_audit", lambda *a: logged.append(a)):
                    res = self.r.undo(token)
                sure = saved and fresh
                self.assertEqual(res["ok"], sure and not edited, (saved, fresh, edited))
                if not res["ok"]:
                    self.assertIn("has changed" if sure else "could not be verified", res["error"])
                    self.assertEqual(logged[-1][2], "conflict:changed-since" if sure else "conflict:could-not-verify")
                with open(path) as f:
                    self.assertEqual(f.read(), "EDT" if edited else "old")
                self.assertEqual(self.ledger, [])
                os.remove(path)

    def saves(self, *results):
        """The first saves of the record have these results; later ones work."""
        left, real = list(results), self.r._save_ledger
        return mock.patch.object(self.r, "_save_ledger", lambda: real() if not left or left.pop(0) else False)

    def test_a_quarantine_without_a_saved_record_says_so(self):
        path = write(self.tmp + "/f", "old", 0o755)
        logged = []
        with mock.patch.object(agent.threading, "Thread") as thread, self.saves(False, False), \
                mock.patch.object(self.r, "_audit", lambda *a: logged.append(a)):
            res = self.act("quarantine", {"path": path})
            self.assertTrue(res["ok"])                                       # contained all the same
            self.assertFalse(os.path.exists(path))
            saved = self.ledger[-1]
            for part in (saved["qpath"], path, "0755", "restarts"):
                self.assertIn(part, res["warning"])
            self.assertIn("warning", res["result"])
            self.assertIn("warning:undo-record-not-saved", [a[2] for a in logged])
            self.assertFalse(os.path.exists(self.r.state_file))
            thread.assert_called_once()
            self.assertTrue(self.r._ledger_retry())                          # storage works again
            self.assertEqual(logged[-1][2], "undo-record-saved")
        self.reload()
        self.assertTrue(self.r.undo(res["undo_token"])["ok"])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o755)

    def record_lines(self, logged, token):
        return [a[2] for a in logged if "undo-record" in a[2] and a[1].get("undo_token") == token]

    def test_another_actions_save_is_logged_for_the_first_one(self):
        a, b = write(self.tmp + "/a", "A", 0o644), write(self.tmp + "/b", "B", 0o644)
        logged = []
        with mock.patch.object(agent.threading, "Thread"), \
                mock.patch.object(self.r, "_audit", lambda *x: logged.append(x)):
            with self.saves(False, False):
                first = self.act("quarantine", {"path": a})["undo_token"]
                second = self.act("quarantine", {"path": b})["undo_token"]   # saves both, before the timer
            self.assertTrue(self.r._ledger_retry())
            self.assertTrue(self.r._ledger_retry())
        self.assertEqual(self.record_lines(logged, first), ["warning:undo-record-not-saved", "undo-record-saved"])
        self.assertEqual(self.record_lines(logged, second), [])
        self.reload()
        self.assertTrue(self.r.undo(first)["ok"])
        with open(a) as f:
            self.assertEqual(f.read(), "A")

    def test_nothing_more_is_logged_for_a_record_that_is_gone(self):
        for undone_first in (True, False):
            a, b = write(self.tmp + "/a", "A", 0o644), write(self.tmp + "/b", "B", 0o644)
            logged = []
            with mock.patch.object(agent.threading, "Thread"), \
                    mock.patch.object(self.r, "_audit", lambda *x: logged.append(x)):
                with self.saves(False, False, False, False):
                    first = self.act("quarantine", {"path": a})["undo_token"]
                    second = self.act("quarantine", {"path": b})["undo_token"]
                if undone_first:
                    self.assertTrue(self.r.undo(first)["ok"])
                self.assertTrue(self.r._ledger_retry())
                if not undone_first:
                    self.assertTrue(self.r.undo(first)["ok"])
                self.assertTrue(self.r._ledger_retry())
                self.assertTrue(self.r.undo(second)["ok"])
            both = ["warning:undo-record-not-saved", "undo-record-saved"]
            self.assertEqual(self.record_lines(logged, first), both[:1] if undone_first else both)
            self.assertEqual(self.record_lines(logged, second), both)
            self.assertEqual(self.r._ledger_warned, set())

    def test_one_save_that_works_is_enough(self):
        for results in ((False, True), (True, False)):
            path = write(self.tmp + "/f", "old", 0o755)
            with mock.patch.object(agent.threading, "Thread") as thread, self.saves(*results):
                res = self.act("quarantine", {"path": path})
                self.assertNotIn("warning", res)
                thread.assert_not_called()
            self.reload()
            self.assertTrue(self.r.undo(res["undo_token"])["ok"])
            self.assertTrue(os.path.exists(path))

    def test_the_retry_goes_on_until_it_works(self):
        path = write(self.tmp + "/f", "old", 0o755)
        with mock.patch.object(agent.threading, "Thread"), self.saves(False, False, False, False):
            self.act("quarantine", {"path": path})
            waits = []
            with mock.patch.object(agent.time, "sleep", waits.append):
                self.r._ledger_retry_loop()
        self.assertEqual(waits, [5, 10, 20])
        self.reload()
        self.assertEqual(len(self.active()), 1)

    def test_other_actions_say_it_too(self):
        def block(*_a):
            return {"ok": True, "undo_token": self.r._ledger_add("block_ip", {"label": "x", "kind": "network"},
                                                                 {"ip": "192.0.2.1"}, "x", "192.0.2.1")}
        with mock.patch.object(agent.threading, "Thread"), mock.patch.object(self.r, "_act_network", block):
            logged = []
            with mock.patch.object(self.r, "_audit", lambda *x: logged.append(x)):
                with self.saves(False):
                    res = self.r._dispatch("block_ip", {"kind": "network"}, {})
                    self.assertIn("could not be saved", res["warning"])
                self.r._ledger_retry()
            self.assertEqual([x[0] for x in logged], ["block_ip", "block_ip"])
            self.assertEqual(self.record_lines(logged, res["undo_token"]),
                             ["warning:undo-record-not-saved", "undo-record-saved"])
            self.assertNotIn("warning", self.r._dispatch("block_ip", {"kind": "network"}, {}))

    def test_an_undo_whose_progress_cant_be_saved(self):
        path, target = self.taken()
        with mock.patch.object(self.r, "_save_ledger", lambda: False):
            self.assertFalse(self.act("restore", target)["ok"])
        self.still_locked(target)
        self.assertFalse(os.path.lexists(path))
        self.restored(path, target)

    def test_a_cut_off_undo_that_fails_again_is_locked(self):
        path, target = self.taken()
        os.link(target["qpath"], path)
        os.chmod(path, 0o755)
        with mock.patch.object(agent.os, "remove", side_effect=PermissionError("no")):
            self.assertFalse(self.act("restore", target)["ok"])
        self.still_locked(target)
        self.restored(path, target)


if __name__ == "__main__":
    unittest.main()
