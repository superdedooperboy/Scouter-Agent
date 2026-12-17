#!/usr/bin/env python3
"""Full Disk Access on macOS 27.3 and later (macOS agent).

macOS 27.3 offers "Choose Folders" first when an app is added to Full Disk Access, and puts the whole-disk grant
behind "Bypass System Protections". A Scouter limited to a few folders still runs, but can't read the privacy
databases, Mail, Safari or other users' data. macOS has no call that says which grant an app holds, so the agent
tries the places themselves, tells a limited grant apart from none, and gives the steps for the macOS it runs on.

Pure stdlib, like the agent. Run from the repo root:

    python3 -m unittest discover -s tests -v
"""
import errno
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402


class Versions(unittest.TestCase):
    def test_versions(self):
        for v, want in (("27.3", True), ("27.3.1", True), ("28.0", True), ("27.2.1", False), ("27", False),
                        ("26.5.1", False), ("", False), ("junk", False)):
            self.assertEqual(agent.macos_at_least(agent.FDA_SCOPED_SINCE, v), want, v)


class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "TCC.db")
        open(self.db, "w").close()
        self.home = os.path.join(self.tmp, "Users", "ann")
        for rel in ("Library/Mail", "Library/Safari", "Library/Messages", "Desktop", "Documents", "Downloads"):
            os.makedirs(os.path.join(self.home, rel))

    def probe(self, blocked=(), denied=(), as_root=True, version="27.3"):
        """Run the probe with macOS refusing `blocked` (EPERM) and Unix permissions refusing `denied` (EACCES)."""
        real_listdir, real_open = os.listdir, os.open

        def refuse(path):
            for words, code in ((blocked, errno.EPERM), (denied, errno.EACCES)):
                if any(w in path for w in words):
                    raise OSError(code, os.strerror(code), path)

        def listdir(path):
            refuse(path)
            return real_listdir(path)

        def opener(path, flags, *a):
            refuse(path)
            return real_open(path, flags, *a)
        with mock.patch.object(agent.os, "listdir", listdir), mock.patch.object(agent.os, "open", opener):
            return agent.fda_probe([self.home], system_db=self.db, as_root=as_root, version=version)

    def test_whole_disk(self):
        r = self.probe()
        self.assertEqual(r["state"], "full")
        self.assertTrue(r["scoped_ui"])

    def test_limited_to_chosen_folders(self):
        r = self.probe(blocked=("TCC.db", "Mail", "Safari", "Messages"))
        self.assertEqual(r["state"], "partial")
        self.assertIn("ann's Documents", r["readable"])
        self.assertIn("privacy database", r["blocked"])

    def test_not_granted(self):
        r = self.probe(blocked=("TCC.db", "Library", "Desktop", "Documents", "Downloads"))
        self.assertEqual(r["state"], "none")

    def test_unix_permissions_say_nothing_about_the_grant(self):
        r = self.probe(denied=("Mail",))
        self.assertEqual(r["state"], "full")
        self.assertNotIn("ann's Mail", r["blocked"] + r["readable"])

    def test_folders_are_only_tried_as_root(self):
        # a program in a Terminal would make macOS ask the user about Desktop, Documents and Downloads
        r = self.probe(blocked=("TCC.db", "Mail", "Safari", "Messages"), as_root=False)
        self.assertEqual(r["state"], "none")
        self.assertFalse(any("Desktop" in x for x in r["readable"] + r["blocked"]))

    def test_older_macos_has_no_choose_folders(self):
        self.assertFalse(self.probe(version="26.5.1")["scoped_ui"])

    def test_nothing_to_try(self):
        r = agent.fda_probe([], system_db=os.path.join(self.tmp, "missing.db"), as_root=True, version="27.3")
        self.assertEqual(r["state"], "unknown")


class WhatTheUserIsTold(unittest.TestCase):
    def test_a_limited_grant_is_a_gap_and_starts_the_walkthrough(self):
        gaps = agent._svc_gaps({"privilege": "full", "fda": {"state": "partial"}})
        self.assertTrue(any("limited to chosen folders" in g for g in gaps))
        self.assertTrue(agent._svc_needs_fda(gaps))
        self.assertFalse(agent._svc_needs_fda(agent._svc_gaps({"privilege": "full", "fda": {"state": "full"}})))

    def test_steps_name_the_right_button(self):
        self.assertIn("Bypass System Protections", " ".join(agent.fda_steps(True)))
        self.assertNotIn("Bypass", " ".join(agent.fda_steps(False)))

    def test_installer_explains_a_limited_grant(self):
        said = []
        inst = agent.ServiceInstaller(root=tempfile.mkdtemp())
        with mock.patch.object(agent.ServiceInstaller, "say", staticmethod(lambda m="": said.append(m))), \
                mock.patch.object(agent, "_svc_console_user", lambda: None):
            inst.full_disk_access({"fda": {"state": "partial", "scoped_ui": True}}, "/x/ScouterAgent.app")
        text = "\n".join(said)
        self.assertIn("limited to chosen folders", text)
        self.assertIn("Bypass System Protections", text)
        self.assertIn("/x/ScouterAgent.app", text)


class PrivacyDatabases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def db(self, *services):
        path = os.path.join(self.tmp, "TCC-%d.db" % len(os.listdir(self.tmp)))
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE access (service TEXT, client TEXT, client_type INT, auth_value INT, "
                    "last_modified INT, indirect_object_identifier TEXT)")
        for s in services:
            con.execute("INSERT INTO access VALUES (?, 'com.example.app', 0, 2, 0, '')", (s,))
        con.commit()
        con.close()
        return path

    def test_new_permission_types_and_missing_databases_are_reported(self):
        dbs = [("system", self.db("kTCCServiceSystemPolicyAllFiles", "kTCCServicePhotos",
                                  "kTCCServiceSomethingNew")),
               ("user ann", os.path.join(self.tmp, "gone", "TCC.db"))]
        c = agent.TCCCollector(baseline_file=self.tmp + "/tcc.json", dbs=dbs)
        c._collect()
        s = c.summary()
        self.assertEqual(s["unrecognized"], ["kTCCServiceSomethingNew"])
        self.assertEqual(s["absent"], ["user ann"])
        self.assertTrue(s["accessible"])


if __name__ == "__main__":
    unittest.main()
