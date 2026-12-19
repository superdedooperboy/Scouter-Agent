#!/usr/bin/env python3
"""Full Disk Access on macOS 27.3 and later (macOS agent).

macOS 27.3 offers "Choose Folders" first when an app is added to Full Disk Access, and puts the whole-disk grant
behind "Bypass System Protections". Tested on 27.3: For the root service a folder grant is no grant at all (the
chosen folders stay blocked, Endpoint Security stops), while with no grant it may still list Desktop or Documents.
So the agent tries only the places Full Disk Access alone opens, and gives the steps for the macOS it runs on.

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

    def probe(self, blocked=(), denied=(), version="27.3"):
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
            return agent.fda_probe([self.home], system_db=self.db, version=version)

    def test_whole_disk(self):
        r = self.probe()
        self.assertEqual(r["state"], "full")
        self.assertTrue(r["scoped_ui"])

    def test_chosen_folders_are_no_grant(self):
        # what 27.3 did with Documents and Downloads chosen: everything Full Disk Access guards stayed blocked
        r = self.probe(blocked=("TCC.db", "Mail", "Safari", "Messages"))
        self.assertEqual(r["state"], "none")

    def test_readable_folders_say_nothing(self):
        # with no grant at all the root service could still list Desktop, Documents and Downloads
        r = self.probe(blocked=("TCC.db", "Mail", "Safari", "Messages"))
        self.assertFalse(any(w in x for x in r["readable"] + r["blocked"] for w in ("Desktop", "Documents")))

    def test_not_granted(self):
        r = self.probe(blocked=("TCC.db", "Library", "Desktop", "Documents", "Downloads"))
        self.assertEqual(r["state"], "none")

    def test_unix_permissions_say_nothing_about_the_grant(self):
        r = self.probe(denied=("Mail",))
        self.assertEqual(r["state"], "full")
        self.assertNotIn("ann's Mail", r["blocked"] + r["readable"])

    def test_one_blocked_place_is_enough(self):
        self.assertEqual(self.probe(blocked=("Messages",))["state"], "none")

    def test_older_macos_has_no_choose_folders(self):
        self.assertFalse(self.probe(version="26.5.1")["scoped_ui"])

    def test_nothing_to_try(self):
        r = agent.fda_probe([], system_db=os.path.join(self.tmp, "missing.db"), version="27.3")
        self.assertEqual(r["state"], "unknown")


class WhatTheUserIsTold(unittest.TestCase):
    def test_steps_name_the_right_button(self):
        self.assertIn("Bypass System Protections", " ".join(agent.fda_steps(True)))
        self.assertIn("Files & Folders", " ".join(agent.fda_steps(True)))
        self.assertNotIn("Bypass", " ".join(agent.fda_steps(False)))

    def test_installer_gives_the_27_3_steps(self):
        said = []
        inst = agent.ServiceInstaller(root=tempfile.mkdtemp())
        with mock.patch.object(agent.ServiceInstaller, "say", staticmethod(lambda m="": said.append(m))), \
                mock.patch.object(agent, "_svc_console_user", lambda: None):
            inst.full_disk_access({"fda": {"state": "none", "scoped_ui": True}}, "/x/ScouterAgent.app")
        text = "\n".join(said)
        self.assertIn("not granted", text)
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

    def test_a_blocked_database_is_not_called_absent(self):
        path = self.db("kTCCServiceCamera")
        real = os.stat

        def stat(p, *a, **k):
            if p == path:
                raise OSError(errno.EPERM, "Operation not permitted", p)
            return real(p, *a, **k)
        with mock.patch.object(agent.os, "stat", stat):
            self.assertEqual(agent.read_tcc_db(path)[1], "noaccess")
        self.assertEqual(agent.read_tcc_db(os.path.join(self.tmp, "none", "TCC.db"))[1], "absent")


if __name__ == "__main__":
    unittest.main()
