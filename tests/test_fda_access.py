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


class Coverage(unittest.TestCase):
    """The installer, the service status, the console and the fleet report all go by the same account."""

    def see(self, version="27.3", **status):
        """(coverage state, gaps the installer lists, its last lines, the fleet's TCC sensor)"""
        c = agent.TCCCollector(baseline_file=os.path.join(tempfile.mkdtemp(), "t.json"), dbs=[])
        c.status = {k.replace("_", " "): v for k, v in status.items()}
        with mock.patch.object(agent.platform, "mac_ver", lambda: (version, ("", "", ""), "")):
            tcc = c.summary()
        meta = {"privilege": "full", "epoch": 1, "tcc": tcc}
        gaps = agent._svc_gaps(meta)
        item, = agent.MeshReporter._sensor_health(agent.MeshReporter.__new__(agent.MeshReporter), meta)["items"]
        return tcc["coverage"]["state"], gaps, "\n".join(agent._svc_access_lines(meta, gaps)), item

    def test_all_readable(self):
        for status in ({"system": "ok", "user_ann": "ok"}, {"system": "ok", "user_stopped": "ok"}):
            state, gaps, said, item = self.see(**status)
            self.assertEqual((state, gaps, item["state"]), ("full", [], "ok"))
            self.assertIn("Every sensor has the access it needs", said)

    def test_one_blocked_among_readable_ones(self):
        state, gaps, said, item = self.see(system="ok", user_ann="noaccess", user_bob="ok")
        self.assertEqual((state, item["state"]), ("partial", "blind"))
        self.assertIn("user ann", gaps[0])
        self.assertNotIn("user bob", gaps[0])
        self.assertIn("user ann", item["detail"])
        self.assertNotIn("Every sensor", said)
        self.assertFalse(agent._svc_needs_fda(gaps), "the grant is there: asking for it again wouldn't help")

    def test_all_blocked(self):
        state, gaps, said, item = self.see(system="noaccess", user_ann="noaccess")
        self.assertEqual((state, item["state"]), ("blocked", "blind"))
        self.assertTrue(agent._svc_needs_fda(gaps))
        self.assertIn("--restart-service", said)
        state, gaps, _, _ = self.see(system="noaccess", user_ann="ok")
        self.assertEqual((state, agent._svc_needs_fda(gaps)), ("partial", True))

    def test_where_macos_27_keeps_them_is_not_a_missing_grant(self):
        state, gaps, said, item = self.see(system="ok", user="absent", user_ann="absent")
        self.assertEqual((state, item["state"]), ("partial", "blind"))
        self.assertIn("nothing to grant", said)
        self.assertNotIn("Every sensor", said)
        self.assertFalse(agent._svc_needs_fda(gaps))
        state, gaps, _, item = self.see(version="26.5", system="ok", user_ann="absent")
        self.assertEqual((state, gaps, item["state"]), ("full", [], "ok"), "a user who was never asked has no database")

    def test_the_system_database_missing_or_damaged(self):
        for word in ("absent", "error"):
            state, gaps, _, item = self.see(version="26.5", system=word, user_ann="ok")
            self.assertEqual((state, item["state"]), ("partial", "blind"), word)
            self.assertIn("system", gaps[0])

    def test_not_tried_yet_and_recovery(self):
        state, gaps, said, item = self.see()
        self.assertEqual((state, item["state"]), ("unknown", "ok"))
        self.assertNotIn("Every sensor", said)
        self.assertFalse(agent._svc_needs_fda(gaps))
        with tempfile.TemporaryDirectory() as d:
            c = agent.TCCCollector(baseline_file=d + "/t.json", dbs=[("system", "/x")])
            for st, want in (("noaccess", "blocked"), ("ok", "full")):
                with mock.patch.object(agent, "read_tcc_db", lambda p: ([], st)):
                    c._collect()
                self.assertEqual(c.summary()["coverage"]["state"], want)

    def test_an_older_service_still_gets_an_answer(self):
        self.assertTrue(agent._svc_needs_fda(agent._svc_gaps({"privilege": "full", "tcc": {"enabled": True, "accessible": False}})))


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
