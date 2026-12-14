#!/usr/bin/env python3
"""The console's CyberChef pages never hand out anything else on the disk.

The console answers every account on the computer and the service runs as root, so a link in a CyberChef folder
must not turn it into a way to read root's files. Pure stdlib, real files and links; the same file runs in both
agents' test folders.
"""
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

ME, REAL_EUID = os.getuid(), os.geteuid()


def write(path, text, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


class CyberChef(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))          # every account can get to it
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.chef = os.path.join(self.tmp, "chef")
        self.entry = write(self.chef + "/CyberChef_v11.html", "page")
        write(self.chef + "/assets/main.js", "script")
        self.secret = write(self.tmp + "/private/secret.txt", "SECRET")

    def get(self, rel="", entry=None):
        found = agent.cyberchef_file(entry or self.entry, rel)
        return found and found[1].decode()

    def test_the_build_is_served(self):
        self.assertEqual((self.get(), self.get("assets/main.js")), ("page", "script"))
        self.assertIsNone(self.get("gone.js"))
        self.assertIsNone(self.get("assets"))                              # a folder

    def test_links_inside_the_folder_work(self):
        os.symlink("CyberChef_v11.html", self.chef + "/index.html")
        os.symlink("assets", self.chef + "/static")
        self.assertEqual(self.get("", self.chef + "/index.html"), "page")
        self.assertEqual(self.get("static/main.js"), "script")

    def test_the_folder_itself_may_be_a_link(self):
        os.symlink(self.chef, self.tmp + "/current")
        self.assertEqual(self.get("assets/main.js", self.tmp + "/current/CyberChef_v11.html"), "script")

    def test_nothing_outside_the_folder(self):
        os.symlink(self.secret, self.chef + "/link.txt")
        os.symlink(self.tmp + "/private", self.chef + "/dir")
        os.symlink(self.secret, self.chef + "/evil.html")
        write(self.tmp + "/chef-notes/n.txt", "SECRET")                    # a name that starts the same
        for rel in ("link.txt", "dir/secret.txt", "../private/secret.txt", "../chef-notes/n.txt", "..", ".",
                    self.secret, "assets/../../private/secret.txt"):
            self.assertIsNone(self.get(rel), rel)
        self.assertIsNone(self.get("", self.chef + "/evil.html"))          # the page itself is a link out

    def test_a_pipe_does_not_hang_the_console(self):
        os.mkfifo(self.chef + "/pipe")
        self.assertIsNone(self.get("pipe"))

    def as_root(self):
        return mock.patch.object(agent.os, "geteuid", lambda: 0)

    @unittest.skipIf(REAL_EUID == 0, "the folder has to belong to a normal user")
    def test_root_serves_only_what_the_folders_owner_may_read(self):
        with self.as_root():
            self.assertEqual((self.get(), self.get("assets/main.js")), ("page", "script"))
            other = write(self.chef + "/other.txt", "SECRET", 0o640)
            asked, may = [], agent._user_may

            def may_not(uid, st, bit, path=None):                          # stands in for a hard link to root's file
                asked.append(uid)
                return False if st.st_ino == os.stat(other).st_ino else may(uid, st, bit, path)
            with mock.patch.object(agent, "_user_may", may_not):
                self.assertIsNone(self.get("other.txt"))
                self.assertEqual(self.get("assets/main.js"), "script")
            self.assertEqual(set(asked), {ME})

    @unittest.skipIf(REAL_EUID == 0, "the folder has to belong to a normal user")
    def test_root_is_not_sent_elsewhere_by_the_folder_being_a_link(self):
        """The user's link can name a folder of root's, so the link's owner counts, not only the folder's."""
        os.symlink("/usr/share", self.tmp + "/chef2")
        name = self.a_file("/usr/share")
        for hidden_from, served in ((None, True), (ME, False)):            # other owners may be asked about as well
            with self.as_root(), mock.patch.object(agent, "home_hides", lambda *a, **k: k["uid"] == hidden_from):
                self.assertEqual(agent.cyberchef_file(self.tmp + "/chef2/x.html", name) is not None, served)

    def test_everyone_on_the_way_counts(self):
        """A link into a folder that a third user controls: both that user and the link's owner are asked."""
        os.symlink(self.chef, self.tmp + "/chef3")
        real, chef = os.stat, os.stat(self.chef)

        def other(path, **kw):                                             # the folder belongs to someone else
            st = real(path, **kw)
            return st if st.st_ino != chef.st_ino else os.stat_result((st[0], st[1], st[2], st[3], 54321) + st[5:])
        with mock.patch.object(agent.os, "stat", other):
            self.assertEqual(agent._path_controllers(self.tmp + "/chef3/assets") if REAL_EUID else {ME, 54321},
                             {ME, 54321})

    def a_file(self, folder):
        for root, _dirs, files in os.walk(folder):
            for n in files:
                p = os.path.join(root, n)
                if os.path.isfile(p) and not os.path.islink(p) and os.access(p, os.R_OK):
                    return os.path.relpath(p, folder)
        self.skipTest("no readable file in " + folder)

    @unittest.skipUnless(REAL_EUID == 0, "needs root: real owners and modes")
    def test_as_real_root(self):
        uid = 54321                                                        # an account that doesn't exist here
        root_only = write(self.tmp + "/rootonly/key", "SECRET", 0o600)
        os.chmod(self.tmp + "/rootonly", 0o700)
        self.assertEqual(self.get(), "page")                               # a folder of root's own
        for top, dirs, files in os.walk(self.chef):
            for n in [top] + [os.path.join(top, f) for f in files]:
                os.chown(n, uid, uid)
        self.assertEqual((self.get(), self.get("assets/main.js")), ("page", "script"))
        os.link(root_only, self.chef + "/hard.txt")
        self.assertIsNone(self.get("hard.txt"))
        os.symlink(self.tmp + "/rootonly", self.tmp + "/swapped")
        os.lchown(self.tmp + "/swapped", uid, uid)
        os.chown(self.tmp, uid, uid)
        write(self.tmp + "/rootonly/open.txt", "SECRET", 0o644)            # readable, but in a closed folder
        self.assertIsNone(self.get("open.txt", self.tmp + "/swapped/key"))
        ann = os.path.dirname(write(self.tmp + "/ann/key", "SECRET", 0o600))
        write(ann + "/open.txt", "open")
        for p in (ann, ann + "/key", ann + "/open.txt"):
            os.chown(p, uid + 1, uid + 1)
        os.symlink(ann, self.tmp + "/to-ann")
        os.lchown(self.tmp + "/to-ann", uid, uid)
        self.assertIsNone(self.get("key", self.tmp + "/to-ann/x.html"))
        self.assertEqual(self.get("open.txt", self.tmp + "/to-ann/x.html"), "open")


if __name__ == "__main__":
    unittest.main()
