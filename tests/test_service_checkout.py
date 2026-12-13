#!/usr/bin/env python3
"""The service's own checkout when it's installed from one that has a .git file instead of a folder: a linked worktree,
or a clone whose git data is kept elsewhere (1.18). The Linux agent's twin is test_service_update.py.

Real git repositories in scratch folders, no launchd, no root, no network. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402

ENV = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                          check=True, capture_output=True, text=True, env=ENV).stdout.strip()


@unittest.skipUnless(shutil.which("git"), "needs git")
class GitFile(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.repo = self.tmp + "/repo"
        os.mkdir(self.repo)
        git(self.repo, "init", "-q", "-b", "main")
        for name in agent.SERVICE_CODE_FILES:
            with open(os.path.join(self.repo, name), "w") as f:
                f.write("v1")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "v1", "--no-gpg-sign")

    def test_the_service_gets_its_own_clone(self):
        separate, worktree = self.tmp + "/separate", self.tmp + "/worktree"
        git(self.tmp, "clone", "-q", "--separate-git-dir", self.tmp + "/elsewhere.git", self.repo, separate)
        git(self.repo, "worktree", "add", "-q", "--detach", worktree)
        for i, top in enumerate((separate, worktree)):
            self.assertTrue(os.path.isfile(top + "/.git"))
            inst = agent.ServiceInstaller(root="%s/host%d" % (self.tmp, i))
            for _ in range(2):                                               # the first install, and again
                inst.install_code(top)
                dest = inst.path(agent.SERVICE_DIR)
                self.assertTrue(os.path.isdir(dest + "/.git"))
                self.assertEqual(git(dest, "rev-parse", "HEAD"), git(self.repo, "rev-parse", "HEAD"))

    def test_a_git_file_that_leads_nowhere(self):
        with open(self.tmp + "/.git", "w") as f:
            f.write("gitdir: /nowhere\n")
        self.assertFalse(agent._has_git(self.tmp))
        os.mkdir(self.repo + "/sub")
        self.assertFalse(agent._has_git(self.repo + "/sub"))


if __name__ == "__main__":
    unittest.main()
