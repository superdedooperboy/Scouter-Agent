#!/usr/bin/env python3
"""The Linux service's own checkout, and updating it (1.18).

The Linux agent lives in the linux/ folder of the repository both agents share, so the service keeps a clone beside
its data (/opt/scouter/src) with links to the code in /opt/scouter/agent. Covers: a fresh install, an upgrade of a
1.17.3 install (three copied files) and of a service from when this agent had its own repository, keeping data;
a later reinstall; a copy without git; and a signed update of the installed service, with an unsigned one refused
and a bad one rolled back. Also the user folders only the Linux sensors look in.

Real git repositories in scratch folders, a throwaway signing key, no systemd, no root, no network. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

FILES = ("agent.py", "index.html", "attack-data.json", "worldmap.json")
ENV = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null", GIT_TERMINAL_PROMPT="0")


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                          check=True, capture_output=True, text=True, env=ENV).stdout.strip()


def read(path):
    with open(path) as f:
        return f.read()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


@unittest.skipUnless(shutil.which("git"), "needs git")
class Installed(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {k: ENV[k] for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM")})
        p.start()
        self.addCleanup(p.stop)
        self.repo = self.tmp + "/repo"
        os.mkdir(self.repo)
        git(self.repo, "init", "-q", "-b", "main")
        self.commit("v1")
        self.root = self.tmp + "/host"
        self.data, self.src = self.root + agent.SERVICE_DIR, self.root + agent.SERVICE_SRC

    def commit(self, text, sign=None):
        for name in FILES:
            write("%s/linux/%s" % (self.repo, name), text)
        if not os.path.exists(self.repo + "/release-signers"):
            write(self.repo + "/release-signers", "nobody ssh-ed25519 AAAA\n")
            shutil.copy(self.repo + "/release-signers", self.repo + "/linux/release-signers")
        git(self.repo, "add", "-A")
        sign = ["-c", "gpg.format=ssh", "-c", "user.signingkey=" + sign] if sign else []
        git(self.repo, *sign, "commit", "-q", "-m", text, *(["-S"] if sign else ["--no-gpg-sign"]))
        return git(self.repo, "rev-parse", "HEAD")

    def install(self, src=None):
        inst = agent.ServiceInstaller(root=self.root)
        return inst, inst.install_code(src or self.repo + "/linux")

    def running(self):
        """The text of the code the service runs."""
        return {read(os.path.join(self.data, n)) for n in FILES}


class InstallTests(Installed):
    def test_a_fresh_install_has_its_own_checkout(self):
        self.install()
        self.assertEqual(self.running(), {"v1"})
        self.assertEqual(agent.checkout_of(os.path.dirname(os.path.realpath(self.data + "/agent.py"))), self.src)
        self.assertFalse(os.readlink(self.data + "/agent.py").startswith("/"))

    def test_reinstalling_upgrades_and_never_goes_back(self):
        self.install()
        old = git(self.repo, "rev-parse", "HEAD")
        self.commit("v2")
        self.install()
        self.assertEqual(self.running(), {"v2"})
        git(self.repo, "reset", "-q", "--hard", old)
        self.assertIn("already current", self.install()[1])
        self.assertEqual(self.running(), {"v2"})

    def test_a_three_file_install_is_upgraded_and_keeps_its_data(self):
        for name in FILES[:3]:
            write(os.path.join(self.data, name), "1.17.3")
        write(self.data + "/response-state.json", '{"active": {}}')
        self.install()
        self.assertEqual(self.running(), {"v1"})
        self.assertEqual(read(self.data + "/response-state.json"), '{"active": {}}')

    def test_an_install_from_the_agents_own_old_repository(self):
        git(self.tmp, "clone", "-q", self.repo, self.data)
        write(self.data + "/incidents.json", "[]")
        self.install()
        self.assertFalse(os.path.exists(self.data + "/.git"))
        self.assertEqual(self.running(), {"v1"})
        self.assertTrue(os.path.exists(self.data + "/incidents.json"))

    def test_a_copy_without_git_replaces_links_and_says_it_cant_be_updated(self):
        self.install()
        copy = self.tmp + "/copy"
        for name in FILES:
            write(os.path.join(copy, name), "copied")
        inst, _ = self.install(copy)
        self.assertEqual(self.running(), {"copied"})
        self.assertEqual(read(self.src + "/linux/agent.py"), "v1")           # a link is replaced, never written through
        self.assertIn("can't be updated", " ".join(inst.warnings))

    def test_reinstalling_from_the_installed_copy_itself(self):
        self.install()
        self.assertEqual(self.install(self.data)[1], "already current")
        self.assertEqual(self.running(), {"v1"})

    def test_a_code_file_a_later_version_adds_is_linked_at_start(self):
        self.install()
        os.remove(self.data + "/worldmap.json")
        agent.link_code_files(self.data)
        self.assertEqual(self.running(), {"v1"})
        self.assertTrue(os.path.islink(self.data + "/worldmap.json"))

    def test_checkouts_with_a_git_file_instead_of_a_folder(self):
        separate, worktree = self.tmp + "/separate", self.tmp + "/worktree"
        git(self.tmp, "clone", "-q", "--separate-git-dir", self.tmp + "/elsewhere.git", self.repo, separate)
        git(self.repo, "worktree", "add", "-q", "--detach", worktree)
        for top in (separate, worktree):
            self.assertTrue(os.path.isfile(top + "/.git"))
            self.assertEqual(agent.checkout_of(top + "/linux"), top)
            shutil.rmtree(self.root, ignore_errors=True)
            for _ in range(2):                                               # the first install, and again
                inst, _note = self.install(top + "/linux")
                self.assertEqual(inst.warnings, [])
                self.assertTrue(os.path.isdir(self.src + "/.git"))
                self.assertEqual(self.running(), {"v1"})
            shutil.move(top, top + ".gone")                                  # the service's clone stands alone
            self.assertEqual(git(self.src, "rev-parse", "HEAD"), git(self.repo, "rev-parse", "HEAD"))
            git(self.src, "fsck", "--connectivity-only")

    def test_a_git_file_that_leads_nowhere_is_not_a_checkout(self):
        write(self.tmp + "/broken/linux/agent.py", "x")
        write(self.tmp + "/broken/.git", "gitdir: /nowhere\n")
        self.assertIsNone(agent.checkout_of(self.tmp + "/broken/linux"))

    def test_a_folder_that_is_only_inside_some_other_checkout_is_not_one(self):
        write(self.repo + "/elsewhere/agent.py", "x")
        self.assertIsNone(agent.checkout_of(self.repo + "/elsewhere"))


@unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
class UpdateTests(Installed):
    def setUp(self):
        super().setUp()
        self.key = self.tmp + "/key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        pub = " ".join(read(self.key + ".pub").split()[:2])
        for d in ("", "/linux"):
            write(self.repo + d + "/release-signers", "t@example.com %s\n" % pub)
        self.v1 = self.commit("v1", self.key)
        self.install()

    def update(self):
        m = agent.MeshReporter.__new__(agent.MeshReporter)
        m._update_lock = threading.Lock()
        return m._git_update({}, command_id="c1", checkout=self.src)

    def test_a_signed_update_reaches_the_running_files_and_can_be_rolled_back(self):
        v2 = self.commit("v2", self.key)
        res = self.update()
        self.assertTrue(res["ok"], res)
        self.assertEqual((res["candidate"], res["staged"]), (v2, True))
        self.assertEqual(self.running(), {"v2"})
        self.assertEqual(agent._read_stage_record(self.src)["new_sha"], v2)
        self.assertTrue(agent._rollback_checkout(self.src, self.v1)[0])
        self.assertEqual(self.running(), {"v1"})

    def test_an_unsigned_update_changes_nothing(self):
        self.commit("v2")
        res = self.update()
        self.assertFalse(res["ok"])
        self.assertIn("rejected", res["error"])
        self.assertEqual(self.running(), {"v1"})

    def test_an_update_that_brings_its_own_signer_changes_nothing(self):
        other = self.tmp + "/other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other], check=True)
        pub = " ".join(read(other + ".pub").split()[:2])
        for d in ("", "/linux"):
            write(self.repo + d + "/release-signers", "t@example.com %s\n" % pub)
        self.commit("v2", other)
        self.assertFalse(self.update()["ok"])
        self.assertEqual(self.running(), {"v1"})


class UserFolders(unittest.TestCase):
    """Autostart entries, systemd user units and generators in every user's home."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.homes = [(self.tmp + "/root", None)]
        for p in (mock.patch.object(agent, "user_homes", lambda: list(self.homes)),
                  mock.patch.object(agent, "AUTOSTART_DIRS", []), mock.patch.object(agent, "GENERATOR_GLOBS", []),
                  mock.patch.object(agent, "SYSTEM_UNIT_DIRS", []), mock.patch.object(agent, "USER_UNIT_DIRS", [])):
            p.start()
            self.addCleanup(p.stop)

    def autostart(self, user, name):
        write("%s/%s/.config/autostart/%s.desktop" % (self.tmp, user, name),
              "[Desktop Entry]\nName=%s\nExec=/tmp/.x/%s\n" % (name, name))

    def scan(self):
        c = agent.PersistenceCollector(baseline_file=self.tmp + "/p.json")
        c._collect()
        return json.dumps(c.snapshot())

    def test_a_home_seen_for_the_first_time_is_learned_quietly(self):
        self.autostart("root", "mine")
        self.scan()
        self.autostart("ann", "old")
        self.homes.append((self.tmp + "/ann", os.getuid()))
        self.assertNotIn("old", self.scan())
        self.autostart("ann", "fresh")
        got = self.scan()
        self.assertIn("fresh", got)
        self.assertNotIn('"old', got)

    def test_user_units_of_every_home(self):
        self.homes.append((self.tmp + "/ann", os.getuid()))
        write(self.tmp + "/ann/.config/systemd/user/beacon.service", "[Service]\nExecStart=/tmp/beacon\n")
        with mock.patch.object(agent, "run", lambda *_a, **_k: (1, "", "")):
            jobs = agent.collect_persistence()
        mine = [j for j in jobs if "beacon" in str(j)]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["owner"], "user")


if __name__ == "__main__":
    unittest.main()
