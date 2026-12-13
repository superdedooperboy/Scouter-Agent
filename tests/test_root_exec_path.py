"""A root agent must never run a program another user can replace.

The macOS service used to start with Homebrew's bin directory first on PATH. That directory belongs to the
user who installed Homebrew, so a `ps` placed there ran as root on the next pass. These tests cover the PATH
rebuild at startup, the tools that live outside the system directories, Apple's developer-tool stubs, and
symlinks that can be repointed between the check and the run. The same file lives in both agents' folders.

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)
MAC = os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py"))
SYSTEM = os.pathsep.join(agent.ROOT_SYSTEM_PATH)


def script(path, body="echo PLANTED"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("#!/bin/sh\n%s\n" % body)
    os.chmod(path, 0o755)
    return path


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = os.path.realpath(self._tmp.name)
        self.brew = os.path.join(self.tmp, "brew", "bin")        # owned by the user running the tests
        os.makedirs(self.brew)
        self.addCleanup(setattr, agent, "_TOOL_DIRS", agent._TOOL_DIRS)

    def harden(self, path, controller=None, platform="linux", **env):
        env["PATH"] = path
        notes = agent.harden_exec_env(env, euid=0, controller=controller, platform=platform)
        return env, notes


class SharedBlock(unittest.TestCase):
    def test_both_agents_carry_the_same_block(self):
        pat = re.compile(r"^# >>> root exec path.*?^# <<< root exec path\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1])

    def test_main_rebuilds_path_before_anything_else(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            body = f.read().split("\ndef main():\n", 1)[1]
        self.assertTrue(body.lstrip().startswith("exec_notes = harden_exec_env()"))


class Path(Base):
    def test_a_directory_another_user_controls_is_dropped(self):
        env, notes = self.harden(self.brew + ":" + SYSTEM)
        self.assertEqual(env["PATH"], SYSTEM)
        self.assertIn(self.brew, notes[0])

    def test_system_directories_come_first_and_safe_extras_are_kept(self):
        env, notes = self.harden(self.brew + ":" + SYSTEM, controller=lambda p: None)
        self.assertEqual(env["PATH"], SYSTEM + ":" + self.brew)
        self.assertEqual(notes, [])

    def test_relative_and_empty_entries_are_dropped(self):
        env, _ = self.harden(":.:bin:" + SYSTEM, controller=lambda p: None)
        self.assertEqual(env["PATH"], SYSTEM)

    def test_a_kept_directory_is_stored_resolved(self):
        link = os.path.join(self.tmp, "link")
        os.symlink(self.brew, link)
        env, _ = self.harden(link, controller=lambda p: None)
        self.assertEqual(env["PATH"], SYSTEM + ":" + self.brew)

    def test_no_path_at_all_still_gives_the_system_directories(self):
        env = {}
        agent.harden_exec_env(env, euid=0, platform="linux")
        self.assertEqual(env["PATH"], SYSTEM)

    def test_not_root_changes_nothing(self):
        env = {"PATH": self.brew}
        self.assertEqual(agent.harden_exec_env(env, euid=501), [])
        self.assertEqual(env, {"PATH": self.brew})
        self.assertIsNone(agent._TOOL_DIRS)

    def test_a_restart_still_finds_tools_outside_the_safe_path(self):
        env, _ = self.harden(self.brew + ":" + SYSTEM)
        agent._TOOL_DIRS = None
        agent.harden_exec_env(env, euid=0, platform="linux")      # what a re-exec does, with the env it inherits
        self.assertEqual(env["PATH"], SYSTEM)
        self.assertIn(self.brew, agent._TOOL_DIRS)

    def test_a_planted_ps_is_not_run(self):
        """The attack itself, in a fresh process: run() by bare name with the planted directory first."""
        script(os.path.join(self.brew, "ps"))
        code = ("import sys; sys.path.insert(0, %r); import agent\n"
                "if sys.argv[1] == 'fixed': agent.harden_exec_env(euid=0)\n"
                "print(agent.run(['ps', '-p', '1', '-o', 'pid='])[1].strip())" % AGENT_DIR)

        def out(mode):
            env = dict(os.environ, PATH=self.brew + ":" + SYSTEM)
            env.pop(agent.TOOL_PATH_ENV, None)
            r = subprocess.run([sys.executable, "-c", code, mode], env=env, capture_output=True, text=True, timeout=60)
            lines = r.stdout.strip().splitlines()
            self.assertTrue(lines, "ps printed nothing (exit %d): %s" % (r.returncode, r.stderr))
            return lines[-1]
        self.assertEqual(out("as-started"), "PLANTED")
        self.assertEqual(out("fixed"), "1")


class Tools(Base):
    """Tools outside the system directories are still found, and run as whoever controls them."""

    def setUp(self):
        super().setUp()
        self.demoted = []
        for name, new in (("_pqc_run_demoted", lambda cmd, uid, timeout: self.demoted.append((cmd, uid)) or (0, "", "")),
                          ("run", lambda cmd, timeout=15, env=None: self.ran.append(cmd) or (0, "", ""))):
            self.addCleanup(setattr, agent, name, getattr(agent, name))
            setattr(agent, name, new)
        self.ran = []
        self.addCleanup(setattr, agent.os, "geteuid", agent.os.geteuid)

    def as_root(self):
        self.harden(self.brew + ":" + SYSTEM)
        agent.os.geteuid = lambda: 0

    def test_found_but_not_on_path(self):
        gh = script(os.path.join(self.brew, "gh"))
        self.as_root()
        self.assertEqual(agent.find_tool("gh"), gh)

    def test_gh_runs_as_its_owner(self):
        gh = script(os.path.join(self.brew, "gh"))
        self.as_root()
        agent.probe_github_scopes("1")
        self.assertEqual(self.ran, [])
        self.assertEqual(self.demoted, [([gh, "auth", "status"], os.getuid())])

    def test_velociraptor_another_user_controls_is_not_used_as_root(self):
        vr = agent.VelociraptorManager.__new__(agent.VelociraptorManager)
        vr._explicit_bin = None
        vr.managed_path = lambda: os.path.join(self.tmp, "none")
        planted = script(os.path.join(self.brew, "velociraptor"))
        self.harden(self.brew)
        agent._TOOL_DIRS = [self.brew]
        self.assertEqual(vr.find_binary(), planted)               # a user's own agent may use their copy
        agent.os.geteuid = lambda: 0
        self.assertIsNone(vr.find_binary())

    def test_package_inventory_never_runs_a_user_tool_as_root(self):
        npm = script(os.path.join(self.brew, "npm"))
        self.as_root()
        if MAC:
            self.addCleanup(setattr, agent, "_console_user", agent._console_user)
            agent._console_user = lambda: "alice"
        agent._npm_global_packages()
        if MAC:                                                    # runs as the logged-in user, with their tools
            self.assertEqual(self.ran[0][:6], ["sudo", "-n", "-u", "alice", "-H", "/usr/bin/env"])
            self.assertIn(self.brew, self.ran[0][6])
            self.assertEqual(self.ran[0][7], npm)
        else:
            self.assertEqual(self.ran, [])
            self.assertEqual(self.demoted[0][1], os.getuid())


class DeveloperTools(Base):
    """macOS: /usr/bin/git runs the selected Xcode, which may belong to a user."""

    def setUp(self):
        super().setUp()
        self.xcode, self.clt = os.path.join(self.tmp, "Xcode"), os.path.join(self.tmp, "CLT")
        os.makedirs(self.xcode)
        for name, new in (("MAC_XCODE_LINK", os.path.join(self.tmp, "link")), ("MAC_CLT_DIR", self.clt)):
            self.addCleanup(setattr, agent, name, getattr(agent, name))
            setattr(agent, name, new)

    def test_a_users_xcode_is_replaced_by_apples_tools(self):
        os.symlink(self.xcode, agent.MAC_XCODE_LINK)
        os.makedirs(self.clt)
        env, notes = self.harden(SYSTEM, controller=lambda p: 501, platform="darwin")
        self.assertEqual(env["DEVELOPER_DIR"], self.clt)
        self.assertIn("Command Line Tools for git", notes[-1])

    def test_without_apples_tools_git_fails_closed(self):
        os.symlink(self.xcode, agent.MAC_XCODE_LINK)
        env, notes = self.harden(SYSTEM, controller=lambda p: 501, platform="darwin")
        self.assertEqual(env["DEVELOPER_DIR"], self.clt)           # a path that isn't there: the stub refuses
        self.assertIn("git is unavailable", notes[-1])

    def test_a_root_owned_selection_is_left_alone(self):
        os.symlink(self.xcode, agent.MAC_XCODE_LINK)
        env, notes = self.harden(SYSTEM, controller=lambda p: None, platform="darwin")
        self.assertNotIn("DEVELOPER_DIR", env)
        self.assertEqual(notes, [])


class Links(Base):
    """A link another user can repoint is theirs, even while it leads to a root-owned program."""

    def test_link_in_a_users_directory(self):
        link = os.path.join(self.brew, "tool")
        os.symlink("/bin/sh", link)
        self.assertEqual(agent.pqc_exec_controller(link), os.getuid())

    def test_link_in_the_middle_of_the_path(self):
        link = os.path.join(self.tmp, "dir")
        os.symlink("/bin", link)
        self.assertEqual(agent.pqc_exec_controller(os.path.join(link, "sh")), os.getuid())

    def test_dotdot_through_a_users_directory(self):
        up = "/".join([".."] * (self.brew.count("/")))
        self.assertEqual(agent.pqc_exec_controller(os.path.join(self.brew, up, "bin", "sh")), os.getuid())

    def test_a_users_link_in_a_sticky_directory(self):
        if os.stat("/tmp").st_uid != 0 or not os.stat("/tmp").st_mode & stat.S_ISVTX:
            self.skipTest("/tmp is not a root-owned sticky directory here")
        link = tempfile.mktemp(prefix="scouter-link-", dir="/tmp")
        os.symlink("/bin/sh", link)
        self.addCleanup(os.remove, link)
        self.assertEqual(agent.pqc_exec_controller(link), os.getuid())

    def test_link_loop_cannot_be_inspected(self):
        a, b = os.path.join(self.tmp, "a"), os.path.join(self.tmp, "b")
        os.symlink(a, b)
        os.symlink(b, a)
        self.assertNotEqual(agent.pqc_exec_controller(a), None)

    def test_system_links_are_still_trusted(self):
        for p in ("/bin/sh", "/etc/hosts", "/usr/bin/../bin/env"):
            self.assertIsNone(agent.pqc_exec_controller(p), p)


@unittest.skipUnless(MAC, "the macOS service definition")
class Service(unittest.TestCase):
    def test_new_installs_list_system_directories_first(self):
        self.assertTrue(agent.SERVICE_PATH_ENV.startswith(SYSTEM + ":"))

    @unittest.skipUnless(sys.platform == "darwin", "needs a Mac's system directories")
    def test_every_bare_command_exists_in_the_system_directories(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        names = set(re.findall(r'\b(?:run|run_privileged|subprocess\.run|subprocess\.Popen)\(\s*\[\s*"([\w.-]+)"', src))
        self.assertGreater(len(names), 25)
        missing = {n for n in names if not agent.shutil.which(n, path=SYSTEM)}
        self.assertEqual(missing, set())


if __name__ == "__main__":
    unittest.main()
