#!/usr/bin/env python3
"""Whose files the sensors look at (1.18).

Installed as a service the agent runs as root, whose own home folder holds nothing of interest. Covers: every real
user's home folder is looked in, and only as root; a link planted in a user's home does not show what that user
could not read; two users with the same MCP server each keep their own; what a home folder holds the first time it
is looked in is learned quietly after an upgrade.
The same file lives in both agents' test folders.

Everything runs against scratch folders. Pure stdlib.
    python3 -m unittest discover -s tests -v
"""
import json
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

ME, OTHER = os.getuid(), 54321           # OTHER: an account that doesn't exist here


def write(path, text="x", mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


class Homes(unittest.TestCase):
    """A root agent whose own home is <tmp>/root, with two users. The files are really the test's own."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.own, self.ann, self.bob = [os.path.join(self.tmp, n) for n in ("root", "ann", "bob")]
        for d in (self.own, self.ann, self.bob):
            os.mkdir(d)
        self.users = [(self.ann, ME), (self.bob, ME)]
        for p in (mock.patch.object(agent.os, "geteuid", lambda: 0),
                  mock.patch.dict(os.environ, {"HOME": self.own}),
                  mock.patch.dict(agent._USER_HOMES, {"at": None, "homes": []}),
                  mock.patch.dict(agent._AI_PROJECT_ROOTS_CACHE, {"ts": 0, "roots": []}),
                  mock.patch.object(agent, "_find_user_homes", lambda: list(self.users))):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("XDG_CONFIG_HOME", None)

    def forget(self):
        agent._USER_HOMES["at"] = None
        agent._AI_PROJECT_ROOTS_CACHE.update(ts=0, roots=[])


class Discovery(Homes):
    def test_root_looks_in_every_home_its_own_first(self):
        self.assertEqual(agent.home_dirs(), [self.own, self.ann, self.bob])

    def test_a_normal_user_looks_in_their_own_only(self):
        with mock.patch.object(agent.os, "geteuid", lambda: 501):
            self.assertEqual(agent.home_dirs(), [self.own])

    def test_a_path_belongs_to_the_home_it_is_under(self):
        self.assertEqual(agent.home_of(self.ann + "/x")[0], self.ann)
        self.assertEqual(agent.home_of(self.ann + "ie/x")[0], self.own)      # a longer name is another folder
        self.assertEqual(agent.home_of("/etc/hosts")[0], self.own)
        self.assertEqual(agent.home_of(None)[0], self.own)

    def test_mcp_configs_and_projects_of_every_home(self):
        cfg = write(self.ann + "/.claude.json", "{}")
        os.makedirs(self.bob + "/dev/app/.git")
        paths = [p for p, _c, _s in agent._mcp_config_paths()]
        self.assertIn(cfg, paths)
        self.assertIn(self.bob + "/dev/app/.mcp.json", paths)


class FindHomes(unittest.TestCase):
    def find(self, accounts):
        with mock.patch.object(agent.pwd, "getpwall", lambda: accounts), \
                mock.patch.object(agent.os, "listdir", lambda _p: []):
            return agent._find_user_homes()

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_only_a_folder_its_user_owns(self):
        st = os.stat(self.tmp)
        acct = [types.SimpleNamespace(pw_dir=self.tmp, pw_uid=1234)]
        fake = types.SimpleNamespace(st_uid=1234, st_mode=st.st_mode, st_dev=1, st_ino=2, st_mtime=3)
        with mock.patch.object(agent.os, "stat", lambda *_a, **_k: fake):
            self.assertEqual(self.find(acct), [(self.tmp, 1234)])
            fake.st_uid = 0
            self.assertEqual(self.find(acct), [])

    def test_service_accounts_and_the_root_folder_are_left_out(self):
        fake = types.SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=2, st_mtime=3)
        for home, uid in (("/var/lib/svc", 33), ("/nonexistent/x", 65534), ("/", 1234), ("/home", 1234)):
            fake.st_uid = uid
            with mock.patch.object(agent.os, "stat", lambda *_a, **_k: fake):
                self.assertEqual(self.find([types.SimpleNamespace(pw_dir=home, pw_uid=uid)]), [], home)


class Hidden(Homes):
    """ann's account can't read the test's files unless their mode says so."""

    def setUp(self):
        super().setUp()
        self.users = [(self.ann, OTHER), (self.bob, ME)]

    def hidden(self, path):
        return agent.home_hides(path, os.stat(path))

    def test_a_link_to_a_file_only_root_can_read(self):
        secret = write(self.own + "/secret.json", '{"a": 1}', 0o600)
        link = self.ann + "/.claude.json"
        os.symlink(secret, link)
        self.assertTrue(self.hidden(link))
        self.assertIsNone(agent._sc_open_regular(link))
        self.assertIsNone(agent._read_json_lenient(link))
        self.assertEqual(agent._nhi_read_lines(link), [])
        self.assertIsNotNone(agent._read_json_lenient(secret))               # root's own view is unchanged

    def test_a_readable_file_behind_a_folder_the_user_cant_enter(self):
        write(self.own + "/open.json", "{}", 0o644)
        os.chmod(self.own, 0o700)
        os.symlink(self.own, self.ann + "/proj")
        self.assertTrue(self.hidden(self.ann + "/proj/open.json"))

    def test_a_link_to_a_file_everyone_can_read(self):
        os.symlink("/etc/hosts", self.ann + "/hosts")
        self.assertFalse(self.hidden(self.ann + "/hosts"))

    def test_a_users_own_files_are_never_hidden(self):
        self.assertFalse(self.hidden(write(self.bob + "/private", mode=0o600)))

    def test_group_permission_counts_only_for_members(self):
        st = types.SimpleNamespace(st_uid=0, st_gid=77, st_mode=0o640)
        with mock.patch.object(agent.pwd, "getpwuid", lambda _u: types.SimpleNamespace(pw_name="ann", pw_gid=5)):
            with mock.patch.object(agent.os, "getgrouplist", lambda *_a: [5, 77]):
                self.assertTrue(agent._user_may(OTHER, st, 4))
                st.st_mode = 0o604                                           # the group is denied what others get
                self.assertFalse(agent._user_may(OTHER, st, 4))
            with mock.patch.object(agent.os, "getgrouplist", lambda *_a: [5]):
                st.st_mode = 0o640
                self.assertFalse(agent._user_may(OTHER, st, 4))

    def test_a_link_doesnt_hide_another_users_instruction_file(self):
        real = write(self.bob + "/CLAUDE.md", "be nice", 0o600)
        os.symlink(real, self.ann + "/CLAUDE.md")
        with mock.patch.object(agent, "AI_CONTEXT_FILES", [("CLAUDE.md", "Claude Code")]):
            got = agent.AISurfaceCollector(enabled=False, baseline_file=self.tmp + "/b.json")._gather_context()
        self.assertEqual([c["path"] for c in got], [real])


class SameServerTwoUsers(unittest.TestCase):
    def test_a_process_is_bound_to_its_own_users_entry(self):
        servers = [(k, {"command": "npx", "args": ["tool-mcp"]}, ["tool-mcp"]) for k in ("ann", "bob", "shared")]
        procs = {10: {"cmdline": "node tool-mcp", "ppid": 1, "uid": 1001},
                 20: {"cmdline": "node tool-mcp", "ppid": 1, "uid": 1002},
                 30: {"cmdline": "node tool-mcp", "ppid": 1, "uid": 0}}
        _, roots = agent.sc_bind_processes(servers, procs, owners={"ann": 1001, "bob": 1002, "shared": None})
        self.assertEqual(roots, {"ann": [10], "bob": [20], "shared": [30]})


class QuietLearning(Homes):
    def new(self):
        self.forget()
        c = agent.AISurfaceCollector(enabled=True, baseline_file=self.tmp + "/ai.json", policy_file=None)
        with mock.patch.object(agent, "collect_processes", lambda: {}), \
                mock.patch.object(agent, "collect_network", lambda: {}), \
                mock.patch.object(c, "_endpoint_ip_map", lambda: {}):
            c._collect()
        return sorted(x["path"] for x in c.inv["context"] if x.get("new"))

    def test_an_upgrade_doesnt_report_what_users_already_had(self):
        write(self.own + "/CLAUDE.md", "r")
        write(self.ann + "/CLAUDE.md", "a")
        with open(self.tmp + "/ai.json", "w") as f:                          # as 1.17.3 left it: root's home only
            json.dump({"context": {self.own + "/AGENTS.md": "0" * 64}, "mcp": [], "nhi": [], "access": [], "dest": []}, f)
        self.assertEqual(self.new(), [self.own + "/CLAUDE.md"])
        with open(self.tmp + "/ai.json") as f:
            self.assertEqual(json.load(f)["homes"], sorted([self.own, self.ann, self.bob]))
        write(self.bob + "/CLAUDE.md", "b")                                  # from now on it is news
        self.assertEqual(self.new(), [self.bob + "/CLAUDE.md"])


class Downloads(Homes):
    def test_every_users_folder_and_no_news_on_first_sight(self):
        write(self.ann + "/Downloads/old.bin")
        w = agent.DownloadsWatcher(None)
        w.scan()
        write(self.ann + "/Downloads/new.bin")
        carl = os.path.join(self.tmp, "carl")
        write(carl + "/Downloads/his.bin")
        self.users.append((carl, ME))
        self.forget()
        w.scan()
        self.assertEqual({f["name"]: f["baseline"] for f in w.snapshot()},
                         {"old.bin": True, "new.bin": False, "his.bin": True})

    def test_a_given_folder_is_the_only_one(self):
        write(self.ann + "/Downloads/a.bin")
        write(self.tmp + "/drop/b.bin")
        w = agent.DownloadsWatcher(None, dirs=[self.tmp + "/drop"])
        w.scan()
        self.assertEqual([f["name"] for f in w.snapshot()], ["b.bin"])


@unittest.skipUnless(hasattr(agent, "plistlib"), "macOS sensors")
class MacSensors(Homes):
    def grants(self, folder, *clients):
        path = os.path.join(folder, "Library", "Application Support", "com.apple.TCC", "TCC.db")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        con = agent.sqlite3.connect(path)
        con.execute("CREATE TABLE IF NOT EXISTS access (service, client, client_type, auth_value, last_modified)")
        con.executemany("INSERT INTO access VALUES ('kTCCServiceAccessibility', ?, 0, 2, 1)", [(c,) for c in clients])
        con.commit()
        con.close()
        return path

    def test_a_users_grants_are_learned_first_and_reported_after(self):
        mine = self.grants(self.own, "com.root.app")
        self.grants(self.ann, "com.ann.old")

        def scan():
            c = agent.TCCCollector(baseline_file=self.tmp + "/tcc.json")
            c._collect()
            return json.dumps(c.snapshot())
        with mock.patch.object(agent, "TCC_USER_DB", mine), \
                mock.patch.object(agent, "TCC_SYSTEM_DB", self.tmp + "/none.db"):
            key = next(iter(self.keys(scan)))
            with open(self.tmp + "/tcc.json", "w") as f:                     # as 1.17.3 left it
                json.dump({"keys": [key]}, f)
            self.assertNotIn("com.ann.old", scan())
            self.grants(self.ann, "com.ann.fresh")
            got = scan()
        self.assertIn("com.ann.fresh", got)
        self.assertNotIn("com.ann.old", got)

    def keys(self, scan):
        scan()
        with open(self.tmp + "/tcc.json") as f:
            return [k for k in json.load(f)["keys"] if "com.root.app" in k]

    def test_launch_agents_of_every_user_come_last(self):
        for home, name in ((self.own, "rootjob"), (self.ann, "annjob")):
            path = home + "/Library/LaunchAgents/%s.plist" % name
            os.makedirs(os.path.dirname(path))
            with open(path, "wb") as f:
                agent.plistlib.dump({"Label": name, "ProgramArguments": ["/tmp/x"]}, f)
        with mock.patch.object(agent, "run", lambda *_a, **_k: (1, "", "")):
            jobs = [str(j) for j in agent.collect_persistence()]
        at = {n: i for i, j in enumerate(jobs) for n in ("rootjob", "annjob") if n in j}
        self.assertEqual(at["annjob"], len(jobs) - 1)
        self.assertLess(at["rootjob"], at["annjob"])


@unittest.skipUnless(hasattr(agent, "plistlib"), "macOS response")
class DisableLoginItem(Homes):
    def test_another_users_item_is_stopped_in_their_session(self):
        self.users = [(self.ann, 501)]
        path = write(self.ann + "/Library/LaunchAgents/x.plist")
        calls = []
        r = types.SimpleNamespace(_audit=lambda *_a: None)
        with mock.patch.object(agent.subprocess, "run", lambda cmd, **_k: calls.append(cmd)
                               or types.SimpleNamespace(returncode=1, stdout="", stderr="no")):
            agent.Responder._act_launchd(r, "disable_job", {}, {"path": path})
        self.assertEqual(calls, [["launchctl", "bootout", "gui/501", path]])


class SharedBlock(unittest.TestCase):
    def test_both_agents_carry_the_same_block(self):
        root = AGENT_DIR if os.path.isdir(os.path.join(AGENT_DIR, "linux")) else os.path.dirname(AGENT_DIR)
        blocks = []
        for path in (os.path.join(root, "agent.py"), os.path.join(root, "linux", "agent.py")):
            if not os.path.isfile(path):
                self.skipTest("the other agent isn't here")
            with open(path, encoding="utf-8") as f:
                text = f.read()
            blocks.append(text[text.index("# >>> user homes"):text.index("# <<< user homes")])
        self.assertEqual(blocks[0], blocks[1])


if __name__ == "__main__":
    unittest.main()
