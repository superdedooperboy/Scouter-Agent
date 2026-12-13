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
import errno
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

ME, OTHER = os.getuid(), 54321           # OTHER: an account that doesn't exist here
REAL_EUID = os.geteuid()                 # the fixture below makes os.geteuid() answer 0 for everybody


def write(path, text="x", mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


class Homes(unittest.TestCase):
    """A root agent whose own home is <tmp>/root, with two users. The files are really the test's own."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(dir="/tmp"))          # every account can get to it
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.own, self.ann, self.bob = [os.path.join(self.tmp, n) for n in ("root", "ann", "bob")]
        for d in (self.own, self.ann, self.bob):
            os.mkdir(d)
        self.users = [(self.ann, ME), (self.bob, ME)]
        for p in (mock.patch.object(agent.os, "geteuid", lambda: 0),
                  mock.patch.dict(os.environ, {"HOME": self.own}),
                  mock.patch.dict(agent._USER_HOMES, {"at": None, "homes": [], "groups": {}}),
                  mock.patch.dict(agent._AI_PROJECT_ROOTS_CACHE, {"ts": 0, "roots": []}),
                  mock.patch.object(agent, "_find_user_homes", lambda: list(self.users))):
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("XDG_CONFIG_HOME", None)

    def forget(self):
        agent._USER_HOMES.update(at=None, groups={})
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

    @unittest.skipIf(ME == 0, "root can read everything")
    @staticmethod
    def really_open(path):
        try:
            with open(path):
                return "opened"
        except PermissionError as e:
            return errno.errorcode[e.errno]

    def what_was_there(self, f, what, how, first, hides):
        """Twice, on one Mac, the first open after an access list was set succeeded although the list denied it, and
        the next access check did not. Unexplained: keep the first answer as the failure, and say what came after."""
        after = []
        for wait in (0, 0, 0.01, 0.1, 1):
            time.sleep(wait)
            after.append("%s/%s/%s" % (self.really_open(f), "access" if os.access(f, os.R_OK) else "no access",
                                       "hidden" if agent.home_hides(f, os.stat(f)) else "shown"))
        listing = subprocess.run(["/bin/ls", "-lde" if sys.platform == "darwin" else "-ld", what],
                                 capture_output=True, text=True).stdout
        return "%s %s: first open %s, agent %s; then %s; real euid %d, simulated service euid %d\n%s" % (
            what, how, first, "hid it" if hides else "showed it", ", ".join(after), REAL_EUID, os.geteuid(), listing)

    def test_the_answer_is_what_the_owner_really_can_do(self):
        folder = self.bob + "/d"
        f = write(folder + "/f", "{}")
        st = os.stat(f)
        acls = [None] + (["everyone deny %s", "%s deny %%s" % agent.pwd.getpwuid(ME).pw_name, "nobody deny %s",
                          "%s allow %%s" % agent.pwd.getpwuid(ME).pw_name] if sys.platform == "darwin" else [])
        seen = set()
        for what, right, modes in ((f, "read", (0o600, 0o400, 0o200, 0o111, 0o000, 0o044)),
                                   (folder, "search", (0o700, 0o100, 0o600, 0o011, 0o000))):
            for mode in modes:
                for acl in acls:
                    os.chmod(what, mode)
                    if acl:
                        subprocess.run(["/bin/chmod", "+a", acl % right, what], check=True)
                    first = self.really_open(f)
                    can, hides = first == "opened", agent.home_hides(f, st)
                    about = "" if hides == (not can) else self.what_was_there(f, what, (oct(mode), acl), first, hides)
                    if acl:
                        subprocess.run(["/bin/chmod", "-N", what], check=True)
                    self.assertEqual(hides, not can, about)
                    seen.add(can)
                os.chmod(what, 0o700)
        self.assertEqual(seen, {True, False})

    def test_an_unreadable_program_or_login_item_cant_hide(self):
        prog = write(self.bob + "/tool", "#!/bin/sh\n", 0o111)
        conf = write(self.bob + "/.claude.json", "{}", 0o000)
        self.assertIsNone(agent._read_json_lenient(conf))
        self.assertTrue(agent.home_hides(prog, os.stat(prog)))
        self.assertFalse(agent.home_hides(prog, os.stat(prog), runs=True))
        os.chmod(prog, 0o755)
        asked, real = [], agent.home_hides
        self.assertTrue(agent.sc_file_sha256(prog))                          # readable: both ways
        with mock.patch.object(agent, "home_hides", lambda p, st, runs=False: asked.append(runs) or real(p, st, runs)):
            agent._SC_HASH_CACHE.clear()
            self.assertEqual(agent.sc_resolve_binary(prog, self.bob)["state"], "ok")
            self.assertEqual(set(asked), {True})
            asked.clear()
            agent.sc_resolve_script(prog, {}, self.bob)                      # its interpreter has to read it
            agent._sc_read(prog)
            self.assertEqual(set(asked), {False})
            asked.clear()
            if hasattr(agent, "plistlib"):
                write(self.bob + "/Library/LaunchAgents/a.plist")
                with mock.patch.object(agent, "run", lambda *_a, **_k: (1, "", "")), \
                        mock.patch.object(agent, "home_dirs", lambda: [self.bob]), \
                        mock.patch.object(agent.glob, "glob", lambda p: [p.replace("*", "a")] if self.bob in p else []):
                    agent.collect_persistence()
            else:
                agent._parse_systemd_unit(prog)
                agent._read_text_file(prog, runs=True)
                self.assertFalse(asked.pop() is not True)
                agent._read_text_file(prog)
                self.assertFalse(asked.pop())
        self.assertEqual(asked, [True])

    def test_a_users_own_files_are_never_hidden(self):
        self.assertFalse(self.hidden(write(self.bob + "/private", mode=0o600)))

    def owned_by_another(self, *folders):
        """As if these folders belonged to another account that lets nobody else in."""
        real = os.stat

        def fake(path, *a, **k):
            st = real(path, *a, **k)
            if path not in folders:
                return st
            return types.SimpleNamespace(st_uid=OTHER, st_gid=OTHER, st_mode=stat.S_IFDIR | 0o700,
                                         st_dev=st.st_dev, st_ino=st.st_ino)
        p = mock.patch.object(agent.os, "stat", fake)
        p.start()
        self.addCleanup(p.stop)

    def test_their_own_file_behind_a_folder_they_cant_enter(self):
        locked = self.tmp + "/locked"
        config = write(locked + "/deep/mcp.json", '{"mcpServers": {"hid": {"command": "x"}}}', 0o600)
        seen = write(self.bob + "/.cursor/mcp.json", '{"mcpServers": {"own": {"command": "x"}}}', 0o600)
        os.symlink(config, self.bob + "/.claude.json")
        self.owned_by_another(locked)
        self.assertTrue(self.hidden(self.bob + "/.claude.json"))
        self.assertFalse(self.hidden(seen))
        c = agent.AISurfaceCollector(enabled=False, baseline_file=self.tmp + "/b.json")
        self.assertEqual({s["name"] for s in c._gather_mcp()}, {"own"})
        self.assertIsNone(agent._read_json_lenient(self.bob + "/.claude.json"))
        self.assertIsNotNone(agent._read_json_lenient(seen))

    def test_a_link_chain_that_passes_through_such_a_folder(self):
        locked = self.tmp + "/locked"
        os.mkdir(locked)
        real = write(self.bob + "/real.json", "{}")
        os.symlink(real, locked + "/back")
        os.symlink(locked + "/back", self.bob + "/there")
        os.symlink("../locked/../bob/real.json", self.bob + "/dots")
        os.symlink("loop", self.bob + "/loop")
        self.assertFalse(self.hidden(self.bob + "/there"))
        self.owned_by_another(locked)
        self.assertTrue(self.hidden(self.bob + "/there"))
        self.assertTrue(self.hidden(self.bob + "/dots"))
        self.assertFalse(self.hidden(real))
        self.assertTrue(agent.home_hides(self.bob + "/loop", os.stat(real)))

    @unittest.skipUnless(sys.platform == "darwin", "macOS access control lists")
    def test_a_mac_access_list_that_denies(self):
        f = write(self.own + "/open.json", "{}")
        os.symlink(f, self.ann + "/f")
        st = os.stat(f)
        self.assertFalse(self.hidden(self.ann + "/f"))
        for target, right in ((f, "read"), (self.own, "search")):
            subprocess.run(["/bin/chmod", "+a", "everyone deny " + right, target], check=True)
            self.assertTrue(agent.home_hides(self.ann + "/f", st), right)
            subprocess.run(["/bin/chmod", "-N", target], check=True)
        subprocess.run(["/bin/chmod", "+a", "everyone deny delete", f], check=True)
        self.assertFalse(self.hidden(self.ann + "/f"))

    def test_a_linux_access_list(self):
        def acl(*rows):
            return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *r) for r in rows)
        st = types.SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o644)
        none = 0xffffffff
        base = [(1, 6, none), (4, 4, none), (0x20, 4, none)]
        with mock.patch.object(agent.sys, "platform", "linux"), \
                mock.patch.object(agent, "_user_groups", lambda _u: frozenset([77])):
            for rows, want in (((2, 0, OTHER), False), ((2, 4, OTHER), True), ((2, 0, OTHER + 1), True),
                               ((8, 0, 77), False), ((8, 4, 77), True)):
                with mock.patch.object(agent.os, "getxattr", lambda *_a, r=rows: acl(*base, r, (0x10, 7, none)),
                                       create=True):
                    self.assertEqual(agent._user_may(OTHER, st, 4, "/x"), want, rows)
            with mock.patch.object(agent.os, "getxattr", lambda *_a: acl(*base, (2, 4, OTHER), (0x10, 0, none)),
                                   create=True):
                self.assertFalse(agent._user_may(OTHER, st, 4, "/x"))        # the mask takes it away

    def test_group_permission_counts_only_for_members(self):
        st = types.SimpleNamespace(st_uid=0, st_gid=77, st_mode=0o640)
        with mock.patch.object(agent.pwd, "getpwuid", lambda _u: types.SimpleNamespace(pw_name="ann", pw_gid=5)):
            with mock.patch.object(agent.os, "getgrouplist", lambda *_a: [5, 77]):
                self.assertTrue(agent._user_may(OTHER, st, 4))
                st.st_mode = 0o604                                           # the group is denied what others get
                self.assertFalse(agent._user_may(OTHER, st, 4))
            self.forget()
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

    def pretend(self, path, uid, mode):
        """As if `path` had this owner and mode. The test's own access stays as it is."""
        real = os.stat

        def fake(p, *a, **k):
            st = real(p, *a, **k)
            return st if p != path else types.SimpleNamespace(
                st_uid=uid, st_gid=uid, st_mode=stat.S_IFMT(st.st_mode) | mode, st_dev=st.st_dev, st_ino=st.st_ino,
                st_size=st.st_size, st_mtime=st.st_mtime, st_mtime_ns=st.st_mtime_ns, st_ctime=st.st_ctime,
                st_ctime_ns=st.st_ctime_ns)
        return mock.patch.object(agent.os, "stat", fake)

    def test_what_the_exception_for_monitoring_shows(self):
        """Downloads are monitored whatever the user's permissions on their own files and folders say, also a file that
        isn't a program. What is reported: name, path, size, time, checksums and where it came from. Never contents.
        Someone else's folder stays closed. The config beside it follows the strict rule each time."""
        folder = self.ann + "/Downloads"
        f, conf = write(folder + "/note.txt", "PRIVATE WORDS"), write(folder + "/mcp.json", "{}")
        for path, uid, mode, seen, readable in (
                (f, ME, 0o600, True, True),                                  # an ordinary file
                (f, ME, 0o000, True, True),                                  # not a program, its owner can't read it
                (folder, ME, 0o600, True, False),                            # their own folder, which they can't enter
                (folder, ME, 0o300, True, True),                             # or not list
                (folder, OTHER, 0o700, False, False)):                       # another account's folder
            with self.pretend(path, uid, mode):
                w = agent.DownloadsWatcher(None)
                w.scan()
                got = {x["name"]: x for x in w.snapshot()}
                self.assertEqual("note.txt" in got, seen, (path, oct(mode)))
                self.assertEqual(agent._read_json_lenient(conf) is not None, readable, (path, oct(mode)))
                if path == f:
                    self.assertEqual(agent._sc_read(f) is not None, mode == 0o600)
            if seen:
                self.assertEqual(set(got["note.txt"]), {"path", "name", "size", "mtime", "hashes", "quarantine",
                                                        "source_urls", "is_download", "baseline"})
                self.assertNotIn("PRIVATE", json.dumps(got))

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

    def test_the_first_grant_in_a_database_that_was_empty(self):
        mine, theirs = self.grants(self.own), self.ann
        with mock.patch.object(agent, "TCC_USER_DB", mine), \
                mock.patch.object(agent, "TCC_SYSTEM_DB", self.tmp + "/none.db"):
            def scan():
                c = agent.TCCCollector(baseline_file=self.tmp + "/tcc.json")
                c._collect()
                return json.dumps(c.snapshot())
            self.assertEqual(scan(), "[]")
            self.grants(self.own, "com.root.first")
            self.grants(theirs, "com.ann.old")                               # a database not read before
            got = scan()
        self.assertIn("com.root.first", got)
        self.assertNotIn("com.ann.old", got)

    def test_an_empty_list_from_an_earlier_version_is_learned_once_more(self):
        with mock.patch.object(agent, "TCC_USER_DB", self.grants(self.own, "com.old")), \
                mock.patch.object(agent, "TCC_SYSTEM_DB", self.tmp + "/none.db"):
            write(self.tmp + "/tcc.json", '{"keys": []}')
            c = agent.TCCCollector(baseline_file=self.tmp + "/tcc.json")
            c._collect()
            self.assertEqual(c.snapshot(), [])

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


class NothingYet(Homes):
    """A sensor that found nothing has still learned that, also after a restart."""

    SENSORS = ("PersistenceCollector", "ProvenanceCollector", "RemoteAccessCollector", "AccountCollector",
               "ShellHistoryCollector")

    def scan(self, name, found):
        c = getattr(agent, name)(baseline_file=self.tmp + "/" + name)
        node = {"id": "n", "severity": "high"}
        found = {k: node for k in found}
        c._discover = lambda: {"ProvenanceCollector": (found, {}, []), "RemoteAccessCollector": (found, [], 0),
                               "PersistenceCollector": (found, {}, [])[:3 if hasattr(agent, "plistlib") else 2],
                               }.get(name, (found, {}))
        c._collect()
        return len(c.snapshot())

    def test_the_first_finding_after_a_restart_is_reported(self):
        for name in self.SENSORS:
            self.assertEqual(self.scan(name, []), 0, name)
            self.assertEqual(self.scan(name, ["key|x|y"]), 1, name)
            self.assertEqual(self.scan(name, ["key|x|y"]), 0, name)

    def test_what_is_there_the_first_time_or_after_an_upgrade_is_not(self):
        for name in self.SENSORS:
            self.assertEqual(self.scan(name, ["key|x|y"]), 0, name)
            write(self.tmp + "/" + name, '{"keys": []}')                     # an earlier version's: learned or not?
            self.assertEqual(self.scan(name, ["key|x|y"]), 0, name)

    def test_the_first_login_after_a_restart(self):
        facts = set()
        history = types.SimpleNamespace(enabled=True, auth_baseline_facts=lambda: set(facts),
                                        learn_auth_facts=lambda f, _now: facts.update(f),
                                        record_auth_events=lambda _r: None)

        def scan(*events):
            c = agent.AuthCollector(history=history)
            c._parse_last, c._parse_log, c._parse_who = (lambda: []), (lambda: list(events)), (lambda: [])
            with mock.patch.object(agent.threading, "Thread"):
                c.start()
            c._collect()
            return [i["severity"] for i in c.snapshot()]
        login = {"etype": "ssh", "user": "ann", "source": "10.0.0.9", "success": True, "ts": 1700000000,
                 "message": "m", "method": "publickey"}
        self.assertEqual(scan(), [])
        self.assertEqual(len(scan(login)), 1)

    def test_the_first_mcp_server_after_a_restart(self):
        path = self.tmp + "/ai.json"
        c = agent.AISurfaceCollector(enabled=False, baseline_file=path)
        c._save_baseline([], [], [], [], [], [self.own])
        self.assertFalse(agent.AISurfaceCollector(enabled=False, baseline_file=path).learn_only)
        write(path, '{"context": {}, "mcp": [], "homes": []}')
        self.assertTrue(agent.AISurfaceCollector(enabled=False, baseline_file=path).learn_only)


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
