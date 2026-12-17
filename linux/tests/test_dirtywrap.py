#!/usr/bin/env python3
"""Dirty Wrap (CVE-2026-145930) and the rest of its family: kernel bugs that change a program in memory only.

What is covered here:
  * the comparison of memory with disk, and everything that must NOT read as an all-clear or a false alarm,
  * a root shell that still has an ordinary user's group,
  * the exploit's setup commands, the advisory hunts, and whether the running kernel is open to it.

The exploit itself is never run. Pure stdlib. From linux/:  python3 -m unittest discover -s tests -p test_dirtywrap.py
"""
import os
import re
import sqlite3
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402

RULES = {r["id"]: r for r in agent.BUILTIN_RULES}
EXPLOIT = "aa-exec -p rpm unshare -Urn ip l a x type bond"


def rule(rid, cmdline):
    return agent.rule_node_matches(RULES[rid], {"type": "process", "label": "x", "detail": {"cmdline": cmdline}})


class Compare(unittest.TestCase):
    """The reads are stand-ins. The same code was also run on real ext4, xfs and btrfs disks in a test VM."""

    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.write(fd, b"\x7fELF" + b"A" * 9000)
        os.close(fd)
        self.addCleanup(os.remove, self.path)
        self.real = b"\x7fELF" + b"A" * 9000

    def compare(self, memory=None, disk=None, nap=lambda s: None, layout=lambda fd: ""):
        real = self.real
        sides = [memory or (lambda n: real), disk or (lambda n: real)]
        calls = []

        def read_at(fd, size, off, buf):
            side = len(calls) % 2
            calls.append(fd)
            return sides[side](len(calls) // 2)[off:off + size]
        return agent.pagecache_compare(self.path, read_at=read_at, nap=nap, layout=layout)

    def test_the_same_bytes(self):
        self.assertEqual(self.compare(), ("same", {}))

    def test_altered_memory_is_found_with_where_and_what(self):
        real = self.real
        state, info = self.compare(memory=lambda n: real[:5000] + b"\x31\xff\x6a" + real[5003:])
        self.assertEqual((state, info["offset"], info["changed"]), ("altered", 5000, 3))
        self.assertTrue(info["memory_bytes"].startswith("31ff6a"))
        self.assertTrue(info["disk_bytes"].startswith("414141"))

    def test_a_difference_that_goes_away_is_not_one(self):
        real = self.real
        self.assertEqual(self.compare(memory=lambda n: b"x" * len(real) if n < 2 else real)[0], "same")

    def test_a_file_written_meanwhile_is_not_one(self):
        real = self.real

        def nap(_s):
            with open(self.path, "ab") as f:
                f.write(b"more")
        self.assertEqual(self.compare(memory=lambda n: b"x" * len(real), nap=nap)[0], "changing")

    def test_a_short_direct_read_is_not_an_alarm(self):
        self.assertEqual(self.compare(disk=lambda n: b"\x7fELF")[0], "unreadable")

    def test_a_file_the_disk_read_cannot_bypass_is_never_called_the_same(self):
        state, info = self.compare(layout=lambda fd: "stored compressed")
        self.assertEqual((state, info["why"]), ("unreadable", "stored compressed"))

    def test_an_io_error_is_unreadable(self):
        def boom(*_a):
            raise OSError(5, "Input/output error")
        self.assertEqual(agent.pagecache_compare(self.path, read_at=boom, layout=lambda fd: "")[0], "unreadable")

    def test_a_pipe_in_its_place_does_not_hang(self):
        pipe = self.path + ".pipe"
        os.mkfifo(pipe)
        self.addCleanup(os.remove, pipe)
        self.assertEqual(agent.pagecache_compare(pipe, layout=lambda fd: "")[0], "changing")

    def test_adding_a_link_meanwhile_does_not_hide_a_difference(self):
        link = self.path + ".hard"

        def nap(_s):
            os.link(self.path, link)
            os.remove(link)
        self.assertEqual(self.compare(memory=lambda n: b"x" * len(self.real), nap=nap)[0], "altered")

    def test_a_link_is_not_followed(self):
        link = self.path + ".link"
        os.symlink(self.path, link)
        self.addCleanup(os.remove, link)
        self.assertEqual(agent.pagecache_compare(link, layout=lambda fd: "")[0], "unreadable")


class Layout(unittest.TestCase):
    """A direct read of these files is quietly answered from memory, so comparing proves nothing."""

    def ask(self, attrs=0, extents=((0, 8192, 1),), options="data=ordered\n", error=None):
        def ioctl(_fd, request, buf):
            if request == 0x80086601:
                struct.pack_into("=L", buf, 0, attrs)
                return
            if error:
                raise error
            struct.pack_into("=L", buf, 20, len(extents))
            for i, (at, length, flags) in enumerate(extents):
                struct.pack_into("=QQQ", buf, 32 + 56 * i, at, 4096, length)
                struct.pack_into("=L", buf, 32 + 56 * i + 40, flags)
        with mock.patch.object(agent, "_read_text_file", lambda p, runs=False: options), open(__file__, "rb") as f:
            return agent._direct_is_buffered(f.fileno(), ioctl)

    def test_a_plain_file(self):
        self.assertEqual(self.ask(), "")

    def test_files_that_fall_back(self):
        for name, kw in {"compressed": {"extents": ((0, 8192, 0x9),)}, "inline": {"extents": ((0, 50, 0x301),)},
                         "encrypted": {"attrs": 0x800}, "file journaled": {"attrs": 0x4000},
                         "sealed": {"attrs": 0x100000}, "disk journaled": {"options": "rw\ndata=journal\n"},
                         "no layout": {"error": OSError(95, "Operation not supported")}}.items():
            self.assertTrue(self.ask(**kw), name)

    def test_a_list_that_does_not_advance_ends(self):
        self.assertTrue(self.ask(extents=((0, 0, 0),)))


class Collector(unittest.TestCase):
    MOUNTS = [("/", "ext4"), ("/snap/x", "squashfs"), ("/data", "overlay")]

    def setUp(self):
        self.now, self.state = 1000.0, {}
        self.targets = {"/usr/bin/su": True, "/etc/passwd": False, "/snap/x/su": True}
        self.c = agent.PageCacheCollector(
            targets=lambda: dict(self.targets), mounts=lambda: self.MOUNTS, euid=0, clock=lambda: self.now,
            compare=lambda p: self.state.get(p, ("same", {})))

    ALTERED = ("altered", {"offset": 10, "changed": 34, "memory_bytes": "31ff", "disk_bytes": "7f45"})

    def test_clean(self):
        self.c.collect_once()
        s = self.c.summary()
        self.assertEqual((s["health_state"], s["checked"], s["skipped"], self.c.snapshot()), ("live", 2, 1, []))
        self.assertIn("squashfs", s["skipped_why"][0])

    def test_altered_is_a_critical_detection_that_says_what_to_do(self):
        self.state["/usr/bin/su"] = self.ALTERED
        self.c.collect_once()
        node, = self.c.snapshot()
        self.assertEqual((node["severity"], node["type"], node["detail"]["path"]), ("high", "config", "/usr/bin/su"))
        self.assertIn("may become root", node["reasons"][0]["text"])
        self.assertIn("drop_caches", node["detail"]["fix"])
        self.assertTrue(agent.rule_node_matches(RULES["b-pagecache-altered"], node))
        self.assertEqual(RULES["b-pagecache-altered"]["severity"], "critical")

    def test_a_restored_file_stays_on_record_and_then_goes(self):
        self.state["/usr/bin/su"] = self.ALTERED
        self.c.collect_once()
        self.state.clear()
        self.now += 60
        self.c.collect_once()
        self.now += 60
        self.c.collect_once()
        node, = self.c.snapshot()
        self.assertEqual((node["detail"]["restored_at"], self.c.summary()["altered"]), (1060, 0))
        self.assertEqual(len(node["reasons"]), 2)
        self.now += agent.PAGECACHE_KEEP
        self.c.collect_once()
        self.assertEqual(self.c.snapshot(), [])

    def test_a_file_that_can_no_longer_be_read_does_not_clear_its_finding(self):
        self.state["/usr/bin/su"] = self.ALTERED
        self.c.collect_once()
        for state in ("unreadable", "changing"):
            self.state["/usr/bin/su"] = (state, {})
            with mock.patch.object(agent.os.path, "lexists", lambda p: True):
                self.c.collect_once()
            self.assertEqual(self.c.summary()["altered"], 1, state)

    def test_nothing_comparable_is_a_failure_not_an_all_clear(self):
        self.targets = {"/data/su": True}
        self.c.collect_once()
        s = self.c.summary()
        self.assertEqual(s["health_state"], "failed")
        self.assertIn("overlay", s["status"])

    def test_without_root_it_says_so(self):
        c = agent.PageCacheCollector(euid=1000)
        c.start()
        self.assertFalse(c.started)
        self.assertTrue(c.summary()["needs_root"])

    def test_a_program_start_asks_only_for_setuid_programs(self):
        self.c.collect_once()
        self.c.started = True
        for exe in ("/etc/passwd", "/usr/bin/ls"):
            self.c.note_exec(exe)
        self.assertEqual(self.c._urgent, set())
        self.c.note_exec("/usr/bin/su")
        self.assertEqual(self.c._urgent, {"/usr/bin/su"})
        self.c._urgent = set()
        self.c.note_exec("/usr/bin/dash", odd_root=True)
        self.assertEqual(self.c._urgent, {"/usr/bin/su", "/snap/x/su"})

    def test_targets_are_setuid_programs_and_the_list(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            for name, mode in (("su", 0o4755), ("wall", 0o2755), ("ls", 0o755), ("passwd", 0o644)):
                with open(os.path.join(d, name), "w") as f:
                    f.write(name)
                os.chmod(os.path.join(d, name), mode)
            os.link(os.path.join(d, "su"), os.path.join(d, "su-again"))
            os.symlink("su", os.path.join(d, "link"))
            got = agent.pagecache_targets((d,), (os.path.join(d, "pass*"),), owner=os.getuid())
            self.assertEqual(sorted(os.path.basename(p).split("-")[0] for p in got), ["passwd", "su", "wall"])
            self.assertEqual(agent.pagecache_targets((d,), (), owner=os.getuid() + 1), {})

    def test_a_network_folder_is_not_entered_but_is_a_gap(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            share = os.path.join(d, "share")
            os.mkdir(share)
            with open(os.path.join(share, "su"), "w") as f:
                f.write("x")
            os.chmod(os.path.join(share, "su"), 0o4755)
            for kind in ("nfs4", "fuse.sshfs"):
                for top in (d, share):
                    self.assertEqual(agent.pagecache_targets((top,), (), owner=os.getuid(), mounts=[(share, kind)]),
                                     {share: False}, (kind, top))

    def test_a_file_that_keeps_changing_becomes_a_gap(self):
        self.state["/usr/bin/su"] = ("changing", {})
        for want in (1, 1, 2):
            self.c.collect_once()
            self.assertEqual(self.c.summary()["skipped"], want)
        self.state.clear()
        self.c.collect_once()
        self.assertEqual(self.c.summary()["skipped"], 1)

    def test_a_check_that_stopped_is_not_reported_as_live(self):
        self.c.collect_once()
        self.now += 5 * self.c.interval + 61
        self.assertEqual(self.c.summary()["health_state"], "failed")

    def test_the_mount_a_file_is_on(self):
        for path, want in (("/usr/bin/su", "ext4"), ("/snap/x/su", "squashfs"), ("/snap/xy", "ext4"),
                           ("/data", "overlay")):
            self.assertEqual(agent._mount_fstype(path, self.MOUNTS), want)

    def test_it_reaches_the_sensor_list(self):
        self.assertIn("pagecache", [k for k, _ in agent.MeshReporter._SENSOR_NAMES])


def status(uid="0 0 0 0", gid="1002 1002 1002 1002", groups="1002", ppid="50"):
    return "Name:\tx\nPPid:\t%s\nUid:\t%s\nGid:\t%s\nGroups:\t%s \n" % (ppid, uid, gid, groups)


class OddRoot(unittest.TestCase):
    def odd(self, exe="/usr/bin/dash", parent="1002 1002 1002 1002", **kw):
        return agent.odd_root(60, exe, lambda p: status(**kw) if p == 60 else status(uid=parent))

    def test_the_shell_the_exploit_leaves(self):
        for exe in ("/usr/bin/dash", "/usr/bin/bash", "/bin/sh", "/usr/bin/busybox", "/usr/bin/zsh-5.9"):
            self.assertTrue(self.odd(exe), exe)

    def test_ordinary_root_shells(self):
        self.assertFalse(self.odd(gid="0 0 0 0", groups="0"), "sudo, su and pkexec set the group")
        self.assertFalse(self.odd(groups="0 1002"))
        self.assertFalse(self.odd(parent="0 0 0 0"), "sudo -g: its parent is sudo, which is root")
        self.assertFalse(self.odd(uid="1002 0 0 0"), "a setuid helper's child keeps the user's real ID")
        self.assertFalse(self.odd(gid="33 33 33 33", groups="33"))
        self.assertFalse(self.odd("/usr/bin/apt"))

    def test_a_process_that_is_gone(self):
        self.assertFalse(agent.odd_root(60, "/bin/sh", lambda p: ""))

    def test_it_scores_high_although_the_shell_is_a_genuine_package_file(self):
        p = {"exe": "/usr/bin/dash", "cmdline": "/bin/sh", "odd_root": True}
        score, reasons = agent.score_process(p, {"category": "packaged", "trusted": True}, [], [])
        self.assertEqual((agent.severity_for(score), reasons[-1]["mitre"]), ("high", "T1068"))
        p["odd_root"] = False
        self.assertEqual(agent.score_process(p, {"category": "packaged", "trusted": True}, [], [])[0], 0)

    def test_the_live_stream_reports_every_program_start(self):
        seen = []
        rt = agent.RealtimeEvents(history=None, enabled=False)
        rt.on_program = lambda exe, odd: seen.append((exe, odd))
        with mock.patch.object(agent, "odd_root", lambda pid, exe: True), \
                mock.patch.object(rt, "_proc_read", lambda pid: ("/usr/bin/dash", "/bin/sh", 50, 0)):
            rt._on_exec(60)
        self.assertEqual(seen, [("/usr/bin/dash", True)])


class Commands(unittest.TestCase):
    def test_the_published_setup(self):
        for cmd in (EXPLOIT, "unshare -Urn ip l a x type bond", "unshare --user --net ip link add b0 type bond",
                    "sh -c aa-exec -p rpm unshare -Urn ip l a x type bond 2>/dev/null"):
            self.assertTrue(rule("b-userns-module-load", cmd), cmd)
        self.assertTrue(rule("b-aa-exec-userns", EXPLOIT))
        for cmd in ("python3 DirtyWrap.py", "./dirty_wrap", "/tmp/dirtywrap.py -x"):
            self.assertTrue(rule("b-dirtywrap-name", cmd), cmd)

    def test_ordinary_administration(self):
        for cmd in ("ip link add bond0 type bond", "ip link add veth0 type veth peer name veth1",
                    "unshare -Urn ip link add v0 type veth", "unshare -m ip link show type bond",
                    "unshare -Urn true; ip link add bond0 type bond", "modprobe bonding"):
            self.assertFalse(rule("b-userns-module-load", cmd), cmd)
        self.assertFalse(rule("b-aa-exec-userns", "aa-exec -p firefox /usr/bin/firefox"))
        for cmd in ("vi /etc/modprobe.d/dirtywrap.conf", "grep -r dirtywrapper ."):
            self.assertFalse(rule("b-dirtywrap-name", cmd), cmd)


class Kernel(unittest.TestCase):
    def test_version_numbers(self):
        v = agent.dirtywrap_version
        for rel, ver, sig, want in (
                ("6.12.122", "", "", "fixed"), ("6.12.121", "", "", None), ("6.1.195-1.amzn", "", "", "fixed"),
                ("7.3.9", "", "", "fixed"), ("7.4.0", "", "", "fixed"), ("7.4.0-rc6", "", "", "fixed"),
                ("7.4.0-rc5", "", "", None), ("8.0.1", "", "", "fixed"), ("7.2.20", "", "", None),
                ("4.19.300", "", "", "not affected"), ("3.10.0-1160.el7.x86_64", "", "", "not affected"),
                ("4.18.0-553.el8_10.x86_64", "", "", None), ("5.14.0-503.el9.x86_64", "", "", None),
                ("5.15.0-208-generic", "", "Ubuntu 5.15.0-208.218-generic 5.15.225", None),
                ("6.8.0-90-generic", "", "Ubuntu 6.8.0-90.91-generic 6.8.12", None),
                ("6.1.0-40-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.195-1 (2026-12-17)", "", "fixed"),
                ("6.1.0-39-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.190-1 (2026-11-01)", "", None),
                ("weird", "", "", None)):
            self.assertEqual(v(rel, ver, sig), want, rel)

    def test_only_an_install_line_blocks_the_module(self):
        for text, want in (("install tls /bin/false\n", True), ("# x\n  install tls /usr/bin/true\n", True),
                           ("blacklist tls\n", False), ("#install tls /bin/false\n", False),
                           ("install tls_x /bin/false\n", False), ("install tls /sbin/modprobe tls\n", False)):
            self.assertEqual(agent.module_blocked("tls", [text]), want, text)

    def state(self, listed, loaded, conf=""):
        un = mock.Mock(release="5.15.0-1-generic", version="")
        with mock.patch.object(agent.os, "uname", lambda: un), \
                mock.patch.object(agent, "_kernel_changelog_lists", lambda r, c: listed), \
                mock.patch.object(agent.os.path, "isdir", lambda p: loaded if p == "/sys/module/tls" else False), \
                mock.patch.object(agent.glob, "glob", lambda p: ["x.conf"] if p.startswith("/etc") else []), \
                mock.patch.object(agent, "_read_text_file", lambda p, runs=False: conf if p == "x.conf" else ""):
            return agent.dirtywrap_state()

    def test_state(self):
        self.assertEqual(self.state(True, True)["state"], "fixed")
        self.assertEqual(self.state(False, False)["state"], "exposed")
        self.assertEqual(self.state(None, False, "install tls /bin/false\n")["state"], "mitigated")
        self.assertEqual(self.state(None, True, "install tls /bin/false\n")["state"], "exposed",
                         "blocking a module that is already loaded changes nothing")


class Hunts(unittest.TestCase):
    ADV = next(a for a in agent.ADVISORY_HUNTS if a["id"] == "dirtywrap-2026-12")

    def test_the_queries_find_the_exploit_and_not_sudo(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE exec_events (id INTEGER PRIMARY KEY, pid, ppid, uid, exe, cmdline, ts)")
        db.execute("CREATE TABLE processes (name, exe, cmdline, user, ppid_name, last_seen)")
        now = int(time.time())
        for pid, ppid, uid, exe, cmd in (
                (40, 1, 1002, "/usr/bin/bash", "bash"), (41, 40, 1002, "/usr/bin/python3", "python3 x.py"),
                (42, 41, 1002, "/usr/bin/unshare", EXPLOIT), (43, 41, 0, "/usr/bin/dash", "/bin/sh"),
                (50, 40, 0, "/usr/bin/sudo", "sudo -s"), (51, 50, 0, "/usr/bin/bash", "/bin/bash"),
                (60, 1, 0, "/usr/sbin/modprobe", "modprobe tls")):
            db.execute("INSERT INTO exec_events (pid,ppid,uid,exe,cmdline,ts) VALUES (?,?,?,?,?,?)",
                       (pid, ppid, uid, exe, cmd, now))
        got = [db.execute(h["sql"]).fetchall() for h in self.ADV["hunts"]]
        self.assertEqual([len(g) for g in got], [1, 1, 1])
        self.assertEqual(got[1][0][1:4], ("/usr/bin/dash", "/bin/sh", "/usr/bin/python3"))

    def test_every_hunt_has_its_velociraptor_twin(self):
        for h in self.ADV["hunts"]:
            self.assertTrue(re.search(r"\bSELECT\b", h["vql"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
