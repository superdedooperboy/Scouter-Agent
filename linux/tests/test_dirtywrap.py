#!/usr/bin/env python3
"""Dirty Wrap (CVE-2026-145930) and the rest of its family: kernel bugs that change a program in memory only.

What is covered here:
  * the comparison of memory with disk, and everything that must NOT read as an all-clear or a false alarm,
  * a root shell that still has an ordinary user's group,
  * the exploit's setup commands, the advisory hunts, and whether the running kernel is open to it.

The exploit itself is never run. Pure stdlib. From linux/:  python3 -m unittest discover -s tests -p test_dirtywrap.py
"""
import hashlib
import os
import re
import sqlite3
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402

RULES = {r["id"]: r for r in agent.BUILTIN_RULES}
IS_ABSENT = agent._is_absent                        # the collector tests replace it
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

    def test_short_reads_are_neither_an_alarm_nor_an_all_clear(self):
        short = lambda n: b"\x7fELF"  # noqa: E731
        for kw in ({"disk": short}, {"memory": short}, {"memory": short, "disk": short},
                   {"memory": lambda n: b"", "disk": lambda n: b""}):
            self.assertEqual(self.compare(**kw)[0], "unreadable", kw)

    def test_a_short_read_that_fills_up_on_the_next_look(self):
        self.assertEqual(self.compare(memory=lambda n: self.real[:9] if n < 2 else self.real,
                                      disk=lambda n: self.real[:9] if n < 2 else self.real)[0], "same")

    def test_sizes_around_a_chunk(self):
        for size in (0, 1, 4095, 4097, 9000):
            with mock.patch.object(agent, "PAGECACHE_CHUNK", 4096):
                with open(self.path, "wb") as f:
                    f.write(b"z" * size)
                data = b"z" * size
                self.assertEqual(self.compare(memory=lambda n, d=data: d, disk=lambda n, d=data: d)[0], "same", size)

    def test_a_file_cut_short_or_replaced_while_both_reads_agree(self):
        def cut(n):
            with open(self.path, "r+b") as f:
                f.truncate(4)
            return self.real[:4]
        self.assertEqual(self.compare(memory=cut, disk=lambda n: self.real[:4])[0], "changing")
        with open(self.path, "wb") as f:
            f.write(self.real)

        def replace(n):
            with open(self.path + ".new", "wb") as f:
                f.write(self.real)
            os.replace(self.path + ".new", self.path)
            return self.real
        self.assertEqual(self.compare(memory=replace)[0], "changing")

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
        self.now, self.state, self.gaps = 1000.0, {}, {}
        there = mock.patch.object(agent, "_is_absent", lambda p: False)          # these paths are made up
        there.start()
        self.addCleanup(there.stop)
        self.targets = {"/usr/bin/su": True, "/etc/passwd": False, "/snap/x/su": True}
        self.c = agent.PageCacheCollector(
            targets=lambda: (dict(self.targets), dict(self.gaps)), mounts=lambda: self.MOUNTS, euid=0, clock=lambda: self.now,
            compare=lambda p: self.state.get(p, ("same", {})))

    ALTERED = ("altered", {"offset": 10, "changed": 34, "memory_bytes": "31ff", "disk_bytes": "7f45"})

    def test_clean(self):
        self.c.collect_once()
        s = self.c.summary()
        self.assertEqual((s["health_state"], s["checked"], s["skipped"], self.c.snapshot()), ("partial", 2, 1, []))
        self.assertIn("squashfs", s["status"])
        del self.targets["/snap/x/su"]
        self.now += 3601
        self.c.collect_once()
        self.assertEqual(self.c.summary()["health_state"], "live")

    def test_a_search_that_stopped_early_is_partial_here_and_in_the_fleet(self):
        del self.targets["/snap/x/su"]
        self.gaps = {"/opt": "not searched to the end: more than 40000 files"}
        self.c.collect_once()
        s = self.c.summary()
        self.assertEqual((s["health_state"], s["checked"], s["folders_not_searched"]), ("partial", 2, 1))
        rep = agent.MeshReporter.__new__(agent.MeshReporter)
        item, = rep._sensor_health({"epoch": 1, "pagecache": s})["items"]
        self.assertEqual((item["name"], item["state"]), ("Programs in memory", "blind"))
        self.assertIn("/opt: not searched to the end", item["detail"])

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

    def test_a_missing_file_is_not_a_restored_one(self):
        self.state["/usr/bin/su"] = self.ALTERED
        self.c.collect_once()
        self.state["/usr/bin/su"] = ("unreadable", {"why": "No such file or directory"})
        del self.targets["/usr/bin/su"]                       # it also leaves the list at the next rebuild
        with mock.patch.object(agent, "_is_absent", lambda p: p == "/usr/bin/su"):
            for wait in (60, 60, agent.PAGECACHE_KEEP, 3600):
                self.now += wait
                self.c.collect_once()
                d = self.c.snapshot()[0]["detail"]
                self.assertEqual((self.c.summary()["altered"], d.get("restored_at"), d["not_checked_since"],
                                  d["not_checked_why"]), (1, None, 1060, "the file is gone"))
        self.state.clear()
        self.now += 60
        self.c.collect_once()
        d = self.c.snapshot()[0]["detail"]
        self.assertEqual((d["restored_at"], d.get("not_checked_since"), self.c.summary()["altered"]),
                         (int(self.now), None, 0))

    def test_a_file_that_can_no_longer_be_read_does_not_clear_its_finding(self):
        self.state["/usr/bin/su"] = self.ALTERED
        self.c.collect_once()
        for state in ("unreadable", "changing"):
            self.state["/usr/bin/su"] = (state, {})
            self.c.collect_once()
            self.assertEqual(self.c.summary()["altered"], 1, state)
            self.assertTrue(self.c.snapshot()[0]["detail"]["not_checked_why"], state)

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
            if not os.stat(os.path.join(d, "su")).st_mode & 0o4000:
                self.skipTest("setuid bits don't persist here")
            got, gaps = agent.pagecache_targets((d,), (os.path.join(d, "pass*"),), owner=os.getuid(), mounts=[])
            self.assertEqual(gaps, {})
            self.assertEqual(sorted(os.path.basename(p).split("-")[0] for p in got), ["passwd", "su", "wall"])
            self.assertEqual(agent.pagecache_targets((d,), (), owner=os.getuid() + 1, mounts=[]), ({}, {}))

    def test_the_budget_never_touches_the_fixed_list_and_running_out_is_a_gap(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            for name in ("one/a", "one/b", "two/a", "fixed"):
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w") as f:
                    f.write("x")
            tops = (os.path.join(d, "one"), os.path.join(d, "two"))
            fixed = os.path.join(d, "fixed")
            for limit, want in ((0, {"one", "two"}), (1, {"one"}), (2, set()), (3, set())):
                got, gaps = agent.pagecache_targets(tops, (fixed,), limit=limit, owner=os.getuid(), mounts=[])
                self.assertEqual((got, {os.path.basename(g) for g in gaps}), ({fixed: False}, want), limit)
            with mock.patch.object(agent, "PAGECACHE_LIST_MAX", 1):
                _, gaps = agent.pagecache_targets((), (os.path.join(d, "one", "*"),), owner=os.getuid(), mounts=[])
            self.assertEqual(list(gaps), [os.path.join(tops[0], "*")])

    def fleet(self, collector):
        rep = agent.MeshReporter.__new__(agent.MeshReporter)
        item, = rep._sensor_health({"epoch": 1, "pagecache": collector.summary()})["items"]
        return item["state"], item.get("detail") or ""

    def test_a_file_that_cannot_be_looked_up_is_a_gap_until_it_can(self):
        """A fixed file and a setuid program in a searched folder, each beside one that works."""
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            for name in ("etc/good", "etc/bad", "bin/bad"):
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                with open(os.path.join(d, name), "w") as f:
                    f.write("x")
            broken, real = set(), os.lstat

            def lstat(path, **kw):
                if path in broken:
                    raise OSError(5, "Input/output error", path)
                return real(path, **kw)
            now = [1000.0]
            c = agent.PageCacheCollector(
                targets=lambda: agent.pagecache_targets((os.path.join(d, "bin"),), (os.path.join(d, "etc", "*"),
                                                        os.path.join(d, "etc", "optional")), owner=os.getuid(), mounts=[]),
                mounts=lambda: [("/", "ext4")], euid=0, clock=lambda: now[0], compare=lambda p: ("same", {}))
            for bad in ("etc/bad", "bin/bad"):
                with mock.patch.object(agent.os, "lstat", lstat):
                    broken.add(os.path.join(d, bad))
                    now[0] += 3601
                    c.collect_once()
                s = c.summary()
                self.assertGreater(s["checked"], 0)
                self.assertEqual((s["health_state"], s["skipped"]), ("partial", 1), bad)
                self.assertIn("1 file(s) couldn't be looked up (Input/output error)", s["status"])
                self.assertEqual(self.fleet(c)[0], "blind")
                broken.clear()
                now[0] += 601                                     # sooner than the hourly search
                c.collect_once()
                self.assertEqual((c.summary()["health_state"], self.fleet(c)[0]), ("live", "ok"), bad)

    def test_a_listed_folder_that_cannot_be_read_is_a_gap_and_an_absent_one_is_not(self):
        def listdir(path):
            raise OSError(5, "Input/output error") if path == "/x/bad" else FileNotFoundError(2, "no")
        with mock.patch.object(agent.os, "listdir", listdir):
            got = agent.pagecache_targets((), ("/x/bad/*", "/x/absent/*", "/x/bad/*/deeper"), mounts=[])
        self.assertEqual(got, ({}, {"/x/bad": "folder unreadable (Input/output error)"}))

    def test_a_link_that_leads_nowhere_safe_is_a_gap(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            os.symlink("loop", os.path.join(d, "loop"))
            os.symlink("gone", os.path.join(d, "dangling"))
            _, gaps = agent.pagecache_targets((), (os.path.join(d, "*"),), owner=os.getuid(), mounts=[])
        self.assertIn("1 file(s)", gaps[d])

    def test_the_fixed_list_matches_what_glob_would(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a/libc.so.6", "b/libc.so.6", "b/other", ".hidden/libc.so.6", "a/.dot"):
                os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                open(os.path.join(d, name), "w").close()
            for pat in ("*/libc.so.6", "a/*", "*/*", "b/other", "a/lib*.so*"):
                pat = os.path.join(d, pat)
                got = list(agent._matching(pat, None, {"left": 100, "cut": False}))
                self.assertEqual(sorted(got), sorted(agent.glob.glob(pat)), pat)

    def fixed(self, build, pattern, **limits):
        """What the real search finds for one pattern, with folders listed in alphabetical order."""
        listdir = os.listdir
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)

            def write(*names):
                for name in names:
                    os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
                    open(os.path.join(d, name), "w").close()
            build(d, write)
            with mock.patch.object(agent.os, "listdir", lambda p: sorted(listdir(p))), \
                    mock.patch.multiple(agent, **(limits or {"PAGECACHE_LIST_MAX": agent.PAGECACHE_LIST_MAX})):
                out, gaps = agent.pagecache_targets((), (os.path.join(d, pattern),), owner=os.getuid(), mounts=[])
            return sorted(os.path.relpath(p, d) for p in out), list(gaps.values())

    def test_only_files_that_will_be_checked_count_toward_the_limit(self):
        def beside(d, write):                                     # an ordinary file and a folder without the library
            write("a", "b/other", "z/libc.so.6")

        def links(d, write):
            write("real.so", "z.so")
            for n, to in (("a.so", "nowhere"), ("b.so", "real.so"), ("c.so", "real.so")):
                os.symlink(to, os.path.join(d, n))
        self.assertEqual(self.fixed(beside, "*/libc.so.6", PAGECACHE_LIST_MAX=1), (["z/libc.so.6"], []))
        self.assertEqual(self.fixed(beside, "*", PAGECACHE_LIST_MAX=1), (["a"], []))
        self.assertEqual(self.fixed(lambda d, w: w("b/x", "c/x", "z"), "*", PAGECACHE_LIST_MAX=1), (["z"], []))
        self.assertEqual(self.fixed(links, "*.so", PAGECACHE_LIST_MAX=2), (["real.so", "z.so"], []))

    def test_one_match_too_many_is_a_gap(self):
        self.assertEqual(self.fixed(lambda d, w: w("a", "y/libc.so.6", "z/libc.so.6"), "*/libc.so.6", PAGECACHE_LIST_MAX=1),
                         (["y/libc.so.6"], ["more than 1 files to check"]))

    def test_the_search_itself_has_a_limit_of_its_own(self):
        def build(d, write):
            write("a", "b", "z/libc.so.6")
        self.assertEqual(self.fixed(build, "*/libc.so.6", PAGECACHE_LIST_WALK=3), (["z/libc.so.6"], []))
        self.assertEqual(self.fixed(build, "*/libc.so.6", PAGECACHE_LIST_WALK=2),
                         ([], ["not searched to the end: more than 2 folder entries"]))

    def test_at_the_real_limit(self):
        got = self.fixed(lambda d, w: w(*["a%04d" % i for i in range(agent.PAGECACHE_LIST_MAX)], "z/libc.so.6"), "*/libc.so.6")
        self.assertEqual(got, (["z/libc.so.6"], []))

    def test_an_error_is_not_an_absent_file(self):
        with mock.patch.object(agent.os, "lstat", mock.Mock(side_effect=OSError(5, "Input/output error"))):
            self.assertFalse(IS_ABSENT("/x"))
        self.assertTrue(IS_ABSENT("/nonexistent/x"))

    def test_an_open_finding_that_cannot_be_followed_up_is_a_gap(self):
        """Two files on a supported disk and no other gap, so nothing else can explain the status."""
        with tempfile.TemporaryDirectory() as d:
            su, other = os.path.join(d, "su"), os.path.join(d, "other")
            for p in (su, other):
                with open(p, "w") as f:
                    f.write("x")
            now, state = [1000.0], {}
            c = agent.PageCacheCollector(
                targets=lambda: ({p: True for p in (su, other) if os.path.exists(p)}, {}), euid=0, clock=lambda: now[0],
                mounts=lambda: [("/", "ext4")], compare=lambda p: state.get(p, ("same", {})))

            def status():
                now[0] += 60
                c.collect_once()
                return c.summary()["altered"], c.summary()["checked"], c.summary()["health_state"], self.fleet(c)[0]
            with mock.patch.object(agent, "_is_absent", lambda p: not os.path.lexists(p)):
                state[su] = self.ALTERED
                self.assertEqual(status(), (1, 2, "live", "ok"))
                os.rename(su, su + ".away")
                state[su] = ("unreadable", {"why": "No such file or directory"})
                for _ in range(2):                                # the next pass, and one after the list was rebuilt
                    self.assertEqual(status(), (1, 1, "partial", "blind"))
                self.assertNotIn(su, c._targets)
                self.assertIn("the file is gone", self.fleet(c)[1])
                os.rename(su + ".away", su)
                state[su] = ("changing", {})
                self.assertEqual(status(), (1, 1, "partial", "blind"), "changing counts at once when a finding is open")
                state.clear()
                now[0] += 3601
                self.assertEqual(status(), (0, 2, "live", "ok"))
                self.assertTrue(c.snapshot()[0]["detail"]["restored_at"])
                os.remove(other)                                  # no finding: an uninstalled program isn't a gap
                state[other] = ("unreadable", {})
                self.assertEqual(status()[2:], ("live", "ok"))

    def test_a_folder_that_cannot_be_listed_is_a_gap_and_an_absent_one_is_not(self):
        def walk(top, onerror):
            onerror(OSError(5, "Input/output error", top) if top.endswith("bad") else FileNotFoundError(2, "no", top))
            return iter(())
        with mock.patch.object(agent.os, "walk", walk):
            _, gaps = agent.pagecache_targets(("/x/bad", "/x/absent"), (), mounts=[])
        self.assertEqual(list(gaps), ["/x/bad"])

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
                    got, gaps = agent.pagecache_targets((top,), (), owner=os.getuid(), mounts=[(share, kind)])
                    self.assertEqual((got, list(gaps)), ({}, [share]), (kind, top))
                    self.assertIn(kind, gaps[share])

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
                mock.patch.object(rt, "_proc_read", lambda pid: ("/usr/bin/dash", "/bin/sh", 50, 0, None)):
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
        db = self.db()
        db.execute("CREATE TABLE processes (name, exe, cmdline, user, ppid_name, last_seen)")
        now = int(time.time())
        for pid, ppid, uid, exe, cmd in (
                (40, 1, 1002, "/usr/bin/bash", "bash"), (41, 40, 1002, "/usr/bin/python3", "python3 x.py"),
                (42, 41, 1002, "/usr/bin/unshare", EXPLOIT), (43, 41, 0, "/usr/bin/dash", "/bin/sh"),
                (50, 40, 0, "/usr/bin/sudo", "sudo -s"), (51, 50, 0, "/usr/bin/bash", "/bin/bash"),
                (60, 1, 0, "/usr/sbin/modprobe", "modprobe tls")):
            self.ran(db, pid, ppid, uid, exe, now - 100 + pid, cmd)
        got = [db.execute(h["sql"]).fetchall() for h in self.ADV["hunts"]]
        self.assertEqual([len(g) for g in got], [1, 1, 1])
        self.assertEqual(got[1][0][1:4], ("/usr/bin/dash", "/bin/sh", "/usr/bin/python3"))

    def db(self):
        db = sqlite3.connect(":memory:")
        db.execute("CREATE TABLE exec_events (id TEXT PRIMARY KEY, ts INTEGER, pid INTEGER, ppid INTEGER, exe TEXT,"
                   " cmdline TEXT, uid INTEGER)")
        return db

    def ran(self, db, pid, ppid, uid, exe, ts, cmd=""):
        """As the agent stores it: a hash for an ID, whole seconds, in the order things happened."""
        n = db.execute("SELECT COUNT(*) FROM exec_events").fetchone()[0]
        db.execute("INSERT INTO exec_events (id,ts,pid,ppid,exe,cmdline,uid) VALUES (?,?,?,?,?,?,?)",
                   (hashlib.sha1(b"%d" % n).hexdigest()[:16], ts, pid, ppid, exe, cmd, uid))

    def test_a_shell_is_matched_to_the_last_program_its_parent_ran(self):
        sql = self.ADV["hunts"][1]["sql"]
        t = int(time.time()) - 1000
        user, sudo, root = (1000, "/usr/bin/python3"), (1000, "/usr/bin/sudo"), (0, "/usr/sbin/cron")
        for name, before, after, want in (
                ("an ordinary parent", [(0, user)], [], "likely"),
                ("the same ID ran something as root since", [(0, user), (100, root)], [], None),
                ("the ID was root's and then a user's", [(0, root), (100, user)], [], "likely"),
                ("it ran several programs", [(0, user), (50, (1000, "/bin/bash")), (90, user)], [], "likely"),
                ("the parent's next program came after the shell", [(0, root)], [(300, user)], None),
                ("the same, within the second", [(0, root)], [(199, user)], None),
                ("sudo, which history records under its caller", [(0, user), (100, sudo)], [], None),
                ("a command that became sudo within the second", [(199, user), (199, sudo)], [], None),
                ("setpriv that became a user's program", [(100, root), (100, user)], [], "unsure"),
                ("a parent from the shell's own second", [(199, user)], [], "unsure"),
                ("too long ago", [(199 - 86400, user)], [], None)):
            db = self.db()
            for at, (uid, exe) in before:
                self.ran(db, 41, 1, uid, exe, t + at)
            self.ran(db, 42, 41, 0, "/usr/bin/bash", t + 199)
            for at, (uid, exe) in after:
                self.ran(db, 41, 1, uid, exe, t + at)
            rows = db.execute(sql).fetchall()
            self.assertEqual([r[5].split(":")[0] for r in rows], [want] if want else [], name)

    def test_it_runs_on_the_agents_own_history(self):
        """Against the real table, written by the real recorder."""
        with tempfile.TemporaryDirectory() as d:
            h = agent.HistoryDB(path=os.path.join(d, "h.db"))
            rt = agent.RealtimeEvents(history=h, enabled=False)
            for pid, proc in ((41, ("/usr/bin/setpriv", "setpriv", 1, 0)), (41, ("/usr/bin/bash", "bash", 1, 1000)),
                              (42, ("/usr/bin/dash", "/bin/sh", 41, 0))):
                with mock.patch.object(rt, "_proc_read", lambda _pid, p=proc: p + (None,)):
                    rt._on_exec(pid)
            rt._flush()
            rows = h.conn.execute(self.ADV["hunts"][1]["sql"]).fetchall()
            h.conn.close()
        self.assertEqual([(r[1], r[3]) for r in rows], [("/usr/bin/dash", "/usr/bin/bash")])

    def test_every_hunt_has_its_velociraptor_twin(self):
        for h in self.ADV["hunts"]:
            self.assertTrue(re.search(r"\bSELECT\b", h["vql"]))


DISK_TEST = os.environ.get("SCOUTER_DISK_TEST")      # "1": as root, skip what isn't installed. "required": nothing may skip


def cannot(test, why):
    """Skip, except where these tests are the point of the run."""
    (test.fail if DISK_TEST == "required" else test.skipTest)(why)


@unittest.skipUnless(sys.platform.startswith("linux") or DISK_TEST == "required", "needs Linux")
class RealDisk(unittest.TestCase):
    """The real reads on this computer's own disk: no stand-ins and no root."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=os.path.dirname(os.path.abspath(__file__)))
        self.addCleanup(shutil.rmtree, self.dir)
        self.path = os.path.join(self.dir, "program")
        self.write(b"x" * 70000)
        state, info = agent.pagecache_compare(self.path)
        if agent._mount_fstype(os.path.realpath(self.dir), agent._read_mounts()) not in agent.PAGECACHE_FS \
                or state == "unreadable":
            cannot(self, "this disk can't be compared: %s" % info)

    def write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_sizes(self):
        mb = 1024 * 1024
        for size in (0, 4095, 4096, 4097, 70001, mb - 1, mb, mb + 1, 3 * mb + 777):
            self.write(os.urandom(size))
            self.assertEqual(agent.pagecache_compare(self.path), ("same", {}), size)

    def test_a_file_that_is_written_all_the_time_never_alarms(self):
        stop = threading.Event()

        def replace():
            while not stop.is_set():
                with open(self.path + ".n", "wb") as f:
                    f.write(os.urandom(90001))
                os.replace(self.path + ".n", self.path)

        def rewrite():
            while not stop.is_set():
                self.write(os.urandom(50001))
        for job in (replace, rewrite):
            stop.clear()
            t = threading.Thread(target=job)
            t.start()
            try:
                end = time.time() + 2
                seen = {agent.pagecache_compare(self.path)[0] for _ in iter(lambda: time.time() < end, False)}
            finally:
                stop.set()
                t.join()
            self.assertLessEqual(seen, {"same", "changing"}, job.__name__)


@unittest.skipUnless(DISK_TEST, "changes a scratch disk image: needs root and SCOUTER_DISK_TEST=1")
class RealDifference(unittest.TestCase):
    """Memory and disk really differ: a scratch disk image is changed underneath a mounted file. Nothing is exploited."""
    MARK = b"ORIGINAL-ENTRY-POINT-BYTES-0123456"

    def sh(self, *cmd):
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout

    def setUp(self):
        if not sys.platform.startswith("linux") or os.geteuid() != 0:
            cannot(self, "needs Linux and root")

    def mounted(self, *mkfs, opts="loop"):
        if not shutil.which(mkfs[0]):
            cannot(self, mkfs[0] + " isn't installed")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        img, at = os.path.join(d, "img"), os.path.join(d, "at")
        os.mkdir(at)
        with open(img, "wb") as f:
            f.truncate(600 * 1024 * 1024)
        self.sh(*mkfs, img)
        self.sh("mount", "-o", opts, img, at)
        self.addCleanup(self.sh, "umount", at)
        return img, at

    def program(self, at):
        path = os.path.join(at, "su-lab")
        with open(path, "wb") as f:
            f.write(b"A" * 6000 + self.MARK + b"B" * 70001)
        os.chmod(path, 0o4755)
        return path

    def reload(self):
        os.sync()
        with open("/proc/sys/vm/drop_caches", "w") as f:
            f.write("3")

    def alter(self, img, path, journaled=False):
        """Change the file on the disk, below the mount. A disk that journals file data may hold it twice, in the
        journal and in its place: there every copy is changed."""
        self.reload()
        with open(path, "rb") as f:
            f.read()
        with open(img, "r+b") as f, agent.mmap.mmap(f.fileno(), 0) as m:
            copies = 0
            while (i := m.find(self.MARK)) >= 0:
                m[i:i + 34] = b"X" * 34
                copies += 1
            m.flush()
        self.assertGreater(copies, 0)
        if not journaled:
            self.assertEqual(copies, 1, "the mark must be in one file only")

    def test_the_whole_way_to_the_operator_on_ext4(self):
        self.whole_way("ext4", "mkfs.ext4", "-q", "-F")

    def test_the_whole_way_to_the_operator_on_xfs(self):
        self.whole_way("xfs", "mkfs.xfs", "-q", "-f")

    def whole_way(self, fstype, *mkfs):
        img, at = self.mounted(*mkfs)
        self.assertEqual(agent._mount_fstype(at, agent._read_mounts()), fstype)
        path = self.program(at)
        c = agent.PageCacheCollector(targets=lambda: agent.pagecache_targets((at,), ()))

        def status():
            c.collect_once()
            s = c.summary()
            return s["checked"], s["altered"], s["health_state"]
        keep = os.path.join(at, "other")                      # so that something is always compared
        with open(keep, "wb") as f:                           # without the mark, which alter() looks for
            f.write(b"C" * 50000)
        os.chmod(keep, 0o4755)
        self.assertEqual(status(), (2, 0, "live"))
        self.alter(img, path)
        self.assertEqual(status(), (2, 1, "live"))
        node, = c.snapshot()
        self.assertEqual((node["detail"]["offset"], node["detail"]["changed"]), (6000, 34))
        self.assertTrue(agent.rule_node_matches(RULES["b-pagecache-altered"], node))
        os.rename(path, path + ".away")
        self.assertEqual(status()[1:], (1, "partial"))
        self.assertEqual(c.snapshot()[0]["detail"]["not_checked_why"], "the file is gone")
        os.rename(path + ".away", path)
        self.assertEqual(status()[1], 1)
        self.reload()
        self.assertEqual(status()[1:], (0, "live"))
        self.assertTrue(c.snapshot()[0]["detail"]["restored_at"])

    def test_a_disk_that_journals_file_data_is_never_called_the_same(self):
        img, at = self.mounted("mkfs.ext4", "-q", "-F", opts="loop,data=journal")
        path = self.program(at)
        self.alter(img, path, journaled=True)
        self.assertEqual(agent.pagecache_compare(path)[0], "unreadable")


if __name__ == "__main__":
    unittest.main(verbosity=2)
