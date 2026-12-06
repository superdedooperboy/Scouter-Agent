#!/usr/bin/env python3
"""Quantum readiness (1.18): root never executes a binary another user controls.

The host crypto inventory runs Python, Node, Java, curl and openssl builds to read their TLS library
version, including executables of running processes. As root, any binary that a non-root user owns or can
write (the file or a directory above it) must run as that user, never as root; one that can't be
inspected is skipped. Pure stdlib; the same file runs in both agents' test folders.

Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import os
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


class Recorder:
    def __init__(self, out="OpenSSL 3.5.7 9 Jun 2026\n3.14.6\n"):
        self.calls, self.out = [], out

    def __call__(self, cmd, timeout=None):
        self.calls.append(list(cmd))
        return 0, self.out, ""


class Demoted:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, uid, timeout):
        self.calls.append((list(cmd), uid))
        return 0, "OpenSSL 3.0.15 3 Sep 2024\n3.12.9\n", ""


class Gate(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="pqc-gate-"))
        self.mine = os.path.join(self.tmp, "node")
        with open(self.mine, "w") as f:
            f.write("#!/bin/sh\necho pwned\n")
        os.chmod(self.mine, stat.S_IRWXU)
        self.demoted = Demoted()
        self._orig = agent._pqc_run_demoted
        agent._pqc_run_demoted = self.demoted

    def tearDown(self):
        agent._pqc_run_demoted = self._orig

    def test_system_binary_is_trusted(self):
        self.assertIsNone(agent.pqc_exec_controller("/bin/sh"))

    def test_user_owned_binary_is_controlled_by_its_owner(self):
        self.assertEqual(agent.pqc_exec_controller(self.mine), os.getuid())

    def test_missing_binary_cannot_be_inspected(self):
        self.assertEqual(agent.pqc_exec_controller(os.path.join(self.tmp, "nope")), -1)

    def test_root_runs_a_user_binary_as_that_user(self):
        rec = Recorder()
        rc, _, _ = agent.pqc_run_tool([self.mine, "-p", "x"], 8, rec, euid=0)
        self.assertEqual(rc, 0)
        self.assertEqual(rec.calls, [])                       # never through the root runner
        self.assertEqual(self.demoted.calls, [([self.mine, "-p", "x"], os.getuid())])

    def test_root_runs_a_system_binary_itself(self):
        rec = Recorder()
        agent.pqc_run_tool(["/bin/sh", "-c", "true"], 8, rec, euid=0)
        self.assertEqual(len(rec.calls), 1)
        self.assertEqual(self.demoted.calls, [])

    def test_root_skips_what_it_cannot_inspect(self):
        rec = Recorder()
        rc, _, err = agent.pqc_run_tool([os.path.join(self.tmp, "gone"), "-V"], 8, rec, euid=0)
        self.assertEqual(rc, 127)
        self.assertIn("skipped", err)
        self.assertEqual((rec.calls, self.demoted.calls), ([], []))

    def test_non_root_runs_normally(self):
        rec = Recorder()
        agent.pqc_run_tool([self.mine, "-V"], 8, rec, euid=501)
        self.assertEqual(len(rec.calls), 1)
        self.assertEqual(self.demoted.calls, [])

    def test_symlink_is_judged_by_its_target(self):
        link = os.path.join(self.tmp, "python3")
        os.symlink(self.mine, link)
        self.assertEqual(agent.pqc_exec_controller(link), os.getuid())


class Permissions(unittest.TestCase):
    """Root-owned paths writable by others, simulated with a fake os.stat."""

    def check(self, modes):
        def fake_stat(p):
            mode, gid = modes[p]
            return SimpleNamespace(st_uid=0, st_gid=gid, st_mode=mode)
        orig_stat, orig_real = agent.os.stat, agent.os.path.realpath
        agent.os.stat, agent.os.path.realpath = fake_stat, (lambda p: p)
        try:
            return agent.pqc_exec_controller("/opt/x/bin/tool")
        finally:
            agent.os.stat, agent.os.path.realpath = orig_stat, orig_real

    def tree(self, **over):
        base = {"/": (stat.S_IFDIR | 0o755, 0), "/opt": (stat.S_IFDIR | 0o755, 0),
                "/opt/x": (stat.S_IFDIR | 0o755, 0), "/opt/x/bin": (stat.S_IFDIR | 0o755, 0),
                "/opt/x/bin/tool": (stat.S_IFREG | 0o755, 0)}
        base.update(over)
        return base

    def test_clean_root_tree_is_trusted(self):
        self.assertIsNone(self.check(self.tree()))

    def test_world_writable_directory_is_not(self):
        self.assertEqual(self.check(self.tree(**{"/opt/x": (stat.S_IFDIR | 0o777, 0)})), agent._pqc_nobody()[0])

    def test_group_writable_by_an_ordinary_group_is_not(self):
        self.assertEqual(self.check(self.tree(**{"/opt/x/bin/tool": (stat.S_IFREG | 0o775, 20)})),
                         agent._pqc_nobody()[0])

    def test_group_writable_by_wheel_is_fine(self):
        self.assertIsNone(self.check(self.tree(**{"/opt/x/bin": (stat.S_IFDIR | 0o775, 0)})))

    def test_sticky_world_writable_directory_is_fine(self):
        self.assertIsNone(self.check(self.tree(**{"/opt": (stat.S_IFDIR | 0o1777, 0)})))


class Inventory(unittest.TestCase):
    """The runtime inventory, as root, with a user-owned 'node' found among running processes."""

    def test_process_executable_never_runs_as_root(self):
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="pqc-gate-inv-"))
        node = os.path.join(tmp, "node")
        with open(node, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(node, stat.S_IRWXU)
        rec, dem = Recorder("v22.0.0 3.0.15\n"), Demoted()
        orig_dem, orig_euid = agent._pqc_run_demoted, agent.os.geteuid
        agent._pqc_run_demoted, agent.os.geteuid = dem, (lambda: 0)
        try:
            agent.pqc_runtime_inventory({"node": agent.pqc_proc_exes({1: {"exe": node}}, r"node")}, run_cmd=rec)
        finally:
            agent._pqc_run_demoted, agent.os.geteuid = orig_dem, orig_euid
        self.assertEqual(rec.calls, [])
        self.assertEqual([uid for _, uid in dem.calls], [os.getuid()])


if __name__ == "__main__":
    unittest.main()
