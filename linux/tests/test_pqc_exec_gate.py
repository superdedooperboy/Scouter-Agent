#!/usr/bin/env python3
"""Quantum readiness (1.18): root never executes a binary another user controls, and never blocks on or\nreads without end a file another user controls.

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
from unittest import mock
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

    @unittest.skipIf(os.getuid() == 0, "the tool has to belong to a normal user")
    def test_further_arguments_are_passed_on_but_never_checked(self):
        rec = Recorder()
        with mock.patch.object(agent, "pqc_exec_controller", lambda p: asked.append(p)):
            asked = []
            agent.pqc_run_tool(["/bin/echo"], 5, rec, euid=0, args=["-title", "/tmp/x"])
        self.assertEqual((asked, rec.calls), (["/bin/echo"], [["/bin/echo", "-title", "/tmp/x"]]))
        agent.pqc_run_tool([self.mine], 5, rec, euid=0, args=["-V"])
        self.assertEqual(self.demoted.calls, [([self.mine, "-V"], os.getuid())])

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


def _bounded(fn, secs=5):
    """Run fn in a thread; (finished, result). A regression to a blocking read fails, not hangs."""
    import threading
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("r", fn()), daemon=True)
    t.start()
    t.join(secs)
    return (not t.is_alive()), box.get("r")


class UntrustedFiles(unittest.TestCase):
    """Root reads files other users control; none of them may block, read without end, or exceed a cap."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="pqc-files-"))
        self.fifo = os.path.join(self.tmp, "fifo")
        os.mkfifo(self.fifo)
        self.zero = os.path.join(self.tmp, "zero")
        os.symlink("/dev/zero", self.zero)

    def test_open_regular_refuses_fifo_and_devices(self):
        for p in (self.fifo, self.zero, "/dev/zero", self.tmp):
            done, f = _bounded(lambda p=p: agent.pqc_open_regular(p, 1024))
            self.assertTrue(done, p)
            self.assertIsNone(f, p)

    def test_open_regular_enforces_the_cap(self):
        p = os.path.join(self.tmp, "big")
        with open(p, "wb") as f:
            f.write(b"x" * 2048)
        self.assertIsNone(agent.pqc_open_regular(p, 1024))
        f = agent.pqc_open_regular(p, 4096)
        self.assertIsNotNone(f)
        with f:
            self.assertEqual(len(f.read()), 2048)

    def test_readers_return_nothing_for_hostile_paths(self):
        for p in (self.fifo, self.zero):
            for fn in (lambda: agent._pqc_read_small(p), lambda: agent.pqc_binary_lib_version(p),
                       lambda: agent.pqc_go_version(p)):
                done, r = _bounded(fn)
                self.assertTrue(done, p)
                self.assertIn(r, (None, (None, None)))

    def test_ssh_inventory_survives_a_hostile_home(self):
        home = os.path.join(self.tmp, "home")
        os.makedirs(os.path.join(home, ".ssh"))
        os.mkfifo(os.path.join(home, ".ssh", "known_hosts"))
        os.symlink("/dev/zero", os.path.join(home, ".ssh", "authorized_keys"))
        os.mkfifo(os.path.join(home, ".ssh", "config"))
        rec = lambda cmd, timeout=None: (0, "", "OpenSSH_9.9p2, LibreSSL 3.3.6") if cmd[1] == "-V" else (0, "", "")
        done, inv = _bounded(lambda: agent.pqc_ssh_inventory([home], run_cmd=rec, euid=501,
                                                             etc=os.path.join(self.tmp, "etc")))
        self.assertTrue(done)
        self.assertEqual(inv["keys"]["known_hosts"], {})
        self.assertEqual(inv["keys"]["authorized_keys"], {})


class Trickle:
    """A probed server that never finishes: each recv returns `chunk` after `delay` seconds."""
    def __init__(self, chunk, delay=0.0):
        self.chunk, self.delay, self.timeout, self.sent = chunk, delay, None, b""

    def settimeout(self, t):
        self.timeout = t

    def gettimeout(self):
        return self.timeout

    def recv(self, n):
        if self.delay:
            import time
            time.sleep(self.delay)
        return self.chunk[:n]

    def sendall(self, b):
        self.sent += b

    def close(self):
        pass


class HostileServers(unittest.TestCase):
    """A probed server can't hold the collector: byte caps AND a whole-exchange deadline."""

    def setUp(self):
        self._orig = agent.PQC_PROBE_DEADLINE
        agent.PQC_PROBE_DEADLINE = 0.4

    def tearDown(self):
        agent.PQC_PROBE_DEADLINE = self._orig

    def probe(self, fn, sock):
        import time
        t0 = time.monotonic()
        done, res = _bounded(lambda: fn("192.0.2.1", connect=lambda addr, timeout=None: sock), 10)
        return done, res, time.monotonic() - t0

    def test_ssh_slow_pre_banner_lines_hit_the_deadline(self):
        done, res, took = self.probe(agent.pqc_probe_ssh, Trickle(b"hello\n", 0.05))
        self.assertTrue(done)
        self.assertEqual(res["verdict"], "unknown")
        self.assertLess(took, 3)

    def test_ssh_fast_endless_pre_banner_lines_hit_the_byte_cap(self):
        sock = Trickle(b"x" * 100 + b"\n")
        done, res, _ = self.probe(agent.pqc_probe_ssh, sock)
        self.assertTrue(done)
        self.assertEqual(res["verdict"], "unknown")

    def test_ssh_trickled_kexinit_hits_the_deadline(self):
        class Slow(Trickle):
            def __init__(self):
                super().__init__(b"", 0.05)
                self.n = 0
            def recv(self, n):
                self.n += 1
                if self.n == 1:
                    return b"SSH-2.0-x\r\n\x00\x00\x10\x00"     # banner + a 4 KiB packet header
                return super().recv(n) or b"\x00"
        done, res, took = self.probe(agent.pqc_probe_ssh, Slow())
        self.assertTrue(done)
        self.assertEqual(res["verdict"], "unknown")
        self.assertLess(took, 3)

    def test_tls_trickled_record_hits_the_deadline(self):
        sock = Trickle(b"\x16", 0.05)            # one byte at a time, forever
        done, res, took = self.probe(agent.pqc_probe_tls, sock)
        self.assertTrue(done)
        self.assertLess(took, 3)


class ServedCertificate(unittest.TestCase):
    """pqc_fetch_served_cert: a real handshake still works; a trickling server hits the deadline."""

    def serve(self, handler):
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)

        def run():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                handler(conn)
        threading.Thread(target=run, daemon=True).start()
        return srv.getsockname()[1]

    def test_real_handshake_returns_the_served_certificate(self):
        import shutil
        import ssl
        import subprocess
        exe = shutil.which("openssl")
        if not exe:
            self.skipTest("no openssl CLI to make a throwaway certificate")
        tmp = tempfile.mkdtemp(prefix="pqc-cert-")
        key, crt = os.path.join(tmp, "k.pem"), os.path.join(tmp, "c.pem")
        r = subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                            "-days", "1", "-subj", "/CN=localhost"], capture_output=True)
        if r.returncode != 0:
            self.skipTest("openssl could not make a certificate")
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)

        def handler(conn):
            try:
                with sctx.wrap_socket(conn, server_side=True) as t:
                    t.recv(1)
            except (OSError, ssl.SSLError):
                pass
        port = self.serve(handler)
        done, res = _bounded(lambda: agent.pqc_fetch_served_cert("127.0.0.1", port), 10)
        self.assertTrue(done)
        with open(crt) as f:
            self.assertEqual(res[0], ssl.PEM_cert_to_DER_cert(f.read()))
        self.assertTrue(res[1].startswith("TLS"))

    def test_trickling_handshake_hits_the_deadline(self):
        import time

        def handler(conn):
            conn.recv(4096)                                    # the ClientHello
            try:
                conn.sendall(b"\x16\x03\x03\x40\x00")              # a 16 KiB handshake record...
                for _ in range(100):                           # ...delivered one byte at a time
                    time.sleep(0.1)
                    conn.sendall(b"\x00")
            except OSError:
                pass
        port = self.serve(handler)
        orig = agent.PQC_PROBE_DEADLINE
        agent.PQC_PROBE_DEADLINE = 0.5
        try:
            t0 = time.monotonic()
            done, res = _bounded(lambda: self._fetch_err(port), 10)
        finally:
            agent.PQC_PROBE_DEADLINE = orig
        self.assertTrue(done)
        self.assertIsInstance(res, Exception)
        self.assertLess(time.monotonic() - t0, 3)

    @staticmethod
    def _fetch_err(port):
        try:
            return agent.pqc_fetch_served_cert("127.0.0.1", port)
        except Exception as e:  # noqa: BLE001
            return e


@unittest.skipUnless(hasattr(agent, "_terminal_notifier"), "macOS agent")
class ClickableBanner(unittest.TestCase):
    TEXT = ["-title", "T", "-message", "M", "-open", "http://127.0.0.1:8787/", "-subtitle", "S"]

    def banner(self, wrap):
        ran, tool = [], []
        with mock.patch.object(agent, "_terminal_notifier", lambda: "/x/tn"), \
                mock.patch.object(agent, "_as_gui_user", wrap), \
                mock.patch.object(agent, "run", lambda c, timeout: ran.append(c) or (0, "", "")), \
                mock.patch.object(agent, "pqc_run_tool", lambda c, t, args: tool.append(c + args) or (0, "", "")):
            ok = agent.notify_macos("T", "M", "S", url="http://127.0.0.1:8787/")
        return ok, ran, tool

    def test_by_hand_it_runs_as_the_tools_owner(self):
        self.assertEqual(self.banner(lambda c: c), (True, [], [["/x/tn"] + self.TEXT]))

    def test_the_service_runs_it_as_the_logged_in_user(self):
        self.assertEqual(self.banner(lambda c: ["as", "dev"] + c), (True, [["as", "dev", "/x/tn"] + self.TEXT], []))

    def test_nobody_logged_in(self):
        self.assertEqual(self.banner(lambda c: None), (False, [], []))


if __name__ == "__main__":
    unittest.main()
