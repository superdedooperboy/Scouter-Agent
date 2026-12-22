#!/usr/bin/env python3
"""The console's port: 28787 for a new install, and whatever an installed service already uses for everything else.

The same file lives in both agents' test folders. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import io
import os
import plistlib
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

MAC = os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py"))


PROC = MAC or os.path.exists("/proc/self/stat")                  # the Linux agent's own tests also run on a Mac


@unittest.skipUnless(MAC, "the extension is kept next to the Mac agent")
class Extension(unittest.TestCase):
    def test_its_settings_page_suggests_the_default_port(self):
        with open(os.path.join(AGENT_DIR, "extension", "options.html"), encoding="utf-8") as f:
            ports = re.findall(r"http://127\.0\.0\.1:(\d+)", f.read())
        self.assertEqual(set(ports), {str(agent.DEFAULT_PORT)})


class Port(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()

    def service(self, *extra):
        path = self.root + (agent.SERVICE_PLIST if MAC else agent.SERVICE_UNIT)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        argv = ["/usr/bin/python3", "/opt/scouter/agent/agent.py", "--no-open", *extra]
        with open(path, "wb") as f:
            f.write(plistlib.dumps({"ProgramArguments": argv}) if MAC else
                    ("[Service]\n# --port 1\nExecStart=%s\n" % " ".join(argv)).encode())

    def test_the_service_says_which_port_it_is_on(self):
        self.assertEqual(agent.service_port(self.root), (None, "absent"))
        for extra, want in (((), (8787, "default")), (("--port", "9100"), (9100, "set")),
                            (("--port=9101", "--interval", "5"), (9101, "set")), (("--interval", "5"), (8787, "default")),
                            (("--mesh-port", "7"), (8787, "default")), (("--port", "9100", "--port", "9101"), (9101, "set")),
                            (("--port=9100", "--port", "9101"), (9101, "set")), (("--port", "9100", "--port=9101"), (9101, "set")),
                            (("--port", "x"), (None, "unreadable")), (("--port",), (None, "unreadable")),
                            (("--port", "70000"), (None, "unreadable")), (("--port=0",), (None, "unreadable"))):
            self.service(*extra)
            self.assertEqual(agent.service_port(self.root), want, extra)

    def test_a_damaged_service_file_is_not_a_guess(self):
        self.service()
        path = self.root + (agent.SERVICE_PLIST if MAC else agent.SERVICE_UNIT)
        for body in (b"", b"<plist><dict><key>", b"text", b"<?xml version='1.0'?><plist><array/></plist>", b"bplist00xx",
                     b"\xff\xfe", plistlib.dumps({"ProgramArguments": []}), plistlib.dumps({"ProgramArguments": "x --port 1"}),
                     b"[Service]\nExecStart=\n", b"[Service]\nExecStart=python3 'agent.py\n"):
            with open(path, "wb") as f:
                f.write(body)
            self.assertEqual(agent.service_port(self.root), (None, "unreadable"), body)
            for ask in ("--sign-in", "--service-status", "--restart-service", "--service-port"):
                with mock.patch.object(agent, "console_sign_in_main") as signed_in:
                    self.assertEqual(self.resolved(ask), [], (ask, body))         # nothing was asked of any port
                signed_in.assert_not_called()
            self.assertEqual(self.resolved("--sign-in", "--port", "9100"), [9100])
            self.assertEqual(self.resolved("--install-service"), [28787])         # which repairs it

    def test_break_glass_opens_without_guessing_a_port(self):
        path = self.root + (agent.SERVICE_PLIST if MAC else agent.SERVICE_UNIT)
        self.service("--port", "x")
        self.assertTrue(os.path.exists(path))
        grant = {"ok": True, "grant": {"minutes": 5, "host": "h", "by": "b", "expires": 0}}
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["agent.py", "--service-root", self.root, "--break-glass", "5", "--reason", "r"]), \
                mock.patch.object(agent, "breakglass_write", return_value=grant), \
                mock.patch.object(agent, "console_new_code") as code, redirect_stdout(out), self.assertRaises(SystemExit) as end:
            agent.main()
        code.assert_not_called()
        self.assertEqual(end.exception.code, 0)
        self.assertIn("OPEN for 5", out.getvalue())
        self.assertIn("Name the port", out.getvalue())

    def resolved(self, *argv):
        """The ports main() hands to a command."""
        seen = []
        with mock.patch.object(sys, "argv", ["agent.py", "--service-root", self.root, *argv]), \
                mock.patch.object(agent, "service_main", side_effect=lambda a, *_: seen.append(a.port) or 0), \
                mock.patch.object(agent, "console_sign_in_main", side_effect=lambda port: seen.append(port) or 0), \
                redirect_stdout(io.StringIO()):
            try:
                agent.main()
            except SystemExit:
                pass
        return seen

    def test_which_port_a_command_means(self):
        self.assertEqual(self.resolved("--service-status"), [28787])
        self.assertEqual(self.resolved("--install-service"), [28787])
        self.service()                                            # installed by 1.18.4 or older
        self.assertEqual(self.resolved("--service-status"), [8787])
        self.assertEqual(self.resolved("--install-service"), [28787])
        self.assertEqual(self.resolved("--install-service", "--port", "8787"), [8787])
        for port in (9100, 8787):                                 # somebody chose it, so an install keeps it
            self.service("--port", str(port))
            self.assertEqual(self.resolved("--service-status"), [port])
            self.assertEqual(self.resolved("--sign-in"), [port])
            self.assertEqual(self.resolved("--install-service"), [port])
            self.assertEqual(self.resolved("--install-service", "--port", "9200"), [9200])

    def test_an_install_writes_one_port_that_everything_reads_alike(self):
        for given in (["--port", "9100", "--port", "9101"], ["--port=9100", "--interval", "5", "--port=9101"],
                      ["--port", "9100", "--port=9101", "--interval", "5"]):
            extra, _ = agent.service_extra_args(["--install-service", *given])
            args = agent.with_port(extra, 9101)
            self.assertEqual([a for a in args if a.startswith("--port")], ["--port"], given)
            path = self.root + (agent.SERVICE_PLIST if MAC else agent.SERVICE_UNIT)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(plistlib.dumps(agent.service_plist("/usr/bin/python3", "/x y", args)) if MAC else
                        agent.service_unit("/usr/bin/python3", "/x y", args).encode())
            self.assertEqual(agent.service_port(self.root), (9101, "set"), given)
            self.assertEqual("--interval" in args, "--interval" in given)

    @unittest.skipUnless(MAC, "the double-click launcher is for macOS")
    def test_the_launcher_opens_the_port_the_service_uses(self):
        with open(os.path.join(AGENT_DIR, "Launch Mac Scouter.command"), encoding="utf-8") as f:
            script = f.read()
        folder, tools = tempfile.mkdtemp(), tempfile.mkdtemp()
        for a, b in (('SERVICE_PLIST="/Library', 'SERVICE_PLIST="%s/Library' % self.root),
                     ("agent.py --service-port", "agent.py --service-root %s --service-port" % shlex.quote(self.root))):
            self.assertEqual(script.count(a), 1, a)
            script = script.replace(a, b)
        with open(os.path.join(folder, "launch"), "w", encoding="utf-8") as f:
            f.write(script)
        os.symlink(os.path.join(AGENT_DIR, "agent.py"), os.path.join(folder, "agent.py"))
        for name, body in (("curl", "exit 0"), ("open", 'echo "OPENED $1"'), ("id", "echo 501"), ("sudo", "exit 9")):
            with open(os.path.join(tools, name), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n%s\n" % body)
            os.chmod(os.path.join(tools, name), 0o755)
        os.symlink(sys.executable, os.path.join(tools, "python3"))
        env = dict(os.environ, PATH=tools + ":" + os.environ["PATH"])
        for extra, want in (((), 8787), (("--port=9101",), 9101), (("--port", "9100", "--port", "9101"), 9101), (("--port", "x"), None)):
            self.service(*extra)
            p = subprocess.run(["/bin/bash", os.path.join(folder, "launch")], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(re.findall(r"OPENED http://localhost:(\d+)/", p.stdout), [str(want)] if want else [], (extra, p.stdout, p.stderr))
            if not want:
                self.assertIn("To repair it", p.stdout)
                self.assertNotEqual(p.returncode, 0)

    def test_what_an_install_says_about_the_port(self):
        for was, how, now, told in ((8787, "default", 28787, "from port 8787 to 28787"), (None, "absent", 28787, ""),
                                    (28787, "set", 28787, ""), (9100, "set", 9100, "9100, as before"),
                                    (9100, "set", 9200, "from port 9100 to 9200"), (None, "unreadable", 28787, "couldn't be read")):
            out = []
            agent._say_port(out.append, was, how, now)
            self.assertEqual(bool(out), bool(told), (was, how, now))
            self.assertIn(told, "".join(out))

    def test_the_sign_in_command_names_its_port(self):
        for port in (8787, 28787, 9100):
            self.assertTrue(agent._console_command_line(port).endswith(" --sign-in --port %d" % port))

    def test_nothing_else_says_the_old_port(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            hits = [ln for ln in f if re.search(r"\b8787\b", ln)]
        self.assertEqual(len(hits), 2, hits)                      # the constant, and the comment that explains it


STAND_IN = """import http.server, json, os, sys
sys.path.insert(0, %r)
import agent
class Answer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"ok": True, "version": "1"}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
web = http.server.HTTPServer(("127.0.0.1", 0), Answer)
port = web.server_address[1]
agent.console_key_write(port, "k", sys.argv[1])
local = agent.console_server_local(port, Answer, sys.argv[1])
print(port, flush=True)
local.serve_forever()
"""
UNRELATED = """import socket, sys, time
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen()
print(s.getsockname()[1], flush=True)
time.sleep(60)
"""


class Handover(unittest.TestCase):
    """An install stops an agent that somebody started by hand, and nothing else. With --yes nobody is asked."""

    def setUp(self):
        self.home = tempfile.mkdtemp(dir="/tmp")                  # a socket's path has to be short
        self.addCleanup(shutil.rmtree, self.home, True)
        self.run_dir = os.path.join(self.home, ".scouter", "run")
        self.said = []
        me = mock.Mock(pw_dir=self.home)
        for p in (mock.patch.object(agent.pwd, "getpwuid", return_value=me),
                  mock.patch.object(agent.ServiceInstaller, "say", side_effect=lambda m="": self.said.append(m))):
            p.start()
            self.addCleanup(p.stop)

    def start(self, code, *args):
        folder = tempfile.mkdtemp(dir=self.home)
        path = os.path.join(folder, "agent.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(code)
        p = subprocess.Popen([sys.executable, path, *args], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        return p, int(p.stdout.readline())

    def clear(self, port, old, **kw):
        """clear_port with real processes, on a computer whose old default port is `old`."""
        inst = agent.ServiceInstaller(yes=True, port=port)
        with mock.patch.object(agent, "OLD_DEFAULT_PORT", old), \
                mock.patch.object(agent.ServiceInstaller, "_service_pids", return_value=kw.get("service", set())):
            return inst.clear_port()

    def free(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    @unittest.skipUnless(PROC, "needs /proc")
    def test_an_unrelated_agent_py_is_left_alone(self):
        p, port = self.start(UNRELATED)
        self.assertTrue(self.clear(self.free(), port))            # on the old port: the install goes on
        self.assertIn("stop it yourself", "".join(self.said))
        self.assertFalse(self.clear(port, self.free()))           # on the port it needs: the install stops
        self.assertIn("in use by another program", "".join(self.said))
        time.sleep(0.3)
        self.assertIsNone(p.poll())

    @unittest.skipUnless(PROC, "needs /proc")
    def test_an_old_key_file_does_not_make_it_an_agent(self):
        p, port = self.start(UNRELATED)
        agent.console_key_write(port, "k", self.run_dir)
        path = os.path.join(self.run_dir, "console-%d.json" % port)
        with open(path, "w", encoding="utf-8") as f:              # its number was an agent's once
            f.write('{"key": "k", "pid": %d}' % p.pid)
        self.assertTrue(self.clear(self.free(), port))
        self.assertFalse(self.clear(port, self.free()))
        self.assertIsNone(p.poll())

    @unittest.skipUnless(PROC, "needs /proc")
    @unittest.skipIf(os.geteuid() == 0, "root's agent uses /var/run/scouter")
    def test_an_agent_started_by_hand_is_handed_over(self):
        for on_old_port in (True, False):
            p, port = self.start(STAND_IN % AGENT_DIR, self.run_dir)
            seen = agent.ServiceInstaller(yes=True)._listener_pids(port)
            self.assertEqual(seen, [p.pid])
            other = self.free()
            self.assertTrue(self.clear(other if on_old_port else port, port if on_old_port else other), self.said)
            self.assertEqual(p.wait(10), -signal.SIGTERM)

    @unittest.skipUnless(PROC, "needs /proc")
    def test_the_service_itself_is_not_signaled(self):
        p, port = self.start(UNRELATED)
        self.assertTrue(self.clear(port, port, service={p.pid}))
        self.assertTrue(self.clear(port, port, service={os.getpid()}))      # the launcher, whose child it is
        self.assertIsNone(p.poll())

    def test_nobody_is_signaled_for_a_number_that_changed_hands(self):
        me = (501, "start 1", "python3 /x/agent.py")
        other, renamed = (501, "start 2", "python3 /x/agent.py"), (501, "start 1", "(zombie)")
        for facts, sent in (([other], []), ([None], []), ([renamed], []), ([me, other], [signal.SIGTERM]),
                            ([me, None], [signal.SIGTERM]), ([me] * 51 + [other], [signal.SIGTERM]),
                            ([me] * 100, [signal.SIGTERM, signal.SIGKILL])):
            got, left = [], iter(facts + facts[-1:] * 99)
            inst = agent.ServiceInstaller(yes=True)
            with mock.patch.object(agent.os, "kill", side_effect=lambda pid, sig: got.append(sig)), \
                    mock.patch.object(agent.time, "sleep"), mock.patch.object(inst, "_facts", side_effect=lambda pid: next(left)):
                gone = inst.stop_by_hand(4242, me)
            self.assertEqual(got, sent, facts[:2])
            self.assertEqual(gone, facts[-1] is not me)

    def test_a_listener_that_cannot_be_looked_at_stops_the_install(self):
        for listening, goes_on in (([[4242], [4242], []], False), ([[4242], [], []], True)):
            left = iter(listening)
            inst = agent.ServiceInstaller(yes=True, port=28787)
            with mock.patch.object(inst, "_facts", return_value=None), mock.patch.object(inst, "_parent", return_value=None), \
                    mock.patch.object(inst, "_service_pids", return_value=set()), \
                    mock.patch.object(inst, "_listener_pids", side_effect=lambda port: next(left)), \
                    mock.patch.object(agent.os, "kill") as kill:
                self.assertEqual(inst.clear_port(), goes_on)
            kill.assert_not_called()

    def test_a_command_that_only_mentions_agent_py(self):
        for cmd in ("vim /srv/agent.py", "python3 -m http.server --directory /srv/agent.py", "nginx", "python3 /opt/other/agent.py"):
            inst = agent.ServiceInstaller(yes=True, port=28787)
            with mock.patch.object(inst, "_facts", return_value=(os.getuid(), "s", cmd)), \
                    mock.patch.object(inst, "_parent", return_value=1), mock.patch.object(inst, "_service_pids", return_value=set()), \
                    mock.patch.object(inst, "_listener_pids", side_effect=lambda port: [4242] if port == 8787 else []), \
                    mock.patch.object(agent.os, "kill") as kill:
                self.assertTrue(inst.clear_port())
            kill.assert_not_called()

    def test_the_key_of_an_agent_that_ended_is_not_used(self):
        p, port = self.start(UNRELATED)
        agent.console_key_write(port, "k", self.run_dir)
        self.assertEqual(agent.console_key_read(port, self.run_dir, os.getuid()), "k")
        p.kill()
        p.wait()
        with open(os.path.join(self.run_dir, "console-%d.json" % port), "w", encoding="utf-8") as f:
            f.write('{"key": "k", "pid": %d}' % p.pid)
        self.assertEqual(agent.console_key_read(port, self.run_dir, os.getuid()), "")


if __name__ == "__main__":
    unittest.main()
