#!/usr/bin/env python3
"""The console's port: 28787 for a new install, and whatever an installed service already uses for everything else.

The same file lives in both agents' test folders. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import io
import os
import plistlib
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

MAC = os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py"))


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
        self.assertIsNone(agent.service_port(self.root))
        for extra, want in (((), 8787), (("--port", "9100"), 9100), (("--port=9101", "--interval", "5"), 9101),
                            (("--interval", "5"), 8787), (("--mesh-port", "7"), 8787)):
            self.service(*extra)
            self.assertEqual(agent.service_port(self.root), want, extra)

    def test_a_damaged_service_file_stops_nothing(self):
        self.service()
        path = self.root + (agent.SERVICE_PLIST if MAC else agent.SERVICE_UNIT)
        for body in (b"", b"<plist><dict><key>", b"text", b"<?xml version='1.0'?><plist><array/></plist>", b"bplist00xx", b"\xff\xfe"):
            with open(path, "wb") as f:
                f.write(body)
            self.assertEqual(agent.service_port(self.root), 8787, body)

    def resolved(self, *argv):
        """The port main() settles on, read where the sign-in command uses it."""
        seen = []
        with mock.patch.object(sys, "argv", ["agent.py", "--service-root", self.root, *argv]), \
                mock.patch.object(agent, "service_install", side_effect=lambda a, *_: seen.append(a.port) or 0), \
                mock.patch.object(agent, "service_status", side_effect=lambda a, *_: seen.append(a.port) or 0), \
                redirect_stdout(io.StringIO()):
            try:
                agent.main()
            except SystemExit:
                pass
        return seen[0]

    def test_which_port_a_command_means(self):
        self.assertEqual(self.resolved("--service-status"), 28787)
        self.assertEqual(self.resolved("--install-service"), 28787)
        self.service()                                            # installed by 1.18.4 or older
        self.assertEqual(self.resolved("--service-status"), 8787)
        self.assertEqual(self.resolved("--install-service"), 28787)
        self.assertEqual(self.resolved("--install-service", "--port", "8787"), 8787)
        self.service("--port", "9100")
        self.assertEqual(self.resolved("--service-status"), 9100)

    def test_a_move_is_announced_and_only_a_move(self):
        for was, now, told in ((8787, 28787, True), (None, 28787, False), (28787, 28787, False), (8787, 8787, False)):
            out = []
            agent._say_port_moved(out.append, was, now)
            self.assertEqual(bool(out), told, (was, now))
            if told:
                self.assertIn("from port 8787 to 28787", out[0])
                self.assertIn("--port 8787", out[1])

    def test_the_sign_in_command_names_its_port(self):
        for port in (8787, 28787, 9100):
            self.assertTrue(agent._console_command_line(port).endswith(" --sign-in --port %d" % port))

    def test_nothing_else_says_the_old_port(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            hits = [ln for ln in f if re.search(r"\b8787\b", ln)]
        self.assertEqual(len(hits), 2, hits)                      # the constant, and the comment that explains it


if __name__ == "__main__":
    unittest.main()
