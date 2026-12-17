"""Whether a program came from a package, where /bin and /lib are links into /usr and dpkg lists the old names."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402


class Packages(unittest.TestCase):
    def setUp(self):
        self.info = tempfile.mkdtemp()
        self.bin = os.path.join(os.path.realpath(tempfile.mkdtemp()), "tool")
        with open(self.bin, "wb") as f:
            f.write(b"one")
        self.sig = agent.SignatureChecker()
        self.sig.dpkg.INFO_DIR = self.info

    def package(self, name, path, data):
        for ext, text in (("list", path + "\n"), ("md5sums", "%s  %s\n" % (hashlib.md5(data).hexdigest(), path[1:]))):
            with open(os.path.join(self.info, "%s.%s" % (name, ext)), "w") as f:
                f.write(text)
        os.utime(self.info, ns=(1, self.sig.dpkg.stamp() + 10 ** 9))

    def test_old_and_new_names_are_the_same_file(self):
        real = os.path.realpath
        with mock.patch.object(agent.os.path, "realpath", lambda p: "/usr" + p if p in ("/bin", "/lib") else real(p)):
            self.package("systemd", "/lib/systemd/systemd", b"x")
            self.package("coreutils", "/usr/bin/env", b"y")
            d = self.sig.dpkg
            self.assertEqual(d.package_for("/usr/lib/systemd/systemd"), "systemd")
            self.assertEqual(d.recorded_md5("systemd", "/usr/lib/systemd/systemd"), hashlib.md5(b"x").hexdigest())
            self.assertEqual(d.package_for("/bin/env"), "coreutils")
            self.assertIsNone(d.package_for("/usr/library/systemd/systemd"))
            self.assertIsNone(d.package_for("/usr/sbin/env"))

    def test_not_where_they_are_different_folders(self):
        with mock.patch.object(agent.os.path, "realpath", lambda p: p):
            self.package("systemd", "/lib/systemd/systemd", b"x")
            self.assertIsNone(self.sig.dpkg.package_for("/usr/lib/systemd/systemd"))

    def test_installed_upgraded_and_changed_while_running(self):
        self.assertEqual(self.sig._classify(self.bin)["category"], "unpackaged")
        self.package("tool", self.bin, b"two")
        self.assertEqual(self.sig._classify(self.bin)["category"], "modified")
        self.package("tool", self.bin, b"one")
        self.assertEqual(self.sig._classify(self.bin)["category"], "packaged")
        with open(self.bin, "wb") as f:
            f.write(b"changed")
        self.assertEqual(self.sig._classify(self.bin)["category"], "modified")


class Shutdown(unittest.TestCase):
    def test_the_command_not_a_longer_name(self):
        rule = next(r for r in agent.BUILTIN_RULES if r["id"] == "b-shutdown")

        def hit(cmd):
            return agent.rule_node_matches(rule, {"type": "process", "detail": {"cmdline": cmd}})
        for cmd in ("shutdown -h now", "/sbin/reboot", "sh -c 'sleep 1; poweroff'", "sudo halt", "systemctl reboot", "init 0"):
            self.assertTrue(hit(cmd), cmd)
        for cmd in ("/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown --wait-for-signal",
                    "/usr/share/update-notifier/notify-reboot-required"):
            self.assertFalse(hit(cmd), cmd)


if __name__ == "__main__":
    unittest.main()
