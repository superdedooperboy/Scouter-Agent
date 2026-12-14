#!/usr/bin/env python3
"""What leaves the host in an AI prompt: listed fields only, with this machine's people, name and internal
addresses replaced. Pure stdlib; the same file runs in both agents' test folders.
"""
import json
import os
import pwd
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import agent  # noqa: E402


def account(name, uid, home):
    return pwd.struct_passwd((name, "x", uid, uid, "", home, "/bin/sh"))


class Redaction(unittest.TestCase):
    def redactor(self, enabled=True):
        people = [account("root", 0, "/root"), account("alice", 1000, "/home/alice"), account("build", 1001, "/home/build"),
                  account("_www", 70, "/Library/WebServer")]
        with mock.patch.object(agent.pwd, "getpwall", lambda: people), \
                mock.patch.object(agent.getpass, "getuser", lambda: "root"), \
                mock.patch.object(agent.os, "listdir", lambda p: ["Shared", "bob"]), \
                mock.patch.object(agent.socket, "gethostname", lambda: "finance-laptop.corp.example"), \
                mock.patch.dict(os.environ, {"SUDO_USER": ""}):
            return agent.PromptRedactor(enabled=enabled)

    def test_people_are_hidden_although_the_agent_runs_as_root(self):
        t = self.redactor().text
        self.assertEqual(t("/Users/alice/x /home/bob/y"), "/Users/<user>/x /home/<user>/y")
        self.assertEqual(t("su alice; ssh bob@203.0.113.5"), "su <user>; ssh <user>@203.0.113.5")
        self.assertEqual(t("on finance-laptop and finance-laptop.corp.example"), "on <host> and <host>")
        self.assertEqual(t("curl 10.1.2.3 192.168.0.9 8.8.8.8"), "curl <internal-ip> <internal-ip> 8.8.8.8")

    def test_the_command_itself_stays_readable(self):
        t = self.redactor().text
        for keep in ("sudo rm -rf /var/log /dev/null", "make build", "bobsled alicex", "/Users/Shared/x"):
            self.assertEqual(t(keep), keep)
        self.assertEqual(t("/home/build/x"), "/home/<user>/x")

    def test_only_listed_fields(self):
        out = self.redactor().alert({"cmdline": "x /home/alice", "user": "alice", "new_field": 1})
        self.assertEqual(out, {"cmdline": "x /home/<user>"})
        self.assertEqual(self.redactor(False).alert({"cmdline": "x /home/alice", "user": "alice"}), {"cmdline": "x /home/alice"})

    def test_unattended_decisions(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        sent = []
        ai = types.SimpleNamespace(available=lambda: True,
                                   decide_response=lambda p: sent.append(p) or {"ok": False, "error": "x"})
        with mock.patch.object(agent, "HERE", tmp):
            r = agent.Responder(ai=ai)
        r.redactor, r.ai_auto, r.mode = self.redactor(), "dry-run", "defensive"
        with mock.patch.object(type(r), "auto_stage", lambda self, which: (1, "dry-run")):
            r._process_ai_job({"id": "n", "type": "process", "label": "sh", "reasons": [{"text": "alice ran it"}],
                               "detail": {"cmdline": "sh /Users/alice/a.sh 10.0.0.4", "user": "alice", "pid": 9}})
        self.assertEqual(len(sent), 1)
        text = json.dumps(sent)
        for private in ("alice", "10.0.0.4"):
            self.assertNotIn(private, text)
        self.assertIn("a.sh", text)

    def test_explaining_an_alert(self):
        seen = []
        ai = agent.AIClient.__new__(agent.AIClient)
        ai.redactor = self.redactor()
        with mock.patch.object(agent, "ai_messages", lambda kind, payload: seen.append((kind, payload)) or ("s", "u")), \
                mock.patch.object(agent.AIClient, "enabled_profiles", lambda self: [], create=True), \
                mock.patch.object(agent.AIClient, "preferred", lambda self: None, create=True), \
                mock.patch.object(agent.AIClient, "chat", lambda self, *a, **k: {"ok": False}, create=True):
            ai.analyze("explain", {"cmdline": "/home/alice/x"})
            ai.analyze("hunt", {"question": "what did alice run"})         # the operator's own question is left as is
        self.assertEqual(seen, [("explain", {"cmdline": "/home/<user>/x"}), ("hunt", {"question": "what did alice run"})])


if __name__ == "__main__":
    unittest.main()
