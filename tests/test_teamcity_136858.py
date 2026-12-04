#!/usr/bin/env python3
"""CVE-2026-136858 (TeamCity build-agent takeover): log signature + advisory hunt.

JetBrains' only published indicator is a teamcity-server.log message about "the existing agent, but
different authorization token". The full line format is unpublished, so the signature matches the phrase
and the alert text tells the analyst to check the token (empty = expected, non-empty = suspect). These
tests pin: the phrase fires (case-insensitively) only in teamcity-server.log; the alert carries the
JetBrains source + triage note; older VulnCheck signatures keep their source; the scanner raises the node
end to end; and the advisory's history hunt finds the persisted alert.

Pure stdlib. Run from the repo root:  python3 -m unittest discover -s tests -v
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import agent  # noqa: E402

CVE = "CVE-2026-136858"
# Illustrative only: JetBrains has not published the full line, just the phrase inside it.
LINE = (b"[2026-12-03 10:14:07,512]   WARN - jetbrains.buildServer.AGENT - Agent registration rejected "
        b"for id 1: registration of the existing agent, but different authorization token "
        b"'a1b2c3d4e5f6' was provided\n")


def _advisory():
    return next(a for a in agent.ADVISORY_HUNTS if a["id"] == "teamcity-agent-takeover-2026-12")


class Signature(unittest.TestCase):
    def test_phrase_fires_in_teamcity_server_log(self):
        hit = agent.scan_log_data_for_ia(b"noise\n" + LINE, "/opt/teamcity/logs/teamcity-server.log")
        self.assertIsNotNone(hit)
        self.assertEqual(hit["cve"], CVE)
        self.assertEqual(hit["severity"], "high")
        self.assertEqual(hit["source"], "JetBrains advisory")
        self.assertIn("EMPTY authorization token", hit["note"])

    def test_case_insensitive(self):
        hit = agent.scan_log_data_for_ia(LINE.upper(), "teamcity-server.log")
        self.assertEqual((hit or {}).get("cve"), CVE)

    def test_gated_to_the_teamcity_server_log(self):
        self.assertIsNone(agent.scan_log_data_for_ia(LINE, "/var/log/nginx/access.log"))

    def test_benign_teamcity_log_is_quiet(self):
        benign = (b"[2026-12-03 10:00:00,000]   INFO - jetbrains.buildServer.AGENT - Agent \"linux-01\" "
                  b"{id=1} has been registered\n" * 50)
        self.assertIsNone(agent.scan_log_data_for_ia(benign, "teamcity-server.log"))

    def test_older_signatures_keep_the_vulncheck_source(self):
        data = (b"jetbrains.buildServer.agentServer.polling.Error.fromXml "
                b"com.thoughtworks.xstream.security.ForbiddenClassException "
                b"HSQLMetadataStorage$SchemaMismatchException")
        hit = agent.scan_log_data_for_ia(data, "teamcity-server.log")
        self.assertEqual(hit["cve"], "CVE-2026-63077")
        self.assertEqual(hit["source"], "VulnCheck IAC")
        self.assertEqual(hit["note"], "")


class ScannerEndToEnd(unittest.TestCase):
    def test_scanner_raises_the_alert_node_with_the_triage_note(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "teamcity-server.log")
            with open(p, "wb") as f:
                f.write(b"startup\n" + LINE)
            sc = agent.IALogScanner(files=(p,), globs=())
            sc._collect()
            nodes = sc.snapshot()
        self.assertEqual(len(nodes), 1)
        n = nodes[0]
        self.assertEqual(n["id"], "ia-log:%s:%s" % (CVE, p))
        self.assertEqual(n["severity"], "high")
        self.assertEqual(n["detail"]["source"], "JetBrains advisory")
        self.assertIn("check the token", json.dumps(n["reasons"]))


class AdvisoryHunt(unittest.TestCase):
    def test_shape(self):
        adv = _advisory()
        self.assertEqual(adv["severity"], "critical")
        self.assertEqual(len(adv["hunts"]), 3)
        self.assertIn("parse_lines(filename=OSPath)", adv["hunts"][1]["vql"])
        self.assertIn("different authorization token", adv["hunts"][1]["vql"])
        self.assertIn("CVE-2026-136858-patch", adv["hunts"][2]["vql"])

    def test_history_hunt_finds_the_persisted_alert(self):
        con = sqlite3.connect(":memory:")
        con.executescript(agent.HISTORY_SCHEMA)
        path = "/opt/teamcity/logs/teamcity-server.log"
        con.execute("INSERT INTO alerts(node_id,type,label,severity,score,reasons,detail,triage_status,"
                    "first_seen,last_seen,times_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    ("ia-log:%s:%s" % (CVE, path), "file", "exploit log trace: teamcity-server.log", "high",
                     82, "[]", "{}", "open", 1, 1, 1))
        con.execute("INSERT INTO alerts(node_id,type,label,severity,score,reasons,detail,triage_status,"
                    "first_seen,last_seen,times_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    ("ia-log:CVE-2026-63077:%s" % path, "file", "other", "critical", 92, "[]", "{}",
                     "open", 1, 1, 1))
        rows = con.execute(_advisory()["hunts"][1]["sql"]).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertIn(path, rows[0])

    def test_server_hunt_labels_server_and_agent(self):
        con = sqlite3.connect(":memory:")
        con.executescript(agent.HISTORY_SCHEMA)
        for key, cmd in (("s", "java -Dteamcity.home=/opt/teamcity org.apache.catalina.startup.Bootstrap start"),
                         ("a", "java -Dteamcity_logs=../logs/ jetbrains.buildServer.agent.AgentMain"),
                         ("x", "/usr/bin/python3 server.py")):
            con.execute("INSERT INTO processes(key,name,exe,cmdline,user,last_seen) VALUES(?,?,?,?,?,?)",
                        (key, "java", "/usr/bin/java", cmd, "teamcity", 1))
        roles = sorted(r[1] for r in con.execute(_advisory()["hunts"][0]["sql"]).fetchall())
        self.assertEqual(roles, ["build agent", "server"])


if __name__ == "__main__":
    unittest.main()
