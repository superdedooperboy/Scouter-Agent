#!/usr/bin/env python3
"""Alert headlines: every alert says WHAT fired in plain English, with its label kept as the subject.

The headline comes from the alert's own evidence (a detection-library match, a label that already states
the finding, the lead reason's title, its ATT&CK technique, or a generic title for the node type), so it
also applies to alerts already stored in history. The same file lives in both agents' test folders and
also checks that the shared block is byte-identical across the two agents and that every reason text
either agent writes has a title.

Also covers the process-name check, which cut a command line at its first space, so a helper whose path
contains spaces ("…/Google Chrome Helper (Renderer)") was flagged as masquerading as "Google".

Pure stdlib. Run from the agent folder:  python3 -m unittest discover -s tests -v
"""
import os
import re
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.dirname(HERE)
sys.path.insert(0, AGENT_DIR)
import agent  # noqa: E402

REPO = AGENT_DIR if os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py")) else os.path.dirname(AGENT_DIR)
MAC = os.path.exists(os.path.join(AGENT_DIR, "linux", "agent.py"))


def H(ntype, label, reasons, detail=None, names=None):
    return agent.alert_headline(ntype, label, reasons, detail, names)


class TheSharedBlockIsIdentical(unittest.TestCase):
    def test_both_agents_carry_the_same_headline_block(self):
        pat = re.compile(r"^# >>> alert headline.*?^# <<< alert headline\n", re.S | re.M)
        blocks = []
        for p in (os.path.join(REPO, "agent.py"), os.path.join(REPO, "linux", "agent.py")):
            with open(p, encoding="utf-8") as f:
                m = pat.findall(f.read())
            self.assertEqual(len(m), 1, p)
            blocks.append(m[0])
        self.assertEqual(blocks[0], blocks[1], "the alert headline block differs between the two agents")


class EveryReasonHasATitle(unittest.TestCase):
    """A reason added without a title would fall back to its ATT&CK name; this keeps the table complete."""

    def test_every_literal_reason_text_matches_a_title(self):
        with open(os.path.join(AGENT_DIR, "agent.py"), encoding="utf-8") as f:
            src = f.read()
        lit = r'(f?)(["\'])((?:\\.|(?!\2).)*)\2'
        texts = {h[2] for h in re.findall(r"reason\(\s*" + lit, src)}
        texts |= {h[2] for h in re.findall(r"reasons\.append\(\(\s*" + lit, src)}
        texts |= {t for _, t, _ in agent.JOB_PAYLOAD_PATTERNS}
        self.assertGreater(len(texts), 40)
        # texts that start with a value; checked with a realistic one
        realistic = {"{note}: {it['bundle']} (team {it['team_id'] or '?'})":
                     "New network system extension — it can intercept traffic: com.x.ext (team ABC)",
                     "New {label}: {path}": "New /etc/profile.d login script: /etc/profile.d/x.sh"}
        missing = []
        for t in sorted(texts):
            sample = realistic.get(t) or re.sub(r"\{[^}]*\}", "1", t).replace("%s", "1").replace("%d", "1")
            title, flags = agent.alert_reason_title(sample)
            if title is None:
                missing.append(t)
        self.assertEqual(missing, [], "reason texts without an entry in ALERT_REASON_TITLES")


class TheHeadlineSaysWhatFired(unittest.TestCase):
    def test_a_heuristic_reason_gets_its_title(self):
        r = [{"text": "Process name 'Claude' differs from executable 'Claude Helper'", "mitre": "T1036", "weight": 20}]
        self.assertEqual(H("process", "Claude Helper", r), "Process name doesn't match its executable")

    def test_the_heaviest_reason_leads(self):
        r = [{"text": "Outbound connection to 1.2.3.4:443", "mitre": None, "weight": 5},
             {"text": "Connection initiated by curl", "mitre": "T1071", "weight": 15}]
        self.assertEqual(H("remote", "1.2.3.4:443", r), "Outbound connection from curl")

    def test_a_threat_intel_match_leads_over_heavier_reasons(self):
        """A weight-0 intel match still says more than "downloaded from the internet"."""
        r = [{"text": "Downloaded from the internet (quarantined)", "mitre": "T1105", "weight": 8},
             {"text": "Threat-intel match — listed on URLhaus (abuse.ch)", "mitre": "T1105", "weight": 0}]
        self.assertEqual(H("download", "resume.pdf", r), "Threat-intel match: URLhaus (abuse.ch)")

    def test_a_detection_library_match_names_the_rule(self):
        r = [{"text": "Executable is unsigned", "mitre": "T1553", "weight": 25}]
        det = {"rule_hits": [{"id": "a", "name": "Low rule", "severity": "low"},
                             {"id": "b", "name": "LaunchAgent masquerading as an Apple system component",
                              "severity": "high"}]}
        self.assertEqual(H("job", "com.apple.xsan", r, det), "LaunchAgent masquerading as an Apple system component")

    def test_a_descriptive_label_is_kept(self):
        r = [{"text": "A SSH private-key identity appeared", "mitre": "T1078.004", "weight": 25}]
        self.assertEqual(H("ai-access", "New agent identity: SSH private-key", r), "New agent identity: SSH private-key")
        self.assertEqual(H("dns", "Suspicious DNS lookup: x.top", r), "Suspicious DNS lookup: x.top")

    def test_an_unknown_reason_falls_back_to_its_technique(self):
        r = [{"text": "Something new", "mitre": "T1036.005", "weight": 30}]
        names = {"T1036.005": "Masquerading: Match Legitimate Resource Name or Location"}
        self.assertEqual(H("process", "x", r, None, names), names["T1036.005"])

    def test_the_bundled_technique_names_include_the_parent(self):
        names = agent.alert_tech_names()
        if not names:
            self.skipTest("no bundled ATT&CK data")
        self.assertEqual(names.get("T1036"), "Masquerading")
        self.assertTrue(names.get("T1036.005", "").startswith("Masquerading: "))

    def test_never_the_bare_label(self):
        self.assertEqual(H("process", "evil", []), "Suspicious process")
        self.assertEqual(H("weird", "evil", [{"text": "?", "mitre": None}], None, {}), "Suspicious weird")

    def test_response_notes_never_lead(self):
        r = [{"text": "Blocked domain evil.example (reversible)", "mitre": None, "weight": 99},
             {"text": "Outbound connection to public host 1.2.3.4:9243 on an uncommon port", "mitre": "T1571",
              "weight": 30}]
        self.assertEqual(H("remote", "1.2.3.4:9243", r), "Outbound connection on an uncommon port")

    def test_a_long_captured_value_is_shortened(self):
        r = [{"text": "Threat-intel match — listed on " + "A" * 200, "mitre": None, "weight": 0}]
        self.assertLessEqual(len(H("download", "x", r)), 80)


class TheHeadlineReachesEveryConsumer(unittest.TestCase):
    def test_stored_alerts_carry_it(self):
        h = agent.HistoryDB(path=os.path.join(tempfile.mkdtemp(), "h.db"))
        node = {"id": "proc:1", "type": "process", "label": "Claude Helper", "severity": "medium", "score": 45,
                "reasons": [{"text": "Executable is unsigned", "mitre": "T1553", "weight": 25}],
                "triage": {"status": "open"}, "detail": {"pid": 1}}
        h._record({"nodes": [node], "edges": []}, int(time.time()))
        (a,) = h.recent_alerts()
        self.assertEqual(a["headline"], "Unsigned process")
        self.assertEqual(a["label"], "Claude Helper")

    def test_the_siem_record_carries_it(self):
        node = {"id": "proc:1", "type": "process", "label": "x", "severity": "high", "score": 60,
                "reasons": [{"text": "Executable is unsigned", "mitre": "T1553", "weight": 25}], "detail": {}}
        rec = agent.AlertExporter._record(node, {"hostname": "h"}, "alert")
        self.assertEqual(rec["alert"]["headline"], "Unsigned process")
        self.assertEqual(rec["alert"]["label"], "x")

    def test_chat_messages_lead_with_it(self):
        c = agent.ChatNotifier.__new__(agent.ChatNotifier)
        c.host = "demo-host"
        a = {"severity": "high", "label": "Claude Helper", "headline": "Unsigned process",
             "reasons": [{"text": "Executable is unsigned"}]}
        self.assertIn("Unsigned process · Claude Helper", c._line(a))
        self.assertEqual(c._summary([a]), "Scouter on demo-host: Unsigned process — Claude Helper")
        old = dict(a, headline=None)
        self.assertIn("Claude Helper · Executable is unsigned", c._line(old))


class AHelperPathWithSpacesIsNotMasquerading(unittest.TestCase):
    EXE = "/Applications/Google Chrome.app/Contents/Frameworks/Helpers/Google Chrome Helper (Renderer)"

    def sig(self):
        return {"category": "unknown"} if MAC else {}

    def masq(self, exe, cmd):
        _s, reasons, *_ = agent.score_process({"exe": exe, "cmdline": cmd, "pid": 5, "ppid": 1, "user": "u"},
                                              self.sig(), [], [])
        return [r for r in reasons if r.get("mitre") == "T1036"]

    def test_a_path_with_spaces_matches_its_executable(self):
        self.assertEqual(self.masq(self.EXE, self.EXE + " --type=renderer"), [])
        self.assertEqual(self.masq(self.EXE, self.EXE), [])

    def test_a_real_rename_still_fires(self):
        self.assertTrue(self.masq("/tmp/.x/payload", "/usr/sbin/sshd -D"))


if __name__ == "__main__":
    unittest.main()
